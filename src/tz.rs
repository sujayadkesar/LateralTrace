//! Time zones.
//!
//! Every input carries UTC except one case: psort's l2tcsv writes `date` and `time` in the
//! zone named in its `timezone` column (UTC unless psort ran with `--output_time_zone`).
//! This module turns such a local wall-clock time into UTC. Fixed offsets are parsed here;
//! named zones (`Asia/Kolkata`, `America/Los_Angeles`, with their daylight-saving rules)
//! are converted by ICU, which is part of Windows (icu.dll, Windows 10 1903 and later).
//!
//! It also formats a host's configured Windows time zone (registry `TimeZoneInformation`).

use std::cell::RefCell;
use std::collections::{BTreeMap, HashMap};
use std::ffi::c_void;

/// How the rows of one zone were converted, for the file's warnings.
#[derive(Clone, Debug, Default)]
pub struct ZoneUse {
    pub rows: u64,
    /// false: the zone could not be converted and the times were kept as written
    pub converted: bool,
    pub how: String,
}

#[derive(Clone)]
enum Zone {
    Utc,
    /// seconds east of UTC
    Fixed(i64),
    #[cfg(windows)]
    Icu(usize),
    Unknown,
}

thread_local! {
    static ZONES: RefCell<HashMap<Vec<u8>, Zone>> = RefCell::new(HashMap::new());
    /// (zone, local half-hour) -> offset in seconds east of UTC
    static OFFSETS: RefCell<HashMap<(Vec<u8>, i64), i64>> = RefCell::new(HashMap::new());
    static STATS: RefCell<BTreeMap<String, ZoneUse>> = RefCell::new(BTreeMap::new());
}

fn is_utc(z: &[u8]) -> bool {
    let z = trim(z);
    z.is_empty()
        || z.eq_ignore_ascii_case(b"UTC")
        || z.eq_ignore_ascii_case(b"GMT")
        || z.eq_ignore_ascii_case(b"Z")
        || z.eq_ignore_ascii_case(b"Etc/UTC")
        || z.eq_ignore_ascii_case(b"Etc/GMT")
        || z.eq_ignore_ascii_case(b"Universal")
        || z.eq_ignore_ascii_case(b"Zulu")
        || z.eq_ignore_ascii_case(b"+00:00")
        || z.eq_ignore_ascii_case(b"UTC+00:00")
}

fn trim(z: &[u8]) -> &[u8] {
    let s = z.iter().position(|c| !c.is_ascii_whitespace()).unwrap_or(z.len());
    let e = z.iter().rposition(|c| !c.is_ascii_whitespace()).map(|i| i + 1).unwrap_or(s);
    &z[s..e.max(s)]
}

/// "+05:30", "-0800", "UTC+5", "GMT-03:00" -> seconds east of UTC.
fn fixed_offset(z: &str) -> Option<i64> {
    let s = z.trim();
    let s = s.strip_prefix("UTC").or_else(|| s.strip_prefix("GMT")).unwrap_or(s).trim();
    let (sign, rest) = match s.as_bytes().first()? {
        b'+' => (1, &s[1..]),
        b'-' => (-1, &s[1..]),
        _ => return None,
    };
    let digits: String = rest.chars().filter(|c| c.is_ascii_digit()).collect();
    if digits.is_empty() || digits.len() > 4 || rest.chars().any(|c| !(c.is_ascii_digit() || c == ':')) {
        return None;
    }
    let (h, m) = match digits.len() {
        1 | 2 => (digits.parse::<i64>().ok()?, 0),
        3 => (digits[..1].parse::<i64>().ok()?, digits[1..].parse::<i64>().ok()?),
        _ => (digits[..2].parse::<i64>().ok()?, digits[2..].parse::<i64>().ok()?),
    };
    if h > 14 || m > 59 {
        return None;
    }
    Some(sign * (h * 3600 + m * 60))
}

fn zone_of(z: &[u8]) -> Zone {
    if is_utc(z) {
        return Zone::Utc;
    }
    ZONES.with(|zs| {
        let mut zs = zs.borrow_mut();
        if let Some(v) = zs.get(z) {
            return v.clone();
        }
        let name = String::from_utf8_lossy(trim(z)).into_owned();
        let v = if let Some(o) = fixed_offset(&name) {
            Zone::Fixed(o)
        } else {
            icu_zone(&name)
        };
        zs.insert(z.to_vec(), v.clone());
        v
    })
}

/// An l2tcsv timestamp: `local_us` is the date and time columns read as if they were UTC;
/// `zone` is the timezone column. Returns UTC µs (unchanged for UTC rows, and for zones that
/// cannot be converted: those are reported through `take_stats`).
pub fn l2t_to_utc(zone: &[u8], local_us: i64) -> i64 {
    let z = zone_of(zone);
    if let Zone::Utc = z {
        return local_us;
    }
    let name = String::from_utf8_lossy(trim(zone)).into_owned();
    let (out, ok, how) = match z {
        Zone::Utc => (local_us, true, String::new()),
        Zone::Fixed(o) => (local_us - o * 1_000_000, true, "fixed offset".to_string()),
        #[cfg(windows)]
        Zone::Icu(cal) => {
            let half = local_us.div_euclid(1_800_000_000);
            let key = (zone.to_vec(), half);
            let cached = OFFSETS.with(|m| m.borrow().get(&key).copied());
            let off = match cached {
                Some(o) => Some(o),
                None => {
                    // the offset of this local half hour (DST changes happen on half hours)
                    let probe = half * 1_800_000_000;
                    let o = icu_local_to_utc(cal, probe).map(|utc| (probe - utc) / 1_000_000);
                    if let Some(o) = o {
                        OFFSETS.with(|m| m.borrow_mut().insert(key, o));
                    }
                    o
                }
            };
            match off {
                Some(o) => (local_us - o * 1_000_000, true, "Windows ICU time zone data".to_string()),
                None => (local_us, false, "the conversion failed".to_string()),
            }
        }
        Zone::Unknown => (local_us, false, unknown_reason()),
    };
    STATS.with(|s| {
        let mut s = s.borrow_mut();
        let e = s.entry(name).or_default();
        e.rows += 1;
        e.converted = ok;
        if e.how.is_empty() {
            e.how = how;
        }
    });
    out
}

/// Local wall-clock µs of a zone (Olson name or fixed offset) to UTC, without statistics.
pub fn local_to_utc(zone: &[u8], local_us: i64) -> Option<i64> {
    match zone_of(zone) {
        Zone::Utc => Some(local_us),
        Zone::Fixed(o) => Some(local_us - o * 1_000_000),
        #[cfg(windows)]
        Zone::Icu(cal) => icu_local_to_utc(cal, local_us).map(|u| u + local_us.rem_euclid(1_000_000)),
        Zone::Unknown => None,
    }
}

/// Olson name of a Windows time zone ("India Standard Time" -> "Asia/Calcutta"), or a fixed
/// offset made from its bias when this Windows cannot tell.
pub fn olson(windows_name: &str, bias: Option<i32>) -> String {
    #[cfg(windows)]
    if let Some(f) = icu().and_then(|i| i.win_id) {
        let w: Vec<u16> = windows_name.encode_utf16().collect();
        let mut out = [0u16; 128];
        let mut st = 0i32;
        let n = unsafe { f(w.as_ptr(), w.len() as i32, std::ptr::null(), out.as_mut_ptr(), 128, &mut st) };
        if st <= 0 && n > 0 {
            return String::from_utf16_lossy(&out[..n as usize]);
        }
    }
    let _ = windows_name;
    match bias {
        Some(0) | None => "UTC".into(),
        Some(b) => format!("{}{:02}:{:02}", if b > 0 { '-' } else { '+' }, b.abs() / 60, b.abs() % 60),
    }
}

/// Zones met on this thread since the last call (for the file's warnings).
pub fn take_stats() -> BTreeMap<String, ZoneUse> {
    STATS.with(|s| std::mem::take(&mut *s.borrow_mut()))
}

fn unknown_reason() -> String {
    if cfg!(windows) && icu().is_none() {
        "this Windows has no ICU time zone data (icu.dll, Windows 10 1903 or later)".to_string()
    } else {
        "the time zone name is not known".to_string()
    }
}

// ------------------------------------------------------------------ ICU (icu.dll)

#[cfg(windows)]
struct Icu {
    open: unsafe extern "C" fn(*const u16, i32, *const u8, i32, *mut i32) -> *mut c_void,
    clear: unsafe extern "C" fn(*mut c_void),
    set_dt: unsafe extern "C" fn(*mut c_void, i32, i32, i32, i32, i32, i32, *mut i32),
    get_ms: unsafe extern "C" fn(*const c_void, *mut i32) -> f64,
    canon: unsafe extern "C" fn(*const u16, i32, *mut u16, i32, *mut i8, *mut i32) -> i32,
    win_id: Option<unsafe extern "C" fn(*const u16, i32, *const u8, *mut u16, i32, *mut i32) -> i32>,
}

#[cfg(windows)]
fn icu() -> Option<&'static Icu> {
    use std::sync::OnceLock;
    use windows_sys::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryExW, LOAD_LIBRARY_SEARCH_SYSTEM32};
    static ICU: OnceLock<Option<Icu>> = OnceLock::new();
    ICU.get_or_init(|| unsafe {
        let name: Vec<u16> = "icu.dll\0".encode_utf16().collect();
        let lib = LoadLibraryExW(name.as_ptr(), std::ptr::null_mut(), LOAD_LIBRARY_SEARCH_SYSTEM32);
        if lib.is_null() {
            return None;
        }
        let f = |n: &[u8]| GetProcAddress(lib, n.as_ptr());
        Some(Icu {
            open: std::mem::transmute(f(b"ucal_open\0")?),
            clear: std::mem::transmute(f(b"ucal_clear\0")?),
            set_dt: std::mem::transmute(f(b"ucal_setDateTime\0")?),
            get_ms: std::mem::transmute(f(b"ucal_getMillis\0")?),
            canon: std::mem::transmute(f(b"ucal_getCanonicalTimeZoneID\0")?),
            win_id: f(b"ucal_getTimeZoneIDForWindowsID\0").map(|p| std::mem::transmute(p)),
        })
    })
    .as_ref()
}

#[cfg(not(windows))]
fn icu() -> Option<()> {
    None
}

#[cfg(windows)]
fn icu_zone(name: &str) -> Zone {
    let Some(icu) = icu() else { return Zone::Unknown };
    let id: Vec<u16> = name.encode_utf16().collect();
    unsafe {
        let mut st = 0i32;
        let mut out = [0u16; 128];
        let mut sys: i8 = 0;
        (icu.canon)(id.as_ptr(), id.len() as i32, out.as_mut_ptr(), out.len() as i32, &mut sys, &mut st);
        if st > 0 || sys == 0 {
            return Zone::Unknown;
        }
        let mut st = 0i32;
        // UCAL_GREGORIAN = 1; the calendar stays open for the life of the thread
        let cal = (icu.open)(id.as_ptr(), id.len() as i32, b"en_US\0".as_ptr(), 1, &mut st);
        if st > 0 || cal.is_null() {
            return Zone::Unknown;
        }
        Zone::Icu(cal as usize)
    }
}

#[cfg(not(windows))]
fn icu_zone(_name: &str) -> Zone {
    Zone::Unknown
}

/// Local wall-clock µs (read as if UTC) -> UTC µs, through an open ICU calendar.
#[cfg(windows)]
fn icu_local_to_utc(cal: usize, local_us: i64) -> Option<i64> {
    let icu = icu()?;
    let secs = local_us.div_euclid(1_000_000);
    let days = secs.div_euclid(86400);
    let sod = secs.rem_euclid(86400);
    let (y, m, d) = crate::util::civil_from_days(days);
    unsafe {
        let c = cal as *mut c_void;
        let mut st = 0i32;
        (icu.clear)(c);
        (icu.set_dt)(c, y as i32, m as i32 - 1, d as i32, (sod / 3600) as i32, ((sod % 3600) / 60) as i32, (sod % 60) as i32, &mut st);
        let ms = (icu.get_ms)(c, &mut st);
        if st > 0 || !ms.is_finite() {
            return None;
        }
        Some(ms as i64 * 1000)
    }
}

// ------------------------------------------------------------------ host time zones

/// "UTC+05:30" for a Windows `Bias` (minutes; UTC = local time + bias).
pub fn bias_label(bias_min: i32) -> String {
    let east = -bias_min;
    let (sign, a) = if east < 0 { ('−', -east) } else { ('+', east) };
    format!("UTC{}{:02}:{:02}", sign, a / 60, a % 60)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn offsets() {
        assert_eq!(fixed_offset("+05:30"), Some(19800));
        assert_eq!(fixed_offset("UTC-08:00"), Some(-28800));
        assert_eq!(fixed_offset("GMT+5"), Some(18000));
        assert_eq!(fixed_offset("-0330"), Some(-12600));
        assert_eq!(fixed_offset("Asia/Kolkata"), None);
        assert!(is_utc(b" UTC ") && is_utc(b"") && !is_utc(b"Asia/Kolkata"));
        let t = crate::util::parse_iso("2026-03-14T10:00:00Z").unwrap();
        assert_eq!(l2t_to_utc(b"UTC", t), t);
        assert_eq!(l2t_to_utc(b"+05:30", t), t - 19800 * 1_000_000);
        assert_eq!(bias_label(-330), "UTC+05:30");
        assert_eq!(bias_label(480), "UTC−08:00");
    }
    #[cfg(windows)]
    #[test]
    fn named_zones() {
        if icu().is_none() {
            return; // Windows older than 10 1903
        }
        // 10:00 in Kolkata (no DST) = 04:30 UTC
        let t = crate::util::parse_iso("2026-03-14T10:00:00Z").unwrap();
        assert_eq!(l2t_to_utc(b"Asia/Kolkata", t), crate::util::parse_iso("2026-03-14T04:30:00Z").unwrap());
        // Los Angeles: PST (UTC-8) in January, PDT (UTC-7) in July
        let w = crate::util::parse_iso("2026-01-10T09:00:00Z").unwrap();
        let s = crate::util::parse_iso("2026-07-10T09:00:00Z").unwrap();
        assert_eq!(l2t_to_utc(b"America/Los_Angeles", w), crate::util::parse_iso("2026-01-10T17:00:00Z").unwrap());
        assert_eq!(l2t_to_utc(b"America/Los_Angeles", s), crate::util::parse_iso("2026-07-10T16:00:00Z").unwrap());
        assert!(!take_stats().is_empty());
        let x = crate::util::parse_iso("2026-01-10T09:00:00Z").unwrap();
        assert_eq!(l2t_to_utc(b"Not/AZone", x), x);
        assert!(take_stats().get("Not/AZone").map(|z| !z.converted).unwrap_or(false));
    }
}
