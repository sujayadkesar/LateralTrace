//! Small shared helpers: time conversion, JSON writing, IP / host / user normalisation.

use std::fmt::Write as _;
use std::net::IpAddr;

/// Marker for "no usable timestamp".
pub const NO_TS: i64 = i64::MIN;

// ---------------------------------------------------------------------------
// Time
// ---------------------------------------------------------------------------

pub fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = (if y >= 0 { y } else { y - 399 }) / 400;
    let yoe = y - era * 400;
    let mp = (m as i64 + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d as i64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + doe - 719468
}

pub fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719468;
    let era = (if z >= 0 { z } else { z - 146096 }) / 146097;
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = (if mp < 10 { mp + 3 } else { mp - 9 }) as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

fn num(b: &[u8]) -> Option<i64> {
    if b.is_empty() {
        return None;
    }
    let mut v: i64 = 0;
    for &c in b {
        if !c.is_ascii_digit() {
            return None;
        }
        v = v * 10 + (c - b'0') as i64;
    }
    Some(v)
}

/// Parse ISO-8601-ish timestamps as written by psort:
/// `2024-01-15T10:22:33.123456+00:00`, `2024-01-15 10:22:33`, `...Z`, `... UTC`.
/// Returns microseconds since the Unix epoch, UTC.
pub fn parse_iso(s: &str) -> Option<i64> {
    let s = s.trim();
    let b = s.as_bytes();
    if b.len() < 19 {
        // date only?
        if b.len() == 10 && b[4] == b'-' && b[7] == b'-' {
            let y = num(&b[0..4])?;
            let mo = num(&b[5..7])? as u32;
            let d = num(&b[8..10])? as u32;
            if y == 0 || mo == 0 || d == 0 {
                return None;
            }
            return Some(days_from_civil(y, mo, d) * 86_400_000_000);
        }
        return None;
    }
    if b[4] != b'-' || b[7] != b'-' || (b[10] != b'T' && b[10] != b' ') || b[13] != b':' || b[16] != b':' {
        return None;
    }
    let y = num(&b[0..4])?;
    let mo = num(&b[5..7])? as u32;
    let d = num(&b[8..10])? as u32;
    let h = num(&b[11..13])?;
    let mi = num(&b[14..16])?;
    let se = num(&b[17..19])?;
    if y == 0 || mo == 0 || mo > 12 || d == 0 || d > 31 || h > 23 || mi > 59 || se > 60 {
        return None;
    }
    let mut i = 19;
    let mut frac_us: i64 = 0;
    if i < b.len() && (b[i] == b'.' || b[i] == b',') {
        i += 1;
        let start = i;
        while i < b.len() && b[i].is_ascii_digit() {
            i += 1;
        }
        let digits = &b[start..i];
        let mut v: i64 = 0;
        for k in 0..6 {
            v = v * 10 + if k < digits.len() { (digits[k] - b'0') as i64 } else { 0 };
        }
        frac_us = v;
    }
    let mut offset_s: i64 = 0;
    let rest = s[i..].trim();
    if !rest.is_empty() && rest != "Z" && !rest.eq_ignore_ascii_case("UTC") && !rest.eq_ignore_ascii_case("GMT") {
        let rb = rest.as_bytes();
        if rb[0] == b'+' || rb[0] == b'-' {
            let sign = if rb[0] == b'-' { -1 } else { 1 };
            let digits: Vec<u8> = rb[1..].iter().copied().filter(|c| c.is_ascii_digit()).collect();
            if digits.len() >= 2 {
                let oh = num(&digits[0..2]).unwrap_or(0);
                let om = if digits.len() >= 4 { num(&digits[2..4]).unwrap_or(0) } else { 0 };
                offset_s = sign * (oh * 3600 + om * 60);
            }
        }
    }
    let days = days_from_civil(y, mo, d);
    let secs = days * 86400 + h * 3600 + mi * 60 + se - offset_s;
    Some(secs * 1_000_000 + frac_us)
}

/// l2tcsv: date `MM/DD/YYYY`, time `HH:MM:SS`.
pub fn parse_l2t(date: &str, time: &str) -> Option<i64> {
    let db = date.trim().as_bytes();
    if db.len() != 10 || db[2] != b'/' || db[5] != b'/' {
        return parse_iso(&format!("{} {}", date.trim(), time.trim()));
    }
    let mo = num(&db[0..2])? as u32;
    let d = num(&db[3..5])? as u32;
    let y = num(&db[6..10])?;
    if y == 0 || mo == 0 || d == 0 {
        return None;
    }
    let tb = time.trim().as_bytes();
    if tb.len() < 8 {
        return None;
    }
    let h = num(&tb[0..2])?;
    let mi = num(&tb[3..5])?;
    let se = num(&tb[6..8])?;
    Some((days_from_civil(y, mo, d) * 86400 + h * 3600 + mi * 60 + se) * 1_000_000)
}

/// `2024-01-15 10:22:33` (UTC, seconds precision) — used in narrative text.
pub fn fmt_ts(us: i64) -> String {
    if us == NO_TS {
        return "unknown time".into();
    }
    let secs = us.div_euclid(1_000_000);
    let days = secs.div_euclid(86400);
    let sod = secs.rem_euclid(86400);
    let (y, m, d) = civil_from_days(days);
    format!("{:04}-{:02}-{:02} {:02}:{:02}:{:02}", y, m, d, sod / 3600, (sod / 60) % 60, sod % 60)
}

/// ISO with microseconds, for exports.
pub fn fmt_ts_full(us: i64) -> String {
    if us == NO_TS {
        return String::new();
    }
    let micros = us.rem_euclid(1_000_000);
    format!("{}.{:06}Z", fmt_ts(us).replace(' ', "T"), micros)
}

pub fn fmt_dur(us: i64) -> String {
    let s = (us / 1_000_000).max(0);
    if s < 60 {
        format!("{} s", s)
    } else if s < 3600 {
        format!("{} min {} s", s / 60, s % 60)
    } else if s < 86400 {
        format!("{} h {} min", s / 3600, (s / 60) % 60)
    } else {
        format!("{} d {} h", s / 86400, (s / 3600) % 24)
    }
}

// ---------------------------------------------------------------------------
// JSON writer (hand rolled: fast, no derive, HTML-safe escaping)
// ---------------------------------------------------------------------------

pub fn esc_into(out: &mut String, s: &str) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '<' => out.push_str("\\u003c"),
            '>' => out.push_str("\\u003e"),
            '&' => out.push_str("\\u0026"),
            '\u{2028}' => out.push_str("\\u2028"),
            '\u{2029}' => out.push_str("\\u2029"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

/// Minimal streaming JSON writer that tracks commas.
pub struct Jw {
    pub s: String,
    stack: Vec<bool>, // "needs comma" per nesting level
    after_key: bool,
}

impl Jw {
    pub fn new() -> Self {
        Jw { s: String::with_capacity(1 << 20), stack: Vec::new(), after_key: false }
    }
    fn pre(&mut self) {
        if self.after_key {
            self.after_key = false;
            return;
        }
        if let Some(top) = self.stack.last_mut() {
            if *top {
                self.s.push(',');
            }
            *top = true;
        }
    }
    pub fn obj(&mut self) -> &mut Self {
        self.pre();
        self.s.push('{');
        self.stack.push(false);
        self
    }
    pub fn end_obj(&mut self) -> &mut Self {
        self.stack.pop();
        self.s.push('}');
        self
    }
    pub fn arr(&mut self) -> &mut Self {
        self.pre();
        self.s.push('[');
        self.stack.push(false);
        self
    }
    pub fn end_arr(&mut self) -> &mut Self {
        self.stack.pop();
        self.s.push(']');
        self
    }
    pub fn key(&mut self, k: &str) -> &mut Self {
        self.pre();
        esc_into(&mut self.s, k);
        self.s.push(':');
        self.after_key = true;
        self
    }
    pub fn str(&mut self, v: &str) -> &mut Self {
        self.pre();
        esc_into(&mut self.s, v);
        self
    }
    pub fn int(&mut self, v: i64) -> &mut Self {
        self.pre();
        if v == NO_TS {
            self.s.push_str("null");
        } else {
            let _ = write!(self.s, "{}", v);
        }
        self
    }
    pub fn float(&mut self, v: f64) -> &mut Self {
        self.pre();
        if v.is_finite() {
            let _ = write!(self.s, "{}", v);
        } else {
            self.s.push_str("null");
        }
        self
    }
    pub fn bool(&mut self, v: bool) -> &mut Self {
        self.pre();
        self.s.push_str(if v { "true" } else { "false" });
        self
    }
    #[allow(dead_code)]
    pub fn null(&mut self) -> &mut Self {
        self.pre();
        self.s.push_str("null");
        self
    }
    /// key + string, skipped when value is empty (keeps the report compact)
    pub fn ks(&mut self, k: &str, v: &str) -> &mut Self {
        if !v.is_empty() {
            self.key(k).str(v);
        }
        self
    }
    pub fn ki(&mut self, k: &str, v: i64) -> &mut Self {
        self.key(k).int(v)
    }
    pub fn kb(&mut self, k: &str, v: bool) -> &mut Self {
        self.key(k).bool(v)
    }
    pub fn str_arr<S: AsRef<str>>(&mut self, k: &str, v: &[S]) -> &mut Self {
        self.key(k).arr();
        for x in v {
            self.str(x.as_ref());
        }
        self.end_arr()
    }
    pub fn int_arr(&mut self, k: &str, v: &[u32]) -> &mut Self {
        self.key(k).arr();
        for x in v {
            self.int(*x as i64);
        }
        self.end_arr()
    }
}

// ---------------------------------------------------------------------------
// IP / host / user helpers
// ---------------------------------------------------------------------------

/// Normalise an address string: strips brackets, `::ffff:` prefix, an IPv4 `:port`
/// suffix, a trailing DNS root dot ("10.1.2.3.", as the RDP client logs some
/// server names) and surrounding junk. Returns "" when it is not an IP address.
pub fn norm_ip(s: &str) -> String {
    let mut t = s.trim().trim_matches(|c| c == '[' || c == ']' || c == '"' || c == '\'' || c == '(' || c == ')');
    if t.is_empty() || t == "-" {
        return String::new();
    }
    if let Some(rest) = t.strip_prefix("::ffff:").or_else(|| t.strip_prefix("::FFFF:")) {
        t = rest;
    }
    // IPv4 with port "1.2.3.4:5555"
    if t.matches(':').count() == 1 && t.contains('.') {
        if let Some(p) = t.find(':') {
            t = &t[..p];
        }
    }
    // [v6]:port
    if t.starts_with('[') {
        if let Some(p) = t.find(']') {
            t = &t[1..p];
        }
    }
    // zone id
    let t = t.split('%').next().unwrap_or(t);
    // trailing root dot of a fully qualified name: "10.1.2.3." is 10.1.2.3
    let t = t.trim_end_matches('.');
    match t.parse::<IpAddr>() {
        Ok(ip) => {
            if ip.is_unspecified() {
                String::new()
            } else {
                ip.to_string()
            }
        }
        Err(_) => String::new(),
    }
}

pub fn is_ip(s: &str) -> bool {
    !s.is_empty() && s.parse::<IpAddr>().is_ok()
}

pub fn is_loopback(ip: &str) -> bool {
    match ip.parse::<IpAddr>() {
        Ok(a) => a.is_loopback(),
        Err(_) => false,
    }
}

/// RFC1918 / loopback / link-local / CGNAT / ULA are "internal".
pub fn is_private_ip(ip: &str) -> bool {
    match ip.parse::<IpAddr>() {
        Ok(IpAddr::V4(a)) => {
            let o = a.octets();
            a.is_private() || a.is_loopback() || a.is_link_local() || (o[0] == 100 && (64..128).contains(&o[1])) || o[0] == 0 || a.is_broadcast()
        }
        Ok(IpAddr::V6(a)) => {
            let seg = a.segments();
            a.is_loopback() || (seg[0] & 0xfe00) == 0xfc00 || (seg[0] & 0xffc0) == 0xfe80
        }
        Err(_) => true,
    }
}

pub fn is_external_ip(ip: &str) -> bool {
    is_ip(ip) && !is_private_ip(ip)
}

/// A dotted all-number value that is not a valid IP address, such as a mistyped
/// server name ("10.1.2.300", "10.1..5"), with any `:port` and trailing dots
/// removed. None for anything else.
pub fn malformed_ip(s: &str) -> Option<String> {
    let t = s.trim().trim_matches(|c| c == '"' || c == '\'' || c == '[' || c == ']');
    let t = match t.rsplit_once(':') {
        Some((a, p)) if !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()) && !a.contains(':') => a,
        _ => t,
    };
    let t = t.trim_end_matches('.');
    let numeric = t.contains('.') && t.as_bytes().first().is_some_and(|b| b.is_ascii_digit()) && t.bytes().all(|b| b.is_ascii_digit() || b == b'.');
    if numeric && norm_ip(t).is_empty() {
        Some(t.to_string())
    } else {
        None
    }
}

/// Host key: upper-case short NetBIOS-like name ("ws01.corp.local" -> "WS01").
/// IP addresses are returned normalised. Empty for local / placeholder values.
/// A dotted all-number value that is not a valid address is kept whole (it is
/// not a DNS name, so its first label is not a host name).
pub fn norm_host(s: &str) -> String {
    let t = s.trim().trim_start_matches('\\').trim_matches(|c| c == '"' || c == '\'' || c == '[' || c == ']');
    if t.is_empty() || t == "-" || t == "?" {
        return String::new();
    }
    let ip = norm_ip(t);
    if !ip.is_empty() {
        return if is_loopback(&ip) { String::new() } else { ip };
    }
    let low = t.to_ascii_lowercase();
    if low == "localhost" || low == "local" || low == "." || low == "unknown" || low == "n/a" || low == "null" {
        return String::new();
    }
    if let Some(m) = malformed_ip(t) {
        return m;
    }
    // keep only sane host characters
    let short = t.split('.').next().unwrap_or(t);
    let short: String = short.chars().filter(|c| c.is_alphanumeric() || *c == '-' || *c == '_' || *c == '$').collect();
    let short = short.trim_end_matches('$');
    if short.is_empty() || short.len() > 63 {
        return String::new();
    }
    short.to_uppercase()
}

/// Split `DOMAIN\user` or `user@domain` into (domain, user).
pub fn split_user(s: &str) -> (String, String) {
    let t = s.trim();
    if let Some(p) = t.rfind('\\') {
        // "DOMAIN\\user" (escaped in some log sources) is the same as "DOMAIN\user"
        return (t[..p].trim_end_matches('\\').to_string(), t[p + 1..].to_string());
    }
    if let Some(p) = t.find('@') {
        return (t[p + 1..].to_string(), t[..p].to_string());
    }
    (String::new(), t.to_string())
}

/// Accounts that are never interesting as "remote access by a person".
pub fn is_noise_user(u: &str) -> bool {
    let l = u.trim().to_ascii_lowercase();
    l.is_empty()
        || l == "-"
        || l == "system"
        || l == "local service"
        || l == "network service"
        || l == "localsystem"
        || l.starts_with("dwm-")
        || l.starts_with("umfd-")
        || l == "font driver host"
        || l == "window manager"
        || l == "iusr"
        || l.starts_with("nt authority")
        || l.starts_with("nt service\\")
}

pub fn is_machine_account(u: &str) -> bool {
    u.trim().ends_with('$')
}

pub fn is_anonymous(u: &str) -> bool {
    u.trim().eq_ignore_ascii_case("ANONYMOUS LOGON")
}

/// Parse "0x3e7" / "999" style logon ids.
pub fn parse_hex_u64(s: &str) -> u64 {
    let t = s.trim();
    if let Some(h) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        u64::from_str_radix(h, 16).unwrap_or(0)
    } else {
        t.parse::<u64>().unwrap_or(0)
    }
}

#[allow(dead_code)]
pub fn lower(s: &str) -> String {
    s.to_ascii_lowercase()
}

/// Case-insensitive ASCII substring test.
pub fn icontains(hay: &str, needle: &str) -> bool {
    if needle.len() > hay.len() {
        return false;
    }
    let h = hay.as_bytes();
    let n = needle.as_bytes();
    h.windows(n.len()).any(|w| w.eq_ignore_ascii_case(n))
}

/// Last part of a Windows or POSIX path.
pub fn base_name(path: &str) -> &str {
    path.rsplit(['/', '\\']).next().unwrap_or(path)
}

/// Basename of a Windows or POSIX path, lower-cased.
pub fn base_lower(path: &str) -> String {
    let p = path.trim().trim_matches('"');
    let b = p.rsplit(|c| c == '\\' || c == '/').next().unwrap_or(p);
    b.to_ascii_lowercase()
}

pub fn truncate(s: &str, max: usize) -> String {
    if s.len() <= max {
        return s.to_string();
    }
    let mut end = max;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}…", &s[..end])
}

/// Whether a file can be written there; tried before a long run, not after it.
pub fn can_write(p: &std::path::Path) -> Result<(), String> {
    use std::fs::OpenOptions;
    let fail = |e: std::io::Error| format!("The report cannot be written to {}: {}. Choose another place for it.", p.display(), e);
    if p.is_dir() {
        return Err(format!("{} is a folder; give the report a file name.", p.display()));
    }
    if p.exists() {
        return OpenOptions::new().append(true).open(p).map(|_| ()).map_err(fail);
    }
    if let Some(d) = p.parent().filter(|d| !d.as_os_str().is_empty()) {
        std::fs::create_dir_all(d).map_err(fail)?;
    }
    OpenOptions::new().write(true).create_new(true).open(p).map_err(fail)?;
    std::fs::remove_file(p).map_err(fail)
}

pub fn file_size(path: &std::path::Path) -> u64 {
    std::fs::metadata(path).map(|m| m.len()).unwrap_or(0)
}

pub fn human_bytes(n: u64) -> String {
    let f = n as f64;
    if f >= 1073741824.0 {
        format!("{:.2} GB", f / 1073741824.0)
    } else if f >= 1048576.0 {
        format!("{:.1} MB", f / 1048576.0)
    } else if f >= 1024.0 {
        format!("{:.1} KB", f / 1024.0)
    } else {
        format!("{} B", n)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn iso() {
        assert_eq!(parse_iso("1970-01-01T00:00:01.5+00:00"), Some(1_500_000));
        assert_eq!(parse_iso("1970-01-01T01:00:00+01:00"), Some(0));
        assert_eq!(parse_iso("0000-00-00T00:00:00.000000+00:00"), None);
        let t = parse_iso("2024-03-05T10:20:30.123456+00:00").unwrap();
        assert_eq!(fmt_ts_full(t), "2024-03-05T10:20:30.123456Z");
    }
    #[test]
    fn hosts() {
        assert_eq!(norm_host("ws01.corp.local"), "WS01");
        assert_eq!(norm_host("::ffff:10.1.2.3"), "10.1.2.3");
        assert_eq!(norm_host("127.0.0.1"), "");
        assert_eq!(norm_ip("10.0.0.5:51234"), "10.0.0.5");
        // the RDP client logs some server names with the DNS root dot
        assert_eq!(norm_ip("10.10.1.22."), "10.10.1.22");
        assert_eq!(norm_host("10.10.1.22."), "10.10.1.22");
        assert_eq!(norm_host("10.10.1.22.:3389"), "10.10.1.22");
        assert_eq!(norm_host("fs01.corp.local."), "FS01");
        // mistyped addresses stay whole instead of becoming host "10"
        assert_eq!(norm_host("10.10.1.300"), "10.10.1.300");
        assert_eq!(norm_host("10.10..30"), "10.10..30");
        assert_eq!(norm_host("10.10.1.300."), "10.10.1.300");
        assert_eq!(norm_host("10.10.1.300:3389"), "10.10.1.300");
        assert_eq!(malformed_ip("10.10.1.22."), None);
        assert_eq!(malformed_ip("ws01.corp.local"), None);
        assert_eq!(malformed_ip("1N14200370"), None);
        // a numeric first label of a real DNS name is still the short name
        assert_eq!(norm_host("123.corp.local"), "123");
        assert!(is_external_ip("8.8.8.8"));
        assert!(!is_external_ip("10.0.0.1"));
    }
}
