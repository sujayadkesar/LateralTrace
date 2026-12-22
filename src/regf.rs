//! Read-only Windows registry hive (regf) reader.
//!
//! Keys, values (also large ones split over several cells), recovery of deleted keys
//! from free space, and replay of the transaction logs (.LOG1/.LOG2 of all Windows
//! versions): a hive copied from a running or crashed system lacks its latest changes,
//! which are only in those logs. Nothing is written; the replay happens in memory.
//! Every offset is bounds checked. Format reference: M. Suhanov, "Windows registry
//! file format specification", https://github.com/msuhanov/regf

use std::path::Path;

const HBIN_START: usize = 0x1000;
const MAX_HIVE: u64 = 1 << 30;

pub struct Hive {
    b: Vec<u8>,
    /// how the transaction logs were used; empty = the hive was clean
    pub replay: String,
}

#[derive(Clone, Copy)]
pub struct Key(usize);

pub const REG_SZ: u32 = 1;
pub const REG_EXPAND_SZ: u32 = 2;
pub const REG_DWORD: u32 = 4;
pub const REG_MULTI_SZ: u32 = 7;

impl Hive {
    /// A hive file with the transaction logs lying next to it.
    pub fn open(path: &Path) -> Result<Hive, String> {
        let len = std::fs::metadata(path).map_err(|e| e.to_string())?.len();
        if len > MAX_HIVE {
            return Err("hive is implausibly large".into());
        }
        let b = std::fs::read(path).map_err(|e| e.to_string())?;
        let mut logs = Vec::new();
        for x in ["LOG1", "LOG2", "LOG"] {
            let mut n = path.as_os_str().to_os_string();
            n.push(".");
            n.push(x);
            if let Ok(l) = std::fs::read(std::path::PathBuf::from(n)) {
                logs.push(l);
            }
        }
        Hive::from_parts(b, &logs)
    }

    pub fn from_parts(mut b: Vec<u8>, logs: &[Vec<u8>]) -> Result<Hive, String> {
        if b.len() < HBIN_START + 32 || &b[0..4] != b"regf" {
            return Err("not a registry hive (signature is not regf)".into());
        }
        let replay = replay(&mut b, logs);
        Ok(Hive { b, replay })
    }

    /// Cell data (after the 4-byte size) at a hive-bin relative offset.
    fn cell(&self, off: u32) -> Option<&[u8]> {
        if off == 0 || off == u32::MAX {
            return None;
        }
        let p = HBIN_START.checked_add(off as usize)?;
        let size = i32::from_le_bytes(self.b.get(p..p + 4)?.try_into().ok()?);
        let n = size.unsigned_abs() as usize;
        if n < 8 {
            return None;
        }
        self.b.get(p + 4..p + n)
    }

    pub fn root(&self) -> Option<Key> {
        let off = u32::from_le_bytes(self.b.get(0x24..0x28)?.try_into().ok()?);
        self.nk(off)
    }

    fn nk(&self, off: u32) -> Option<Key> {
        let c = self.cell(off)?;
        if c.len() >= 0x4C && &c[0..2] == b"nk" {
            Some(Key(off as usize))
        } else {
            None
        }
    }

    fn nk_data(&self, k: Key) -> &[u8] {
        self.cell(k.0 as u32).unwrap_or(&[])
    }

    pub fn name(&self, k: Key) -> String {
        let c = self.nk_data(k);
        let n = u16le(c, 0x48) as usize;
        let flags = u16le(c, 0x02);
        let raw = c.get(0x4C..0x4C + n).unwrap_or(&[]);
        if flags & 0x20 != 0 {
            raw.iter().map(|&x| x as char).collect()
        } else {
            utf16(raw)
        }
    }

    /// Last-written time (FILETIME).
    pub fn written(&self, k: Key) -> u64 {
        u64le(self.nk_data(k), 0x04)
    }

    pub fn subkeys(&self, k: Key) -> Vec<Key> {
        let c = self.nk_data(k);
        let mut out = Vec::new();
        self.collect_list(u32le(c, 0x1C), &mut out, 0);
        out
    }

    fn collect_list(&self, off: u32, out: &mut Vec<Key>, depth: u32) {
        let Some(c) = self.cell(off) else { return };
        if depth > 4 || c.len() < 4 {
            return;
        }
        let n = u16le(c, 2) as usize;
        match &c[0..2] {
            b"lf" | b"lh" => {
                for i in 0..n {
                    if let Some(k) = self.nk(u32le(c, 4 + i * 8)) {
                        out.push(k);
                    }
                }
            }
            b"li" => {
                for i in 0..n {
                    if let Some(k) = self.nk(u32le(c, 4 + i * 4)) {
                        out.push(k);
                    }
                }
            }
            b"ri" => {
                for i in 0..n {
                    self.collect_list(u32le(c, 4 + i * 4), out, depth + 1);
                }
            }
            _ => {}
        }
    }

    pub fn subkey(&self, k: Key, name: &str) -> Option<Key> {
        self.subkeys(k).into_iter().find(|s| self.name(*s).eq_ignore_ascii_case(name))
    }

    /// Key by backslash-separated path from the root.
    pub fn path(&self, path: &str) -> Option<Key> {
        let mut k = self.root()?;
        for part in path.split('\\').filter(|p| !p.is_empty()) {
            k = self.subkey(k, part)?;
        }
        Some(k)
    }

    /// (type, data) of a value; `None` when missing or stored as big data.
    pub fn value(&self, k: Key, name: &str) -> Option<(u32, Vec<u8>)> {
        let c = self.nk_data(k);
        let count = (u32le(c, 0x24) as usize).min(4096);
        let list = self.cell(u32le(c, 0x28))?;
        for i in 0..count {
            let Some(v) = self.cell(u32le(list, i * 4)) else { continue };
            if v.len() < 0x14 || &v[0..2] != b"vk" {
                continue;
            }
            let nlen = u16le(v, 2) as usize;
            let raw = v.get(0x14..0x14 + nlen).unwrap_or(&[]);
            let vname = if u16le(v, 0x10) & 1 != 0 { raw.iter().map(|&x| x as char).collect() } else { utf16(raw) };
            if !vname.eq_ignore_ascii_case(name) {
                continue;
            }
            let size = u32le(v, 4);
            let ty = u32le(v, 0x0C);
            if size & 0x8000_0000 != 0 {
                let n = ((size & 0x7fff_ffff) as usize).min(4);
                return Some((ty, v.get(8..8 + n)?.to_vec()));
            }
            return Some((ty, self.data(u32le(v, 8), size as usize)?));
        }
        None
    }

    /// Value data of `n` bytes; more than 16344 bytes are split over segments ("db" cell).
    fn data(&self, off: u32, n: usize) -> Option<Vec<u8>> {
        let d = self.cell(off)?;
        if n > 16344 && d.len() >= 8 && &d[0..2] == b"db" {
            let list = self.cell(u32le(d, 4))?;
            let mut out = Vec::with_capacity(n.min(16 << 20));
            for i in 0..u16le(d, 2) as usize {
                let seg = self.cell(u32le(list, i * 4))?;
                let take = (n - out.len()).min(16344).min(seg.len());
                out.extend_from_slice(&seg[..take]);
                if out.len() >= n {
                    break;
                }
            }
            return (out.len() == n).then_some(out);
        }
        d.get(..n).map(|x| x.to_vec())
    }

    /// Every value of a key: name, type, data. Unreadable values are left out.
    pub fn values(&self, k: Key) -> Vec<(String, u32, Vec<u8>)> {
        let c = self.nk_data(k);
        let count = (u32le(c, 0x24) as usize).min(200_000);
        let Some(list) = self.cell(u32le(c, 0x28)) else { return Vec::new() };
        let mut out = Vec::new();
        for i in 0..count.min(list.len() / 4) {
            let Some(v) = self.cell(u32le(list, i * 4)) else { continue };
            if v.len() < 0x14 || &v[0..2] != b"vk" {
                continue;
            }
            let nlen = u16le(v, 2) as usize;
            let raw = v.get(0x14..0x14 + nlen).unwrap_or(&[]);
            let name = if u16le(v, 0x10) & 1 != 0 { raw.iter().map(|&x| x as char).collect() } else { utf16(raw) };
            let (size, ty) = (u32le(v, 4), u32le(v, 0x0C));
            let d = if size & 0x8000_0000 != 0 { v.get(8..8 + ((size & 0x7fff_ffff) as usize).min(4)).map(|x| x.to_vec()) } else { self.data(u32le(v, 8), size as usize) };
            if let Some(d) = d {
                out.push((name, ty, d));
            }
        }
        out
    }

    /// Deleted keys still present in free space: path as far as its parents can be
    /// followed, key. Windows does not wipe the cells of a deleted key.
    pub fn deleted_keys(&self) -> Vec<(String, Key)> {
        let mut out = Vec::new();
        let mut bin = HBIN_START;
        while bin + 32 <= self.b.len() && &self.b[bin..bin + 4] == b"hbin" {
            let bl = u32le(&self.b, bin + 8) as usize;
            if bl < 4096 || bl % 4096 != 0 {
                break;
            }
            let end = (bin + bl).min(self.b.len());
            let mut p = bin + 32;
            while p + 8 <= end {
                let size = i32::from_le_bytes([self.b[p], self.b[p + 1], self.b[p + 2], self.b[p + 3]]);
                let n = size.unsigned_abs() as usize;
                if n < 8 || p + n > end {
                    break;
                }
                if size > 0 {
                    // neighbouring free cells are merged, so look at every 8-byte step
                    let mut q = p;
                    while q + 4 + 0x4c < p + n {
                        if &self.b[q + 4..q + 6] == b"nk" && out.len() < 100_000 {
                            if let Some(path) = self.free_path(q, p + n) {
                                out.push((path, Key(q - HBIN_START)));
                            }
                        }
                        q += 8;
                    }
                }
                p += n;
            }
            bin += bl;
        }
        out
    }

    fn free_path(&self, at: usize, end: usize) -> Option<String> {
        let c = self.b.get(at + 4..end)?;
        let n = u16le(c, 0x48) as usize;
        if n == 0 || n > 512 || 0x4c + n > c.len() || u16le(c, 2) & !0x3fff != 0 {
            return None;
        }
        let nm = |c: &[u8], n: usize| -> String {
            if u16le(c, 2) & 0x20 != 0 {
                c[0x4c..0x4c + n].iter().map(|&x| x as char).collect()
            } else {
                utf16(&c[0x4c..0x4c + n])
            }
        };
        let name = nm(c, n);
        if name.chars().any(|ch| ch.is_control()) {
            return None;
        }
        let mut parts = vec![name];
        let mut par = u32le(c, 0x10);
        for _ in 0..64 {
            let Some(pp) = HBIN_START.checked_add(par as usize) else { break };
            let Some(c) = self.b.get(pp + 4..) else { break };
            if c.len() < 0x4c || &c[..2] != b"nk" {
                break;
            }
            let n = u16le(c, 0x48) as usize;
            if n == 0 || n > 512 || 0x4c + n > c.len() {
                break;
            }
            if u16le(c, 2) & 4 != 0 {
                parts.push(String::new()); // the root key
                break;
            }
            parts.push(nm(c, n));
            par = u32le(c, 0x10);
        }
        parts.reverse();
        Some(parts.join("\\"))
    }

    pub fn string(&self, k: Key, name: &str) -> Option<String> {
        let (ty, d) = self.value(k, name)?;
        match ty {
            REG_SZ | REG_EXPAND_SZ | REG_MULTI_SZ => Some(utf16(&d).trim_end_matches('\0').to_string()),
            _ => None,
        }
    }

    pub fn strings(&self, k: Key, name: &str) -> Vec<String> {
        match self.value(k, name) {
            Some((REG_MULTI_SZ, d)) | Some((REG_SZ, d)) | Some((REG_EXPAND_SZ, d)) => utf16(&d).split('\0').map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect(),
            _ => Vec::new(),
        }
    }

    pub fn dword(&self, k: Key, name: &str) -> Option<u32> {
        match self.value(k, name) {
            Some((REG_DWORD, d)) if d.len() >= 4 => Some(u32::from_le_bytes([d[0], d[1], d[2], d[3]])),
            _ => None,
        }
    }
}

// ---------------------------------------------------------------------------
// transaction logs
// ---------------------------------------------------------------------------

fn header_ok(b: &[u8]) -> bool {
    if b.len() < 512 || &b[..4] != b"regf" {
        return false;
    }
    let x = (0..127).fold(0u32, |a, i| a ^ u32le(b, i * 4));
    let x = match x {
        0 => 1,
        u32::MAX => u32::MAX - 1,
        x => x,
    };
    x == u32le(b, 508)
}

fn marvin32(d: &[u8]) -> u64 {
    let (mut a, mut b) = (0x7a4e_55c5u32, 0x82ef_4d88u32);
    let mut mix = |v: u32| {
        a = a.wrapping_add(v);
        b ^= a;
        a = a.rotate_left(20).wrapping_add(b);
        b = b.rotate_left(9) ^ a;
        a = a.rotate_left(27).wrapping_add(b);
        b = b.rotate_left(19);
    };
    let mut c = d.chunks_exact(4);
    for w in &mut c {
        mix(u32::from_le_bytes([w[0], w[1], w[2], w[3]]));
    }
    let r = c.remainder();
    let mut last = 0x80u32;
    for &x in r.iter().rev() {
        last = last << 8 | x as u32;
    }
    mix(last);
    mix(0);
    (b as u64) << 32 | a as u64
}

/// Bring a hive up to date with its transaction logs. Returns what was done ("" = clean).
fn replay(b: &mut Vec<u8>, logs: &[Vec<u8>]) -> String {
    let ok = header_ok(b);
    let (s1, s2) = (u32le(b, 4), u32le(b, 8));
    if ok && s1 == s2 {
        return String::new();
    }
    // Windows 8.1 and later: a sequence of numbered entries, spread over two logs
    let mut ents: Vec<(u32, &[u8])> = Vec::new();
    for l in logs {
        if l.len() < 1024 || &l[..4] != b"regf" {
            continue;
        }
        let mut p = 512;
        while p + 40 <= l.len() && &l[p..p + 4] == b"HvLE" {
            let n = u32le(l, p + 4) as usize;
            if n < 512 || n % 512 != 0 || p + n > l.len() {
                break;
            }
            let e = &l[p..p + n];
            if marvin32(&e[..32]) != u64le(e, 32) || marvin32(&e[40..]) != u64le(e, 24) {
                break;
            }
            ents.push((u32le(e, 12), e));
            p += n;
        }
    }
    if !ents.is_empty() {
        ents.sort_by_key(|e| e.0);
        ents.dedup_by_key(|e| e.0);
        let from = if ok { s2 } else { ents[0].0 };
        let Some(i) = ents.iter().position(|e| e.0 >= from) else { return "its transaction logs hold nothing newer".into() };
        let mut next = ents[i].0;
        let mut n = 0;
        for (seq, e) in &ents[i..] {
            if *seq != next {
                break;
            }
            next = next.wrapping_add(1);
            let bins = u32le(e, 16) as usize;
            if bins as u64 <= MAX_HIVE && b.len() < HBIN_START + bins {
                b.resize(HBIN_START + bins, 0);
            }
            let cnt = u32le(e, 20) as usize;
            let mut d = 40 + cnt * 8;
            for k in 0..cnt {
                let (o, l) = (u32le(e, 40 + k * 8) as usize, u32le(e, 44 + k * 8) as usize);
                let Some(src) = e.get(d..d + l) else { break };
                if let Some(dst) = b.get_mut(HBIN_START + o..HBIN_START + o + l) {
                    dst.copy_from_slice(src);
                }
                d += l;
            }
            n += 1;
        }
        return format!("{} pending change set(s) from its transaction logs were applied in memory", n);
    }
    // up to Windows 8: one set of dirty sectors
    for l in logs {
        if !header_ok(l) || u32le(l, 4) != u32le(l, 8) || l.len() < 1024 || &l[512..516] != b"DIRT" || (ok && u32le(l, 4) < s2) {
            continue;
        }
        let bins = u32le(l, 40) as usize;
        if bins as u64 > MAX_HIVE {
            continue;
        }
        if b.len() < HBIN_START + bins {
            b.resize(HBIN_START + bins, 0);
        }
        let map = bins / 4096;
        let Some(bits) = l.get(516..516 + map) else { continue };
        let mut d = (516 + map).div_ceil(512) * 512;
        let mut n = 0;
        for i in 0..map * 8 {
            if bits[i / 8] >> (i % 8) & 1 == 1 {
                let Some(src) = l.get(d..d + 512) else { break };
                if let Some(dst) = b.get_mut(HBIN_START + i * 512..HBIN_START + i * 512 + 512) {
                    dst.copy_from_slice(src);
                }
                d += 512;
                n += 1;
            }
        }
        return format!("{} pending sector(s) from its transaction log were applied in memory", n);
    }
    if logs.is_empty() {
        "it was not closed cleanly and its transaction logs are missing; the latest changes may not be in it".into()
    } else {
        "it was not closed cleanly and its transaction logs could not be applied; the latest changes may not be in it".into()
    }
}

/// A value as text, in the notation plaso uses: `[REG_SZ] text`, `[REG_DWORD_LE] 1`.
pub fn value_text(ty: u32, d: &[u8]) -> String {
    match ty {
        REG_SZ => format!("[REG_SZ] {}", utf16(d).trim_end_matches('\0')),
        REG_EXPAND_SZ => format!("[REG_EXPAND_SZ] {}", utf16(d).trim_end_matches('\0')),
        REG_DWORD if d.len() >= 4 => format!("[REG_DWORD_LE] {}", u32le(d, 0)),
        11 if d.len() >= 8 => format!("[REG_QWORD] {}", u64le(d, 0)),
        REG_MULTI_SZ => format!("[REG_MULTI_SZ] [{}]", utf16(d).split('\0').filter(|s| !s.is_empty()).collect::<Vec<_>>().join(", ")),
        3 => format!("[REG_BINARY] ({} bytes)", d.len()),
        _ => format!("[type {}] ({} bytes)", ty, d.len()),
    }
}

/// Network configuration found in a SYSTEM hive.
pub struct SystemNet {
    pub computer_name: String,
    pub control_set: String,
    /// (kind: "static" | "dhcp" | "gateway", ip, interface key last-written FILETIME)
    pub addrs: Vec<(&'static str, String, u64)>,
    /// configured time zone: TimeZoneKeyName and standard bias in minutes (UTC = local + bias)
    pub time_zone: Option<(String, Option<i32>)>,
}

/// Read the current control set's computer name and interface addresses.
pub fn system_net(h: &Hive) -> Option<SystemNet> {
    let cur = h.path("Select").and_then(|k| h.dword(k, "Current")).unwrap_or(1);
    let mut cs = format!("ControlSet{:03}", cur);
    if h.path(&cs).is_none() {
        cs = "ControlSet001".into();
    }
    let csk = h.path(&cs)?;
    let computer_name = h
        .subkey(csk, "Control")
        .and_then(|k| h.subkey(k, "ComputerName"))
        .and_then(|k| h.subkey(k, "ComputerName"))
        .and_then(|k| h.string(k, "ComputerName"))
        .unwrap_or_default();
    let mut addrs: Vec<(&'static str, String, u64)> = Vec::new();
    if let Some(ifs) = h.path(&format!("{}\\Services\\Tcpip\\Parameters\\Interfaces", cs)) {
        for k in h.subkeys(ifs) {
            let ts = h.written(k);
            for (name, kind) in [("DhcpIPAddress", "dhcp"), ("IPAddress", "static"), ("DhcpDefaultGateway", "gateway"), ("DefaultGateway", "gateway")] {
                for ip in h.strings(k, name) {
                    if usable_ipv4(&ip) && !addrs.iter().any(|(kk, i, _)| *kk == kind && *i == ip) {
                        addrs.push((kind, ip, ts));
                    }
                }
            }
        }
    }
    let time_zone = h.subkey(csk, "Control").and_then(|k| h.subkey(k, "TimeZoneInformation")).and_then(|k| {
        let name = h.string(k, "TimeZoneKeyName").or_else(|| h.string(k, "StandardName").filter(|s| !s.starts_with('@')))?;
        Some((name, h.dword(k, "Bias").map(|b| b as i32)))
    });
    Some(SystemNet { computer_name, control_set: cs, addrs, time_zone })
}

fn usable_ipv4(s: &str) -> bool {
    let parts: Vec<&str> = s.split('.').collect();
    parts.len() == 4
        && parts.iter().all(|o| !o.is_empty() && o.len() <= 3 && o.parse::<u16>().map(|v| v < 256).unwrap_or(false))
        && s != "0.0.0.0"
        && !s.starts_with("127.")
        && !s.starts_with("169.254.")
        && !s.starts_with("255.")
}

pub fn utf16(b: &[u8]) -> String {
    let u: Vec<u16> = b.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
    String::from_utf16_lossy(&u)
}
fn u16le(b: &[u8], o: usize) -> u16 {
    b.get(o..o + 2).map(|x| u16::from_le_bytes([x[0], x[1]])).unwrap_or(0)
}
fn u32le(b: &[u8], o: usize) -> u32 {
    b.get(o..o + 4).map(|x| u32::from_le_bytes([x[0], x[1], x[2], x[3]])).unwrap_or(0)
}
fn u64le(b: &[u8], o: usize) -> u64 {
    b.get(o..o + 8).map(|x| u64::from_le_bytes(x.try_into().unwrap())).unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn ipv4_filter() {
        assert!(usable_ipv4("10.10.1.30"));
        assert!(!usable_ipv4("0.0.0.0"));
        assert!(!usable_ipv4("169.254.1.2"));
        assert!(!usable_ipv4("1.2.3"));
        assert!(!usable_ipv4("300.1.1.1"));
    }
    #[test]
    fn garbage_is_rejected() {
        let p = std::env::temp_dir().join("lt_regf_garbage.bin");
        std::fs::write(&p, vec![7u8; 9000]).unwrap();
        assert!(Hive::open(&p).is_err());
        let mut b = vec![0u8; 9000];
        b[..4].copy_from_slice(b"regf");
        b[0x24..0x28].copy_from_slice(&0x20u32.to_le_bytes());
        std::fs::write(&p, &b).unwrap();
        let h = Hive::open(&p).unwrap();
        assert!(h.root().is_none());
        assert!(h.deleted_keys().is_empty());
        assert!(system_net(&h).is_none());
        let _ = std::fs::remove_file(&p);
    }
}
