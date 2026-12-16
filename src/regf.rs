//! Minimal read-only Windows registry hive (regf) reader.
//!
//! Used with native EVTX input to learn a host's own IP addresses and default
//! gateway from the SYSTEM hive that triage collections keep next to the event
//! logs (`Windows\System32\config\SYSTEM`). Only what that needs is supported:
//! key lookup by path, subkeys, and small values. Every offset is bounds checked.
//! Transaction logs (.LOG1/.LOG2) are not replayed, as with plaso.

use std::path::Path;

const HBIN_START: usize = 0x1000;
const MAX_HIVE: u64 = 1 << 30;

pub struct Hive {
    b: Vec<u8>,
}

#[derive(Clone, Copy)]
pub struct Key(usize);

pub const REG_SZ: u32 = 1;
pub const REG_EXPAND_SZ: u32 = 2;
pub const REG_DWORD: u32 = 4;
pub const REG_MULTI_SZ: u32 = 7;

impl Hive {
    pub fn open(path: &Path) -> Result<Hive, String> {
        let len = std::fs::metadata(path).map_err(|e| e.to_string())?.len();
        if len > MAX_HIVE {
            return Err("hive is implausibly large".into());
        }
        let b = std::fs::read(path).map_err(|e| e.to_string())?;
        if b.len() < HBIN_START + 32 || &b[0..4] != b"regf" {
            return Err("not a registry hive (signature is not regf)".into());
        }
        Ok(Hive { b })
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
            let data = self.cell(u32le(v, 8))?;
            let n = size as usize;
            if n > data.len() || n > 16344 {
                return None;
            }
            return Some((ty, data[..n].to_vec()));
        }
        None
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

fn utf16(b: &[u8]) -> String {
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
        assert!(system_net(&h).is_none());
        let _ = std::fs::remove_file(&p);
    }
}
