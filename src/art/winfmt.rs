//! Small Windows file formats: prefetch, shortcuts (LNK) with shell items, and jump
//! lists (OLE compound files with a DestList stream, and custom destinations).
//!
//! References: [MS-SHLLINK], [MS-CFB], and the libyal documents for prefetch, shell
//! items and jump lists. All reads are bounds checked; bad input gives an error text.

use crate::disk::{codec, guid, le16, le32, le64, utf16, utf16z};

// ---------------------------------------------------------------- prefetch

pub struct Prefetch {
    pub exe: String,
    pub hash: u32,
    pub version: u32,
    pub runs: u32,
    /// last run times (FILETIME), newest first
    pub times: Vec<u64>,
    pub files: Vec<String>,
    /// volume device path, serial number, creation time
    pub volumes: Vec<(String, u32, u64)>,
}

pub fn prefetch(d: &[u8]) -> Result<Prefetch, String> {
    let buf;
    let d = if d.starts_with(b"MAM") {
        let n = le32(d, 4) as usize;
        if n > 64 << 20 {
            return Err("implausible size".into());
        }
        // 0x84: a checksum follows the size
        let at = if d.get(3).copied().unwrap_or(0) & 0x80 != 0 { 12 } else { 8 };
        buf = codec::xpress_huffman(d.get(at..).unwrap_or(&[]), n).ok_or("its compressed data is damaged")?;
        &buf[..]
    } else {
        d
    };
    if d.get(4..8) != Some(b"SCCA") {
        return Err("not a prefetch file".into());
    }
    let version = le32(d, 0);
    let (times_at, ntimes, runs_at) = match version {
        17 => (120, 1, 144),
        23 => (128, 1, 152),
        26 => (128, 8, 208),
        30 | 31 => (128, 8, if le32(d, 84) == 304 { 208 } else { 200 }),
        v => return Err(format!("unknown prefetch version {}", v)),
    };
    let exe = utf16z(d.get(16..76).unwrap_or(&[]));
    let times: Vec<u64> = (0..ntimes).map(|i| le64(d, times_at + i * 8)).filter(|&t| t != 0).collect();
    let (fo, fl) = (le32(d, 100) as usize, le32(d, 104) as usize);
    let files = d.get(fo..fo.saturating_add(fl)).map(|b| utf16(b).split('\0').filter(|s| !s.is_empty()).map(|s| s.to_string()).collect()).unwrap_or_default();
    let (vo, vc) = (le32(d, 108) as usize, (le32(d, 112) as usize).min(64));
    let vs = match version {
        17 => 40,
        23 | 26 => 104,
        _ => 96,
    };
    let mut volumes = Vec::new();
    for i in 0..vc {
        let v = vo + i * vs;
        let (o, n) = (le32(d, v) as usize, le32(d, v + 4) as usize);
        if let Some(p) = d.get(vo + o..(vo + o).saturating_add(n.min(4096) * 2)) {
            volumes.push((utf16(p), le32(d, v + 16), le64(d, v + 8)));
        }
    }
    Ok(Prefetch { exe, hash: le32(d, 76), version, runs: le32(d, runs_at), times, files, volumes })
}

// ---------------------------------------------------------------- shell items

fn ascii_z(b: &[u8]) -> String {
    b.iter().take_while(|&&c| c != 0).map(|&c| c as char).collect()
}

/// Name of one shell item; network locations come out as `\\server\share`.
pub fn shell_item(it: &[u8]) -> String {
    let ty = it.get(2).copied().unwrap_or(0);
    match ty {
        0x1f => match guid(it.get(4..20).unwrap_or(&[])).as_str() {
            "{20D04FE0-3AEA-1069-A2D8-08002B30309D}" => "This PC".into(),
            "{208D2C60-3AEA-1069-A2D7-08002B30309D}" | "{F02C1A0D-BE21-4350-88B0-7367FC96EF3C}" => "Network".into(),
            "{871C5380-42A0-1069-A2EA-08002B30309D}" => "Internet Explorer".into(),
            "{031E4825-7B94-4DC3-B131-E946B44C8DD5}" => "Libraries".into(),
            "{59031A47-3F72-44A7-89C5-5595FE6B30EE}" => "User folder".into(),
            "{679F85CB-0220-4080-B29B-5540CC05AAB6}" => "Quick access".into(),
            "{645FF040-5081-101B-9F08-00AA002F954E}" => "Recycle Bin".into(),
            g => g.into(),
        },
        0x20..=0x2f if ty != 0x2e => ascii_z(it.get(3..).unwrap_or(&[])),
        0x30..=0x3f | 0xb1 => file_entry(it),
        0x40..=0x4f | 0xc3 => {
            let s = ascii_z(it.get(5..).unwrap_or(&[]));
            s.trim_matches(|c: char| c.is_control()).to_string()
        }
        0x61 => {
            // URI: UTF-16 when flag 0x80 is set
            let b = it.get(6..).unwrap_or(&[]);
            let b = if le16(it, 4) > 0 { it.get(8 + le16(it, 4) as usize - 2..).unwrap_or(b) } else { it.get(6..).unwrap_or(&[]) };
            if it.get(3).copied().unwrap_or(0) & 0x80 != 0 {
                utf16z(b)
            } else {
                ascii_z(b)
            }
        }
        _ => {
            // delegate and property-store items carry a readable UNC path at most
            let t = utf16(it.get(2..).unwrap_or(&[]));
            match t.find("\\\\") {
                Some(p) if t[p..].chars().take(3).nth(2).is_some_and(|c| c.is_ascii_alphanumeric()) => t[p..].chars().take_while(|c| !c.is_control()).collect(),
                _ => String::new(),
            }
        }
    }
}

fn file_entry(it: &[u8]) -> String {
    let ty = it[2];
    let unicode = ty & 4 != 0;
    let nb = it.get(14..).unwrap_or(&[]);
    let (short, mut p) = if unicode {
        let s = utf16z(nb);
        let n = 14 + (s.encode_utf16().count() + 1) * 2;
        (s, n)
    } else {
        let s = ascii_z(nb);
        let n = 14 + s.chars().count() + 1;
        (s, n)
    };
    p += p % 2;
    // extension block 0xbeef0004 holds the long name
    while p + 8 <= it.len() {
        let n = le16(it, p) as usize;
        if n < 8 || p + n > it.len() {
            break;
        }
        if le32(it, p + 4) == 0xbeef_0004 {
            let e = &it[p..p + n];
            let v = le16(e, 2);
            let mut o = 18;
            if v >= 7 {
                o += 18;
            }
            if v >= 3 {
                o += 2;
                if v >= 9 {
                    o += 4;
                }
                if v >= 8 {
                    o += 4;
                }
                let long = utf16z(e.get(o..).unwrap_or(&[]));
                if !long.is_empty() {
                    return long;
                }
            }
        }
        p += n;
    }
    short
}

/// Items of an ID list.
pub fn id_list(b: &[u8]) -> Vec<&[u8]> {
    let mut out = Vec::new();
    let mut p = 0;
    while p + 2 <= b.len() && out.len() < 256 {
        let n = le16(b, p) as usize;
        if n < 3 || p + n > b.len() {
            break;
        }
        out.push(&b[p..p + n]);
        p += n;
    }
    out
}

/// Join item names to a path: drives and folders with `\`, a share is a new start.
pub fn join_path(base: &str, name: &str) -> String {
    if name.is_empty() {
        return base.to_string();
    }
    if name.starts_with("\\\\") {
        return name.trim_end_matches('\\').to_string();
    }
    if base.is_empty() || matches!(base, "This PC" | "Network" | "Quick access" | "Libraries") {
        return name.trim_end_matches('\\').to_string();
    }
    format!("{}\\{}", base.trim_end_matches('\\'), name.trim_end_matches('\\'))
}

// ---------------------------------------------------------------- LNK

#[derive(Default, Clone)]
pub struct Lnk {
    pub created: u64,
    pub accessed: u64,
    pub modified: u64,
    pub size: u32,
    /// target from the ID list or link info
    pub path: String,
    /// `\\server\share` when the target was on the network, and its drive letter
    pub net: String,
    pub device: String,
    pub drive_type: u32,
    pub label: String,
    pub serial: u32,
    pub name: String,
    pub relative: String,
    pub workdir: String,
    pub args: String,
    /// NetBIOS name of the computer the target was on
    pub machine: String,
    /// bytes this shortcut occupies
    pub len: usize,
}

pub const LNK_MAGIC: [u8; 20] = [0x4c, 0, 0, 0, 1, 0x14, 2, 0, 0, 0, 0, 0, 0xc0, 0, 0, 0, 0, 0, 0, 0x46];

pub fn lnk(d: &[u8]) -> Result<Lnk, String> {
    if !d.starts_with(&LNK_MAGIC) || d.len() < 76 {
        return Err("not a shortcut".into());
    }
    let fl = le32(d, 20);
    let mut l = Lnk { created: le64(d, 28), accessed: le64(d, 36), modified: le64(d, 44), size: le32(d, 52), ..Default::default() };
    let mut p = 76;
    let mut idl = String::new();
    if fl & 1 != 0 {
        let n = le16(d, p) as usize;
        for it in id_list(d.get(p + 2..(p + 2 + n).min(d.len())).unwrap_or(&[])) {
            idl = join_path(&idl, &shell_item(it));
        }
        p += 2 + n;
    }
    if fl & 2 != 0 {
        let n = le32(d, p) as usize;
        let i = d.get(p..p.saturating_add(n)).unwrap_or(&[]);
        let hs = le32(i, 4);
        let f = le32(i, 8);
        let at = |o: usize| i.get(o..).unwrap_or(&[]);
        let suffix = if hs >= 0x24 && le32(i, 32) != 0 { utf16z(at(le32(i, 32) as usize)) } else { ascii_z(at(le32(i, 24) as usize)) };
        if f & 1 != 0 {
            let v = at(le32(i, 12) as usize);
            l.drive_type = le32(v, 4);
            l.serial = le32(v, 8);
            let lo = le32(v, 12) as usize;
            l.label = if lo == 0x14 { utf16z(v.get(le32(v, 16) as usize..).unwrap_or(&[])) } else { ascii_z(v.get(lo..).unwrap_or(&[])) };
            let base = if hs >= 0x24 && le32(i, 28) != 0 { utf16z(at(le32(i, 28) as usize)) } else { ascii_z(at(le32(i, 16) as usize)) };
            l.path = base + &suffix;
        }
        if f & 2 != 0 {
            let c = at(le32(i, 20) as usize);
            let no = le32(c, 8) as usize;
            l.net = if no > 0x14 && le32(c, 20) != 0 { utf16z(c.get(le32(c, 20) as usize..).unwrap_or(&[])) } else { ascii_z(c.get(no..).unwrap_or(&[])) };
            if le32(c, 4) & 1 != 0 {
                l.device = ascii_z(c.get(le32(c, 12) as usize..).unwrap_or(&[]));
            }
            if l.path.is_empty() && !l.net.is_empty() {
                l.path = join_path(&l.net, &suffix);
            }
        }
        p = p.saturating_add(n.max(4));
    }
    if l.path.is_empty() {
        l.path = idl;
    }
    let uni = fl & 0x80 != 0;
    for (bit, k) in [(4u32, 0), (8, 1), (16, 2), (32, 3), (64, 4)] {
        if fl & bit == 0 {
            continue;
        }
        let n = le16(d, p) as usize * if uni { 2 } else { 1 };
        let b = d.get(p + 2..(p + 2).saturating_add(n)).unwrap_or(&[]);
        let s = if uni { utf16(b) } else { b.iter().map(|&c| c as char).collect() };
        p += 2 + n;
        match k {
            0 => l.name = s,
            1 => l.relative = s,
            2 => l.workdir = s,
            3 => l.args = s,
            _ => {}
        }
    }
    while p + 8 <= d.len() {
        let n = le32(d, p) as usize;
        if n < 4 {
            p += 4;
            break;
        }
        if p.saturating_add(n) > d.len() {
            break;
        }
        if le32(d, p + 4) == 0xa000_0003 && n >= 0x20 {
            l.machine = ascii_z(&d[p + 16..p + 32]).trim().to_string();
        }
        p += n;
    }
    l.len = p.min(d.len());
    Ok(l)
}

// ---------------------------------------------------------------- OLE compound file

pub struct Cfb<'a> {
    d: &'a [u8],
    ss: usize,
    mini: usize,
    cutoff: u64,
    fat: Vec<u32>,
    minifat: Vec<u32>,
    ministream: Vec<u8>,
    /// name, first sector, size
    pub entries: Vec<(String, u32, u64)>,
}

impl<'a> Cfb<'a> {
    pub fn open(d: &'a [u8]) -> Result<Cfb<'a>, String> {
        if !d.starts_with(&[0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1]) {
            return Err("not an OLE compound file".into());
        }
        let ss = 1usize << le16(d, 30).min(16);
        let mini = 1usize << le16(d, 32).min(12);
        if ss < 512 || mini < 16 {
            return Err("implausible sector size".into());
        }
        let mut c = Cfb { d, ss, mini, cutoff: le32(d, 56) as u64, fat: Vec::new(), minifat: Vec::new(), ministream: Vec::new(), entries: Vec::new() };
        let mut difat: Vec<u32> = (0..109).map(|i| le32(d, 76 + i * 4)).collect();
        let mut s = le32(d, 68);
        for _ in 0..1000 {
            let Some(b) = c.sector(s) else { break };
            for i in 0..ss / 4 - 1 {
                difat.push(le32(b, i * 4));
            }
            s = le32(b, ss - 4);
        }
        for f in difat {
            if let Some(b) = c.sector(f) {
                let v: Vec<u32> = b.chunks_exact(4).map(|x| u32::from_le_bytes([x[0], x[1], x[2], x[3]])).collect();
                c.fat.extend(v);
            }
        }
        let mf = c.chain(le32(d, 60), u64::MAX);
        c.minifat = mf.chunks_exact(4).map(|x| u32::from_le_bytes([x[0], x[1], x[2], x[3]])).collect();
        let dir = c.chain(le32(d, 48), u64::MAX);
        for e in dir.chunks_exact(128) {
            let n = (le16(e, 64) as usize).min(64);
            match e[66] {
                5 => c.ministream = c.chain(le32(e, 116), le64(e, 120)),
                2 => c.entries.push((utf16z(&e[..n]), le32(e, 116), if ss == 512 { le32(e, 120) as u64 } else { le64(e, 120) })),
                _ => {}
            }
        }
        Ok(c)
    }

    fn sector(&self, n: u32) -> Option<&'a [u8]> {
        if n >= 0xffff_fffa {
            return None;
        }
        let o = (n as usize + 1).checked_mul(self.ss)?;
        self.d.get(o..o + self.ss)
    }

    fn chain(&self, mut s: u32, size: u64) -> Vec<u8> {
        let mut out = Vec::new();
        let mut left = self.d.len() / self.ss + 1;
        while let Some(b) = self.sector(s) {
            out.extend_from_slice(b);
            left -= 1;
            if out.len() as u64 >= size || left == 0 {
                break;
            }
            s = self.fat.get(s as usize).copied().unwrap_or(u32::MAX);
        }
        if (out.len() as u64) > size {
            out.truncate(size as usize);
        }
        out
    }

    pub fn stream(&self, first: u32, size: u64) -> Vec<u8> {
        if size >= self.cutoff {
            return self.chain(first, size);
        }
        let mut out = Vec::new();
        let mut s = first;
        let mut left = self.ministream.len() / self.mini + 1;
        while (out.len() as u64) < size && left > 0 {
            let o = s as usize * self.mini;
            let Some(b) = self.ministream.get(o..(o + self.mini).min(self.ministream.len())) else { break };
            out.extend_from_slice(b);
            left -= 1;
            s = self.minifat.get(s as usize).copied().unwrap_or(u32::MAX);
        }
        out.truncate(size as usize);
        out
    }

    pub fn find(&self, name: &str) -> Option<Vec<u8>> {
        self.entries.iter().find(|e| e.0.eq_ignore_ascii_case(name)).map(|e| self.stream(e.1, e.2))
    }
}

// ---------------------------------------------------------------- jump lists

/// One entry of a jump list.
#[derive(Default, Clone)]
pub struct Jump {
    /// path from the destination list
    pub path: String,
    pub host: String,
    /// last use (FILETIME); 0 when unknown
    pub time: u64,
    pub count: u32,
    pub pinned: bool,
    pub lnk: Option<Lnk>,
}

pub fn auto_dest(d: &[u8]) -> Result<Vec<Jump>, String> {
    let c = Cfb::open(d)?;
    let mut out: Vec<Jump> = Vec::new();
    let mut used = std::collections::HashSet::new();
    if let Some(l) = c.find("DestList") {
        let v = le32(&l, 0);
        let mut p = 32;
        while p + 114 <= l.len() && out.len() < 100_000 {
            let e = &l[p..];
            let num = le32(e, 88);
            let (at, extra) = if v >= 2 { (128, 4) } else { (112, 0) };
            let n = le16(e, at) as usize * 2;
            let Some(path) = e.get(at + 2..at + 2 + n) else { break };
            let stream = format!("{:x}", num);
            let k = c.find(&stream).and_then(|s| lnk(&s).ok());
            used.insert(stream);
            out.push(Jump {
                path: utf16(path),
                host: ascii_z(&e[72..88]).trim().to_string(),
                time: le64(e, 100),
                count: if v >= 2 { le32(e, 116) } else { 0 },
                pinned: le32(e, 108) != u32::MAX,
                lnk: k,
            });
            p += at + 2 + n + extra;
        }
    }
    // shortcuts whose list entry is gone
    for e in &c.entries {
        if !e.0.eq_ignore_ascii_case("DestList") && !used.contains(&e.0.to_ascii_lowercase()) {
            if let Ok(k) = lnk(&c.stream(e.1, e.2)) {
                out.push(Jump { path: k.path.clone(), lnk: Some(k), ..Default::default() });
            }
        }
    }
    Ok(out)
}

pub fn custom_dest(d: &[u8]) -> Vec<Jump> {
    let mut out = Vec::new();
    let mut p = 0;
    while let Some(i) = memchr::memmem::find(&d[p..], &LNK_MAGIC) {
        let at = p + i;
        p = at + 76;
        if let Ok(k) = lnk(&d[at..]) {
            p = p.max(at + k.len);
            out.push(Jump { path: k.path.clone(), lnk: Some(k), ..Default::default() });
        }
        if p >= d.len() {
            break;
        }
    }
    out
}

/// Programs known by the application ID in a jump list's file name.
pub fn app_of(id: &str) -> &'static str {
    match id {
        "1bc392b8e104a00e" => "Remote Desktop Connection (mstsc)",
        "f01b4d95cf55d32a" | "1b4dd67f29cb1962" => "Windows Explorer",
        "5f7b5f1e01b83767" => "Quick access",
        "7e4dca80246863e3" => "Control Panel",
        "290532160612e071" => "WinRAR",
        "9b9cdc69c1c24e2b" => "Notepad",
        "918e0ecb43d17e23" => "Notepad",
        "b74736c2bd8cc8a5" => "WinZip",
        "f5ac5390b9115fdb" => "PuTTY",
        "e6ea77a1d4553872" => "WinSCP",
        _ => "",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn network_item() {
        let mut it = vec![0u8, 0, 0xc3, 1, 0x81];
        it.extend(b"\\\\fs01\\tools\0Microsoft Network\0\0");
        let n = it.len() as u16;
        it[..2].copy_from_slice(&n.to_le_bytes());
        assert_eq!(shell_item(&it), "\\\\fs01\\tools");
        assert_eq!(join_path("Network", "\\\\fs01\\tools"), "\\\\fs01\\tools");
        assert_eq!(join_path("\\\\fs01\\tools", "x"), "\\\\fs01\\tools\\x");
        assert_eq!(join_path("This PC", "C:\\"), "C:");
    }
    #[test]
    fn garbage() {
        let mut x = 88172645463325252u64;
        for i in 0..2000usize {
            let mut b: Vec<u8> = (0..700)
                .map(|_| {
                    x ^= x << 13;
                    x ^= x >> 7;
                    x ^= x << 17;
                    if x & 7 == 0 { (x >> 20) as u8 } else { (x >> 20) as u8 & 0x1f }
                })
                .collect();
            match i % 4 {
                0 => b[..20].copy_from_slice(&LNK_MAGIC),
                1 => b[..8].copy_from_slice(&[0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1]),
                2 => {
                    b[..4].copy_from_slice(&30u32.to_le_bytes());
                    b[4..8].copy_from_slice(b"SCCA");
                }
                _ => {}
            }
            let _ = (lnk(&b), auto_dest(&b), prefetch(&b), custom_dest(&b));
            for it in id_list(&b) {
                shell_item(it);
            }
        }
    }
}
