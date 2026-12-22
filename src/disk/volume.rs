//! Partition tables (MBR with logical drives, GPT with its backup) and recognition
//! of what each volume holds.

use super::*;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fs {
    Ntfs,
    BitLocker,
    Fat,
    ExFat,
    ReFs,
    Ext,
    Xfs,
    Btrfs,
    Lvm,
    Luks,
    Hfs,
    Apfs,
    Iso,
    Swap,
    Ldm,
    StorageSpace,
    Empty,
    Unknown,
}

impl Fs {
    pub fn name(self) -> &'static str {
        match self {
            Fs::Ntfs => "NTFS",
            Fs::BitLocker => "BitLocker-encrypted",
            Fs::Fat => "FAT",
            Fs::ExFat => "exFAT",
            Fs::ReFs => "ReFS",
            Fs::Ext => "ext2/3/4 (Linux)",
            Fs::Xfs => "XFS (Linux)",
            Fs::Btrfs => "Btrfs (Linux)",
            Fs::Lvm => "Linux LVM",
            Fs::Luks => "LUKS-encrypted (Linux)",
            Fs::Hfs => "HFS+ (macOS)",
            Fs::Apfs => "APFS (macOS)",
            Fs::Iso => "ISO 9660",
            Fs::Swap => "Linux swap",
            Fs::Ldm => "Windows dynamic disk",
            Fs::StorageSpace => "Storage Spaces pool",
            Fs::Empty => "empty",
            Fs::Unknown => "not recognised",
        }
    }
}

pub struct Volume {
    /// 1-based position on the disk; 0 = the image is the volume itself
    pub index: u32,
    pub offset: u64,
    pub size: u64,
    pub fs: Fs,
    pub label: String,
    pub src: Src,
}

/// Does the start of a file look like a disk or a volume?
pub fn looks_like_disk(b: &[u8]) -> bool {
    let vbr = fs_of(b);
    if !matches!(vbr, Fs::Unknown | Fs::Empty) {
        return true;
    }
    if b.get(512..520) == Some(b"EFI PART") || b.get(4096..4104) == Some(b"EFI PART") {
        return true;
    }
    b.len() >= 512 && b[510] == 0x55 && b[511] == 0xaa && mbr_entries(b).iter().any(|e| e.0 != 0 && e.1 > 0 && e.2 > 0) && mbr_plausible(b)
}

/// (type, first sector, sectors) of the four MBR slots.
fn mbr_entries(b: &[u8]) -> [(u8, u32, u32); 4] {
    let mut o = [(0, 0, 0); 4];
    for (i, e) in o.iter_mut().enumerate() {
        let p = 446 + i * 16;
        *e = (b.get(p + 4).copied().unwrap_or(0), le32(b, p + 8), le32(b, p + 12));
    }
    o
}

/// The boot flag of every used slot is 0x00 or 0x80 (a FAT boot sector also ends in 55 AA).
fn mbr_plausible(b: &[u8]) -> bool {
    (0..4).all(|i| matches!(b.get(446 + i * 16), Some(0) | Some(0x80)))
}

/// File system by signature. `b` = the first bytes of the volume (ideally 128 KiB).
pub fn fs_of(b: &[u8]) -> Fs {
    let at = |o: usize, s: &[u8]| b.get(o..o + s.len()) == Some(s);
    if at(3, b"NTFS    ") {
        Fs::Ntfs
    } else if at(3, b"-FVE-FS-") || (at(3, b"MSWIN4.1") && has_bitlocker_guid(b)) {
        Fs::BitLocker
    } else if at(3, b"EXFAT   ") {
        Fs::ExFat
    } else if at(3, b"ReFS\0\0\0\0") {
        Fs::ReFs
    } else if at(82, b"FAT32   ") || at(54, b"FAT16   ") || at(54, b"FAT12   ") || at(54, b"FAT     ") {
        Fs::Fat
    } else if at(0x438, &[0x53, 0xef]) {
        Fs::Ext
    } else if at(0, b"XFSB") {
        Fs::Xfs
    } else if at(0x10040, b"_BHRfS_M") {
        Fs::Btrfs
    } else if (0..4).any(|i| at(i * 512, b"LABELONE")) {
        Fs::Lvm
    } else if at(0, b"LUKS\xba\xbe") {
        Fs::Luks
    } else if at(0x400, b"H+") || at(0x400, b"HX") {
        Fs::Hfs
    } else if at(32, b"NXSB") {
        Fs::Apfs
    } else if at(0x8001, b"CD001") {
        Fs::Iso
    } else if at(4086, b"SWAPSPACE2") {
        Fs::Swap
    } else if !b.is_empty() && b.iter().take(8192).all(|&x| x == 0) {
        Fs::Empty
    } else {
        Fs::Unknown
    }
}

/// BitLocker To Go keeps a FAT boot sector; the FVE metadata GUID follows at 424.
fn has_bitlocker_guid(b: &[u8]) -> bool {
    b.get(424..440).map(|g| guid(g) == "{4967D63B-2E29-4AD8-8399-F6A339E3D001}").unwrap_or(false)
}

fn volume(img: &Image, index: u32, offset: u64, size: u64, label: &str) -> Volume {
    let total = img.src.len();
    let size = if size == 0 { total.saturating_sub(offset) } else { size };
    let src: Src = Arc::new(SliceAt { src: img.src.clone(), off: offset, len: size });
    let mut fs = fs_of(&read_vec(&*src, 0, 0x10100));
    if matches!(fs, Fs::Unknown | Fs::Empty) && size > 1 << 20 {
        // NTFS keeps a copy of its boot sector in the volume's last sector
        let tail = read_vec(&*src, size - 512, 512);
        if fs_of(&tail) == Fs::Ntfs {
            fs = Fs::Ntfs;
        }
    }
    if offset + size > total + 512 {
        img.health.lost(format!(
            "the volume at offset {} should end at {} but the image holds only {}: the image is cut off, the missing part reads as zeros",
            offset,
            crate::util::human_bytes(offset + size),
            crate::util::human_bytes(total)
        ));
    }
    Volume { index, offset, size, fs, label: label.to_string(), src }
}

/// Every volume of an image, in disk order.
pub fn volumes(img: &Image) -> Vec<Volume> {
    let s = &*img.src;
    let head = read_vec(s, 0, 0x10100);
    let whole = fs_of(&head);
    // a boot sector at the very start: the image is one volume
    if !matches!(whole, Fs::Unknown | Fs::Empty) && !(whole == Fs::Iso && head[510..512] == [0x55, 0xaa]) {
        return vec![volume(img, 0, 0, 0, "")];
    }
    let mut out = Vec::new();
    let mut sizes: Vec<u64> = vec![512, 4096];
    if img.sector >= 512 {
        sizes.retain(|&x| x != img.sector as u64);
        sizes.insert(0, img.sector as u64);
    }
    for &ss in &sizes {
        if let Some(v) = gpt(img, ss) {
            return v;
        }
    }
    if head.len() >= 512 && head[510..512] == [0x55, 0xaa] {
        for &ss in &sizes {
            out = mbr(img, &head, ss);
            if out.iter().any(|v| !matches!(v.fs, Fs::Unknown | Fs::Empty)) {
                break;
            }
        }
    }
    if !out.iter().any(|v| !matches!(v.fs, Fs::Unknown | Fs::Empty)) {
        let found = scan_for_ntfs(img);
        if !found.is_empty() {
            img.health.note("no usable partition table: the NTFS volume(s) were found by searching the disk for their boot sectors".into());
            return found;
        }
    }
    out
}

fn mbr(img: &Image, head: &[u8], ss: u64) -> Vec<Volume> {
    let s = &*img.src;
    let total = s.len();
    let mut out = Vec::new();
    let mut n = 0;
    for (ty, start, len) in mbr_entries(head) {
        if ty == 0 || len == 0 || start == 0 || start as u64 * ss >= total {
            continue;
        }
        if matches!(ty, 0x05 | 0x0f | 0x85) {
            // logical drives: a chain of small tables
            let base = start as u64;
            let mut at = base;
            for _ in 0..256 {
                let t = read_vec(s, at * ss, 512);
                if t.len() < 512 || t[510..512] != [0x55, 0xaa] {
                    break;
                }
                let e = mbr_entries(&t);
                if e[0].0 != 0 && e[0].2 > 0 && (at + e[0].1 as u64) * ss < total {
                    n += 1;
                    out.push(volume(img, n, (at + e[0].1 as u64) * ss, e[0].2 as u64 * ss, "logical drive"));
                }
                if e[1].1 == 0 || !matches!(e[1].0, 0x05 | 0x0f | 0x85) || base + e[1].1 as u64 <= at {
                    break;
                }
                at = base + e[1].1 as u64;
            }
            continue;
        }
        if ty == 0xee {
            continue; // protective entry of a GPT that could not be read
        }
        n += 1;
        let mut v = volume(img, n, start as u64 * ss, len as u64 * ss, "");
        if ty == 0x42 && v.fs == Fs::Unknown {
            v.fs = Fs::Ldm;
        }
        out.push(v);
    }
    out
}

fn gpt(img: &Image, ss: u64) -> Option<Vec<Volume>> {
    let s = &*img.src;
    let total = s.len();
    let mut hdr = read_vec(s, ss, 512);
    let mut backup = false;
    if !hdr.starts_with(b"EFI PART") {
        hdr = read_vec(s, (total / ss).saturating_sub(1) * ss, 512);
        backup = true;
        if !hdr.starts_with(b"EFI PART") {
            return None;
        }
    }
    let (at, n, es) = (le64(&hdr, 72), le32(&hdr, 80).min(1024) as usize, le32(&hdr, 84) as usize);
    if !(128..=4096).contains(&es) {
        return None;
    }
    let mut tab = read_vec(s, at.saturating_mul(ss), n * es);
    if !backup && tab.iter().all(|&b| b == 0) {
        // the entries were wiped: use the backup header's copy
        let h2 = read_vec(s, (total / ss).saturating_sub(1) * ss, 512);
        if h2.starts_with(b"EFI PART") {
            tab = read_vec(s, le64(&h2, 72).saturating_mul(ss), n * es);
            backup = true;
        }
    }
    if backup {
        img.health.note("the primary GPT partition table is damaged; its backup at the end of the disk was used".into());
    }
    let mut out = Vec::new();
    for (i, e) in tab.chunks_exact(es).enumerate() {
        let (first, last) = (le64(e, 32), le64(e, 40));
        if e[..16].iter().all(|&b| b == 0) || last < first || first.saturating_mul(ss) >= total {
            continue;
        }
        let ty = guid(&e[..16]);
        if ty == "{E3C9E316-0B5C-4DB8-817D-F92DF00215AE}" {
            continue; // Microsoft reserved partition
        }
        let mut v = volume(img, i as u32 + 1, first * ss, (last - first + 1).saturating_mul(ss), &utf16z(&e[56..128]));
        match ty.as_str() {
            "{5808C8AA-7E8F-42E0-85D2-E1E90434CFB3}" | "{AF9B60A0-1431-4F62-BC68-3311714A69AD}" => v.fs = Fs::Ldm,
            "{E75CAF8F-F680-4CEE-AFA3-B001E56EFC2D}" => v.fs = Fs::StorageSpace,
            _ => {}
        }
        out.push(v);
    }
    Some(out)
}

/// Last resort when no partition table is usable: search for NTFS boot sectors.
fn scan_for_ntfs(img: &Image) -> Vec<Volume> {
    let s = &*img.src;
    let total = s.len();
    let mut out: Vec<Volume> = Vec::new();
    let mut try_at = |off: u64, b: &[u8]| -> Option<u64> {
        if b.len() < 512 || &b[3..11] != b"NTFS    " || b[510..512] != [0x55, 0xaa] {
            return None;
        }
        let bps = le16(b, 11) as u64;
        let len = le64(b, 40).checked_mul(bps)?;
        if !(256..=4096).contains(&bps) || len == 0 || len > total * 2 {
            return None;
        }
        // the copy at the end of a volume is the same sector: skip it
        if out.iter().any(|v| off > v.offset && off <= v.offset + v.size) {
            return None;
        }
        let v = volume(img, out.len() as u32 + 1, off, (len + bps).min(total - off), "found by search");
        let end = off + v.size;
        out.push(v);
        Some(end)
    };
    // every sector of the first 512 MiB, then every MiB boundary up to 64 GiB
    let mut off = 0u64;
    let dense = total.min(512 << 20);
    while off < dense {
        let b = read_vec(s, off, 4 << 20);
        for i in (0..b.len()).step_by(512) {
            if b.len() >= i + 512 && b[i + 3] == b'N' {
                try_at(off + i as u64, &b[i..i + 512]);
            }
        }
        off += 4 << 20;
    }
    let mut at = dense;
    while at < total.min(64 << 30) {
        let b = read_vec(s, at, 512);
        at = try_at(at, &b).map(|e| e.div_ceil(1 << 20) << 20).unwrap_or(at + (1 << 20));
    }
    out
}
