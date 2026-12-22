//! Virtual machine disks: VHD, VHDX, VMDK, QCOW2 and VDI, including differencing
//! disks and snapshots whose parent file sits next to them.
//!
//! All of them map fixed-size blocks of the disk to places in one or more files;
//! what differs is where the map lives. Format references: Microsoft [MS-VHDX] and
//! the VHD specification, VMware "Virtual Disk Format 5.0", QEMU docs/interop/qcow2,
//! and the libyal format documents.

use super::*;

const MAX_PARENTS: u32 = 32;

pub fn open(p: &Path, kind: Kind, health: Arc<Health>, depth: u32) -> Result<Image, String> {
    if depth > MAX_PARENTS {
        return Err("the chain of parent disks is too long or loops".into());
    }
    match kind {
        Kind::Vhd => vhd(p, health, depth),
        Kind::Vhdx => vhdx(p, health, depth),
        Kind::Vmdk => vmdk(p, health, depth),
        Kind::Qcow => qcow(p, health, depth),
        Kind::Vdi => vdi(p, health, depth),
        _ => Err("not a virtual disk".into()),
    }
}

fn image(kind: Kind, src: Src, health: Arc<Health>, files: Vec<PathBuf>, facts: Vec<(String, String)>) -> Image {
    Image { kind, src, health, sector: 0, files, stored: 0, facts, md5: None, sha1: None }
}

/// Where a block of the virtual disk is.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Loc {
    Zero,
    /// not in this file: ask the parent (zeros without one)
    Parent,
    /// file offset
    At(u64),
    /// compressed: file offset, stored length
    Packed(u64, u32),
}

/// Zero-based block map over one file, with an optional parent disk.
struct Mapped {
    f: Src,
    name: String,
    size: u64,
    block: u64,
    map: Box<dyn Fn(u64) -> Loc + Send + Sync>,
    /// VHD/VHDX differencing disks: per-sector presence in a block (disk block) -> bitmap
    bitmap: Option<Box<dyn Fn(u64) -> Option<Vec<u8>> + Send + Sync>>,
    msb_first: bool,
    parent: Option<Src>,
    unpack: Option<fn(&[u8], usize) -> Option<Vec<u8>>>,
    cache: BlockCache,
    health: Arc<Health>,
}

impl Mapped {
    fn from_parent(&self, at: u64, out: &mut [u8]) {
        out.fill(0);
        if let Some(p) = &self.parent {
            p.read_at(at, out);
        }
    }
}

impl ReadAt for Mapped {
    fn len(&self) -> u64 {
        self.size
    }
    fn read_at(&self, off: u64, buf: &mut [u8]) -> usize {
        let n = clamp(off, buf.len(), self.size);
        let mut done = 0;
        while done < n {
            let at = off + done as u64;
            let b = at / self.block;
            let within = at % self.block;
            let take = ((self.block - within) as usize).min(n - done);
            let out = &mut buf[done..done + take];
            match (self.map)(b) {
                Loc::Zero => out.fill(0),
                Loc::Parent => self.from_parent(at, out),
                Loc::At(o) => {
                    let mut handled = false;
                    if let (Some(bm), Some(_)) = (&self.bitmap, &self.parent) {
                        if let Some(bits) = bm(b) {
                            handled = true;
                            // sector by sector: this disk or its parent
                            let mut p = 0usize;
                            while p < take {
                                let pos = within + p as u64;
                                let s = (pos / 512) as usize;
                                let step = ((512 - pos % 512) as usize).min(take - p);
                                let byte = bits.get(s / 8).copied().unwrap_or(0);
                                let bit = if self.msb_first { byte >> (7 - s % 8) & 1 } else { byte >> (s % 8) & 1 };
                                let part = &mut out[p..p + step];
                                if bit == 1 {
                                    fill(&*self.f, o + pos, part, &self.name, &self.health);
                                } else {
                                    self.from_parent(at + p as u64, part);
                                }
                                p += step;
                            }
                        }
                    }
                    if !handled {
                        fill(&*self.f, o + within, out, &self.name, &self.health);
                    }
                }
                Loc::Packed(o, len) => {
                    let d = self.cache.get(b, || {
                        let raw = read_vec(&*self.f, o, len as usize);
                        match self.unpack.and_then(|u| u(&raw, self.block as usize)) {
                            Some(mut v) => {
                                v.resize(self.block as usize, 0);
                                (v, 0)
                            }
                            None => {
                                self.health.bad(self.block, || format!("{}: compressed block at disk offset {} is damaged; treated as zeros", self.name, b * self.block));
                                (vec![0; self.block as usize], self.block as u32)
                            }
                        }
                    });
                    out.copy_from_slice(&d[within as usize..within as usize + take]);
                }
            }
            done += take;
        }
        n
    }
}

/// Read from the container file; a part beyond its end (cut-off copy) reads as zeros.
fn fill(f: &dyn ReadAt, off: u64, out: &mut [u8], name: &str, health: &Health) {
    let got = f.read_at(off, out);
    if got < out.len() {
        let miss = (out.len() - got) as u64;
        out[got..].fill(0);
        damage_add(miss);
        health.bad(miss, || format!("{}: the file ends before the block at offset {} (cut-off copy); missing data is treated as zeros", name, off));
    }
}

fn file(p: &Path, health: &Arc<Health>) -> Result<(Src, String), String> {
    let f = FileAt::open(p, health.clone())?;
    Ok((Arc::new(f), p.file_name().map(|s| s.to_string_lossy().to_string()).unwrap_or_default()))
}

/// A parent disk named by a differencing disk: next to it, by file name.
fn open_parent(child: &Path, names: &[String], health: &Arc<Health>, depth: u32, files: &mut Vec<PathBuf>) -> Result<Src, String> {
    let dir = child.parent().unwrap_or(Path::new("."));
    for n in names {
        let base = n.rsplit(['\\', '/']).next().unwrap_or(n).trim();
        if base.is_empty() {
            continue;
        }
        let mut cands = vec![dir.join(base)];
        let full = PathBuf::from(n);
        if full.is_absolute() {
            cands.push(full);
        } else {
            cands.push(dir.join(n));
        }
        for c in cands {
            if c.is_file() && c != child {
                if let Some(Ok(k)) = sniff(&c) {
                    let im = if k == Kind::Raw { open_raw(&c, health.clone())? } else { open(&c, k, health.clone(), depth + 1)? };
                    files.extend(im.files);
                    return Ok(im.src);
                }
            }
        }
    }
    Err(format!(
        "this is a differencing disk or snapshot and its parent disk ({}) was not found next to it; copy the whole chain into one folder",
        names.iter().map(|n| n.rsplit(['\\', '/']).next().unwrap_or(n)).find(|n| !n.is_empty()).unwrap_or("name not recorded")
    ))
}

// ---------------------------------------------------------------- VHD

fn vhd(p: &Path, health: Arc<Health>, depth: u32) -> Result<Image, String> {
    let (f, name) = file(p, &health)?;
    let mut foot = read_vec(&*f, f.len().saturating_sub(512), 512);
    if !foot.starts_with(b"conectix") {
        foot = read_vec(&*f, 0, 512); // copy at the start of dynamic disks
        health.note(format!("{}: the footer at the end is missing (cut-off copy); its copy at the start was used", name));
    }
    if !foot.starts_with(b"conectix") {
        return Err("VHD footer not found".into());
    }
    let size = be64(&foot, 48);
    let ty = be32(&foot, 60);
    let mut files = vec![p.to_path_buf()];
    if ty == 2 {
        let src: Src = Arc::new(SliceAt { len: size.min(f.len().saturating_sub(512)), src: f, off: 0 });
        return Ok(image(Kind::Vhd, src, health, files, vec![("Disk type".into(), "fixed VHD".into())]));
    }
    if ty != 3 && ty != 4 {
        return Err(format!("unknown VHD disk type {}", ty));
    }
    let h = read_vec(&*f, be64(&foot, 16), 1024);
    if !h.starts_with(b"cxsparse") {
        return Err("VHD dynamic disk header not found".into());
    }
    let (toff, entries, block) = (be64(&h, 16), be32(&h, 28) as usize, be32(&h, 32) as u64);
    if block < 512 || !block.is_power_of_two() || entries > 1 << 26 {
        return Err("implausible VHD block size".into());
    }
    let bat: Vec<u32> = read_vec(&*f, toff, entries * 4).chunks_exact(4).map(|c| u32::from_be_bytes([c[0], c[1], c[2], c[3]])).collect();
    let bm_bytes = (block / 512).div_ceil(8);
    let bm_size = bm_bytes.div_ceil(512) * 512;
    let mut parent = None;
    if ty == 4 {
        let be16s = |b: &[u8]| -> String {
            let u: Vec<u16> = b.chunks_exact(2).map(|c| u16::from_be_bytes([c[0], c[1]])).take_while(|&c| c != 0).collect();
            String::from_utf16_lossy(&u)
        };
        let mut names = vec![be16s(&h[64..576])];
        for i in 0..8 {
            let l = &h[576 + i * 24..600 + i * 24];
            if &l[..4] == b"W2ku" || &l[..4] == b"W2ru" {
                names.push(utf16z(&read_vec(&*f, be64(l, 16), be32(l, 8).min(4096) as usize)));
            }
        }
        parent = Some(open_parent(p, &names, &health, depth, &mut files)?);
    }
    let bat = Arc::new(bat);
    let (b2, f2) = (bat.clone(), f.clone());
    let diff = parent.is_some();
    let m = Mapped {
        name,
        size,
        block,
        map: Box::new(move |b| match bat.get(b as usize) {
            Some(&s) if s != u32::MAX => Loc::At(s as u64 * 512 + bm_size),
            _ => Loc::Parent,
        }),
        bitmap: diff.then(|| {
            Box::new(move |b: u64| match b2.get(b as usize) {
                Some(&s) if s != u32::MAX => Some(read_vec(&*f2, s as u64 * 512, bm_bytes as usize)),
                _ => None,
            }) as Box<dyn Fn(u64) -> Option<Vec<u8>> + Send + Sync>
        }),
        msb_first: true,
        parent,
        unpack: None,
        cache: BlockCache::new(1, 1),
        health: health.clone(),
        f,
    };
    Ok(image(Kind::Vhd, Arc::new(m), health, files, vec![("Disk type".into(), if diff { "differencing VHD".into() } else { "dynamic VHD".into() })]))
}

// ---------------------------------------------------------------- VHDX

const G_BAT: &str = "{2DC27766-F623-4200-9D64-115E9BFD4A08}";
const G_META: &str = "{8B7CA206-4790-4B9A-B8FE-575F050F886E}";
const G_FILE: &str = "{CAA16737-FA36-4D43-B3B6-33F0AA44E76B}";
const G_SIZE: &str = "{2FA54224-CD1B-4876-B211-5DBED83BF4B8}";
const G_SECT: &str = "{8141BF1D-A96F-4709-BA47-F233A8FAAB5F}";
const G_PARENT: &str = "{A8D35F2D-B30B-454D-ABF7-D3D84834AB0C}";

fn vhdx(p: &Path, health: Arc<Health>, depth: u32) -> Result<Image, String> {
    let (f, name) = file(p, &health)?;
    // the current header is the valid one with the higher sequence number
    let hs: Vec<Vec<u8>> = [0x10000u64, 0x20000].iter().map(|&o| read_vec(&*f, o, 4096)).filter(|h| h.starts_with(b"head")).collect();
    let Some(h) = hs.iter().max_by_key(|h| le64(h, 8)) else { return Err("VHDX header not found".into()) };
    let mut f = f;
    if h[48..64].iter().any(|&b| b != 0) {
        match vhdx_replay(&f, h) {
            Some((overlay, n)) => {
                health.note(format!("{}: the virtual disk was not closed cleanly; {} pending block(s) of its log were applied in memory", name, n));
                f = Arc::new(overlay);
            }
            None => health.note(format!("{}: the virtual disk was not closed cleanly and its log could not be applied; the most recent changes may be missing", name)),
        }
    }
    let (mut bat_at, mut meta_at) = ((0u64, 0u32), (0u64, 0u32));
    for ro in [0x30000u64, 0x40000] {
        let r = read_vec(&*f, ro, 65536);
        if !r.starts_with(b"regi") {
            continue;
        }
        for i in 0..(le32(&r, 8) as usize).min(2047) {
            let e = 16 + i * 32;
            let g = guid(r.get(e..e + 16).unwrap_or(&[]));
            let v = (le64(&r, e + 16), le32(&r, e + 24));
            match g.as_str() {
                G_BAT => bat_at = v,
                G_META => meta_at = v,
                _ => {}
            }
        }
        if bat_at.0 != 0 && meta_at.0 != 0 {
            break;
        }
    }
    if bat_at.0 == 0 || meta_at.0 == 0 {
        return Err("VHDX region table not found".into());
    }
    let m = read_vec(&*f, meta_at.0, 65536);
    if !m.starts_with(b"metadata") {
        return Err("VHDX metadata not found".into());
    }
    let (mut block, mut size, mut ss, mut has_parent, mut names) = (0u64, 0u64, 512u64, false, Vec::new());
    for i in 0..(le16(&m, 10) as usize).min(2047) {
        let e = 32 + i * 32;
        let d = read_vec(&*f, meta_at.0 + le32(&m, e + 16) as u64, (le32(&m, e + 20) as usize).min(1 << 20));
        match guid(m.get(e..e + 16).unwrap_or(&[])).as_str() {
            G_FILE => {
                block = le32(&d, 0) as u64;
                has_parent = le32(&d, 4) & 2 != 0;
            }
            G_SIZE => size = le64(&d, 0),
            G_SECT => ss = le32(&d, 0) as u64,
            G_PARENT => {
                for k in 0..(le16(&d, 18) as usize).min(64) {
                    let q = 20 + k * 12;
                    let s = |o: usize, l: usize| utf16(d.get(o..o + l).unwrap_or(&[]));
                    let key = s(le32(&d, q) as usize, le16(&d, q + 8) as usize);
                    if key.contains("path") {
                        names.push(s(le32(&d, q + 4) as usize, le16(&d, q + 10) as usize));
                    }
                }
            }
            _ => {}
        }
    }
    if !(1 << 20..=256 << 20).contains(&block) || !block.is_power_of_two() || (ss != 512 && ss != 4096) || size == 0 {
        return Err("implausible VHDX metadata".into());
    }
    let ratio = (1u64 << 23) * ss / block;
    let bat: Arc<Vec<u64>> = Arc::new(read_vec(&*f, bat_at.0, bat_at.1 as usize).chunks_exact(8).map(|c| u64::from_le_bytes(c.try_into().unwrap())).collect());
    let mut files = vec![p.to_path_buf()];
    let parent = if has_parent { Some(open_parent(p, &names, &health, depth, &mut files)?) } else { None };
    let (b2, f2) = (bat.clone(), f.clone());
    let entry = move |b: u64| -> u64 { bat.get((b + b / ratio) as usize).copied().unwrap_or(0) };
    let ent2 = move |i: u64| -> u64 { b2.get(i as usize).copied().unwrap_or(0) };
    let per_chunk = 1u64 << 23; // sectors described by one 1 MiB sector bitmap block
    let map = Box::new(move |b: u64| {
        let e = entry(b);
        match e & 7 {
            6 | 7 => Loc::At(e & !0xf_ffff),
            1..=3 => Loc::Zero,
            _ => Loc::Parent,
        }
    });
    let mapped = Mapped {
        name,
        size,
        block,
        map,
        bitmap: has_parent.then(|| {
            Box::new(move |b: u64| {
                if ent2(b + b / ratio) & 7 != 7 {
                    return None; // fully present
                }
                let bm = ent2(b / ratio * (ratio + 1) + ratio);
                if bm & 7 != 6 {
                    return None;
                }
                // one bit per logical sector, starting at this block's share of the bitmap
                let first = (b % ratio) * (block / ss) % per_chunk;
                let raw = read_vec(&*f2, (bm & !0xf_ffff) + first / 8, (block / ss / 8) as usize);
                if ss == 512 {
                    return Some(raw);
                }
                let mut wide = Vec::with_capacity(raw.len() * 8);
                for x in raw {
                    for k in 0..8 {
                        wide.push(if x >> k & 1 == 1 { 0xff } else { 0 });
                    }
                }
                Some(wide)
            }) as Box<dyn Fn(u64) -> Option<Vec<u8>> + Send + Sync>
        }),
        msb_first: false,
        parent,
        unpack: None,
        cache: BlockCache::new(1, 1),
        health: health.clone(),
        f,
    };
    let mut im = image(Kind::Vhdx, Arc::new(mapped), health, files, vec![("Disk type".into(), if has_parent { "differencing VHDX".into() } else { "VHDX".into() })]);
    im.sector = ss as u32;
    Ok(im)
}

/// The file with 4 KiB blocks from the VHDX log laid over it.
struct Overlay {
    f: Src,
    blocks: std::collections::HashMap<u64, Vec<u8>>,
}

impl ReadAt for Overlay {
    fn len(&self) -> u64 {
        self.f.len()
    }
    fn read_at(&self, off: u64, buf: &mut [u8]) -> usize {
        let n = self.f.read_at(off, buf);
        if n == 0 {
            return 0;
        }
        for b in off / 4096..=(off + n as u64 - 1) / 4096 {
            if let Some(d) = self.blocks.get(&(b * 4096)) {
                let s = (b * 4096).max(off);
                let e = (b * 4096 + 4096).min(off + n as u64);
                buf[(s - off) as usize..(e - off) as usize].copy_from_slice(&d[(s - b * 4096) as usize..(e - b * 4096) as usize]);
            }
        }
        n
    }
}

fn crc32c(d: &[u8]) -> u32 {
    static T: std::sync::OnceLock<[u32; 256]> = std::sync::OnceLock::new();
    let t = T.get_or_init(|| {
        let mut t = [0u32; 256];
        for (i, e) in t.iter_mut().enumerate() {
            let mut c = i as u32;
            for _ in 0..8 {
                c = if c & 1 == 1 { c >> 1 ^ 0x82f6_3b78 } else { c >> 1 };
            }
            *e = c;
        }
        t
    });
    !d.iter().fold(!0u32, |c, &b| t[((c ^ b as u32) & 0xff) as usize] ^ (c >> 8))
}

/// Apply the newest complete sequence of log entries ([MS-VHDX] 2.3).
fn vhdx_replay(f: &Src, h: &[u8]) -> Option<(Overlay, usize)> {
    let guid = &h[48..64];
    let (llen, loff) = (le32(h, 68) as u64, le64(h, 72));
    if llen == 0 || llen > 1 << 30 || loff == 0 {
        return None;
    }
    let log = read_vec(&**f, loff, llen as usize);
    let n = log.len();
    let ring = |o: usize, l: usize| -> Vec<u8> { (0..l).map(|i| log[(o + i) % n]).collect() };
    // every valid entry: position, sequence number, length, tail
    let mut ents: Vec<(usize, u64, usize, usize)> = Vec::new();
    let mut o = 0;
    while o + 4096 <= n {
        if &log[o..o + 4] == b"loge" && &log[o + 32..o + 48] == guid {
            let len = le32(&log, o + 8) as usize;
            if len >= 4096 && len <= n && len % 4096 == 0 {
                let mut e = ring(o, len);
                let sum = le32(&e, 4);
                e[4..8].fill(0);
                if crc32c(&e) == sum {
                    ents.push((o, le64(&e, 16), len, le32(&e, 12) as usize));
                }
            }
        }
        o += 4096;
    }
    let last = *ents.iter().max_by_key(|e| e.1)?;
    // entries from the tail of the newest one up to it
    let mut at = last.3 % n;
    let mut blocks = std::collections::HashMap::new();
    let mut count = 0;
    for _ in 0..=ents.len() {
        let e = ents.iter().find(|e| e.0 == at)?;
        let b = ring(e.0, e.2);
        let nd = le32(&b, 24) as usize;
        let mut data = (64 + nd * 32).div_ceil(4096) * 4096;
        for i in 0..nd {
            let d = b.get(64 + i * 32..96 + i * 32)?;
            match &d[..4] {
                b"zero" => {
                    let (len, off) = (le64(d, 8), le64(d, 16));
                    for k in 0..(len / 4096).min(1 << 20) {
                        blocks.insert(off + k * 4096, vec![0u8; 4096]);
                    }
                    count += 1;
                }
                b"desc" => {
                    let s = b.get(data..data + 4096)?;
                    if &s[..4] != b"data" {
                        return None;
                    }
                    let mut v = Vec::with_capacity(4096);
                    v.extend_from_slice(&d[8..16]);
                    v.extend_from_slice(&s[8..4092]);
                    v.extend_from_slice(&d[4..8]);
                    blocks.insert(le64(d, 16), v);
                    data += 4096;
                    count += 1;
                }
                _ => return None,
            }
        }
        if e.0 == last.0 {
            return Some((Overlay { f: f.clone(), blocks }, count));
        }
        at = (e.0 + e.2) % n;
    }
    None
}

// ---------------------------------------------------------------- VMDK

/// `name-s003.vmdk`, `name-flat.vmdk`, `name-delta.vmdk`: data of the descriptor next to it.
pub fn is_vmdk_extent(p: &Path) -> bool {
    let stem = p.file_stem().map(|s| s.to_string_lossy().to_ascii_lowercase()).unwrap_or_default();
    let Some((base, tail)) = stem.rsplit_once('-') else { return false };
    let ext = tail == "flat" || tail == "delta" || tail == "sesparse" || (tail.len() == 4 && (tail.starts_with('s') || tail.starts_with('f')) && tail[1..].bytes().all(|c| c.is_ascii_digit()));
    ext && p.with_file_name(format!("{}.vmdk", base)).is_file()
}

fn vmdk(p: &Path, health: Arc<Health>, depth: u32) -> Result<Image, String> {
    let (f, name) = file(p, &health)?;
    let head = read_vec(&*f, 0, 65536);
    let mut files = vec![p.to_path_buf()];
    if head.starts_with(b"COWD") {
        let (src, _) = cowd(f, name, None, &health)?;
        return Ok(image(Kind::Vmdk, src, health, files, vec![]));
    }
    let desc = if head.starts_with(b"KDMV") {
        let (o, n) = (le64(&head, 28), le64(&head, 36));
        if o > 0 && n > 0 {
            String::from_utf8_lossy(&read_vec(&*f, o * 512, (n * 512).min(1 << 20) as usize)).trim_matches('\0').to_string()
        } else {
            String::new()
        }
    } else {
        String::from_utf8_lossy(&read_vec(&*f, 0, 1 << 20)).trim_matches('\0').to_string()
    };
    let kv = |k: &str| -> String {
        desc.lines()
            .filter_map(|l| l.split_once('='))
            .find(|(a, _)| a.trim().eq_ignore_ascii_case(k))
            .map(|(_, v)| v.trim().trim_matches('"').to_string())
            .unwrap_or_default()
    };
    let ctype = kv("createType");
    let pcid = kv("parentCID").to_ascii_lowercase();
    let mut parent = None;
    if !pcid.is_empty() && pcid != "ffffffff" {
        parent = Some(open_parent(p, &[kv("parentFileNameHint")], &health, depth, &mut files)?);
    }
    let mut facts = vec![("Disk type".into(), format!("VMDK {}", if ctype.is_empty() { "sparse".to_string() } else { ctype.clone() }))];
    if parent.is_some() {
        facts.push(("Snapshot of".into(), kv("parentFileNameHint")));
    }
    // extent lines: RW 4192256 SPARSE "disk-s001.vmdk" [offset]
    let mut parts: Vec<(u64, Option<Src>)> = Vec::new();
    let mut start = 0u64;
    let mut missing = Vec::new();
    for l in desc.lines() {
        let l = l.trim();
        let mut w = l.split_whitespace();
        let (Some(acc), Some(n), Some(ty)) = (w.next(), w.next(), w.next()) else { continue };
        if !["RW", "RDONLY", "NOACCESS"].contains(&acc) {
            continue;
        }
        let Ok(sectors) = n.parse::<u64>() else { continue };
        let len = sectors.saturating_mul(512);
        let fname = l.split('"').nth(1).unwrap_or("").to_string();
        let off: u64 = l.rsplit('"').next().and_then(|r| r.split_whitespace().next()).and_then(|x| x.parse().ok()).unwrap_or(0);
        let par: Option<Src> = parent.as_ref().map(|ps| Arc::new(SliceAt { src: ps.clone(), off: start, len }) as Src);
        start += len;
        if ty == "ZERO" {
            parts.push((len, Some(par.unwrap_or_else(|| Arc::new(ZeroAt(len)) as Src))));
            continue;
        }
        if ty == "SESPARSE" {
            return Err("this is an ESXi SE-sparse snapshot, which is not supported; consolidate the snapshots (or clone the disk) and use the result".into());
        }
        let same = head.starts_with(b"KDMV") && (fname.is_empty() || p.file_name().map(|x| x.to_string_lossy().eq_ignore_ascii_case(&fname)).unwrap_or(false) || !p.with_file_name(&fname).is_file());
        let ep = if same { p.to_path_buf() } else { p.with_file_name(fname.rsplit(['\\', '/']).next().unwrap_or(&fname)) };
        if !ep.is_file() {
            missing.push(fname);
            parts.push((len, None));
            continue;
        }
        let (ef, en) = if same { (f.clone(), name.clone()) } else { file(&ep, &health)? };
        if !same {
            files.push(ep.clone());
        }
        let src: Src = match ty {
            "FLAT" | "VMFS" | "VMFSRDM" | "VMFSRAW" => Arc::new(SliceAt { src: ef, off: off * 512, len }),
            "SPARSE" => sparse(ef, en, par, &health)?,
            "VMFSSPARSE" => cowd(ef, en, par, &health)?.0,
            other => return Err(format!("unsupported VMDK extent type {}", other)),
        };
        parts.push((len, Some(src)));
    }
    if !missing.is_empty() {
        if parts.iter().all(|x| x.1.is_none()) {
            return Err(format!("the data file(s) of this virtual disk were not found next to it: {}", missing.join(", ")));
        }
        health.lost(format!("data file(s) {} of the virtual disk are missing: the disk areas they hold read as zeros", missing.join(", ")));
    }
    let src: Src = match parts.len() {
        0 if head.starts_with(b"KDMV") => sparse(f, name, parent, &health)?,
        0 => return Err("the VMDK descriptor lists no data files".into()),
        1 if parts[0].1.is_some() => parts.pop().unwrap().1.unwrap(),
        _ => Arc::new(ConcatAt::new(parts)),
    };
    Ok(image(Kind::Vmdk, src, health, files, facts))
}

struct ZeroAt(u64);
impl ReadAt for ZeroAt {
    fn len(&self) -> u64 {
        self.0
    }
    fn read_at(&self, off: u64, buf: &mut [u8]) -> usize {
        let n = clamp(off, buf.len(), self.0);
        buf[..n].fill(0);
        n
    }
}

fn unzlib(d: &[u8], max: usize) -> Option<Vec<u8>> {
    miniz_oxide::inflate::decompress_to_vec_zlib_with_limit(d, max).ok()
}

/// Lazily loaded second-level tables of a two-level block map.
struct Tables {
    f: Src,
    cache: BlockCache,
    entries: usize,
}

impl Tables {
    fn get(&self, off: u64, i: usize, width: usize, big: bool) -> u64 {
        let t = self.cache.get(off, || (read_vec(&*self.f, off, self.entries * width), 0));
        match (width, big) {
            (4, false) => le32(&t, i * 4) as u64,
            (4, true) => be32(&t, i * 4) as u64,
            (8, true) => be64(&t, i * 8),
            _ => le64(&t, i * 8),
        }
    }
}

/// Hosted sparse extent (also stream-optimized, with compressed grains).
fn sparse(f: Src, name: String, parent: Option<Src>, health: &Arc<Health>) -> Result<Src, String> {
    let mut h = read_vec(&*f, 0, 512);
    if !h.starts_with(b"KDMV") {
        return Err(format!("{}: sparse extent header not found", name));
    }
    if le64(&h, 56) == u64::MAX {
        // the grain directory of a stream-optimized disk is given by the footer
        let foot = read_vec(&*f, f.len().saturating_sub(1024), 512);
        if foot.starts_with(b"KDMV") {
            h = foot;
        } else {
            return Err(format!("{}: the footer of this stream-optimized disk is missing (cut-off copy)", name));
        }
    }
    let (cap, grain, per_gt) = (le64(&h, 12), le64(&h, 20), le32(&h, 44) as u64);
    let flags = le32(&h, 8);
    let (rgd, gd) = (le64(&h, 48), le64(&h, 56));
    if grain == 0 || grain > 1 << 20 || per_gt == 0 || per_gt > 1 << 20 || cap > 1 << 40 {
        return Err(format!("{}: implausible sparse extent header", name));
    }
    let ngt = cap.div_ceil(grain * per_gt) as usize;
    let read_gd = |at: u64| -> Vec<u32> { read_vec(&*f, at * 512, ngt * 4).chunks_exact(4).map(|c| u32::from_le_bytes([c[0], c[1], c[2], c[3]])).collect() };
    let flen = f.len() / 512;
    let valid = |g: &Vec<u32>| g.len() == ngt && g.iter().all(|&x| (x as u64) < flen.max(1));
    let mut g = read_gd(gd);
    if !valid(&g) && flags & 2 != 0 {
        let r = read_gd(rgd);
        if valid(&r) {
            health.note(format!("{}: damaged grain directory; its redundant copy was used", name));
            g = r;
        }
    }
    let packed = le16(&h, 77) == 1;
    let zeroed = flags & 4 != 0;
    let t = Tables { f: f.clone(), cache: BlockCache::new(16 << 20, per_gt as usize * 4), entries: per_gt as usize };
    let f2 = f.clone();
    Ok(Arc::new(Mapped {
        f,
        name,
        size: cap * 512,
        block: grain * 512,
        map: Box::new(move |b| {
            let gt = g.get((b / per_gt) as usize).copied().unwrap_or(0);
            if gt == 0 {
                return Loc::Parent;
            }
            match t.get(gt as u64 * 512, (b % per_gt) as usize, 4, false) {
                0 => Loc::Parent,
                1 if zeroed => Loc::Zero,
                s if packed => {
                    let mh = read_vec(&*f2, s * 512, 12);
                    Loc::Packed(s * 512 + 12, le32(&mh, 8).min(1 << 26))
                }
                s => Loc::At(s * 512),
            }
        }),
        bitmap: None,
        msb_first: false,
        parent,
        unpack: Some(unzlib),
        cache: BlockCache::new(64 << 20, grain as usize * 512),
        health: health.clone(),
    }))
}

/// ESX "vmfsSparse" snapshot extent.
fn cowd(f: Src, name: String, parent: Option<Src>, health: &Arc<Health>) -> Result<(Src, u64), String> {
    let h = read_vec(&*f, 0, 2048);
    if !h.starts_with(b"COWD") {
        return Err(format!("{}: snapshot extent header not found", name));
    }
    let (cap, grain, gd, ngd) = (le32(&h, 12) as u64, le32(&h, 16) as u64, le32(&h, 20) as u64, le32(&h, 24) as usize);
    if grain == 0 || grain > 1 << 20 || ngd > 1 << 22 {
        return Err(format!("{}: implausible snapshot extent header", name));
    }
    let g: Vec<u32> = read_vec(&*f, gd * 512, ngd * 4).chunks_exact(4).map(|c| u32::from_le_bytes([c[0], c[1], c[2], c[3]])).collect();
    let t = Tables { f: f.clone(), cache: BlockCache::new(16 << 20, 16384), entries: 4096 };
    let m = Mapped {
        f,
        name,
        size: cap * 512,
        block: grain * 512,
        map: Box::new(move |b| match g.get((b / 4096) as usize).copied().unwrap_or(0) {
            0 => Loc::Parent,
            gt => match t.get(gt as u64 * 512, (b % 4096) as usize, 4, false) {
                0 => Loc::Parent,
                1 => Loc::Zero,
                s => Loc::At(s * 512),
            },
        }),
        bitmap: None,
        msb_first: false,
        parent,
        unpack: None,
        cache: BlockCache::new(1, 1),
        health: health.clone(),
    };
    Ok((Arc::new(m), cap * 512))
}

// ---------------------------------------------------------------- QCOW2

fn inflate_raw(d: &[u8], max: usize) -> Option<Vec<u8>> {
    // the stored length is rounded up to sectors, so decode until the cluster is full
    let mut out = vec![0u8; max];
    match miniz_oxide::inflate::decompress_slice_iter_to_slice(&mut out, std::iter::once(d), false, true) {
        Ok(n) => {
            out.truncate(n);
            Some(out)
        }
        Err(miniz_oxide::inflate::TINFLStatus::HasMoreOutput) => Some(out),
        Err(_) => None,
    }
}

fn qcow(p: &Path, health: Arc<Health>, depth: u32) -> Result<Image, String> {
    let (f, name) = file(p, &health)?;
    let h = read_vec(&*f, 0, 112);
    let ver = be32(&h, 4);
    if ver != 2 && ver != 3 {
        return Err(format!("QCOW version {} is not supported; convert the disk with qemu-img", ver));
    }
    let bits = be32(&h, 20);
    let size = be64(&h, 24);
    if be32(&h, 32) != 0 {
        return Err("this QCOW2 disk is encrypted; decrypt it with qemu-img first".into());
    }
    let incompat = if ver == 3 { be64(&h, 72) } else { 0 };
    if incompat & 4 != 0 {
        return Err("this QCOW2 disk keeps its data in an external file; convert it with qemu-img".into());
    }
    if incompat & 8 != 0 && h.get(104).copied().unwrap_or(0) == 1 {
        return Err("this QCOW2 disk uses zstd compression, which is not supported; convert it with qemu-img".into());
    }
    if incompat & 16 != 0 {
        return Err("this QCOW2 disk uses extended L2 entries, which are not supported; convert it with qemu-img".into());
    }
    if incompat & 1 != 0 {
        health.note(format!("{}: the virtual disk was not closed cleanly", name));
    }
    if !(9..=21).contains(&bits) {
        return Err("implausible QCOW2 cluster size".into());
    }
    let cluster = 1u64 << bits;
    let mut files = vec![p.to_path_buf()];
    let (bo, bl) = (be64(&h, 8), be32(&h, 16));
    let mut parent = None;
    if bo != 0 && bl > 0 && bl < 1024 {
        let n = String::from_utf8_lossy(&read_vec(&*f, bo, bl as usize)).to_string();
        parent = Some(open_parent(p, &[n], &health, depth, &mut files)?);
    }
    let l1n = be32(&h, 36) as usize;
    if l1n > 1 << 24 {
        return Err("implausible QCOW2 table size".into());
    }
    let l1: Vec<u64> = read_vec(&*f, be64(&h, 40), l1n * 8).chunks_exact(8).map(|c| u64::from_be_bytes(c.try_into().unwrap())).collect();
    let per = cluster / 8;
    let t = Tables { f: f.clone(), cache: BlockCache::new(32 << 20, cluster as usize), entries: per as usize };
    const OFF: u64 = 0x00ff_ffff_ffff_fe00;
    let m = Mapped {
        f,
        name,
        size,
        block: cluster,
        map: Box::new(move |b| {
            let l2 = l1.get((b / per) as usize).copied().unwrap_or(0) & OFF;
            if l2 == 0 {
                return Loc::Parent;
            }
            let e = t.get(l2, (b % per) as usize, 8, true);
            if e >> 62 & 1 == 1 {
                let x = 62 - (bits - 8);
                let off = e & ((1 << x) - 1);
                let sectors = ((e & ((1 << 62) - 1)) >> x) + 1;
                return Loc::Packed(off, (sectors * 512 - (off & 511)) as u32);
            }
            if e & 1 == 1 {
                return Loc::Zero;
            }
            match e & OFF {
                0 => Loc::Parent,
                o => Loc::At(o),
            }
        }),
        bitmap: None,
        msb_first: false,
        parent,
        unpack: Some(inflate_raw),
        cache: BlockCache::new(64 << 20, cluster as usize),
        health: health.clone(),
    };
    Ok(image(Kind::Qcow, Arc::new(m), health, files, vec![("Disk type".into(), format!("QCOW2 version {}", ver))]))
}

// ---------------------------------------------------------------- VDI

fn vdi(p: &Path, health: Arc<Health>, _depth: u32) -> Result<Image, String> {
    let (f, name) = file(p, &health)?;
    let h = read_vec(&*f, 0, 512);
    if le32(&h, 0x44) >> 16 != 1 {
        return Err("unsupported VDI version".into());
    }
    let ty = le32(&h, 0x4c);
    if ty == 4 {
        return Err("this is a VirtualBox snapshot (differencing VDI); clone the machine's current state to a full disk first".into());
    }
    let (map_at, data_at, size, block, n) = (le32(&h, 0x154) as u64, le32(&h, 0x158) as u64, le64(&h, 0x170), le32(&h, 0x178) as u64, le32(&h, 0x180) as usize);
    let extra = le32(&h, 0x17c) as u64;
    if block < 512 || n > 1 << 26 || size == 0 {
        return Err("implausible VDI header".into());
    }
    let map: Vec<u32> = read_vec(&*f, map_at, n * 4).chunks_exact(4).map(|c| u32::from_le_bytes([c[0], c[1], c[2], c[3]])).collect();
    let m = Mapped {
        f,
        name,
        size,
        block,
        map: Box::new(move |b| match map.get(b as usize) {
            Some(&x) if x < 0xffff_fffe => Loc::At(data_at + x as u64 * (block + extra) + extra),
            _ => Loc::Zero,
        }),
        bitmap: None,
        msb_first: false,
        parent: None,
        unpack: None,
        cache: BlockCache::new(1, 1),
        health: health.clone(),
    };
    Ok(image(Kind::Vdi, Arc::new(m), health, vec![p.to_path_buf()], vec![("Disk type".into(), if ty == 2 { "fixed VDI".into() } else { "dynamic VDI".into() })]))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn crc() {
        assert_eq!(crc32c(b"123456789"), 0xe306_9283);
    }
    #[test]
    fn vdi_extents() {
        assert!(!is_vmdk_extent(Path::new("C:\\nowhere\\disk-s001.vmdk")));
    }
}
