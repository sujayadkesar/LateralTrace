//! NTFS, read from the Master File Table instead of the folder tree.
//!
//! Scanning the MFT finds every file in one sequential pass, needs no folder index
//! (so damaged or looping indexes do not matter) and also sees the entries of deleted
//! files. Folder paths are rebuilt from the parent references.
//!
//! Handled: fragmented MFT ($ATTRIBUTE_LIST), resident / sparse / LZNT1-compressed
//! streams, alternate data streams, "compact" (WOF) files with the XPRESS algorithms,
//! 512- and 4096-byte sectors, MFT records of any size, a damaged boot sector (backup
//! copy) and a damaged first MFT record ($MFTMirr).

use super::*;
use std::collections::HashMap;

pub const A_SI: u32 = 0x10;
pub const A_LIST: u32 = 0x20;
pub const A_NAME: u32 = 0x30;
pub const A_DATA: u32 = 0x80;
pub const A_REPARSE: u32 = 0xc0;
const REF: u64 = 0x0000_ffff_ffff_ffff;
pub const ROOT: u64 = 5;

/// One extent: first virtual cluster, clusters, first disk cluster (`None` = sparse).
#[derive(Clone, Copy, Debug)]
pub struct Run {
    pub vcn: u64,
    pub len: u64,
    pub lcn: Option<u64>,
}

pub fn runs(b: &[u8], mut vcn: u64) -> Vec<Run> {
    let mut out = Vec::new();
    let (mut p, mut lcn) = (0usize, 0i64);
    while let Some(&h) = b.get(p) {
        if h == 0 {
            break;
        }
        let (ls, os) = ((h & 15) as usize, (h >> 4) as usize);
        p += 1;
        if ls == 0 || ls > 8 || os > 8 || p + ls + os > b.len() {
            break;
        }
        let mut len = 0u64;
        for i in 0..ls {
            len |= (b[p + i] as u64) << (8 * i);
        }
        p += ls;
        let mut l = None;
        if os > 0 {
            let mut d = if b[p + os - 1] & 0x80 != 0 { -1i64 } else { 0 };
            for i in (0..os).rev() {
                d = d << 8 | b[p + i] as i64;
            }
            lcn = lcn.wrapping_add(d);
            l = (lcn >= 0).then_some(lcn as u64);
        }
        p += os;
        if len == 0 || len > 1 << 48 {
            break;
        }
        out.push(Run { vcn, len, lcn: l });
        vcn += len;
        if out.len() > 4_000_000 {
            break;
        }
    }
    out
}

/// Apply the update sequence array. False when a sector's check value differs (a record
/// that was being written when the image was taken).
pub fn fixup(r: &mut [u8]) -> bool {
    let (o, n) = (le16(r, 4) as usize, le16(r, 6) as usize);
    if n < 2 || o < 0x28 || o + n * 2 > r.len() || (n - 1) * 512 > r.len() {
        return false;
    }
    let usn = [r[o], r[o + 1]];
    let mut ok = true;
    for i in 1..n {
        let e = i * 512 - 2;
        if r[e..e + 2] == usn {
            r[e] = r[o + i * 2];
            r[e + 1] = r[o + i * 2 + 1];
        } else {
            ok = false;
        }
    }
    ok
}

/// A parsed attribute header; data stays in the record.
#[derive(Clone, Copy)]
pub struct AttrRef<'a> {
    pub ty: u32,
    pub raw: &'a [u8],
}

impl<'a> AttrRef<'a> {
    pub fn nonresident(&self) -> bool {
        self.raw[8] != 0
    }
    pub fn name_is_empty(&self) -> bool {
        self.raw[9] == 0
    }
    pub fn name(&self) -> String {
        let o = le16(self.raw, 10) as usize;
        utf16(self.raw.get(o..o + self.raw[9] as usize * 2).unwrap_or(&[]))
    }
    pub fn flags(&self) -> u16 {
        le16(self.raw, 12)
    }
    pub fn value(&self) -> &'a [u8] {
        if self.nonresident() {
            return &[];
        }
        let (n, o) = (le32(self.raw, 16) as usize, le16(self.raw, 20) as usize);
        self.raw.get(o..o.saturating_add(n)).unwrap_or(&[])
    }
    pub fn start_vcn(&self) -> u64 {
        if self.nonresident() {
            le64(self.raw, 16)
        } else {
            0
        }
    }
    pub fn size(&self) -> u64 {
        if self.nonresident() {
            le64(self.raw, 48)
        } else {
            le32(self.raw, 16) as u64
        }
    }
}

/// Attributes of a fixed-up MFT record.
pub fn attrs(r: &[u8]) -> impl Iterator<Item = AttrRef<'_>> {
    let mut p = le16(r, 20) as usize;
    let end = (le32(r, 24) as usize).min(r.len());
    let mut left = 512;
    std::iter::from_fn(move || {
        if left == 0 || p < 0x28 || p + 24 > end {
            return None;
        }
        left -= 1;
        let ty = le32(r, p);
        let len = le32(r, p + 4) as usize;
        if ty == u32::MAX || len < 24 || p + len > end || (r[p + 8] != 0 && len < 64) {
            return None;
        }
        let a = AttrRef { ty, raw: &r[p..p + len] };
        p += len;
        Some(a)
    })
}

pub fn is_record(r: &[u8]) -> bool {
    r.starts_with(b"FILE")
}

/// `$FILE_NAME`
pub struct Name<'a> {
    pub parent: u64,
    pub parent_seq: u16,
    /// created, modified, record changed, accessed (FILETIME)
    pub times: [u64; 4],
    pub ns: u8,
    raw: &'a [u8],
}

impl<'a> Name<'a> {
    pub fn parse(v: &'a [u8]) -> Option<Name<'a>> {
        if v.len() < 66 {
            return None;
        }
        let n = v[64] as usize * 2;
        let raw = v.get(66..66 + n)?;
        let p = le64(v, 0);
        Some(Name { parent: p & REF, parent_seq: (p >> 48) as u16, times: [le64(v, 8), le64(v, 16), le64(v, 24), le64(v, 32)], ns: v[65], raw })
    }
    pub fn text(&self) -> String {
        utf16(self.raw)
    }
}

/// Stream contents described by extents.
struct RunsAt {
    src: Src,
    cluster: u64,
    runs: Vec<Run>,
    size: u64,
    /// bytes after this offset were never written and read as zeros
    init: u64,
}

impl RunsAt {
    fn run(&self, vcn: u64) -> Option<&Run> {
        let i = self.runs.partition_point(|r| r.vcn + r.len <= vcn);
        self.runs.get(i).filter(|r| r.vcn <= vcn)
    }
    /// Read ignoring sizes, zero for sparse parts.
    fn raw(&self, off: u64, buf: &mut [u8]) {
        let mut done = 0;
        while done < buf.len() {
            let at = off + done as u64;
            let vcn = at / self.cluster;
            match self.run(vcn) {
                Some(r) => {
                    let into = at - r.vcn * self.cluster;
                    let take = ((r.len * self.cluster - into).min((buf.len() - done) as u64)) as usize;
                    let out = &mut buf[done..done + take];
                    match r.lcn {
                        Some(l) => {
                            let got = match l.checked_mul(self.cluster).and_then(|x| x.checked_add(into)) {
                                Some(o) => self.src.read_at(o, out),
                                None => 0,
                            };
                            if got < take {
                                out[got..].fill(0);
                                damage_add((take - got) as u64);
                            }
                        }
                        None => out.fill(0),
                    }
                    done += take;
                }
                None => {
                    // extents missing from a damaged record
                    let next = self.runs.iter().map(|r| r.vcn).filter(|&v| v > vcn).min().unwrap_or(u64::MAX);
                    let take = (next.saturating_mul(self.cluster) - at).min((buf.len() - done) as u64) as usize;
                    buf[done..done + take].fill(0);
                    damage_add(take as u64);
                    done += take;
                }
            }
        }
    }
}

impl ReadAt for RunsAt {
    fn len(&self) -> u64 {
        self.size
    }
    fn read_at(&self, off: u64, buf: &mut [u8]) -> usize {
        let n = clamp(off, buf.len(), self.size);
        let live = clamp(off, n, self.init);
        self.raw(off, &mut buf[..live]);
        buf[live..n].fill(0);
        n
    }
}

/// LZNT1-compressed stream: units of `unit` clusters.
struct CompressedAt {
    r: RunsAt,
    unit: u64,
    cache: BlockCache,
}

impl CompressedAt {
    fn load(&self, u: u64) -> (Vec<u8>, u32) {
        let clusters = self.unit / self.r.cluster;
        let first = u * clusters;
        let mut have = 0;
        let before = damage_mark();
        for v in first..first + clusters {
            match self.r.run(v) {
                Some(r) if r.lcn.is_some() => have += 1,
                _ => break,
            }
        }
        if have == 0 {
            return (vec![0; self.unit as usize], 0);
        }
        let mut raw = vec![0u8; (have * self.r.cluster) as usize];
        self.r.raw(first * self.r.cluster, &mut raw);
        let hurt = (damage_mark() - before) as u32;
        // the caller counts this damage again through the cache entry
        DAMAGE.with(|d| d.set(before));
        if have == clusters {
            return (raw, hurt); // stored uncompressed
        }
        match codec::lznt1(&raw, self.unit as usize) {
            Some(mut v) => {
                v.resize(self.unit as usize, 0);
                (v, hurt)
            }
            None => (vec![0; self.unit as usize], self.unit as u32),
        }
    }
}

impl ReadAt for CompressedAt {
    fn len(&self) -> u64 {
        self.r.size
    }
    fn read_at(&self, off: u64, buf: &mut [u8]) -> usize {
        let n = clamp(off, buf.len(), self.r.size);
        let live = clamp(off, n, self.r.init);
        let mut done = 0;
        while done < live {
            let at = off + done as u64;
            let d = self.cache.get(at / self.unit, || self.load(at / self.unit));
            let w = (at % self.unit) as usize;
            let take = (d.len() - w).min(live - done);
            buf[done..done + take].copy_from_slice(&d[w..w + take]);
            done += take;
        }
        buf[live..n].fill(0);
        n
    }
}

/// An attribute put together from all its MFT records.
struct Stream {
    ty: u32,
    name: String,
    flags: u16,
    value: Vec<u8>,
    runs: Vec<Run>,
    nonres: bool,
    size: u64,
    init: u64,
    unit: u8,
}

pub struct Ntfs {
    pub src: Src,
    pub cluster: u64,
    pub rec: usize,
    mft: Src,
    pub health: Arc<Health>,
}

impl Ntfs {
    pub fn open(src: Src, health: Arc<Health>) -> Result<Ntfs, String> {
        let vol = src.len();
        let mut tried = None;
        let parse = |b: &[u8]| -> Option<(u64, usize, u64, u64)> {
            if b.len() < 512 || &b[3..11] != b"NTFS    " {
                return None;
            }
            let bps = le16(b, 11) as u64;
            let spc = if b[13] > 0x80 { 1u64 << (256 - b[13] as u32).min(31) } else { b[13] as u64 };
            let cluster = bps * spc;
            let c = b[64] as i8;
            let rec = if c > 0 { c as u64 * cluster } else { 1u64 << (-(c as i32)).min(31) };
            let ok = bps.is_power_of_two() && (256..=4096).contains(&bps) && spc.is_power_of_two() && cluster <= 2 << 20 && (512..=65536).contains(&rec) && rec % 512 == 0;
            ok.then(|| (cluster, rec as usize, le64(b, 48), le64(b, 56)))
        };
        let mut boot = parse(&read_vec(&*src, 0, 512));
        for at in [vol.saturating_sub(512), vol.saturating_sub(4096), vol / 2 / 512 * 512] {
            if boot.is_none() {
                boot = parse(&read_vec(&*src, at, 512));
                if boot.is_some() {
                    tried = Some(at);
                }
            }
        }
        let Some((cluster, rec, mft, mirr)) = boot else { return Err("the NTFS boot sector and its backup are damaged".into()) };
        if let Some(at) = tried {
            health.note(format!("the NTFS boot sector is damaged; its backup at offset {} was used", at));
        }
        let mut n = Ntfs { src: src.clone(), cluster, rec, mft: Arc::new(MemAt(Vec::new())), health };
        let mut err = String::new();
        for (k, lcn) in [mft, mirr].into_iter().enumerate() {
            match n.bootstrap(lcn) {
                Ok(m) => {
                    if k == 1 {
                        n.health.note("the first MFT record is damaged; its copy ($MFTMirr) was used".into());
                    }
                    n.mft = m;
                    return Ok(n);
                }
                Err(e) => err = e,
            }
        }
        Err(err)
    }

    /// The MFT describes itself in its first record; a fragmented one continues in
    /// extension records that are only reachable through the extents already known.
    fn bootstrap(&mut self, lcn: u64) -> Result<Src, String> {
        let mut r = read_vec(&*self.src, lcn.checked_mul(self.cluster).ok_or("MFT position out of range")?, self.rec);
        if !is_record(&r) {
            return Err("the Master File Table was not found (damaged volume)".into());
        }
        fixup(&mut r);
        let mut all: Vec<Run> = Vec::new();
        let (mut size, mut init) = (0, 0);
        let mut list: Vec<u8> = Vec::new();
        for a in attrs(&r) {
            if a.ty == A_DATA && a.name_is_empty() && a.nonresident() {
                if a.start_vcn() == 0 {
                    size = a.size();
                    init = le64(a.raw, 56);
                }
                all.extend(runs(&a.raw[(le16(a.raw, 32) as usize).min(a.raw.len())..], a.start_vcn()));
            } else if a.ty == A_LIST {
                list = if a.nonresident() {
                    let rr = runs(&a.raw[(le16(a.raw, 32) as usize).min(a.raw.len())..], 0);
                    let s = a.size().min(16 << 20);
                    read_vec(&RunsAt { src: self.src.clone(), cluster: self.cluster, runs: rr, size: s, init: s }, 0, s as usize)
                } else {
                    a.value().to_vec()
                };
            }
        }
        if all.is_empty() || size < self.rec as u64 {
            return Err("the Master File Table has no usable extents".into());
        }
        let mk = |v: &Vec<Run>| -> RunsAt {
            let mut v = v.clone();
            v.sort_by_key(|r| r.vcn);
            RunsAt { src: self.src.clone(), cluster: self.cluster, runs: v, size, init }
        };
        let mut done = std::collections::HashSet::new();
        for e in list_entries(&list) {
            if e.0 != A_DATA || e.2 == 0 || !done.insert(e.2) {
                continue;
            }
            let mut x = read_vec(&mk(&all), e.2 * self.rec as u64, self.rec);
            if !is_record(&x) {
                self.health.note("part of the Master File Table's own description is damaged; some files may be missing".into());
                continue;
            }
            fixup(&mut x);
            for a in attrs(&x) {
                if a.ty == A_DATA && a.name_is_empty() && a.nonresident() {
                    all.extend(runs(&a.raw[(le16(a.raw, 32) as usize).min(a.raw.len())..], a.start_vcn()));
                }
            }
        }
        Ok(Arc::new(mk(&all)))
    }

    pub fn mft(&self) -> Src {
        self.mft.clone()
    }

    pub fn record(&self, n: u64) -> Option<Vec<u8>> {
        let mut r = read_vec(&*self.mft, n.checked_mul(self.rec as u64)?, self.rec);
        if r.len() < self.rec || !is_record(&r) {
            return None;
        }
        fixup(&mut r);
        Some(r)
    }

    fn collect(&self, n: u64) -> Option<Vec<Stream>> {
        let r = self.record(n)?;
        let mut out: Vec<Stream> = Vec::new();
        let mut list: Option<Vec<u8>> = None;
        for a in attrs(&r) {
            if a.ty == A_LIST {
                list = Some(if a.nonresident() {
                    let s = a.size().min(16 << 20);
                    let rr = runs(&a.raw[(le16(a.raw, 32) as usize).min(a.raw.len())..], 0);
                    read_vec(&RunsAt { src: self.src.clone(), cluster: self.cluster, runs: rr, size: s, init: s }, 0, s as usize)
                } else {
                    a.value().to_vec()
                });
            } else {
                add(&mut out, a);
            }
        }
        if let Some(l) = list {
            let mut seen = std::collections::HashSet::new();
            for e in list_entries(&l) {
                if e.2 == n || !seen.insert(e.2) || seen.len() > 100_000 {
                    continue;
                }
                let Some(x) = self.record(e.2) else { continue };
                if le64(&x, 32) & REF != n {
                    continue; // the extension record was reused
                }
                for a in attrs(&x) {
                    add(&mut out, a);
                }
            }
        }
        for s in out.iter_mut() {
            s.runs.sort_by_key(|r| r.vcn);
        }
        return Some(out);

        fn add(out: &mut Vec<Stream>, a: AttrRef) {
            let name = a.name();
            let i = match out.iter().position(|s| s.ty == a.ty && s.name == name && s.nonres && a.nonresident()) {
                Some(i) => i,
                None => {
                    out.push(Stream { ty: a.ty, name, flags: a.flags(), value: a.value().to_vec(), runs: Vec::new(), nonres: a.nonresident(), size: a.size(), init: 0, unit: 0 });
                    out.len() - 1
                }
            };
            if a.nonresident() {
                let s = &mut out[i];
                if a.start_vcn() == 0 {
                    s.size = a.size();
                    s.init = le64(a.raw, 56);
                    s.unit = le16(a.raw, 34) as u8;
                    s.flags = a.flags();
                }
                s.runs.extend(runs(&a.raw[(le16(a.raw, 32) as usize).min(a.raw.len())..], a.start_vcn()));
            }
        }
    }

    /// Contents of a data stream ("" = the file itself).
    pub fn open_stream(&self, n: u64, stream: &str) -> Result<Src, String> {
        let all = self.collect(n).ok_or("its MFT record is damaged")?;
        let find = |name: &str| all.iter().find(|s| s.ty == A_DATA && s.name.eq_ignore_ascii_case(name));
        if stream.is_empty() {
            // "compact" files keep their data in a second stream
            if let Some(rp) = all.iter().find(|s| s.ty == A_REPARSE) {
                if le32(&rp.value, 0) == 0x8000_0017 && le32(&rp.value, 12) == 2 {
                    let size = find("").map(|s| s.size).unwrap_or(0);
                    let c = find("WofCompressedData").ok_or("its compressed data stream is missing")?;
                    let d = self.stream_src(c)?;
                    return wof(&*d, size, le32(&rp.value, 20)).map(|v| Arc::new(MemAt(v)) as Src);
                }
            }
        }
        self.stream_src(find(stream).ok_or("it has no such data stream")?)
    }

    fn stream_src(&self, s: &Stream) -> Result<Src, String> {
        if !s.nonres {
            return Ok(Arc::new(MemAt(s.value.clone())));
        }
        if s.flags & 0x4000 != 0 {
            return Err("it is encrypted with EFS".into());
        }
        if s.size > 1 << 44 {
            return Err("implausible file size".into());
        }
        let r = RunsAt { src: self.src.clone(), cluster: self.cluster, runs: s.runs.clone(), size: s.size, init: s.init.min(s.size) };
        if s.flags & 0xff != 0 && s.unit > 0 && s.unit <= 8 {
            let unit = self.cluster << s.unit;
            return Ok(Arc::new(CompressedAt { r, unit, cache: BlockCache::new(8 << 20, unit as usize) }));
        }
        Ok(Arc::new(r))
    }

    /// Offsets of the parts of a stream that are backed by disk clusters.
    pub fn allocated(&self, n: u64, stream: &str) -> Vec<(u64, u64)> {
        let Some(all) = self.collect(n) else { return Vec::new() };
        let Some(s) = all.iter().find(|s| s.ty == A_DATA && s.name.eq_ignore_ascii_case(stream)) else { return Vec::new() };
        if !s.nonres {
            return vec![(0, s.size)];
        }
        let mut v: Vec<(u64, u64)> = Vec::new();
        for r in s.runs.iter().filter(|r| r.lcn.is_some()) {
            let (a, b) = (r.vcn * self.cluster, ((r.vcn + r.len) * self.cluster).min(s.size));
            if a >= b {
                continue;
            }
            match v.last_mut() {
                Some(l) if l.1 == a => l.1 = b,
                _ => v.push((a, b)),
            }
        }
        v
    }
}

/// (type, start vcn, record) of an `$ATTRIBUTE_LIST`.
fn list_entries(l: &[u8]) -> Vec<(u32, u64, u64)> {
    let mut out = Vec::new();
    let mut p = 0;
    while p + 26 <= l.len() {
        let n = le16(l, p + 4) as usize;
        if n < 26 {
            break;
        }
        out.push((le32(l, p), le64(l, p + 8), le64(l, p + 16) & REF));
        p += n;
    }
    out
}

/// Files compressed by "compact /exe" or Compact OS: a table of chunk ends, then chunks.
fn wof(d: &dyn ReadAt, size: u64, algo: u32) -> Result<Vec<u8>, String> {
    let chunk = match algo {
        0 => 4096usize,
        2 => 8192,
        3 => 16384,
        _ => return Err("it is compressed with the LZX algorithm of Compact OS, which is not supported".into()),
    };
    if size > 1 << 30 {
        return Err("too large".into());
    }
    let size = size as usize;
    let raw = read_vec(d, 0, d.len().min(2 << 30) as usize);
    let n = size.div_ceil(chunk);
    if n == 0 {
        return Ok(Vec::new());
    }
    let base = (n - 1) * 4;
    let end = |i: usize| if i + 1 < n { base + le32(&raw, i * 4) as usize } else { raw.len() };
    let mut out = Vec::with_capacity(size);
    let mut at = base;
    for i in 0..n {
        let want = (size - i * chunk).min(chunk);
        let e = end(i);
        let c = raw.get(at..e).ok_or("its compressed data is damaged")?;
        if c.len() >= want {
            out.extend_from_slice(&c[..want]);
        } else {
            out.extend(codec::xpress_huffman(c, want).ok_or("its compressed data is damaged")?);
        }
        at = e;
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// MFT scan
// ---------------------------------------------------------------------------

/// Call `f` for every record of an MFT on several threads. Each thread fills its own `T`.
pub fn scan<T: Send + Default>(mft: &Src, rec: usize, threads: usize, stop: &(dyn Fn() -> bool + Sync), step: &(dyn Fn(u64) + Sync), f: &(dyn Fn(u64, &[u8], bool, &mut T) + Sync)) -> Vec<T> {
    let total = mft.len() / rec as u64;
    let per = ((2 << 20) / rec) as u64;
    let next = AtomicU64::new(0);
    std::thread::scope(|sc| {
        let hs: Vec<_> = (0..threads.max(1))
            .map(|_| {
                sc.spawn(|| {
                    let mut out = T::default();
                    let mut buf = vec![0u8; per as usize * rec];
                    loop {
                        let i = next.fetch_add(1, Ordering::Relaxed) * per;
                        if i >= total || stop() {
                            break;
                        }
                        let n = mft.read_at(i * rec as u64, &mut buf);
                        for (k, r) in buf[..n].chunks_exact_mut(rec).enumerate() {
                            if is_record(r) {
                                let ok = fixup(r);
                                f(i + k as u64, r, ok, &mut out);
                            }
                        }
                        step(n as u64);
                    }
                    out
                })
            })
            .collect();
        hs.into_iter().filter_map(|h| h.join().ok()).collect()
    })
}

struct Dir {
    parent: u32,
    parent_seq: u16,
    seq: u16,
    name: (u32, u16),
    in_use: bool,
}

/// Folder names of a volume, for turning parent references into paths.
#[derive(Default)]
pub struct Dirs {
    map: HashMap<u32, Dir>,
    names: String,
}

impl Dirs {
    pub fn add(&mut self, n: u64, seq: u16, in_use: bool, nm: &Name, better: bool) {
        if n > u32::MAX as u64 || nm.parent > u32::MAX as u64 {
            return;
        }
        if self.map.contains_key(&(n as u32)) && !better {
            return;
        }
        let t = nm.text();
        let at = self.names.len();
        if at + t.len() > u32::MAX as usize {
            return;
        }
        self.names.push_str(&t);
        self.map.insert(n as u32, Dir { parent: nm.parent as u32, parent_seq: nm.parent_seq, seq, name: (at as u32, t.len() as u16), in_use });
    }
    pub fn merge(&mut self, o: Dirs) {
        let shift = self.names.len() as u64;
        if shift + o.names.len() as u64 > u32::MAX as u64 {
            return;
        }
        self.names.push_str(&o.names);
        for (k, mut d) in o.map {
            d.name.0 += shift as u32;
            self.map.entry(k).or_insert(d);
        }
    }

    /// Path of a folder with a trailing backslash, and whether it is certain: a parent
    /// record that was reused since leaves the start of the path unknown.
    pub fn path(&self, n: u64, seq: u16) -> (String, bool) {
        let mut parts: Vec<&str> = Vec::new();
        let (mut at, mut want, mut sure) = (n, seq, true);
        for _ in 0..256 {
            if at == ROOT {
                break;
            }
            let Some(d) = self.map.get(&(at.min(u32::MAX as u64) as u32)) else {
                sure = false;
                break;
            };
            // a deleted folder's sequence number is one higher than its children remember
            let same = want == 0 || d.seq == want || (!d.in_use && d.seq == want.wrapping_add(1));
            if !same {
                sure = false;
                break;
            }
            parts.push(&self.names[d.name.0 as usize..d.name.0 as usize + d.name.1 as usize]);
            at = d.parent as u64;
            want = d.parent_seq;
        }
        let mut s = String::from(if sure { "\\" } else { "\\<unknown folder>\\" });
        for p in parts.iter().rev() {
            s.push_str(p);
            s.push('\\');
        }
        (s, sure)
    }
}

// ---------------------------------------------------------------------------
// change journal
// ---------------------------------------------------------------------------

pub struct Usn {
    pub file: u64,
    pub parent: u64,
    pub parent_seq: u16,
    pub usn: u64,
    pub time: u64,
    pub reason: u32,
    pub name: String,
}

/// Records of a block of `$UsnJrnl:$J`. `b` starts at a page boundary; a record never
/// crosses a 4 KiB page.
pub fn usn_records(b: &[u8], mut f: impl FnMut(Usn)) {
    let mut p = 0;
    while p + 60 <= b.len() {
        let len = le32(b, p) as usize;
        if len == 0 {
            p = (p / 4096 + 1) * 4096;
            continue;
        }
        let major = le16(b, p + 4);
        if len < 60 || len > 4096 || len % 8 != 0 || p + len > b.len() || !(2..=4).contains(&major) {
            p += 8;
            continue;
        }
        if major == 4 {
            p += len; // range tracking, no name
            continue;
        }
        // version 3 has 128-bit file references
        let w = if major == 3 { 16 } else { 0 };
        let (file, parent) = (le64(b, p + 8), le64(b, p + 16 + w / 2));
        let (nl, no) = (le16(b, p + 56 + w) as usize, le16(b, p + 58 + w) as usize);
        if let Some(n) = b.get(p + no..p + no + nl) {
            if no >= 60 && no + nl <= len {
                f(Usn { file: file & REF, parent: parent & REF, parent_seq: (parent >> 48) as u16, usn: le64(b, p + 24 + w), time: le64(b, p + 32 + w), reason: le32(b, p + 40 + w), name: utf16(n) });
            }
        }
        p += len;
    }
}

pub fn usn_reason(r: u32) -> String {
    const N: [(u32, &str); 21] = [
        (0x1, "data overwritten"),
        (0x2, "data extended"),
        (0x4, "data truncated"),
        (0x10, "stream overwritten"),
        (0x20, "stream extended"),
        (0x40, "stream truncated"),
        (0x100, "created"),
        (0x200, "deleted"),
        (0x400, "extended attributes changed"),
        (0x800, "security changed"),
        (0x1000, "renamed from"),
        (0x2000, "renamed to"),
        (0x4000, "indexing changed"),
        (0x8000, "attributes or times changed"),
        (0x10000, "hard link changed"),
        (0x20000, "compression changed"),
        (0x40000, "encryption changed"),
        (0x80000, "object ID changed"),
        (0x100000, "reparse point changed"),
        (0x200000, "stream changed"),
        (0x8000_0000, "closed"),
    ];
    N.iter().filter(|(b, _)| r & b != 0).map(|x| x.1).collect::<Vec<_>>().join(", ")
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn run_lists() {
        // 0x18 clusters at 0x5634, 8 sparse, 0x10 at 0x5634 - 0x20
        let r = runs(&[0x21, 0x18, 0x34, 0x56, 0x01, 0x08, 0x11, 0x10, 0xe0, 0x00], 0);
        assert_eq!(r.len(), 3);
        assert_eq!((r[0].vcn, r[0].len, r[0].lcn), (0, 0x18, Some(0x5634)));
        assert_eq!((r[1].vcn, r[1].len, r[1].lcn), (0x18, 8, None));
        assert_eq!((r[2].vcn, r[2].len, r[2].lcn), (0x20, 0x10, Some(0x5614)));
        assert!(runs(&[0x99, 1, 2], 0).is_empty());
    }
    #[test]
    fn random_records_do_not_panic() {
        let mut x = 0x1234_5678_9abc_def1u64;
        for _ in 0..3000 {
            let mut r = vec![0u8; 1024];
            for b in r.iter_mut() {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                *b = (x >> 32) as u8 & if x & 3 == 0 { 0xff } else { 0x3f };
            }
            r[..4].copy_from_slice(b"FILE");
            r[20..22].copy_from_slice(&56u16.to_le_bytes());
            r[24..28].copy_from_slice(&1024u32.to_le_bytes());
            r[60..64].copy_from_slice(&96u32.to_le_bytes());
            fixup(&mut r);
            for a in attrs(&r) {
                let _ = (a.name(), a.value().len(), a.size());
                let _ = Name::parse(a.value()).map(|n| n.text());
            }
            usn_records(&r, |_| {});
            list_entries(&r);
        }
    }
}
