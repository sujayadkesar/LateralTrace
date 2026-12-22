//! Read-only access to disk images, without mounting anything.
//!
//! Layers, bottom up:
//!   file(s) on disk -> container (E01/Ex01, VHD, VHDX, VMDK, QCOW2, VDI, raw/split raw)
//!   -> partitions -> volume -> file system (NTFS) -> shadow copies of that volume.
//!
//! Every layer implements [`ReadAt`]. A read never fails because of damage: bytes
//! that cannot be produced (bad checksum, missing segment, unreadable sector) are
//! returned as zeros and recorded in the image's [`Health`], so that one bad block
//! costs one block and not the whole analysis. The report states what was unreadable.

pub mod codec;
pub mod ewf;
pub mod hash;
pub mod ntfs;
pub mod vdisk;
pub mod volume;
pub mod vss;

use std::cell::Cell;
use std::fs::File;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

/// Positioned, thread-safe reads.
pub trait ReadAt: Send + Sync {
    fn len(&self) -> u64;
    /// Fill `buf` from `off`; returns the number of bytes inside the source
    /// (shorter than `buf` only at the end). Unreadable bytes are zero.
    fn read_at(&self, off: u64, buf: &mut [u8]) -> usize;
}

pub type Src = Arc<dyn ReadAt>;

thread_local! {
    /// Zero-filled bytes returned to the current thread (see `damage_mark`).
    static DAMAGE: Cell<u64> = const { Cell::new(0) };
}

/// Counter of zero-filled bytes seen by this thread. The difference between two calls
/// tells whether what was read in between is incomplete.
pub fn damage_mark() -> u64 {
    DAMAGE.with(|d| d.get())
}

pub(crate) fn damage_add(n: u64) {
    DAMAGE.with(|d| d.set(d.get() + n));
}

/// What could not be read, shared by all layers of one image.
#[derive(Default)]
pub struct Health {
    pub bad_bytes: AtomicU64,
    pub bad_areas: AtomicU64,
    notes: Mutex<Vec<String>>,
    lost: Mutex<Vec<String>>,
}

impl Health {
    /// Record an unreadable area once (callers cache the block, so it is met once).
    pub fn bad(&self, bytes: u64, what: impl FnOnce() -> String) {
        self.bad_bytes.fetch_add(bytes, Ordering::Relaxed);
        let n = self.bad_areas.fetch_add(1, Ordering::Relaxed);
        if n < 12 {
            self.note(what());
        }
    }
    pub fn note(&self, s: String) {
        let mut g = self.notes.lock().unwrap();
        if g.len() < 200 && !g.contains(&s) {
            g.push(s);
        }
    }
    /// Evidence that is not there at all (missing segment, cut-off image): told prominently.
    pub fn lost(&self, s: String) {
        let mut g = self.lost.lock().unwrap();
        if g.len() < 50 && !g.contains(&s) {
            g.push(s);
        }
    }
    pub fn losses(&self) -> Vec<String> {
        self.lost.lock().unwrap().clone()
    }
    pub fn notes(&self) -> Vec<String> {
        self.notes.lock().unwrap().clone()
    }
}

// ---------------------------------------------------------------------------
// basic sources
// ---------------------------------------------------------------------------

#[cfg(windows)]
fn pread(f: &File, buf: &mut [u8], off: u64) -> std::io::Result<usize> {
    std::os::windows::fs::FileExt::seek_read(f, buf, off)
}
#[cfg(unix)]
fn pread(f: &File, buf: &mut [u8], off: u64) -> std::io::Result<usize> {
    std::os::unix::fs::FileExt::read_at(f, buf, off)
}

/// A file on this computer. Read errors are retried (network shares, USB disks), then
/// narrowed down to the failing 4 KiB blocks, which are zero-filled and recorded.
pub struct FileAt {
    f: File,
    len: u64,
    name: String,
    health: Arc<Health>,
}

impl FileAt {
    pub fn open(p: &Path, health: Arc<Health>) -> Result<FileAt, String> {
        let f = open_shared(p).map_err(|e| format!("cannot open {}: {}", p.display(), e))?;
        let len = f.metadata().map_err(|e| format!("cannot read {}: {}", p.display(), e))?.len();
        Ok(FileAt { f, len, name: p.file_name().map(|s| s.to_string_lossy().to_string()).unwrap_or_default(), health })
    }

    fn try_read(&self, off: u64, buf: &mut [u8]) -> std::io::Result<()> {
        let mut done = 0;
        while done < buf.len() {
            match pread(&self.f, &mut buf[done..], off + done as u64) {
                Ok(0) => return Err(std::io::ErrorKind::UnexpectedEof.into()),
                Ok(n) => done += n,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }
}

/// Open for reading while letting other programs keep the file open.
pub fn open_shared(p: &Path) -> std::io::Result<File> {
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        // FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE
        std::fs::OpenOptions::new().read(true).share_mode(7).open(p)
    }
    #[cfg(not(windows))]
    {
        File::open(p)
    }
}

impl ReadAt for FileAt {
    fn len(&self) -> u64 {
        self.len
    }
    fn read_at(&self, off: u64, buf: &mut [u8]) -> usize {
        let n = clamp(off, buf.len(), self.len);
        let buf = &mut buf[..n];
        if n == 0 || self.try_read(off, buf).is_ok() {
            return n;
        }
        for wait in [50, 400] {
            std::thread::sleep(std::time::Duration::from_millis(wait));
            if self.try_read(off, buf).is_ok() {
                return n;
            }
        }
        // salvage block by block
        let mut p = 0usize;
        while p < n {
            let step = (4096 - ((off + p as u64) % 4096) as usize).min(n - p);
            if let Err(e) = self.try_read(off + p as u64, &mut buf[p..p + step]) {
                buf[p..p + step].fill(0);
                damage_add(step as u64);
                let at = off + p as u64;
                self.health.bad(step as u64, || format!("{}: {} bytes at offset {} could not be read ({}); treated as zeros", self.name, step, at, e));
            }
            p += step;
        }
        n
    }
}

/// Bytes in memory.
pub struct MemAt(pub Vec<u8>);

impl ReadAt for MemAt {
    fn len(&self) -> u64 {
        self.0.len() as u64
    }
    fn read_at(&self, off: u64, buf: &mut [u8]) -> usize {
        let n = clamp(off, buf.len(), self.0.len() as u64);
        if n > 0 {
            let o = off as usize;
            buf[..n].copy_from_slice(&self.0[o..o + n]);
        }
        n
    }
}

/// A window of another source (a partition, an extent).
pub struct SliceAt {
    pub src: Src,
    pub off: u64,
    pub len: u64,
}

impl ReadAt for SliceAt {
    fn len(&self) -> u64 {
        self.len
    }
    fn read_at(&self, off: u64, buf: &mut [u8]) -> usize {
        let n = clamp(off, buf.len(), self.len);
        if n == 0 {
            return 0;
        }
        // a window that reaches past the end of a truncated image reads as zeros there
        let got = self.src.read_at(self.off + off, &mut buf[..n]);
        if got < n {
            buf[got..n].fill(0);
            damage_add((n - got) as u64);
        }
        n
    }
}

/// Parts laid end to end (split raw images, VMDK extents). `None` = a missing part, zeros.
pub struct ConcatAt {
    parts: Vec<(u64, u64, Option<Src>)>,
    len: u64,
}

impl ConcatAt {
    pub fn new(parts: Vec<(u64, Option<Src>)>) -> ConcatAt {
        let mut at = 0;
        let mut v = Vec::with_capacity(parts.len());
        for (len, s) in parts {
            v.push((at, len, s));
            at += len;
        }
        ConcatAt { parts: v, len: at }
    }
}

impl ReadAt for ConcatAt {
    fn len(&self) -> u64 {
        self.len
    }
    fn read_at(&self, off: u64, buf: &mut [u8]) -> usize {
        let n = clamp(off, buf.len(), self.len);
        let mut done = 0;
        while done < n {
            let at = off + done as u64;
            let i = self.parts.partition_point(|p| p.0 + p.1 <= at);
            let Some((start, len, src)) = self.parts.get(i) else { break };
            let within = at - start;
            let take = ((len - within) as usize).min(n - done);
            let out = &mut buf[done..done + take];
            let got = match src {
                Some(s) => s.read_at(within, out),
                None => 0,
            };
            if got < take {
                out[got..].fill(0);
                damage_add((take - got) as u64);
            }
            done += take;
        }
        n
    }
}

pub(crate) fn clamp(off: u64, want: usize, len: u64) -> usize {
    (len.saturating_sub(off)).min(want as u64) as usize
}

/// Read `len` bytes at `off`; the result is shorter only at the end of the source.
pub fn read_vec(s: &dyn ReadAt, off: u64, len: usize) -> Vec<u8> {
    let n = clamp(off, len, s.len());
    let mut v = vec![0u8; n];
    let got = s.read_at(off, &mut v);
    v.truncate(got);
    v
}

// ---------------------------------------------------------------------------
// block cache
// ---------------------------------------------------------------------------

struct CacheEntry {
    data: Arc<Vec<u8>>,
    bad: u32,
    tick: u64,
}

/// Sharded least-recently-used cache of decoded blocks.
pub struct BlockCache {
    shards: Vec<Mutex<(std::collections::HashMap<u64, CacheEntry>, u64)>>,
    per_shard: usize,
}

impl BlockCache {
    /// `budget` bytes for blocks of `block` bytes.
    pub fn new(budget: usize, block: usize) -> BlockCache {
        let shards = 16;
        BlockCache { shards: (0..shards).map(|_| Mutex::new(Default::default())).collect(), per_shard: (budget / block.max(1) / shards).max(8) }
    }

    /// The block `key`, decoded by `load` when it is not cached. `load` returns the data
    /// and how many of its bytes are zero-filled because of damage.
    pub fn get(&self, key: u64, load: impl FnOnce() -> (Vec<u8>, u32)) -> Arc<Vec<u8>> {
        let sh = &self.shards[(key as usize) % self.shards.len()];
        {
            let mut g = sh.lock().unwrap();
            g.1 += 1;
            let t = g.1;
            if let Some(e) = g.0.get_mut(&key) {
                e.tick = t;
                if e.bad > 0 {
                    damage_add(e.bad as u64);
                }
                return e.data.clone();
            }
        }
        // decoded outside the lock: two threads may decode the same block, which is harmless
        let (data, bad) = load();
        if bad > 0 {
            damage_add(bad as u64);
        }
        let data = Arc::new(data);
        let mut g = sh.lock().unwrap();
        if g.0.len() >= self.per_shard {
            // drop the older half
            let mut ticks: Vec<u64> = g.0.values().map(|e| e.tick).collect();
            let mid = ticks.len() / 2;
            let (_, m, _) = ticks.select_nth_unstable(mid);
            let m = *m;
            g.0.retain(|_, e| e.tick > m);
        }
        g.1 += 1;
        let t = g.1;
        g.0.insert(key, CacheEntry { data: data.clone(), bad, tick: t });
        data
    }
}

// ---------------------------------------------------------------------------
// opening an image
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Ewf,
    Ewf2,
    Vhd,
    Vhdx,
    Vmdk,
    Qcow,
    Vdi,
    Raw,
}

impl Kind {
    /// For lists.
    pub fn short(self) -> &'static str {
        match self {
            Kind::Ewf => "E01",
            Kind::Ewf2 => "Ex01",
            Kind::Vhd => "VHD",
            Kind::Vhdx => "VHDX",
            Kind::Vmdk => "VMDK",
            Kind::Qcow => "QCOW2",
            Kind::Vdi => "VDI",
            Kind::Raw => "raw",
        }
    }
    pub fn name(self) -> &'static str {
        match self {
            Kind::Ewf => "EnCase / FTK image (E01)",
            Kind::Ewf2 => "EnCase 7 image (Ex01)",
            Kind::Vhd => "virtual disk (VHD)",
            Kind::Vhdx => "virtual disk (VHDX)",
            Kind::Vmdk => "virtual disk (VMDK)",
            Kind::Qcow => "virtual disk (QCOW2)",
            Kind::Vdi => "virtual disk (VDI)",
            Kind::Raw => "raw disk image",
        }
    }
}

/// An opened image: the decoded disk or volume contents.
pub struct Image {
    pub kind: Kind,
    pub src: Src,
    pub health: Arc<Health>,
    /// sector size the container states (0 = unknown)
    pub sector: u32,
    /// files the image is made of
    pub files: Vec<PathBuf>,
    /// bytes those files occupy
    pub stored: u64,
    /// facts for the report: acquisition details, stored hashes ...
    pub facts: Vec<(String, String)>,
    pub md5: Option<[u8; 16]>,
    pub sha1: Option<[u8; 20]>,
}

/// Formats that are recognised but cannot be read, with what to do about it.
fn unsupported(head: &[u8], ext: &str) -> Option<&'static str> {
    if head.starts_with(b"LVF\x09\x0d\x0a\xff\x00") || head.starts_with(b"LEF2\x0d\x0a\x81\x00") {
        return Some("this is a logical evidence file (L01/Lx01), which holds loose files instead of a disk; export its files with FTK Imager or EnCase and add that folder");
    }
    if ext == "aff4" || ext == "aff" || ext == "afd" || head.starts_with(b"AFF10\r\n\0") {
        return Some("AFF/AFF4 images are not supported; convert the image to E01 or raw first");
    }
    if ext == "ad1" || head.starts_with(b"ADSEGMENTEDFILE") {
        return Some("this is an AccessData logical image (AD1); export its files with FTK Imager and add that folder");
    }
    if head.starts_with(b"ADCRYPT") {
        return Some("this image is encrypted (AD encryption); decrypt it with FTK Imager first");
    }
    if head.starts_with(b"PK\x03\x04") || head.starts_with(b"7z\xbc\xaf\x27\x1c") || head.starts_with(b"Rar!") || head.starts_with(&[0x1f, 0x8b]) {
        return Some("this is a compressed archive; extract it and add the image or folder inside");
    }
    None
}

/// The image format of a file, by content first and extension second. `None` = not an image.
pub fn sniff(p: &Path) -> Option<Result<Kind, String>> {
    let ext = p.extension().map(|e| e.to_string_lossy().to_ascii_lowercase()).unwrap_or_default();
    let health = Arc::new(Health::default());
    let f = FileAt::open(p, health).ok()?;
    let head = read_vec(&f, 0, 4096.max(0x8400));
    if head.starts_with(b"EVF\x09\x0d\x0a\xff\x00") {
        return Some(Ok(Kind::Ewf));
    }
    if head.starts_with(b"EVF2\x0d\x0a\x81\x00") {
        return Some(Ok(Kind::Ewf2));
    }
    if head.starts_with(b"vhdxfile") {
        return Some(Ok(Kind::Vhdx));
    }
    if head.starts_with(b"KDMV") || head.starts_with(b"COWD") || (ext == "vmdk" && find(&head[..head.len().min(4096)], b"# Disk DescriptorFile").is_some()) {
        return Some(Ok(Kind::Vmdk));
    }
    if head.starts_with(b"QFI\xfb") {
        return Some(Ok(Kind::Qcow));
    }
    if head.len() > 0x44 && head[0x40..0x44] == [0x7f, 0x10, 0xda, 0xbe] {
        return Some(Ok(Kind::Vdi));
    }
    if head.starts_with(b"conectix") || (f.len() >= 1024 && read_vec(&f, f.len() - 512, 8) == b"conectix") {
        return Some(Ok(Kind::Vhd));
    }
    if let Some(why) = unsupported(&head, &ext) {
        // archives are only worth a message when they were named like an image
        let archive = why.starts_with("this is a compressed");
        if !archive || ["e01", "dd", "raw", "img", "001", "vmdk", "vhd", "vhdx", "aff4"].contains(&ext.as_str()) {
            return Some(Err(why.into()));
        }
        return None;
    }
    let named = ["dd", "raw", "img", "001", "0001", "000", "bin", "ima", "vmem", "flat"].contains(&ext.as_str()) && ext != "vmem";
    let looks = volume::looks_like_disk(&head);
    if looks || named && f.len() >= 1 << 20 && ext != "bin" {
        return Some(Ok(Kind::Raw));
    }
    None
}

pub(crate) fn find(h: &[u8], n: &[u8]) -> Option<usize> {
    memchr::memmem::find(h, n)
}

/// Open an image by the path of its first (or any) file.
pub fn open(p: &Path) -> Result<Image, String> {
    let health = Arc::new(Health::default());
    let kind = match sniff(p) {
        Some(Ok(k)) => k,
        Some(Err(e)) => return Err(e),
        None => return Err("not a supported disk image".into()),
    };
    let mut im = match kind {
        Kind::Ewf | Kind::Ewf2 => ewf::open(p, health)?,
        Kind::Raw => open_raw(p, health)?,
        _ => vdisk::open(p, kind, health, 0)?,
    };
    im.stored = im.files.iter().map(|f| crate::util::file_size(f)).sum();
    Ok(im)
}

/// Bytes of all files an image consists of, without opening it.
pub fn stored_size(p: &Path, kind: Kind) -> u64 {
    match kind {
        Kind::Ewf | Kind::Ewf2 => ewf::segments(p).values().map(|f| crate::util::file_size(f)).sum::<u64>().max(crate::util::file_size(p)),
        Kind::Raw => {
            let ext = p.extension().map(|e| e.to_string_lossy().to_string()).unwrap_or_default();
            if ext.len() >= 3 && ext.bytes().all(|b| b.is_ascii_digit()) {
                split_parts(p, &ext).iter().map(|f| crate::util::file_size(f)).sum()
            } else {
                crate::util::file_size(p)
            }
        }
        // a descriptor or a differencing disk: the size is known when it is opened
        _ => open(p).map(|i| i.stored).unwrap_or(0).max(crate::util::file_size(p)),
    }
}

/// Raw image: one file, or numbered parts (.001 .002 …, .000, .0001, .aa .ab …).
fn open_raw(p: &Path, health: Arc<Health>) -> Result<Image, String> {
    let ext = p.extension().map(|e| e.to_string_lossy().to_string()).unwrap_or_default();
    let mut files = vec![p.to_path_buf()];
    let numbered = ext.len() >= 3 && ext.bytes().all(|b| b.is_ascii_digit());
    if numbered {
        files = split_parts(p, &ext);
    }
    let mut parts: Vec<(u64, Option<Src>)> = Vec::new();
    let first_len = crate::util::file_size(&files[0]);
    for f in &files {
        if f.is_file() {
            let a = FileAt::open(f, health.clone())?;
            parts.push((a.len(), Some(Arc::new(a) as Src)));
        } else {
            // a hole in the numbering: all parts but the last have the same size
            health.lost(format!("part {} of the split image is missing; its {} are treated as zeros", f.display(), crate::util::human_bytes(first_len)));
            parts.push((first_len, None));
        }
    }
    files.retain(|f| f.is_file());
    let src: Src = if parts.len() == 1 { parts.pop().unwrap().1.unwrap() } else { Arc::new(ConcatAt::new(parts)) };
    Ok(Image { kind: Kind::Raw, src, health, sector: 0, files, stored: 0, facts: Vec::new(), md5: None, sha1: None })
}

fn split_parts(p: &Path, ext: &str) -> Vec<PathBuf> {
    let width = ext.len();
    let first: u64 = ext.parse().unwrap_or(1);
    // any part may have been given: go back to the first one that exists
    let mut start = first;
    while start > 0 && p.with_extension(format!("{:0w$}", start - 1, w = width)).is_file() {
        start -= 1;
    }
    let mut out = Vec::new();
    let mut n = start;
    loop {
        let f = p.with_extension(format!("{:0w$}", n, w = width));
        if f.is_file() {
            out.push(f);
        } else {
            // one or two missing parts followed by more parts: keep going, with a hole
            let later = (1..=3).any(|k| p.with_extension(format!("{:0w$}", n + k, w = width)).is_file());
            if !later {
                break;
            }
            out.push(f);
        }
        n += 1;
        if out.len() > 20_000 {
            break;
        }
    }
    if out.is_empty() {
        out.push(p.to_path_buf());
    }
    out
}

/// True for a later part of a multi-file image (`.E02`, `.002`) whose first part is
/// next to it: only the first one is an input when a folder is searched.
pub fn is_later_segment(p: &Path, kind: Kind) -> bool {
    match kind {
        Kind::Ewf | Kind::Ewf2 => {
            let n = ewf::segment_number(p).unwrap_or(1);
            n > 1 && ewf::segments(p).keys().next().is_some_and(|&f| f < n)
        }
        Kind::Raw => {
            let ext = p.extension().map(|e| e.to_string_lossy().to_string()).unwrap_or_default();
            if ext.len() < 3 || !ext.bytes().all(|b| b.is_ascii_digit()) {
                return false;
            }
            let n: u64 = ext.parse().unwrap_or(0);
            (1..=3).any(|k| n >= k && p.with_extension(format!("{:0w$}", n - k, w = ext.len())).is_file())
        }
        // extents of a split VMDK belong to the descriptor file next to them
        Kind::Vmdk => vdisk::is_vmdk_extent(p),
        _ => false,
    }
}

/// The file to open when a later part of a multi-file image was picked.
pub fn first_segment(p: &Path) -> Option<PathBuf> {
    // a later part of a split raw image has no signature of its own
    let numbered = p.extension().is_some_and(|e| e.len() >= 3 && e.to_string_lossy().bytes().all(|b| b.is_ascii_digit()));
    let kind = if numbered { Kind::Raw } else { sniff(p)?.ok()? };
    if !is_later_segment(p, kind) {
        return None;
    }
    match kind {
        Kind::Ewf | Kind::Ewf2 => ewf::segments(p).into_values().next(),
        Kind::Raw => {
            let ext = p.extension()?.to_string_lossy().to_string();
            let n: u64 = ext.parse().ok()?;
            // the lowest part with no gap wider than the one `is_later_segment` accepts
            let (mut at, mut best) = (n, None);
            while let Some(k) = (1..=3).find(|&k| at >= k && p.with_extension(format!("{:0w$}", at - k, w = ext.len())).is_file()) {
                at -= k;
                best = Some(p.with_extension(format!("{:0w$}", at, w = ext.len())));
            }
            best.filter(|b| matches!(sniff(b), Some(Ok(_))))
        }
        Kind::Vmdk => {
            let stem = p.file_stem()?.to_string_lossy().to_string();
            let base = stem.rsplit_once('-')?.0;
            Some(p.with_file_name(format!("{}.vmdk", base))).filter(|d| d.is_file())
        }
        _ => None,
    }
}

// little/big-endian field readers shared by the parsers; out of range reads give 0
pub fn le16(b: &[u8], o: usize) -> u16 {
    b.get(o..o + 2).map(|x| u16::from_le_bytes([x[0], x[1]])).unwrap_or(0)
}
pub fn le32(b: &[u8], o: usize) -> u32 {
    b.get(o..o + 4).map(|x| u32::from_le_bytes([x[0], x[1], x[2], x[3]])).unwrap_or(0)
}
pub fn le64(b: &[u8], o: usize) -> u64 {
    b.get(o..o + 8).map(|x| u64::from_le_bytes(x.try_into().unwrap())).unwrap_or(0)
}
pub fn be32(b: &[u8], o: usize) -> u32 {
    le32(b, o).swap_bytes()
}
pub fn be64(b: &[u8], o: usize) -> u64 {
    le64(b, o).swap_bytes()
}
pub fn utf16(b: &[u8]) -> String {
    let u: Vec<u16> = b.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
    String::from_utf16_lossy(&u)
}
/// UTF-16LE up to the first NUL.
pub fn utf16z(b: &[u8]) -> String {
    let u: Vec<u16> = b.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).take_while(|&c| c != 0).collect();
    String::from_utf16_lossy(&u)
}
/// GUID in registry notation, upper case, with braces.
pub fn guid(b: &[u8]) -> String {
    if b.len() < 16 {
        return String::new();
    }
    format!(
        "{{{:08X}-{:04X}-{:04X}-{:02X}{:02X}-{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}}}",
        le32(b, 0),
        le16(b, 4),
        le16(b, 6),
        b[8],
        b[9],
        b[10],
        b[11],
        b[12],
        b[13],
        b[14],
        b[15]
    )
}
pub fn hex(b: &[u8]) -> String {
    let mut s = String::with_capacity(b.len() * 2);
    for x in b {
        s.push_str(&format!("{:02x}", x));
    }
    s
}
