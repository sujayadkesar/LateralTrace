//! Expert Witness (EnCase / FTK Imager) images: E01 and S01 (EWF) and Ex01 (EWF2).
//!
//! Format references: libyal "Expert Witness Compression Format" and "… Format 2"
//! documents, https://github.com/libyal/libewf/tree/main/documentation
//!
//! Opening reads only the section descriptors of each segment, so a multi-terabyte
//! set opens in moments; chunk tables are loaded when first needed. Every checksum
//! the format has is verified. A damaged table falls back to its `table2` copy, a
//! broken section chain to a search for the next valid section descriptor, and an
//! unreadable chunk or a missing segment to zeros, all of it reported.

use super::hash::adler32;
use super::*;
use std::collections::BTreeMap;
use std::sync::OnceLock;

const DESC: u64 = 76;

struct Table {
    first: u64,
    count: u32,
    seg: usize,
    /// file offset of the entries, base offset, whether an entries checksum follows
    main: (u64, u64),
    /// the `table2` copy
    alt: Option<(u64, u64)>,
    /// end of the chunk data these entries point into
    end: u64,
    /// EWF2 entries are 16 bytes: offset, size, flags
    v2: bool,
    loaded: OnceLock<Arc<Entries>>,
}

struct Entries {
    /// EWF: raw 32-bit entries; EWF2: unused
    v: Vec<u32>,
    /// first entry after the 31-bit offsets overflowed (EnCase 6.7 segments over 2 GiB)
    overflow: usize,
    base: u64,
    v2: Vec<(u64, u32, u32)>,
}

pub struct Ewf {
    segs: Vec<Option<(String, FileAt)>>,
    tables: Vec<Table>,
    chunk: u64,
    size: u64,
    cache: BlockCache,
    health: Arc<Health>,
}

/// Segment number from an extension: e01..e99, eaa..zzz; ex01..ex99, exaa..ezzz.
pub fn segment_number_of_ext(ext: &str) -> Option<u32> {
    let e = ext.as_bytes();
    let l = |c: u8| (c.is_ascii_lowercase()).then(|| (c - b'a') as u32);
    match e.len() {
        3 if e[1].is_ascii_digit() && e[2].is_ascii_digit() && matches!(e[0], b'e' | b's' | b'l') => ext[1..].parse().ok(),
        3 => Some(100 + l(e[0])?.checked_sub(4)? * 676 + l(e[1])? * 26 + l(e[2])?),
        4 if e[0] == b'e' && e[1] == b'x' && e[2].is_ascii_digit() && e[3].is_ascii_digit() => ext[2..].parse().ok(),
        4 if e[0] == b'e' => Some(100 + l(e[1])?.checked_sub(23)? * 676 + l(e[2])? * 26 + l(e[3])?),
        _ => None,
    }
}

fn header_number(p: &Path) -> Option<(bool, u32)> {
    let f = FileAt::open(p, Arc::new(Health::default())).ok()?;
    let h = read_vec(&f, 0, 32);
    if h.starts_with(b"EVF\x09\x0d\x0a\xff\x00") {
        Some((false, le16(&h, 9) as u32))
    } else if h.starts_with(b"EVF2\x0d\x0a\x81\x00") {
        Some((true, le32(&h, 12)))
    } else {
        None
    }
}

/// The segment number a file states in its header.
pub fn segment_number(p: &Path) -> Option<u32> {
    header_number(p).map(|x| x.1)
}

/// Every segment of the set `p` belongs to, by number.
pub fn segments(p: &Path) -> BTreeMap<u32, PathBuf> {
    let mut out = BTreeMap::new();
    let dir = p.parent().map(|d| if d.as_os_str().is_empty() { Path::new(".") } else { d }).unwrap_or(Path::new("."));
    let stem = p.file_stem().map(|s| s.to_string_lossy().to_lowercase()).unwrap_or_default();
    let v2 = header_number(p).map(|h| h.0).unwrap_or(false);
    if let Ok(rd) = std::fs::read_dir(dir) {
        for e in rd.flatten() {
            let q = e.path();
            if q.file_stem().map(|s| s.to_string_lossy().to_lowercase()).unwrap_or_default() != stem {
                continue;
            }
            let ext = q.extension().map(|s| s.to_string_lossy().to_ascii_lowercase()).unwrap_or_default();
            if segment_number_of_ext(&ext).is_none() || !q.is_file() {
                continue;
            }
            if let Some((is2, n)) = header_number(&q) {
                if is2 == v2 {
                    out.entry(n).or_insert(q);
                }
            }
        }
    }
    if out.is_empty() {
        out.insert(header_number(p).map(|h| h.1).unwrap_or(1), p.to_path_buf());
    }
    out
}

#[derive(Default)]
struct Meta {
    chunks: u64,
    spc: u64,
    bps: u64,
    sectors: u64,
    physical: Option<bool>,
    facts: Vec<(String, String)>,
    md5: Option<[u8; 16]>,
    sha1: Option<[u8; 20]>,
    done: bool,
    acquisition_errors: u32,
}

pub fn open(p: &Path, health: Arc<Health>) -> Result<Image, String> {
    let v2 = header_number(p).ok_or("not an EWF image")?.0;
    let set = segments(p);
    let last = *set.keys().last().unwrap();
    if last > 40_000 {
        return Err("implausible segment number in the image header".into());
    }
    let mut segs: Vec<Option<(String, FileAt)>> = Vec::new();
    let mut files = Vec::new();
    let mut missing: Vec<u32> = Vec::new();
    for n in 1..=last {
        match set.get(&n) {
            Some(q) => match FileAt::open(q, health.clone()) {
                Ok(f) => {
                    files.push(q.clone());
                    segs.push(Some((q.file_name().map(|s| s.to_string_lossy().to_string()).unwrap_or_default(), f)));
                }
                Err(e) => {
                    health.note(e);
                    missing.push(n);
                    segs.push(None);
                }
            },
            None => {
                missing.push(n);
                segs.push(None);
            }
        }
    }
    let mut meta = Meta::default();
    let mut tables: Vec<Table> = Vec::new();
    if v2 {
        for (i, s) in segs.iter().enumerate() {
            if let Some((name, f)) = s {
                scan_v2(i, name, f, &mut meta, &mut tables, &health)?;
            }
        }
        tables.sort_by_key(|t| t.first);
    } else {
        let mut runs: Vec<Vec<Table>> = Vec::new();
        for (i, s) in segs.iter().enumerate() {
            let mut t = Vec::new();
            if let Some((name, f)) = s {
                scan_v1(i, name, f, i + 1 == segs.len(), &mut meta, &mut t, &health);
            }
            runs.push(t);
        }
        number_chunks(runs, &segs, &meta, &mut tables, &health);
    }
    if meta.spc == 0 || meta.bps == 0 {
        return Err("the image has no readable volume information (first segment missing or damaged)".into());
    }
    let chunk = meta.spc * meta.bps;
    if !(512..=1 << 28).contains(&chunk) {
        return Err(format!("implausible chunk size {} in the image", chunk));
    }
    let mut size = meta.sectors * meta.bps;
    let have = tables.iter().map(|t| t.first + t.count as u64).max().unwrap_or(0) * chunk;
    if size == 0 {
        size = meta.chunks.saturating_mul(chunk).max(have);
    }
    if !missing.is_empty() {
        health.lost(format!(
            "segment file(s) {} of the image set are missing: the disk areas they hold read as zeros and evidence in them cannot be seen. Put all segments in one folder.",
            ranges(&missing)
        ));
    }
    if !meta.done && !tables.is_empty() {
        health.lost(format!(
            "the image set has no closing section: it was cut off during acquisition or its last segments are missing (data for {} of {} present)",
            crate::util::human_bytes(have.min(size)),
            crate::util::human_bytes(size)
        ));
    }
    if meta.acquisition_errors > 0 {
        health.note(format!("the acquisition tool recorded {} unreadable sector range(s) on the original disk", meta.acquisition_errors));
    }
    if tables.is_empty() {
        return Err("the image holds no readable chunk table: the file is cut off or damaged; copy it again from the original".into());
    }
    let mut facts = std::mem::take(&mut meta.facts);
    if let Some(ph) = meta.physical {
        facts.push(("Acquired as".into(), if ph { "whole disk".into() } else { "single volume (logical)".into() }));
    }
    facts.push(("Segments".into(), if missing.is_empty() { format!("{}", files.len()) } else { format!("{} present, {} missing", files.len(), missing.len()) }));
    let e = Ewf { segs, tables, chunk, size, cache: BlockCache::new(192 << 20, chunk as usize), health: health.clone() };
    Ok(Image {
        kind: if v2 { Kind::Ewf2 } else { Kind::Ewf },
        src: Arc::new(e),
        health,
        sector: meta.bps as u32,
        files,
        stored: 0,
        facts,
        md5: meta.md5,
        sha1: meta.sha1,
    })
}

fn ranges(v: &[u32]) -> String {
    let mut out: Vec<String> = Vec::new();
    let mut i = 0;
    while i < v.len() {
        let mut j = i;
        while j + 1 < v.len() && v[j + 1] == v[j] + 1 {
            j += 1;
        }
        out.push(if i == j { v[i].to_string() } else { format!("{}-{}", v[i], v[j]) });
        i = j + 1;
    }
    out.join(", ")
}

/// EWF tables carry no chunk numbers: they follow from the order of the tables. A missing
/// segment therefore shifts everything after it, unless its size is known: with one gap,
/// the gap holds the chunks that are missing from the total.
fn number_chunks(runs: Vec<Vec<Table>>, segs: &[Option<(String, FileAt)>], meta: &Meta, out: &mut Vec<Table>, health: &Health) {
    let total = meta.chunks.max(if meta.spc > 0 { meta.sectors.div_ceil(meta.spc) } else { 0 });
    let found: u64 = runs.iter().flatten().map(|t| t.count as u64).sum();
    // contiguous groups of present segments
    let mut groups: Vec<Vec<Table>> = vec![Vec::new()];
    let mut gap_before_first = false;
    let mut prev_missing = false;
    for (i, r) in runs.into_iter().enumerate() {
        if segs[i].is_none() {
            prev_missing = true;
            if i == 0 {
                gap_before_first = true;
            }
            continue;
        }
        if prev_missing && !(groups.len() == 1 && groups[0].is_empty()) {
            groups.push(Vec::new());
        }
        prev_missing = false;
        groups.last_mut().unwrap().extend(r);
    }
    let trailing_gap = prev_missing;
    let ng = groups.len();
    let lost = total.saturating_sub(found);
    let mut at = if gap_before_first && ng == 1 && !trailing_gap { lost } else { 0 };
    let mut unplaced = 0u64;
    for (g, mut tabs) in groups.into_iter().enumerate() {
        let n: u64 = tabs.iter().map(|t| t.count as u64).sum();
        if g > 0 {
            if ng == 2 && !gap_before_first {
                at += lost; // a single gap: its size is known
            } else if g == ng - 1 {
                at = total.saturating_sub(n); // the last group ends at the end of the disk
            } else {
                unplaced += n;
                continue;
            }
        }
        for t in tabs.iter_mut() {
            t.first = at;
            at += t.count as u64;
        }
        out.extend(tabs);
    }
    if unplaced > 0 {
        health.lost(format!("{} chunk(s) between two missing segments cannot be placed on the disk and read as zeros", unplaced));
    }
}

fn desc_ok(d: &[u8]) -> bool {
    d.len() >= DESC as usize && adler32(1, &d[..72]) == le32(d, 72)
}

fn scan_v1(seg: usize, name: &str, f: &FileAt, last_seg: bool, meta: &mut Meta, tables: &mut Vec<Table>, health: &Health) {
    let flen = f.len();
    let mut off = 13u64;
    let mut sectors_end = 0u64;
    let mut prev_table = false;
    let mut guard = 0u32;
    while off + DESC <= flen {
        guard += 1;
        if guard > 2_000_000 {
            break;
        }
        let d = read_vec(f, off, DESC as usize);
        let ty = String::from_utf8_lossy(&d[..16]).trim_end_matches('\0').to_string();
        let known = ["header", "header2", "volume", "disk", "data", "sectors", "table", "table2", "next", "done", "hash", "digest", "error", "error2", "session", "ltree", "ltypes", "xheader", "xhash", "incomplete"].contains(&ty.as_str());
        let mut next = le64(&d, 16);
        let mut size = le64(&d, 24);
        if !desc_ok(&d) || !known {
            if !desc_ok(&d) && known && next > off && next <= flen {
                health.note(format!("{}: checksum of the '{}' section descriptor at offset {} does not match", name, ty, off));
            } else if let Some(n) = resync(f, off + 1, flen) {
                health.note(format!("{}: damaged section descriptor at offset {}; reading continues at the next valid section ({})", name, off, n));
                off = n;
                prev_table = false;
                continue;
            } else {
                health.note(format!("{}: damaged section descriptor at offset {}; the rest of this segment cannot be used", name, off));
                break;
            }
        }
        if size == 0 && next > off {
            size = next - off; // EnCase 1 and some writers leave it empty
        }
        let body = off + DESC;
        let blen = size.saturating_sub(DESC).min(flen.saturating_sub(body));
        match ty.as_str() {
            "header" | "header2" if seg == 0 => header(&read_vec(f, body, (blen as usize).min(1 << 20)), ty == "header2", meta),
            "volume" | "disk" | "data" if meta.bps == 0 => {
                let v = read_vec(f, body, blen.min(1052) as usize);
                if v.len() >= 1052 && adler32(1, &v[..1048]) != le32(&v, 1048) {
                    health.note(format!("{}: checksum of the volume section does not match", name));
                }
                let bps = le32(&v, 12) as u64;
                if (128..=65536).contains(&bps) && le32(&v, 8) > 0 {
                    meta.chunks = le32(&v, 4) as u64;
                    meta.spc = le32(&v, 8) as u64;
                    meta.bps = bps;
                    meta.sectors = if v.len() >= 1052 { le64(&v, 16) } else { le32(&v, 16) as u64 };
                    if v.len() >= 1052 {
                        meta.physical = Some(v[36] & 2 != 0);
                    }
                }
            }
            "sectors" => {
                sectors_end = if next > off && next <= flen { next } else { (off + size).min(flen) };
                prev_table = false;
            }
            "table" | "table2" => {
                let h = read_vec(f, body, 24);
                let mut count = le32(&h, 0);
                let ok = h.len() == 24 && adler32(1, &h[..20]) == le32(&h, 20);
                let room = (blen.saturating_sub(24) / 4).min(u32::MAX as u64) as u32;
                if !ok || count > room {
                    health.note(format!("{}: damaged header of a chunk table at offset {}", name, off));
                    count = count.min(room);
                    if !ok && ty == "table2" && prev_table {
                        count = 0;
                    }
                }
                let base = le64(&h, 8);
                if ty == "table2" && prev_table {
                    if let Some(t) = tables.last_mut() {
                        if ok && t.count != count {
                            // the first copy had a damaged header
                            t.count = count;
                            t.main = (body + 24, base);
                        } else if count > 0 {
                            t.alt = Some((body + 24, base));
                        }
                    }
                } else if count > 0 {
                    let end = if sectors_end > 0 && sectors_end <= off { sectors_end } else { (off + size).min(flen) };
                    tables.push(Table { first: 0, count, seg, main: (body + 24, base), alt: None, end, v2: false, loaded: OnceLock::new() });
                }
                prev_table = ty == "table";
            }
            "hash" => {
                let h = read_vec(f, body, 16);
                if h.len() == 16 && h.iter().any(|&b| b != 0) {
                    meta.md5 = Some(h.try_into().unwrap());
                }
            }
            "digest" => {
                let h = read_vec(f, body, 36);
                if h.len() == 36 {
                    if h[..16].iter().any(|&b| b != 0) {
                        meta.md5 = Some(h[..16].try_into().unwrap());
                    }
                    if h[16..].iter().any(|&b| b != 0) {
                        meta.sha1 = Some(h[16..].try_into().unwrap());
                    }
                }
            }
            "error2" => meta.acquisition_errors += le32(&read_vec(f, body, 4), 0).min(1_000_000),
            "done" => meta.done = true,
            _ => {}
        }
        if ty == "done" || ty == "next" {
            return;
        }
        if next <= off || next > flen {
            next = off + size.max(DESC);
            if next <= off || next > flen {
                break;
            }
        }
        off = next;
    }
    if !last_seg || !meta.done {
        health.note(format!("{}: the segment ends without its closing section (cut off or incomplete copy)", name));
    }
}

/// The next offset at or after `from` that holds a valid section descriptor.
fn resync(f: &FileAt, from: u64, flen: u64) -> Option<u64> {
    const NAMES: [&[u8]; 6] = [b"sectors\0\0\0\0\0\0\0\0\0", b"table\0\0\0\0\0\0\0\0\0\0\0", b"table2\0\0\0\0\0\0\0\0\0\0", b"next\0\0\0\0\0\0\0\0\0\0\0\0", b"done\0\0\0\0\0\0\0\0\0\0\0\0", b"digest\0\0\0\0\0\0\0\0\0\0"];
    let ac = aho_corasick::AhoCorasick::new(NAMES).ok()?;
    let mut at = from;
    while at < flen {
        let b = read_vec(f, at, (4 << 20) + 128);
        for m in ac.find_iter(&b) {
            let d = b.get(m.start()..m.start() + DESC as usize);
            let d = match d {
                Some(d) => d.to_vec(),
                None => read_vec(f, at + m.start() as u64, DESC as usize),
            };
            if desc_ok(&d) {
                return Some(at + m.start() as u64);
            }
        }
        at += 4 << 20;
    }
    None
}

fn inflate_text(d: &[u8]) -> Vec<u8> {
    miniz_oxide::inflate::decompress_to_vec_zlib_with_limit(d, 4 << 20).unwrap_or_else(|_| d.to_vec())
}

fn text_of(b: &[u8]) -> String {
    if b.starts_with(&[0xff, 0xfe]) {
        utf16(&b[2..])
    } else if b.len() > 3 && b[1] == 0 && b[3] == 0 {
        utf16(b)
    } else {
        String::from_utf8_lossy(b).into_owned()
    }
}

fn add_fact(meta: &mut Meta, k: &str, v: &str) {
    let v = v.trim().trim_matches('\0');
    if !v.is_empty() && !meta.facts.iter().any(|(kk, _)| kk == k) {
        meta.facts.push((k.to_string(), v.to_string()));
    }
}

fn when(v: &str) -> String {
    let t = v.trim();
    if let Ok(s) = t.parse::<i64>() {
        if s > 0 {
            return format!("{} UTC", crate::util::fmt_ts(s * 1_000_000));
        }
    }
    // "2002 3 4 10 19 59": UTC or local time, depending on the tool
    let p: Vec<i64> = t.split_whitespace().filter_map(|x| x.parse().ok()).collect();
    if p.len() == 6 {
        return format!("{:04}-{:02}-{:02} {:02}:{:02}:{:02} (as recorded by the acquisition tool)", p[0], p[1], p[2], p[3], p[4], p[5]);
    }
    String::new()
}

/// `header` / `header2`: tab-separated tags and values of the acquisition.
fn header(d: &[u8], _v2: bool, meta: &mut Meta) {
    let t = text_of(&inflate_text(d));
    let lines: Vec<&str> = t.split(['\n', '\r']).filter(|l| !l.is_empty()).collect();
    let Some(i) = lines.iter().position(|l| l.trim() == "main") else { return };
    let (Some(tags), Some(vals)) = (lines.get(i + 1), lines.get(i + 2)) else { return };
    for (k, v) in tags.split('\t').zip(vals.split('\t')) {
        match k.trim() {
            "c" => add_fact(meta, "Case number", v),
            "n" => add_fact(meta, "Evidence number", v),
            "a" => add_fact(meta, "Description", v),
            "e" => add_fact(meta, "Examiner", v),
            "t" => add_fact(meta, "Notes", v),
            "av" => add_fact(meta, "Acquisition tool version", v),
            "ov" => add_fact(meta, "Acquisition platform", v),
            "m" => {
                let w = when(v);
                add_fact(meta, "Acquired", &w)
            }
            _ => {}
        }
    }
}

// ---------------------------------------------------------------- EWF2 (Ex01)

fn scan_v2(seg: usize, name: &str, f: &FileAt, meta: &mut Meta, tables: &mut Vec<Table>, health: &Health) -> Result<(), String> {
    let flen = f.len();
    let h = read_vec(f, 0, 32);
    if le16(&h, 10) == 2 {
        return Err("this Ex01 image uses bzip2 compression, which is not supported; re-acquire or convert it to E01".into());
    }
    // sections are chained from the last descriptor back to the first
    let mut off = flen.saturating_sub(64);
    let mut guard = 0;
    while off >= 32 {
        guard += 1;
        if guard > 2_000_000 {
            break;
        }
        let d = read_vec(f, off, 64);
        if d.len() < 64 || adler32(1, &d[..60]) != le32(&d, 60) {
            health.note(format!("{}: damaged section descriptor at offset {}; earlier sections of this segment cannot be used", name, off));
            break;
        }
        let ty = le32(&d, 0);
        if le32(&d, 4) & 2 != 0 {
            return Err("this Ex01 image is encrypted; decrypt or convert it with EnCase first".into());
        }
        let prev = le64(&d, 8);
        let size = le64(&d, 16);
        let body = off.saturating_sub(size);
        match ty {
            1 | 2 if meta.bps == 0 || meta.spc == 0 => {
                let t = text_of(&inflate_text(&read_vec(f, body, size.min(1 << 20) as usize)));
                object_string(&t, ty == 1, meta);
            }
            4 => {
                let h = read_vec(f, body, 32);
                let count = le32(&h, 8);
                let room = size.saturating_sub(32) / 16;
                if adler32(1, &h[..16.min(h.len())]) != le32(&h, 16) || count as u64 > room {
                    health.note(format!("{}: damaged header of a sector table at offset {}", name, body));
                } else {
                    tables.push(Table { first: le64(&h, 0), count, seg, main: (body + 32, 0), alt: None, end: body, v2: true, loaded: OnceLock::new() });
                }
            }
            5 => meta.acquisition_errors += le32(&read_vec(f, body, 4), 0).min(1_000_000),
            8 => {
                let h = read_vec(f, body, 16);
                if h.len() == 16 {
                    meta.md5 = Some(h.try_into().unwrap());
                }
            }
            9 => {
                let h = read_vec(f, body, 20);
                if h.len() == 20 {
                    meta.sha1 = Some(h.try_into().unwrap());
                }
            }
            15 => meta.done = true,
            _ => {}
        }
        if prev == 0 || prev >= off {
            break;
        }
        off = prev;
    }
    Ok(())
}

fn object_string(t: &str, device: bool, meta: &mut Meta) {
    let lines: Vec<&str> = t.split('\n').map(|l| l.trim_end_matches('\r')).collect();
    let Some(i) = lines.iter().position(|l| l.trim() == "main") else { return };
    let (Some(tags), Some(vals)) = (lines.get(i + 1), lines.get(i + 2)) else { return };
    for (k, v) in tags.split('\t').zip(vals.split('\t')) {
        let n = v.trim().parse::<u64>().unwrap_or(0);
        match (device, k.trim()) {
            (true, "ts") => meta.sectors = n,
            (true, "bp") => meta.bps = n,
            (true, "ph") => meta.physical = Some(n == 1),
            (true, "md") => add_fact(meta, "Drive model", v),
            (false, "sb") => meta.spc = n,
            (false, "tb") => meta.chunks = n,
            (false, "nm") => add_fact(meta, "Description", v),
            (false, "cn") => add_fact(meta, "Case number", v),
            (false, "en") => add_fact(meta, "Evidence number", v),
            (false, "ex") => add_fact(meta, "Examiner", v),
            (false, "nt") => add_fact(meta, "Notes", v),
            (false, "av") => add_fact(meta, "Acquisition tool version", v),
            (false, "os") => add_fact(meta, "Acquisition platform", v),
            (false, "tt") => {
                let w = when(v);
                add_fact(meta, "Acquired", &w)
            }
            _ => {}
        }
    }
}

// ---------------------------------------------------------------- reading

impl Ewf {
    fn entries(&self, t: &Table) -> Arc<Entries> {
        t.loaded
            .get_or_init(|| {
                let Some((name, f)) = &self.segs[t.seg] else { return Arc::new(Entries { v: Vec::new(), overflow: usize::MAX, base: 0, v2: Vec::new() }) };
                let n = t.count as usize;
                if t.v2 {
                    let b = read_vec(f, t.main.0, n * 16 + 4);
                    if adler32(1, &b[..(n * 16).min(b.len())]) != le32(&b, n * 16) {
                        self.health.note(format!("{}: checksum of a sector table does not match", name));
                    }
                    let v2 = b.chunks_exact(16).take(n).map(|c| (le64(c, 0), le32(c, 8), le32(c, 12))).collect();
                    return Arc::new(Entries { v: Vec::new(), overflow: usize::MAX, base: 0, v2 });
                }
                let load = |at: (u64, u64)| -> (Vec<u32>, bool) {
                    let b = read_vec(f, at.0, n * 4 + 4);
                    let v: Vec<u32> = b.chunks_exact(4).take(n).map(|c| u32::from_le_bytes([c[0], c[1], c[2], c[3]])).collect();
                    let ok = v.len() == n && b.len() >= n * 4 + 4 && adler32(1, &b[..n * 4]) == le32(&b, n * 4);
                    (v, ok)
                };
                let (mut v, ok) = load(t.main);
                let mut base = t.main.1;
                if !ok {
                    // SMART images have no entries checksum; accept a table that is consistent
                    match t.alt.map(|a| (load(a), a.1)) {
                        Some(((v2, true), b2)) => {
                            self.health.note(format!("{}: a chunk table failed its checksum; its backup copy was used", name));
                            v = v2;
                            base = b2;
                        }
                        _ => {
                            let sane = v.windows(2).all(|w| (w[1] & 0x7fff_ffff) >= (w[0] & 0x7fff_ffff));
                            if !sane {
                                self.health.note(format!("{}: a chunk table and its backup copy are damaged; chunks it lists may be unreadable", name));
                            }
                        }
                    }
                }
                v.resize(n, 0);
                let mut overflow = usize::MAX;
                for i in 1..n {
                    if (v[i] & 0x7fff_ffff) < (v[i - 1] & 0x7fff_ffff) && v[i] > (v[i - 1] & 0x7fff_ffff) && v[i - 1] & 0x7fff_ffff > 0x7000_0000 {
                        overflow = i;
                        break;
                    }
                }
                Arc::new(Entries { v, overflow, base, v2: Vec::new() })
            })
            .clone()
    }

    /// Decode chunk `n`: its bytes and how many of them are zero because of damage.
    fn load(&self, n: u64) -> (Vec<u8>, u32) {
        let want = clamp(n * self.chunk, self.chunk as usize, self.size);
        let mut out = vec![0u8; want];
        let i = self.tables.partition_point(|t| t.first + t.count as u64 <= n);
        let t = match self.tables.get(i) {
            Some(t) if t.first <= n => t,
            _ => {
                // in a missing segment (already reported as such)
                self.health.bad_bytes.fetch_add(want as u64, Ordering::Relaxed);
                return (out, want as u32);
            }
        };
        let Some((name, f)) = &self.segs[t.seg] else { return (out, want as u32) };
        let ent = self.entries(t);
        let k = (n - t.first) as usize;
        let (off, size, compressed, sum) = if t.v2 {
            let Some(&(off, size, flags)) = ent.v2.get(k) else { return (out, want as u32) };
            if flags & 5 == 5 {
                let pat = off.to_le_bytes();
                for (i, b) in out.iter_mut().enumerate() {
                    *b = pat[i % 8];
                }
                return (out, 0);
            }
            (off, size as u64, flags & 1 != 0, flags & 2 != 0)
        } else {
            let at = |j: usize| -> u64 {
                let r = ent.v[j];
                ent.base + if j >= ent.overflow { r as u64 } else { (r & 0x7fff_ffff) as u64 }
            };
            let off = at(k);
            let next = if k + 1 < ent.v.len() { at(k + 1) } else { t.end };
            let size = next.saturating_sub(off);
            let compressed = if k >= ent.overflow { size != self.chunk + 4 } else { ent.v[k] >> 31 == 1 };
            (off, size, compressed, true)
        };
        let fail = |why: String| {
            self.health.bad(want as u64, || format!("{}: chunk {} (disk offset {}) is unreadable: {}; treated as zeros", name, n, n * self.chunk, why));
        };
        if size == 0 || size > self.chunk * 2 + 4096 || off + size > f.len() {
            fail(if off + size > f.len() { "it lies beyond the end of the segment file".into() } else { format!("implausible stored size {}", size) });
            return (out, want as u32);
        }
        let raw = read_vec(f, off, size as usize);
        if compressed {
            let mut full = vec![0u8; self.chunk as usize];
            let r = miniz_oxide::inflate::decompress_slice_iter_to_slice(&mut full, std::iter::once(&raw[..]), true, false);
            match r {
                Ok(got) if got >= want => {
                    out.copy_from_slice(&full[..want]);
                    (out, 0)
                }
                Ok(got) => {
                    out[..got].copy_from_slice(&full[..got]);
                    let bad = (want - got) as u32;
                    self.health.bad(bad as u64, || format!("{}: chunk {} (disk offset {}) holds only {} of {} bytes", name, n, n * self.chunk, got, want));
                    (out, bad)
                }
                Err(e) => {
                    fail(format!("decompression failed ({:?})", e));
                    (out, want as u32)
                }
            }
        } else {
            let have = (raw.len().saturating_sub(if sum { 4 } else { 0 })).min(self.chunk as usize);
            let m = have.min(want);
            out[..m].copy_from_slice(&raw[..m]);
            if sum && adler32(1, &raw[..have]) != le32(&raw, have) {
                self.health.bad(0, || format!("{}: checksum of chunk {} (disk offset {}) does not match; its data was used as stored", name, n, n * self.chunk));
            }
            if m < want {
                fail(format!("only {} of {} bytes are stored", m, want));
            }
            (out, (want - m) as u32)
        }
    }
}

impl ReadAt for Ewf {
    fn len(&self) -> u64 {
        self.size
    }
    fn read_at(&self, off: u64, buf: &mut [u8]) -> usize {
        let n = clamp(off, buf.len(), self.size);
        let mut done = 0;
        while done < n {
            let at = off + done as u64;
            let c = at / self.chunk;
            let within = (at % self.chunk) as usize;
            let d = self.cache.get(c, || self.load(c));
            let take = d.len().saturating_sub(within).min(n - done);
            if take == 0 {
                break;
            }
            buf[done..done + take].copy_from_slice(&d[within..within + take]);
            done += take;
        }
        n
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn segment_extensions() {
        let n = |e: &str| segment_number_of_ext(e);
        assert_eq!(n("e01"), Some(1));
        assert_eq!(n("e99"), Some(99));
        assert_eq!(n("eaa"), Some(100));
        assert_eq!(n("eaz"), Some(125));
        assert_eq!(n("eba"), Some(126));
        assert_eq!(n("ezz"), Some(775));
        assert_eq!(n("faa"), Some(776));
        assert_eq!(n("ex01"), Some(1));
        assert_eq!(n("exaa"), Some(100));
        assert_eq!(n("eyaa"), Some(776));
        assert_eq!(n("txt"), Some(100 + 15 * 676 + 23 * 26 + 19)); // only trusted with an EWF signature
        assert_eq!(n("01"), None);
        assert_eq!(ranges(&[3, 4, 5, 9]), "3-5, 9");
    }
}
