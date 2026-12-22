//! Native reader for Windows XML event log files (.evtx), no plaso needed.
//!
//! Container: a 4 KiB file header followed by 64 KiB chunks; each chunk holds a
//! string table, a template table and event records whose body is Binary XML
//! (MS-EVEN6 2.2.3). Records are rendered to the same XML that Windows produces
//! (`wevtutil qe <file> /lf:true /f:xml`), so the rule engine sees exactly the
//! fields it gets from plaso's `xml_string`.
//!
//! Chunks are independent (their names and templates live inside the chunk), so
//! they are parsed in parallel by the analysis workers. Every read is bounds
//! checked: a damaged record or chunk is counted and skipped, never a panic.
//! Records left in a chunk's unused space (overwritten or cleared logs) are
//! carved and marked as recovered, like plaso does.

use std::collections::HashMap;
use crate::disk::{FileAt, Src};
use std::path::Path;
use std::rc::Rc;
use std::sync::Arc;

pub const CHUNK_SIZE: usize = 65536;
const FILE_HEADER_SIZE: u64 = 4096;
const RECORD_MAGIC: u32 = 0x0000_2a2a;
const MAX_DEPTH: u32 = 12;
const MAX_VALUES: usize = 4096;

/// An open .evtx file: header checked, chunks read on demand (from several threads if need be).
#[derive(Clone)]
pub struct EvtxFile {
    f: Src,
    pub size: u64,
    pub chunks: u64,
    /// bytes of an incomplete chunk at the end of a truncated file
    pub partial: u64,
    pub version: (u16, u16),
}

impl EvtxFile {
    pub fn open(p: &Path) -> Result<EvtxFile, String> {
        EvtxFile::from_src(Arc::new(FileAt::open(p, Default::default())?))
    }

    pub fn from_src(f: Src) -> Result<EvtxFile, String> {
        let size = f.len();
        let mut h = [0u8; 128];
        if f.read_at(0, &mut h) < 128 {
            return Err("file is shorter than an EVTX header".to_string());
        }
        if &h[0..8] != b"ElfFile\0" {
            return Err("not an EVTX file (signature is not ElfFile)".into());
        }
        let minor = u16::from_le_bytes([h[36], h[37]]);
        let major = u16::from_le_bytes([h[38], h[39]]);
        // Chunks are counted from the file size, not the header: a log that was not
        // closed cleanly (live collection) can hold more chunks than its header says.
        let chunks = size.saturating_sub(FILE_HEADER_SIZE) / CHUNK_SIZE as u64;
        let partial = size.saturating_sub(FILE_HEADER_SIZE) % CHUNK_SIZE as u64;
        Ok(EvtxFile { f, size, chunks, partial, version: (major, minor) })
    }

    /// Read the incomplete chunk at the end of a truncated file, padded with zeros.
    pub fn read_partial(&self, buf: &mut Vec<u8>) -> Result<(), String> {
        buf.clear();
        buf.resize(CHUNK_SIZE, 0);
        let n = (self.partial as usize).min(CHUNK_SIZE);
        if self.f.read_at(FILE_HEADER_SIZE + self.chunks * CHUNK_SIZE as u64, &mut buf[..n]) < n {
            return Err("incomplete chunk: the file is shorter than expected".into());
        }
        Ok(())
    }

    /// Read chunk `i` into `buf` (resized to 64 KiB). Unreadable parts are zero.
    pub fn read_chunk(&self, i: u64, buf: &mut Vec<u8>) -> Result<(), String> {
        buf.clear();
        buf.resize(CHUNK_SIZE, 0);
        if self.f.read_at(FILE_HEADER_SIZE + i * CHUNK_SIZE as u64, buf) < CHUNK_SIZE {
            return Err(format!("chunk {}: the file is shorter than expected", i));
        }
        Ok(())
    }
}

impl EvtxFile {
    /// What identifies a chunk's content: record numbers, sizes and checksums of its header.
    pub fn chunk_key(&self, i: u64) -> Option<[u8; 120]> {
        let mut h = [0u8; 128];
        if self.f.read_at(FILE_HEADER_SIZE + i * CHUNK_SIZE as u64, &mut h) < 128 || &h[..8] != b"ElfChnk\0" {
            return None;
        }
        let mut k = [0u8; 120];
        k.copy_from_slice(&h[8..]);
        Some(k)
    }
}

/// True when the first bytes are an EVTX file header.
pub fn is_evtx(head: &[u8]) -> bool {
    head.starts_with(b"ElfFile\0")
}

/// One event record rendered to XML.
pub struct Record {
    pub id: u64,
    /// Record header time (FILETIME, 100 ns since 1601).
    pub written: u64,
    /// `System/TimeCreated/@SystemTime` (FILETIME), 0 when absent.
    pub created: u64,
    pub xml: String,
    pub recovered: bool,
}

#[derive(Default)]
pub struct ChunkOut {
    pub records: Vec<Record>,
    pub errors: u32,
    pub first_error: String,
    pub bad_header: bool,
    pub unused: bool,
}

impl ChunkOut {
    fn err(&mut self, e: String) {
        self.errors += 1;
        if self.first_error.is_empty() {
            self.first_error = e;
        }
    }
}

/// Parse all records of one chunk; with `recover`, also carve records from the
/// chunk's unused space (and from chunks whose header was wiped).
pub fn parse_chunk(buf: &[u8], recover: bool) -> ChunkOut {
    let mut out = ChunkOut::default();
    if buf.len() < CHUNK_SIZE {
        out.err("short chunk".into());
        return out;
    }
    let mut ctx = Ctx::new(buf);
    // record number -> (created, written) of the records read so far in this chunk
    let mut live: HashMap<u64, (u64, u64)> = HashMap::new();
    let header_ok = &buf[0..8] == b"ElfChnk\0";
    let mut carve_from = 512usize;
    // records found by scanning before this offset are in use (found again after a
    // damaged record); past it they lie in unused space and are "recovered"
    let mut live_end = 0usize;
    if header_ok {
        let free = (rd_u32(buf, 48).unwrap_or(0) as usize).clamp(512, CHUNK_SIZE);
        let mut p = 512usize;
        let mut broke = false;
        while p + 28 <= free {
            if rd_u32(buf, p) != Some(RECORD_MAGIC) {
                out.err(format!("record signature missing at chunk offset {}", p));
                broke = true;
                break;
            }
            let size = rd_u32(buf, p + 4).unwrap_or(0) as usize;
            if size < 28 || p + size > CHUNK_SIZE || rd_u32(buf, p + size - 4) != Some(size as u32) {
                out.err(format!("record at chunk offset {} has an invalid size", p));
                broke = true;
                break;
            }
            match ctx.record(p, size, false) {
                Ok(r) => {
                    live.insert(r.id, (r.created, r.written));
                    out.records.push(r);
                }
                Err(e) => out.err(format!("record {}: {}", rd_u64(buf, p + 8).unwrap_or(0), e)),
            }
            p += size;
        }
        // after a damaged record, scanning resumes right there so later records survive
        carve_from = if broke { p + 8 } else { free.max(p) };
        live_end = free;
    } else if buf.iter().all(|&b| b == 0) {
        out.unused = true;
        return out;
    } else {
        out.bad_header = true;
        if !recover {
            return out;
        }
    }
    if recover {
        // carve: 8-byte aligned "**\0\0" + size, with the size repeated at the end
        let mut p = (carve_from + 7) & !7;
        while p + 28 <= CHUNK_SIZE {
            if rd_u32(buf, p) == Some(RECORD_MAGIC) {
                let size = rd_u32(buf, p + 4).unwrap_or(0) as usize;
                if size >= 32 && size % 8 == 0 && p + size <= CHUNK_SIZE && rd_u32(buf, p + size - 4) == Some(size as u32) {
                    if let Ok(r) = ctx.record(p, size, p >= live_end) {
                        // a carved record is kept only when it renders as an event whose
                        // EventRecordID matches its header: stale references fail this
                        if (r.created != 0 || r.written != 0) && r.xml.contains(&format!("<EventRecordID>{}</EventRecordID>", r.id)) {
                            // an older copy of a record already read (same number and times) adds
                            // nothing; a different event under a reused number (the log was
                            // cleared and restarted its numbering) is kept
                            if live.get(&r.id) != Some(&(r.created, r.written)) {
                                live.insert(r.id, (r.created, r.written));
                                out.records.push(r);
                            }
                            p += size;
                            continue;
                        }
                    }
                }
            }
            p += 8;
        }
    }
    out
}

// ---------------------------------------------------------------------------
// Binary XML
// ---------------------------------------------------------------------------

/// A substitution value: type and its bytes in the chunk.
#[derive(Clone, Copy)]
struct Val {
    ty: u8,
    off: usize,
    len: usize,
}

enum Tok {
    Open(Rc<str>),
    Attr(Rc<str>),
    CloseStart,
    CloseEmpty,
    End,
    Text(String),
    CharRef(u16),
    Entity(Rc<str>),
    CData(String),
    Pi(Rc<str>, String),
    Sub { idx: u16, optional: bool },
    Inst { def: u32, vals: Vec<Val> },
}

struct Ctx<'a> {
    b: &'a [u8],
    names: HashMap<u32, Rc<str>>,
    templates: HashMap<u32, Rc<Vec<Tok>>>,
    created: u64,
}

impl<'a> Ctx<'a> {
    fn new(b: &'a [u8]) -> Ctx<'a> {
        Ctx { b, names: HashMap::new(), templates: HashMap::new(), created: 0 }
    }

    fn record(&mut self, p: usize, size: usize, recovered: bool) -> Result<Record, String> {
        let id = rd_u64(self.b, p + 8).ok_or("truncated header")?;
        let written = rd_u64(self.b, p + 16).ok_or("truncated header")?;
        self.created = 0;
        let toks = self.tokenize(p + 24, p + size - 4, false, 0)?;
        let mut xml = String::with_capacity(1536);
        self.render(&toks, &[], &mut xml, 0)?;
        if !xml.starts_with('<') {
            return Err("record body is not an XML element".into());
        }
        Ok(Record { id, written, created: self.created, xml, recovered })
    }

    fn name_at(&mut self, off: u32) -> Result<Rc<str>, String> {
        if let Some(n) = self.names.get(&off) {
            return Ok(n.clone());
        }
        let o = off as usize;
        let len = rd_u16(self.b, o + 6).ok_or("name offset outside the chunk")? as usize;
        let s = utf16(self.b, o + 8, len * 2).ok_or("name outside the chunk")?;
        // a name is NUL-terminated and a valid XML name; anything else means the
        // reference points at overwritten data (typical for carved records)
        if rd_u16(self.b, o + 8 + len * 2) != Some(0) || !xml_name(&s) {
            return Err(format!("invalid element or attribute name at chunk offset {}", off));
        }
        let rc: Rc<str> = Rc::from(s.as_str());
        self.names.insert(off, rc.clone());
        Ok(rc)
    }

    /// Name reference: chunk offset, with the name stored inline when it is defined here.
    fn name_ref(&mut self, p: &mut usize) -> Result<Rc<str>, String> {
        let off = rd_u32(self.b, *p).ok_or("truncated name reference")?;
        *p += 4;
        if off as usize == *p {
            let len = rd_u16(self.b, *p + 6).ok_or("truncated inline name")? as usize;
            *p += 10 + len * 2;
        }
        self.name_at(off)
    }

    fn template(&mut self, def: u32, depth: u32) -> Result<Rc<Vec<Tok>>, String> {
        if let Some(t) = self.templates.get(&def) {
            return Ok(t.clone());
        }
        let d = def as usize;
        let size = rd_u32(self.b, d + 20).ok_or("template definition outside the chunk")? as usize;
        let start = d + 24;
        if start + size > self.b.len() {
            return Err("template definition runs past the chunk".into());
        }
        // a definition is a BinXML fragment: fragment header, then an element
        if self.b.get(start..start + 5).map(|h| h[0] == 0x0f && (h[4] & 0xbf) == 0x01) != Some(true) {
            return Err(format!("no template definition at chunk offset {}", def));
        }
        let toks = Rc::new(self.tokenize(start, start + size, true, depth + 1)?);
        self.templates.insert(def, toks.clone());
        Ok(toks)
    }

    fn tokenize(&mut self, mut p: usize, end: usize, dep_id: bool, depth: u32) -> Result<Vec<Tok>, String> {
        if depth > MAX_DEPTH {
            return Err("BinXML nested too deeply".into());
        }
        let end = end.min(self.b.len());
        let mut toks = Vec::new();
        while p < end {
            let t = self.b[p];
            p += 1;
            match t {
                0x00 => break,
                0x0f => p += 3,
                0x0c => {
                    p += 1;
                    p += 4; // template id
                    let def = rd_u32(self.b, p).ok_or("truncated template instance")?;
                    p += 4;
                    if def as usize == p {
                        let size = rd_u32(self.b, p + 20).ok_or("truncated template definition")? as usize;
                        p += 24 + size;
                    }
                    let n = rd_u32(self.b, p).ok_or("truncated substitution count")? as usize;
                    p += 4;
                    if n > MAX_VALUES {
                        return Err(format!("implausible substitution count {}", n));
                    }
                    let mut vals = Vec::with_capacity(n);
                    let mut off = p + n * 4;
                    for k in 0..n {
                        let len = rd_u16(self.b, p + k * 4).ok_or("truncated substitution table")? as usize;
                        let ty = *self.b.get(p + k * 4 + 2).ok_or("truncated substitution table")?;
                        vals.push(Val { ty, off, len });
                        off += len;
                    }
                    if off > self.b.len() {
                        return Err("substitution values run past the chunk".into());
                    }
                    p = off;
                    toks.push(Tok::Inst { def, vals });
                }
                0x01 | 0x41 => {
                    if dep_id {
                        p += 2;
                    }
                    p += 4; // data size
                    let name = self.name_ref(&mut p)?;
                    if t == 0x41 {
                        p += 4;
                    }
                    toks.push(Tok::Open(name));
                }
                0x02 => toks.push(Tok::CloseStart),
                0x03 => toks.push(Tok::CloseEmpty),
                0x04 => toks.push(Tok::End),
                0x05 | 0x45 => {
                    let ty = *self.b.get(p).ok_or("truncated value")?;
                    p += 1;
                    if ty != 0x01 {
                        return Err(format!("value token of type 0x{:02x} is not supported", ty));
                    }
                    let n = rd_u16(self.b, p).ok_or("truncated value")? as usize;
                    p += 2;
                    toks.push(Tok::Text(utf16(self.b, p, n * 2).ok_or("value outside the chunk")?));
                    p += n * 2;
                }
                0x06 | 0x46 => {
                    let n = self.name_ref(&mut p)?;
                    toks.push(Tok::Attr(n));
                }
                0x07 | 0x47 => {
                    let n = rd_u16(self.b, p).ok_or("truncated CDATA")? as usize;
                    p += 2;
                    toks.push(Tok::CData(utf16(self.b, p, n * 2).ok_or("CDATA outside the chunk")?));
                    p += n * 2;
                }
                0x08 | 0x48 => {
                    toks.push(Tok::CharRef(rd_u16(self.b, p).ok_or("truncated character reference")?));
                    p += 2;
                }
                0x09 | 0x49 => {
                    let n = self.name_ref(&mut p)?;
                    toks.push(Tok::Entity(n));
                }
                0x0a => {
                    let n = self.name_ref(&mut p)?;
                    toks.push(Tok::Pi(n, String::new()));
                }
                0x0b => {
                    let n = rd_u16(self.b, p).ok_or("truncated PI data")? as usize;
                    p += 2;
                    let d = utf16(self.b, p, n * 2).ok_or("PI data outside the chunk")?;
                    p += n * 2;
                    if let Some(Tok::Pi(_, data)) = toks.last_mut() {
                        *data = d;
                    }
                }
                0x0d | 0x0e => {
                    let idx = rd_u16(self.b, p).ok_or("truncated substitution")?;
                    p += 3; // index + value type
                    toks.push(Tok::Sub { idx, optional: t == 0x0e });
                }
                _ => return Err(format!("invalid BinXML token 0x{:02x} at chunk offset {}", t, p - 1)),
            }
        }
        Ok(toks)
    }

    fn render(&mut self, toks: &[Tok], vals: &[Val], out: &mut String, depth: u32) -> Result<(), String> {
        if depth > MAX_DEPTH {
            return Err("BinXML nested too deeply".into());
        }
        let mut stack: Vec<Rc<str>> = Vec::new();
        let mut i = 0;
        while i < toks.len() {
            match &toks[i] {
                Tok::Open(n) => {
                    // `<Data>%n</Data>` whose value is an array: Windows writes the
                    // element once per item (classic events keep their inserts so)
                    if let Some(j) = (i + 1..toks.len()).find(|&j| !matches!(toks[j], Tok::Attr(_) | Tok::Text(_) | Tok::Sub { .. } | Tok::CharRef(_) | Tok::Entity(_))) {
                        if let (Some(Tok::CloseStart), Some(Tok::Sub { idx, optional }), Some(Tok::End)) = (toks.get(j), toks.get(j + 1), toks.get(j + 2)) {
                            // an element whose only content is an empty optional value is left out
                            let v = vals.get(*idx as usize).copied();
                            if *optional && v.map(|v| v.ty == 0 || v.len == 0).unwrap_or(true) {
                                i = j + 3;
                                continue;
                            }
                            if let Some(val) = v.filter(|v| v.ty & 0x80 != 0) {
                                let b = self.b.get(val.off..val.off + val.len).ok_or("value outside the chunk")?;
                                let mut items = array_items(val.ty & 0x7f, b);
                                if items.is_empty() {
                                    items.push(String::new());
                                }
                                for it in &items {
                                    self.render(&toks[i..=j], vals, out, depth + 1)?;
                                    esc(it, out, false);
                                    out.push_str("</");
                                    out.push_str(n);
                                    out.push('>');
                                }
                                i = j + 3;
                                continue;
                            }
                        }
                    }
                    out.push('<');
                    out.push_str(n);
                    stack.push(n.clone());
                }
                Tok::Attr(n) => {
                    // the attribute's value is the run of value tokens that follows
                    let mut j = i + 1;
                    while j < toks.len() && matches!(toks[j], Tok::Text(_) | Tok::Sub { .. } | Tok::CharRef(_) | Tok::Entity(_)) {
                        j += 1;
                    }
                    let mut v = String::new();
                    let mut present = j == i + 1;
                    for t in &toks[i + 1..j] {
                        match t {
                            Tok::Text(s) => {
                                esc(s, &mut v, true);
                                present = true;
                            }
                            Tok::CharRef(c) => {
                                v.push_str(&format!("&#{};", c));
                                present = true;
                            }
                            Tok::Entity(e) => {
                                v.push('&');
                                v.push_str(e);
                                v.push(';');
                                present = true;
                            }
                            Tok::Sub { idx, optional } => {
                                if let Some(val) = vals.get(*idx as usize) {
                                    if val.ty == 0x11 && n.as_ref() == "SystemTime" && stack.last().map(|e| e.as_ref() == "TimeCreated").unwrap_or(false) {
                                        self.created = rd_u64(self.b, val.off).unwrap_or(0);
                                    }
                                    if !(*optional && (val.ty == 0 || val.len == 0)) {
                                        self.value(*val, &mut v, true, depth)?;
                                        present = true;
                                    }
                                } else if !optional {
                                    present = true;
                                }
                            }
                            _ => {}
                        }
                    }
                    if present {
                        out.push(' ');
                        out.push_str(n);
                        out.push_str("='");
                        out.push_str(&v);
                        out.push('\'');
                    }
                    i = j;
                    continue;
                }
                Tok::CloseStart => out.push('>'),
                Tok::CloseEmpty => {
                    out.push_str("/>");
                    stack.pop();
                }
                Tok::End => {
                    if let Some(n) = stack.pop() {
                        out.push_str("</");
                        out.push_str(&n);
                        out.push('>');
                    }
                }
                Tok::Text(s) => esc(s, out, false),
                Tok::CharRef(c) => out.push_str(&format!("&#{};", c)),
                Tok::Entity(e) => {
                    out.push('&');
                    out.push_str(e);
                    out.push(';');
                }
                Tok::CData(s) => {
                    out.push_str("<![CDATA[");
                    out.push_str(s);
                    out.push_str("]]>");
                }
                Tok::Pi(t, d) => {
                    out.push_str("<?");
                    out.push_str(t);
                    if !d.is_empty() {
                        out.push(' ');
                        out.push_str(d);
                    }
                    out.push_str("?>");
                }
                Tok::Sub { idx, .. } => {
                    if let Some(val) = vals.get(*idx as usize) {
                        self.value(*val, out, false, depth)?;
                    }
                }
                Tok::Inst { def, vals: iv } => {
                    let t = self.template(*def, depth)?;
                    self.render(&t, iv, out, depth + 1)?;
                }
            }
            i += 1;
        }
        Ok(())
    }

    /// Render one substitution value the way Windows does.
    fn value(&mut self, v: Val, out: &mut String, attr: bool, depth: u32) -> Result<(), String> {
        let b = self.b.get(v.off..v.off + v.len).ok_or("value outside the chunk")?;
        if v.ty == 0x21 {
            // nested Binary XML (e.g. UserData, some EventData)
            let toks = self.tokenize(v.off, v.off + v.len, false, depth + 1)?;
            return self.render(&toks, &[], out, depth + 1);
        }
        if v.ty & 0x80 != 0 {
            let items = array_items(v.ty & 0x7f, b);
            for (k, it) in items.iter().enumerate() {
                if k > 0 {
                    out.push_str(", ");
                }
                esc(it, out, attr);
            }
            return Ok(());
        }
        let s = scalar(v.ty, b);
        esc(&s, out, attr);
        Ok(())
    }
}

fn array_items(ty: u8, b: &[u8]) -> Vec<String> {
    match ty {
        // each item is NUL-terminated: drop the final terminator only, so empty items survive
        0x01 => {
            let s = utf16(b, 0, b.len()).unwrap_or_default();
            let s = s.strip_suffix('\0').unwrap_or(&s);
            if s.is_empty() && b.len() < 2 {
                return Vec::new();
            }
            s.split('\0').map(|x| x.to_string()).collect()
        }
        0x02 => {
            let t = b.strip_suffix(&[0]).unwrap_or(b);
            if t.is_empty() && b.is_empty() {
                return Vec::new();
            }
            t.split(|&c| c == 0).map(ansi).collect()
        }
        _ => {
            let w = match ty {
                0x03 | 0x04 => 1,
                0x05 | 0x06 => 2,
                0x07 | 0x08 | 0x0b | 0x0d | 0x14 => 4,
                0x09 | 0x0a | 0x0c | 0x11 | 0x15 => 8,
                0x0f | 0x12 => 16,
                0x10 => {
                    if b.len() % 8 == 0 {
                        8
                    } else {
                        4
                    }
                }
                _ => 0,
            };
            if w == 0 {
                return vec![hex_upper(b)];
            }
            b.chunks(w).filter(|c| c.len() == w).map(|c| scalar(ty, c)).collect()
        }
    }
}

fn scalar(ty: u8, b: &[u8]) -> String {
    let u = |n: usize| -> u64 {
        let mut x = [0u8; 8];
        let k = n.min(b.len());
        x[..k].copy_from_slice(&b[..k]);
        u64::from_le_bytes(x)
    };
    match ty {
        0x00 => String::new(),
        // a string ends at its first NUL, as in Windows' rendering
        0x01 => {
            let s = utf16(b, 0, b.len()).unwrap_or_default();
            s.split('\0').next().unwrap_or("").to_string()
        }
        0x02 => {
            let t = b.split(|&c| c == 0).next().unwrap_or(b);
            ansi(t)
        }
        0x03 => (u(1) as u8 as i8).to_string(),
        0x04 => (u(1) as u8).to_string(),
        0x05 => (u(2) as u16 as i16).to_string(),
        0x06 => (u(2) as u16).to_string(),
        0x07 => (u(4) as u32 as i32).to_string(),
        0x08 => (u(4) as u32).to_string(),
        0x09 => (u(8) as i64).to_string(),
        0x0a => u(8).to_string(),
        0x0b => f32::from_bits(u(4) as u32).to_string(),
        0x0c => f64::from_bits(u(8)).to_string(),
        0x0d => (if u(4) != 0 { "true" } else { "false" }).to_string(),
        0x0e => hex_upper(b),
        0x0f => {
            if b.len() < 16 {
                return hex_upper(b);
            }
            format!(
                "{{{:08x}-{:04x}-{:04x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}}}",
                u32::from_le_bytes([b[0], b[1], b[2], b[3]]),
                u16::from_le_bytes([b[4], b[5]]),
                u16::from_le_bytes([b[6], b[7]]),
                b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]
            )
        }
        0x10 => format!("0x{:x}", if b.len() >= 8 { u(8) } else { u(4) }),
        0x11 => filetime_iso(u(8)),
        0x12 => {
            if b.len() < 16 {
                return hex_upper(b);
            }
            let w = |i: usize| u16::from_le_bytes([b[i * 2], b[i * 2 + 1]]);
            format!("{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{:03}0000Z", w(0), w(1), w(3), w(4), w(5), w(6), w(7))
        }
        0x13 => sid(b),
        0x14 => format!("0x{:x}", u(4) as u32),
        0x15 => format!("0x{:x}", u(8)),
        0x20 => format!("0x{:x}", u(b.len().min(8))),
        0x23 => utf16(b, 0, b.len()).unwrap_or_default(),
        _ => hex_upper(b),
    }
}

fn sid(b: &[u8]) -> String {
    if b.len() < 8 {
        return hex_upper(b);
    }
    let rev = b[0];
    let n = b[1] as usize;
    let auth = b[2..8].iter().fold(0u64, |a, &x| (a << 8) | x as u64);
    let mut s = if auth < (1u64 << 32) { format!("S-{}-{}", rev, auth) } else { format!("S-{}-0x{:012X}", rev, auth) };
    for k in 0..n {
        let o = 8 + k * 4;
        if o + 4 > b.len() {
            break;
        }
        s.push_str(&format!("-{}", u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]])));
    }
    s
}

/// FILETIME → `YYYY-MM-DDTHH:MM:SS.fffffffZ` (as Windows renders it).
pub fn filetime_iso(ft: u64) -> String {
    let secs = (ft / 10_000_000) as i64 - 11_644_473_600;
    let frac = ft % 10_000_000;
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    let (y, m, d) = civil_from_days(days);
    format!("{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{:07}Z", y, m, d, rem / 3600, (rem % 3600) / 60, rem % 60, frac)
}

/// FILETIME → microseconds since the Unix epoch, rounded half up like plaso
/// (dfdatetime), so native and plaso timelines carry identical timestamps.
pub fn filetime_us(ft: u64) -> i64 {
    (ft / 10 + u64::from(ft % 10 >= 5)) as i64 - 11_644_473_600_000_000
}

fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

/// XML 1.0 name: a letter, '_' or ':' first, then letters, digits, '.', '-', '_', ':'.
fn xml_name(s: &str) -> bool {
    let mut it = s.chars();
    match it.next() {
        Some(c) if c.is_alphabetic() || c == '_' || c == ':' => {}
        _ => return false,
    }
    s.chars().count() <= 256 && it.all(|c| c.is_alphanumeric() || matches!(c, '.' | '-' | '_' | ':' | '\u{b7}'))
}

fn esc(s: &str, out: &mut String, attr: bool) {
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '\'' if attr => out.push_str("&apos;"),
            '"' if attr => out.push_str("&quot;"),
            _ => out.push(c),
        }
    }
}

fn hex_upper(b: &[u8]) -> String {
    let mut s = String::with_capacity(b.len() * 2);
    for x in b {
        s.push_str(&format!("{:02X}", x));
    }
    s
}

/// ANSI string value: Windows' event log API maps every byte to the code point
/// of the same value (ISO-8859-1), so LateralTrace does the same.
fn ansi(b: &[u8]) -> String {
    b.iter().map(|&c| c as char).collect()
}

fn utf16(b: &[u8], off: usize, len: usize) -> Option<String> {
    let s = b.get(off..off.checked_add(len)?)?;
    let units: Vec<u16> = s.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
    Some(String::from_utf16_lossy(&units))
}

fn rd_u16(b: &[u8], o: usize) -> Option<u16> {
    Some(u16::from_le_bytes(b.get(o..o + 2)?.try_into().ok()?))
}
fn rd_u32(b: &[u8], o: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(o..o + 4)?.try_into().ok()?))
}
fn rd_u64(b: &[u8], o: usize) -> Option<u64> {
    Some(u64::from_le_bytes(b.get(o..o + 8)?.try_into().ok()?))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats() {
        assert_eq!(filetime_iso(132_000_000_000_000_000), "2019-04-17T18:40:00.0000000Z");
        assert_eq!(filetime_us(116_444_736_000_000_000), 0);
        assert_eq!(filetime_us(116_444_736_000_000_004), 0);
        assert_eq!(filetime_us(116_444_736_000_000_005), 1);
        let s = [1u8, 2, 0, 0, 0, 0, 0, 5, 32, 0, 0, 0, 0x20, 0x02, 0, 0];
        assert_eq!(sid(&s), "S-1-5-32-544");
        let g = [0x25u8, 0x96, 0x84, 0x54, 0x78, 0x54, 0x94, 0x49, 0xa5, 0xba, 0x3e, 0x3b, 0x03, 0x28, 0xc3, 0x0d];
        assert_eq!(scalar(0x0f, &g), "{54849625-5478-4994-a5ba-3e3b0328c30d}");
        assert_eq!(scalar(0x15, &0x3e7u64.to_le_bytes()), "0x3e7");
        assert_eq!(ansi(&[0x80, b'a', 0xe9]), "\u{80}aé");
        let arr: Vec<u8> = "\0 Reason\0 [CLIENT]\0".encode_utf16().flat_map(|u| u.to_le_bytes()).collect();
        assert_eq!(array_items(0x01, &arr), vec!["", " Reason", " [CLIENT]"]);
        let arr: Vec<u8> = "a\0\0".encode_utf16().flat_map(|u| u.to_le_bytes()).collect();
        assert_eq!(array_items(0x01, &arr), vec!["a", ""]);
    }

    #[test]
    fn damaged_chunks_do_not_panic() {
        let mut c = vec![0u8; CHUNK_SIZE];
        c[..8].copy_from_slice(b"ElfChnk\0");
        c[48..52].copy_from_slice(&(CHUNK_SIZE as u32).to_le_bytes());
        for i in 0..2000 {
            c[512 + i] = (i * 31 % 251) as u8;
        }
        c[512..516].copy_from_slice(&RECORD_MAGIC.to_le_bytes());
        c[516..520].copy_from_slice(&64u32.to_le_bytes());
        c[572..576].copy_from_slice(&64u32.to_le_bytes());
        let o = parse_chunk(&c, true);
        assert!(o.errors > 0 || o.records.is_empty());
        assert!(parse_chunk(&vec![0u8; CHUNK_SIZE], true).unused);
    }
}
