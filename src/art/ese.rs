//! Reader for ESE ("Jet Blue") databases: SRUDB.dat (System Resource Usage Monitor)
//! and the User Access Logging databases of Windows Server.
//!
//! Reads the catalog, walks table B-trees and decodes fixed, variable and tagged
//! columns, long values and compressed text. Transaction logs are not replayed: a
//! database copied from a running system can lack its last minutes, never more than
//! what was not yet written to the file. A damaged page costs the rows on it.
//! Reference: libyal "Extensible Storage Engine (ESE) Database File format".

use crate::disk::{codec, le16, le32, le64, read_vec, utf16, BlockCache, Src};
use std::collections::HashMap;
use std::sync::Arc;

pub struct Column {
    pub id: u32,
    pub name: String,
    pub ty: u32,
    pub size: u32,
    pub codepage: u32,
}

pub struct Table {
    pub name: String,
    root: u32,
    long_values: u32,
    pub columns: Vec<Column>,
}

pub struct Db {
    f: Src,
    page: usize,
    ext: bool,
    pages: u32,
    pub dirty: bool,
    pub tables: Vec<Table>,
    cache: BlockCache,
    pub bad_pages: std::cell::Cell<u32>,
}

#[derive(Clone, Debug, PartialEq)]
pub enum Val {
    Null,
    Int(i64),
    Real(f64),
    Bytes(Vec<u8>),
    Text(String),
}

impl Val {
    pub fn int(&self) -> i64 {
        match self {
            Val::Int(i) => *i,
            Val::Real(f) => *f as i64,
            _ => 0,
        }
    }
    pub fn text(&self) -> String {
        match self {
            Val::Text(s) => s.clone(),
            Val::Int(i) => i.to_string(),
            Val::Bytes(b) => crate::disk::hex(b),
            Val::Real(f) => f.to_string(),
            Val::Null => String::new(),
        }
    }
    pub fn bytes(&self) -> &[u8] {
        match self {
            Val::Bytes(b) => b,
            _ => &[],
        }
    }
    /// OLE automation date (days since 1899-12-30) or FILETIME, as microseconds since 1970.
    pub fn time(&self) -> i64 {
        match self {
            Val::Real(f) if *f > 0.0 && *f < 3_000_000.0 => ((f - 25569.0) * 86_400_000_000.0).round() as i64,
            Val::Int(i) if *i > 0 => crate::evtxfile::filetime_us(*i as u64),
            _ => crate::util::NO_TS,
        }
    }
}

/// Entries of a page: (flags, key prefix used, data).
struct Page {
    d: Arc<Vec<u8>>,
    flags: u32,
    tags: Vec<(usize, usize, u8)>,
}

impl Db {
    pub fn open(f: Src) -> Result<Db, String> {
        let mut h = read_vec(&*f, 0, 4096);
        if le32(&h, 4) != 0x89ab_cdef {
            // the header has a copy in the next page
            for ps in [4096u64, 8192, 16384, 32768, 2048] {
                h = read_vec(&*f, ps, 4096);
                if le32(&h, 4) == 0x89ab_cdef {
                    break;
                }
            }
        }
        if le32(&h, 4) != 0x89ab_cdef {
            return Err("not an ESE database".into());
        }
        let mut page = le32(&h, 236) as usize;
        if page == 0 {
            page = 4096;
        }
        if !page.is_power_of_two() || !(2048..=32768).contains(&page) {
            return Err("implausible page size".into());
        }
        let ext = le32(&h, 232) >= 0x11 && page >= 16384;
        let pages = (f.len() / page as u64).saturating_sub(2).min(u32::MAX as u64) as u32;
        let mut db = Db { f, page, ext, pages, dirty: le32(&h, 52) != 3, tables: Vec::new(), cache: BlockCache::new(32 << 20, page), bad_pages: Default::default() };
        db.catalog()?;
        Ok(db)
    }

    fn load(&self, n: u32) -> Option<Page> {
        if n == 0 || n > self.pages + 1 {
            return None;
        }
        let d = self.cache.get(n as u64, || (read_vec(&*self.f, (n as u64 + 1) * self.page as u64, self.page), 0));
        if d.len() < self.page {
            return None;
        }
        let head = if self.ext { 80 } else { 40 };
        let flags = le32(&d, 36);
        let nt = le16(&d, 34) as usize;
        if nt > (self.page - head) / 4 {
            return None;
        }
        let mut tags = Vec::with_capacity(nt);
        let mask = if self.ext { 0x7fff } else { 0x1fff };
        for i in 0..nt {
            let t = self.page - 4 * (i + 1);
            let (sz, of) = (le16(&d, t), le16(&d, t + 2));
            let (s, o) = ((sz & mask) as usize, head + (of & mask) as usize);
            if o + s > self.page - 4 * nt {
                tags.push((0, 0, 0));
                continue;
            }
            // large pages keep the entry flags in the top bits of the key size
            let fl = if self.ext { (le16(&d, o) >> 13) as u8 } else { (of >> 13) as u8 };
            tags.push((o, s, fl));
        }
        Some(Page { d, flags, tags })
    }

    /// Walk a tree in key order; `f` gets the full key and the data of each leaf entry.
    fn walk(&self, root: u32, f: &mut dyn FnMut(&[u8], &[u8]) -> bool) {
        let mut stack = vec![root];
        let mut seen = std::collections::HashSet::new();
        while let Some(n) = stack.pop() {
            if !seen.insert(n) {
                continue;
            }
            let Some(p) = self.load(n) else {
                self.bad_pages.set(self.bad_pages.get() + 1);
                continue;
            };
            let d: &[u8] = &p.d;
            let prefix = match p.tags.first() {
                Some(&(o, s, _)) if p.flags & 1 == 0 => &d[o..o + s],
                _ => &[],
            };
            let mut kids = Vec::new();
            for &(o, s, fl) in p.tags.iter().skip(1) {
                let e = &d[o..o + s];
                if s < 2 || fl & 2 != 0 {
                    continue; // deleted
                }
                let mut q = 0;
                let mut key: Vec<u8> = Vec::new();
                if fl & 4 != 0 {
                    let c = (le16(e, 0) & 0x1fff) as usize;
                    key.extend_from_slice(&prefix[..c.min(prefix.len())]);
                    q = 2;
                }
                let kl = (le16(e, q) & 0x1fff) as usize;
                q += 2;
                let Some(k) = e.get(q..q + kl) else { continue };
                key.extend_from_slice(k);
                let data = &e[q + kl..];
                if p.flags & 2 != 0 {
                    if !f(&key, data) {
                        return;
                    }
                } else if data.len() >= 4 {
                    kids.push(le32(data, 0));
                }
            }
            stack.extend(kids.into_iter().rev());
        }
    }

    fn catalog(&mut self) -> Result<(), String> {
        let mut tables: Vec<(u32, Table)> = Vec::new();
        self.walk(4, &mut |_, r| {
            let (nvar, vo) = (r.get(1).copied().unwrap_or(0), le16(r, 2) as usize);
            if nvar < 128 {
                return true;
            }
            let nv = (nvar - 127) as usize;
            let end = le16(r, vo) as usize;
            let name: String = if end & 0x8000 != 0 { String::new() } else { r.get(vo + nv * 2..vo + nv * 2 + end).unwrap_or(&[]).iter().map(|&c| c as char).collect() };
            let (obj, ty, id, x) = (le32(r, 4), le16(r, 8), le32(r, 10), le32(r, 14));
            match ty {
                1 => tables.push((obj, Table { name, root: x, long_values: 0, columns: Vec::new() })),
                2 => {
                    if let Some(t) = tables.iter_mut().find(|t| t.0 == obj) {
                        t.1.columns.push(Column { id, name, ty: x, size: le32(r, 18), codepage: le32(r, 26) });
                    }
                }
                4 => {
                    if let Some(t) = tables.iter_mut().find(|t| t.0 == obj) {
                        t.1.long_values = x;
                    }
                }
                _ => {}
            }
            true
        });
        if tables.is_empty() {
            return Err("its catalog is unreadable".into());
        }
        self.tables = tables.into_iter().map(|t| t.1).collect();
        for t in self.tables.iter_mut() {
            t.columns.sort_by_key(|c| c.id);
        }
        Ok(())
    }

    pub fn table(&self, name: &str) -> Option<&Table> {
        self.tables.iter().find(|t| t.name.eq_ignore_ascii_case(name))
    }

    /// Every row of a table, values in the order of `cols` (missing columns are Null).
    pub fn rows(&self, t: &Table, cols: &[&str], f: &mut dyn FnMut(Vec<Val>) -> bool) {
        let want: Vec<Option<usize>> = cols.iter().map(|c| t.columns.iter().position(|x| x.name.eq_ignore_ascii_case(c))).collect();
        let mut lv: Option<HashMap<Vec<u8>, Vec<u8>>> = None;
        // rows are decoded while walking; long values are only read when one is met
        let mut pending: Vec<Vec<u8>> = Vec::new();
        self.walk(t.root, &mut |_, r| {
            pending.push(r.to_vec());
            true
        });
        for r in &pending {
            let raw = self.record(t, r);
            let mut out = Vec::with_capacity(want.len());
            for w in &want {
                let Some(ci) = w else {
                    out.push(Val::Null);
                    continue;
                };
                let c = &t.columns[*ci];
                out.push(match raw.get(&c.id) {
                    None => Val::Null,
                    Some((b, fl)) => {
                        let mut b = b.to_vec();
                        if fl & 4 != 0 {
                            let m = lv.get_or_insert_with(|| self.long_values(t.long_values));
                            let mut k = b.clone();
                            k.reverse();
                            b = m.get(&k).cloned().unwrap_or_default();
                        } else if fl & 8 != 0 {
                            // multi-valued: the first value
                            let first = (le16(&b, 0) & 0x7fff) as usize;
                            let second = if first > 2 { (le16(&b, 2) & 0x7fff) as usize } else { b.len() };
                            b = b.get(first..second.min(b.len())).unwrap_or(&[]).to_vec();
                        }
                        if fl & 2 != 0 {
                            b = decompress(&b);
                        }
                        value(c, &b)
                    }
                });
            }
            if !f(out) {
                break;
            }
        }
    }

    fn long_values(&self, root: u32) -> HashMap<Vec<u8>, Vec<u8>> {
        let mut m: HashMap<Vec<u8>, Vec<u8>> = HashMap::new();
        if root == 0 {
            return m;
        }
        let mut total = 0usize;
        self.walk(root, &mut |k, d| {
            // key: value id, then the segment's offset; the entry without one is the header
            let idl = if k.len() == 12 || k.len() == 8 && d.len() != 8 { k.len() - 4 } else { k.len() };
            if k.len() > idl {
                total += d.len();
                if total > 512 << 20 {
                    return false;
                }
                let seg = if d.first().is_some_and(|b| b >> 3 == 3) && self.ext { decompress(d) } else { d.to_vec() };
                m.entry(k[..idl].to_vec()).or_default().extend(seg);
            }
            true
        });
        m
    }

    /// Raw column data of a record by column id, with the tagged-value flags.
    fn record<'a>(&self, t: &Table, r: &'a [u8]) -> HashMap<u32, (&'a [u8], u8)> {
        let mut out = HashMap::new();
        if r.len() < 4 {
            return out;
        }
        let (last_fixed, last_var, vo) = (r[0] as u32, r[1] as u32, le16(r, 2) as usize);
        let nulls = vo.saturating_sub((last_fixed as usize).div_ceil(8));
        let mut p = 4;
        for id in 1..=last_fixed {
            let Some(c) = t.columns.iter().find(|c| c.id == id) else { break };
            let n = match c.ty {
                1 | 2 => 1,
                3 | 17 => 2,
                4 | 6 | 14 => 4,
                5 | 7 | 8 | 15 => 8,
                16 => 16,
                _ => c.size as usize,
            };
            let bit = (id - 1) as usize;
            let null = r.get(nulls + bit / 8).map(|b| b >> (bit % 8) & 1 == 1).unwrap_or(true);
            if let (Some(b), false) = (r.get(p..p + n), null) {
                out.insert(id, (b, 0));
            }
            p += n;
        }
        let nv = last_var.saturating_sub(127) as usize;
        let base = vo + nv * 2;
        let mut start = 0;
        for i in 0..nv {
            let e = le16(r, vo + i * 2);
            let end = (e & 0x7fff) as usize;
            if e & 0x8000 == 0 {
                if let Some(b) = r.get(base + start..base + end) {
                    out.insert(128 + i as u32, (b, 0));
                }
                start = end;
            }
        }
        let tag = base + start;
        if tag + 4 > r.len() {
            return out;
        }
        let area = &r[tag..];
        let mask = if self.ext { 0x7fff } else { 0x3fff };
        let first = (le16(area, 2) & mask) as usize;
        let n = first / 4;
        for i in 0..n {
            let (id, o) = (le16(area, i * 4) as u32, le16(area, i * 4 + 2));
            let s = (o & mask) as usize;
            let e = if i + 1 < n { (le16(area, i * 4 + 6) & mask) as usize } else { area.len() };
            let flagged = self.ext || o & 0x4000 != 0;
            let Some(b) = area.get(s..e.max(s)) else { continue };
            if flagged && !b.is_empty() {
                out.insert(id, (&b[1..], b[0]));
            } else {
                out.insert(id, (b, 0));
            }
        }
        out
    }
}

fn decompress(b: &[u8]) -> Vec<u8> {
    let Some(&h) = b.first() else { return Vec::new() };
    match h >> 3 {
        1 | 2 => {
            // 7 bits per character
            let bits = (b.len() - 1) * 8;
            let last = (h & 7) as usize + 1;
            let n = (bits + last).saturating_sub(8) / 7;
            let wide = h >> 3 == 2;
            let mut out = Vec::with_capacity(n * 2);
            for i in 0..n {
                let p = i * 7;
                let w = le16(b, 1 + p / 8) as u32 | if 2 + p / 8 >= b.len() { b.get(1 + p / 8).copied().unwrap_or(0) as u32 } else { 0 };
                out.push((w >> (p % 8) & 0x7f) as u8);
                if wide {
                    out.push(0);
                }
            }
            out
        }
        3 => codec::xpress(b.get(3..).unwrap_or(&[]), le16(b, 1) as usize).unwrap_or_default(),
        _ => b.to_vec(),
    }
}

fn value(c: &Column, b: &[u8]) -> Val {
    match c.ty {
        1 => Val::Int((b.first().copied().unwrap_or(0) != 0) as i64),
        2 => Val::Int(b.first().copied().unwrap_or(0) as i64),
        3 => Val::Int(le16(b, 0) as i16 as i64),
        17 => Val::Int(le16(b, 0) as i64),
        4 => Val::Int(le32(b, 0) as i32 as i64),
        14 => Val::Int(le32(b, 0) as i64),
        5 | 15 => Val::Int(le64(b, 0) as i64),
        6 => Val::Real(f32::from_bits(le32(b, 0)) as f64),
        7 | 8 => Val::Real(f64::from_bits(le64(b, 0))),
        10 | 12 => Val::Text(if c.codepage == 1200 { utf16(b) } else { b.iter().map(|&x| x as char).collect::<String>() }.trim_end_matches('\0').to_string()),
        _ => Val::Bytes(b.to_vec()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn seven_bit_text() {
        // "abc" packed: 61 62 63 -> 7 bits each, 21 bits = 3 bytes, last byte uses 5 bits
        let v = 0x61u32 | 0x62 << 7 | 0x63 << 14;
        let b = [1 << 3 | 4, v as u8, (v >> 8) as u8, (v >> 16) as u8];
        assert_eq!(decompress(&b), b"abc");
        let b = [2 << 3 | 4, v as u8, (v >> 8) as u8, (v >> 16) as u8];
        assert_eq!(decompress(&b), b"a\0b\0c\0");
    }
}
