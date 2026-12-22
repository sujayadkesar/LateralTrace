//! Minimal, read-only SQLite 3 file reader (pure Rust, no C compiler needed).
//! Supports what plaso storage files need: the schema table and full scans of
//! rowid tables (interior/leaf table b-tree pages with overflow chains).
//! Format reference: https://www.sqlite.org/fileformat2.html

use crate::disk::{read_vec, FileAt, Src};
use std::io;
use std::path::Path;
use std::sync::Arc;

#[derive(Debug, Clone)]
pub enum Val {
    Null,
    Int(i64),
    Real(f64),
    Text(Vec<u8>),
    Blob(Vec<u8>),
}

impl Val {
    pub fn as_i64(&self) -> Option<i64> {
        match self {
            Val::Int(v) => Some(*v),
            Val::Real(f) => Some(*f as i64),
            Val::Text(t) => std::str::from_utf8(t).ok()?.trim().parse().ok(),
            _ => None,
        }
    }
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Val::Text(t) | Val::Blob(t) => std::str::from_utf8(t).ok(),
            _ => None,
        }
    }
    pub fn bytes(&self) -> Option<&[u8]> {
        match self {
            Val::Text(t) | Val::Blob(t) => Some(t),
            _ => None,
        }
    }
}

pub struct Db {
    f: Src,
    page_size: usize,
    usable: usize,
    npages: u64,
}

pub struct TableInfo {
    pub name: String,
    pub root: u32,
    #[allow(dead_code)]
    pub sql: String,
    pub columns: Vec<String>,
}

fn bad(msg: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg.to_string())
}

/// Read a SQLite varint; returns (value, bytes consumed).
fn varint(b: &[u8]) -> (i64, usize) {
    let mut v: u64 = 0;
    for i in 0..9 {
        if i >= b.len() {
            return (v as i64, i.max(1));
        }
        let c = b[i];
        if i == 8 {
            v = (v << 8) | c as u64;
            return (v as i64, 9);
        }
        v = (v << 7) | (c & 0x7f) as u64;
        if c & 0x80 == 0 {
            return (v as i64, i + 1);
        }
    }
    (v as i64, 9)
}

impl Db {
    pub fn open(path: &Path) -> io::Result<Db> {
        Db::from_src(Arc::new(FileAt::open(path, Default::default()).map_err(|e| io::Error::other(e))?))
    }

    pub fn from_src(f: Src) -> io::Result<Db> {
        let hdr = read_vec(&*f, 0, 100);
        if hdr.len() < 100 || &hdr[0..16] != b"SQLite format 3\0" {
            return Err(bad("not a SQLite 3 database"));
        }
        let ps = u16::from_be_bytes([hdr[16], hdr[17]]) as usize;
        let page_size = if ps == 1 { 65536 } else { ps };
        if page_size < 512 || !page_size.is_power_of_two() {
            return Err(bad("invalid page size"));
        }
        let reserved = hdr[20] as usize;
        let enc = u32::from_be_bytes([hdr[56], hdr[57], hdr[58], hdr[59]]);
        if enc > 1 {
            return Err(bad("only UTF-8 SQLite databases are supported"));
        }
        let len = f.len();
        Ok(Db { f, page_size, usable: page_size - reserved, npages: len / page_size as u64 })
    }

    fn page(&self, n: u32) -> io::Result<Vec<u8>> {
        if n == 0 || n as u64 > self.npages {
            return Err(bad("page number out of range"));
        }
        let mark = crate::disk::damage_mark();
        let buf = read_vec(&*self.f, (n as u64 - 1) * self.page_size as u64, self.page_size);
        if buf.len() < self.page_size || crate::disk::damage_mark() != mark {
            return Err(bad("a page could not be read"));
        }
        Ok(buf)
    }

    /// Tables from sqlite_master.
    pub fn tables(&self) -> io::Result<Vec<TableInfo>> {
        let mut out = Vec::new();
        self.scan(1, |_rowid, vals| {
            // type, name, tbl_name, rootpage, sql
            if vals.len() >= 5 && vals[0].as_str() == Some("table") {
                let name = vals[1].as_str().unwrap_or("").to_string();
                let root = vals[3].as_i64().unwrap_or(0) as u32;
                let sql = vals[4].as_str().unwrap_or("").to_string();
                let columns = parse_columns(&sql);
                out.push(TableInfo { name, root, sql, columns });
            }
            true
        })?;
        Ok(out)
    }

    /// Full scan of a rowid table in rowid order. Callback returns false to stop.
    pub fn scan<F: FnMut(i64, Vec<Val>) -> bool>(&self, root: u32, mut cb: F) -> io::Result<()> {
        let mut stack: Vec<u32> = vec![root];
        // Depth-first, children in order. We push right-to-left so they pop left-to-right.
        let mut guard: u64 = 0;
        while let Some(pn) = stack.pop() {
            guard += 1;
            if guard > self.npages * 2 + 16 {
                return Err(bad("b-tree loop detected"));
            }
            let page = self.page(pn)?;
            let off = if pn == 1 { 100 } else { 0 };
            let kind = page[off];
            let ncells = u16::from_be_bytes([page[off + 3], page[off + 4]]) as usize;
            match kind {
                0x05 => {
                    let right = u32::from_be_bytes([page[off + 8], page[off + 9], page[off + 10], page[off + 11]]);
                    let mut children = Vec::with_capacity(ncells + 1);
                    for i in 0..ncells {
                        let p = off + 12 + i * 2;
                        let cell = u16::from_be_bytes([page[p], page[p + 1]]) as usize;
                        if cell + 4 > page.len() {
                            return Err(bad("corrupt interior cell"));
                        }
                        children.push(u32::from_be_bytes([page[cell], page[cell + 1], page[cell + 2], page[cell + 3]]));
                    }
                    children.push(right);
                    for c in children.into_iter().rev() {
                        stack.push(c);
                    }
                }
                0x0D => {
                    for i in 0..ncells {
                        let p = off + 8 + i * 2;
                        let cell = u16::from_be_bytes([page[p], page[p + 1]]) as usize;
                        if cell >= page.len() {
                            return Err(bad("corrupt leaf cell"));
                        }
                        let (psize, n1) = varint(&page[cell..]);
                        let (rowid, n2) = varint(&page[cell + n1..]);
                        let start = cell + n1 + n2;
                        let payload = self.payload(&page, start, psize as usize)?;
                        let vals = decode_record(&payload);
                        if !cb(rowid, vals) {
                            return Ok(());
                        }
                    }
                }
                _ => return Err(bad("unexpected page type in table b-tree")),
            }
        }
        Ok(())
    }

    fn payload(&self, page: &[u8], start: usize, p: usize) -> io::Result<Vec<u8>> {
        let u = self.usable;
        let x = u - 35;
        if p <= x {
            let end = (start + p).min(page.len());
            return Ok(page[start..end].to_vec());
        }
        let m = ((u - 12) * 32 / 255) - 23;
        let k = m + ((p - m) % (u - 4));
        let local = if k <= x { k } else { m };
        let mut out = Vec::with_capacity(p);
        let lend = (start + local).min(page.len());
        out.extend_from_slice(&page[start..lend]);
        if lend + 4 > page.len() {
            return Err(bad("corrupt overflow pointer"));
        }
        let mut next = u32::from_be_bytes([page[lend], page[lend + 1], page[lend + 2], page[lend + 3]]);
        let mut hops = 0u64;
        while out.len() < p && next != 0 {
            hops += 1;
            if hops > self.npages {
                return Err(bad("overflow loop"));
            }
            let op = self.page(next)?;
            next = u32::from_be_bytes([op[0], op[1], op[2], op[3]]);
            let take = (p - out.len()).min(u - 4);
            out.extend_from_slice(&op[4..4 + take]);
        }
        Ok(out)
    }
}

fn decode_record(b: &[u8]) -> Vec<Val> {
    let mut vals = Vec::new();
    if b.is_empty() {
        return vals;
    }
    let (hsize, n) = varint(b);
    let hsize = (hsize as usize).min(b.len());
    let mut hp = n;
    let mut types = Vec::new();
    while hp < hsize {
        let (t, k) = varint(&b[hp..]);
        types.push(t);
        hp += k;
    }
    let mut dp = hsize;
    for t in types {
        let get = |len: usize, dp: usize| -> &[u8] {
            let end = (dp + len).min(b.len());
            if dp >= b.len() {
                &[]
            } else {
                &b[dp..end]
            }
        };
        let int_be = |s: &[u8]| -> i64 {
            if s.is_empty() {
                return 0;
            }
            let mut v: i64 = if s[0] & 0x80 != 0 { -1 } else { 0 };
            for &c in s {
                v = (v << 8) | c as i64;
            }
            v
        };
        match t {
            0 => vals.push(Val::Null),
            1..=6 => {
                let len = match t {
                    1 => 1,
                    2 => 2,
                    3 => 3,
                    4 => 4,
                    5 => 6,
                    _ => 8,
                };
                vals.push(Val::Int(int_be(get(len, dp))));
                dp += len;
            }
            7 => {
                let s = get(8, dp);
                let mut a = [0u8; 8];
                a[..s.len()].copy_from_slice(s);
                vals.push(Val::Real(f64::from_be_bytes(a)));
                dp += 8;
            }
            8 => vals.push(Val::Int(0)),
            9 => vals.push(Val::Int(1)),
            t if t >= 12 && t % 2 == 0 => {
                let len = ((t - 12) / 2) as usize;
                vals.push(Val::Blob(get(len, dp).to_vec()));
                dp += len;
            }
            t if t >= 13 => {
                let len = ((t - 13) / 2) as usize;
                vals.push(Val::Text(get(len, dp).to_vec()));
                dp += len;
            }
            _ => vals.push(Val::Null),
        }
    }
    vals
}

/// Column names from a CREATE TABLE statement.
fn parse_columns(sql: &str) -> Vec<String> {
    let (Some(a), Some(b)) = (sql.find('('), sql.rfind(')')) else { return Vec::new() };
    if b <= a {
        return Vec::new();
    }
    let body = &sql[a + 1..b];
    let mut cols = Vec::new();
    let mut depth = 0;
    let mut cur = String::new();
    for c in body.chars() {
        match c {
            '(' => {
                depth += 1;
                cur.push(c)
            }
            ')' => {
                depth -= 1;
                cur.push(c)
            }
            ',' if depth == 0 => {
                cols.push(std::mem::take(&mut cur));
            }
            _ => cur.push(c),
        }
    }
    cols.push(cur);
    cols.into_iter()
        .filter_map(|c| {
            let t = c.trim();
            let first = t.split_whitespace().next()?.trim_matches(|c| c == '"' || c == '`' || c == '[' || c == ']');
            let up = first.to_ascii_uppercase();
            if ["PRIMARY", "UNIQUE", "CHECK", "FOREIGN", "CONSTRAINT"].contains(&up.as_str()) {
                None
            } else {
                Some(first.to_string())
            }
        })
        .collect()
}
