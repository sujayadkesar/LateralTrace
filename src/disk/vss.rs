//! Volume Shadow Copies: earlier states of an NTFS volume, kept on the volume itself.
//!
//! Format: libyal "Volume Shadow Snapshot (VSS) format",
//! https://github.com/libyal/libvshadow/tree/main/documentation
//!
//! A snapshot stores the old contents of every 16 KiB block that changed until the next
//! snapshot was taken. Reading a snapshot looks in its own store first, then in the newer
//! ones, then on the current volume.

use super::*;
use std::collections::HashMap;

const BLOCK: u64 = 0x4000;
const ID: [u8; 16] = [0x6b, 0x87, 0x08, 0x38, 0x76, 0xc1, 0x48, 0x4e, 0xb7, 0xae, 0x04, 0x04, 0x6e, 0x6c, 0xc7, 0x52];

#[derive(Clone, Copy)]
struct Block {
    rel: u64,
    data: u64,
    flags: u32,
    /// sectors of this block that an overlay replaces, and where they are
    over: u32,
    over_at: u64,
}

pub struct Store {
    pub id: String,
    pub created: u64,
    vol_size: u64,
    blocks: HashMap<u64, Block>,
    /// original offset by relative offset, for blocks that were moved
    reverse: HashMap<u64, u64>,
    unused: Vec<u8>,
    prev_unused: Option<Vec<u8>>,
}

pub struct Snapshot {
    vol: Src,
    stores: Arc<Vec<Store>>,
    i: usize,
}

struct Raw {
    vol_size: u64,
    created: u64,
    list: u64,
    bitmap: u64,
    prev_bitmap: u64,
}

/// The snapshots of a volume, oldest first. Damaged ones are left out and reported.
pub fn snapshots(vol: &Src, health: &Health) -> Vec<(String, u64, Src)> {
    let h = read_vec(&**vol, 0x1e00, 512);
    if h.len() < 512 || h[..16] != ID || le32(&h, 20) != 1 {
        return Vec::new();
    }
    let mut cat = le64(&h, 48);
    if cat == 0 {
        return Vec::new();
    }
    let mut raw: Vec<([u8; 16], Raw)> = Vec::new();
    let mut seen = std::collections::HashSet::new();
    while cat != 0 && seen.insert(cat) && seen.len() < 1024 {
        let b = read_vec(&**vol, cat, BLOCK as usize);
        if b.len() < BLOCK as usize || b[..16] != ID || le32(&b, 20) != 2 {
            health.note("the catalog of shadow copies is damaged; some shadow copies may be missing".into());
            break;
        }
        for e in b[128..].chunks_exact(128) {
            let ty = le64(e, 0);
            if ty != 2 && ty != 3 {
                continue;
            }
            let id: [u8; 16] = e[16..32].try_into().unwrap();
            let i = match raw.iter().position(|r| r.0 == id) {
                Some(i) => i,
                None => {
                    raw.push((id, Raw { vol_size: 0, created: 0, list: 0, bitmap: 0, prev_bitmap: 0 }));
                    raw.len() - 1
                }
            };
            let r = &mut raw[i].1;
            if ty == 2 {
                r.vol_size = le64(e, 8);
                r.created = le64(e, 48);
            } else {
                r.list = le64(e, 8);
                r.bitmap = le64(e, 48);
                r.prev_bitmap = le64(e, 72);
            }
        }
        cat = le64(&b, 40);
    }
    raw.retain(|r| r.1.list != 0 && r.1.created != 0);
    raw.sort_by_key(|r| r.1.created);
    let mut stores = Vec::new();
    for (id, r) in raw {
        match load(vol, &id, &r) {
            Some(s) => stores.push(s),
            None => {
                // later reads fall through this store, so older snapshots cannot be trusted either
                health.note(format!("the shadow copy of {} UTC is damaged; it and older ones were not used", crate::util::fmt_ts(crate::evtxfile::filetime_us(r.created))));
                stores.clear();
            }
        }
    }
    let stores = Arc::new(stores);
    (0..stores.len()).map(|i| (stores[i].id.clone(), stores[i].created, Arc::new(Snapshot { vol: vol.clone(), stores: stores.clone(), i }) as Src)).collect()
}

/// Blocks of a chained list: (header, payload).
fn chain(vol: &Src, mut at: u64, ty: u32) -> Option<Vec<Vec<u8>>> {
    let mut out = Vec::new();
    let mut seen = std::collections::HashSet::new();
    while at != 0 {
        if !seen.insert(at) || seen.len() > 1 << 20 {
            return None;
        }
        let b = read_vec(&**vol, at, BLOCK as usize);
        if b.len() < BLOCK as usize || b[..16] != ID || le32(&b, 20) != ty {
            return None;
        }
        at = le64(&b, 40);
        out.push(b[128..].to_vec());
    }
    Some(out)
}

fn load(vol: &Src, id: &[u8; 16], r: &Raw) -> Option<Store> {
    let mut blocks: HashMap<u64, Block> = HashMap::new();
    let mut reverse: HashMap<u64, u64> = HashMap::new();
    for b in chain(vol, r.list, 3)? {
        for d in b.chunks_exact(32) {
            let (mut orig, rel, data, flags, bits) = (le64(d, 0), le64(d, 8), le64(d, 16), le32(d, 24), le32(d, 28));
            if (orig == 0 && rel == 0 && data == 0 && flags == 0) || flags & 4 != 0 {
                continue;
            }
            if flags & 2 == 0 {
                // the block this one describes had been moved: attribute it to where it came from
                if let Some(o) = reverse.remove(&orig) {
                    orig = o;
                    if flags & 1 != 0 && orig == rel {
                        blocks.remove(&orig);
                        continue;
                    }
                }
            }
            match blocks.get_mut(&orig) {
                Some(b) if flags & 2 != 0 => {
                    if b.over == 0 {
                        b.over_at = data;
                    }
                    b.over |= bits;
                }
                Some(b) => {
                    b.rel = rel;
                    b.data = data;
                    b.flags = flags;
                }
                None if flags & 2 != 0 => {
                    blocks.insert(orig, Block { rel: 0, data: 0, flags: 2, over: bits, over_at: data });
                }
                None => {
                    blocks.insert(orig, Block { rel, data, flags, over: 0, over_at: 0 });
                }
            }
            if flags & 1 != 0 {
                reverse.insert(rel, orig);
            }
        }
    }
    let bitmap = |at: u64| -> Option<Vec<u8>> { chain(vol, at, 6).map(|v| v.concat()) };
    Some(Store {
        id: guid(id),
        created: r.created,
        vol_size: r.vol_size,
        blocks,
        reverse,
        unused: if r.bitmap != 0 { bitmap(r.bitmap)? } else { Vec::new() },
        prev_unused: if r.prev_bitmap != 0 { bitmap(r.prev_bitmap) } else { None },
    })
}

impl Snapshot {
    /// Read inside one 16 KiB block as store `k` saw it. `active` = the snapshot being read.
    fn block(&self, k: usize, off: u64, buf: &mut [u8], active: bool, depth: u32) {
        let start = off / BLOCK * BLOCK;
        let within = off - start;
        let Some(s) = self.stores.get(k) else {
            let n = self.vol.read_at(off, buf);
            buf[n..].fill(0);
            return;
        };
        if depth > 64 {
            buf.fill(0);
            damage_add(buf.len() as u64);
            return;
        }
        if let Some(b) = s.blocks.get(&start) {
            // the overlay belongs to the snapshot itself, not to what older ones see through it
            if active && b.over != 0 {
                let mut p = 0;
                while p < buf.len() {
                    let pos = within + p as u64;
                    let step = ((512 - pos % 512) as usize).min(buf.len() - p);
                    if b.over >> (pos / 512) & 1 == 1 {
                        let n = self.vol.read_at(b.over_at + pos, &mut buf[p..p + step]);
                        buf[p + n..p + step].fill(0);
                    } else {
                        self.base(k, b, start, start + pos, &mut buf[p..p + step], depth);
                    }
                    p += step;
                }
                return;
            }
            self.base(k, b, start, off, buf, depth);
            return;
        }
        if k + 1 < self.stores.len() {
            self.block(k + 1, off, buf, false, depth + 1);
            return;
        }
        let bit = |m: &[u8]| m.get((start / BLOCK / 8) as usize).map(|x| x >> (start / BLOCK % 8) & 1 == 1).unwrap_or(false);
        let last = self.i + 1 == self.stores.len();
        if !s.reverse.contains_key(&start) && last && bit(&s.unused) && s.prev_unused.as_ref().map(|p| bit(p)).unwrap_or(true) {
            buf.fill(0); // not in use when the snapshot was taken
            return;
        }
        let n = self.vol.read_at(off, buf);
        buf[n..].fill(0);
    }

    fn base(&self, k: usize, b: &Block, start: u64, off: u64, buf: &mut [u8], depth: u32) {
        let within = off - start;
        if b.flags & 2 != 0 {
            // only an overlay is known here: the rest is the block as newer stores have it
            if k + 1 < self.stores.len() {
                self.block(k + 1, off, buf, false, depth + 1);
            } else {
                let n = self.vol.read_at(off, buf);
                buf[n..].fill(0);
            }
        } else if b.flags & 1 != 0 && k + 1 < self.stores.len() {
            self.block(k + 1, b.rel + within, buf, false, depth + 1);
        } else {
            let at = if b.flags & 1 != 0 { b.rel } else { b.data };
            let n = self.vol.read_at(at + within, buf);
            buf[n..].fill(0);
        }
    }
}

impl ReadAt for Snapshot {
    fn len(&self) -> u64 {
        let v = self.stores[self.i].vol_size;
        if v == 0 || v > self.vol.len() * 2 {
            self.vol.len()
        } else {
            v
        }
    }
    fn read_at(&self, off: u64, buf: &mut [u8]) -> usize {
        let n = clamp(off, buf.len(), self.len());
        let mut done = 0;
        while done < n {
            let at = off + done as u64;
            let take = ((BLOCK - at % BLOCK) as usize).min(n - done);
            self.block(self.i, at, &mut buf[done..done + take], true, 0);
            done += take;
        }
        n
    }
}
