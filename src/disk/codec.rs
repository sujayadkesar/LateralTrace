//! Windows compression formats ([MS-XCA] and NTFS LZNT1), decompression only.
//! Every function returns what could be decoded; a damaged stream gives `None`.

/// NTFS compressed files: a sequence of chunks of up to 4 KiB of output each.
pub fn lznt1(src: &[u8], max: usize) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(max);
    let mut p = 0;
    while p + 2 <= src.len() && out.len() < max {
        let h = u16::from_le_bytes([src[p], src[p + 1]]);
        p += 2;
        if h == 0 {
            break;
        }
        let end = p + (h & 0x0fff) as usize + 1;
        if end > src.len() {
            return if out.is_empty() { None } else { Some(out) };
        }
        let start = out.len();
        if h & 0x8000 == 0 {
            out.extend_from_slice(&src[p..end]);
            p = end;
            continue;
        }
        while p < end {
            let flags = src[p];
            p += 1;
            for bit in 0..8 {
                if p >= end {
                    break;
                }
                if flags >> bit & 1 == 0 {
                    out.push(src[p]);
                    p += 1;
                } else {
                    if p + 2 > end {
                        return None;
                    }
                    let t = u16::from_le_bytes([src[p], src[p + 1]]) as usize;
                    p += 2;
                    let pos = out.len() - start;
                    if pos == 0 {
                        return None;
                    }
                    // the split between offset and length bits moves with the position
                    let mut shift = 12;
                    let mut x = pos - 1;
                    while x >= 0x10 {
                        x >>= 1;
                        shift -= 1;
                    }
                    let off = (t >> shift) + 1;
                    let len = (t & ((1 << shift) - 1)) + 3;
                    if off > pos {
                        return None;
                    }
                    for _ in 0..len {
                        let b = out[out.len() - off];
                        out.push(b);
                    }
                }
            }
        }
        // a short chunk in the middle of a unit stands for a full 4 KiB
        p = end;
        if out.len() - start < 4096 && p + 2 <= src.len() && u16::from_le_bytes([src[p], src[p + 1]]) != 0 {
            out.resize(start + 4096, 0);
        }
    }
    out.truncate(max);
    Some(out)
}

/// LZ77+Huffman ("Xpress Huffman"): Windows 10 prefetch files, WOF-compressed files.
pub fn xpress_huffman(src: &[u8], out_len: usize) -> Option<Vec<u8>> {
    let mut out: Vec<u8> = Vec::with_capacity(out_len);
    let mut p = 0usize;
    let mut table = vec![0u16; 1 << 15];
    while out.len() < out_len {
        // one 256-byte table of 512 four-bit code lengths per 64 KiB of output
        let lens = src.get(p..p + 256)?;
        p += 256;
        let len_of = |s: usize| (if s & 1 == 0 { lens[s / 2] & 15 } else { lens[s / 2] >> 4 }) as usize;
        let mut at = 0usize;
        for l in 1..=15usize {
            for s in 0..512 {
                if len_of(s) == l {
                    let n = 1usize << (15 - l);
                    if at + n > 1 << 15 {
                        return None;
                    }
                    let v = (s as u16) << 4 | l as u16;
                    table[at..at + n].fill(v);
                    at += n;
                }
            }
        }
        if at == 0 {
            return None;
        }
        table[at..].fill(0);
        let word = |p: usize| -> u32 { src.get(p..p + 2).map(|b| u16::from_le_bytes([b[0], b[1]]) as u32).unwrap_or(0) };
        let mut bits: u32 = word(p) << 16 | word(p + 2);
        p += 4;
        let mut extra: i32 = 16;
        let block_end = (out.len() + 65536).min(out_len);
        let started = out.len();
        while out.len() < block_end {
            let e = table[(bits >> 17) as usize];
            let l = (e & 15) as i32;
            if l == 0 {
                return None;
            }
            let sym = (e >> 4) as usize;
            bits = bits.wrapping_shl(l as u32);
            extra -= l;
            if extra < 0 {
                bits |= word(p) << (-extra);
                p += 2;
                extra += 16;
            }
            if sym < 256 {
                out.push(sym as u8);
                continue;
            }
            let sym = sym - 256;
            let mut len = sym & 15;
            let ob = (sym >> 4) as u32;
            if len == 15 {
                len = *src.get(p)? as usize;
                p += 1;
                if len == 255 {
                    len = word(p) as usize;
                    p += 2;
                    if len == 0 {
                        len = (word(p) | word(p + 2) << 16) as usize;
                        p += 4;
                    }
                    if len < 15 {
                        return None;
                    }
                    len -= 15;
                }
                len += 15;
            }
            len += 3;
            let mut off = 1usize << ob;
            if ob > 0 {
                off |= (bits >> (32 - ob)) as usize;
                bits = bits.wrapping_shl(ob);
                extra -= ob as i32;
                if extra < 0 {
                    bits |= word(p) << (-extra);
                    p += 2;
                    extra += 16;
                }
            }
            if off > out.len() || out.len() + len > out_len + 65536 {
                return None;
            }
            for _ in 0..len {
                let b = out[out.len() - off];
                out.push(b);
            }
        }
        if p > src.len() + 4 || out.len() == started {
            return None;
        }
    }
    out.truncate(out_len);
    Some(out)
}

/// Plain LZ77 ("Xpress"): long values in ESE databases.
pub fn xpress(src: &[u8], out_len: usize) -> Option<Vec<u8>> {
    let mut out: Vec<u8> = Vec::with_capacity(out_len);
    let (mut p, mut flags, mut nflags) = (0usize, 0u32, 0u32);
    let mut nibble: Option<usize> = None;
    while out.len() < out_len {
        if nflags == 0 {
            flags = u32::from_le_bytes(src.get(p..p + 4)?.try_into().ok()?);
            p += 4;
            nflags = 32;
        }
        nflags -= 1;
        if flags >> nflags & 1 == 0 {
            match src.get(p) {
                Some(&b) => out.push(b),
                None => break,
            }
            p += 1;
            continue;
        }
        if p >= src.len() {
            break;
        }
        let m = u16::from_le_bytes(src.get(p..p + 2)?.try_into().ok()?) as usize;
        p += 2;
        let mut len = m & 7;
        let off = (m >> 3) + 1;
        if len == 7 {
            len = match nibble.take() {
                Some(at) => (src[at] >> 4) as usize,
                None => {
                    nibble = Some(p);
                    let v = (*src.get(p)? & 15) as usize;
                    p += 1;
                    v
                }
            };
            if len == 15 {
                len = *src.get(p)? as usize;
                p += 1;
                if len == 255 {
                    len = u16::from_le_bytes(src.get(p..p + 2)?.try_into().ok()?) as usize;
                    p += 2;
                    if len == 0 {
                        len = u32::from_le_bytes(src.get(p..p + 4)?.try_into().ok()?) as usize;
                        p += 4;
                    }
                    if len < 15 + 7 {
                        return None;
                    }
                    len -= 15 + 7;
                }
                len += 15;
            }
            len += 7;
        }
        len += 3;
        if off > out.len() || len > out_len + 65536 {
            return None;
        }
        for _ in 0..len {
            let b = out[out.len() - off];
            out.push(b);
        }
    }
    out.truncate(out_len);
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::disk::hex;

    fn unhex(s: &str) -> Vec<u8> {
        let s: String = s.chars().filter(|c| !c.is_whitespace()).collect();
        (0..s.len() / 2).map(|i| u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).unwrap()).collect()
    }

    // examples from [MS-XCA] section 3
    #[test]
    fn xpress_examples() {
        let d = xpress(&unhex("3f000000 6162636465666768696a6b6c6d6e6f707172737475767778797a"), 26).unwrap();
        assert_eq!(d, b"abcdefghijklmnopqrstuvwxyz");
        let d = xpress(&unhex("ffffff1f 61626317000fff2601"), 300).unwrap();
        assert_eq!(d, b"abc".repeat(100));
    }

    #[test]
    fn xpress_huffman_example() {
        // "abc" x 100: literals a b c, one match, end of block symbol
        let mut c = vec![0u8; 256];
        c[0x30] = 0x30;
        c[0x31] = 0x23;
        c[0x80] = 0x02;
        c[0x8f] = 0x20;
        c.extend(unhex("a8dc0000ff2601"));
        assert_eq!(hex(&xpress_huffman(&c, 300).unwrap()), hex(&b"abc".repeat(100)));
    }

    #[test]
    fn lznt1_example() {
        // an uncompressed chunk followed by a compressed one with a repeat
        let mut s = vec![0x02, 0x30, b'x', b'y', b'z'];
        // literals a b c, then offset 3 length 12: "abcabcabcabcabc"
        s.extend([0x05, 0xb0, 0x08, b'a', b'b', b'c', 0x09, 0x20]);
        let d = lznt1(&s, 8192).unwrap();
        assert_eq!(&d[..3], b"xyz");
        assert!(d.ends_with(b"abcabcabcabcabc"));
        assert!(lznt1(&[0x05, 0xb0, 0x01, 0, 0, 0, 0, 0], 100).is_none());
    }
}
