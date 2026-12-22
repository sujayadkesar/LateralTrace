//! MD5 and SHA-1 (image verification against the hashes stored by the acquisition
//! tool) and Adler-32 (E01 checksums).

pub fn adler32(seed: u32, d: &[u8]) -> u32 {
    let (mut a, mut b) = (seed & 0xffff, seed >> 16);
    for c in d.chunks(5552) {
        for &x in c {
            a += x as u32;
            b += a;
        }
        a %= 65521;
        b %= 65521;
    }
    (b << 16) | a
}

/// Common 64-byte block buffering of MD5 and SHA-1.
struct Buf {
    b: [u8; 64],
    n: usize,
    total: u64,
}

impl Buf {
    fn new() -> Buf {
        Buf { b: [0; 64], n: 0, total: 0 }
    }
    fn feed(&mut self, mut d: &[u8], mut f: impl FnMut(&[u8])) {
        self.total += d.len() as u64;
        if self.n > 0 {
            let k = (64 - self.n).min(d.len());
            self.b[self.n..self.n + k].copy_from_slice(&d[..k]);
            self.n += k;
            d = &d[k..];
            if self.n < 64 {
                return;
            }
            f(&self.b);
            self.n = 0;
        }
        let full = d.len() / 64 * 64;
        if full > 0 {
            f(&d[..full]);
        }
        let r = &d[full..];
        self.b[..r.len()].copy_from_slice(r);
        self.n = r.len();
    }
    fn padding(&self, big_endian: bool) -> Vec<u8> {
        let bits = self.total.wrapping_mul(8);
        let mut p = vec![0x80u8];
        while (self.n + p.len()) % 64 != 56 {
            p.push(0);
        }
        p.extend_from_slice(&if big_endian { bits.to_be_bytes() } else { bits.to_le_bytes() });
        p
    }
}

pub struct Md5 {
    s: [u32; 4],
    buf: Buf,
}

impl Md5 {
    pub fn new() -> Md5 {
        Md5 { s: [0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476], buf: Buf::new() }
    }
    pub fn update(&mut self, d: &[u8]) {
        let s = &mut self.s;
        self.buf.feed(d, |b| md5_blocks(s, b));
    }
    pub fn finish(mut self) -> [u8; 16] {
        let p = self.buf.padding(false);
        self.update(&p);
        let mut o = [0u8; 16];
        for (i, w) in self.s.iter().enumerate() {
            o[i * 4..i * 4 + 4].copy_from_slice(&w.to_le_bytes());
        }
        o
    }
}

fn md5_blocks(s: &mut [u32; 4], data: &[u8]) {
    const K: [u32; 64] = {
        // floor(2^32 * abs(sin(i + 1)))
        [
            0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf, 0x4787c62a, 0xa8304613, 0xfd469501, 0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be, 0x6b901122, 0xfd987193, 0xa679438e,
            0x49b40821, 0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa, 0xd62f105d, 0x02441453, 0xd8a1e681, 0xe7d3fbc8, 0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed, 0xa9e3e905, 0xfcefa3f8,
            0x676f02d9, 0x8d2a4c8a, 0xfffa3942, 0x8771f681, 0x6d9d6122, 0xfde5380c, 0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70, 0x289b7ec6, 0xeaa127fa, 0xd4ef3085, 0x04881d05, 0xd9d4d039,
            0xe6db99e5, 0x1fa27cf8, 0xc4ac5665, 0xf4292244, 0x432aff97, 0xab9423a7, 0xfc93a039, 0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1, 0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1,
            0xf7537e82, 0xbd3af235, 0x2ad7d2bb, 0xeb86d391,
        ]
    };
    const R: [[u32; 4]; 4] = [[7, 12, 17, 22], [5, 9, 14, 20], [4, 11, 16, 23], [6, 10, 15, 21]];
    for b in data.chunks_exact(64) {
        let mut m = [0u32; 16];
        for (i, c) in b.chunks_exact(4).enumerate() {
            m[i] = u32::from_le_bytes([c[0], c[1], c[2], c[3]]);
        }
        let [mut a, mut bb, mut c, mut d] = *s;
        for i in 0..64 {
            let (f, g) = match i / 16 {
                0 => ((bb & c) | (!bb & d), i),
                1 => ((d & bb) | (!d & c), (5 * i + 1) % 16),
                2 => (bb ^ c ^ d, (3 * i + 5) % 16),
                _ => (c ^ (bb | !d), (7 * i) % 16),
            };
            let t = a.wrapping_add(f).wrapping_add(K[i]).wrapping_add(m[g]);
            a = d;
            d = c;
            c = bb;
            bb = bb.wrapping_add(t.rotate_left(R[i / 16][i % 4]));
        }
        s[0] = s[0].wrapping_add(a);
        s[1] = s[1].wrapping_add(bb);
        s[2] = s[2].wrapping_add(c);
        s[3] = s[3].wrapping_add(d);
    }
}

pub struct Sha1 {
    s: [u32; 5],
    buf: Buf,
}

impl Sha1 {
    pub fn new() -> Sha1 {
        Sha1 { s: [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0], buf: Buf::new() }
    }
    pub fn update(&mut self, d: &[u8]) {
        let s = &mut self.s;
        self.buf.feed(d, |b| sha1_blocks(s, b));
    }
    pub fn finish(mut self) -> [u8; 20] {
        let p = self.buf.padding(true);
        self.update(&p);
        let mut o = [0u8; 20];
        for (i, w) in self.s.iter().enumerate() {
            o[i * 4..i * 4 + 4].copy_from_slice(&w.to_be_bytes());
        }
        o
    }
}

fn sha1_blocks(s: &mut [u32; 5], data: &[u8]) {
    for b in data.chunks_exact(64) {
        let mut w = [0u32; 80];
        for (i, c) in b.chunks_exact(4).enumerate() {
            w[i] = u32::from_be_bytes([c[0], c[1], c[2], c[3]]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let [mut a, mut bb, mut c, mut d, mut e] = *s;
        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i / 20 {
                0 => ((bb & c) | (!bb & d), 0x5A827999),
                1 => (bb ^ c ^ d, 0x6ED9EBA1),
                2 => ((bb & c) | (bb & d) | (c & d), 0x8F1BBCDCu32),
                _ => (bb ^ c ^ d, 0xCA62C1D6),
            };
            let t = a.rotate_left(5).wrapping_add(f).wrapping_add(e).wrapping_add(k).wrapping_add(wi);
            e = d;
            d = c;
            c = bb.rotate_left(30);
            bb = a;
            a = t;
        }
        s[0] = s[0].wrapping_add(a);
        s[1] = s[1].wrapping_add(bb);
        s[2] = s[2].wrapping_add(c);
        s[3] = s[3].wrapping_add(d);
        s[4] = s[4].wrapping_add(e);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::disk::hex;

    #[test]
    fn known_digests() {
        let m = |s: &[u8]| {
            let mut h = Md5::new();
            h.update(s);
            hex(&h.finish())
        };
        let s1 = |s: &[u8]| {
            let mut h = Sha1::new();
            h.update(s);
            hex(&h.finish())
        };
        assert_eq!(m(b""), "d41d8cd98f00b204e9800998ecf8427e");
        assert_eq!(m(b"message digest"), "f96b697d7cb7938d525a2f31aaf161d0");
        assert_eq!(s1(b"abc"), "a9993e364706816aba3e25717850c26c9cd0d89d");
        assert_eq!(s1(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"), "84983e441c3bd26ebaae4aa1f95129e5e54670f1");
        // split updates give the same result
        let data: Vec<u8> = (0..1000u32).map(|i| (i * 7) as u8).collect();
        let mut a = Sha1::new();
        for c in data.chunks(37) {
            a.update(c);
        }
        assert_eq!(hex(&a.finish()), s1(&data));
        assert_eq!(adler32(1, b"Wikipedia"), 0x11E60398);
    }
}
