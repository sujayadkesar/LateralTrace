#!/usr/bin/env python3
"""Writes small disk images for the tests: an NTFS volume with given files, a disk
around it (MBR or GPT), and that disk in every container LateralTrace reads
(raw, split raw, E01, Ex01, VHD, VHDX, VMDK, VDI, QCOW2). Standard library only."""
import hashlib
import struct
import uuid
import zlib

SECTOR = 512
CLUSTER = 4096
REC = 1024


# ------------------------------------------------------------------- NTFS
def _runs(runs):
    """[(lcn or None, length)] -> mapping pairs"""
    out, last = b"", 0
    for lcn, n in runs:
        ln = n.to_bytes((n.bit_length() + 8) // 8, "little")
        if lcn is None:
            out += bytes([len(ln)]) + ln
            continue
        d = lcn - last
        last = lcn
        k = 1
        while not -(1 << (8 * k - 1)) <= d < 1 << (8 * k - 1):
            k += 1
        out += bytes([k << 4 | len(ln)]) + ln + d.to_bytes(k, "little", signed=True)
    return out + b"\0"


def _attr(ty, value=None, name="", number=0, runs=None, size=0, flags=0):
    nm = name.encode("utf-16-le")
    if runs is None:
        off = (24 + len(nm) + 7) & ~7
        b = struct.pack("<IIBBHHH", ty, 0, 0, len(name), 24, flags, number) + struct.pack("<IHBB", len(value), off, 1 if ty == 0x30 else 0, 0)
        b = (b + nm).ljust(off, b"\0") + value
    else:
        n = sum(r[1] for r in runs)
        real = sum(r[1] for r in runs if r[0] is not None)
        head = 72 if flags & 0x8000 else 64
        off = (head + len(nm) + 7) & ~7
        b = struct.pack("<IIBBHHH", ty, 0, 1, len(name), head, flags, number)
        b += struct.pack("<QQHHIQQQ", 0, n - 1, off, 0, 0, n * CLUSTER, size, size)
        if flags & 0x8000:
            b += struct.pack("<Q", real * CLUSTER)
        b = (b + nm).ljust(off, b"\0") + _runs(runs)
    b = b.ljust((len(b) + 7) & ~7, b"\0")
    return b[:4] + struct.pack("<I", len(b)) + b[8:]


class Ntfs:
    """add() files, then bytes(). Paths use backslashes and start with one."""

    def __init__(self, clusters, made):
        self.n = clusters
        self.made = made
        self.data = bytearray(clusters * CLUSTER)
        self.next = 16  # clusters 0..15: boot
        self.recs = {}  # number -> (flags, attributes, sequence)
        self.dirs = {"": 5}
        self.free_rec = 24
        self.frag = 0
        self.ext = self._mkdir_as("\\$Extend", 11)

    def _alloc(self, data, fragment=False):
        n = max(1, (len(data) + CLUSTER - 1) // CLUSTER)
        parts = [n] if not fragment or n < 3 else [n // 3, n // 3, n - 2 * (n // 3)]
        runs, at = [], 0
        for p in parts:
            c = self.next
            self.next += p + (3 if len(parts) > 1 else 0)
            if self.next > self.n - 8:
                raise ValueError("volume too small")
            piece = data[at:at + p * CLUSTER]
            self.data[c * CLUSTER:c * CLUSTER + len(piece)] = piece
            runs.append((c, p))
            at += p * CLUSTER
        return runs

    def _std(self, t):
        return _attr(0x10, struct.pack("<QQQQIIIIIIQQ", *t, 0x20, 0, 0, 0, 0, 0x100, 0, 0), number=0)

    def _name(self, parent, name, t, size, isdir):
        pseq = self.recs[parent][2] if parent in self.recs else (5 if parent == 5 else 1)
        v = struct.pack("<QQQQQQQII", parent | pseq << 48, *t, (size + CLUSTER - 1) // CLUSTER * CLUSTER, size, 0x10000000 if isdir else 0x20, 0)
        return _attr(0x30, v + bytes([len(name), 1]) + name.encode("utf-16-le"), number=1)

    def _mkdir_as(self, path, num):
        up, name = path.rsplit("\\", 1)
        parent = self.mkdir(up)
        t = (self.made,) * 4
        root = struct.pack("<IIIB3x", 0x30, 1, CLUSTER, 1) + struct.pack("<IIIB3x", 16, 32, 32, 0) + struct.pack("<QHHB3x", 0, 16, 0, 2)
        self.recs[num] = (3, [self._std(t), self._name(parent, name, t, 0, True), _attr(0x90, root, "$I30", 2)], 1)
        self.dirs[path.lower()] = num
        return num

    def mkdir(self, path):
        k = path.lower()
        if k not in self.dirs:
            n = self.free_rec
            self.free_rec += 1
            self._mkdir_as(path, n)
            return self.dirs[k]
        return self.dirs[k]

    def add(self, path, data, created=None, modified=None, changed=None, name_created=None, deleted=False, streams=None, sparse=0):
        """created/modified/changed: FILETIMEs. deleted: the record is marked unused, the data stays.
        streams: {name: bytes} further data streams; sparse: clusters without disk space before them."""
        c = self.made if created is None else created
        m = c if modified is None else modified
        ch = m if changed is None else changed
        t = (c, m, ch, m)
        nc = c if name_created is None else name_created
        up, name = path.rsplit("\\", 1)
        parent = self.mkdir(up)
        n = self.free_rec
        self.free_rec += 1
        attrs = [self._std(t), self._name(parent, name, (nc,) * 4, len(data), False)]
        self.frag += 1
        if len(data) <= 400 and not streams:
            attrs.append(_attr(0x80, data, number=2))
        elif data:
            attrs.append(_attr(0x80, number=2, runs=self._alloc(data, self.frag % 3 == 0), size=len(data)))
        else:
            attrs.append(_attr(0x80, b"", number=2))
        for i, (sn, sd) in enumerate((streams or {}).items()):
            runs = ([(None, sparse)] if sparse else []) + self._alloc(sd)
            attrs.append(_attr(0x80, name=sn, number=3 + i, runs=runs, size=sparse * CLUSTER + len(sd), flags=0x8000 if sparse else 0))
        self.recs[n] = (0 if deleted else 1, attrs, 2 if deleted else 1)
        return n

    def _record(self, num):
        r = bytearray(REC)
        flags, attrs, seq = self.recs.get(num, (0, [], 1))
        body = b"".join(attrs) + b"\xff\xff\xff\xff\0\0\0\0"
        if 56 + len(body) > REC - 2:
            raise ValueError("MFT record %d too large" % num)
        struct.pack_into("<4sHHQHHHHIIQHHI", r, 0, b"FILE", 48, 3, 0, seq, 1, 56, flags, 56 + len(body), REC, 0, 8, 0, num)
        r[56:56 + len(body)] = body
        usn = 7
        struct.pack_into("<H", r, 48, usn)
        for i in range(2):
            e = (i + 1) * SECTOR - 2
            r[50 + 2 * i:52 + 2 * i] = r[e:e + 2]
            struct.pack_into("<H", r, e, usn)
        return bytes(r)

    def bytes(self):
        t = (self.made,) * 4
        total = max(self.free_rec, 64)
        nm = lambda n, name, size: self._name(5, name, t, size, False)
        # the MFT in two pieces, as on any disk that has been used
        size = total * REC
        need = (size + CLUSTER - 1) // CLUSTER
        first = need // 2
        a = self.next
        b = a + first + 5
        mirr = b + (need - first) + 2
        bm = mirr + 1
        bm_len = (self.n // 8 + 7) & ~7
        bm_cl = (bm_len + CLUSTER - 1) // CLUSTER
        self.next = bm + bm_cl
        runs = [(a, first), (b, need - first)]
        self.recs[0] = (1, [self._std(t), nm(0, "$MFT", size), _attr(0x80, number=2, runs=runs, size=size), _attr(0xB0, b"\xff" * ((total + 63) // 64 * 8), number=3)], 1)
        self.recs[1] = (1, [self._std(t), nm(1, "$MFTMirr", 4096), _attr(0x80, number=2, runs=[(mirr, 1)], size=4096)], 1)
        self.recs[3] = (1, [self._std(t), nm(3, "$Volume", 0), _attr(0x60, "Windows".encode("utf-16-le"), number=2), _attr(0x70, struct.pack("<QBBH", 0, 3, 1, 0), number=3)], 3)
        root = struct.pack("<IIIB3x", 0x30, 1, CLUSTER, 1) + struct.pack("<IIIB3x", 16, 32, 32, 0) + struct.pack("<QHHB3x", 0, 16, 0, 2)
        self.recs[5] = (3, [self._std(t), self._name(5, ".", t, 0, True), _attr(0x90, root, "$I30", 2)], 5)
        self.recs[6] = (1, [self._std(t), nm(6, "$Bitmap", bm_len), _attr(0x80, number=2, runs=[(bm, bm_cl)], size=bm_len)], 6)
        self.recs[7] = (1, [self._std(t), nm(7, "$Boot", 8192), _attr(0x80, number=2, runs=[(0, 2)], size=8192)], 7)
        # the remaining system files; this reader needs none of them, other NTFS readers do
        empty = lambda rule: struct.pack("<IIIB3x", 0, rule, CLUSTER, 1) + struct.pack("<IIIB3x", 16, 32, 32, 0) + struct.pack("<QHHB3x", 0, 16, 0, 2)
        for num, name in ((2, "$LogFile"), (4, "$AttrDef"), (8, "$BadClus"), (10, "$UpCase")):
            self.recs[num] = (1, [self._std(t), nm(num, name, 0), _attr(0x80, b"", number=2)], num)
        self.recs[9] = (9, [self._std(t), nm(9, "$Secure", 0), _attr(0x80, b"", "$SDS", 2), _attr(0x90, empty(0x12), "$SDH", 3), _attr(0x90, empty(0x10), "$SII", 4)], 9)
        bits = bytearray(bm_len)
        for c in range(self.next):
            bits[c // 8] |= 1 << c % 8
        self.data[bm * CLUSTER:bm * CLUSTER + bm_len] = bits
        mft = b"".join(self._record(i) for i in range(total))
        self.data[a * CLUSTER:(a + first) * CLUSTER] = mft[:first * CLUSTER]
        rest = mft[first * CLUSTER:]
        self.data[b * CLUSTER:b * CLUSTER + len(rest)] = rest
        self.data[mirr * CLUSTER:mirr * CLUSTER + 4096] = mft[:4096]
        boot = bytearray(SECTOR)
        boot[0:11] = b"\xeb\x52\x90NTFS    "
        struct.pack_into("<HB", boot, 11, SECTOR, CLUSTER // SECTOR)
        boot[21] = 0xF8
        struct.pack_into("<HHI", boot, 24, 63, 255, 2048)
        struct.pack_into("<I", boot, 36, 0x00800080)
        struct.pack_into("<QQQbxxxbxxxQ", boot, 40, len(self.data) // SECTOR - 1, a, mirr, -10, 1, 0x1234567890ABCDEF)
        boot[510:512] = b"\x55\xaa"
        self.data[0:SECTOR] = boot
        self.data[-SECTOR:] = boot
        return bytes(self.data)


def usn_records(entries):
    """[(FILETIME, name, reason, file record, parent record)] -> records of $UsnJrnl:$J, version 2"""
    out = b""
    for t, name, reason, rec, parent in entries:
        nm = name.encode("utf-16-le")
        ln = (60 + len(nm) + 7) & ~7
        if len(out) % CLUSTER + ln > CLUSTER:  # a record never crosses a page
            out = out.ljust((len(out) + CLUSTER - 1) // CLUSTER * CLUSTER, b"\0")
        out += (struct.pack("<IHHQQQQIIIIHH", ln, 2, 0, rec | 1 << 48, parent | 1 << 48, len(out), t, reason, 0, 0, 0x20, len(nm), 60) + nm).ljust(ln, b"\0")
    return out


# --------------------------------------------------------------- partitions
def mbr_disk(volume):
    start = 2048
    d = bytearray(start * SECTOR) + volume + b"\0" * (1 << 20)
    d[446:462] = struct.pack("<B3sB3sII", 0x80, b"\xfe\xff\xff", 7, b"\xfe\xff\xff", start, len(volume) // SECTOR)
    d[510:512] = b"\x55\xaa"
    return bytes(d)


def gpt_disk(volume):
    start = 2048
    n = start + len(volume) // SECTOR + 2048
    d = bytearray(n * SECTOR)
    d[446:462] = struct.pack("<B3sB3sII", 0, b"\0\2\0", 0xEE, b"\xff\xff\xff", 1, n - 1)
    d[510:512] = b"\x55\xaa"
    d[start * SECTOR:start * SECTOR + len(volume)] = volume
    basic = uuid.UUID("EBD0A0A2-B9E5-4433-87C0-68B6B72699C7").bytes_le
    ent = (basic + uuid.UUID(int=0x1234).bytes_le + struct.pack("<QQQ", start, start + len(volume) // SECTOR - 1, 0) + "Basic data partition".encode("utf-16-le")).ljust(128, b"\0")
    table = ent.ljust(128 * 128, b"\0")
    for me, other, tab in ((1, n - 1, 2), (n - 1, 1, n - 33)):
        h = bytearray(struct.pack("<8sIIIIQQQQ16sQIII", b"EFI PART", 0x10000, 92, 0, 0, me, other, 34, n - 34, uuid.UUID(int=0x5678).bytes_le, tab, 128, 128, zlib.crc32(table)))
        struct.pack_into("<I", h, 16, zlib.crc32(bytes(h)))
        d[me * SECTOR:me * SECTOR + 92] = h
        d[tab * SECTOR:tab * SECTOR + len(table)] = table
    return bytes(d)


# --------------------------------------------------------------- containers
def split_raw(disk, base, part):
    names = []
    for i in range(0, len(disk), part):
        names.append("%s.%03d" % (base, len(names) + 1))
        with open(names[-1], "wb") as fh:
            fh.write(disk[i:i + part])
    return names


def e01(disk, base, seg_chunks, note="synthetic test image"):
    """EnCase 6 style E01 with several segment files, MD5 and SHA-1."""
    A = zlib.adler32
    chunk = 64 * SECTOR
    n = (len(disk) + chunk - 1) // chunk
    vol = struct.pack("<B3xIIIQIIIB3xIIIB3xII", 1, n, 64, SECTOR, len(disk) // SECTOR, 0, 0, 0, 3, 0, 0, 0, 1, 64, 0) + uuid.UUID(int=0x42).bytes_le
    vol = vol.ljust(1048, b"\0")
    vol += struct.pack("<I", A(vol))
    text = "1\r\nmain\r\nc\tn\ta\te\tt\tav\tov\tm\tu\tp\r\nCASE-0001\tWS03\t%s\tTest Examiner\t\t1.0\tWindows\t2026 3 14 12 0 0\t2026 3 14 12 0 0\t0\r\n\r\n" % note
    names = []
    total = -(-n // seg_chunks)
    for s in range(total):
        out = bytearray(b"EVF\x09\x0d\x0a\xff\x00\x01" + struct.pack("<HH", s + 1, 0))

        def section(name, data=b"", last=False):
            at = len(out)
            size = 76 + len(data)
            h = name.ljust(16, b"\0") + struct.pack("<QQ", at if last else at + size, 0 if last else size) + b"\0" * 40
            out.extend(h + struct.pack("<I", A(h)) + data)

        if s == 0:
            section(b"header", zlib.compress(text.encode("ascii")))
            section(b"volume", vol)
        else:
            section(b"data", vol)
        base_off = len(out) + 76
        body, ents = bytearray(), []
        for i in range(s * seg_chunks, min(n, (s + 1) * seg_chunks)):
            c = disk[i * chunk:(i + 1) * chunk]
            z = zlib.compress(c)
            if len(z) < len(c):
                ents.append(len(body) | 0x80000000)
                body += z
            else:
                ents.append(len(body))
                body += c + struct.pack("<I", A(c))
        section(b"sectors", bytes(body))
        head = struct.pack("<IIQI", len(ents), 0, base_off, 0)
        e = struct.pack("<%dI" % len(ents), *ents)
        tab = head + struct.pack("<I", A(head)) + e + struct.pack("<I", A(e))
        section(b"table", tab)
        section(b"table2", tab)
        if s == total - 1:
            m, h = hashlib.md5(disk).digest(), hashlib.sha1(disk).digest()
            d = m + h + b"\0" * 40
            section(b"digest", d + struct.pack("<I", A(d)))
            d = m + b"\0" * 16
            section(b"hash", d + struct.pack("<I", A(d)))
            section(b"done", last=True)
        else:
            section(b"next", last=True)
        names.append("%s.E%02d" % (base, s + 1))
        with open(names[-1], "wb") as fh:
            fh.write(out)
    return names


def ex01(disk, path):
    """EnCase 7 Ex01 (EWF version 2), one segment, deflate."""
    A = zlib.adler32
    chunk = 64 * SECTOR
    out = bytearray(b"EVF2\x0d\x0a\x81\x00" + struct.pack("<BBHI", 2, 1, 1, 1) + uuid.UUID(int=0x77).bytes_le)
    prev = [0]

    def section(ty, data, flags=0):
        pad = -len(data) % 16
        out.extend(data + b"\0" * pad)
        at = len(out)
        h = struct.pack("<IIQQII16s12x", ty, flags, prev[0], len(data) + pad, 64, pad, b"\0" * 16)
        out.extend(h + struct.pack("<I", A(h)))
        prev[0] = at

    n = (len(disk) + chunk - 1) // chunk
    enc = lambda s: zlib.compress(b"\xff\xfe" + s.encode("utf-16-le"))
    section(1, enc("1\nmain\nsn\tmd\tlb\tts\ths\tdc\tdt\tpid\trs\tls\tbp\tph\n\tTest disk\t\t%d\t\t\tf\t\t\t\t%d\t1\n\n" % (len(disk) // SECTOR, SECTOR)))
    section(2, enc("1\nmain\nnm\tcn\ten\tex\tnt\tav\tos\ttt\tat\ttb\tcp\tsb\tgr\twb\nWS03\tCASE-0001\tWS03\tTest Examiner\tsynthetic\t8.0\tWindows\t1773489600\t1773489600\t%d\t1\t64\t64\t\n\n" % n))
    ents, start = [], len(out)
    body = bytearray()
    for i in range(n):
        c = disk[i * chunk:(i + 1) * chunk]
        z = zlib.compress(c)
        if c == c[:8] * (len(c) // 8):
            ents.append(struct.pack("<8sII", c[:8], 0, 1 | 4))  # filled with a pattern
        elif len(z) < len(c):
            ents.append(struct.pack("<QII", start + len(body), len(z), 1))
            body += z + b"\0" * (-len(z) % 16)
        else:
            d = c + struct.pack("<I", A(c))
            ents.append(struct.pack("<QII", start + len(body), len(d), 2))
            body += d + b"\0" * (-len(d) % 16)
    section(3, bytes(body))
    head = struct.pack("<QII", 0, n, 0)
    e = b"".join(ents)
    section(4, head + struct.pack("<I12x", A(head)) + e + struct.pack("<I12x", A(e)))
    for ty, d in ((8, hashlib.md5(disk).digest()), (9, hashlib.sha1(disk).digest())):
        section(ty, d + struct.pack("<I", A(d)))
    section(15, b"")
    with open(path, "wb") as fh:
        fh.write(out)


def vhd(disk, path):
    """Dynamic VHD."""
    bs = 2 << 20
    n = -(-len(disk) // bs)

    def check(b):
        return ~sum(b) & 0xFFFFFFFF

    foot = bytearray(struct.pack(">8sIIQI4sI4sQQHBBI", b"conectix", 2, 0x10000, 512, 0, b"test", 0x10000, b"Wi2k", len(disk), len(disk), 1000, 16, 63, 3).ljust(512, b"\0"))
    foot[68:84] = uuid.UUID(int=0x99).bytes
    struct.pack_into(">I", foot, 64, check(foot))
    dyn = bytearray(struct.pack(">8sQQIII", b"cxsparse", 0xFFFFFFFFFFFFFFFF, 1536, 0x10000, n, bs).ljust(1024, b"\0"))
    struct.pack_into(">I", dyn, 36, check(dyn))
    tl = (4 * n + 511) // 512 * 512
    bat, body, at = [], bytearray(), (1536 + tl) // 512
    for i in range(n):
        b = disk[i * bs:(i + 1) * bs].ljust(bs, b"\0")
        if any(b):
            bat.append(at + len(body) // 512)
            body += b"\xff" * 512 + b
        else:
            bat.append(0xFFFFFFFF)
    with open(path, "wb") as fh:
        fh.write(bytes(foot) + bytes(dyn) + struct.pack(">%dI" % n, *bat).ljust(tl, b"\xff") + body + foot)


def _crc32c(b):
    t = _crc32c.t
    c = 0xFFFFFFFF
    for x in b:
        c = t[(c ^ x) & 255] ^ c >> 8
    return c ^ 0xFFFFFFFF


_crc32c.t = []
for _i in range(256):
    _c = _i
    for _ in range(8):
        _c = _c >> 1 ^ (0x82F63B78 if _c & 1 else 0)
    _crc32c.t.append(_c)


def vhdx(disk, path):
    """Dynamic VHDX with an empty log."""
    M = 1 << 20
    bs = 8 * M
    n = -(-len(disk) // bs)
    g = lambda s: uuid.UUID(s).bytes_le
    out = bytearray(3 * M)
    out[0:8] = b"vhdxfile"
    for at, seq in ((64 << 10, 1), (128 << 10, 2)):
        h = bytearray(4096)
        struct.pack_into("<4sIQ16s16s16sHHIQ", h, 0, b"head", 0, seq, uuid.UUID(int=1).bytes_le, uuid.UUID(int=2).bytes_le, b"\0" * 16, 0, 1, M, M)
        struct.pack_into("<I", h, 4, _crc32c(h))
        out[at:at + 4096] = h
    r = bytearray(64 << 10)
    struct.pack_into("<4sII", r, 0, b"regi", 0, 2)
    r[16:48] = g("2DC27766-F623-4200-9D64-115E9BFD4A08") + struct.pack("<QII", 3 * M, M, 1)
    r[48:80] = g("8B7CA206-4790-4B9A-B8FE-575F050F886E") + struct.pack("<QII", 2 * M, M, 1)
    struct.pack_into("<I", r, 4, _crc32c(r))
    out[192 << 10:256 << 10] = r
    out[256 << 10:320 << 10] = r
    m = 2 * M
    items = [("CAA16737-FA36-4D43-B3B6-33F0AA44E76B", struct.pack("<II", bs, 0), 4), ("2FA54224-CD1B-4876-B211-5DBED83BF4B8", struct.pack("<Q", len(disk)), 6),
             ("8141BF1D-A96F-4709-BA47-F233A8FAAB5F", struct.pack("<I", 512), 6), ("CDA348C7-445D-4471-9CC9-E9885251C556", struct.pack("<I", 4096), 6),
             ("BECA12AB-B2E6-4523-93EF-C309E000C746", uuid.UUID(int=3).bytes_le, 6)]
    struct.pack_into("<8sHH", out, m, b"metadata", 0, len(items))
    off = 64 << 10
    for i, (k, v, fl) in enumerate(items):
        out[m + 32 + 32 * i:m + 64 + 32 * i] = g(k) + struct.pack("<IIII", off, len(v), fl, 0)
        out[m + off:m + off + len(v)] = v
        off += len(v)
    bat, body = [], bytearray()
    ratio = (1 << 23) * 512 // bs
    for i in range(n):
        if i and i % ratio == 0:
            bat.append(0)
        b = disk[i * bs:(i + 1) * bs].ljust(bs, b"\0")
        if any(b):
            bat.append(4 * M + len(body) | 6)
            body += b
        else:
            bat.append(0)
    with open(path, "wb") as fh:
        fh.write(bytes(out) + struct.pack("<%dQ" % len(bat), *bat).ljust(M, b"\0") + body)


def vmdk(disk, path):
    """Monolithic sparse VMDK."""
    grain = 128 * SECTOR
    cap = len(disk) // SECTOR
    ng = -(-len(disk) // grain)
    ngt = -(-ng // 512)
    desc = ('# Disk DescriptorFile\nversion=1\nCID=fffffffe\nparentCID=ffffffff\ncreateType="monolithicSparse"\n\n# Extent description\nRW %d SPARSE "%s"\n\n# The Disk Data Base\n#DDB\n\nddb.adapterType = "ide"\n' % (cap, path.replace("\\", "/").split("/")[-1])).encode()
    gd_at = 21
    gt_at = gd_at + (4 * ngt + 511) // 512
    data_at = (gt_at + 4 * ngt + 127) // 128 * 128
    gts, body = [], bytearray()
    for i in range(ngt * 512):
        b = disk[i * grain:(i + 1) * grain] if i < ng else b""
        if any(b):
            gts.append(data_at + len(body) // SECTOR)
            body += b.ljust(grain, b"\0")
        else:
            gts.append(0)
    head = struct.pack("<4sIIQQQQIQQQB4sH", b"KDMV", 1, 1, cap, 128, 1, 20, 512, 0, gd_at, data_at, 0, b"\n \r\n", 0).ljust(512, b"\0")
    gd = struct.pack("<%dI" % ngt, *[gt_at + 4 * i for i in range(ngt)]).ljust((gt_at - gd_at) * 512, b"\0")
    out = (head + desc.ljust(20 * 512, b"\0") + gd + struct.pack("<%dI" % len(gts), *gts)).ljust(data_at * SECTOR, b"\0")
    with open(path, "wb") as fh:
        fh.write(out + body)


def vdi(disk, path):
    """Dynamic VirtualBox disk."""
    bs = 1 << 20
    n = -(-len(disk) // bs)
    m, body = [], bytearray()
    for i in range(n):
        b = disk[i * bs:(i + 1) * bs].ljust(bs, b"\0")
        if any(b):
            m.append(len(body) // bs)
            body += b
        else:
            m.append(0xFFFFFFFF)
    blocks_at = 512
    data_at = (blocks_at + 4 * n + bs - 1) // bs * bs
    h = b"<<< Oracle VM VirtualBox Disk Image >>>\n".ljust(64, b"\0") + struct.pack("<IIIII256sIIIIIIIQIIII", 0xBEDA107F, 0x10001, 400, 1, 0, b"", blocks_at, data_at, 0, 0, 0, 512, 0, len(disk), bs, 0, n, len(body) // bs)
    h += uuid.UUID(int=5).bytes_le + uuid.UUID(int=6).bytes_le
    with open(path, "wb") as fh:
        fh.write((h.ljust(512, b"\0") + struct.pack("<%dI" % n, *m)).ljust(data_at, b"\0") + body)


def qcow2(disk, path):
    cl = 1 << 16
    n = -(-len(disk) // cl)
    per = cl // 8
    nl2 = -(-n // per)
    l2s, body = [], bytearray()
    data_at = (4 + nl2) * cl
    for i in range(nl2 * per):
        b = disk[i * cl:(i + 1) * cl] if i < n else b""
        if any(b):
            l2s.append(data_at + len(body) | 1 << 63)
            body += b.ljust(cl, b"\0")
        else:
            l2s.append(0)
    h = struct.pack(">4sIQIIQIIQQIIQ", b"QFI\xfb", 2, 0, 0, 16, len(disk), 0, nl2, 3 * cl, cl, 1, 0, 0)
    used = 4 + nl2 + len(body) // cl
    out = h.ljust(cl, b"\0") + struct.pack(">Q", 2 * cl).ljust(cl, b"\0") + (b"\0\1" * used).ljust(cl, b"\0")
    out += struct.pack(">%dQ" % nl2, *[(4 + i) * cl | 1 << 63 for i in range(nl2)]).ljust(cl, b"\0") + struct.pack(">%dQ" % len(l2s), *l2s)
    with open(path, "wb") as fh:
        fh.write(out + body)
