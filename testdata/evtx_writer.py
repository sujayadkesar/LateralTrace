"""Writers for Windows event logs (.evtx) and registry hives (regf) used by
LateralTrace's synthetic test data. Standard library only.

EVTX: a 4 KiB file header and 64 KiB chunks holding records in Binary XML
(templates with substitution values, names and template definitions shared
inside a chunk, CRC32 checksums), the layout Windows itself writes.
verify_report.py checks every file written here against Windows' own event
log API (wevtapi), so the fixtures are what Windows would show.

regf: a minimal hive (base block, one hive bin, nk/lf/vk cells), enough for
LateralTrace's SYSTEM hive lookup (computer name, TCP/IP interface addresses).
"""
import re
import struct
import uuid
import zlib

CHUNK = 0x10000
EPOCH_AS_FILETIME = 116444736000000000


def crc(b):
    return zlib.crc32(b) & 0xFFFFFFFF


def filetime(dt):
    """datetime (UTC) -> FILETIME (100 ns since 1601)."""
    return EPOCH_AS_FILETIME + (int(dt.timestamp()) * 1_000_000 + dt.microsecond) * 10


# ----------------------------------------------------------------- values
class V:
    """A substitution value: BinXML value type and its bytes."""

    def __init__(self, ty, data=b""):
        self.ty, self.data = ty, data


NULL = V(0x00)


def s(text):
    return V(0x01, text.encode("utf-16-le"))


def ansi(text):
    return V(0x02, text.encode("cp1252"))


def i8(n): return V(0x03, struct.pack("<b", n))
def u8(n): return V(0x04, struct.pack("<B", n))
def i16(n): return V(0x05, struct.pack("<h", n))
def u16(n): return V(0x06, struct.pack("<H", n))
def i32(n): return V(0x07, struct.pack("<i", n))
def u32(n): return V(0x08, struct.pack("<I", n))
def i64(n): return V(0x09, struct.pack("<q", n))
def u64(n): return V(0x0A, struct.pack("<Q", n))
def boolean(b): return V(0x0D, struct.pack("<I", 1 if b else 0))
def binary(b): return V(0x0E, bytes(b))
def ft(n): return V(0x11, struct.pack("<Q", n))
def hex32(n): return V(0x14, struct.pack("<I", n))
def hex64(n): return V(0x15, struct.pack("<Q", n))


def guid(text):
    return V(0x0F, uuid.UUID(text.strip("{}")).bytes_le)


def systime(y, mo, d, h, mi, sec, ms, dow=0):
    return V(0x12, struct.pack("<8H", y, mo, dow, d, h, mi, sec, ms))


def sid(text):
    p = text.split("-")
    auth, subs = int(p[2]), [int(x) for x in p[3:]]
    return V(0x13, struct.pack("<BB", int(p[1]), len(subs)) + auth.to_bytes(6, "big") + b"".join(struct.pack("<I", x) for x in subs))


def str_array(items):
    return V(0x81, b"".join(x.encode("utf-16-le") + b"\0\0" for x in items))


def u32_array(items):
    return V(0x88, b"".join(struct.pack("<I", x) for x in items))


def typed(name, text):
    """The most specific BinXML type that Windows renders back as exactly `text`."""
    t = str(text)
    if re.fullmatch(r"S-1-\d+(-\d+)+", t):
        return sid(t)
    if re.fullmatch(r"0x[0-9a-f]+", t) and "0x%x" % int(t, 16) == t:
        n = int(t, 16)
        return hex64(n) if (n > 0xFFFFFFFF or name.endswith("LogonId") or name in ("ProcessId", "NewProcessId")) else hex32(n)
    if re.fullmatch(r"\{[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\}", t):
        return guid(t)
    if re.fullmatch(r"[1-9][0-9]{0,8}|0", t) and name in ("LogonType", "KeyLength", "SessionID", "ConnType", "MessageNumber", "MessageTotal"):
        return u32(int(t))
    return s(t)


# ------------------------------------------------------------ BinXML tree
class El:
    """Element: name, [(attribute name, content)], children (El, str, Sub)."""

    def __init__(self, name, attrs=(), children=()):
        self.name, self.attrs, self.children = name, list(attrs), list(children)


class Sub:
    def __init__(self, idx, ty, optional=False):
        self.idx, self.ty, self.optional = idx, ty, optional


def name_hash(text):
    h = 0
    for c in text:
        h = (h * 65599 + ord(c)) & 0xFFFFFFFF
    return h & 0xFFFF


class Chunk:
    def __init__(self):
        self.b = bytearray(512)
        self.names = {}
        self.templates = {}
        self.strings = [0] * 64
        self.tmpl_tab = [0] * 32
        self.first = self.last = None
        self.last_off = 0
        self.free = None  # set by mark_free(): records past it are unused space

    # -- state for rolling back a record that does not fit
    def _save(self):
        return len(self.b), dict(self.names), dict(self.templates), list(self.strings), list(self.tmpl_tab)

    def _restore(self, st):
        n, self.names, self.templates, self.strings, self.tmpl_tab = st
        del self.b[n:]

    def _name(self, text):
        off = self.names.get(text)
        if off is not None:
            self.b += struct.pack("<I", off)
            return
        pos = len(self.b) + 4
        self.b += struct.pack("<I", pos)
        h = name_hash(text)
        self.b += struct.pack("<IHH", self.strings[h % 64], h, len(text)) + text.encode("utf-16-le") + b"\0\0"
        self.strings[h % 64] = pos
        self.names[text] = pos

    def _content(self, c):
        if isinstance(c, Sub):
            self.b += struct.pack("<BHB", 0x0E if c.optional else 0x0D, c.idx, c.ty)
        else:
            self.b += struct.pack("<BBH", 0x05, 0x01, len(c)) + c.encode("utf-16-le")

    def _element(self, el, in_template):
        self.b.append(0x41 if el.attrs else 0x01)
        if in_template:
            self.b += struct.pack("<H", 0xFFFF)
        size_at = len(self.b)
        self.b += b"\0" * 4
        self._name(el.name)
        if el.attrs:
            alen_at = len(self.b)
            self.b += b"\0" * 4
            for i, (an, av) in enumerate(el.attrs):
                self.b.append(0x46 if i < len(el.attrs) - 1 else 0x06)
                self._name(an)
                self._content(av)
            struct.pack_into("<I", self.b, alen_at, len(self.b) - alen_at - 4)
        if el.children:
            self.b.append(0x02)
            for c in el.children:
                if isinstance(c, El):
                    self._element(c, in_template)
                else:
                    self._content(c)
            self.b.append(0x04)
        else:
            self.b.append(0x03)
        struct.pack_into("<I", self.b, size_at, len(self.b) - size_at - 4)

    def _instance(self, key, tree, values):
        self.b += struct.pack("<BBI", 0x0C, 0x01, crc(key.encode()))
        if key in self.templates:
            self.b += struct.pack("<I", self.templates[key])
        else:
            pos = len(self.b) + 4
            self.b += struct.pack("<I", pos)
            self.templates[key] = pos
            bucket = crc(key.encode()) % 32
            self.b += struct.pack("<I", self.tmpl_tab[bucket]) + uuid.uuid5(uuid.NAMESPACE_URL, "lateraltrace:" + key).bytes_le
            self.tmpl_tab[bucket] = pos
            size_at = len(self.b)
            self.b += b"\0" * 4
            self.b += bytes([0x0F, 1, 1, 0])
            self._element(tree, True)
            self.b.append(0x00)
            struct.pack_into("<I", self.b, size_at, len(self.b) - size_at - 4)
        self.b += struct.pack("<I", len(values))
        for v in values:
            self.b += struct.pack("<HBB", len(v.data), v.ty, 0)
        for v in values:
            self.b += v.data

    def add(self, rid, written, key, tree, values):
        """Appends one record; False (and nothing written) when the chunk is full."""
        st = self._save()
        start = len(self.b)
        self.b += struct.pack("<IIQQ", 0x2A2A, 0, rid, written)
        self.b += bytes([0x0F, 1, 1, 0])
        self._instance(key, tree, values)
        self.b.append(0x00)
        while (len(self.b) + 4 - start) % 8:
            self.b.append(0)
        size = len(self.b) + 4 - start
        self.b += struct.pack("<I", size)
        struct.pack_into("<I", self.b, start + 4, size)
        if len(self.b) > CHUNK:
            self._restore(st)
            return False
        if self.free is None:
            self.first = rid if self.first is None else self.first
            self.last = rid
            self.last_off = start
        return True

    def mark_free(self):
        """Records added from now on lie in unused space, as after a log was cleared or overwritten."""
        self.free = len(self.b)

    def bytes(self):
        free = self.free if self.free is not None else len(self.b)
        b = bytearray(self.b) + bytearray(CHUNK - len(self.b))
        h = struct.pack("<8sQQQQIII", b"ElfChnk\0", self.first or 0, self.last or 0, self.first or 0, self.last or 0, 128, self.last_off, free)
        b[0:len(h)] = h
        struct.pack_into("<I", b, 52, crc(bytes(b[512:free])))
        struct.pack_into("<I", b, 120, 0)
        struct.pack_into("<64I", b, 128, *self.strings)
        struct.pack_into("<32I", b, 384, *self.tmpl_tab)
        struct.pack_into("<I", b, 124, crc(bytes(b[0:120]) + bytes(b[128:512])))
        return bytes(b)


class EvtxWriter:
    """Collects records and writes a complete .evtx file."""

    def __init__(self):
        self.chunks = [Chunk()]
        self.next_id = 1

    def add(self, written, key, tree, values, rid=None):
        rid = self.next_id if rid is None else rid
        if not self.chunks[-1].add(rid, written, key, tree, values):
            if self.chunks[-1].free is not None:
                raise ValueError("unused-space records must fit in the last chunk")
            self.chunks.append(Chunk())
            if not self.chunks[-1].add(rid, written, key, tree, values):
                raise ValueError("record larger than a chunk")
        self.next_id = max(self.next_id, rid + 1)
        return rid

    def add_unused(self, written, key, tree, values, rid):
        """A record left in the last chunk's unused space (only a recovering reader sees it)."""
        c = self.chunks[-1]
        if c.free is None:
            c.mark_free()
        if not c.add(rid, written, key, tree, values):
            raise ValueError("no room for an unused-space record")

    def bytes(self):
        n = len(self.chunks)
        hdr = bytearray(4096)
        struct.pack_into("<8sQQQIHHHH", hdr, 0, b"ElfFile\0", 0, n - 1, self.next_id, 128, 2, 3, 4096, n)
        struct.pack_into("<I", hdr, 120, 0)
        struct.pack_into("<I", hdr, 124, crc(bytes(hdr[0:120])))
        return bytes(hdr) + b"".join(c.bytes() for c in self.chunks)

    def write(self, path):
        with open(path, "wb") as fh:
            fh.write(self.bytes())


# ------------------------------------------------------- Windows event tree
EVENT_NS = "http://schemas.microsoft.com/win/2004/08/events/event"
SYSTEM_SUBS = 15  # substitution indices 0..14 are System values, event data follows


def event_tree(provider, provider_guid, data_names, data_types, user_data=None, source_name=None):
    """The template Windows builds for a manifest event: System values as
    substitutions (Qualifiers, ActivityID and UserID optional), then EventData
    <Data Name=…> elements or a UserData element with one child per value."""
    prov_attrs = [("Name", provider)]
    if provider_guid:
        prov_attrs.append(("Guid", provider_guid))
    if source_name:
        prov_attrs.append(("EventSourceName", source_name))
    system = El("System", children=[
        El("Provider", prov_attrs),
        El("EventID", [("Qualifiers", Sub(4, 0x06, True))], [Sub(3, 0x06)]),
        El("Version", children=[Sub(11, 0x04)]),
        El("Level", children=[Sub(0, 0x04)]),
        El("Task", children=[Sub(2, 0x06)]),
        El("Opcode", children=[Sub(1, 0x04)]),
        El("Keywords", children=[Sub(5, 0x15)]),
        El("TimeCreated", [("SystemTime", Sub(6, 0x11))]),
        El("EventRecordID", children=[Sub(10, 0x0A)]),
        El("Correlation", [("ActivityID", Sub(7, 0x0F, True))]),
        El("Execution", [("ProcessID", Sub(8, 0x08)), ("ThreadID", Sub(9, 0x08))]),
        El("Channel", children=[Sub(13, 0x01)]),
        El("Computer", children=[Sub(14, 0x01)]),
        El("Security", [("UserID", Sub(12, 0x13, True))]),
    ])
    if user_data:
        root, ns = user_data
        body = El("UserData", children=[El(root, [("xmlns", ns)], [El(n, children=[Sub(SYSTEM_SUBS + i, t)]) for i, (n, t) in enumerate(zip(data_names, data_types))])])
    else:
        body = El("EventData", children=[El("Data", [("Name", n)], [Sub(SYSTEM_SUBS + i, t)]) for i, (n, t) in enumerate(zip(data_names, data_types))])
    return El("Event", [("xmlns", EVENT_NS)], [system, body])


def system_values(eid, rid, created, channel, computer, level=4, task=0, opcode=0, keywords=0x8000000000000000,
                  version=0, qualifiers=None, activity=None, pid=4, tid=8, user_sid=None):
    return [u8(level), u8(opcode), u16(task), u16(eid), u16(qualifiers) if qualifiers is not None else NULL,
            hex64(keywords), ft(created), guid(activity) if activity else NULL, u32(pid), u32(tid), u64(rid),
            u8(version), sid(user_sid) if user_sid else NULL, s(channel), s(computer)]


# ------------------------------------------------------------------- regf
def _cell(data):
    n = (len(data) + 4 + 7) & ~7
    return struct.pack("<i", -n) + data + b"\0" * (n - 4 - len(data))


def write_hive(path, keys, written, times=None):
    """keys: {"A\\B\\C": [(value name, REG type, bytes)]}; every parent is created.
    written: FILETIME stored as each key's last-written time, times: {key: FILETIME} exceptions."""
    tree = {}
    for k in keys:
        node = tree
        for part in k.split("\\"):
            node = node.setdefault(part, {})
    cells = bytearray()

    def alloc(data):
        # cell offsets count from the first hive bin, whose header takes 32 bytes
        off = 32 + len(cells)
        cells.extend(_cell(data))
        return off

    def put(name, node, parent, path_):
        own_values = keys.get(path_, [])
        nk_off = alloc(b"\0" * (0x4C + len(name)))  # placeholder, rewritten below
        subs = [(n, put(n, node[n], nk_off, (path_ + "\\" if path_ else "") + n)) for n in sorted(node, key=str.lower)]
        lf = 0xFFFFFFFF
        if subs:
            lf = alloc(b"lf" + struct.pack("<H", len(subs)) + b"".join(struct.pack("<I", o) + n.encode("ascii")[:4].ljust(4, b"\0") for n, o in subs))
        vl = 0xFFFFFFFF
        if own_values:
            vks = []
            for vn, ty, data in own_values:
                if len(data) <= 4:
                    vks.append(alloc(b"vk" + struct.pack("<HII", len(vn), 0x80000000 | len(data), int.from_bytes(data.ljust(4, b"\0"), "little")) + struct.pack("<IHH", ty, 1, 0) + vn.encode("ascii")))
                else:
                    d = alloc(data)
                    vks.append(alloc(b"vk" + struct.pack("<HII", len(vn), len(data), d) + struct.pack("<IHH", ty, 1, 0) + vn.encode("ascii")))
            vl = alloc(b"".join(struct.pack("<I", o) for o in vks))
        flags = 0x20 | (0x2C if parent is None else 0)
        nk = (b"nk" + struct.pack("<HQII", flags, (times or {}).get(path_, written), 0, parent if parent is not None else 0)
              + struct.pack("<IIIIII", len(subs), 0, lf, 0xFFFFFFFF, len(own_values), vl)
              + struct.pack("<IIIIIII", 0xFFFFFFFF, 0xFFFFFFFF, 0, 0, 0, 0, 0)
              + struct.pack("<HH", len(name), 0) + name.encode("ascii"))
        c = _cell(nk)
        cells[nk_off - 32:nk_off - 32 + len(c)] = c
        return nk_off

    root = put("ROOT", tree, None, "")
    # hive bin: 32-byte header, cells, the rest one free cell
    body = 32 + len(cells)
    size = (body + 4095) // 4096 * 4096
    hbin = bytearray(size)
    struct.pack_into("<4sII", hbin, 0, b"hbin", 0, size)
    hbin[32:32 + len(cells)] = cells
    if size - body >= 8:
        struct.pack_into("<i", hbin, body, size - body)
    base = bytearray(4096)
    struct.pack_into("<4sIIQIIIIIII", base, 0, b"regf", 1, 1, written, 1, 5, 0, 1, root, size, 1)
    chk = 0
    for i in range(0, 508, 4):
        chk ^= struct.unpack_from("<I", base, i)[0]
    struct.pack_into("<I", base, 508, chk)
    with open(path, "wb") as fh:
        fh.write(bytes(base) + bytes(hbin))


def reg_sz(text):
    return 1, (text + "\0").encode("utf-16-le")


def reg_multi_sz(items):
    return 7, b"".join((x + "\0").encode("utf-16-le") for x in items) + b"\0\0"


def reg_dword(n):
    return 4, struct.pack("<I", n)
