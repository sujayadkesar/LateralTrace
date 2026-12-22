#!/usr/bin/env python3
"""Generates disk images of a synthetic workstation whose event logs were tampered with.

  python gen_image.py [-o scenario_image]

WS03 (10.10.1.23), Windows installed 2025-06-01. Everything is invented.
  03:10  svc_backup signs in over RDP from WS02. The Security log was cleared at 03:40
         and the session record was cut out of the session log, so only the RDP input
         devices, prefetch, BAM and the change journal show it
  03:15  RDP onwards to DC01 as da_admin: registry history, saved .rdp file, jump list,
         bitmap cache, UserAssist, prefetch and command history, no event
  03:22  PsExec to FS01, 03:30 PSEXESVC on WS03 itself, deleted afterwards
  03:41  the attacker deletes the .rdp file from the desktop
The Application log is gone altogether.

Writes the same disk as raw, split raw, E01, Ex01, VHD, VHDX, VMDK, VDI and QCOW2, a
volume without partition table, a GPT disk, the files as a collected folder, and damaged
or unsupported images under bad/.
"""
import argparse
import codecs
import datetime as dt
import os
import struct
import sys

import evtx_writer as ew
import gen_testdata as g
import image_writer as iw

at = g.at
FT = ew.filetime
SID = g.SIDB + "-1105"
INSTALLED = dt.datetime(2025, 6, 1, 8, 0, tzinfo=dt.timezone.utc)
LOGS = "\\Windows\\System32\\winevt\\Logs\\"
CFG = "\\Windows\\System32\\config\\"
HOME = "\\Users\\svc_backup"


def prefetch(exe, folder, runs, times, extra=()):
    """Windows 10 prefetch file (version 30) as it looks after decompression."""
    vol = "\\VOLUME{01dbd2c5a1b2c3d4-5e6f7a8b}"
    names = "".join(vol + p.upper() + "\0" for p in ("\\Windows\\System32\\ntdll.dll", folder + "\\" + exe) + tuple(extra)).encode("utf-16-le")
    h = 0x1000 + sum(ord(c) * (i + 7) for i, c in enumerate(exe + folder.upper()))
    # one loaded-file entry and one trace entry, then the names
    d = bytearray(304) + struct.pack("<IIIIIIQ", 0, 1, 1, 0, 0, 2, 0) + struct.pack("<IBBH", 0, 1, 1, 1)
    fo = len(d)
    vo = (fo + len(names) + 7) & ~7
    v = struct.pack("<IIQI", 96, len(vol), FT(INSTALLED), 0x5E6F7A8B).ljust(96, b"\0") + (vol + "\0").encode("utf-16-le")
    struct.pack_into("<I4sII", d, 0, 30, b"SCCA", 17, vo + len(v))
    d[16:16 + 2 * len(exe)] = exe.encode("utf-16-le")
    struct.pack_into("<I", d, 76, h)
    struct.pack_into("<IIIIIIIII", d, 84, 304, 1, 336, 1, fo, len(names), vo, 1, len(v))
    for i, t in enumerate(sorted(times, reverse=True)[:8]):
        struct.pack_into("<Q", d, 128 + 8 * i, FT(t))
    struct.pack_into("<I", d, 208, runs)
    return "\\Windows\\Prefetch\\%s-%08X.pf" % (exe, h), bytes(d) + names.ljust(vo - fo, b"\0") + v


def lnk(path, args="", machine="ws03", when=INSTALLED):
    info = struct.pack("<IIIIIII", 0, 28, 1, 28, 28 + 17, 0, 0) + struct.pack("<IIII", 17, 3, 0x5E6F7A8B, 16) + b"\0" + path.encode("ascii") + b"\0"
    info += b"\0"
    info = struct.pack("<I", len(info)) + info[4:24] + struct.pack("<I", len(info) - 1) + info[28:]
    d = struct.pack("<I16sIIQQQIIIHHII", 76, bytes.fromhex("0114020000000000c000000000000046"), 2 | 0x80 | (0x20 if args else 0), 0x20, FT(when), FT(when), FT(when), 900000, 0, 1, 0, 0, 0, 0) + info
    if args:
        d += struct.pack("<H", len(args)) + args.encode("utf-16-le")
    d += struct.pack("<IIII16s", 0x60, 0xA0000003, 0x58, 0, machine.encode("ascii")) + b"\x11" * 64
    return d + b"\0" * 4


def jump_list(entries):
    """automaticDestinations-ms: an OLE file with one shortcut per entry and the DestList.
    entries: [(target text, shortcut, last used, count)]"""
    dl = struct.pack("<IIIfQQ", 4, len(entries), 0, 1.0, len(entries), len(entries))
    streams = []
    for i, (text, link, when, count) in enumerate(entries, 1):
        streams.append(("%x" % i, link))
        dl += b"\0" * 72 + b"ws03".ljust(16, b"\0") + struct.pack("<IIfQiIIQ", i, 0, 1.0, FT(when), -1, 0, count, 0) + struct.pack("<H", len(text)) + text.encode("utf-16-le") + b"\0" * 4
    streams.append(("DestList", dl))
    mini, mfat, ents = bytearray(), [], []
    for name, d in streams:
        n = -(-len(d) // 64)
        first = len(mfat)
        mfat += [first + k + 1 for k in range(n - 1)] + [0xFFFFFFFE]
        mini += d.ljust(n * 64, b"\0")
        ents.append((name, 2, first, len(d)))
    pad = lambda b: b.ljust(-(-len(b) // 512) * 512, b"\0")
    msec = pad(bytes(mini))
    ents.insert(0, ("Root Entry", 5, 3, len(mini)))
    dirs = b""
    for k, (name, ty, first, size) in enumerate(ents):
        nm = (name + "\0").encode("utf-16-le")
        right = k + 1 if 0 < k < len(ents) - 1 else 0xFFFFFFFF
        dirs += nm.ljust(64, b"\0") + struct.pack("<HBBIII16sIQQIQ", len(nm), ty, 1, 0xFFFFFFFF, right, 1 if k == 0 else 0xFFFFFFFF, b"\0" * 16, 0, 0, 0, first, size)
    # sector 0: FAT, 1: mini FAT, 2: (unused), 3..: mini stream, then the directory
    mf = struct.pack("<%dI" % len(mfat), *mfat).ljust(512, b"\xff")
    nm, dsec = len(msec) // 512, pad(dirs)
    nd = len(dsec) // 512
    chain = lambda a, n: [a + i + 1 for i in range(n - 1)] + [0xFFFFFFFE]
    fat = [0xFFFFFFFD, 0xFFFFFFFE, 0xFFFFFFFF] + chain(3, nm) + chain(3 + nm, nd)
    head = bytes.fromhex("d0cf11e0a1b11ae1") + b"\0" * 16 + struct.pack("<HHHHH6xIIIIIIIII", 0x3E, 3, 0xFFFE, 9, 6, 0, 1, 3 + nm, 0, 4096, 1, 1, 0xFFFFFFFE, 0) + struct.pack("<I", 0).ljust(436, b"\xff")
    return head + struct.pack("<%dI" % len(fat), *fat).ljust(512, b"\xff") + mf + b"\0" * 512 + msec + dsec


def rdp_cache(tiles):
    d = b"RDP8bmp\0" + struct.pack("<I", 6)
    for i in range(tiles):
        d += struct.pack("<QHH", 0x1122334455667788 + i, 64, 64) + bytes([i * 7 & 255, 90, 160, 255]) * 4096
    return d


def userassist(count, when, focus_ms):
    d = bytearray(72)
    struct.pack_into("<IIII", d, 0, 0, count, 3, focus_ms)
    struct.pack_into("<Q", d, 60, FT(when))
    return bytes(d)


def hives():
    sz, dw = ew.reg_sz, ew.reg_dword
    ft = lambda t: (3, struct.pack("<Q", FT(t)))
    bam = lambda t: (3, struct.pack("<Q", FT(t)).ljust(24, b"\0"))
    cs = "ControlSet001\\"
    system = g.system_hive("WS03", "10.10.1.23", "10.10.1.1")
    times = {}
    # one keyboard and one mouse per RDP session, first an administrator's, then the attacker's
    for n, t in ((1, dt.datetime(2026, 2, 2, 9, 30, tzinfo=dt.timezone.utc)), (2, at(3, 10, 5))):
        for kind in ("Keyboard", "Mouse"):
            k = cs + "Enum\\TERMINPUT_BUS\\UMB\\7&1a2b3c4d&0&Session%d%s0" % (n, kind)
            system[k] = [("ClassGUID", *sz("{4d36e96b-e325-11ce-bfc1-08002be10318}")), ("HardwareID", *ew.reg_multi_sz(["TERMINPUT_BUS\\RDP_KBD" if kind == "Keyboard" else "TERMINPUT_BUS\\RDP_MOU"]))]
            times[k] = FT(t)
            for prop in ("0064", "0065", "0066"):
                system[k + "\\Properties\\{83da6326-97a6-4088-9453-a1923f573b29}\\" + prop] = [("", *ft(t))]
    system[cs + "Control\\Terminal Server"] = [("fDenyTSConnections", *dw(0))]
    system[cs + "Services\\bam\\State\\UserSettings\\" + SID] = [
        ("Version", *dw(1)), ("\\Device\\HarddiskVolume3\\Windows\\System32\\mstsc.exe", *bam(at(3, 15, 2))), ("\\Device\\HarddiskVolume3\\Windows\\System32\\rdpclip.exe", *bam(at(3, 10, 8))),
        ("\\Device\\HarddiskVolume3\\Users\\svc_backup\\Downloads\\PsExec64.exe", *bam(at(3, 22, 1)))]
    system[cs + "Services\\PSEXESVC"] = [("ImagePath", *sz("%SystemRoot%\\PSEXESVC.exe")), ("DisplayName", *sz("PSEXESVC")), ("Start", *dw(3)), ("Type", *dw(16)), ("ObjectName", *sz("LocalSystem"))]
    times[cs + "Services\\PSEXESVC"] = FT(at(3, 30, 0))
    nt = "Microsoft\\Windows NT\\CurrentVersion"
    software = {
        nt: [("ProductName", *sz("Windows 10 Pro")), ("DisplayVersion", *sz("22H2")), ("CurrentBuild", *sz("19045")), ("InstallDate", *dw(int(INSTALLED.timestamp())))],
        nt + "\\ProfileList\\" + SID: [("ProfileImagePath", *sz("C:" + HOME))],
    }
    ts = "Software\\Microsoft\\Terminal Server Client"
    ua = "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\UserAssist\\{CEBFF5CD-ACE2-4F4F-9178-9926F41749EA}\\Count"
    rot = lambda s: codecs.encode(s, "rot13")
    user = {
        ts + "\\Default": [("MRU0", *sz("DC01")), ("MRU1", *sz("10.10.1.30"))],
        ts + "\\Servers\\DC01": [("UsernameHint", *sz("CORP\\da_admin"))],
        ts + "\\Servers\\10.10.1.30": [("UsernameHint", *sz("CORP\\svc_backup"))],
        ts + "\\LocalDevices": [("DC01", *dw(0x4C))],
        ua: [(rot("{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}\\mstsc.exe"), 3, userassist(4, at(3, 15, 1), 840000))],
        "Software\\Sysinternals\\PsExec": [("EulaAccepted", *dw(1))],
    }
    old = FT(dt.datetime(2026, 2, 20, 11, 5, tzinfo=dt.timezone.utc))
    ut = {ts + "\\Default": FT(at(3, 15, 6)), ts + "\\Servers\\DC01": FT(at(3, 15, 9)), ts + "\\Servers\\10.10.1.30": old, ts + "\\LocalDevices": FT(at(3, 15, 7)), "Software\\Sysinternals\\PsExec": FT(at(3, 22, 1))}
    return system, times, software, user, ut


def event_logs(tmp):
    """{file name: bytes}. Security starts anew at 03:40, the session log lacks three records."""
    files = {}

    def log(name, rows, skip=()):
        h = g.Host("WS03")
        for r in rows:
            h.evt(*r)
        w = ew.EvtxWriter()
        rid = 0
        for when, _, p in h.rows:
            rid += 1
            while rid in skip:
                rid += 1
            p["computer"] = "WS03.corp.local"
            t, key, tree, vals, _ = g.evtx_record(w, when, p, rid)
            w.add(t, key, tree, vals, rid)
        files[name] = w.bytes()

    day = dt.timedelta(days=1)
    d = g.DOM
    sess = []
    for i in range(12):  # an administrator's sessions from DC01, every ten days
        t = dt.datetime(2025, 11, 12, 9, 30, tzinfo=dt.timezone.utc) + 10 * i * day
        if i == 0:  # the first logon after the installation
            t = INSTALLED + dt.timedelta(minutes=10)
        if i == 8:
            t = dt.datetime(2026, 2, 2, 9, 30, 4, tzinfo=dt.timezone.utc)
        for eid, off in ((21, 0), (22, 1)):
            sess.append((t + dt.timedelta(seconds=off), g.LSM, eid, dict(User=d + "\\it_admin", SessionID="2", Address=g.IPS["DC01"])))
    sess.sort(key=lambda r: r[0])
    sess.append((at(6, 0, 0), g.LSM, 21, dict(User=d + "\\it_admin", SessionID="3", Address=g.IPS["DC01"])))
    log(g.CHANNEL_FILE[g.LSM], sess, skip=range(25, 28))
    sub = dict(SubjectUserSid=SID, SubjectUserName="svc_backup", SubjectDomainName=d, SubjectLogonId="0x4400aa")
    rows = [(at(3, 40, 0), g.EVL, 1102, sub)]
    for i in range(20):
        rows.append((at(4, 0, i), g.SEC, 4672, dict(SubjectUserSid="S-1-5-18", SubjectUserName="SYSTEM", SubjectDomainName="NT AUTHORITY", SubjectLogonId="0x3e7", PrivilegeList="SeTcbPrivilege")))
    log("Security.evtx", rows)
    svc = lambda n: dict(ServiceName=n, ImagePath="C:\\Windows\\System32\\svchost.exe -k netsvcs", ServiceType="user mode service", StartType="demand start", AccountName="LocalSystem")
    log("System.evtx", [(INSTALLED + dt.timedelta(minutes=5), g.SCM, 7045, svc("Windows Service A")), (at(2, 0, 0), g.SCM, 7045, svc("Windows Service B"))])
    # other logs every Windows has; none of them is about lateral movement
    for n in ("Setup", "Microsoft-Windows-Kernel-Boot%4Operational", "Microsoft-Windows-Ntfs%4Operational", "Microsoft-Windows-GroupPolicy%4Operational", "Microsoft-Windows-UAC%4Operational",
              "Microsoft-Windows-WMI-Activity%4Operational", "Microsoft-Windows-Bits-Client%4Operational", "Microsoft-Windows-Shell-Core%4Operational"):
        log(n + ".evtx", [(at(1, 0, 0), g.SCM, 7045, svc("Windows Service C"))])
    return files


def build(tmp):
    """The volume and the same files as a list for the collected folder."""
    vol = iw.Ntfs(32 << 20 >> 12, FT(INSTALLED))
    files = []

    def add(path, data, created=INSTALLED, modified=None, **kw):
        modified = modified or created
        n = vol.add(path, data, FT(created), FT(modified), **kw)
        if not kw.get("deleted"):
            files.append((path, data, modified))
        return n

    system, st, software, user, ut = hives()

    def hive(path, keys, times=None):
        p = os.path.join(tmp, "hive.tmp")
        ew.write_hive(p, keys, FT(at(3, 45, 0)), times)
        with open(p, "rb") as fh:
            b = fh.read()
        os.remove(p)
        add(path, b, INSTALLED, at(3, 45, 0))

    hive(CFG + "SYSTEM", system, st)
    hive(CFG + "SOFTWARE", software)
    hive(HOME + "\\NTUSER.DAT", user, ut)
    for name, b in event_logs(tmp).items():
        add(LOGS + name, b, at(3, 40, 0) if name == "Security.evtx" else INSTALLED, at(4, 1, 0))
    sys32 = "\\Windows\\System32"
    feb = dt.datetime(2026, 2, 2, 9, 30, 6, tzinfo=dt.timezone.utc)
    pf = {}
    for exe, folder, runs, times in (("MSTSC.EXE", sys32, 5, [at(3, 15, 2)]), ("RDPCLIP.EXE", sys32, 2, [at(3, 10, 7), feb]), ("TSTHEME.EXE", sys32, 2, [at(3, 10, 8), feb]),
                                     ("PSEXEC64.EXE", HOME + "\\Downloads", 1, [at(3, 22, 1)]), ("PSEXESVC.EXE", "\\Windows", 1, [at(3, 30, 1)]), ("WEVTUTIL.EXE", sys32, 1, [at(3, 40, 0)])):
        path, b = prefetch(exe, folder, runs, times)
        pf[exe] = (path, add(path, b, min(times) + dt.timedelta(seconds=10), max(times) + dt.timedelta(seconds=10)))
    add(HOME + "\\Documents\\Default.rdp", "\ufefffull address:s:DC01\r\nusername:s:CORP\\da_admin\r\nredirectclipboard:i:1\r\ndrivestoredirect:s:*\r\n".encode("utf-16-le"), at(3, 15, 8))
    add(HOME + "\\Desktop\\dc.rdp", "full address:s:DC01:3389\r\nusername:s:CORP\\da_admin\r\n".encode(), at(3, 16, 0), deleted=True)
    recent = HOME + "\\AppData\\Roaming\\Microsoft\\Windows\\Recent\\AutomaticDestinations\\"
    add(recent + "1bc392b8e104a00e.automaticDestinations-ms", jump_list([("DC01", lnk("C:\\Windows\\System32\\mstsc.exe", '/v:"DC01"'), at(3, 15, 6), 1)]), at(3, 15, 6))
    add(HOME + "\\AppData\\Local\\Microsoft\\Terminal Server Client\\Cache\\Cache0000.bin", rdp_cache(24), at(3, 15, 12), at(3, 38, 0))
    add(HOME + "\\AppData\\Roaming\\Microsoft\\Windows\\PowerShell\\PSReadLine\\ConsoleHost_history.txt",
        b"whoami\r\nmstsc /v:DC01\r\n.\\PsExec64.exe \\\\10.10.1.30 -accepteula cmd\r\nwevtutil cl Security\r\n", at(3, 14, 0), at(3, 40, 0))
    for i in range(30):  # ordinary files
        add("\\Program Files\\App\\file%02d.dat" % i, bytes([i]) * (700 * i), INSTALLED)
    CREATE, DELETE, EXTEND, CLOSE = 0x100, 0x200, 0x2, 0x80000000
    base = lambda p: p.rsplit("\\", 1)[1]
    j = [(FT(at(3, 10, 17)), base(pf["RDPCLIP.EXE"][0]), EXTEND | CLOSE, pf["RDPCLIP.EXE"][1], 24), (FT(at(3, 15, 12)), base(pf["MSTSC.EXE"][0]), EXTEND | CLOSE, pf["MSTSC.EXE"][1], 24),
         (FT(at(3, 16, 0)), "dc.rdp", CREATE | CLOSE, 60, 25), (FT(at(3, 30, 0)), "PSEXESVC.exe", CREATE, 61, 26), (FT(at(3, 30, 5)), "PSEXESVC.exe", DELETE | CLOSE, 61, 26),
         (FT(at(3, 41, 0)), "dc.rdp", DELETE | CLOSE, 60, 25)]
    usn = iw.usn_records([(FT(at(3, 0, i % 60)), "tmp%04d.log" % i, CREATE | CLOSE, 100 + i, 5) for i in range(300)] + j)
    vol.add("\\$Extend\\$UsnJrnl", b"", FT(INSTALLED), streams={"$J": usn}, sparse=64)
    files.append(("\\$Extend\\$J", usn, at(4, 0, 0)))
    return vol.bytes(), files


def bad_images(root, disk, vol):
    """Images with something wrong; each must give a clear message and no crash."""
    os.makedirs(root, exist_ok=True)

    def put(name, b):
        with open(os.path.join(root, name), "wb") as fh:
            fh.write(b)

    segs = iw.e01(disk, os.path.join(root, "missing"), 100)
    os.remove(segs[1])
    segs = iw.e01(disk, os.path.join(root, "truncated"), 1 << 20)
    b = open(segs[0], "rb").read()
    put("truncated.E01", b[:len(b) * 2 // 3])
    segs = iw.e01(disk, os.path.join(root, "flipped"), 1 << 20)
    b = bytearray(open(segs[0], "rb").read())
    for k in range(3):  # damage inside three compressed chunks
        b[len(b) // 5 * (k + 1)] ^= 0x5A
    put("flipped.E01", bytes(b))
    put("cut.dd", disk[:len(disk) * 3 // 5])
    v = bytearray(vol)
    v[0:512] = b"\0" * 512
    put("noboot.dd", iw.mbr_disk(bytes(v)))
    put("empty.dd", b"\0" * (4 << 20))
    e = bytearray(4 << 20)
    e[3:11] = b"-FVE-FS-"
    e[510:512] = b"\x55\xaa"
    put("bitlocker.dd", iw.mbr_disk(bytes(e)))
    e = bytearray(4 << 20)
    e[1080:1082] = b"\x53\xef"
    put("ext4.dd", iw.mbr_disk(bytes(e)))


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("-o", "--out", default=os.path.join(os.path.dirname(os.path.abspath(__file__)), "scenario_image"))
    a = ap.parse_args(argv)
    root = a.out
    os.makedirs(root, exist_ok=True)
    vol, files = build(root)
    disk = iw.mbr_disk(vol)

    def put(name, b):
        with open(os.path.join(root, name), "wb") as fh:
            fh.write(b)

    p = lambda n: os.path.join(root, n)
    put("WS03.dd", disk)
    put("WS03_volume.img", vol)
    put("WS03_gpt.raw", iw.gpt_disk(vol))
    os.makedirs(p("split"), exist_ok=True)
    iw.split_raw(disk, p("split\\WS03" if os.name == "nt" else "split/WS03"), 10 << 20)
    iw.e01(disk, p("WS03"), 200)
    iw.ex01(disk, p("WS03.Ex01"))
    iw.vhd(disk, p("WS03.vhd"))
    iw.vhdx(disk, p("WS03.vhdx"))
    iw.vmdk(disk, p("WS03.vmdk"))
    iw.vdi(disk, p("WS03.vdi"))
    iw.qcow2(disk, p("WS03.qcow2"))
    for path, data, mtime in files:
        f = os.path.join(root, "collected", "WS03", "C", *path.strip("\\").split("\\"))
        os.makedirs(os.path.dirname(f), exist_ok=True)
        with open(f, "wb") as fh:
            fh.write(data)
        os.utime(f, (mtime.timestamp(),) * 2)
    bad_images(p("bad"), disk, vol)
    print("wrote WS03 as disk images (%d MB) and as a collected folder to %s" % (len(disk) >> 20, root))


if __name__ == "__main__":
    sys.exit(main())
