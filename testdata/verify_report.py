#!/usr/bin/env python3
"""End-to-end check of LateralTrace against the synthetic scenario.

  python verify_report.py --exe ..\\release\\LateralTrace.exe

1. regenerates the scenario (gen_testdata.py)
2. runs `LateralTrace analyze` twice (HTML + --json)
3. checks every expected detection, edge, chain and summary
4. checks the two runs are identical (determinism) and the HTML is self-contained
5. native event logs: reads the same hosts from .evtx folders (no plaso) and
   checks that every event-log finding, edge and chain is found again; on
   Windows also that every record reads exactly as Windows' own event log API
   renders it; and that damaged, truncated and cleared logs are handled
6. disk images: writes one synthetic Windows volume in every supported container
   (gen_image.py), checks that all of them give the same findings, that activity the
   event logs no longer show is found from other artifacts, and that damaged, incomplete,
   encrypted and foreign images are reported as such instead of failing
Exit code 0 when everything passes.
"""
import argparse
import collections
import datetime as dt
import json
import os
import re
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ATT = "203.0.113.45"


def run(exe, scen, out_html, out_json):
    return run_inputs(exe, [os.path.join(scen, f) for f in sorted(os.listdir(scen))], out_html, out_json)


def run_inputs(exe, inputs, out_html, out_json):
    cmd = [exe, "analyze", "-q", "--case", "Synthetic scenario", "-o", out_html, "--json", out_json] + inputs
    p = subprocess.run(cmd, capture_output=True, text=True)
    if p.returncode != 0:
        print(p.stdout, p.stderr)
        sys.exit("analyzer failed")
    with open(out_json, encoding="utf-8") as fh:
        return json.load(fh), p.stdout


# ---------------------------------------------------------------- native EVTX
NS = "{http://schemas.microsoft.com/win/2004/08/events/event}"


def windows_events(path):
    """Every record as Windows' own event log API renders it (wevtapi EvtQuery/EvtRender)."""
    import ctypes
    from ctypes import wintypes
    w = ctypes.WinDLL("wevtapi.dll", use_last_error=True)
    H = ctypes.c_void_p
    w.EvtQuery.restype = H
    w.EvtQuery.argtypes = [H, wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.DWORD]
    w.EvtNext.argtypes = [H, wintypes.DWORD, ctypes.POINTER(H), wintypes.DWORD, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD)]
    w.EvtRender.argtypes = [H, H, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p, ctypes.POINTER(wintypes.DWORD), ctypes.POINTER(wintypes.DWORD)]
    w.EvtClose.argtypes = [H]
    q = w.EvtQuery(None, path, None, 0x2 | 0x100)  # EvtQueryFilePath | EvtQueryForwardDirection
    if not q:
        raise OSError(ctypes.get_last_error(), "EvtQuery failed: " + path)
    out, arr, n = [], (H * 64)(), wintypes.DWORD()
    buf = ctypes.create_unicode_buffer(1 << 16)
    try:
        while w.EvtNext(q, 64, arr, 0xFFFFFFFF, 0, ctypes.byref(n)):
            for i in range(n.value):
                used, props = wintypes.DWORD(), wintypes.DWORD()
                if not w.EvtRender(None, arr[i], 1, ctypes.sizeof(buf), buf, ctypes.byref(used), ctypes.byref(props)):
                    buf = ctypes.create_unicode_buffer(used.value // 2 + 16)
                    w.EvtRender(None, arr[i], 1, ctypes.sizeof(buf), buf, ctypes.byref(used), ctypes.byref(props))
                out.append(buf.value)
                w.EvtClose(arr[i])
        if ctypes.get_last_error() != 259:  # ERROR_NO_MORE_ITEMS
            raise OSError(ctypes.get_last_error(), "EvtNext failed: " + path)
    finally:
        w.EvtClose(q)
    return out


def event_fields(xml):
    """(record id, comparable content): System values and every EventData/UserData value."""
    import xml.etree.ElementTree as ET
    e = ET.fromstring(xml)
    s = e.find(NS + "System")
    norm = lambda t: (t or "").replace("\r\n", "\n").replace("\r", "\n")
    sysv = []
    for c in s:
        sysv.append((c.tag.split("}")[-1], norm(c.text), tuple(sorted(c.attrib.items()))))
    data = []
    for sec in ("EventData", "UserData"):
        x = e.find(NS + sec)
        if x is not None:
            for c in x.iter():
                if c is not x and len(c) == 0:
                    data.append((c.tag.split("}")[-1], tuple(sorted(c.attrib.items())), norm(c.text)))
    rid = s.find(NS + "EventRecordID").text
    return rid, (tuple(sysv), tuple(data))


def native_records(exe, path):
    p = subprocess.run([exe, "evtx-xml", path], capture_output=True)
    live, recovered = {}, 0
    for line in p.stdout.decode("utf-8").split("\n"):
        if not line.strip():
            continue
        if line.startswith("<!-- recovered -->"):
            recovered += 1
            continue
        rid, f = event_fields(line)
        live[rid] = f
    return live, recovered


def l2t_in_zone(src, dst, zone, offset):
    """Rewrite an l2tcsv (written in UTC) as psort writes it with --output_time_zone:
    date and time in the zone, the zone named in the timezone column."""
    import csv
    with open(src, newline="", encoding="utf-8") as fh:
        rows = list(csv.reader(fh))
    head = rows[0]
    di, ti, zi = head.index("date"), head.index("time"), head.index("timezone")
    for r in rows[1:]:
        t = dt.datetime.strptime(r[di] + " " + r[ti], "%m/%d/%Y %H:%M:%S")
        loc = t + offset(t)
        r[di], r[ti], r[zi] = loc.strftime("%m/%d/%Y"), loc.strftime("%H:%M:%S"), zone
    with open(dst, "w", newline="", encoding="utf-8") as fh:
        csv.writer(fh).writerows(rows)


def us_pacific(t):
    """UTC offset of US Pacific time at UTC time t (DST: 2nd Sunday of March to 1st Sunday of November)."""
    def sunday(y, m, n):
        d = dt.datetime(y, m, 1)
        d += dt.timedelta(days=(6 - d.weekday()) % 7)
        return d + dt.timedelta(weeks=n - 1)
    start = sunday(t.year, 3, 2) + dt.timedelta(hours=10)
    end = sunday(t.year, 11, 1) + dt.timedelta(hours=9)
    return dt.timedelta(hours=-7 if start <= t < end else -8)


def check_zones(a, scen, D, check):
    tz = {x[0]: x[1:] for x in D.get("tz", [])}
    check("time zones: each host's configured zone is read from its registry (FS01 India from dynamic CSV, DC01 US Pacific from .plaso)",
          tz.get("FS01", [""])[:2] == ["India Standard Time", "UTC+05:30"] and tz.get("DC01", [""])[:2] == ["Pacific Standard Time", "UTC\u221208:00"], str(D.get("tz")))
    src = os.path.join(scen, "LNX01_l2tcsv.csv")
    base, _ = run_inputs(a.exe, [src], os.path.join(a.out, "tz_utc.html"), os.path.join(a.out, "tz_utc.json"))
    key = lambda L: sorted((f["r"], f["t"], f.get("t2", 0), f["n"]) for f in L["f"])
    for zone, off in (("Asia/Kolkata", lambda t: dt.timedelta(hours=5, minutes=30)), ("America/Los_Angeles", us_pacific)):
        p = os.path.join(a.out, "LNX01_l2tcsv_" + zone.split("/")[1] + ".csv")
        l2t_in_zone(src, p, zone, off)
        L, _ = run_inputs(a.exe, [p], os.path.join(a.out, "tz.html"), os.path.join(a.out, "tz.json"))
        w = " ".join(L["files"][0]["warnings"])
        check(f"time zones: an l2tcsv written in {zone} gives the same findings at the same UTC times as the UTC export",
              key(L) == key(base) and len(key(base)) > 5 and f"time zone {zone}" in w and "converted to UTC" in w,
              f"{len(key(L))} vs {len(key(base))}; first diff {next((x for x in zip(key(L), key(base)) if x[0] != x[1]), None)}; {w[:200]}")


def check_rdp_targets(a, scen, check):
    """RDP client server names as Windows logs them: a trailing DNS root dot ("10.1.2.3.")
    and mistyped addresses must not be cut to their first label (host "10")."""
    src = os.path.join(scen, "WS01_dynamic.csv")
    with open(src, encoding="utf-8", newline="") as fh:
        lines = fh.read().splitlines()
    row = next(l for l in lines if "ClientActiveXCore" in l and "Strings: ['WS02'" in l)
    typed = [("10.10.1.22.", "10.10.1.22", ""), ("ws02.corp.local.", "", "WS02"), ("10.10.1.2222", "", "10.10.1.2222"), ("10.10..22", "", "10.10..22")]
    extra = []
    for k, (v, _, _) in enumerate(typed):
        r = row.replace("Strings: ['WS02'", "Strings: ['%s'" % v).replace("2026-03-14T02:04:01", "2026-03-14T02:03:%02d" % (10 + k))
        extra.append(re.sub(r"Record Number: \d+", "Record Number: %d" % (9000 + k), r))
    p = os.path.join(a.out, "WS01_rdptargets_dynamic.csv")
    with open(p, "w", encoding="utf-8", newline="") as fh:
        fh.write("\n".join([lines[0]] + extra + [l for l in lines[1:] if l]) + "\n")
    L, _ = run_inputs(a.exe, [p], os.path.join(a.out, "rdp.html"), os.path.join(a.out, "rdp.json"))
    got = {f.get("tg"): f for f in L["f"] if f["r"] == "RDPCLIENT" and f.get("e") == 1024}
    bad = []
    for v, ip, host in typed:
        f = got.get(v)
        if not f or f.get("di", "") != ip or f.get("dh", "") != host:
            bad.append((v, f and (f.get("di"), f.get("dh"))))
    mis = got.get("10.10.1.2222") or {}
    labels = {n["label"] for n in L["nodes"]}
    check("RDP client targets: a server name with a trailing dot (10.10.1.22.) is that IP; mistyped addresses stay whole, never host \"10\"",
          not bad and "10" not in labels and "10.10.1.2222" in labels and any("not a valid IP address" in w for w in mis.get("why", [])),
          f"{bad}; labels {sorted(l for l in labels if l[:1].isdigit())[:8]}; why {mis.get('why')}")


def unpack_report(html):
    """The data packed in an HTML report: (core, findings without raw, raw fields per finding)."""
    import base64
    import zlib
    blk = dict(re.findall(r'<script type="application/x-lt" id="(lt[cfr]\d*)">([A-Za-z0-9+/=]*)</script>', html))
    man = json.loads(re.search(r'<script type="application/json" id="lt-man">(.*?)</script>', html).group(1))
    txt = lambda k, n: (lambda b: b.decode("utf-8") if len(b) == n else None)(zlib.decompress(base64.b64decode(blk[k]), -15))
    core = json.loads(txt("ltc", man["c"]))
    fs = []
    for k, (n, cnt) in enumerate(man["f"]):
        fs += json.loads(txt("ltf%d" % k, n))
    raws = []
    for k, (n, start) in enumerate(man["r"]):
        assert start == len(raws)
        for rec in txt("ltr%d" % k, n).split("\0")[:-1]:
            raws.append([e.split("\x02", 1) for e in rec.split("\x01")] if rec else [])
    return core, fs, raws


def app_script(html):
    return re.search(r'<script type="text/x-lt-app" id="lt-app">(.*?)</script>', html, re.S).group(1)


def check_native(a, scen, D, check):
    evd = os.path.join(HERE, "scenario_evtx")
    hosts = ("WS01", "FS01", "DC01", "WS02")
    logs = [os.path.join(evd, h, "C", "Windows", "System32", "winevt", "Logs") for h in hosts]
    # 1. every record as Windows renders it
    if os.name == "nt":
        files = [os.path.join(d, f) for d in logs + [os.path.join(evd, "_zoo")] for f in sorted(os.listdir(d)) if f.endswith(".evtx")]
        total, diff, info = 0, 0, ""
        for f in files:
            win = dict(event_fields(x) for x in windows_events(f))
            nat, _ = native_records(a.exe, f)
            total += len(win)
            bad = [r for r in set(win) | set(nat) if win.get(r) != nat.get(r)]
            diff += len(bad)
            if bad and not info:
                r = sorted(bad, key=int)[0]
                info = f"{os.path.basename(f)} record {r}: windows {win.get(r)} / native {nat.get(r)}"[:600]
        check(f"native EVTX: all {total} records of {len(files)} fixture logs read exactly as Windows' event log API renders them", total > 2000 and diff == 0, info)
    else:
        print("  SKIP  native EVTX vs Windows' event log API (not on Windows)")
    # 2. the scenario from event-log folders, without plaso
    lnx = os.path.join(scen, "LNX01_l2tcsv.csv")
    N, _ = run_inputs(a.exe, logs + [lnx], os.path.join(a.out, "native.html"), os.path.join(a.out, "native.json"))
    N2, _ = run_inputs(a.exe, logs + [lnx], os.path.join(a.out, "native2.html"), os.path.join(a.out, "native2.json"))
    nf = [fi for fi in N["files"] if fi.get("logs")]
    ntz = {x[0]: x[1:] for x in N.get("tz", [])}
    check("native EVTX: FS01's configured time zone is read from the SYSTEM hive next to its event logs",
          ntz.get("FS01") == ["India Standard Time", "UTC+05:30", "SYSTEM hive"], str(N.get("tz")))
    check("native EVTX: four hosts read from winevt\\Logs folders, host names from the events, no errors",
          [fi["host"] for fi in nf] == list(hosts) and all(fi["errors"] == 0 and fi["format"].startswith("Windows event logs (native EVTX") for fi in nf),
          str([(fi["host"], fi["format"], fi["errors"]) for fi in nf]))
    K = ("r", "n", "h", "t", "t2", "cnt", "si", "sh", "di", "dh", "u", "dm", "ty", "e", "o", "st", "d", "s", "lid", "p", "cl", "tg", "me", "au", "m")
    is_ev = lambda f: "winevtx" in (f["ev"].get("par") or "")
    key = lambda f: tuple(json.dumps(f.get(k), sort_keys=True) for k in K)
    ka = collections.Counter(key(f) for f in D["f"] if is_ev(f))
    kb = collections.Counter(key(f) for f in N["f"] if is_ev(f))
    miss, extra = ka - kb, kb - ka
    check(f"native EVTX: all {sum(ka.values())} event-log findings of the plaso run found again, field for field",
          sum(ka.values()) > 50 and not miss and not extra,
          f"missing {[dict(zip(K, k)) for k in list(miss)[:2]]} extra {[dict(zip(K, k)) for k in list(extra)[:2]]}"[:800])
    # edges backed by inputs both runs share: the event logs and LNX01's l2tcsv timeline
    by_a = {f["i"]: f for f in D["f"]}
    shared = lambda f: is_ev(f) or D["files"][f["ev"]["f"]]["path"].endswith("LNX01_l2tcsv.csv")
    ea = {(e["s"], e["t"], e["m"]) for e in D["edges"] if any(shared(by_a[i]) for i in e.get("f", []) if i in by_a)}
    eb = {(e["s"], e["t"], e["m"]) for e in N["edges"]}
    check("native EVTX: movement graph equals the plaso graph's edges from the same sources", ea == eb and len(eb) >= 10, f"only plaso {sorted(ea - eb)} only native {sorted(eb - ea)}")
    edges = {e["id"]: e for e in N["edges"]}
    chains = [[edges[c["steps"][0]["e"]]["s"]] + [edges[s["e"]]["t"] for s in c["steps"]] for c in N["chains"]]
    want = ["ip:" + ATT, "host:WS01", "host:FS01", "host:DC01"]
    check("native EVTX: pivot chain 203.0.113.45 -> WS01 -> FS01 -> DC01", any(all(x in p for x in want) and [p.index(x) for x in want] == sorted(p.index(x) for x in want) for p in chains), str(chains[:3]))
    net = {(n["ip"], n["kind"], n["host"]) for n in N.get("net", [])}
    check("native EVTX: FS01 address and gateway read from its SYSTEM hive", {("10.10.1.30", "own", "FS01"), ("10.10.1.1", "gateway", "FS01")} <= net, str(net))
    warn = {fi["host"]: " ".join(fi["warnings"]) for fi in nf}
    check("native EVTX: hosts without a SYSTEM hive are told their own IP is unknown",
          all("no SYSTEM hive" in warn[h] for h in ("WS01", "DC01", "WS02")) and "no SYSTEM hive" not in warn["FS01"], str(warn)[:400])
    files = N["files"]

    def cites(f):
        ev = f["ev"]
        fi = files[ev["f"]]
        if not fi.get("logs"):
            return True
        lg = fi["logs"][ev["line"] - 1][0] if 1 <= ev.get("line", 0) <= len(fi["logs"]) else None
        raw = dict(ev.get("raw") or [])
        return lg and ev.get("row", 0) > 0 and (ev.get("ls") or "").startswith(lg.replace("%4", "/")) and raw.get("event_record_id") == str(ev["row"])
    check("native EVTX: every finding cites its log file and EventRecordID", all(cites(f) for f in N["f"]), str([f["ev"] for f in N["f"] if not cites(f)][:2])[:400])
    for X in (N, N2):
        X["meta"].pop("generated", None)
        X["meta"].pop("elapsed", None)
        X["meta"].pop("command", None)
        for fi in X["files"]:
            fi.pop("sec", None)
    check("native EVTX: two runs produce identical analysis (determinism)", json.dumps(N, sort_keys=True) == json.dumps(N2, sort_keys=True))
    # 3. damaged logs
    lab = os.path.join(evd, "_damaged", "LAB01", "Logs")
    L, _ = run_inputs(a.exe, [lab], os.path.join(a.out, "damaged.html"), os.path.join(a.out, "damaged.json"))
    fi = L["files"][0]
    lg = {x[0]: x for x in fi.get("logs", [])}
    w = " ".join(fi["warnings"])
    rec = lambda f: dict(f["ev"].get("raw") or []).get("recovered", "")
    old = [f for f in L["f"] if f.get("si") == "198.51.100.77" and f.get("u") == "old_admin" and f.get("ty") == 10]
    new = [f for f in L["f"] if f.get("si") == "198.51.100.99" and f.get("u") == "lab_admin" and f.get("ty") == 10]
    check("damaged logs: an RDP logon left in unused space (cleared log) is recovered and marked as recovered", old and rec(old[0]).startswith("true"), json.dumps(old)[:300])
    live = [f for f in new if not rec(f)]
    check("damaged logs: the live RDP logon is found and not marked recovered", len(live) == 1, json.dumps(new)[:300])
    check("damaged logs: an older recovered record that reuses the live record's number (cleared log) stays a finding of its own",
          len(new) == 2 and len({f["t"] for f in new}) == 2 and sum(1 for f in new if rec(f).startswith("true")) == 1, json.dumps([(f["t"], rec(f)) for f in new]))
    check("damaged logs: empty and non-EVTX files are skipped with a warning", "Empty.evtx: skipped" in w and "NotAnEventLog.evtx: skipped" in w, w[:300])
    check("damaged logs: a corrupted record and a wiped record header cost only those records (118 of 120, none mislabelled recovered)",
          lg.get("System.evtx", [0, 0, 0, 1])[2:4] == [118, 0] and "System.evtx: 2 damaged record(s)" in w, str(lg.get("System.evtx")))
    tr = "Microsoft-Windows-TerminalServices-LocalSessionManager%4Operational.evtx"
    check("damaged logs: a truncated copy is read up to its last complete record, with a warning",
          lg.get(tr, [0, 0, 0])[2] > 120 and "the copy is truncated" in w, str(lg.get(tr)))


# ---------------------------------------------------------------- disk images
def check_images(a, check):
    import concurrent.futures
    import gen_image
    img = os.path.join(HERE, "scenario_image")
    gen_image.main([])
    out = os.path.join(a.out, "images")
    os.makedirs(out, exist_ok=True)

    def one(rel, *more):
        base = os.path.join(out, re.sub(r"[^\w.]", "_", rel))
        cmd = [a.exe, "analyze", os.path.join(img, *rel.split("/")), "-o", base + ".html", "--json", base + ".json"] + list(more)
        r = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=120)
        d = json.load(open(base + ".json", encoding="utf-8")) if r.returncode == 0 else None
        return d, r.stdout + r.stderr

    good = ["WS03.dd", "WS03_volume.img", "WS03_gpt.raw", "split/WS03.001", "split/WS03.003", "WS03.E01", "WS03.E03", "WS03.Ex01", "WS03.vhd", "WS03.vhdx", "WS03.vmdk", "WS03.vdi", "WS03.qcow2"]
    bad = ["bad/missing.E01", "bad/cut.dd", "bad/noboot.dd", "bad/flipped.E01", "bad/truncated.E01", "bad/empty.dd", "bad/bitlocker.dd", "bad/ext4.dd"]
    with concurrent.futures.ThreadPoolExecutor(4) as ex:
        R = dict(zip(good + bad + ["collected"], ex.map(one, good + bad + ["collected"])))
    crashed = [k for k, (d, t) in R.items() if d is None]
    check("Disk images: every image, also the damaged ones, ends in a report", not crashed, "; ".join(f"{k}: {R[k][1][-200:]}" for k in crashed))
    if crashed:
        return
    sig = lambda d: sorted(json.dumps([f["r"], f["s"], f["t"], f["n"], f["d"], f.get("x"), f.get("u"), f["ev"].get("art"), f["ev"].get("raw")]) for f in d["f"])
    D = R["WS03.dd"][0]
    want = sig(D)
    diff = [k for k in good if sig(R[k][0]) != want]
    check(f"Disk images: {len(good)} containers and segments (raw, volume, GPT, split, E01, Ex01, VHD, VHDX, VMDK, VDI, QCOW2) give the same {len(want)} findings", not diff and len(want) > 60, str(diff))

    F = D["f"]
    us = lambda t: int(dt.datetime.strptime(t, "%Y-%m-%d %H:%M:%S").replace(tzinfo=dt.timezone.utc).timestamp()) * 1_000_000
    near = lambda f, t: f["t"] is not None and abs(f["t"] - us(t)) < 60_000_000
    has = lambda rule, text, sev=0, t=None, art="": any(f["r"] == rule and text in f["n"] and f["s"] >= sev and (t is None or near(f, t)) and art in (f["ev"].get("art") or "") for f in F)
    check("Disk images: the computer is named from its registry", D["files"][0]["host"] == "WS03", D["files"][0]["host"])
    check("Without event logs: the incoming RDP session missing from the log is found (virtual input devices, rdpclip, tstheme)",
          has("COR-RDP-IN", "the event logs cover but do not record", 3, "2026-03-14 03:10:05") and has("RDP-IN-ART", "incoming RDP session connected", 2, "2026-03-14 03:10:05") and has("EXEC-ART", "RDP clipboard", 1, "2026-03-14 03:10:08"))
    out_f = [f for f in F if f["r"] == "COR-RDP-OUT"]
    check("Without event logs: the outgoing RDP session to DC01 is confirmed by independent sources", len(out_f) == 1 and out_f[0]["dh"] == "DC01" and "independent sources" in out_f[0]["n"], str([f["n"] for f in out_f]))
    check("RDP client traces: jump list, MRU, server list, local devices, Default.rdp, bitmap cache, mstsc in prefetch, UserAssist and BAM",
          has("RDP-OUT-ART", "Jump list", 1) and has("REG", "RDP client MRU entry") and has("REG", "RDP client history") and has("RDP-OUT-ART", "LocalDevices") and has("RDP-OUT-ART", "connection file (.rdp) for DC01", art="Default.rdp")
          and has("RDP-OUT-ART", "bitmap cache") and all(has("EXEC-ART", f"(mstsc) \u2014 {k} evidence") for k in ("Prefetch", "UserAssist", "BAM")))
    gone = [f for f in F if "(deleted)" in (f["ev"].get("art") or "")]
    check("Deleted files: the .rdp file removed by the intruder is read from the file table and its deletion found in the change journal",
          any("DC01" in f["n"] and any("has been deleted" in w for w in f.get("why") or []) for f in gone) and has("USN", "RDP connection file deleted: dc.rdp", 1, "2026-03-14 03:41:00"), str([f["n"] for f in gone]))
    gaps = [f["n"] + " " + " ".join(f.get("why") or []) + " " + (f.get("x") or "") for f in F if f["r"] == "COR-LOG-GAP"]
    check("Tampered event logs: a missing log, missing records (numbers 25-27) and a log that starts anew are reported",
          any("missing: Application" in g for g in gaps) and any("25-27" in g for g in gaps) and any("Security event log starts anew" in g for g in gaps), str(gaps)[:300])
    check("PsExec on both sides is found without event logs (prefetch, BAM, service key, change journal)",
          has("EXEC-ART", "PsExec (x64)", 3, "2026-03-14 03:22:01") and has("REG", "PSEXESVC", 3, "2026-03-14 03:30:00") and has("USN", "PSEXESVC.exe", 3))

    lost = lambda k: " ".join(R[k][0]["files"][0].get("lost") or [])
    check("Incomplete images: a missing segment and a cut-off image are named as missing evidence, the rest is analysed",
          "segment file(s) 2" in lost("bad/missing.E01") and "cut off" in lost("bad/cut.dd") and len(R["bad/cut.dd"][0]["f"]) >= 60, lost("bad/missing.E01") + " | " + lost("bad/cut.dd"))
    check("Damaged images: a broken chunk is reported and skipped, a broken boot sector is replaced by its backup",
          "could not be read" in lost("bad/flipped.E01") and len(R["bad/flipped.E01"][0]["f"]) >= 60 and sig(R["bad/noboot.dd"][0]) == want, lost("bad/flipped.E01"))
    msg = {"bad/truncated.E01": "chunk table", "bad/empty.dd": "no file system", "bad/bitlocker.dd": "encrypted", "bad/ext4.dd": "ext2/3/4"}
    check("Unreadable images: cut-off, empty, BitLocker and Linux images say why nothing was read", all(v in lost(k) for k, v in msg.items()), str({k: lost(k) for k in msg})[:400])
    C = R["collected"][0]
    miss = [f["n"] for f in F if f["r"] in ("RDP-IN-ART", "RDP-OUT-ART", "EXEC-ART", "COR-RDP-IN", "COR-RDP-OUT") and "Change journal" not in f["n"] and "(deleted)" not in (f["ev"].get("art") or "") and f["n"] not in {g["n"] for g in C["f"]}]
    check("Collected folder of the same computer: the same RDP and execution traces as from the image", C["files"][0]["host"] == "WS03" and not miss, str(miss))

    # evidence is never written to
    seg = os.path.join(img, "WS03.E02")
    size = os.path.getsize(seg)
    r = subprocess.run([a.exe, "analyze", "-q", os.path.join(img, "WS03.E01"), "-o", seg], capture_output=True, text=True)
    check("Evidence protection: a segment of the image is refused as the report file", r.returncode != 0 and os.path.getsize(seg) == size, r.stdout + r.stderr)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--exe", default=os.path.join(HERE, "..", "release", "LateralTrace.exe"))
    ap.add_argument("--out", default=os.path.join(HERE, "out"))
    ap.add_argument("--no-gen", action="store_true")
    ap.add_argument("--no-evtx", action="store_true", help="skip the native event-log checks")
    a = ap.parse_args()
    a.exe = os.path.abspath(a.exe)
    scen = os.path.join(HERE, "scenario")
    if not a.no_gen:
        subprocess.check_call([sys.executable, os.path.join(HERE, "gen_testdata.py"), "-o", scen])
    os.makedirs(a.out, exist_ok=True)
    D, stdout = run(a.exe, scen, os.path.join(a.out, "report.html"), os.path.join(a.out, "report.json"))
    D2, _ = run(a.exe, scen, os.path.join(a.out, "report2.html"), os.path.join(a.out, "report2.json"))
    print(stdout.strip())

    F = D["f"]
    results = []

    def check(name, ok, info=""):
        results.append((name, bool(ok), info))

    def find(**kw):
        out = []
        for f in F:
            ok = True
            for k, v in kw.items():
                if k == "title_re":
                    ok = re.search(v, f.get("n", ""), re.I) is not None
                elif k == "any_text":
                    blob = json.dumps(f).lower()
                    ok = all(t.lower() in blob for t in (v if isinstance(v, list) else [v]))
                elif k == "min_sev":
                    ok = f.get("s", 0) >= v
                else:
                    ok = f.get(k) == v
                if not ok:
                    break
            if ok:
                out.append(f)
        return out

    by_id = {f["i"]: f for f in F}
    # -- files
    for fi in D["files"]:
        check(f"file parsed without errors: {os.path.basename(fi['path'])} ({fi['format']}, host {fi['host']})", fi["errors"] == 0 and fi["rows"] > 0, fi.get("first_error", ""))
    hosts = {os.path.basename(fi["path"]): fi["host"] for fi in D["files"]}
    check("host attribution WS01/FS01/DC01/WS02/LNX01", hosts == {"WS01_dynamic.csv": "WS01", "FS01_dynamic.csv": "FS01", "DC01.plaso": "DC01", "WS02.jsonl": "WS02", "LNX01_l2tcsv.csv": "LNX01"}, str(hosts))
    # -- initial access
    fa = D.get("first")
    f0 = by_id.get(fa["id"]) if fa else None
    check("first access = SSH login from 203.0.113.45 to LNX01 as www-admin (00:50, before the RDP entry at 01:31)", f0 and f0.get("si") == ATT and f0.get("h") == "LNX01" and f0.get("u", "").lower() == "www-admin", json.dumps(f0)[:300] if f0 else "none")
    check("brute force / spraying from 203.0.113.45 against WS01 (COR-BRUTE)", find(r="COR-BRUTE", h="WS01", si=ATT))
    check("password spraying recognised (>=5 accounts)", find(r="COR-BRUTE", h="WS01", title_re="spray"))
    check("success after brute force (COR-BRUTE-OK) on WS01", find(r="COR-BRUTE-OK", h="WS01"))
    check("SSH brute force on LNX01", find(r="COR-BRUTE", h="LNX01", si=ATT))
    check("RDP logon type 10 on WS01 from attacker", find(r="SEC-4624-RDP", h="WS01", si=ATT))
    check("RCM 1149 on WS01", find(r="RCM-1149", h="WS01"))
    check("LSM 21 session logon on WS01", find(r="LSM", h="WS01"))
    check("RdpCoreTS 131 connection on WS01", find(r="RDPCORE", h="WS01"))
    check("SSH accepted login on LNX01 from attacker", find(c="ssh", h="LNX01", si=ATT, o="success"))
    check("utmp remote session on LNX01", find(c="ssh", h="LNX01", title_re="utmp"))
    # -- post exploitation
    check("LSASS dump (procdump) on WS01, high+", find(h="WS01", any_text="lsass", min_sev=3))
    check("Sysmon 10 LSASS access on WS01", find(r="SYSMON", h="WS01", any_text="lsass"))
    check("discovery commands on WS01", find(c="discovery", h="WS01"))
    check("processes linked to the RDP session (COR-SESSION-PROC)", find(r="COR-SESSION-PROC", h="WS01"))
    # -- psexec
    check("PsExec service 7045 PSEXESVC on FS01", find(r="SVC-7045", h="FS01", any_text="psexesvc"))
    check("ADMIN$ write of PSEXESVC.exe on FS01 (5145)", find(r="SEC-5145", h="FS01", any_text="psexesvc.exe"))
    check("PsExec stdin pipe on FS01", find(r="SEC-5145", h="FS01", any_text="stdin"))
    check("PSEXESVC prefetch on FS01", find(h="FS01", any_text=["psexesvc", "prefetch"]))
    check("Sysinternals EULA registry key on WS01", find(h="WS01", any_text="sysinternals"))
    check("4648 explicit credentials WS01 -> FS01", find(r="SEC-4648", h="WS01", any_text="fs01"))
    # -- rdp onward
    check("outbound RDP evidence on WS01 (MRU / RDPClient / mstsc)", find(h="WS01", d="out", any_text="ws02"))
    check("RDP logon on WS02 from WS01", find(r="SEC-4624-RDP", h="WS02"))
    # -- dc
    check("Kerberoasting burst (COR-KERBEROAST)", find(r="COR-KERBEROAST"))
    check("WinRM inbound on DC01", find(c="winrm", h="DC01"))
    check("PowerShell 4104 download cradle on DC01", find(r="PS-4104", h="DC01", min_sev=2))
    check("account helpdesk_tmp created", find(r="SEC-ACCOUNT", any_text="helpdesk_tmp", title_re="creat"))
    check("helpdesk_tmp added to Domain Admins (high+)", find(r="SEC-ACCOUNT", any_text="domain admins", min_sev=3))
    check("scheduled task with encoded PowerShell on DC01", find(r="SEC-TASK", h="DC01", min_sev=3))
    check("DCSync on DC01 (critical)", find(r="SEC-4662-DCSYNC", h="DC01", min_sev=4))
    check("Security log cleared on DC01", find(r="LOG-CLEAR", h="DC01"))
    # -- other routes
    check("TeamViewer incoming on WS02", find(r="TV", h="WS02"))
    check("rclone exfiltration on WS02", find(h="WS02", any_text="rclone"))
    check("chisel tunnel on LNX01", find(h="LNX01", any_text="chisel", c="tunnel"))
    check("scp transfer to external host on LNX01", find(h="LNX01", any_text="scp"))
    # -- real-world plaso variants
    winrm = find(r="WINRM", h="DC01", e=91)
    check("WinRM 91 client IP and account attributed (FS01 -> DC01 as da_admin)", any(f.get("si") == "10.10.1.30" and (f.get("u") or "").lower() == "da_admin" for f in winrm), json.dumps(winrm)[:300])
    check("WinRM 91 shell from ::1 is local, not lateral movement", any("Local WSMan shell" in f.get("n", "") and not f.get("si") for f in winrm))
    recs = collections.Counter((f["ev"]["f"], f["ev"].get("ls"), f["r"], f["n"]) for f in F if " | record " in (f["ev"].get("ls") or ""))
    check("each event-log record counted once when plaso writes it twice", D["meta"].get("dup_records", 0) > 0 and max(recs.values()) == 1, str(recs.most_common(1)))
    net = {(n["ip"], n["kind"], n["host"]) for n in D.get("net", [])}
    check("FS01 address and gateway learned from its registry (10.10.1.30, gateway 10.10.1.1)", {("10.10.1.30", "own", "FS01"), ("10.10.1.1", "gateway", "FS01")} <= net, str(net))
    smbc = find(r="SMB-CLIENT", h="WS02")
    check("SMB share reconnects aggregated per day and type, with the share as target, and not drawn as movement",
          len(smbc) == 2 and all(f.get("cnt") == 4 and f.get("tg") == "\\\\10.10.1.30\\Public" and not f.get("me") for f in smbc)
          and not [e for e in D["edges"] if e["s"] == "host:WS02" and e["t"] in ("host:FS01", "ip:10.10.1.30") and e["m"] == "SMB"], json.dumps(smbc)[:300])
    # -- noise suppression
    check("machine-account logons not reported as lateral movement", not [f for f in F if f.get("r", "").startswith("SEC-4624") and f.get("u", "").endswith("$")])
    check("machine-account logons counted as skipped noise", D["meta"]["machine_logons"] > 0)
    # -- graph
    E = {(e["s"], e["t"], e["m"]) for e in D["edges"]}
    pairs = {(e["s"], e["t"]) for e in D["edges"] if e["ok"] + e["oth"] > 0}

    def has_edge(s, t, methods=None):
        return any(x[0] == s and x[1] == t and (methods is None or x[2] in methods) for x in E)

    check("edge 203.0.113.45 -> WS01 (RDP)", has_edge("ip:" + ATT, "host:WS01", {"RDP"}))
    check("edge WS01 -> FS01 (PsExec/SMB/network logon)", ("host:WS01", "host:FS01") in pairs)
    check("edge WS01 -> WS02 (RDP)", has_edge("host:WS01", "host:WS02", {"RDP"}))
    check("edge FS01 -> DC01 (WinRM or network logon)", ("host:FS01", "host:DC01") in pairs)
    check("edge 203.0.113.45 -> LNX01 (SSH)", has_edge("ip:" + ATT, "host:LNX01", {"SSH"}))
    edges = {e["id"]: e for e in D["edges"]}
    chains = []
    for c in D["chains"]:
        path = [edges[c["steps"][0]["e"]]["s"]] + [edges[s["e"]]["t"] for s in c["steps"]]
        chains.append(path)
    want = ["ip:" + ATT, "host:WS01", "host:FS01", "host:DC01"]
    check("pivot chain 203.0.113.45 -> WS01 -> FS01 -> DC01", any(all(x in p for x in want) and [p.index(x) for x in want] == sorted(p.index(x) for x in want) for p in chains), str(chains[:3]))
    # -- summaries
    hs = {h["name"]: h for h in D["hosts"]}
    check("host summary WS01 has first/last seen and inbound source", "WS01" in hs and hs["WS01"]["first"] > 0 and any(x[0] == ATT for x in hs["WS01"]["ins"]))
    acc = [x for x in D["accounts"] if x["name"].lower().endswith("svc_backup")]
    check("account summary svc_backup: admin, several hosts", acc and acc[0]["admin"] and len(acc[0]["hosts"]) >= 3, json.dumps(acc[0])[:300] if acc else "")
    check("story has initial access and lateral movement paragraphs", {p["kind"] for p in D["story"]} >= {"entry", "lm"})
    check("every story reference points to an embedded finding", all(s["r"] in by_id for p in D["story"] for s in p["segs"] if "r" in s))
    check("every finding carries evidence (file, row/line, raw fields)", all(f.get("ev") and (f["ev"].get("row") or f["ev"].get("line")) and f["ev"].get("raw") for f in F))
    # -- determinism
    for X in (D, D2):
        X["meta"].pop("generated", None)
        X["meta"].pop("elapsed", None)
        X["meta"].pop("command", None)
        for fi in X["files"]:
            fi.pop("sec", None)
    check("two runs produce identical analysis (determinism)", json.dumps(D, sort_keys=True) == json.dumps(D2, sort_keys=True))
    # -- self-contained html
    html = open(os.path.join(a.out, "report.html"), encoding="utf-8").read()
    ext = re.findall(r'(?:src|href)\s*=\s*["\'](?:https?:)?//', html)
    check("HTML report contains the forensic report export", "function expBuild" in html and "function openExport" in html)
    check("HTML report has no external resources", not ext and "__DATA__" not in html, str(ext[:3]))
    J = json.load(open(os.path.join(a.out, "report.json"), encoding="utf-8"))
    try:
        core, fs, raws = unpack_report(html)
        same_core = all(json.dumps(core[k], sort_keys=True) == json.dumps(J[k], sort_keys=True) for k in J if k not in ("f", "meta")) and core["f"] == []
        noraw = [dict(f, ev={k: v for k, v in f["ev"].items() if k != "raw"}) for f in J["f"]]
        clean = lambda s: "".join("\ufffd" if ord(c) <= 2 else c for c in s)
        same_raw = len(raws) == len(J["f"]) and all([[clean(k), clean(v)] for k, v in f["ev"]["raw"]] == r for f, r in zip(J["f"], raws))
        check("HTML report: the packed data (compressed blocks) is exactly the analysis, findings and raw event fields", same_core and fs == noraw and same_raw,
              f"core {same_core}, findings {fs == noraw} ({len(fs)}/{len(J['f'])}), raw {same_raw}")
    except Exception as e:
        check("HTML report: the packed data (compressed blocks) is exactly the analysis, findings and raw event fields", False, repr(e)[:300])
    app = app_script(html)
    decl = collections.Counter(re.findall(r"^(?:const|let|var|class|function\*?|async function)\s+([A-Za-z_$][\w$]*)", app, re.M))
    dup = [k for k, n in decl.items() if n > 1]
    check("HTML report: no top-level name is declared twice in the report script", not dup and len(decl) > 100, str(dup))
    if not a.no_evtx:
        check_native(a, scen, D, check)
    check_zones(a, scen, D, check)
    check_rdp_targets(a, scen, check)
    check_images(a, check)

    width = max(len(n) for n, _, _ in results)
    fails = 0
    for n, ok, info in results:
        print(f"  {'PASS' if ok else 'FAIL'}  {n.ljust(width)}" + ("" if ok or not info else f"   [{info}]"))
        fails += 0 if ok else 1
    print(f"\n{len(results) - fails}/{len(results)} checks passed, {len(F)} findings embedded, {len(D['edges'])} edges, {len(D['chains'])} chains")
    sys.exit(1 if fails else 0)


if __name__ == "__main__":
    main()
