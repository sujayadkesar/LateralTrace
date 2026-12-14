#!/usr/bin/env python3
"""End-to-end check of LateralTrace against the synthetic scenario.

  python verify_report.py --exe ..\\release\\LateralTrace.exe

1. regenerates the scenario (gen_testdata.py)
2. runs `LateralTrace analyze` twice (HTML + --json)
3. checks every expected detection, edge, chain and summary
4. checks the two runs are identical (determinism) and the HTML is self-contained
Exit code 0 when everything passes.
"""
import argparse
import collections
import json
import os
import re
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ATT = "203.0.113.45"


def run(exe, scen, out_html, out_json):
    inputs = [os.path.join(scen, f) for f in sorted(os.listdir(scen))]
    cmd = [exe, "analyze", "-q", "--case", "Synthetic scenario", "-o", out_html, "--json", out_json] + inputs
    p = subprocess.run(cmd, capture_output=True, text=True)
    if p.returncode != 0:
        print(p.stdout, p.stderr)
        sys.exit("analyzer failed")
    with open(out_json, encoding="utf-8") as fh:
        return json.load(fh), p.stdout


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--exe", default=os.path.join(HERE, "..", "release", "LateralTrace.exe"))
    ap.add_argument("--out", default=os.path.join(HERE, "out"))
    ap.add_argument("--no-gen", action="store_true")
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

    width = max(len(n) for n, _, _ in results)
    fails = 0
    for n, ok, info in results:
        print(f"  {'PASS' if ok else 'FAIL'}  {n.ljust(width)}" + ("" if ok or not info else f"   [{info}]"))
        fails += 0 if ok else 1
    print(f"\n{len(results) - fails}/{len(results)} checks passed, {len(F)} findings embedded, {len(D['edges'])} edges, {len(D['chains'])} chains")
    sys.exit(1 if fails else 0)


if __name__ == "__main__":
    main()
