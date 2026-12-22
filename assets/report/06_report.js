
/* ============================================================== incident report (story) */
/* e.cfg: only saved settings name the target, nothing shows a connection */
const lmEdge = e => e && !e.cfg && e.ok + e.oth > 0 && e.m !== "Kerberos TGS" && e.m !== "NTLM";
const firstOk = e => (e.ts && e.ts.length ? e.ts[0] : e.first);
const PH = {
  access: {name: "Initial access", col: "#e11d48", titles: ["Getting in", "Another way in", "Back in"], lesson: "Remote entry points are the cheapest place to stop an intrusion. Every internet-facing RDP, SSH, VPN or remote-tool logon in this chapter should be matched to a known person and device."},
  move: {name: "Lateral movement", col: "#6366f1", titles: ["Moving across the network", "Spreading further", "Reaching deeper", "Still moving"], lesson: "Lateral movement re-uses valid credentials over normal administration protocols. It shows up as network and RDP logons between hosts that do not usually talk to each other: the path matters more than any single event."},
  cred: {name: "Credential access", col: "#f59e0b", titles: ["Going after credentials", "More credentials", "Keys to the kingdom"], lesson: "Once credentials are taken, every account that touched an affected host is suspect. Reset them, and look for their use anywhere else."},
  persist: {name: "Persistence & privilege", col: "#a855f7", titles: ["Digging in", "Making it stick", "Raising privileges"], lesson: "New accounts, services and scheduled tasks let access survive reboots and password resets. Each one listed here needs an owner and an explanation, or removal."},
  evade: {name: "Defence evasion", col: "#06b6d4", titles: ["Covering tracks", "Hiding the trail"], lesson: "Cleared logs and weakened defences are a statement of intent. The activity around them deserves the closest review, and gaps in this timeline may be deliberate."},
  act: {name: "Execution & discovery", col: "#10b981", titles: ["Working on the hosts", "Looking around", "Tools and transfers"], lesson: "What runs inside a remote session shows intent: discovery commands, tooling and file transfers point at the next target."}
};
const CATPH = {cred: "cred", kerberos: "cred", ntlm: "cred", account: "persist", service: "persist", task: "persist", evasion: "evade", defense: "evade", rat: "access", vpn: "access", exec: "act", discovery: "act", powershell: "act", transfer: "act", tunnel: "act"};
const HOWTO = {
  "RDP": "On the target: 4624 logon type 10 (7 on reconnect), TerminalServices-RemoteConnectionManager 1149 and LocalSessionManager 21 / 22 / 25. On the source: mstsc.exe execution, the Terminal Server Client\\Servers registry key and the RDP bitmap cache.",
  "SMB": "On the target: 5140 / 5145 share access to ADMIN$, C$ or IPC$ with a 4624 type 3 logon from the source. On the source: net use and UNC paths in shell history, jump lists and LNK files.",
  "PsExec": "On the target: service install 7045 / 4697 for PSEXESVC (or a renamed copy), the \\PSEXESVC named pipe and a type 3 logon just before. On the source: psexec.exe prefetch and the Sysinternals EulaAccepted registry value.",
  "WinRM": "On the target: WinRM Operational 91 and wsmprovhost.exe processes after a type 3 logon. On the source: WinRM Operational 6 and PowerShell 4104 script blocks with Enter-PSSession or Invoke-Command.",
  "WMI": "On the target: WmiPrvSE.exe starting cmd.exe or powershell.exe, WMI-Activity 5857 / 5860 / 5861 and a type 3 logon. On the source: wmic /node: or Invoke-WmiMethod in command lines.",
  "SSH": "On the target: \"Accepted password / publickey\" in auth.log or OpenSSH Operational 4. On the source: ssh.exe or PuTTY use, known_hosts entries and shell history.",
  "Scheduled task": "4698 task created plus TaskScheduler 106 / 140 / 200 / 201 on the target; schtasks /s in command lines on the source.",
  "Service (SCM)": "7045 / 4697 new service with an unusual image path, usually a few seconds after a type 3 logon from the source.",
  "Explicit credentials": "4648 on the source: a process used alternate credentials to reach the target. Pair it with the 4624 on the target at the same second.",
  "Network logon": "4624 type 3 on the target. Correlate the source workstation name and IP with 4625 failures and 4672 special privileges.",
  "Kerberos TGS": "4769 on domain controllers. RC4 (0x17) tickets requested for many service accounts indicate Kerberoasting.",
  "NTLM": "4776 on domain controllers; 4624 with the NTLM package and a zero key length can indicate pass-the-hash.",
  "TeamViewer": "TeamViewer connection logs (Connections_incoming.txt), service installation and the TeamViewer ID in the registry.",
  "UltraViewer": "UltraViewer's ConnectionLog.log, its service install and prefetch or SRUM entries of UltraViewer_Desktop.exe.",
  "RustDesk": "RustDesk logs, its service install and firewall entries.",
  "AnyDesk": "AnyDesk ad.trace / connection_trace.txt, its service install and incoming session events.",
  "ScreenConnect": "ScreenConnect / ConnectWise Control service install and its application event log entries.",
  "VPN": "RAS / VPN gateway logs: connection from an external address with this account, followed by internal logons.",
  "DCOM": "MMC20.Application or ShellWindows: mmc.exe or explorer.exe starting children after a type 3 logon from the source.",
  "Remote registry": "RemoteRegistry service start and 5145 access to the winreg pipe from the source host.",
  cred: "Sysmon 10 handle access to lsass.exe, 4662 DS-Replication-Get-Changes from a non-DC account (DCSync), dumping tools in prefetch and Amcache.",
  kerberos: "4768 / 4769 on domain controllers: RC4 tickets, many service tickets in a short time, pre-authentication failures (4771).",
  ntlm: "4776 and 4624 with the NTLM package from unusual sources; the same hash used from many hosts.",
  account: "4720 account created, 4728 / 4732 / 4756 member added to a privileged group, 4724 password reset.",
  service: "7045 / 4697 new services, especially with paths in user-writable folders or random names.",
  task: "4698 / 4702 task created or changed, TaskScheduler 106 / 140 / 200 / 201, Tasks folder XML files.",
  evasion: "1102 security log cleared, 104 system log cleared, audit-policy changes (4719).",
  defense: "Firewall, Defender and RDP policy registry changes; Restricted Admin and WDigest settings.",
  exec: "Process creation 4688 / Sysmon 1 inside remote sessions; prefetch and Amcache for new tools.",
  discovery: "whoami, net, nltest, ipconfig and AD queries in command lines and PowerShell logs.",
  powershell: "PowerShell 4104 script block logging and 4103 module logging; encoded commands.",
  transfer: "Executables written to admin shares (5145 with WriteData) followed by service or task creation.",
  tunnel: "plink, chisel, ngrok or similar in prefetch, Amcache and network connections.",
  rat: "Remote-tool installs and connection logs on the host; block unapproved tools.",
  vpn: "VPN gateway logs and the first internal logon from the VPN address pool."
};
const REPORT = {steps: [], chapters: [], stages: [], act: -1};

function buildSteps() {
  const S = [], usedF = new Set(), usedE = new Set();
  const fa = D.first && byId.get(D.first.id);
  if (fa && okTs(fa.t)) { S.push({k: "first", t: fa.t, f: fa, ph: "access", label: D.first.label}); usedF.add(fa.i); }
  for (const c of D.chains || []) for (const st of c.steps) {
    const e = EDGE.get(st.e); if (!e || usedE.has(e.id) || !okTs(st.t)) continue;
    usedE.add(e.id);
    const f = byId.get(st.f);
    if (f && usedF.has(f.i)) { const s0 = S.find(s => s.f === f); if (s0 && !s0.e) { s0.e = e; continue; } }
    S.push({k: "hop", t: st.t, e, f, ph: nodeInfo(e.s).kind === "internet" ? "access" : "move"});
    if (f) usedF.add(f.i);
  }
  const extra = EDGES.filter(e => lmEdge(e) && !usedE.has(e.id) && e.sev >= 3 && okTs(firstOk(e))).sort((a, b) => b.sev - a.sev || firstOk(a) - firstOk(b));
  for (const e of extra.slice(0, Math.max(0, 16 - S.length))) {
    usedE.add(e.id);
    const fid = (e.f || []).find(i => byId.has(i));
    if (fa && fid === fa.i) { const s0 = S[0]; if (!s0.e) s0.e = e; continue; }
    S.push({k: "hop", t: firstOk(e), e, f: byId.get(fid), ph: nodeInfo(e.s).kind === "internet" ? "access" : "move"});
  }
  if (fa && !S[0].e) S[0].e = EDGES.find(e => (e.f || []).indexOf(fa.i) >= 0);
  const seen = new Set(), fins = [];
  for (const id of D.key || []) {
    const f = byId.get(id);
    if (!f || usedF.has(f.i) || f.s < 3 || !okTs(f.t)) continue;
    const ph = CATPH[f.c];
    if (!ph || ph === "access") continue;
    const k = f.r + "|" + f.h; if (seen.has(k)) continue; seen.add(k);
    fins.push({k: "find", t: f.t, f, ph});
  }
  fins.sort((a, b) => b.f.s - a.f.s || a.t - b.t);
  S.push(...fins.slice(0, Math.max(6, 34 - S.length)));
  S.sort((a, b) => a.t - b.t || (a.k === "first" ? -1 : b.k === "first" ? 1 : 0));
  S.forEach((s, i) => s.n = i);
  return S;
}
function buildChapters(S) {
  if (!S.length) return [];
  const span = S[S.length - 1].t - S[0].t, thr = Math.max(30 * 60e6, span / 10);
  let G = [[S[0]]];
  for (let i = 1; i < S.length; i++) { if (S[i].t - S[i - 1].t > thr) G.push([]); G[G.length - 1].push(S[i]); }
  while (G.length > 6) {
    let bi = 1, bg = Infinity;
    for (let i = 1; i < G.length; i++) { const g = G[i][0].t - G[i - 1][G[i - 1].length - 1].t + (G[i].length + G[i - 1].length) * 1e3; if (g < bg) { bg = g; bi = i; } }
    G[bi - 1] = G[bi - 1].concat(G[bi]); G.splice(bi, 1);
  }
  /* a long single burst reads better in phases: split at phase changes */
  if (G.length < 3) {
    const out = [];
    for (const g of G) {
      if (g.length < 9) { out.push(g); continue; }
      let cur = [g[0]];
      for (let i = 1; i < g.length; i++) { if (g[i].ph !== cur[cur.length - 1].ph && cur.length >= 3 && g.length - i >= 3) { out.push(cur); cur = []; } cur.push(g[i]); }
      out.push(cur);
    }
    G = out;
    while (G.length > 6) { let bi = 1, bl = Infinity; for (let i = 1; i < G.length; i++) { const l = G[i].length + G[i - 1].length; if (l < bl) { bl = l; bi = i; } } G[bi - 1] = G[bi - 1].concat(G[bi]); G.splice(bi, 1); }
  }
  const used = {};
  return G.map((g, ci) => {
    let ph;
    if (g.some(s => s.k === "first")) ph = "access";
    else { const c = {}; g.forEach(s => c[s.ph] = (c[s.ph] || 0) + 1); ph = ["move", "cred", "persist", "evade", "act", "access"].sort((a, b) => (c[b] || 0) - (c[a] || 0))[0]; }
    const k = used[ph] = (used[ph] || 0) + 1;
    const T = PH[ph].titles;
    g.forEach(s => s.ch = ci);
    return {i: ci, ph, title: T[Math.min(k - 1, T.length - 1)], steps: g, t0: g[0].t, t1: g[g.length - 1].t};
  });
}

/* ---------- hero */
function heroArt() {
  return `<svg viewBox="0 0 360 300" xmlns="http://www.w3.org/2000/svg" aria-hidden="true">
  <defs><linearGradient id="ha" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stop-color="#eef2ff"/><stop offset="1" stop-color="#e0e7ff"/></linearGradient>
  <style>.fl{stroke-dasharray:6 7;animation:fl 1.4s linear infinite}@keyframes fl{to{stroke-dashoffset:-26}}.pu{animation:pu 2.2s ease-in-out infinite;transform-origin:center;transform-box:fill-box}@keyframes pu{50%{opacity:.35}}</style></defs>
  <rect x="10" y="14" width="340" height="272" rx="26" fill="url(#ha)"/>
  <g fill="none" stroke-width="3" stroke-linecap="round">
    <path class="fl" d="M72 150 C110 150 112 96 150 96" stroke="#e11d48"/>
    <path class="fl" d="M210 96 C246 96 250 70 280 70" stroke="#6366f1"/>
    <path class="fl" d="M210 104 C250 110 246 166 282 168" stroke="#ea580c"/>
    <path class="fl" d="M212 178 C246 210 250 232 282 236" stroke="#059669" style="animation-delay:-.6s"/>
    <path class="fl" d="M180 124 L180 152" stroke="#6366f1" style="animation-delay:-.3s"/>
  </g>
  <g class="pu"><circle cx="52" cy="150" r="24" fill="#fff1f2" stroke="#fda4af" stroke-width="2"/></g>
  <g transform="translate(40 138)" fill="none" stroke="#e11d48" stroke-width="2"><circle cx="12" cy="12" r="10"/><path d="M2 12h20M12 2c3 3 4 6 4 10s-1 7-4 10c-3-3-4-6-4-10s1-7 4-10"/></g>
  <g><rect x="146" y="66" width="68" height="56" rx="12" fill="#fff" stroke="#c7d2fe" stroke-width="2"/><rect x="160" y="78" width="40" height="26" rx="3" fill="#0b1020"/><rect x="171" y="84" width="8" height="7" fill="#38bdf8"/><rect x="181" y="84" width="8" height="7" fill="#38bdf8"/><rect x="171" y="93" width="8" height="7" fill="#38bdf8"/><rect x="181" y="93" width="8" height="7" fill="#38bdf8"/><path d="M155 108h50l-4 6h-42z" fill="#c7d2fe"/></g>
  <g><rect x="146" y="152" width="68" height="56" rx="12" fill="#fff" stroke="#c7d2fe" stroke-width="2"/><rect x="162" y="164" width="36" height="12" rx="3" fill="#e0e7ff" stroke="#6366f1" stroke-width="1.6"/><rect x="162" y="182" width="36" height="12" rx="3" fill="#e0e7ff" stroke="#6366f1" stroke-width="1.6"/><circle cx="168" cy="170" r="1.8" fill="#6366f1"/><circle cx="168" cy="188" r="1.8" fill="#6366f1"/></g>
  <g><rect x="276" y="44" width="58" height="50" rx="12" fill="#fff" stroke="#c7d2fe" stroke-width="2"/><path d="M305 56l-11 4v7c0 6 4.5 10.5 11 12 6.5-1.5 11-6 11-12v-7z" fill="#eef2ff" stroke="#6366f1" stroke-width="2"/></g>
  <g><rect x="278" y="144" width="58" height="50" rx="12" fill="#fff" stroke="#fed7aa" stroke-width="2"/><rect x="292" y="156" width="30" height="10" rx="2" fill="#ffedd5" stroke="#ea580c" stroke-width="1.6"/><rect x="292" y="171" width="30" height="10" rx="2" fill="#ffedd5" stroke="#ea580c" stroke-width="1.6"/></g>
  <g><rect x="278" y="212" width="58" height="50" rx="12" fill="#fff" stroke="#a7f3d0" stroke-width="2"/><path d="M293 226l6 6-6 6M302 240h12" stroke="#059669" stroke-width="2.2" fill="none" stroke-linecap="round"/></g>
  <g font-family="Segoe UI, sans-serif" font-size="10.5" font-weight="700" fill="#64748b"><text x="52" y="194" text-anchor="middle">ENTRY</text><text x="180" y="57" text-anchor="middle">PIVOT</text><text x="305" y="108" text-anchor="middle">DC</text><text x="307" y="207" text-anchor="middle">SERVER</text><text x="307" y="276" text-anchor="middle">LINUX</text></g>
</svg>`;
}
function reportStats() {
  const lm = EDGES.filter(lmEdge);
  const reached = new Set(lm.map(e => e.t));
  const failOnly = EDGES.filter(e => e.ok + e.oth === 0 && e.fail > 0).length;
  const accts = (D.accounts || []).filter(a => a.ok > 0 && (a.meth || []).length);
  const tech = new Set(), tac = new Set();
  for (const f of F) if (f.s >= 1) for (const m of f.m || []) { tech.add(m); ((D.mitre[m] || ["", ""])[1] || "").split(/\s*,\s*/).forEach(x => x && tac.add(x)); }
  let a = Infinity, b = -Infinity;
  for (const f of F) if (f.s >= 2 && actTs(f)) { if (f.t < a) a = f.t; const e = okTs(f.t2) ? f.t2 : f.t; if (e > b) b = e; }
  if (a === Infinity) for (const f of F) if (okTs(f.t)) { if (f.t < a) a = f.t; if (f.t > b) b = f.t; }
  const sc = [0, 0, 0, 0, 0]; F.forEach(f => sc[f.s]++);
  const methods = {}; lm.forEach(e => { const m = methods[e.m] = methods[e.m] || {n: 0, ev: 0}; m.n++; m.ev += e.ok + e.oth; });
  return {lm, reached, failOnly, accts, tech, tac, a, b, sc, methods};
}
function sentenceList(L, max) {
  max = max || 4;
  const x = L.slice(0, max);
  if (L.length > max) x.push(`${L.length - max} more`);
  return x.length < 2 ? x.join("") : x.slice(0, -1).join(", ") + " and " + x[x.length - 1];
}
function heroLead(st) {
  const fa = D.first && byId.get(D.first.id);
  const ms = Object.keys(st.methods).sort((x, y) => st.methods[y].ev - st.methods[x].ev);
  let h = "";
  if (st.a !== Infinity) h += `Between <b>${esc(fmtTs(st.a, "dmy"))} ${esc(fmtTs(st.a, "hm"))}</b> and <b>${esc(fmtTs(st.b, "dmy"))} ${esc(fmtTs(st.b, "hm"))} ${esc(TZ.short())}</b>, `;
  if (st.lm.length) {
    h += `${h ? "" : ""}remote access reached <span class="acc">${plural(st.reached.size, "host")}</span> over <b>${plural(st.lm.length, "distinct path")}</b>`;
    if (ms.length) h += ` using <b>${esc(sentenceList(ms, 3))}</b>`;
    if (fa) h += `. It starts with ${esc((/^[A-Z][a-z]/.test(fa.n) ? fa.n.charAt(0).toLowerCase() + fa.n.slice(1) : fa.n))} on <b>${esc(fa.h)}</b>${srcOf(fa) ? ` from <b>${esc(srcOf(fa))}</b>` : ""}${fa.u ? ` as <b>${esc(acctOf(fa) || userOf(fa))}</b>` : ""}.`;
    else h += ".";
  } else {
    h += `${F.length ? `the timelines contain <b>${num(F.length)}</b> remote-access findings, but no successful host-to-host movement was reconstructed.` : "no remote-access or lateral-movement evidence was found in the timelines."}`;
  }
  if (D.peak) h += ` <b>${D.peak[2] === D.peak[3] ? "All " + num(D.peak[2]) : num(D.peak[2]) + " of the " + num(D.peak[3])} critical and high findings</b> fall ${D.peak[0] === D.peak[1] ? `at <b>${peakText()}</b>` : `between <b>${peakText()}</b>`}.`;
  return h.charAt(0).toUpperCase() + h.slice(1);
}
/* the report's title: the peak says more than a long time span full of normal logons */
function headline(st, lm, list, peak) {
  if (!lm.length) return list.length ? "Remote access review" : "No lateral movement found";
  const day = t => fmtTs(t, "dmy"), span = st.a !== Infinity && st.b > st.a ? st.b - st.a : 0;
  return `Lateral movement across ${plural(st.reached.size, "host")}` + (peak ? `, peak ${day(peak[0]) === day(peak[1]) ? "on " + day(peak[0]) : day(peak[0]) + " to " + day(peak[1])}` : span ? (span > 60 * 864e8 ? " over " : " in ") + spanText(span) : "");
}
/* the period in which the serious findings cluster */
function peakText() {
  const [a, b] = D.peak, day = t => fmtTs(t, "dmy"), hm = t => fmtTs(t, "hm");
  return esc(a === b ? `${day(a)} ${hm(a)}` : `${day(a)} ${hm(a)} and ${day(a) === day(b) ? "" : day(b) + " "}${hm(b)}`);
}
function donut(sc) {
  const tot = sc.reduce((a, b) => a + b, 0) || 1, R = 42, C = 2 * Math.PI * R;
  let off = 0, arcs = "";
  for (let s = 4; s >= 0; s--) { if (!sc[s]) continue; const L = C * sc[s] / tot; arcs += `<circle cx="55" cy="55" r="${R}" fill="none" stroke="${SEVC[s]}" stroke-width="16" stroke-dasharray="${L} ${C - L}" stroke-dashoffset="${-off}" transform="rotate(-90 55 55)"/>`; off += L; }
  return `<div class="donut"><svg width="110" height="110" viewBox="0 0 110 110"><circle cx="55" cy="55" r="${R}" fill="none" stroke="#f1f3f8" stroke-width="16"/>${arcs}<text x="55" y="53" text-anchor="middle" font-size="19" font-weight="800" fill="#0f172a">${num(F.length)}</text><text x="55" y="69" text-anchor="middle" font-size="9.5" fill="#64748b" letter-spacing="1">FINDINGS</text></svg>
    <div class="lg">${[4, 3, 2, 1, 0].map(s => `<div><span class="dot" style="background:${SEVC[s]}"></span>${SEVN[s]} <b style="margin-left:auto;padding-left:10px">${num(sc[s])}</b></div>`).join("")}</div></div>`;
}
function bars(L, col) {
  const mx = Math.max(1, ...L.map(x => x[1]));
  return `<div class="bars">${L.map(x => `<div class="b"><span>${x[2] || ""}${esc(x[0])}</span><b>${num(x[1])}</b><div class="tr"><span style="width:${(100 * x[1] / mx).toFixed(1)}%;background:${x[3] || col}"></span></div></div>`).join("")}</div>`;
}
/* evidence from more than one year: dates in the text need it */
const MANYY = (() => { let a = Infinity, b = -Infinity; for (const f of F) if (f.s >= 1 && actTs(f)) { a = Math.min(a, f.t); b = Math.max(b, f.t); } return b > a && fmtTs(a, "date").slice(0, 4) !== fmtTs(b, "date").slice(0, 4); })();
function storySeg(s) {
  const tk = x => esc(x).replace(/\u0001(-?\d+)\u0001/g, (m, v) => `<span class="ts">${esc(fmtTs(+v, MANYY ? "dmy" : "dm") + " " + fmtTs(+v, "time"))}</span>`).replace(/\n/g, "<br>");
  if (s.r != null) return refLink(s.r, s.t ? s.t : "#" + s.r);
  if (s.b != null) return `<b>${tk(s.b)}</b>`;
  return tk(s.t || "");
}
function chainCard(c, k) {
  let h = `<div class="chainv"><span class="small muted" style="width:100%;margin-bottom:2px">Chain ${k + 1} · ${c.steps.length} hop(s)${c.steps.length ? " · " + esc(fmtTs(c.steps[0].t, "dthm")) + " → " + esc(fmtTs(c.steps[c.steps.length - 1].t, "dthm")) + " " + esc(TZ.short()) : ""}</span>`;
  c.steps.forEach((s, i) => {
    const e = EDGE.get(s.e); if (!e) return;
    const nd = id => { const ni = nodeInfo(id); return `<span class="nd${ni.kind === "internet" ? " ext" : ""}">${esc(ni.label)}<small>${esc(ni.ip && ni.ip !== ni.label ? ni.ip : KINDNAME[ni.kind])}</small></span>`; };
    if (i === 0) h += nd(e.s);
    const f = byId.get(s.f);
    h += `<span class="hop" data-ref="${s.f}" title="${esc(f ? f.n : "")}"><span class="m" style="background:${mColor(e.m)}">${esc(e.m)}</span><span class="a">⟶</span><span class="tm">${esc(fmtTs(s.t, "hm"))}${f && f.u ? " · " + esc(acctOf(f)) : ""}</span></span>` + nd(e.t);
  });
  return h + `</div>`;
}
function recommendations(st) {
  return `<div class="recos">${recoList(st).map(r => `<div class="reco"><h4><span class="icchip" style="background:${rgba(r[1], .1)};color:${r[1]};width:30px;height:30px">${ico(r[0])}</span>${esc(r[2])}</h4><p>${r[3]}</p></div>`).join("")}</div>`;
}
/* [icon, colour, title, html text]; st needs reached, accts, lm (reportStats or the export's own stats) and st.F (findings in scope) */
function recoList(st) {
  const FF = st.F || F;
  const cats = new Set(FF.filter(f => f.s >= 2).map(f => f.c)), ms = new Set(st.lm.map(e => e.m));
  const R = [];
  const hosts = [...st.reached].map(nodeLabel);
  R.push(["shield", "#e11d48", "Contain the hosts on the path", `Isolate or closely monitor ${hosts.length ? esc(sentenceList(hosts, 6)) : "the affected hosts"}, and collect memory and full disk images before rebuilding them.`]);
  const acc = st.accts.slice().sort((a, b) => b.sev - a.sev).map(a => a.name);
  if (acc.length) R.push(["key", "#d97706", "Reset the credentials that were used", `Reset ${esc(sentenceList(acc, 5))}, and any account with a session on an affected host. If credential dumping or DCSync is reported, reset krbtgt twice.`]);
  if (ms.has("RDP")) R.push(["host", "#e11d48", "Restrict Remote Desktop", "Allow RDP only from jump hosts, require Network Level Authentication and MFA, and alert on type 10 logons between workstations."]);
  if (ms.has("PsExec") || ms.has("SMB") || ms.has("Service (SCM)") || cats.has("psexec") || cats.has("service")) R.push(["db", "#2563eb", "Close admin shares between workstations", "Block inbound SMB (445) between workstations with the host firewall, and alert on new services (7045) and writes to ADMIN$ / C$."]);
  if (ms.has("WinRM") || ms.has("WMI") || ms.has("DCOM") || cats.has("powershell")) R.push(["term", "#9333ea", "Limit remote management", "Allow WinRM, WMI and DCOM only from administration subnets, and keep PowerShell script block logging on everywhere."]);
  if (ms.has("SSH")) R.push(["term", "#059669", "Harden SSH", "Disable password logons, restrict source addresses and review authorized_keys on the Linux hosts listed."]);
  if (cats.has("rat") || cats.has("vpn") || cats.has("tunnel")) R.push(["link", "#0284c7", "Inventory remote-access tools", "Remove unapproved remote-access and tunnelling tools, and require MFA on VPN and remote-support platforms."]);
  if (cats.has("account") || cats.has("task")) R.push(["user", "#a855f7", "Remove persistence", "Review every account, group membership, service and scheduled task created in this timeline, and remove those without an owner."]);
  if (cats.has("evasion") || cats.has("defense")) R.push(["eye", "#06b6d4", "Protect the logs", "Forward event logs to central storage, alert on 1102 / 104 and on audit-policy changes, and treat the gaps here as possible deliberate deletion."]);
  R.push(["search", "#475569", "Hunt for the same pattern", "Search other hosts for the accounts, source addresses and tools in this report. Hosts without a loaded timeline are only seen through other hosts' evidence."]);
  return R;
}

function stepHtml(s, total) {
  const ph = PH[s.ph], f = s.f, e = s.e;
  const head = `<div class="sh"><span class="no">${String(s.n + 1).padStart(2, "0")}</span><span class="ph" style="color:${ph.col}"><i style="background:${ph.col}"></i>${esc(s.k === "first" ? "First access" : ph.name)}</span><span>${esc(fmtTs(s.t, "long"))} · ${esc(fmtTs(s.t, "time"))}${e && okTs(e.last) && e.last > s.t + 60e6 ? " → " + esc(fmtTs(e.last, dayKey(e.last) === dayKey(s.t) ? "time" : "dt")) : ""} ${esc(TZ.short())}</span></div>`;
  let title, body = "", route = "", numsH = "", how = "";
  const acct = f ? (acctOf(f) || userOf(f)) : (e && e.users && e.users[0] ? e.users[0][0] : "");
  const nodeBox = id => { const ni = nodeInfo(id); return `<span class="node"><b>${esc(ni.label)}</b><span>${esc(ni.ip && ni.ip !== ni.label ? ni.ip : KINDNAME[ni.kind])}</span></span>`; };
  if (e) route = `<div class="route">${nodeBox(e.s)}<span class="arrow" style="color:${mColor(e.m)}"><span>${esc(e.m)}</span><span class="ln" style="background:${mColor(e.m)};border-color:${mColor(e.m)}"></span><span class="small muted" style="font-weight:500">${esc(acct)}</span></span>${nodeBox(e.t)}</div>`;
  const why = f && f.why && f.why.length ? " " + f.why.map(w => esc(w.replace(/\.$/, ""))).join("; ") + "." : "";
  if (s.k === "first") {
    title = `First access${f.h ? " to " + esc(f.h) : ""}${e ? " over " + esc(e.m) : ""}`;
    body = `<p><b>${esc(s.label || "First access")}.</b> ${esc(f.n)} on <b>${esc(f.h || "?")}</b>${acct ? ` as <b>${esc(acct)}</b>` : ""}${srcOf(f) ? ` from <b>${esc(srcOf(f))}</b>` : ""} at <span class="ts">${esc(fmtTs(f.t))}</span> ${refLink(f.i)}.${why}</p>`;
    how = HOWTO[e ? e.m : f.me] || HOWTO[f.c] || "";
  } else if (s.k === "hop") {
    const src = nodeLabel(e.s), dst = nodeLabel(e.t);
    title = `${esc(src)} → ${esc(dst)} over ${esc(e.m)}`;
    body = `<p>${acct ? `<b>${esc(acct)}</b>` : "An account"} reached <b>${esc(dst)}</b> from <b>${esc(src)}</b> over <b>${esc(e.m)}</b> at <span class="ts">${esc(fmtTs(s.t))}</span>${f ? " " + refLink(f.i) : ""}.` +
      ` This path carried ${plural(e.ok + e.oth, "successful event")} between <span class="ts">${esc(fmtTs(e.first))}</span> and <span class="ts">${esc(fmtTs(e.last))}</span>${e.fail ? `, with ${plural(e.fail, "failed attempt")}` : ""}.${e.inf ? " The hop is inferred from evidence on one side only." : ""}${why}</p>`;
    numsH = `<div class="nums"><div><div class="v">${num(e.ok + e.oth)}</div><div class="l">successful events</div></div><div><div class="v" style="color:${e.fail ? "var(--crit)" : "inherit"}">${num(e.fail)}</div><div class="l">failed attempts</div></div><div><div class="v">${num((e.users || []).length)}</div><div class="l">account(s)</div></div><div><div class="v">${esc(fmtDur(Math.max(0, e.last - e.first)) || "0 s")}</div><div class="l">active on this path</div></div></div>`;
    how = HOWTO[e.m] || "";
  } else {
    title = esc(f.n);
    body = `<p>${esc(f.n)} on <b>${esc(f.h || "?")}</b>${acct ? ` by <b>${esc(acct)}</b>` : ""} at <span class="ts">${esc(fmtTs(f.t))}</span> ${refLink(f.i)}.${why}${f.cnt > 1 ? ` Seen ${num(f.cnt)} times, until <span class="ts">${esc(fmtTs(f.t2))}</span>.` : ""}</p>`;
    how = HOWTO[f.c] || "";
  }
  const badges = [];
  if (f) badges.push(`<span class="badge"><i style="background:${SEVC[f.s]}"></i>${SEVN[f.s]}</span>`);
  if (f) badges.push(`<span class="badge">${esc(CAT[f.c] || f.c)}</span>`);
  for (const m of (f && f.m) || []) badges.push(`<span class="badge" data-tl='${esc(JSON.stringify({mitre: m}))}' style="cursor:pointer">${esc(m)} · ${esc((D.mitre[m] || [""])[0])}</span>`);
  let ev = "";
  if (f && f.ev) {
    const fi = FILES[f.ev.f] || {}, raw = rawOf(f).filter(kv => kv[1] !== "" && kv[1] !== "-").slice(0, 16);
    ev = `<details><summary><span class="chev">›</span>Evidence<span class="r">${esc(evRef(f))}</span></summary>
      <div class="evb">${raw.map(kv => esc(kv[0]) + ": " + esc(String(kv[1]).slice(0, 400))).join("\n") || esc(f.x || f.n)}</div>
      <div class="evm"><a data-ref="${f.i}">Open the full evidence →</a>${e ? `<a data-edge-tl="${e.id}">All ${num((e.f || []).length)} events on this path in the timeline →</a>` : ""}${f.ev.par ? `<span class="muted">parser ${esc(f.ev.par)}</span>` : ""}</div></details>`;
  }
  return `<div class="step" data-n="${s.n}">${head}<h3>${title}</h3>${route}${body}${numsH}${badges.length ? `<div class="badges">${badges.join("")}</div>` : ""}${how ? `<div class="catch"><div class="k">${ico("eye")} How to catch this</div><div class="tx">${esc(how)}</div></div>` : ""}${ev}</div>`;
}
function chapterBanner(c, total) {
  const ph = PH[c.ph], hops = c.steps.filter(s => s.e), fins = c.steps.filter(s => s.k === "find");
  const hostsT = [...new Set(hops.map(s => nodeLabel(s.e.t)))], ms = [...new Set(hops.map(s => s.e.m))];
  const accts = [...new Set(c.steps.map(s => s.f ? acctOf(s.f) : "").filter(Boolean))];
  let p = `${plural(c.steps.length, "step")}${c.t1 > c.t0 ? ` over ${esc(fmtDur(c.t1 - c.t0))}` : ""}, ${esc(fmtTs(c.t0, "long"))}${dayKey(c.t1) !== dayKey(c.t0) ? " to " + esc(fmtTs(c.t1, "long")) : ""}.`;
  if (hops.length) p += ` ${esc(sentenceList(ms, 3))} into ${esc(sentenceList(hostsT, 4))}.`;
  if (fins.length) p += ` ${esc(sentenceList([...new Set(fins.map(s => s.f.n))], 2))}.`;
  if (accts.length) p += ` Accounts: ${esc(sentenceList(accts, 3))}.`;
  return `<div class="chap" id="chap-${c.i}"><div><div class="no" style="color:${ph.col}">Chapter ${String(c.i + 1).padStart(2, "0")}<span>${esc(fmtTs(c.t0, "dm"))} ${esc(fmtTs(c.t0, "hm"))} → ${esc(fmtTs(c.t1, dayKey(c.t1) === dayKey(c.t0) ? "hm" : "dthm"))} ${esc(TZ.short())}</span></div><h2>${esc(c.title)}</h2><p>${p}</p></div>
    <div class="lesson"><div class="k">The lesson</div><div class="tx">${esc(ph.lesson)}</div></div></div>`;
}

INIT.report = function () {
  const el = $("#v-report"), st = reportStats(), m = META;
  const S = REPORT.steps = buildSteps(), C = REPORT.chapters = buildChapters(S);
  const fa = D.first && byId.get(D.first.id);
  const hostsSeen = new Set(HOSTS.map(h => h.name)).size;
  const title = headline(st, st.lm, F, D.peak);
  const statCard = (ic, col, v, l, s) => `<div class="stat"><div class="icchip" style="background:${rgba(col, .1)};color:${col}">${ico(ic)}</div><div class="v">${v}</div><div class="l">${l}</div><div class="s" title="${esc(s)}">${esc(s)}</div></div>`;
  let h = `<div class="hero" id="r-hero"><div class="top"><div>
      <div class="eyebrow"><span class="pulse"></span>Incident report · ${esc(CASE || "Lateral movement analysis")}</div>
      <h1>${esc(title)}</h1>
      <p class="lead">${heroLead(st)}</p>
      <div class="metarow"><span>${ico("clock")} Times in <b>${esc(TZ.label())}</b></span><span>${ico("db")} <b>${num(m.rows)}</b> ${srcKinds().nat ? "events" : "timeline rows"} from <b>${plural(FILES.length, srcKinds().nat ? "input" : "file")}</b></span><span>${ico("host")} <b>${num(hostsSeen)}</b> hosts seen</span><span>${ico("report")} Generated <b>${esc(fmtTs(m.generated, "dthm"))}</b> by ${esc(m.tool || "LateralTrace")} ${esc(m.version || "")}</span></div>
      <div class="heroacts"><button class="btn pri" data-export>${ico("print")} Export forensic report</button><span class="small muted">Print-ready report with evidence references, IOCs and ATT&amp;CK mapping (HTML or PDF)</span></div>
    </div><div class="art">${heroArt()}</div></div>
    <div class="stats">
      ${statCard("host", "#e11d48", num(st.reached.size), "Hosts reached", `of ${num(NODE.size)} nodes in the graph`)}
      ${statCard("route", "#4f46e5", num(st.lm.length), "Lateral movements", st.failOnly ? `+${num(st.failOnly)} failed-only paths` : `${(D.chains || []).length} multi-hop chain(s)`)}
      ${statCard("user", "#d97706", num(st.accts.length), "Accounts used", `${(D.accounts || []).filter(a => a.admin).length} with admin logons`)}
      ${statCard("target", "#9333ea", num(st.tech.size), "ATT&CK techniques", `across ${plural(st.tac.size, "tactic")}`)}
      ${statCard("clock", "#0891b2", st.a !== Infinity ? esc(spanText(Math.max(0, st.b - st.a)) || "0 s") : "–", D.peak ? "Activity window" : "Attack window", D.peak ? `peak ${fmtTs(D.peak[0], "dmy")}${fmtTs(D.peak[0], "dmy") === fmtTs(D.peak[1], "dmy") ? "" : " → " + fmtTs(D.peak[1], "dmy")}` : st.a !== Infinity ? `${fmtTs(st.a, MANYY ? "dmy" : "dm")} → ${fmtTs(st.b, MANYY ? "dmy" : "dm")}` : "no timestamps")}
      ${statCard("alert", "#dc2626", num(st.sc[4] + st.sc[3]), "Critical + high", `${num(st.sc[4])} critical · ${num(st.sc[2])} medium`)}
    </div></div>`;

  /* executive summary */
  const paras = (D.story || []).filter(p => p.kind !== "caveats");
  const methodsL = Object.keys(st.methods).sort((a, b) => st.methods[b].ev - st.methods[a].ev).slice(0, 7).map(k => [k, st.methods[k].ev, `<span class="dot" style="background:${mColor(k)}"></span>`, mColor(k)]);
  const tgt = {}; st.lm.forEach(e => tgt[e.t] = (tgt[e.t] || 0) + e.ok + e.oth);
  const tgtL = Object.keys(tgt).sort((a, b) => tgt[b] - tgt[a]).slice(0, 6).map(k => [nodeLabel(k), tgt[k]]);
  h += `<div class="rsec" id="r-summary"><div class="kicker">Executive summary</div><h2>What happened</h2><div class="exec"><div class="prose">` +
    (paras.length ? paras.map(p => `<h4>${esc(p.head)}</h4><p>${p.segs.map(storySeg).join("")}</p>`).join("") : `<p>No narrative could be generated.</p>`) +
    `</div><div class="glance">
      <div class="card"><h5>Findings by severity</h5>${donut(st.sc)}</div>
      ${methodsL.length ? `<div class="card"><h5>Methods (successful events)</h5>${bars(methodsL)}</div>` : ""}
      ${tgtL.length ? `<div class="card"><h5>Most accessed hosts</h5>${bars(tgtL, "#6366f1")}</div>` : ""}
      ${fa ? `<div class="card"><h5>First access</h5><div style="font-weight:650">${refLink(fa.i, fa.n)}</div><div class="small muted" style="margin-top:4px">${esc(fmtTs(fa.t))} ${esc(TZ.short())} · ${esc(srcOf(fa) || "unknown source")} → <b>${esc(fa.h)}</b>${fa.u ? " as <b>" + esc(acctOf(fa)) + "</b>" : ""}</div><div class="tiny muted" style="margin-top:6px">${esc(D.first.label)}</div></div>` : ""}
    </div></div></div>`;

  /* attack path */
  if ((D.chains || []).length) {
    h += `<div class="rsec alt" id="r-path"><div class="kicker">Attack path</div><h2>From where to where</h2><p class="muted" style="margin:-10px 0 18px;max-width:900px">Time-ordered paths through the movement graph: every hop starts after the previous hop reached its source${D.chains.length && m ? "" : ""}. Click a hop for its evidence, or replay it in the attack flow.</p>` +
      D.chains.slice(0, 6).map(chainCard).join("") +
      `<div style="display:flex;gap:10px;margin-top:14px"><button class="btn pri" data-go="flow">${ico("play")} Replay in the attack flow</button><button class="btn" data-go="map">${ico("map")} Open the propagation map</button></div></div>`;
  }

  /* scrollytelling */
  if (S.length) {
    h += `<div id="r-story"><div class="rsec" style="padding-bottom:30px"><div class="kicker">The incident, step by step</div><h2>${plural(S.length, "step")} in ${plural(C.length, "chapter")}</h2><p class="muted" style="margin:-10px 0 0;max-width:900px">Scroll through the reconstruction. The panel on the left follows the clock and the path as you read; every statement links to the row it comes from.</p></div>`;
    for (const c of C) {
      h += chapterBanner(c, C.length) + `<div class="scrolly" data-ch="${c.i}"><div class="stage"><div class="clkrow"><div><div class="cdate"></div><div class="clock"></div><div class="ctz"></div></div><div class="phase"></div></div><div class="cv"><canvas></canvas></div><div class="strip"><canvas></canvas></div><div class="cur"><div class="n"></div><div class="t"></div></div></div><div class="steps">` +
        c.steps.map(s => stepHtml(s, S.length)).join("") + `</div></div>`;
    }
    h += `</div>`;
  }

  /* key findings */
  const key = (D.key || []).map(i => byId.get(i)).filter(Boolean).slice(0, 30);
  if (key.length) {
    h += `<div class="rsec" id="r-findings"><div class="kicker">Evidence</div><h2>Key findings</h2><div class="card" style="overflow:auto"><table class="t"><thead><tr><th>Time (${esc(TZ.short())})</th><th>Severity</th><th>Finding</th><th>Host</th><th>Source</th><th>Account</th><th>ATT&amp;CK</th></tr></thead><tbody>` +
      key.map(f => `<tr class="click" data-ref="${f.i}"><td class="nowrap mono small">${esc(fmtTs(f.t))}</td><td>${sevBadge(f.s)}</td><td>${esc(f.n)}${f.cnt > 1 ? ` <span class="muted">×${num(f.cnt)}</span>` : ""}</td><td>${esc(f.h)}</td><td>${esc(srcOf(f))}</td><td>${esc(acctOf(f))}</td><td class="small">${esc((f.m || []).join(" "))}</td></tr>`).join("") +
      `</tbody></table></div><div style="margin-top:12px"><button class="btn" data-go="timeline">${ico("timeline")} Open the full timeline</button></div></div>`;
  }

  /* involved */
  const hl = HOSTS.map(x => { const id = [...NODE.values()].find(n => n.label === x.name); const nid = id ? id.id : null; return {x, ins: nid ? st.lm.filter(e => e.t === nid).length : 0, outs: nid ? st.lm.filter(e => e.s === nid).length : 0, sv: [4, 3, 2, 1, 0].find(s => x.sev[s]) }; })
    .filter(o => o.ins + o.outs > 0 || o.x.sev[4] + o.x.sev[3] > 0).sort((a, b) => (b.sv || 0) - (a.sv || 0) || (b.ins + b.outs) - (a.ins + a.outs)).slice(0, 12);
  const al = (D.accounts || []).filter(a => a.ok > 0).slice().sort((a, b) => b.sev - a.sev || b.hosts.length - a.hosts.length).slice(0, 12);
  if (hl.length || al.length) {
    h += `<div class="rsec alt" id="r-involved"><div class="kicker">Scope</div><h2>Hosts and accounts involved</h2><div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(420px,1fr));gap:16px">` +
      (hl.length ? `<div class="card" style="overflow:auto"><table class="t"><thead><tr><th>Host</th><th>In</th><th>Out</th><th>Findings</th><th>First seen</th></tr></thead><tbody>${hl.map(o => `<tr class="click" data-host="${esc(o.x.name)}"><td><b>${esc(o.x.name)}</b><div class="tiny muted">${esc((o.x.roles || []).join(", ") || (o.x.files && o.x.files.length ? "timeline loaded" : "seen from other hosts"))}</div></td><td>${o.ins ? "↓ " + o.ins : ""}</td><td>${o.outs ? "↑ " + o.outs : ""}</td><td>${[4, 3, 2].map(s => o.x.sev[s] ? `<span class="sev sev${s}" style="margin-right:3px">${num(o.x.sev[s])}</span>` : "").join("")}</td><td class="nowrap small">${esc(fmtTs(o.x.first, "dthm"))}</td></tr>`).join("")}</tbody></table></div>` : "") +
      (al.length ? `<div class="card" style="overflow:auto"><table class="t"><thead><tr><th>Account</th><th>Hosts</th><th>Methods</th><th>Flags</th></tr></thead><tbody>${al.map(a => `<tr class="click" data-acct="${esc(a.name)}"><td><b>${esc(a.name)}</b><div class="tiny muted">${num(a.ok)} ok · ${num(a.fail)} failed</div></td><td class="small">${esc(sentenceList(a.hosts.map(x => x[0]), 3))}</td><td class="small">${(a.meth || []).slice(0, 3).map(x => `<span class="dot" style="background:${mColor(x[0])}"></span>${esc(x[0])}`).join(" ")}</td><td class="small">${[a.admin ? "admin" : "", a.created ? "created" : "", a.priv ? "privileged group" : ""].filter(Boolean).join(", ")}</td></tr>`).join("")}</tbody></table></div>` : "") +
      `</div></div>`;
  }

  /* recommendations + scope */
  h += `<div class="rsec" id="r-reco"><div class="kicker">Next steps</div><h2>Recommendations</h2>${recommendations(st)}</div>`;
  const cav = (D.story || []).find(p => p.kind === "caveats");
  h += `<div class="rsec alt" id="r-scope"><div class="kicker">Method</div><h2>How to read this report</h2><div class="exec"><div class="prose">
      <p>All times are shown in <b>${esc(TZ.label())}</b>; change it with “Show times in” at the bottom left. ${srcTime()}. Times are converted for display only, so changing the zone never changes the evidence.</p>
      ${cav ? `<p>${cav.segs.map(storySeg).join("")}</p>` : ""}
      <p>Every statement in this report links to the finding it comes from, and every finding to where it was found (${srcWhere()}) and its original fields. Details: <a data-go="sources">Sources &amp; method</a>.</p></div>
      <div class="glance"><div class="card"><h5>Inputs</h5>${FILES.slice(0, 8).map(fi => `<div class="small" style="margin-bottom:6px"><b>${esc(fi.path.split(/[\\/]/).pop())}</b><div class="tiny muted">${esc(fi.format)} · ${num(fi.rows)} ${isNat(fi) ? "records" : "rows"} · host ${esc(fi.host)}</div></div>`).join("")}${FILES.length > 8 ? `<div class="tiny muted">+${FILES.length - 8} more</div>` : ""}</div></div></div></div>`;

  el.innerHTML = h;
  $("[data-export]", el).onclick = openExport;
  el.querySelectorAll("[data-host]").forEach(r => r.onclick = () => { HOSTS_FOCUS = r.dataset.host; show("hosts"); });
  el.querySelectorAll("[data-acct]").forEach(r => r.onclick = () => openAccount(r.dataset.acct));
  el.querySelectorAll("[data-edge-tl]").forEach(a => a.onclick = ev => { ev.preventDefault(); const e = EDGE.get(+a.dataset.edgeTl); gotoTimeline({ids: e.f || [], label: `${nodeLabel(e.s)} → ${nodeLabel(e.t)} (${e.m})`}); });
  buildToc();
  REPORT.stages = $$(".scrolly", el).map(sc => makeStage(sc, C[+sc.dataset.ch]));
  REPORT.act = -1;
  onReportScroll();
};
RENDER.report = function () { const y = window.scrollY; INIT.report(); window.scrollTo(0, y); };
ENTER.report = () => { STAGE_LOOP.start(); onReportScroll(); };
LEAVE.report = () => STAGE_LOOP.stop();

function buildToc() {
  const secs = [["r-hero", "Overview"], ["r-summary", "What happened"], ["r-path", "Attack path"], ["r-story", "Step by step"], ["r-findings", "Key findings"], ["r-involved", "Hosts and accounts"], ["r-reco", "Recommendations"], ["r-scope", "How to read this report"]].filter(s => document.getElementById(s[0]));
  $("#toc").innerHTML = secs.map(s => `<a href="#" data-sec="${s[0]}" data-t="${esc(s[1])}"></a>`).join("");
  $("#toc").onclick = e => { const a = e.target.closest("[data-sec]"); if (!a) return; e.preventDefault(); document.getElementById(a.dataset.sec).scrollIntoView({behavior: "smooth"}); };
}

/* ---------- stage (dark, sticky) */
let STAGE_GEO = null;
function stageGeometry() {
  if (STAGE_GEO) return STAGE_GEO;
  const S = REPORT.steps, order = [], seen = new Set();
  const add = id => { if (id && !seen.has(id)) { seen.add(id); order.push(id); } };
  for (const s of S) { if (s.e) { add(s.e.s); add(s.e.t); } }
  for (const s of S) if (!s.e && s.f && s.f.h) { const n = [...NODE.values()].find(n => n.label === s.f.h); add(n ? n.id : "host:" + s.f.h); }
  const ids = order.slice(0, 18), set = new Set(ids);
  const depth = new Map(ids.map(id => [id, 0]));
  for (let it = 0; it < 6; it++) for (const s of S) if (s.e && set.has(s.e.s) && set.has(s.e.t) && s.e.s !== s.e.t) { const d = depth.get(s.e.s) + 1; if (d > depth.get(s.e.t) && d < 6) depth.set(s.e.t, d); }
  const cols = [];
  ids.forEach(id => { const d = depth.get(id); (cols[d] = cols[d] || []).push(id); });
  const C = cols.filter(Boolean);
  const pos = new Map();
  C.forEach((col, ci) => col.forEach((id, ri) => pos.set(id, {ci, ri, n: col.length})));
  const reach = new Map();
  S.forEach(s => { if (s.e) { if (!reach.has(s.e.s)) reach.set(s.e.s, s.n); if (!reach.has(s.e.t) || reach.get(s.e.t) > s.n) reach.set(s.e.t, s.n); } else if (s.f && s.f.h) { const id = ids.find(x => nodeLabel(x) === s.f.h); if (id && !reach.has(id)) reach.set(id, s.n); } });
  return (STAGE_GEO = {ids, pos, reach, ncol: C.length, wide: Math.max(1, ...C.map(c => c.length)), nodeOf: s => s.e ? s.e.t : (ids.find(x => nodeLabel(x) === (s.f && s.f.h)) || null)});
}
BUS.on("tz", () => { STAGE_GEO = null; });
function makeStage(sc, ch) {
  const st = {sc, ch, cv: $(".cv canvas", sc), strip: $(".strip canvas", sc), cdate: $(".cdate", sc), clock: $(".clock", sc), ctz: $(".ctz", sc), phase: $(".phase", sc), curN: $(".cur .n", sc), curT: $(".cur .t", sc), stepEls: $$(".step", sc), k: ch.steps[0].n, frac: 0, t: ch.steps[0].t, lastText: ""};
  return st;
}
function onReportScroll() {
  if (CUR !== "report" || !REPORT.stages.length) return;
  const line = innerHeight * 0.55;
  let best = null;
  for (const st of REPORT.stages) {
    const r = st.sc.getBoundingClientRect();
    if (r.bottom < 0 || r.top > innerHeight) continue;
    let k = st.ch.steps[0].n, frac = 0;
    const els = st.stepEls;
    for (let i = 0; i < els.length; i++) {
      const top = els[i].getBoundingClientRect().top;
      if (top <= line) {
        k = +els[i].dataset.n;
        const nx = els[i + 1] ? els[i + 1].getBoundingClientRect().top : null;
        frac = nx != null && nx > top ? Math.max(0, Math.min(1, (line - top) / (nx - top))) : 0;
      }
    }
    els.forEach(e => e.classList.toggle("act", +e.dataset.n === k));
    const S = REPORT.steps, a = S[k], b = S[k + 1] && S[k + 1].ch === st.ch.i ? S[k + 1] : null;
    st.k = k; st.frac = b ? frac : 0; st.t = b ? a.t + (b.t - a.t) * ease(Math.min(1, frac * 1.15)) : a.t;
    if (!best || (r.top <= line && r.bottom >= line)) best = st;
  }
  REPORT.active = best;
  if (best) updateStageText(best);
  /* progress + toc */
  const secs = $$("#toc a");
  let cur = null;
  for (const a of secs) { const el = document.getElementById(a.dataset.sec); if (el && el.getBoundingClientRect().top < innerHeight * .4) cur = a; }
  secs.forEach(a => a.classList.toggle("on", a === cur));
}
window.addEventListener("scroll", () => { if (CUR === "report") onReportScroll(); }, {passive: true});
function updateStageText(st) {
  const s = REPORT.steps[st.k], ph = PH[s.ph];
  st.cdate.textContent = fmtTs(st.t, "long").toUpperCase();
  const tm = fmtTs(st.t, "time");
  st.clock.innerHTML = `${tm.slice(0, 5)}<small>:${tm.slice(6, 8)}</small>`;
  st.ctz.textContent = TZ.label();
  st.phase.innerHTML = `<i style="background:${ph.col}"></i><span style="color:${ph.col}">${esc(s.k === "first" ? "First access" : ph.name)}</span>`;
  const key = st.k + "|" + TZ.sel();
  if (st.lastText !== key) {
    st.lastText = key;
    st.curN.textContent = `STEP ${String(s.n + 1).padStart(2, "0")} OF ${String(REPORT.steps.length).padStart(2, "0")} · CHAPTER ${st.ch.i + 1}`;
    st.curT.textContent = s.e ? `${nodeLabel(s.e.s)} → ${nodeLabel(s.e.t)} · ${s.e.m}` : (s.f ? s.f.n : "");
  }
}
const STAGE_LOOP = (function () {
  let on = false, raf = 0;
  function frame(ts) {
    if (!on) return;
    raf = requestAnimationFrame(frame);
    const st = REPORT.active;
    if (!st) return;
    const r = st.sc.getBoundingClientRect();
    if (r.bottom < 0 || r.top > innerHeight) return;
    drawStage(st, ts / 1000);
  }
  return {start() { if (!on) { on = true; raf = requestAnimationFrame(frame); } }, stop() { on = false; cancelAnimationFrame(raf); }};
})();
function drawStage(st, now) {
  const {g, W, H} = sizeCanvas(st.cv);
  g.clearRect(0, 0, W, H);
  const G = stageGeometry(), S = REPORT.steps, k = st.k, cur = S[k];
  if (!G.ids.length) return;
  /* depth runs down a tall panel and across a wide one */
  const vert = H > W * .85;
  const across = vert ? W : H, along = vert ? H : W;
  const wide = G.wide, bh = 48;
  const bw = vert ? Math.max(84, Math.min(150, (across - 32 - (wide - 1) * 12) / wide)) : Math.max(92, Math.min(150, along / G.ncol - 44));
  const sz = vert ? bw : bh, spc = wide > 1 ? Math.min(vert ? bw + 44 : 100, (across - 32 - sz) / (wide - 1)) : 0;
  const padA = (vert ? bh : bw) / 2 + 26;
  const P = id => {
    const p = G.pos.get(id); if (!p) return null;
    const a = padA + (G.ncol === 1 ? .5 : p.ci / (G.ncol - 1)) * (along - 2 * padA), c = across / 2 + (p.ri - (p.n - 1) / 2) * spc;
    return vert ? [c, a] : [a, c];
  };
  /* edges */
  const seenE = new Set();
  for (const s of S) {
    if (!s.e || seenE.has(s.e.id)) continue;
    seenE.add(s.e.id);
    const a = P(s.e.s), b = P(s.e.t);
    if (!a || !b || s.e.s === s.e.t) continue;
    const done = s.n < k || (s.n === k), isCur = s.n === k;
    const fwd = vert ? b[1] > a[1] + 4 : b[0] > a[0] + 4;
    let p0, p1, p2, p3;
    if (vert) {
      const d = Math.max(36, Math.abs(b[1] - a[1]) * .5);
      p0 = fwd ? [a[0], a[1] + bh / 2] : [a[0] + bw / 2, a[1]]; p3 = fwd ? [b[0], b[1] - bh / 2 - 3] : [b[0] + bw / 2 + 3, b[1]];
      p1 = fwd ? [p0[0], p0[1] + d] : [p0[0] + 60, p0[1]]; p2 = fwd ? [p3[0], p3[1] - d] : [p3[0] + 60, p3[1]];
    } else {
      const d = Math.max(36, Math.abs(b[0] - a[0]) * .5);
      p0 = fwd ? [a[0] + bw / 2, a[1]] : [a[0], a[1] + bh / 2]; p3 = fwd ? [b[0] - bw / 2 - 3, b[1]] : [b[0], b[1] + bh / 2 + 3];
      p1 = fwd ? [p0[0] + d, p0[1]] : [p0[0], p0[1] + 60]; p2 = fwd ? [p3[0] - d, p3[1]] : [p3[0], p3[1] + 60];
    }
    const col = mColor(s.e.m);
    if (!done) { g.setLineDash([3, 6]); g.strokeStyle = "rgba(148,163,184,.18)"; g.lineWidth = 1.5; bezPartial(g, p0, p1, p2, p3, 1); g.stroke(); g.setLineDash([]); continue; }
    const prog = isCur ? Math.min(1, .25 + st.frac * 1.5 + 0.0) : 1;
    g.strokeStyle = isCur ? col : rgba(col, .55); g.lineWidth = isCur ? 3.2 : 2;
    if (isCur) { g.shadowColor = col; g.shadowBlur = 14; }
    bezPartial(g, p0, p1, p2, p3, isCur ? Math.max(.999, prog) : 1); g.stroke(); g.shadowBlur = 0;
    arrowHead(g, p3[0], p3[1], bezAng(p0, p1, p2, p3, .99), isCur ? 11 : 8, isCur ? col : rgba(col, .7));
    if (isCur) {
      for (let q = 0; q < 3; q++) { const tt = ((now * .55 + q / 3) % 1); const pt = bez(p0, p1, p2, p3, tt); g.beginPath(); g.arc(pt[0], pt[1], 3.4, 0, 7); g.fillStyle = "#fff"; g.shadowColor = col; g.shadowBlur = 12; g.fill(); g.shadowBlur = 0; }
      const mid = bez(p0, p1, p2, p3, .5);
      pill(g, mid[0], mid[1] - 16, s.e.m, col, "#fff", {align: "center", font: FONT(700, 11.5)});
    }
  }
  /* nodes */
  const focus = G.nodeOf(cur);
  for (const id of G.ids) {
    const p = P(id); if (!p) continue;
    const ni = nodeInfo(id), r = G.reach.get(id), reached = r != null && r <= k, isF = id === focus;
    const x = p[0] - bw / 2, y = p[1] - bh / 2;
    if (isF) {
      const pulse = (Math.sin(now * 3.2) + 1) / 2, col = cur.k === "find" ? PH[cur.ph].col : (cur.e ? mColor(cur.e.m) : "#fff");
      rrect(g, x - 6 - pulse * 4, y - 6 - pulse * 4, bw + 12 + pulse * 8, bh + 12 + pulse * 8, 16 + pulse * 4); g.strokeStyle = rgba(col, .5 - pulse * .35); g.lineWidth = 2; g.stroke();
    }
    rrect(g, x, y, bw, bh, 12);
    g.fillStyle = reached ? (ni.kind === "internet" ? "#3b1020" : "#18203d") : "#10162b"; g.fill();
    g.strokeStyle = isF ? "#e0e7ff" : reached ? (ni.kind === "internet" ? "#fb7185" : "#4f5b8a") : "#222b4a"; g.lineWidth = isF ? 2 : 1.2; g.stroke();
    const ic = ni.kind === "internet" ? "internet" : ni.kind === "dc" ? "dc" : ni.kind === "server" ? "server" : ni.kind === "linux" ? "linux" : ni.kind === "ip" ? "ip" : ni.kind === "remote" ? "remote" : "ws";
    cIcon(g, ic, x + 20, p[1], 20, reached ? (ni.kind === "internet" ? "#fb7185" : "#a5b4fc") : "#3a4570", reached ? "rgba(56,189,248,.25)" : "rgba(56,189,248,.05)");
    g.font = FONT(650, 12); g.fillStyle = reached ? "#f8fafc" : "#4b587f"; g.textAlign = "left"; g.textBaseline = "middle";
    g.fillText(fitText(g, ni.label, bw - 42), x + 36, p[1] - 7);
    g.font = FONT(400, 10, "mono"); g.fillStyle = reached ? "#94a3b8" : "#39446a";
    g.fillText(fitText(g, ni.ip && ni.ip !== ni.label ? ni.ip : KINDNAME[ni.kind], bw - 42), x + 36, p[1] + 9);
    if (isF && cur.k === "find") {
      g.font = FONT(650, 11);
      const txt = fitText(g, "⚠ " + cur.f.n, 220), w = g.measureText(txt).width + 18;
      rrect(g, p[0] - w / 2, y + bh + 8, w, 22, 11); g.fillStyle = PH[cur.ph].col; g.fill();
      g.fillStyle = "#fff"; g.textAlign = "center"; g.fillText(txt, p[0], y + bh + 19.5);
    }
  }
  drawStrip(st);
}
function drawStrip(st) {
  const {g, W, H} = sizeCanvas(st.strip);
  g.clearRect(0, 0, W, H);
  const S = REPORT.steps, C = REPORT.chapters;
  if (!S.length) return;
  const t0 = S[0].t, t1 = Math.max(S[S.length - 1].t, t0 + 1);
  /* chapter-proportional axis: each chapter gets width by its step count, so long gaps don't squash the story */
  const tot = S.length, segs = [];
  let acc = 0;
  for (const c of C) { const w = c.steps.length / tot; segs.push({c, x0: acc, x1: acc + w}); acc += w; }
  const X = v => 8 + v * (W - 16);
  const xOf = (t) => {
    for (const sg of segs) if (t <= sg.c.t1 || sg === segs[segs.length - 1]) { const span = Math.max(1, sg.c.t1 - sg.c.t0); return X(sg.x0 + (sg.x1 - sg.x0) * Math.max(0, Math.min(1, (t - sg.c.t0) / span))); }
    return X(1);
  };
  const y = 14;
  for (const sg of segs) {
    g.fillStyle = rgba(PH[sg.c.ph].col, sg.c === st.ch ? .9 : .32);
    rrect(g, X(sg.x0) + 1, y - 2, Math.max(2, X(sg.x1) - X(sg.x0) - 2), 4, 2); g.fill();
  }
  for (const s of S) { const x = xOf(s.t); g.fillStyle = s.n <= st.k ? "#e2e8f0" : "#3a4570"; g.fillRect(x - .5, y + 5, 1, 5); }
  const cx = xOf(st.t);
  g.beginPath(); g.arc(cx, y, 6, 0, 7); g.fillStyle = "#fff"; g.fill();
  g.beginPath(); g.arc(cx, y, 3, 0, 7); g.fillStyle = PH[S[st.k].ph].col; g.fill();
  g.font = FONT(400, 10.5, "mono"); g.fillStyle = "#64748b"; g.textBaseline = "alphabetic";
  g.textAlign = "left"; g.fillText(fmtTs(t0, "dm") + " " + fmtTs(t0, "hm"), 8, H - 3);
  g.textAlign = "right"; g.fillText(fmtTs(t1, "dm") + " " + fmtTs(t1, "hm"), W - 8, H - 3);
}
