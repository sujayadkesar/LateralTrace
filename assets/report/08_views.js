
/* ============================================================== timeline */
let TLT = null, TLX = null, HOSTS_FOCUS = null, CATSEL = null;
function setTLX(o) {
  if (!o) { TLX = null; return; }
  if (o.mitre) TLX = {label: `ATT&CK ${o.mitre} ${(D.mitre[o.mitre] || [""])[0]}`, test: f => (f.m || []).indexOf(o.mitre) >= 0};
  else if (o.rule) TLX = {label: "rule " + o.rule, test: f => f.r === o.rule};
  else if (o.cat) TLX = {label: "category " + (CAT[o.cat] || o.cat), test: f => f.c === o.cat};
  else if (o.ids) { const s = new Set(o.ids); TLX = {label: o.label || plural(s.size, "selected finding"), test: f => s.has(f.i)}; }
}
INIT.timeline = function () {
  const el = $("#v-timeline");
  el.innerHTML = `<div class="ph"><div><h1>Timeline</h1><div class="sub">Every finding in time order. Filter with the bar above, drag across the chart to pick a time range, or use the funnel on any column to sort and filter it like Excel.</div></div>
    <div class="acts"><button class="btn" id="tl-cols">${ico("cols")} Columns</button><button class="btn" id="tl-csv">${ico("down")} Export CSV</button><button class="btn" id="tl-json">${ico("down")} Export JSON</button></div></div>
    <div class="pad"><div id="tl-x"></div><div class="histw"><canvas id="hist"></canvas><div class="hl"><span>Findings over time by severity · drag to select a range · double-click to clear it</span><span id="hist-r"></span></div></div><div id="tl"></div></div>`;
  TLT = VTable($("#tl"), [COLS.time, COLS.sev, COLS.cat, COLS.title, COLS.host, COLS.src, COLS.tgt, COLS.user, COLS.method, COLS.lt, COLS.proc, COLS.eid, COLS.out, COLS.dir, COLS.mitre, COLS.rule, COLS.file],
    {onClick: f => openFinding(f.i), sort: COLS.time, hidden: ["dir", "rule", "method"], height: "calc(100vh - 372px)", note: "Click a row for the evidence"});
  $("#tl-csv").onclick = () => exportRows(TLT.rows(), "csv");
  $("#tl-json").onclick = () => exportRows(TLT.rows(), "json");
  $("#tl-cols").onclick = e => {
    const pop = openPop(e.currentTarget, `<h4>Columns</h4><div class="vlist">${TLT.cols.map(c => `<label><input type="checkbox" data-c="${c.id}"${TLT.hidden().has(c.id) ? "" : " checked"}>${esc(typeof c.label === "function" ? c.label() : c.label)}</label>`).join("")}</div>`, {width: 260});
    pop.addEventListener("change", () => TLT.setHidden($$("[data-c]", pop).filter(x => !x.checked).map(x => x.dataset.c)));
  };
  histInit();
  RENDER.timeline();
};
RENDER.timeline = function () {
  if (PENDING_COL) { setTLX(PENDING_COL); PENDING_COL = null; }
  let rows = FV();
  if (TLX) rows = rows.filter(TLX.test);
  TLT.set(rows);
  $("#tl-x").innerHTML = TLX ? `<div class="warn small" style="background:#eef2ff;border-color:#c7d2fe;color:#3730a3;display:flex;gap:10px;align-items:center">${ico("filter")} Showing only ${esc(TLX.label)} <a id="tlx-clr" style="margin-left:auto">Show everything</a></div>` : "";
  const c = $("#tlx-clr"); if (c) c.onclick = () => { TLX = null; RENDER.timeline(); };
  drawHist();
};
function exportRows(rows, kind) {
  const z = TZ.zone().replace(/[^A-Za-z0-9]+/g, "_");
  // native event logs: the .evtx file itself, its EventRecordID, no line
  const csvEv = ev => { const fi = FILES[ev.f] || {}, lg = evLog(fi, ev.line);
    const sep = /\\/.test(fi.path || "") ? "\\" : "/";
    return isNat(fi) ? [lg ? fi.path.replace(/[\\/]+$/, "") + (/^[\\/]/.test(lg) ? "" : sep) + lg : fi.path, ev.row || "", ""] : [fi.path, ev.row || "", ev.line || ""]; };
  if (kind === "json") {
    const out = rows.map(f => { const o = Object.assign({}, f); delete o._h; delete o._a; if (f.ev) { o.ev = Object.assign({}, f.ev, {raw: rawOf(f)}); delete o.ev.rp; } o["time_" + z] = fmtTs(f.t, "full"); o.time_utc_us = f.t; o.account = acctOf(f); if (f.ev) { const [p, r, l] = csvEv(f.ev); o.evidence_file = p; o.evidence_row = r || null; o.evidence_line = l || null; } return o; });
    download(`LateralTrace_findings_${fileSafe(CASE)}.json`, JSON.stringify(out, null, 1), "application/json");
    return;
  }
  const hdr = ["id", "time_" + z, "last_time_" + z, "count", "severity", "category", "rule", "finding", "host", "direction", "src_ip", "src_host", "dst_ip", "dst_host", "account", "user", "domain", "logon_type", "logon_id", "process", "command_line", "event_id", "provider", "outcome", "status", "auth", "target", "method", "mitre", "reasons", "detail", "evidence_file", "evidence_row", "evidence_line", "log_source", "parser"];
  const lines = [hdr.join(",")];
  for (const f of rows) {
    const ev = f.ev || {};
    lines.push([f.i, fmtTs(f.t, "full"), f.t2 ? fmtTs(f.t2, "full") : "", f.cnt || 1, SEVN[f.s], CAT[f.c] || f.c, f.r, f.n, f.h, f.d, f.si, f.sh, f.di, f.dh, acctOf(f), f.u, f.dm, f.ty || "", f.lid, f.p, f.cl, f.e || "", f.pv, f.o, f.st, f.au, f.tg, f.me, (f.m || []).join(" "), (f.why || []).join(" | "), f.x, ...csvEv(ev), ev.ls, ev.par].map(csvCell).join(","));
  }
  download(`LateralTrace_findings_${fileSafe(CASE)}.csv`, "﻿" + lines.join("\r\n"), "text/csv");
}
let HV = null;
function histInit() {
  const cv = $("#hist");
  let drag = null;
  const xToT = x => HV ? HV.t0 + (x / HV.w) * (HV.t1 - HV.t0) : 0;
  cv.addEventListener("mousedown", e => { if (!HV) return; const r = cv.getBoundingClientRect(); drag = {a: e.clientX - r.left, b: e.clientX - r.left}; });
  window.addEventListener("mousemove", e => { if (!drag) return; const r = cv.getBoundingClientRect(); drag.b = Math.max(0, Math.min(r.width, e.clientX - r.left)); drawHist(drag); });
  window.addEventListener("mouseup", () => {
    if (!drag) return;
    const a = Math.min(drag.a, drag.b), b = Math.max(drag.a, drag.b); drag = null;
    if (b - a > 3) { FS.from = Math.floor(xToT(a) / 6e7) * 6e7; FS.to = Math.ceil(xToT(b) / 6e7) * 6e7 - 1; filterChanged(); } else drawHist();
  });
  cv.addEventListener("dblclick", () => { FS.from = FS.to = null; filterChanged(); });
  cv.addEventListener("mousemove", e => {
    if (!HV || drag) return;
    const r = cv.getBoundingClientRect(), x = e.clientX - r.left, k = Math.floor(x / HV.w * HV.n), b = HV.bins[k];
    if (!b) return tip();
    tip(e, `${esc(fmtTs(HV.t0 + k * HV.step))} – ${esc(fmtTs(HV.t0 + (k + 1) * HV.step))} ${esc(TZ.short())}<br>` + b.map((v, s) => v ? `<span class="dot" style="background:${SEVC[s]}"></span>${SEVN[s]}: ${num(v)}` : "").filter(Boolean).reverse().join("<br>"));
  });
  cv.addEventListener("mouseleave", () => tip());
  window.addEventListener("resize", () => { if (CUR === "timeline") drawHist(); });
}
function drawHist(drag) {
  const cv = $("#hist"); if (!cv) return;
  const {g, W, H} = sizeCanvas(cv);
  g.clearRect(0, 0, W, H);
  if (!W) return;
  /* context: everything that passes the other filters, whatever the date range */
  let all = F.filter(f => passes(f, "date"));
  if (TLX) all = all.filter(TLX.test);
  let t0 = Infinity, t1 = -Infinity;
  for (const f of all) if (okTs(f.t)) { if (f.t < t0) t0 = f.t; if (f.t > t1) t1 = f.t; }
  if (t0 === Infinity) { HV = null; g.fillStyle = "#64748b"; g.font = FONT(400, 12); g.fillText("No timestamped findings for the current filters", 10, 20); $("#hist-r").textContent = ""; return; }
  if (t1 === t0) t1 = t0 + 60e6;
  const n = Math.max(20, Math.min(300, Math.floor(W / 4))), step = (t1 - t0) / n;
  const bins = Array.from({length: n}, () => [0, 0, 0, 0, 0]);
  for (const f of all) if (okTs(f.t)) bins[Math.min(n - 1, Math.floor((f.t - t0) / step))][f.s]++;
  let mx = 1; for (const b of bins) { const s = b[0] + b[1] + b[2] + b[3] + b[4]; if (s > mx) mx = s; }
  HV = {t0, t1, n, step, w: W, bins};
  const bw = W / n, top = 4, ah = H - 20, lg = v => Math.log10(1 + v) / Math.log10(1 + mx);
  const sel = drag ? [Math.min(drag.a, drag.b), Math.max(drag.a, drag.b)] : FS.from != null ? [(FS.from - t0) / (t1 - t0) * W, (FS.to - t0) / (t1 - t0) * W] : null;
  for (let k = 0; k < n; k++) {
    const b = bins[k], tot = b[0] + b[1] + b[2] + b[3] + b[4]; if (!tot) continue;
    const inSel = !sel || (k * bw + bw > sel[0] && k * bw < sel[1]);
    let y = top + ah; const hh = Math.max(2, lg(tot) * ah);
    for (let s = 0; s < 5; s++) { if (!b[s]) continue; const part = hh * b[s] / tot; g.fillStyle = inSel ? SEVC[s] : rgba(SEVC[s], .25); rrect(g, k * bw + .5, y - part, Math.max(1, bw - 1), part, Math.min(2, bw / 3)); g.fill(); y -= part; }
  }
  g.fillStyle = "#94a3b8"; g.font = FONT(400, 11); g.textBaseline = "alphabetic";
  g.textAlign = "left"; g.fillText(fmtTs(t0, "dthm"), 2, H - 3);
  g.textAlign = "right"; g.fillText(fmtTs(t1, "dthm") + " " + TZ.short(), W - 2, H - 3);
  if (sel) { g.fillStyle = "rgba(79,70,229,.08)"; g.fillRect(sel[0], 0, sel[1] - sel[0], H - 16); g.strokeStyle = "#4f46e5"; g.lineWidth = 1.5; g.strokeRect(sel[0] + .5, .5, sel[1] - sel[0], H - 17); }
  $("#hist-r").textContent = FS.from != null ? rangeLabel() : "";
}

/* ============================================================== categories */
const CATICON = {rdp: "host", ssh: "term", smb: "db", psexec: "term", service: "server", wmi: "grid", winrm: "term", powershell: "term", task: "clock", dcom: "grid", remreg: "db", auth: "key", kerberos: "key", ntlm: "key", cred: "lock", account: "user", rat: "link", vpn: "shield", transfer: "down", tunnel: "route", evasion: "eye", network: "globe", exec: "zap", discovery: "search", defense: "shield"};
const CATCOL = ["#4f46e5", "#e11d48", "#0891b2", "#ea580c", "#059669", "#9333ea", "#d97706", "#2563eb", "#db2777", "#0d9488"];
const DESC = {rdp: "Remote Desktop: inbound logons (4624 type 10/7/12), session manager (LSM 21/22/24/25), RCM 1149 authentication, RdpCoreTS connections, client-side RDP history and mstsc use.", ssh: "SSH logons and failures (Linux auth logs, Windows OpenSSH) and SSH client use (ssh.exe, known_hosts, PuTTY).", smb: "Share access (5140/5145), admin shares, named pipes and SMB client/server activity.", psexec: "PsExec and clones: PSEXESVC service, pipes, prefetch, Sysinternals EULA key.", service: "Service installation (7045/4697) and suspicious service image paths.", wmi: "WMI remote execution (WmiPrvSE children, WMI-Activity, wmic /node).", winrm: "WinRM / PowerShell remoting (WSMan, wsmprovhost, Enter-PSSession).", powershell: "PowerShell script block / module logging with remote or offensive content.", task: "Scheduled tasks created, updated or run remotely (4698, TaskScheduler 106/140/200/201).", dcom: "DCOM lateral movement (MMC20, ShellWindows, Excel).", remreg: "Remote registry access.", auth: "Logons and failed logons, brute force and password spraying.", kerberos: "Kerberos TGT/TGS activity, Kerberoasting, pre-authentication failures.", ntlm: "NTLM authentication (4776) and pass-the-hash indicators.", cred: "Credential access: LSASS access, DCSync, dumping tools.", account: "Account and group changes (4720, 4728/4732/4756, password resets).", rat: "Remote-access tools: AnyDesk, TeamViewer, ScreenConnect and similar.", vpn: "VPN / RAS connections.", transfer: "Lateral tool transfer: executables written to shares, copies to admin shares.", tunnel: "Tunnelling and proxy tools (plink, chisel, ngrok…).", evasion: "Log clearing and audit tampering (1102, 104).", network: "Network connections relevant to remote access.", exec: "Execution evidence of remote-access tooling and processes inside remote sessions.", discovery: "Discovery commands typically run after access.", defense: "Defence changes (firewall, RDP enablement, Restricted Admin, WDigest)."};
let CATT = null;
const CAT_TOTAL = (function () { const m = {}; for (const f of F) m[f.c] = (m[f.c] || 0) + 1; return m; })();
INIT.categories = function () {
  $("#v-categories").innerHTML = `<div class="ph"><div><h1>Categories</h1><div class="sub">Findings grouped by technique family. Counts follow the date range and every other filter in the bar above.</div></div></div>
    <div class="pad"><div class="catgrid" id="catgrid"></div><div id="catinfo"></div><div id="ctab"></div></div>`;
  CATT = VTable($("#ctab"), [COLS.time, COLS.sev, COLS.title, COLS.host, COLS.src, COLS.tgt, COLS.user, COLS.lt, COLS.proc, COLS.eid, COLS.out, COLS.file], {onClick: f => openFinding(f.i), sort: COLS.time, height: "calc(100vh - 260px)"});
  $("#catgrid").addEventListener("click", e => { const c = e.target.closest("[data-c]"); if (!c) return; CATSEL = c.dataset.c; RENDER.categories(); $("#catinfo").scrollIntoView({behavior: "smooth", block: "start"}); });
  RENDER.categories();
};
RENDER.categories = function () {
  const by = {}; for (const f of FV()) (by[f.c] = by[f.c] || []).push(f);
  const cats = (D.cats || []).filter(c => CAT_TOTAL[c.code]);
  if (!cats.length) { $("#catgrid").innerHTML = `<div class="empty">No findings</div>`; return; }
  if (!CATSEL || !CAT_TOTAL[CATSEL]) { let bs = -1; for (const c of cats) { const L = by[c.code] || []; const m = (L.length ? Math.max(...L.map(f => f.s)) : -1) * 1e7 + L.length; if (m > bs) { bs = m; CATSEL = c.code; } } }
  const act = fActive();
  $("#catgrid").innerHTML = cats.map((c, i) => {
    const L = by[c.code] || [], n = L.length, sc = [0, 0, 0, 0, 0]; L.forEach(f => sc[f.s]++);
    const col = CATCOL[i % CATCOL.length];
    return `<div class="catc${c.code === CATSEL ? " on" : ""}${n ? "" : " zero"}" data-c="${esc(c.code)}"><div class="top"><span class="icchip" style="background:${rgba(col, .1)};color:${col}">${ico(CATICON[c.code] || "grid")}</span><div class="nm">${esc(c.name)}</div></div>
      <div class="v">${num(n)}</div><div class="of">${act ? `of ${num(CAT_TOTAL[c.code])} in total` : (sc[4] + sc[3] ? `${num(sc[4] + sc[3])} critical / high` : (n === 1 ? "finding" : "findings"))}</div>
      <div class="sbar">${[4, 3, 2, 1, 0].map(s => sc[s] ? `<span style="width:${(100 * sc[s] / n).toFixed(2)}%;background:${SEVC[s]}"></span>` : "").join("")}</div></div>`;
  }).join("");
  const L = by[CATSEL] || [];
  $("#catinfo").innerHTML = `<h2 class="h" style="margin-top:6px">${esc(CAT[CATSEL] || CATSEL)} <span class="muted" style="font-weight:500">· ${num(L.length)}${act ? " of " + num(CAT_TOTAL[CATSEL]) : ""}</span></h2><p class="small muted" style="margin:-6px 0 12px">${esc(DESC[CATSEL] || "")}</p>`;
  CATT.set(L);
};

/* ============================================================== hosts */
function nodeIdOfHost(name) { for (const n of NODE.values()) if (n.label === name) return n.id; return null; }
function edgeInFilter(e) {
  if (FS.from != null && !((e.ts && e.ts.some(inRange)) || (e.last >= FS.from && e.first <= FS.to))) return false;
  if (FS.acctEx.size) { const A = edgeAccounts(e); if (A.length && A.every(a => FS.acctEx.has(a))) return false; }
  return true;
}
INIT.hosts = function () {
  $("#v-hosts").innerHTML = `<div class="ph"><div><h1>Hosts</h1><div class="sub">Every host seen in the evidence: where it was accessed from (inbound) and what it connected to (outbound). Counts follow the filters above.</div></div>
    <div class="acts"><div class="seg" id="hsort"><button data-s="sev" class="on">Most severe</button><button data-s="io">Most connected</button><button data-s="name">Name</button></div></div></div><div class="pad"><div class="hgrid" id="hostgrid"></div></div>`;
  $("#hsort").onclick = e => { const b = e.target.closest("[data-s]"); if (!b) return; $$("#hsort button").forEach(x => x.classList.toggle("on", x === b)); RENDER.hosts(); };
  RENDER.hosts();
};
RENDER.hosts = function () {
  const sortBy = ($("#hsort .on") || {}).dataset.s || "sev";
  const fv = FV(), per = new Map();
  for (const f of fv) { if (!f.h) continue; const o = per.get(f.h) || {n: 0, sc: [0, 0, 0, 0, 0], acc: new Map()}; o.n++; o.sc[f.s]++; const a = acctOf(f); if (a) o.acc.set(a, (o.acc.get(a) || 0) + 1); per.set(f.h, o); }
  const cards = [];
  for (const h of HOSTS) {
    if (FS.hostEx.has(h.name)) continue;
    const nid = nodeIdOfHost(h.name);
    const ins = nid ? EDGES.filter(e => e.t === nid && edgeInFilter(e)) : [], outs = nid ? EDGES.filter(e => e.s === nid && edgeInFilter(e)) : [];
    const p = per.get(h.name) || {n: 0, sc: [0, 0, 0, 0, 0], acc: new Map()};
    if (FS.q && (h.name + " " + (h.aliases || []).join(" ") + " " + (h.roles || []).join(" ")).toLowerCase().indexOf(FS.q) < 0 && !p.n) continue;
    if ((fActive()) && !p.n && !ins.length && !outs.length) continue;
    const sv = [4, 3, 2, 1, 0].find(s => p.sc[s]);
    if (FS.sev && !(sv >= FS.sev)) continue;
    cards.push({h, nid, ins, outs, p, sv: sv == null ? -1 : sv});
  }
  cards.sort(sortBy === "name" ? (a, b) => a.h.name.localeCompare(b.h.name) : sortBy === "io" ? (a, b) => (b.ins.length + b.outs.length) - (a.ins.length + a.outs.length) || b.sv - a.sv : (a, b) => b.sv - a.sv || (b.ins.length + b.outs.length) - (a.ins.length + a.outs.length) || a.h.name.localeCompare(b.h.name));
  const peers = (L, side) => {
    if (!L.length) return `<div class="small muted">none</div>`;
    const by = new Map();
    for (const e of L) { const id = side === "in" ? e.s : e.t, o = by.get(id) || {n: 0, m: new Set(), fail: 0, first: e.first, eids: []}; o.n += e.ok + e.oth; o.fail += e.fail; o.m.add(e.m); o.first = Math.min(o.first, e.first); o.eids.push(e.id); by.set(id, o); }
    const R = [...by].sort((a, b) => a[1].first - b[1].first);
    return R.slice(0, 8).map(([id, o]) => `<div class="small" style="display:flex;gap:6px;align-items:center;padding:3px 0;cursor:pointer" data-edge="${o.eids[0]}" title="${esc([...o.m].join(", "))}">${[...o.m].slice(0, 3).map(m => `<span class="dot" style="background:${mColor(m)};margin:0"></span>`).join("")}<b style="overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${esc(nodeLabel(id))}</b><span class="muted" style="margin-left:auto;white-space:nowrap">${num(o.n)}${o.fail ? ` <span class="fail">✕${num(o.fail)}</span>` : ""}</span></div>`).join("") + (R.length > 8 ? `<div class="tiny muted">+${R.length - 8} more</div>` : "");
  };
  $("#hostgrid").innerHTML = cards.length ? cards.map(({h, nid, ins, outs, p, sv}) => {
    const ni = nid ? nodeInfo(nid) : {kind: "ws", label: h.name}, col = KCOL[ni.kind] || "#2563eb";
    const accs = [...p.acc].sort((a, b) => b[1] - a[1]);
    return `<div class="card hcard${HOSTS_FOCUS === h.name ? " focus" : ""}" data-hn="${esc(h.name)}" style="${HOSTS_FOCUS === h.name ? "box-shadow:0 0 0 3px rgba(79,70,229,.25);border-color:#4f46e5" : ""}">
      <div class="hd"><span class="icchip" style="background:${rgba(col, .1)};color:${col}">${ico(ni.kind === "dc" ? "shield" : ni.kind === "server" ? "server" : ni.kind === "linux" ? "term" : "host")}</span><div style="min-width:0"><h3>${esc(h.name)}</h3><div class="tiny muted">${esc(KINDNAME[ni.kind] || "Host")}${(h.aliases || []).length ? " · " + esc(h.aliases.slice(0, 4).join(", ")) : ""}</div></div>
      <div style="margin-left:auto;text-align:right">${[4, 3, 2, 1].map(s => p.sc[s] ? `<span class="sev sev${s}" style="margin-left:3px" title="${SEVN[s]}">${num(p.sc[s])}</span>` : "").join("")}<div class="tiny muted" style="margin-top:3px">${plural(p.n, "finding")}</div></div></div>
      ${(h.roles || []).length ? `<div style="margin-top:8px">${h.roles.map(r => `<span class="pill">${esc(r)}</span>`).join("")}</div>` : ""}
      <div class="io" style="margin-top:12px"><div><div class="lbl" style="margin-top:0;color:#2563eb">↓ Inbound · from (${ins.length})</div>${peers(ins, "in")}</div><div><div class="lbl" style="margin-top:0;color:#ea580c">↑ Outbound · to (${outs.length})</div>${peers(outs, "out")}</div></div>
      ${accs.length ? `<div class="lbl">Accounts</div><div>${accs.slice(0, 10).map(a => `<span class="pill">${esc(a[0])} <span class="muted">×${num(a[1])}</span></span>`).join("")}${accs.length > 10 ? `<span class="tiny muted"> +${accs.length - 10}</span>` : ""}</div>` : ""}
      <div class="lbl">Evidence</div><div class="small muted">${h.files && h.files.length ? h.files.map(i => esc(((FILES[i] || {}).path || "").split(/[\\/]/).pop())).join(", ") : "No timeline loaded for this host: it is known only from other hosts' evidence."} · first seen ${esc(fmtTs(h.first, "dthm"))} · last seen ${esc(fmtTs(h.last, "dthm"))} ${esc(TZ.short())}</div>
      <div style="display:flex;gap:8px;margin-top:12px;flex-wrap:wrap"><button class="btn" data-mapf="${esc(nid || "")}"${nid ? "" : " disabled"}>${ico("map")} In / out map</button><button class="btn" data-tl='${esc(JSON.stringify({host: h.name}))}'>${ico("timeline")} Timeline</button>${h.top && h.top.length ? `<button class="btn ghost" data-top="${esc(h.name)}">Top findings</button>` : ""}</div></div>`;
  }).join("") : `<div class="empty">No hosts match the current filters.</div>`;
  $$("[data-mapf]", $("#hostgrid")).forEach(b => b.onclick = () => { MAP.focus = b.dataset.mapf; MAP.fitted = false; if (inited.map) dirty.map = true; show("map"); });
  $$("[data-top]", $("#hostgrid")).forEach(b => b.onclick = () => { const h = HOSTM.get(b.dataset.top); drawer(`Most severe findings · ${esc(h.name)}`, relTable(h.top, 50)); });
  $$("[data-edge]", $("#hostgrid")).forEach(r => r.onclick = () => openEdge(EDGE.get(+r.dataset.edge)));
  if (HOSTS_FOCUS) { const c = $(`[data-hn="${CSS.escape(HOSTS_FOCUS)}"]`); HOSTS_FOCUS = null; if (c) setTimeout(() => c.scrollIntoView({behavior: "smooth", block: "center"}), 60); }
};
ENTER.hosts = () => { if (HOSTS_FOCUS && inited.hosts) RENDER.hosts(); };

/* ============================================================== accounts */
let ACCT = null;
const ACCSRV = new Map((D.accounts || []).map(a => [a.name, a]));
function accountRows() {
  if (!fActive()) return (D.accounts || []).filter(a => !FS.acctEx.has(a.name)).map((a, i) => Object.assign({i: 1e9 + i}, a));
  const m = new Map();
  for (const f of FV()) {
    const k = acctOf(f); if (!k) continue;
    let a = m.get(k);
    if (!a) { const s = ACCSRV.get(k) || {}; a = {i: m.size, name: k, first: f.t, last: f.t, ok: 0, fail: 0, admin: !!s.admin, created: !!s.created, priv: !!s.priv, sev: 0, hosts: new Map(), srcs: new Map(), meth: new Map(), sample: []}; m.set(k, a); }
    if (okTs(f.t)) { if (!okTs(a.first) || f.t < a.first) a.first = f.t; if (!okTs(a.last) || f.t > a.last) a.last = f.t; }
    if (f.o === "success") a.ok += f.cnt || 1; else if (f.o === "failure") a.fail += f.cnt || 1;
    if (f.s > a.sev) a.sev = f.s;
    if (f.h) a.hosts.set(f.h, (a.hosts.get(f.h) || 0) + 1);
    const s = f.si || f.sh; if (s) a.srcs.set(s, (a.srcs.get(s) || 0) + 1);
    if (f.me) a.meth.set(f.me, (a.meth.get(f.me) || 0) + 1);
    if (a.sample.length < 200) a.sample.push(f.i);
  }
  const srt = mp => [...mp].sort((x, y) => y[1] - x[1]);
  return [...m.values()].map(a => Object.assign(a, {hosts: srt(a.hosts), srcs: srt(a.srcs), meth: srt(a.meth)}));
}
INIT.accounts = function () {
  $("#v-accounts").innerHTML = `<div class="ph"><div><h1>Accounts</h1><div class="sub">Accounts seen in remote access, with where they logged on from and to. Names without a domain are merged into their only domain-qualified match.</div></div></div><div class="pad"><div id="acctab"></div></div>`;
  const cols = [
    {id: "name", label: "Account", w: 240, get: a => a.name, html: a => `${a.sev >= 2 ? `<span class="dot" style="background:${SEVC[a.sev]}"></span>` : ""}<b>${esc(a.name)}</b>`},
    {id: "first", label: () => "First seen (" + TZ.short() + ")", w: 160, get: a => fmtTs(a.first), sort: a => a.first, fv: a => fmtTs(a.first, "date"), fvl: "by day"},
    {id: "last", label: () => "Last seen (" + TZ.short() + ")", w: 160, get: a => fmtTs(a.last), sort: a => a.last, fv: a => fmtTs(a.last, "date"), fvl: "by day"},
    {id: "ok", label: "Successful", w: 96, get: a => a.ok, sort: a => -a.ok},
    {id: "fail", label: "Failed", w: 84, get: a => a.fail, sort: a => -a.fail, html: a => a.fail ? `<span class="fail">${num(a.fail)}</span>` : "0"},
    {id: "flags", label: "Flags", w: 190, get: a => [a.admin ? "admin" : "", a.created ? "created" : "", a.priv ? "added to privileged group" : ""].filter(Boolean).join(", ")},
    {id: "hosts", label: "Hosts", w: 260, get: a => a.hosts.map(x => x[0]).join(", "), sort: a => -a.hosts.length},
    {id: "srcs", label: "Sources", w: 240, get: a => a.srcs.map(x => x[0]).join(", "), sort: a => -a.srcs.length},
    {id: "meth", label: "Methods", w: 220, get: a => a.meth.map(x => x[0]).join(", "), html: a => a.meth.slice(0, 4).map(x => `<span class="dot" style="background:${mColor(x[0])}"></span>${esc(x[0])}`).join(" ")}
  ];
  ACCT = VTable($("#acctab"), cols, {onClick: a => openAccount(a.name, a), sort: cols[0], height: "calc(100vh - 250px)"});
  RENDER.accounts();
};
RENDER.accounts = function () { ACCT.set(accountRows()); };
function openAccount(name, a) {
  a = a || ACCSRV.get(name) || accountRows().find(x => x.name === name);
  if (!a) return;
  const pills = L => (L || []).map(x => `<span class="pill">${esc(x[0])} <span class="muted">×${num(x[1])}</span></span>`).join("") || `<span class="muted">none</span>`;
  const u = a.name.indexOf("\\") >= 0 ? a.name.split("\\").pop() : a.name;
  drawer(`${ico("user")} ${esc(a.name)}<div class="small muted" style="font-weight:400;margin-top:4px">first seen ${esc(fmtTs(a.first))} · last seen ${esc(fmtTs(a.last))} ${esc(TZ.short())}</div>`,
    kvRows([["Successful logons / actions", num(a.ok)], ["Failed attempts", num(a.fail)], ["Administrative logon (4672)", a.admin ? "yes" : "no"], ["Created during the timeline", a.created ? "yes" : "no"], ["Added to a privileged group", a.priv ? "yes" : "no"]]) +
    `<h3 class="h">Hosts</h3>${pills(a.hosts)}<h3 class="h">Sources</h3>${pills(a.srcs)}<h3 class="h">Methods</h3>${pills(a.meth)}` +
    `<h3 class="h">Representative findings</h3>${relTable(a.sample || [], 100)}<div style="margin-top:10px;display:flex;gap:14px"><a data-acct-only="${esc(a.name)}">Show only this account everywhere →</a><a data-tl='${esc(JSON.stringify({q: u}))}'>Search the timeline for “${esc(u)}” →</a></div>`);
  const o = $("[data-acct-only]", $("#dbody"));
  if (o) o.onclick = () => { FS.acctEx = new Set(ACCTS().map(x => x.v).filter(v => v !== a.name)); closeDrawer(); filterChanged(); show("timeline"); };
}

/* ============================================================== sessions */
let SEST = null;
INIT.sessions = function () {
  $("#v-sessions").innerHTML = `<div class="ph"><div><h1>Logon sessions</h1><div class="sub">Remote logons joined with what happened inside them (same host and Logon ID). Click a row for the logon and its activity.</div></div><div class="acts"><label class="chk"><input type="checkbox" id="sact" checked> Only sessions with activity</label></div></div><div class="pad"><div id="sestab"></div></div>`;
  const cols = [
    {id: "start", label: () => "Start (" + TZ.short() + ")", w: 160, get: s => fmtTs(s.start), sort: s => s.start, fv: s => fmtTs(s.start, "date"), fvl: "by day"},
    {id: "dur", label: "Duration", w: 100, get: s => okTs(s.end) ? fmtDur(s.end - s.start) : "open", sort: s => (okTs(s.end) ? s.end - s.start : 1e18)},
    {id: "h", label: "Host", w: 140, get: s => s.h},
    {id: "k", label: "Kind", w: 140, get: s => s.k},
    {id: "u", label: "Account", w: 210, get: s => ACANON.get(acctRaw(s.u, s.dm)) || acctRaw(s.u, s.dm)},
    {id: "src", label: "Source", w: 200, get: s => s.si ? (s.sh ? s.si + " (" + s.sh + ")" : s.si) : s.sh},
    {id: "admin", label: "Admin", w: 76, get: s => s.admin ? "yes" : "", html: s => s.admin ? `<span class="fail">yes</span>` : ""},
    {id: "act", label: "Activity", w: 90, get: s => s.ev.length + s.pr.length, sort: s => -(s.ev.length + s.pr.length)},
    {id: "lid", label: "Logon ID", w: 120, get: s => s.lid}
  ];
  SEST = VTable($("#sestab"), cols, {onClick: s => openFinding(s.lf), sort: cols[0], height: "calc(100vh - 250px)"});
  $("#sact").onchange = () => RENDER.sessions();
  RENDER.sessions();
};
RENDER.sessions = function () {
  const act = $("#sact").checked;
  SEST.set((D.sessions || []).filter(s => {
    if (act && s.ev.length + s.pr.length <= 1) return false;
    if (FS.from != null && !inRange(s.start)) return false;
    if (FS.hostEx.has(s.h || "")) return false;
    if (FS.acctEx.size && FS.acctEx.has(ACANON.get(acctRaw(s.u, s.dm)) || acctRaw(s.u, s.dm))) return false;
    if (FS.q && [s.h, s.u, s.dm, s.si, s.sh, s.k, s.lid].join(" ").toLowerCase().indexOf(FS.q) < 0) return false;
    return true;
  }).map(s => Object.assign({i: s.lf}, s)));
};

/* ============================================================== ATT&CK */
INIT.attack = function () {
  $("#v-attack").innerHTML = `<div class="ph"><div><h1>MITRE ATT&amp;CK</h1><div class="sub">Techniques observed, by tactic. The border colour is the highest severity; click a technique to list its findings. Counts follow the filters above.</div></div></div><div class="pad"><div class="matrix" id="matrix"></div></div>`;
  RENDER.attack();
};
RENDER.attack = function () {
  const tech = {};
  for (const f of FV()) for (const m of f.m || []) { const x = tech[m] = tech[m] || {n: 0, s: 0}; x.n++; if (f.s > x.s) x.s = f.s; }
  const tactics = (D.tactics || []).slice(), byT = {};
  for (const id in tech) { const t = (D.mitre[id] || ["", "Other"])[1] || "Other"; t.split(/\s*,\s*/).forEach(tt => { (byT[tt] = byT[tt] || []).push(id); if (tactics.indexOf(tt) < 0) tactics.push(tt); }); }
  const cols = tactics.filter(t => byT[t]);
  $("#matrix").innerHTML = cols.length ? cols.map(t => `<div class="col"><div class="th">${esc(t)}</div>` + byT[t].sort((a, b) => tech[b].s - tech[a].s || tech[b].n - tech[a].n).map(id => `<div class="te" data-tl='${esc(JSON.stringify({mitre: id}))}' style="border-left:4px solid ${SEVC[tech[id].s]}"><div class="id">${esc(id)} · ${num(tech[id].n)}</div><div style="font-weight:600;font-size:13px">${esc((D.mitre[id] || [id])[0])}</div></div>`).join("") + `</div>`).join("") : `<div class="empty">No ATT&amp;CK techniques for the current filters.</div>`;
};

/* ============================================================== sources & method */
const fileNote = f => w => (f.lost || []).includes(w) ? `<div class="small fail"><b>Evidence is missing:</b> ${esc(w)}</div>` : `<div class="small" style="color:#b45309">${esc(w)}</div>`;
INIT.sources = function () {
  const m = META;
  let h = `<div class="ph"><div><h1>Sources &amp; method</h1><div class="sub">What was analysed, how, and with which rules.</div></div></div><div class="pad">`;
  h += `<h2 class="h">Inputs</h2><div class="card" style="overflow:auto"><table class="t"><thead><tr><th>File</th><th>Format</th><th>Size</th><th>Events</th><th>Candidates</th><th>Findings</th><th>Errors</th><th>Host</th><th>Time span (${esc(TZ.short())})</th><th>Parse time</th></tr></thead><tbody>` +
    FILES.map(f => `<tr><td class="mono small" style="overflow-wrap:anywhere;min-width:260px">${esc(f.path)}${f.first_error && !(f.lost || []).some(x => x.includes(f.first_error)) ? `<div class="small fail">first error: ${esc(f.first_error)}</div>` : ""}${(ws => ws.slice(0, 8).map(fileNote(f)).join("") + (ws.length > 8 ? `<details class="small"><summary>${num(ws.length - 8)} more remarks</summary>${ws.slice(8).map(fileNote(f)).join("")}</details>` : ""))(f.warnings || [])}</td><td style="min-width:120px">${esc(f.format)}</td><td class="nowrap">${human(f.size)}</td><td>${num(f.rows)}</td><td>${num(f.cand)}</td><td>${num(f.findings)}</td><td>${num(f.errors)}</td><td style="min-width:150px"><b>${esc(f.host)}</b><div class="tiny muted">${esc(f.host_source)}</div></td><td class="small nowrap">${esc(fmtTs(f.min))}<br>${esc(fmtTs(f.max))}</td><td>${(f.sec || 0).toFixed(1)} s</td></tr>`).join("") + `</tbody></table></div>`;
  const hunts = FILES.filter(f => f.arts && f.arts.length);
  if (hunts.length) h += `<h2 class="h">Artifacts searched for</h2><p class="small muted">Disk images and collected folders are read directly, without plaso and without mounting them; the evidence is only ever opened for reading. Every kind of artifact that was looked for is listed, also when nothing was found: an artifact that should be there and is not (cleared logs, an empty prefetch folder) is itself worth a look.</p>` +
    hunts.map((f, i) => `<details class="card" style="margin-bottom:8px"${i < 3 ? " open" : ""}><summary class="p"><b>${esc(f.host)}</b> · <span class="mono small">${esc(f.path)}</span> · ${num(f.arts.reduce((a, x) => a + x[1], 0))} files · ${num(f.arts.reduce((a, x) => a + x[3], 0))} records${f.arts.some(x => x[4]) ? ` · <span class="fail">${num(f.arts.reduce((a, x) => a + x[4], 0))} unreadable</span>` : ""}</summary>` +
      ((f.facts || []).length ? `<div style="padding:0 14px 10px">` + kvRows(f.facts) + `</div>` : "") +
      `<div style="overflow:auto"><table class="t small"><thead><tr><th>Artifact</th><th>Files</th><th>Size</th><th>Records</th><th>Unreadable</th><th>Earliest (${esc(TZ.short())})</th><th>Latest</th><th>Remarks</th></tr></thead><tbody>` +
      f.arts.map(x => `<tr${x[1] ? "" : ' class="muted"'}><td>${esc(x[0])}</td><td>${x[1] ? num(x[1]) : "none"}</td><td class="nowrap">${x[1] ? human(x[2]) : ""}</td><td>${x[1] ? num(x[3]) : ""}</td><td>${x[4] ? `<span class="fail">${num(x[4])}</span>` : ""}</td><td class="nowrap">${x[5] ? esc(fmtTs(x[5])) : ""}</td><td class="nowrap">${x[6] ? esc(fmtTs(x[6])) : ""}</td><td>${(x[7] || []).map(n => `<div class="tiny">${esc(n)}</div>`).join("")}</td></tr>`).join("") + `</tbody></table></div></details>`).join("");
  const nat = FILES.filter(f => f.logs && f.logs.length);
  if (nat.length) h += `<h2 class="h">Event logs read natively</h2><p class="small muted">.evtx files are read directly, chunk by chunk, without plaso. Records in unused space of a log (left by clearing or overwriting) are recovered and marked as such in their evidence. Logs with no records are listed for completeness.</p>` +
    nat.map(f => `<details class="card" style="margin-bottom:8px"><summary class="p"><b>${esc(f.host)}</b> · <span class="mono small">${esc(f.path)}</span> · ${num(f.logs.length)} logs · ${num(f.logs.reduce((a, l) => a + l[2], 0))} records${f.logs.some(l => l[4] || l[5]) ? ` · <span class="fail">${num(f.logs.filter(l => l[4] || l[5]).length)} damaged</span>` : ""}</summary><div style="overflow:auto"><table class="t small"><thead><tr><th>Log</th><th>Size</th><th>Records</th><th>Recovered</th><th>Damaged records</th><th>Damaged chunks</th><th>First record (${esc(TZ.short())})</th><th>Last record</th></tr></thead><tbody>` +
      f.logs.slice().sort((a, b) => b[2] - a[2] || a[0].localeCompare(b[0])).map(l => `<tr${l[2] ? "" : ' class="muted"'}><td class="mono">${esc(l[0])}</td><td class="nowrap">${human(l[1])}</td><td>${num(l[2])}</td><td>${l[3] ? num(l[3]) : ""}</td><td>${l[4] ? `<span class="fail">${num(l[4])}</span>` : ""}</td><td>${l[5] ? `<span class="fail">${num(l[5])}</span>` : ""}</td><td class="nowrap">${l[6] ? esc(fmtTs(l[6])) : ""}</td><td class="nowrap">${l[7] ? esc(fmtTs(l[7])) : ""}</td></tr>`).join("") + `</tbody></table></div></details>`).join("");
  h += `<h2 class="h">Time zones</h2><div class="card p small" style="line-height:1.65"><p style="margin-top:0">plaso keeps every timestamp in UTC. json_line output carries it as microseconds since 1970 (UTC), the dynamic CSV <span class="mono">datetime</span> column carries an ISO time with its offset, and l2tcsv writes date and time in the zone named in its <span class="mono">timezone</span> column (UTC unless psort was run with <span class="mono">--output_time_zone</span>). Event logs read natively carry the record's creation time as a Windows FILETIME (UTC), rounded to the microsecond as plaso does. LateralTrace converts everything to UTC when reading. This report then shows the times in the zone you pick at the bottom left (now <b>${esc(TZ.label())}</b>); the evidence itself is not changed. Exports use the same zone and name it in the column header.</p>${(D.tz || []).length ? `<p style="margin-bottom:6px">Each host's own configured time zone, from its registry (<span class="mono">Control\\TimeZoneInformation</span>). Windows records event times in UTC whatever this setting is, so hosts in different zones line up on one time line; the setting matters for times written in local time, such as application text logs, and for what the users of that host saw on screen.</p><table class="t" style="max-width:760px"><thead><tr><th>Host</th><th>Windows time zone</th><th>Standard offset</th><th>Read from</th></tr></thead><tbody>${D.tz.map(z => `<tr><td><b>${esc(z[0])}</b></td><td>${esc(z[1])}</td><td class="mono nowrap">${esc(z[2])}</td><td class="muted">${esc(z[3])}</td></tr>`).join("")}</tbody></table>` : ""}</div>`;
  if ((D.warnings || []).length) h += `<h2 class="h">Warnings</h2>` + D.warnings.map(w => `<div class="warn small">${esc(tsTok(w))}</div>`).join("");
  if ((D.caps || []).length) h += `<h2 class="h">Detail caps applied</h2><p class="small muted">To keep the report responsive, low and informational findings of very noisy rules were capped deterministically (the earliest are kept). Findings of medium or higher severity, and any finding referenced by another finding, session or chain, are always kept; every finding still counts in sessions, edges and summaries.</p><div class="card" style="overflow:auto"><table class="t small"><thead><tr><th>Rule</th><th>Embedded</th><th>Total</th></tr></thead><tbody>` + D.caps.map(c => `<tr><td class="mono">${esc(c[0])}</td><td>${num(c[1])}</td><td>${num(c[2])}</td></tr>`).join("") + `</tbody></table></div>`;
  if ((D.res || []).length) h += `<h2 class="h">IP → host name resolution</h2><p class="small muted">Built only from the evidence (events that carry both an IP address and a workstation or host name). An IP is merged into a host only when a single name was observed for it.</p><div class="card" style="overflow:auto"><table class="t small"><thead><tr><th>IP</th><th>Names observed</th><th>Evidence</th></tr></thead><tbody>` + D.res.map(r => `<tr><td class="mono">${esc(r.ip)}</td><td>${r.names.map(n => `${esc(n[0])} <span class="muted">×${n[1]}</span>`).join(", ")}${r.names.length > 1 ? ` <span class="fail">(ambiguous – not merged)</span>` : ""}</td><td>${(r.refs || []).slice(0, 5).map(i => refLink(i)).join(" ")}</td></tr>`).join("") + `</tbody></table></div>`;
  h += `<h2 class="h">Method</h2><div class="card p small" style="line-height:1.65">
    <p style="margin-top:0">LateralTrace streams every event of every input (timeline rows, event-log records and artifact entries) through a keyword pre-filter and a rule engine built from public DFIR knowledge (Windows Security, System, TerminalServices, SMB, WinRM, PowerShell, TaskScheduler, WMI, Sysmon and OpenSSH event logs; Linux authentication logs, utmp/wtmp and shell history; registry, prefetch, Amcache, BAM, ShimCache, jump lists, LNK files, the RDP bitmap cache, remote-access-tool logs and file-system paths).</p>
    <p>Correlation is deterministic: findings are ordered by time, file and row before ids are assigned; logon sessions are joined on (host, Logon ID); IP addresses are attributed to host names only from evidence; brute force (≥ 10 failures with gaps ≤ 5 min) and spraying (≥ 5 accounts) are counted explicitly; pivot chains only follow edges forward in time. Every statement in the narrative links to the finding it is derived from, and every finding to where it was found (${srcWhere()}) and its original fields.</p>
    <p style="margin-bottom:0">The evidence only shows what was logged and retained: the absence of a finding is not proof that nothing happened. Non-event-log artefacts are attributed to the host of the timeline file.</p></div>`;
  const hits = {}; F.forEach(f => hits[f.r] = (hits[f.r] || 0) + 1);
  h += `<h2 class="h">Detection rules (${(D.rules || []).length})</h2><div class="card" style="overflow:auto"><table class="t small"><thead><tr><th>Rule</th><th>Title</th><th>Logic</th><th>References</th><th>Hits</th></tr></thead><tbody>` +
    (D.rules || []).map(r => `<tr${hits[r.id] ? ` class="click" data-tl='${esc(JSON.stringify({rule: r.id}))}'` : ""}><td class="mono">${esc(r.id)}</td><td>${esc(r.title)}</td><td>${esc(r.logic)}</td><td class="muted">${esc(r.refs)}</td><td>${hits[r.id] ? num(hits[r.id]) : ""}</td></tr>`).join("") + `</tbody></table></div>`;
  h += `<h2 class="h">Run</h2><div class="card p">` + kvRows([["Tool", (m.tool || "") + " " + (m.version || "")], ["Generated", fmtTs(m.generated, "full")], ["Command", m.command], ["Events analysed", num(m.rows)], ["Machine-account logons skipped as noise", num(m.machine_logons)], ["Analysis time", (m.elapsed || 0).toFixed(2) + " s"]]) + `</div></div>`;
  $("#v-sources").innerHTML = h;
};
