"use strict";
const D = window.__LTD;
/* ============================================================== basics */
const $ = (s, el) => (el || document).querySelector(s);
const $$ = (s, el) => Array.from((el || document).querySelectorAll(s));
const SEVN = ["info", "low", "medium", "high", "critical"];
const SEVC = ["#94a3b8", "#3b82f6", "#f59e0b", "#f97316", "#ef4444"];
const LT = {2: "Interactive", 3: "Network", 4: "Batch", 5: "Service", 7: "Unlock / RDP reconnect", 8: "Network cleartext", 9: "NewCredentials (runas /netonly)", 10: "RemoteInteractive (RDP)", 11: "Cached interactive", 12: "Cached remote interactive", 13: "Cached unlock"};
const DIRN = {in: "inbound", out: "outbound", local: "local"};
const esc = s => String(s == null ? "" : s).replace(/[&<>"']/g, c => ({"&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;"}[c]));
const ico = (n, cls) => `<svg class="i${cls ? " " + cls : ""}"><use href="#i-${n}"/></svg>`;
const num = n => (n || 0).toLocaleString("en-US");
const human = n => { const u = ["B", "KB", "MB", "GB", "TB"]; let i = 0; n = n || 0; while (n >= 1024 && i < 4) { n /= 1024; i++; } return (i ? n.toFixed(1) : n) + " " + u[i]; };
const plural = (n, w, p) => num(n) + " " + (n === 1 ? w : (p || w + "s"));
const META = D.meta || {};
const PL_MIN = 788918400000000, PL_MAX = (META.generated || Date.now() * 1000) + 366 * 864e8;
const hasTs = t => typeof t === "number" && t !== 0 && t > -1e16 && t < 1e17;
const okTs = t => typeof t === "number" && t >= PL_MIN && t <= PL_MAX;
function fmtDur(us) {
  if (!(us >= 0)) return "";
  let s = Math.round(us / 1e6);
  if (s < 60) return s + " s";
  let m = Math.floor(s / 60); s %= 60;
  if (m < 60) return m + " min" + (s ? " " + s + " s" : "");
  let h = Math.floor(m / 60); m %= 60;
  if (h < 48) return h + " h" + (m ? " " + m + " min" : "");
  const d = Math.floor(h / 24); h %= 24;
  return d + " d" + (h ? " " + h + " h" : "");
}
/* a long span in words for headlines: "2 h 12 min", "12 days", "5 months", "about 10 years" */
function spanText(us) {
  const d = us / 864e8;
  if (!(d >= 0)) return "";
  if (d < 2) return fmtDur(us);
  if (d < 60) return Math.round(d) + " days";
  if (d < 730) return Math.round(d / 30.44) + " months";
  return "about " + Math.round(d / 365.25) + " years";
}
const BUS = (function () { const L = {}; return {on(e, f) { (L[e] = L[e] || []).push(f); }, emit(e, a) { (L[e] || []).forEach(f => f(a)); }}; })();
function debounce(fn, ms) { let t; return function () { const a = arguments; clearTimeout(t); t = setTimeout(() => fn.apply(null, a), ms); }; }
function toast(msg, ms) { const t = $("#toast"); t.textContent = msg; t.style.display = "block"; clearTimeout(t._h); t._h = setTimeout(() => t.style.display = "none", ms || 2600); }
function download(name, data, type) {
  const blob = data instanceof Blob ? data : new Blob([data], {type: type || "text/plain"});
  const a = document.createElement("a");
  a.href = URL.createObjectURL(blob); a.download = name;
  document.body.appendChild(a); a.click();
  setTimeout(() => { URL.revokeObjectURL(a.href); a.remove(); }, 1500);
}
const csvCell = v => { v = v == null ? "" : String(v); return /[",\n\r]/.test(v) ? '"' + v.replace(/"/g, '""') + '"' : v; };
const fileSafe = s => String(s || "").replace(/[^A-Za-z0-9._-]+/g, "_").replace(/^_+|_+$/g, "").slice(0, 60) || "case";
const CASE = META.case || "";

/* ============================================================== time zones */
const LOCALZ = (function () { try { return Intl.DateTimeFormat().resolvedOptions().timeZone || "UTC"; } catch (e) { return "UTC"; } })();
const ZONES = [["UTC", "UTC"], ["local", "This computer (" + LOCALZ + ")"], ["Asia/Kolkata", "India · IST (UTC+05:30)"], ["Europe/London", "London (GMT / BST)"], ["Europe/Berlin", "Central Europe (CET / CEST)"], ["Europe/Moscow", "Moscow (MSK)"], ["Asia/Dubai", "Gulf (GST, UTC+04:00)"], ["Asia/Singapore", "Singapore (SGT)"], ["Asia/Shanghai", "China (CST)"], ["Asia/Tokyo", "Japan (JST)"], ["Australia/Sydney", "Sydney (AEST / AEDT)"], ["America/New_York", "US Eastern (ET)"], ["America/Chicago", "US Central (CT)"], ["America/Denver", "US Mountain (MT)"], ["America/Los_Angeles", "US Pacific (PT)"], ["America/Sao_Paulo", "Brasília (BRT)"], ["other", "Other IANA time zone…"]];
const TZ = (function () {
  let zone = "UTC", sel = "UTC", dtf = null, nm = null;
  const offC = new Map(), abC = new Map();
  function set(z) {
    let real = z === "local" ? LOCALZ : z;
    try { new Intl.DateTimeFormat("en-US", {timeZone: real}); } catch (e) { real = "UTC"; z = "UTC"; }
    sel = z; zone = real; offC.clear(); abC.clear();
    dtf = new Intl.DateTimeFormat("en-US", {timeZone: zone, hourCycle: "h23", year: "numeric", month: "2-digit", day: "2-digit", hour: "2-digit", minute: "2-digit", second: "2-digit"});
    nm = new Intl.DateTimeFormat("en-US", {timeZone: zone, timeZoneName: "short"});
  }
  /* offset (ms) of the zone at UTC instant ms; cached per 15 minutes */
  function off(ms) {
    if (zone === "UTC") return 0;
    const k = Math.floor(ms / 9e5);
    let v = offC.get(k);
    if (v === undefined) {
      const b = k * 9e5, p = dtf.formatToParts(new Date(b)), g = t => +((p.find(x => x.type === t) || {}).value || 0);
      let h = g("hour"); if (h === 24) h = 0;
      v = Date.UTC(g("year"), g("month") - 1, g("day"), h, g("minute"), g("second")) - b;
      offC.set(k, v);
    }
    return v;
  }
  function offStr(ms) { const o = off(ms) / 6e4, s = o < 0 ? "-" : "+", a = Math.abs(o); return "UTC" + s + String(Math.floor(a / 60)).padStart(2, "0") + ":" + String(a % 60).padStart(2, "0"); }
  function abbr(ms) {
    if (zone === "UTC") return "UTC";
    if (zone === "Asia/Kolkata") return "IST";
    const k = Math.floor(ms / 36e5);
    let v = abC.get(k);
    if (v === undefined) { const p = nm.formatToParts(new Date(k * 36e5)).find(x => x.type === "timeZoneName"); v = p ? p.value : offStr(ms); if (/^GMT[+-]/.test(v)) v = offStr(ms); abC.set(k, v); abC.size > 5000 && abC.clear(); }
    return v;
  }
  set("UTC");
  return {
    set, off, abbr, offStr,
    zone: () => zone, sel: () => sel,
    wall: us => { const ms = Math.floor(us / 1000); return ms + off(ms); },
    /* wall-clock ms (as if UTC) in this zone -> UTC microseconds */
    fromWall: w => { let g = w - off(w); g = w - off(g); return g * 1000; },
    short: () => zone === "UTC" ? "UTC" : abbr(Date.now()),
    label: () => zone === "UTC" ? "UTC" : (zone === "Asia/Kolkata" ? "IST (UTC+05:30)" : zone + " (" + offStr(Date.now()) + ")")
  };
})();
const MON = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
const WDAY = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
/* fmtTs(t, mode): dt (default) "YYYY-MM-DD HH:MM:SS", full (+µs and zone), date, time, hm, dthm, long ("Sat, 14 Mar 2026"), dm ("14 Mar") */
function fmtTs(t, mode) {
  if (!hasTs(t)) return "";
  const ms = Math.floor(t / 1000), d = new Date(ms + TZ.off(ms));
  if (isNaN(d.getTime())) return "";
  const s = d.toISOString(), o = s.length - 24, date = s.slice(0, 10 + o), time = s.slice(11 + o, 19 + o);
  switch (mode) {
    case "full": return date + " " + time + "." + String(((t % 1e6) + 1e6) % 1e6).padStart(6, "0") + " " + TZ.abbr(ms);
    case "date": return date;
    case "time": return time;
    case "hm": return time.slice(0, 5);
    case "dthm": return date + " " + time.slice(0, 5);
    case "long": return WDAY[d.getUTCDay()] + ", " + d.getUTCDate() + " " + MON[d.getUTCMonth()] + " " + d.getUTCFullYear();
    case "dm": return d.getUTCDate() + " " + MON[d.getUTCMonth()];
    case "dmy": return d.getUTCDate() + " " + MON[d.getUTCMonth()] + " " + d.getUTCFullYear();
    default: return date + " " + time;
  }
}
const dayKey = t => Math.floor(TZ.wall(t) / 864e5);
const tsTok = s => String(s).replace(/\u0001(-?\d+)\u0001/g, (m, v) => fmtTs(+v));

/* ============================================================== data */
const F = D.f || [];
const byId = new Map(F.map(f => [f.i, f]));
const CAT = {}; (D.cats || []).forEach(c => CAT[c.code] = c.name);
const RULE = {}; (D.rules || []).forEach(r => RULE[r.id] = r);
const FILES = D.files || [];
const SES = new Map((D.sessions || []).map(s => [s.id, s]));
const NODE = new Map((D.nodes || []).map(n => [n.id, n]));
const EDGES = D.edges || [];
const EDGE = new Map(EDGES.map(e => [e.id, e]));
const HOSTS = D.hosts || [];
const HOSTM = new Map(HOSTS.map(h => [h.name, h]));
const nodeLabel = id => { const n = NODE.get(id); return n ? n.label : String(id).replace(/^[a-z]+:/, ""); };
const srcOf = f => f.si ? (f.sh ? f.si + " (" + f.sh + ")" : f.si) : (f.sh || "");
const dstOf = f => { const a = f.di || "", b = f.dh || ""; return a && b ? a + " (" + b + ")" : (a || b); };
const targetOf = f => f.d === "out" ? (dstOf(f) || f.tg || "") : (f.h || "");
const userOf = f => f.u ? (f.dm && f.u.indexOf("\\") < 0 && f.u.indexOf("@") < 0 ? f.dm + "\\" + f.u : f.u) : "";
const sevBadge = s => `<span class="sev sev${s}">${SEVN[s] || s}</span>`;
function hay(f) {
  if (f._h) return f._h;
  let s = [f.n, f.h, f.si, f.sh, f.di, f.dh, f.u, f.dm, f.p, f.cl, f.x, f.tg, f.st, f.au, f.pv, f.e, f.r, f.c, CAT[f.c], f.me, (f.m || []).join(" "), (f.tags || []).join(" "), (f.why || []).join(" "), f.lid].join("\u0001");
  if (f.ev && f.ev.raw) for (const kv of f.ev.raw) s += "\u0001" + kv[1];
  return (f._h = s.toLowerCase());
}
/* ---------- raw event fields
   Packed per block of findings (key \x02 value, joined by \x01, each finding ended by \x00) and
   unpacked on demand: when a finding is opened or exported, or when a search reaches them. */
const RAWM = window.__LTR || [];            // [[unpacked bytes, index of the block's first finding], …]
const RAWT = RAWM.reduce((s, x) => s + x[0], 0);
const RAWC = new Map();                      // block -> {t: text, o: offsets of each finding}, most recent last
const RAWL = new Map();                      // block -> lower-case text (kept when all of it fits)
function rawBlock(c) {
  let b = RAWC.get(c);
  if (b) { RAWC.delete(c); RAWC.set(c, b); return b; }
  b = {t: LTZ.text("ltr" + c, RAWM[c][0]), o: null};
  RAWC.set(c, b);
  if (RAWC.size > 6) RAWC.delete(RAWC.keys().next().value);
  return b;
}
function rawBlockOf(g) { let lo = 0, hi = RAWM.length - 1; while (lo < hi) { const m = (lo + hi + 1) >> 1; if (RAWM[m][1] <= g) lo = m; else hi = m - 1; } return lo; }
/* the raw event fields of a finding: [[name, value], …] */
function rawOf(f) {
  const ev = f && f.ev;
  if (!ev) return [];
  if (ev.raw) return ev.raw;
  if (ev.rp == null || !RAWM.length) return [];
  try {
    const c = rawBlockOf(ev.rp), b = rawBlock(c);
    if (!b.o) { const o = [0], t = b.t; for (let i = t.indexOf("\0"); i >= 0; i = t.indexOf("\0", i + 1)) o.push(i + 1); b.o = o; }
    const k = ev.rp - RAWM[c][1], s = b.o[k], e = b.o[k + 1] - 1;
    if (s == null || !(e > s)) return [];
    return b.t.slice(s, e).split("\u0001").map(x => { const i = x.indexOf("\u0002"); return i < 0 ? [x, ""] : [x.slice(0, i), x.slice(i + 1)]; });
  } catch (e) { console.error(e); return [["(raw fields)", "could not be unpacked: " + e.message]]; }
}
function rawLower(c) {
  let s = RAWL.get(c);
  if (s == null) { s = rawBlock(c).t.toLowerCase(); if (RAWT <= 160e6) RAWL.set(c, s); }
  return s;
}
/* findings of block c whose raw field values contain q -> hits (positions in F) */
function rawScan(c, q, hits) {
  const s = rawLower(c), base = RAWM[c][1];
  let rec = 0, end = s.indexOf("\0"), p = s.indexOf(q);
  while (p >= 0) {
    while (end >= 0 && end < p) { rec++; end = s.indexOf("\0", end + 1); }
    let i = p - 1;
    while (i >= 0 && s.charCodeAt(i) > 2) i--;
    if (i >= 0 && s.charCodeAt(i) === 2) { hits.add(base + rec); if (end < 0) break; p = s.indexOf(q, end + 1); }
    else p = s.indexOf(q, p + 1);
  }
}
/* search of the raw fields: small reports at once, large ones in the background (the views
   update when it completes) */
const RQ = {q: "", hits: null, done: true};
let RQJOB = 0;
const rawHit = f => RQ.hits !== null && RQ.q === FS.q && !!f.ev && RQ.hits.has(f.ev.rp);
function rawSearch(q) {
  if (q === RQ.q || !RAWM.length) return;
  const job = ++RQJOB, prev = RQ.done && RQ.q && RQ.hits && q.indexOf(RQ.q) >= 0 ? RQ.hits : null;
  RQ.q = q; RQ.hits = q ? new Set() : null; RQ.done = !q;
  rawProgress(-1);
  if (!q) return;
  let todo;
  if (prev) { const cs = new Set(); for (const g of prev) cs.add(rawBlockOf(g)); todo = [...cs].sort((a, b) => a - b); }
  else todo = RAWM.map((_, i) => i);
  const cost = todo.reduce((s, c) => s + (RAWL.has(c) ? RAWM[c][0] / 20 : RAWM[c][0]), 0);
  if (cost <= 24e6) { for (const c of todo) rawScan(c, q, RQ.hits); RQ.done = true; return; }
  let k = 0;
  const tick = () => {
    if (job !== RQJOB) return;
    const t0 = performance.now();
    try { while (k < todo.length && performance.now() - t0 < 80) rawScan(todo[k++], q, RQ.hits); }
    catch (e) { console.error(e); k = todo.length; }
    if (k < todo.length) { rawProgress(k / todo.length); setTimeout(tick, 0); return; }
    RQ.done = true; rawProgress(-1); FVER++; updateFbar(); BUS.emit("filter");
  };
  rawProgress(0);
  setTimeout(tick, 30);
}
function rawProgress(x) {
  const el = $("#fb-qs");
  if (el) { el.style.display = x < 0 ? "none" : ""; el.textContent = x < 0 ? "" : `searching raw event fields… ${Math.round(x * 100)}%`; }
}
/* account identity, mirroring the analyzer: DOMAIN (first label, upper case) \ user (lower case); a bare
   user name that matches exactly one DOMAIN\user is that account */
function acctRaw(u, d) {
  u = (u || "").trim(); d = (d || "").trim();
  if (!u || u === "-") return "";
  const i = u.lastIndexOf("\\");
  if (i >= 0) { d = u.slice(0, i).replace(/\\+$/, ""); u = u.slice(i + 1); }
  else if (u.indexOf("@") > 0) { const j = u.indexOf("@"); if (!d) d = u.slice(j + 1); u = u.slice(0, j); }
  d = d.split(".")[0].toUpperCase();
  return (d && d !== "-" ? d + "\\" : "") + u.toLowerCase();
}
const ACANON = (function () {
  const q = new Map();
  for (const f of F) { const k = acctRaw(f.u, f.dm), p = k.indexOf("\\"); if (p >= 0) { const b = k.slice(p + 1); (q.get(b) || q.set(b, new Set()).get(b)).add(k); } }
  const m = new Map(); q.forEach((v, b) => { if (v.size === 1) m.set(b, v.values().next().value); });
  return m;
})();
function acctOf(f) { if (f._a === undefined) { const k = acctRaw(f.u, f.dm); f._a = ACANON.get(k) || k; } return f._a; }
/* hosts known to be Linux (from the parsers that produced their evidence) */
const LINUX = new Set();
for (const f of F) if (f.h && f.ev && /syslog|utmp|wtmp|bash|selinux|dpkg|apt_history|journal|linux/i.test(f.ev.par || "")) LINUX.add(f.h);

/* ============================================================== method + node visuals */
const MCOL = {"RDP": "#e11d48", "SMB": "#2563eb", "PsExec": "#ea580c", "WinRM": "#9333ea", "WMI": "#ca8a04", "SSH": "#059669", "Network logon": "#64748b", "Explicit credentials": "#db2777", "Scheduled task": "#d97706", "Service (SCM)": "#0891b2", "Kerberos TGS": "#475569", "NTLM": "#78716c", "TeamViewer": "#0284c7", "AnyDesk": "#dc2626", "UltraViewer": "#0369a1", "RustDesk": "#b45309", "ScreenConnect": "#7c3aed", "VPN": "#65a30d", "DCOM": "#c2410c", "Remote registry": "#4d7c0f", "Interactive": "#94a3b8", "MSSQL": "#a16207", "Impacket": "#be123c", "VNC": "#0d9488", "Telnet": "#737373", "RPC": "#57534e"};
const XCOL = ["#0ea5e9", "#d946ef", "#14b8a6", "#f43f5e", "#84cc16", "#6366f1", "#f59e0b", "#06b6d4"];
function mColor(m) { if (!MCOL[m]) MCOL[m] = XCOL[Object.keys(MCOL).length % XCOL.length]; return MCOL[m]; }
const MICON = {"RDP": "host", "SSH": "term", "SMB": "db", "PsExec": "term", "WinRM": "term", "WMI": "grid", "Network logon": "key", "Explicit credentials": "key", "Scheduled task": "clock", "Service (SCM)": "server", "Kerberos TGS": "key", "NTLM": "key", "TeamViewer": "link", "AnyDesk": "link", "UltraViewer": "link", "RustDesk": "link", "ScreenConnect": "link", "VPN": "shield", "DCOM": "grid", "Remote registry": "db", "Impacket": "term"};
const GENERIC = new Set(["Network logon", "Explicit credentials", "Service (SCM)", "Kerberos TGS", "NTLM"]);
const RE_SRV = /(^|[-_.])(dc|ad|srv|sv|fs|file|sql|db|app|web|exch|mail|sp|jump|jmp|bastion|vcenter|esx|backup|bkp|ca|adfs|print)\d*([-_.]|$)|server|^dc\d|^fs\d|^sql|^app|^srv|^jump/i;
const RE_WS = /(^|[-_.])(ws|wks|wk|desktop|laptop|lt|nb|pc|client|win1\d)\d*([-_.]|$)|^desktop-|^laptop-|^ws\d|^wks/i;
function nodeInfo(id) {
  const n = NODE.get(id) || {id, label: nodeLabel(id), kind: id.split(":")[0]};
  const label = n.label || nodeLabel(id);
  const h = HOSTM.get(label);
  let kind = "host";
  if (n.kind === "ip") kind = n.ext ? "internet" : "ip";
  else if (n.kind === "remote-id") kind = "remote";
  else {
    const roles = (n.roles || []).concat(h ? h.roles || [] : []).join(" ");
    if (/domain controller/i.test(roles) || /(^|[-_])dc\d*($|[-_.])/i.test(label)) kind = "dc";
    else if (LINUX.has(label)) kind = "linux";
    else if (RE_WS.test(label)) kind = "ws";
    else if (RE_SRV.test(label)) kind = "server";
    else kind = "ws";
  }
  const aliases = (n.aliases || []).concat(h ? h.aliases || [] : []);
  const ip = n.kind === "ip" ? label : (aliases.find(a => /^\d+\.\d+\.\d+\.\d+$/.test(a)) || aliases.find(a => a.indexOf(":") > 0) || "");
  const nick = n.kind === "ip" ? (aliases.find(a => !/^[\d.:]+$/.test(a)) || "") : "";
  return {id, label, kind, ext: !!n.ext, ip, nick, timeline: !!(h && h.files && h.files.length), sev: n.sev || 0, first: n.first, last: n.last, roles: n.roles || []};
}
const KINDNAME = {internet: "Internet", ip: "Internal IP", dc: "Domain controller", server: "Server", ws: "Workstation", linux: "Linux host", remote: "Remote-tool ID", host: "Host"};

/* ============================================================== global filters */
const FS = {from: null, to: null, acctEx: new Set(), hostEx: new Set(), sev: 0, q: ""};
let FVER = 1, FVC = null, FVV = 0;
const fActive = () => FS.from != null || FS.acctEx.size > 0 || FS.hostEx.size > 0 || FS.sev > 0 || !!FS.q;
function passes(f, skip) {
  if (FS.sev && f.s < FS.sev) return false;
  if (FS.from != null && skip !== "date") { if (!okTs(f.t) || f.t < FS.from || f.t > FS.to) return false; }
  if (FS.hostEx.size && skip !== "host" && FS.hostEx.has(f.h || "")) return false;
  if (FS.acctEx.size && skip !== "acct" && FS.acctEx.has(acctOf(f))) return false;
  if (FS.q && hay(f).indexOf(FS.q) < 0 && !rawHit(f)) return false;
  return true;
}
function FV() { if (FVV !== FVER) { FVC = fActive() ? F.filter(f => passes(f)) : F; FVV = FVER; } return FVC; }
function filterChanged() { rawSearch(FS.q); FVER++; updateFbar(); BUS.emit("filter"); }
const inRange = t => FS.from == null || (okTs(t) && t >= FS.from && t <= FS.to);
/* edges/sessions obey date, host and account filters through their own fields */
function edgeAccounts(e) { return (e.users || []).map(u => ACANON.get(acctRaw(u[0])) || acctRaw(u[0])); }

/* ---------- popovers */
let POP = null;
function closePop() { if (POP) { const p = POP; POP = null; p.el.remove(); p.onClose && p.onClose(); } }
function openPop(anchor, html, opts) {
  closePop();
  const el = document.createElement("div");
  el.className = "pop"; el.innerHTML = html;
  if (opts && opts.width) el.style.width = opts.width + "px";
  document.body.appendChild(el);
  el.place = () => {
    const r = anchor.getBoundingClientRect(), w = el.offsetWidth, h = el.offsetHeight;
    let x = r.left, y = r.bottom + 6;
    if (x + w > innerWidth - 10) x = Math.max(10, innerWidth - w - 10);
    if (y + h > innerHeight - 10) y = r.top - h - 6 >= 10 ? r.top - h - 6 : Math.max(10, innerHeight - h - 10);
    el.style.left = x + "px"; el.style.top = y + "px";
  };
  el.place();
  requestAnimationFrame(() => el.place());
  POP = {el, anchor, onClose: opts && opts.onClose};
  return el;
}
document.addEventListener("mousedown", e => { if (POP && !POP.el.contains(e.target) && !POP.anchor.contains(e.target)) closePop(); }, true);
document.addEventListener("keydown", e => { if (e.key === "Escape") { if (POP) closePop(); else closeDrawer(); } });

/* ---------- value checklist (accounts, hosts, column values) */
function checklist(el, items, included, opt) {
  opt = opt || {};
  const inc = new Set(included ? included : items.map(i => i.v));
  el.innerHTML = `<input type="search" class="cl-q" placeholder="${esc(opt.ph || "Search the values")}" style="width:100%">
    <div class="small" style="display:flex;gap:10px;margin-top:8px;align-items:center"><span class="muted cl-n"></span><a class="cl-all" style="margin-left:auto">Select all</a><a class="cl-none">Clear all</a></div>
    <div class="vlist cl-list"></div>`;
  const list = $(".cl-list", el), qi = $(".cl-q", el);
  let vis = items;
  function render() {
    const q = qi.value.trim().toLowerCase();
    vis = q ? items.filter(i => String(i.label).toLowerCase().indexOf(q) >= 0) : items;
    const shown = vis.slice(0, 1500);
    list.innerHTML = shown.map((it, k) => `<label><input type="checkbox" data-k="${k}"${inc.has(it.v) ? " checked" : ""}><span class="tx" title="${esc(it.label)}">${esc(it.label === "" ? "(empty)" : it.label)}</span>${opt.only ? `<a class="only" data-o="${k}">only</a>` : ""}<span class="n">${it.n != null ? num(it.n) : ""}</span></label>`).join("") +
      (vis.length > shown.length ? `<div class="small muted" style="padding:6px 10px">${num(vis.length - shown.length)} more — refine the search</div>` : "") +
      (!vis.length ? `<div class="small muted" style="padding:10px">No values</div>` : "");
    $(".cl-n", el).textContent = `${num([...inc].length)} of ${num(items.length)} selected`;
  }
  list.addEventListener("change", e => { const c = e.target.closest("[data-k]"); if (!c) return; const it = vis[+c.dataset.k]; c.checked ? inc.add(it.v) : inc.delete(it.v); $(".cl-n", el).textContent = `${num(inc.size)} of ${num(items.length)} selected`; });
  list.addEventListener("click", e => { const o = e.target.closest("[data-o]"); if (!o) return; e.preventDefault(); inc.clear(); inc.add(vis[+o.dataset.o].v); render(); });
  $(".cl-all", el).onclick = () => { vis.forEach(i => inc.add(i.v)); render(); };
  $(".cl-none", el).onclick = () => { vis.forEach(i => inc.delete(i.v)); render(); };
  qi.addEventListener("input", debounce(render, 120));
  render();
  return {inc, all: () => items.every(i => inc.has(i.v)), excluded: () => new Set(items.filter(i => !inc.has(i.v)).map(i => i.v))};
}

/* ---------- filter bar */
function buildFbar() {
  const fb = $("#fbar");
  fb.innerHTML = `<button class="btn fbtn" id="fb-date">${ico("cal")}<span>All dates</span></button>
    <button class="btn fbtn" id="fb-acct">${ico("user")}<span>Accounts: all</span></button>
    <button class="btn fbtn" id="fb-host">${ico("host")}<span>Hosts: all</span></button>
    <div class="seg" id="fb-sev">${["All", "Low+", "Medium+", "High+", "Critical"].map((l, i) => `<button data-s="${i}"${i ? "" : ' class="on"'}>${l}</button>`).join("")}</div>
    <div class="search">${ico("search")}<input type="search" id="fb-q" placeholder="Search host, IP, account, process, command line, raw fields…"><span class="qs" id="fb-qs" style="display:none"></span></div>
    <button class="btn" id="fb-clear" disabled>${ico("x")}Clear all filters</button>
    <div class="count" id="fb-count"></div>`;
  $("#fb-date").onclick = e => openCalendar(e.currentTarget);
  $("#fb-acct").onclick = e => openListFilter(e.currentTarget, "acct");
  $("#fb-host").onclick = e => openListFilter(e.currentTarget, "host");
  $("#fb-sev").onclick = e => { const b = e.target.closest("[data-s]"); if (!b) return; FS.sev = +b.dataset.s; filterChanged(); };
  $("#fb-q").addEventListener("input", debounce(() => { FS.q = $("#fb-q").value.trim().toLowerCase(); filterChanged(); }, 220));
  $("#fb-clear").onclick = clearAllFilters;
  updateFbar();
}
function clearAllFilters() {
  FS.from = FS.to = null; FS.acctEx.clear(); FS.hostEx.clear(); FS.sev = 0; FS.q = "";
  const q = $("#fb-q"); if (q) q.value = "";
  BUS.emit("clearcols"); filterChanged();
}
function rangeLabel() { return FS.from == null ? "All dates" : fmtTs(FS.from, "dthm") + "  →  " + fmtTs(FS.to, "dthm") + " " + TZ.short(); }
function updateFbar() {
  if (!$("#fb-date")) return;
  const set = (id, txt, act) => { const b = $(id); $("span", b).textContent = txt; b.classList.toggle("act", !!act); };
  set("#fb-date", rangeLabel(), FS.from != null);
  const na = ACCTS().length, nh = HOSTLIST().length;
  set("#fb-acct", FS.acctEx.size ? `Accounts: ${num(na - FS.acctEx.size)} of ${num(na)}` : "Accounts: all", FS.acctEx.size);
  set("#fb-host", FS.hostEx.size ? `Hosts: ${num(nh - FS.hostEx.size)} of ${num(nh)}` : "Hosts: all", FS.hostEx.size);
  $$("#fb-sev button").forEach(b => b.classList.toggle("on", +b.dataset.s === FS.sev));
  $("#fb-clear").disabled = !fActive() && !anyColFilter();
  const n = FV().length;
  $("#fb-count").innerHTML = fActive() ? `<b>${num(n)}</b> of ${num(F.length)} findings` : `${num(F.length)} findings`;
}
let _accts = null, _hosts = null;
function ACCTS() {
  if (!_accts) { const m = new Map(); for (const f of F) { const a = acctOf(f); m.set(a, (m.get(a) || 0) + 1); } _accts = [...m].map(([v, n]) => ({v, label: v || "(no account)", n})).sort((a, b) => b.n - a.n || a.label.localeCompare(b.label)); }
  return _accts;
}
function HOSTLIST() {
  if (!_hosts) { const m = new Map(); for (const f of F) m.set(f.h || "", (m.get(f.h || "") || 0) + 1); _hosts = [...m].map(([v, n]) => ({v, label: v || "(no host)", n})).sort((a, b) => b.n - a.n || a.label.localeCompare(b.label)); }
  return _hosts;
}
function openListFilter(anchor, which) {
  const items = which === "acct" ? ACCTS() : HOSTLIST(), ex = which === "acct" ? FS.acctEx : FS.hostEx;
  const pop = openPop(anchor, `<h4>${which === "acct" ? "Accounts" : "Hosts"}</h4><div class="small muted" style="margin:-4px 0 8px">Untick the ones to hide. Use <b>only</b> to keep a single one.</div><div class="cl"></div>
    <div class="acts"><a class="l" id="lf-reset">Show all</a><button class="btn" id="lf-cancel">Cancel</button><button class="btn pri" id="lf-ok">Apply</button></div>`, {width: 380});
  const cl = checklist($(".cl", pop), items, items.filter(i => !ex.has(i.v)).map(i => i.v), {only: true, ph: which === "acct" ? "Search accounts" : "Search hosts"});
  $("#lf-cancel", pop).onclick = closePop;
  $("#lf-reset", pop).onclick = () => { ex.clear(); closePop(); filterChanged(); };
  $("#lf-ok", pop).onclick = () => { const x = cl.excluded(); ex.clear(); x.forEach(v => ex.add(v)); closePop(); filterChanged(); };
}

/* ---------- calendar range picker (day heat in the selected time zone) */
function openCalendar(anchor, opts) {
  opts = opts || {};
  const cnt = new Map(), sev = new Map();
  let kmin = Infinity, kmax = -Infinity;
  for (const f of F) if (okTs(f.t)) { const k = dayKey(f.t); cnt.set(k, (cnt.get(k) || 0) + 1); if (f.s > (sev.get(k) || 0)) sev.set(k, f.s); if (k < kmin) kmin = k; if (k > kmax) kmax = k; }
  if (kmin === Infinity) { toast("No timestamped findings to pick from."); return; }
  let maxc = 1; cnt.forEach(v => { if (v > maxc) maxc = v; });
  let a = FS.from != null ? dayKey(FS.from) : null, b = FS.from != null ? dayKey(FS.to) : null;
  let tA = FS.from != null ? fmtTs(FS.from, "hm") : "00:00", tB = FS.from != null ? fmtTs(FS.to, "hm") : "23:59";
  const d0 = new Date((a != null ? a : kmin) * 864e5);
  let vy = d0.getUTCFullYear(), vm = d0.getUTCMonth();
  const imp = F.filter(f => f.s >= 2 && okTs(f.t)).map(f => f.t);
  const pre = [["All dates", null]];
  if (D.peak) pre.push(["Peak of critical and high findings", [D.peak[0], D.peak[1]]]);
  if (imp.length) pre.push(["Attack window (medium+ findings)", [Math.min(...imp), Math.max(...imp)]]);
  if (D.first && byId.get(D.first.id)) { const t = byId.get(D.first.id).t; pre.push(["Day of first access", [t, t]]); }
  pre.push(["Last day with activity", [kmax * 864e5 * 1000, kmax * 864e5 * 1000], true]);
  pre.push(["Last 7 days of activity", [(kmax - 6) * 864e5 * 1000, kmax * 864e5 * 1000], true]);
  pre.push(["First day with activity", [kmin * 864e5 * 1000, kmin * 864e5 * 1000], true]);
  const pop = openPop(anchor, `<div class="cal"><div class="presets"><div class="small muted" style="font-weight:700;letter-spacing:.1em;text-transform:uppercase;font-size:10.5px;padding:0 8px 4px">Quick ranges</div>${pre.map((p, i) => `<button data-p="${i}">${esc(p[0])}</button>`).join("")}
      <div class="small muted" style="padding:10px 8px 0;line-height:1.4">Days are calendar days in <b>${esc(TZ.label())}</b>. Darker = more findings; the dot marks high / critical days.</div></div>
      <div class="mo" id="cm0"></div><div class="mo" id="cm1"></div></div>
    <div class="calfoot"><div class="tm">From <b id="cfa">–</b> <input type="text" class="hm" id="cta" value="${tA}" maxlength="5" placeholder="HH:MM" title="24-hour time"></div><div class="tm">to <b id="cfb">–</b> <input type="text" class="hm" id="ctb" value="${tB}" maxlength="5" placeholder="HH:MM" title="24-hour time"></div>
      <div class="legend" style="margin:0 0 0 auto">fewer <i style="background:rgba(79,70,229,.12)"></i><i style="background:rgba(79,70,229,.35)"></i><i style="background:rgba(79,70,229,.6)"></i> more</div>
      <button class="btn" id="cclr">Clear</button><button class="btn pri" id="capply">Apply</button></div>`);
  const kdate = k => { const d = new Date(k * 864e5); return d.getUTCDate() + " " + MON[d.getUTCMonth()] + " " + d.getUTCFullYear(); };
  // findings per year and per month, for the month / year pickers
  const ycnt = new Map(), mcnt = new Map();
  cnt.forEach((c, k) => { const d = new Date(k * 864e5), y = d.getUTCFullYear(), ym = y * 12 + d.getUTCMonth(); ycnt.set(y, (ycnt.get(y) || 0) + c); mcnt.set(ym, (mcnt.get(ym) || 0) + c); });
  const y0 = new Date(kmin * 864e5).getUTCFullYear(), y1 = new Date(kmax * 864e5).getUTCFullYear();
  function pickers(y, m) {
    const ys = []; for (let i = Math.min(y0, y) - 1; i <= Math.max(y1, y) + 1; i++) ys.push(i);
    return `<select data-sel="m" title="Month">${MON.map((n, i) => `<option value="${i}"${i === m ? " selected" : ""}>${n}${mcnt.get(y * 12 + i) ? " •" : ""}</option>`).join("")}</select>` +
      `<select data-sel="y" title="Year (number of findings)">${ys.map(i => `<option value="${i}"${i === y ? " selected" : ""}>${i}${ycnt.get(i) ? " (" + num(ycnt.get(i)) + ")" : ""}</option>`).join("")}</select>`;
  }
  function month(el, y, m) {
    const first = Date.UTC(y, m, 1) / 864e5, days = new Date(Date.UTC(y, m + 1, 0)).getUTCDate(), lead = (new Date(first * 864e5).getUTCDay() + 6) % 7;
    const first0 = el.id === "cm0";
    let h = `<div class="mh"><button data-nav="${first0 ? -12 : 1}" title="${first0 ? "Previous year" : "Next month"}"${first0 ? ' class="yr"' : ' style="visibility:hidden"'}>«</button><button data-nav="-1" title="Previous month"${first0 ? "" : ' style="visibility:hidden"'}>‹</button>` +
      `<span>${first0 ? pickers(y, m) : MON[m] + " " + y}</span><button data-nav="1" title="Next month"${first0 ? ' style="visibility:hidden"' : ""}>›</button><button data-nav="12" title="Next year"${first0 ? ' style="visibility:hidden"' : ' class="yr"'}>»</button></div><div class="grid">` +
      ["Mo", "Tu", "We", "Th", "Fr", "Sa", "Su"].map(w => `<div class="wd">${w}</div>`).join("");
    for (let i = 0; i < lead; i++) h += `<div></div>`;
    const lo = a, hi = b != null ? b : a;
    for (let d = 0; d < days; d++) {
      const k = first + d, c = cnt.get(k) || 0, s = sev.get(k) || 0, sel = k === lo || k === hi, inr = lo != null && k > lo && k < hi;
      const bg = c ? `background:rgba(79,70,229,${(0.08 + 0.55 * Math.sqrt(c / maxc)).toFixed(3)})` : "";
      h += `<div class="d${c ? " has" : ""}${sel ? " sel" : ""}${inr ? " inr" : ""}" data-k="${k}" style="${bg}" title="${kdate(k)}: ${num(c)} finding(s)">${d + 1}${s >= 3 ? `<span class="sv" style="background:${SEVC[s]}"></span>` : ""}</div>`;
    }
    el.innerHTML = h + `</div>`;
  }
  function render() {
    month($("#cm0", pop), vy, vm);
    const n = new Date(Date.UTC(vy, vm + 1, 1)); month($("#cm1", pop), n.getUTCFullYear(), n.getUTCMonth());
    $("#cfa", pop).textContent = a != null ? kdate(a) : "–"; $("#cfb", pop).textContent = (b != null ? b : a) != null ? kdate(b != null ? b : a) : "–";
  }
  pop.addEventListener("click", e => {
    const nv = e.target.closest("[data-nav]");
    if (nv) { const d = new Date(Date.UTC(vy, vm + +nv.dataset.nav, 1)); vy = d.getUTCFullYear(); vm = d.getUTCMonth(); render(); return; }
    const dd = e.target.closest("[data-k]");
    if (dd) { const k = +dd.dataset.k; if (a == null || b != null) { a = k; b = null; } else if (k < a) { b = a; a = k; } else b = k; render(); return; }
    const p = e.target.closest("[data-p]");
    if (p) {
      const P = pre[+p.dataset.p];
      if (!P[1]) { FS.from = FS.to = null; closePop(); filterChanged(); return; }
      if (P[2]) { a = Math.round(P[1][0] / 864e8); b = Math.round(P[1][1] / 864e8); $("#cta", pop).value = "00:00"; $("#ctb", pop).value = "23:59"; }
      else { a = dayKey(P[1][0]); b = dayKey(P[1][1]); $("#cta", pop).value = P[1][0] === P[1][1] ? "00:00" : fmtTs(P[1][0], "hm"); $("#ctb", pop).value = P[1][0] === P[1][1] ? "23:59" : fmtTs(P[1][1] + 6e7, "hm"); }
      const d = new Date(a * 864e5); vy = d.getUTCFullYear(); vm = d.getUTCMonth(); render();
    }
  });
  pop.addEventListener("change", e => {
    const sl = e.target.closest("[data-sel]");
    if (!sl) return;
    if (sl.dataset.sel === "m") vm = +sl.value; else vy = +sl.value;
    render();
  });
  $("#cclr", pop).onclick = () => { FS.from = FS.to = null; closePop(); filterChanged(); };
  $("#capply", pop).onclick = () => {
    if (a == null) { closePop(); return; }
    const hm = v => { const m = /^\s*(\d{1,2})(?::?(\d{2}))?\s*$/.exec(v || "0"); if (!m || +m[1] > 23 || +(m[2] || 0) > 59) return null; return +m[1] * 36e5 + +(m[2] || 0) * 6e4; };
    const ha = hm($("#cta", pop).value), hb = hm($("#ctb", pop).value);
    $("#cta", pop).classList.toggle("bad", ha == null); $("#ctb", pop).classList.toggle("bad", hb == null);
    if (ha == null || hb == null) { toast("Times are 24-hour HH:MM, e.g. 09:30 or 23:59."); return; }
    const e = b != null ? b : a;
    FS.from = TZ.fromWall(a * 864e5 + ha);
    FS.to = TZ.fromWall(e * 864e5 + hb) + 59999999;
    if (FS.to < FS.from) { const x = FS.from; FS.from = FS.to - 59999999; FS.to = x + 59999999; }
    closePop(); filterChanged();
  };
  render();
}

/* ============================================================== virtual table with Excel-style columns */
let _colFilterCount = 0;
const anyColFilter = () => _colFilterCount > 0;
function VTable(el, cols, opts) {
  opts = opts || {};
  const RH = 32;
  el.innerHTML = `<div class="vt"><div class="vhw"><div class="vh"></div></div><div class="vb" style="height:${opts.height || "calc(100vh - 330px)"};min-height:${opts.minh || 260}px"><div class="vs"></div></div><div class="vf"></div></div>`;
  const vh = $(".vh", el), vb = $(".vb", el), vs = $(".vs", el), vf = $(".vf", el);
  let base = [], rows = [], sortCol = opts.sort || null, sortDir = opts.sortDir || 1, selId = null, hidden = new Set(opts.hidden || []);
  const cf = new Map();
  const visCols = () => cols.filter(c => !hidden.has(c.id));
  const totalW = () => visCols().reduce((a, c) => a + c.w, 0);
  const fval = (c, r) => c.fv ? c.fv(r) : String(c.get(r) == null ? "" : c.get(r));
  function head() {
    const tw = totalW(); vs.style.minWidth = tw + "px"; vh.style.minWidth = tw + "px";
    vh.innerHTML = visCols().map(c => `<div style="width:${c.w}px"><span class="lb" data-s="${c.id}" title="Sort">${esc(typeof c.label === "function" ? c.label() : c.label)}</span>${sortCol === c ? `<span class="so">${sortDir > 0 ? "▲" : "▼"}</span>` : ""}${c.nofilter ? "" : `<button class="fi${cf.has(c.id) ? " act" : ""}" data-f="${c.id}" title="Sort and filter this column">${ico("filter")}</button>`}</div>`).join("");
  }
  const colById = id => cols.find(c => c.id === id);
  vb.addEventListener("scroll", () => { vh.style.transform = `translateX(${-vb.scrollLeft}px)`; draw(); });
  vh.addEventListener("click", e => {
    const f = e.target.closest("[data-f]");
    if (f) { colMenu(f, colById(f.dataset.f)); return; }
    const s = e.target.closest("[data-s]"); if (!s) return;
    const c = colById(s.dataset.s);
    if (sortCol === c) sortDir = -sortDir; else { sortCol = c; sortDir = 1; }
    head(); doSort(); draw();
  });
  vs.addEventListener("click", e => {
    if (e.target.closest("[data-ref]") || e.target.closest("a")) return;
    const r = e.target.closest(".vr"); if (!r) return;
    const row = rows[+r.dataset.k]; selId = row && row.i;
    draw(); opts.onClick && opts.onClick(row);
  });
  function matchCol(c, r, F0) {
    const v = fval(c, r);
    if (F0.vals && !F0.vals.has(v)) return false;
    if (F0.text) {
      const x = v.toLowerCase(), t = F0.text;
      if (F0.mode === "equals" ? x !== t : F0.mode === "starts" ? !x.startsWith(t) : F0.mode === "not" ? x.indexOf(t) >= 0 : x.indexOf(t) < 0) return false;
    }
    return true;
  }
  function applyCols(list, skip) {
    if (!cf.size) return list;
    const act = [...cf].filter(([id]) => id !== skip).map(([id, F0]) => [colById(id), F0]);
    if (!act.length) return list;
    return list.filter(r => act.every(([c, F0]) => matchCol(c, r, F0)));
  }
  function doSort() {
    if (!sortCol) return;
    const g = sortCol.sort || sortCol.get;
    rows.sort((a, b) => { const x = g(a), y = g(b); return (x < y ? -1 : x > y ? 1 : (a.i || 0) - (b.i || 0)) * sortDir; });
  }
  function refresh(keepScroll) {
    rows = applyCols(base); doSort();
    vs.style.height = rows.length * RH + "px";
    const nf = cf.size;
    vf.innerHTML = `<span>${rows.length === base.length ? `<b>${num(rows.length)}</b> row(s)` : `<b>${num(rows.length)}</b> of ${num(base.length)} row(s)`}</span>` +
      (nf ? `<span>· ${nf} column filter(s)</span><a class="vclr">Clear column filters</a>` : "") + (opts.note ? `<span style="margin-left:auto">${opts.note}</span>` : "");
    const cl = $(".vclr", vf); if (cl) cl.onclick = () => { clearCols(); };
    if (!keepScroll) vb.scrollTop = 0;
    head(); draw();
    opts.onRows && opts.onRows(rows);
  }
  function setCount(d) { _colFilterCount = Math.max(0, _colFilterCount + d); updateFbar(); }
  function clearCols() { if (cf.size) { setCount(-cf.size); cf.clear(); refresh(); } }
  BUS.on("clearcols", () => { if (cf.size) { setCount(-cf.size); cf.clear(); refresh(); } });
  function draw() {
    const h = vb.clientHeight || 600, top = vb.scrollTop;
    const a = Math.max(0, Math.floor(top / RH) - 6), b = Math.min(rows.length, Math.ceil((top + h) / RH) + 6);
    const vc = visCols(), tw = totalW();
    let out = "";
    for (let k = a; k < b; k++) {
      const r = rows[k];
      out += `<div class="vr${r.i === selId && r.i != null ? " sel" : ""}" data-k="${k}" style="top:${k * RH}px;min-width:${tw}px">` +
        vc.map(c => { const v = c.get(r); return `<div style="width:${c.w}px" title="${c.html ? "" : esc(v)}">${c.html ? c.html(r) : esc(v)}</div>`; }).join("") + "</div>";
    }
    vs.innerHTML = out || (base.length ? "" : `<div class="empty">${esc(opts.empty || "Nothing matches the current filters.")}</div>`);
  }
  function colMenu(anchor, c) {
    const cur = cf.get(c.id) || {mode: "contains", text: "", vals: null};
    const pool = applyCols(base, c.id), cnt = new Map();
    for (const r of pool) { const v = fval(c, r); cnt.set(v, (cnt.get(v) || 0) + 1); }
    let items = [...cnt].map(([v, n]) => ({v, label: v, n}));
    items.sort(c.vsort ? ((x, y) => c.vsort(x.v, y.v)) : ((x, y) => y.n - x.n || String(x.label).localeCompare(String(y.label))));
    if (items.length > 5000) items = items.slice(0, 5000);
    const lbl = typeof c.label === "function" ? c.label() : c.label;
    const pop = openPop(anchor, `<h4>${esc(lbl)}</h4>
      <div class="menu-item${sortCol === c && sortDir > 0 ? " on" : ""}" data-so="1">${ico("down")} Sort ${c.sort ? "ascending" : "A → Z"}</div>
      <div class="menu-item${sortCol === c && sortDir < 0 ? " on" : ""}" data-so="-1"><span style="display:inline-block;transform:rotate(180deg)">${ico("down")}</span> Sort ${c.sort ? "descending" : "Z → A"}</div>
      <div class="small muted" style="margin:10px 0 5px">Show rows where the value</div>
      <div class="row2"><select id="cm-mode" style="width:140px"><option value="contains">contains</option><option value="equals">equals</option><option value="starts">starts with</option><option value="not">does not contain</option></select><input type="text" id="cm-text" style="flex:1" placeholder="text"></div>
      <div class="small muted" style="margin:12px 0 2px">Values${c.fv ? " (" + esc(c.fvl || "grouped") + ")" : ""}</div><div class="cl"></div>
      <div class="acts"><a class="l" id="cm-clear">Clear filter</a><button class="btn" id="cm-cancel">Cancel</button><button class="btn pri" id="cm-ok">Apply</button></div>`, {width: 360});
    $("#cm-mode", pop).value = cur.mode; $("#cm-text", pop).value = cur.text;
    const cl = checklist($(".cl", pop), items, cur.vals ? items.filter(i => cur.vals.has(i.v)).map(i => i.v) : null, {only: true});
    pop.addEventListener("click", e => { const s = e.target.closest("[data-so]"); if (!s) return; sortCol = c; sortDir = +s.dataset.so; closePop(); refresh(true); });
    $("#cm-cancel", pop).onclick = closePop;
    $("#cm-clear", pop).onclick = () => { if (cf.has(c.id)) { cf.delete(c.id); setCount(-1); } closePop(); refresh(); };
    $("#cm-ok", pop).onclick = () => {
      const text = $("#cm-text", pop).value.trim().toLowerCase(), mode = $("#cm-mode", pop).value, vals = cl.all() ? null : new Set(cl.inc);
      const had = cf.has(c.id);
      if (!text && !vals) { if (had) { cf.delete(c.id); setCount(-1); } }
      else { cf.set(c.id, {mode, text, vals}); if (!had) setCount(1); }
      closePop(); refresh();
    };
    setTimeout(() => $("#cm-text", pop).focus(), 30);
  }
  head();
  return {
    set(list) { base = list; refresh(); },
    rows: () => rows,
    redraw() { head(); draw(); },
    clearCols,
    setHidden(h) { hidden = new Set(h); head(); draw(); },
    hidden: () => hidden,
    cols
  };
}
const COLS = {
  time: {id: "time", label: () => "Time (" + TZ.short() + ")", w: 160, get: f => fmtTs(f.t), sort: f => f.t, fv: f => fmtTs(f.t, "date"), fvl: "by day", vsort: (a, b) => a < b ? -1 : 1},
  sev: {id: "sev", label: "Severity", w: 112, get: f => SEVN[f.s], sort: f => -f.s, html: f => sevBadge(f.s), vsort: (a, b) => SEVN.indexOf(b) - SEVN.indexOf(a)},
  cat: {id: "cat", label: "Category", w: 150, get: f => CAT[f.c] || f.c},
  title: {id: "title", label: "Finding", w: 340, get: f => f.n + (f.cnt > 1 ? `  (×${f.cnt})` : ""), fv: f => f.n},
  host: {id: "host", label: "Host", w: 130, get: f => f.h || ""},
  src: {id: "src", label: "Source IP / host", w: 180, get: srcOf},
  tgt: {id: "tgt", label: "Target", w: 180, get: targetOf},
  user: {id: "user", label: "Account", w: 170, get: f => acctOf(f) || userOf(f)},
  lt: {id: "lt", label: "Logon type", w: 120, get: f => f.ty ? f.ty + (LT[f.ty] ? " · " + LT[f.ty].split(" ")[0] : "") : ""},
  proc: {id: "proc", label: "Process / command", w: 260, get: f => f.cl || f.p || ""},
  eid: {id: "eid", label: "Event ID", w: 86, get: f => f.e || "", sort: f => f.e || 0},
  out: {id: "out", label: "Outcome", w: 96, get: f => f.o || "", html: f => f.o ? `<span class="${f.o === "success" ? "ok" : "fail"}">${f.o}</span>` : ""},
  dir: {id: "dir", label: "Direction", w: 96, get: f => DIRN[f.d] || ""},
  method: {id: "method", label: "Method", w: 120, get: f => f.me || "", html: f => f.me ? `<span class="dot" style="background:${mColor(f.me)}"></span>${esc(f.me)}` : ""},
  mitre: {id: "mitre", label: "ATT&CK", w: 120, get: f => (f.m || []).join(" ")},
  rule: {id: "rule", label: "Rule", w: 150, get: f => f.r},
  file: {id: "file", label: "Evidence", w: 230, get: f => evRef(f)}
};
/* Where a piece of evidence sits. Inputs read natively have fi.kind: "evtx" (a folder of .evtx
   files), "image" (a disk image) or "files" (collected artifact files). Their evidence carries
   line = the log's position in fi.logs with row = EventRecordID ("Security.evtx record 4711"),
   or, above the number of logs, the file's position in fi.paths with row = the entry in it. */
function isNat(fi) { return !!(fi && (fi.kind || fi.logs)); }
function evIsLog(fi, line) { return isNat(fi) && line > 0 && line <= (fi.logs || []).length; }
function evLog(fi, line) {
  if (!isNat(fi) || !line) return "";
  const n = (fi.logs || []).length;
  return line <= n ? fi.logs[line - 1][0] || "" : (fi.paths || [])[line - n - 1] || "";
}
function evPos(fi, row, line, sep) {
  sep = sep || " · ";
  if (isNat(fi)) { const lg = evLog(fi, line); return (lg ? lg + " " : "") + (row ? (evIsLog(fi, line) ? "record " : "entry ") + row : ""); }
  return [row ? "row " + row : "", line ? "line " + line : ""].filter(Boolean).join(sep);
}
/* Is the finding's time that of an action? A ShimCache entry carries the program file's own
   modification time, which can be years older: it must not stretch the attack window. */
function actTs(f) { return okTs(f.t) && !(f.tags || []).includes("file-time"); }
/* What the analysis read: plaso output, disk images, collected files, event logs, or a mix.
   Report text that describes the evidence uses these, so it is right for every kind of input. */
function srcKinds() {
  const n = k => FILES.filter(fi => (fi.kind || (fi.logs ? "evtx" : "")) === k).length;
  return {pl: n(""), evtx: n("evtx"), img: n("image"), col: n("files"), nat: FILES.filter(isNat).length, logs: FILES.filter(fi => fi.logs && fi.logs.length).length};
}
function listAnd(a, w) { a = a.filter(Boolean); return a.length > 1 ? a.slice(0, -1).join(", ") + ` ${w || "and"} ` + a[a.length - 1] : a[0] || ""; }
function srcNoun() { const k = srcKinds(); return listAnd([k.pl && "plaso timelines", k.img && "disk images", k.col && "collected files", k.evtx && "Windows event logs"]); }
function srcWhere() { const k = srcKinds(); return listAnd([k.pl && "source file and row", k.logs && "event log and record number", (k.img || k.col) && "artifact file and entry"], "or"); }
function srcCount() {
  const k = srcKinds(), logs = kinds => FILES.reduce((a, fi) => a + (kinds.includes(fi.kind || "evtx") && fi.logs ? fi.logs.length : 0), 0);
  const inner = ks => FILES.reduce((a, fi) => a + (fi.kind === ks ? (fi.arts || []).reduce((n, x) => n + x[1], 0) : 0), 0);
  return listAnd([k.pl && plural(k.pl, "plaso timeline file"),
    k.img && `${plural(k.img, "disk image")} (${num(inner("image"))} artifact files read from ${k.img > 1 ? "them" : "it"})`,
    k.col && `${plural(k.col, "set")} of collected files (${num(inner("files"))} artifact files)`,
    k.evtx && `${plural(k.evtx, "folder")} of Windows event logs (${plural(logs(["evtx"]), "log")})`]);
}
function srcTime() {
  const k = srcKinds(), a = [k.pl && "plaso stores every timestamp in UTC", k.logs && "event logs record each event\u2019s time as a Windows FILETIME in UTC",
    (k.img || k.col) && "registry keys, prefetch, SRUM and NTFS keep UTC times as well, and program logs that write local time are converted with the computer\u2019s own time zone setting"];
  const s = a.filter(Boolean).join("; ");
  return s.startsWith("plaso") ? s : s.charAt(0).toUpperCase() + s.slice(1);
}
/* what an edge rests on, when it is less than an observed connection */
const infWord = e => e.cfg ? "saved connection, no proof of use" : e.inf ? "inferred" : "";
function evRef(f) {
  if (!f.ev) return "";
  const fi = FILES[f.ev.f]; const nm = fi ? fi.path.split(/[\\/]/).pop() : "?", pos = evPos(fi, f.ev.row, f.ev.line);
  return nm + (pos ? " · " + pos.trim() : "");
}

/* ============================================================== drawer */
function refLink(id, text) { return `<span class="ref" data-ref="${id}">${esc(text == null ? "#" + id : text)}</span>`; }
document.addEventListener("click", e => {
  const r = e.target.closest("[data-ref]");
  if (r) { e.preventDefault(); openFinding(+r.dataset.ref); return; }
  const m = e.target.closest("[data-tl]");
  if (m) { e.preventDefault(); gotoTimeline(JSON.parse(m.dataset.tl)); return; }
  const g = e.target.closest("[data-go]");
  if (g) { e.preventDefault(); show(g.dataset.go); }
});
function closeDrawer() { $("#drawer").classList.remove("on"); }
$("#dclose").onclick = closeDrawer;
function kvRows(pairs) { return `<div class="kv">` + pairs.filter(p => p[1] !== "" && p[1] != null).map(p => `<div>${esc(p[0])}</div><div>${p[2] ? p[1] : esc(p[1])}</div>`).join("") + `</div>`; }
function drawer(title, body) { $("#dtitle").innerHTML = title; $("#dbody").innerHTML = body; $("#dbody").scrollTop = 0; $("#drawer").classList.add("on"); }
function openFinding(id) {
  const f = byId.get(id);
  if (!f) { drawer("Finding #" + id, `<p class="muted">Finding #${id} is a low-severity detail beyond the per-rule detail cap, so it is not embedded in this report. It is still counted in the summaries, sessions and graph edges. Re-run with a higher <span class="mono">--max-per-rule</span> to embed it.</p>`); return; }
  const rule = RULE[f.r];
  const ses = f.ses != null ? SES.get(f.ses) : null;
  let h = "";
  if (f.why && f.why.length) h += `<h3 class="h">Why this was flagged</h3><ul class="why">${f.why.map(w => `<li>${esc(w)}</li>`).join("")}</ul>`;
  if (f.x) h += `<h3 class="h">Detail</h3><div class="mono" style="white-space:pre-wrap;word-break:break-word">${esc(f.x)}</div>`;
  h += `<h3 class="h">Fields</h3>` + kvRows([
    ["Time", fmtTs(f.t, "full") + (okTs(f.t) ? "" : "  (implausible timestamp)")],
    ["Last occurrence", f.t2 ? fmtTs(f.t2, "full") : ""],
    ["Occurrences", f.cnt > 1 ? f.cnt : ""],
    ["Host", (f.h || "") + (f.hf ? "  (the computer the evidence comes from)" : "")],
    ["Direction", DIRN[f.d] || ""],
    ["Source IP", f.si], ["Source host", f.sh], ["Target IP", f.di], ["Target host", f.dh],
    ["User", f.u], ["Domain", f.dm], ["Account (normalised)", acctOf(f) !== acctRaw(f.u, f.dm) ? acctOf(f) : ""],
    ["Logon type", f.ty ? f.ty + " – " + (LT[f.ty] || "") : ""], ["Logon ID", f.lid],
    ["Process", f.p], ["Command line", f.cl],
    ["Event ID", f.e ? f.e + (f.pv ? "  (" + f.pv + ")" : "") : (f.pv || "")],
    ["Outcome", f.o], ["Status", f.st], ["Authentication", f.au], ["Object / target", f.tg],
    ["Method", f.me],
    ["Session", ses ? refLink(ses.lf, `${ses.k} logon of ${ses.u} on ${ses.h} from ${ses.si || ses.sh || "?"} (${fmtTs(ses.start)})`) : "", true],
    ["ATT&CK", (f.m || []).map(m => `<span class="pill m" data-tl='${esc(JSON.stringify({mitre: m}))}'>${esc(m)} ${esc((D.mitre[m] || [""])[0])}</span>`).join(" "), true],
    ["Tags", (f.tags || []).join(", ")]
  ]);
  if (rule) h += `<h3 class="h">Detection logic</h3><div class="small">${esc(rule.logic)}</div>${rule.refs ? `<div class="small muted" style="margin-top:4px">References: ${esc(rule.refs)}</div>` : ""}`;
  const ev = f.ev || {}, fi = FILES[ev.f] || {};
  h += `<h3 class="h">Raw evidence</h3>` + kvRows([
    ["Source file", fi.path || ""], ["Format", fi.format || ""],
    isNat(fi) ? [evIsLog(fi, ev.line) ? "Event log record" : fi.kind === "image" ? "File in the image" : "Collected file", evPos(fi, ev.row, ev.line)] : ["Row / line", evPos(fi, ev.row, ev.line, "  ·  ")],
    ["Original log source", ev.ls], ["Artifact", ev.art], [isNat(fi) ? "Parser" : "Plaso parser", ev.par], ["Timestamp meaning", ev.tsd]
  ]);
  const raw = rawOf(f);
  if (raw.length) h += `<table class="t raw" style="margin-top:8px"><tbody>${raw.map(kv => `<tr><td>${esc(kv[0])}</td><td>${esc(kv[1])}</td></tr>`).join("")}</tbody></table>`;
  if (f.xr && f.xr.length) h += `<h3 class="h">Further occurrences (${f.xr.length}${f.cnt > f.xr.length + 1 ? " of " + (f.cnt - 1) : ""})</h3><table class="t small"><thead><tr><th>Time</th><th>File</th><th>Location</th></tr></thead><tbody>` +
    f.xr.map(x => `<tr><td class="nowrap">${esc(fmtTs(x[3]))}</td><td>${esc(((FILES[x[0]] || {}).path || String(x[0])).split(/[\\/]/).pop())}</td><td>${esc(evPos(FILES[x[0]], x[1], x[2]))}</td></tr>`).join("") + `</tbody></table>`;
  if (f.rel && f.rel.length) h += `<h3 class="h">Related findings (${f.rel.length})</h3>` + relTable(f.rel);
  if (ses) { const ids = [ses.lf].concat(ses.ev || [], ses.pr || []).filter((v, i, a) => a.indexOf(v) === i && v !== f.i); if (ids.length) h += `<h3 class="h">Other activity in this logon session (${ids.length})</h3>` + relTable(ids); }
  drawer(`${sevBadge(f.s)} ${esc(f.n)}<div class="small muted" style="font-weight:400;margin-top:4px">#${f.i} · ${esc(CAT[f.c] || f.c)} · rule <span class="mono">${esc(f.r)}</span>${f.inf ? " · inferred" : ""}</div>`, h);
}
function relTable(ids, max) {
  max = max || 300;
  const rows = ids.slice(0, max).map(i => byId.get(i) || {i, n: "(summarised low-severity detail #" + i + ")", s: 0, t: null});
  rows.sort((a, b) => (a.t || 0) - (b.t || 0));
  return `<table class="t small"><tbody>${rows.map(r => `<tr class="click" data-ref="${r.i}"><td class="nowrap">${esc(fmtTs(r.t))}</td><td>${sevBadge(r.s)}</td><td>${esc(r.n)}</td><td>${esc(r.h || "")}</td><td>${esc(acctOf(r) || userOf(r))}</td></tr>`).join("")}</tbody></table>` + (ids.length > max ? `<div class="small muted">… ${num(ids.length - max)} more</div>` : "");
}
function openEdge(e) {
  const ok = e.ok + e.oth;
  drawer(`<span class="dot" style="background:${mColor(e.m)}"></span>${esc(nodeLabel(e.s))} → ${esc(nodeLabel(e.t))}<div class="small muted" style="font-weight:400;margin-top:4px">${esc(e.m)} · ${e.cfg ? plural(ok, "saved entry", "saved entries") : ok ? num(ok) + " successful" : "no success"}${e.fail ? " · " + num(e.fail) + " failed" : ""}${infWord(e) ? " · " + infWord(e) : ""}</div>`,
    kvRows([["Method", e.m], ["First", fmtTs(e.first, "full")], ["Last", fmtTs(e.last, "full")], ["Successful events", num(e.ok)], ["Failed attempts", num(e.fail)], ["Other events", num(e.oth)], ["Accounts", (e.users || []).map(u => `${esc(u[0])} <span class="muted">×${num(u[1])}</span>`).join(", "), true]]) +
    `<h3 class="h">Evidence (${num((e.f || []).length)})</h3>` + relTable(e.f || [], 400));
}
function openNode(id) {
  const ni = nodeInfo(id);
  const ins = EDGES.filter(e => e.t === id), outs = EDGES.filter(e => e.s === id);
  const row = (e, other) => `<tr class="click" data-edge="${e.id}"><td><span class="dot" style="background:${mColor(e.m)}"></span>${esc(e.m)}</td><td>${esc(nodeLabel(other))}</td><td class="nowrap">${esc(fmtTs(e.first))}</td><td>${num(e.ok + e.oth)}${e.fail ? ` <span class="fail">✗${num(e.fail)}</span>` : ""}</td></tr>`;
  const tb = (L, k) => L.length ? `<table class="t small"><thead><tr><th>Method</th><th>${k}</th><th>First</th><th>Events</th></tr></thead><tbody>${L.sort((a, b) => a.first - b.first).map(e => row(e, k === "From" ? e.s : e.t)).join("")}</tbody></table>` : `<div class="small muted">none</div>`;
  const h = HOSTM.get(ni.label);
  drawer(`${esc(ni.label)}<div class="small muted" style="font-weight:400;margin-top:4px">${esc(KINDNAME[ni.kind] || ni.kind)}${ni.ip && ni.ip !== ni.label ? " · " + esc(ni.ip) : ""}${ni.timeline ? " · timeline loaded" : ""}</div>`,
    kvRows([["First seen", fmtTs(ni.first)], ["Last seen", fmtTs(ni.last)], ["Roles", (ni.roles || []).join(", ")], ["Aliases", (h && h.aliases || []).join(", ")]]) +
    `<h3 class="h">Reached from (${ins.length})</h3>${tb(ins, "From")}<h3 class="h">Went to (${outs.length})</h3>${tb(outs, "To")}` +
    (h && h.top && h.top.length ? `<h3 class="h">Most severe findings on this host</h3>${relTable(h.top, 12)}` : "") +
    (h ? `<div style="margin-top:12px"><a data-tl='${esc(JSON.stringify({host: h.name}))}'>Open the timeline for ${esc(h.name)} →</a></div>` : ""));
}
$("#dbody").addEventListener("click", e => { const r = e.target.closest("[data-edge]"); if (r) openEdge(EDGE.get(+r.dataset.edge)); });

/* ============================================================== router */
const VIEWS = [
  ["Story", [["report", "Incident report", "report"], ["flow", "Attack flow", "flow", () => EDGES.length], ["map", "Propagation map", "map"]]],
  ["Evidence", [["timeline", "Timeline", "timeline", () => F.length], ["categories", "Categories", "grid"], ["hosts", "Hosts", "host", () => HOSTS.length], ["accounts", "Accounts", "user", () => (D.accounts || []).length], ["sessions", "Sessions", "clock", () => (D.sessions || []).length]]],
  ["Reference", [["attack", "ATT&CK", "target"], ["sources", "Sources & method", "db"]]]
];
const FILTERED = new Set(["flow", "map", "timeline", "categories", "hosts", "accounts", "sessions", "attack"]);
const INIT = {}, RENDER = {}, LEAVE = {}, ENTER = {}, inited = {}, dirty = {};
let CUR = null;
function show(v) {
  if (!INIT[v]) v = "report";
  if (CUR && CUR !== v && LEAVE[CUR]) LEAVE[CUR]();
  CUR = v;
  $$("#nav button").forEach(b => b.classList.toggle("on", b.dataset.v === v));
  $$("section.view").forEach(s => s.classList.toggle("on", s.id === "v-" + v));
  $("#fbar").classList.toggle("hide", !FILTERED.has(v));
  $("#toc").classList.toggle("on", v === "report");
  closePop();
  if (!inited[v]) { inited[v] = true; dirty[v] = false; INIT[v](); }
  else if (dirty[v]) { dirty[v] = false; (RENDER[v] || INIT[v])(); }
  ENTER[v] && ENTER[v]();
  if (location.hash.slice(1) !== v) history.replaceState(null, "", "#" + v);
  if (v !== "report") window.scrollTo(0, 0);
}
function buildNav() {
  $("#nav").innerHTML = VIEWS.map(([g, L]) => `<div class="grp">${g}</div>` + L.map(([id, nm, ic, n]) => `<button data-v="${id}">${ico(ic)}<span>${esc(nm)}</span>${n ? `<span class="cnt">${num(n())}</span>` : ""}</button>`).join("")).join("") +
    `<div class="grp">Export</div><button data-x="export" title="Build a print-ready forensic report (HTML / PDF)">${ico("print")}<span>Forensic report</span></button>`;
  $("#nav").addEventListener("click", e => { const b = e.target.closest("button"); if (!b) return; if (b.dataset.x === "export") { openExport(); return; } show(b.dataset.v); });
}
BUS.on("filter", () => { for (const v of FILTERED) if (inited[v]) dirty[v] = true; if (FILTERED.has(CUR) && dirty[CUR]) { dirty[CUR] = false; (RENDER[CUR] || INIT[CUR])(); } });
BUS.on("tz", () => {
  $$("#fbar").length && updateFbar();
  for (const v in inited) if (inited[v]) dirty[v] = true;
  if (CUR) { dirty[CUR] = false; (RENDER[CUR] || INIT[CUR])(); ENTER[CUR] && ENTER[CUR](); }
});
function gotoTimeline(o) {
  o = o || {};
  if (o.host != null) { FS.hostEx = new Set(HOSTLIST().map(h => h.v).filter(h => h !== o.host)); }
  if (o.q != null) { FS.q = String(o.q).toLowerCase(); const q = $("#fb-q"); if (q) q.value = o.q; }
  PENDING_COL = o;
  if (o.from != null) { FS.from = o.from; FS.to = o.to; }
  rawSearch(FS.q); FVER++; updateFbar(); BUS.emit("filter");
  show("timeline");
}
let PENDING_COL = null;
function tip(e, html) {
  const t = $("#tip");
  if (!e) { t.style.display = "none"; return; }
  t.innerHTML = html; t.style.display = "block";
  const x = Math.min(innerWidth - t.offsetWidth - 10, e.clientX + 14), y = Math.min(innerHeight - t.offsetHeight - 10, e.clientY + 14);
  t.style.left = x + "px"; t.style.top = y + "px";
}
