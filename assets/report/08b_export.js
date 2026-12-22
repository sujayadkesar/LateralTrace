
/* ============================================================== forensic report export
   Builds a self-contained, print-ready (A4) HTML document from the analysis: cover, document
   control, executive summary, scope and evidence, methodology, key findings with their evidence,
   attack path, timeline, hosts, accounts, indicators, ATT&CK, recommendations, limitations and
   appendices. Every statement cites finding numbers (#id) that resolve to file and row in Appendix B. */
const EXP_KEY = "lateraltrace.export";
const EXP_SECS = [
  ["exec", "Executive summary"], ["scope", "Scope and evidence"], ["method", "Methodology"], ["key", "Key findings and evidence"],
  ["path", "Attack path and lateral movement"], ["phases", "Activity by phase"], ["timeline", "Timeline of significant events"], ["hosts", "Hosts"], ["accounts", "Accounts"],
  ["ioc", "Indicators of compromise"], ["attack", "MITRE ATT&CK mapping"], ["reco", "Recommendations"], ["limits", "Limitations and analyst notes"],
  ["rules", "Appendix A: detection rules that fired"], ["refs", "Appendix B: evidence references"]
];
const EXP_CLS = ["Confidential", "Restricted", "Internal", "TLP:RED", "TLP:AMBER+STRICT", "TLP:AMBER", "TLP:GREEN", "TLP:CLEAR"];

function openExport() {
  let sv = {};
  try { sv = JSON.parse(localStorage.getItem(EXP_KEY) || "{}"); } catch (e) { /* storage may be blocked on file:// */ }
  const off = new Set(sv.off || []), filt = fActive();
  // default timeline detail: medium and above, or high and above when that would run to many pages
  const defMin = F.filter(f => f.s >= 2 && okTs(f.t)).length <= 400 ? 2 : 3;
  const m = document.createElement("div");
  m.className = "modal";
  m.innerHTML = `<div class="mbox" role="dialog" aria-modal="true" aria-labelledby="ex-h">
    <div class="mhd"><div><h2 id="ex-h">${ico("print")} Export forensic report</h2><div class="small muted">A self-contained, print-ready document (A4). Open it to print or save as PDF, or keep the HTML file.</div></div><button class="x" data-x title="Close (Esc)">&times;</button></div>
    <div class="mgrid">
      <label>Report title<input id="ex-title" value="${esc(sv.title || "Lateral movement investigation report")}"></label>
      <label>Case / reference<input id="ex-case" value="${esc(CASE || "")}"></label>
      <label>Prepared by<input id="ex-author" value="${esc(sv.author || "")}" placeholder="Analyst name"></label>
      <label>Organisation<input id="ex-org" value="${esc(sv.org || "")}" placeholder="Team or company"></label>
      <label>Classification<select id="ex-cls">${EXP_CLS.map(c => `<option${c === (sv.cls || "Confidential") ? " selected" : ""}>${esc(c)}</option>`).join("")}</select></label>
      <label>Timeline detail<select id="ex-min">${[[4, "Critical only"], [3, "High and critical"], [2, "Medium and above"], [1, "Low and above"]].map(([v, n]) => `<option value="${v}"${(sv.min || defMin) === v ? " selected" : ""}>${n} (${num(F.filter(f => f.s >= v && okTs(f.t)).length)} events)</option>`).join("")}</select></label>
    </div>
    <div class="mscope"><b>Findings in scope</b>
      <label class="chk"><input type="radio" name="ex-scope" value="all"${filt ? "" : " checked"}> All ${num(F.length)} findings</label>
      <label class="chk"${filt ? "" : ' style="opacity:.5"'}><input type="radio" name="ex-scope" value="flt"${filt ? " checked" : " disabled"}> Only the ${num(FV().length)} that match the current filters${filt ? ` <span class="muted">(${esc(rangeLabel())})</span>` : ""}</label>
      <div class="madv"><button class="btn sm" type="button" id="ex-advt">${ico("filter")} Advanced settings</button><span class="small" id="ex-advs"></span></div>
      <div class="advp" id="ex-adv" hidden>
        <div class="advt"><label>From <span class="muted">(${esc(TZ.short())})</span><input type="datetime-local" id="ex-from" step="60"></label><label>To <span class="muted">(${esc(TZ.short())})</span><input type="datetime-local" id="ex-to" step="60"></label>
          <label>Minimum severity<select id="ex-sev">${["All severities", "Low and above", "Medium and above", "High and above", "Critical only"].map((l, i) => `<option value="${i}">${l}</option>`).join("")}</select></label>
          <div class="advb"><button class="btn sm" type="button" id="ex-cur">Copy the current filters</button><button class="btn sm" type="button" id="ex-rst">Reset</button></div></div>
        <div class="advls">${[["host", "Hosts"], ["acct", "Accounts"]].map(([k, n]) => `<div class="advl" data-k="${k}"><div class="advh"><b>${n}</b><span class="small muted" data-n></span><span class="sp"></span><a data-all>All</a><a data-none>None</a></div><input type="search" placeholder="Filter ${n.toLowerCase()}…"><div class="advi"></div></div>`).join("")}</div>
        <div class="small muted">Only findings that match these settings go into the report and the workbook: hosts, accounts, paths, indicators and the timeline follow them.</div>
      </div></div>
    <div class="msecs"><b>Sections</b><div>${EXP_SECS.map(([k, n]) => `<label class="chk"><input type="checkbox" data-sec="${k}"${off.has(k) ? "" : " checked"}> ${esc(n)}</label>`).join("")}</div></div>
    <label class="mnotes"><span>Analyst notes <span class="muted" style="font-weight:400">(optional; shown in the executive summary)</span></span><textarea id="ex-notes" rows="3" placeholder="Context, scope agreed with the client, conclusions you want to state in your own words…"></textarea></label>
    <div class="mft"><span class="small muted">${ico("clock")} Times in <b>${esc(TZ.label())}</b> (change it with “Show times in”)</span><span class="sp"></span>
      <button class="btn" data-a="xlsx" title="Every finding in scope with its evidence, paths, hosts, accounts, indicators, ATT&amp;CK and raw event fields, one sheet each">${ico("down")} Excel workbook</button><button class="btn" data-a="html">${ico("down")} Download HTML</button><button class="btn pri" data-a="open">${ico("print")} Open, print or save as PDF</button></div></div>`;
  document.body.appendChild(m);
  const close = () => { m.remove(); document.removeEventListener("keydown", esck, true); };
  const esck = e => { if (e.key === "Escape") { e.stopPropagation(); close(); } };
  document.addEventListener("keydown", esck, true);
  m.addEventListener("mousedown", e => { if (e.target === m) close(); });
  $("[data-x]", m).onclick = close;
  /* advanced settings: time range, severity, hosts and accounts */
  const adv = {from: null, to: null, sev: 0, hostEx: new Set(), acctEx: new Set()};
  const LISTS = {host: HOSTLIST(), acct: ACCTS()};
  const exOf = k => k === "host" ? adv.hostEx : adv.acctEx;
  const wallStr = us => us == null ? "" : new Date(TZ.wall(us)).toISOString().slice(0, 16);
  const fromStr = (s, end) => { if (!s) return null; const w = Date.parse(s + ":00Z"); return isNaN(w) ? null : TZ.fromWall(w) + (end ? 59999999 : 0); };
  const drawList = k => {
    const box = $(`.advl[data-k=${k}]`, m), q = $("input", box).value.trim().toLowerCase(), ex = exOf(k);
    const items = LISTS[k].filter(x => !q || x.label.toLowerCase().includes(q));
    $(".advi", box).innerHTML = items.slice(0, 400).map(x => `<label class="chk"><input type="checkbox" data-v="${esc(x.v)}"${ex.has(x.v) ? "" : " checked"}><span>${esc(x.label)}</span><span class="muted small">${num(x.n)}</span></label>`).join("") +
      (items.length > 400 ? `<div class="small muted" style="padding:4px 2px">${num(items.length - 400)} more: type to narrow the list</div>` : "") + (items.length ? "" : `<div class="small muted" style="padding:4px 2px">No match</div>`);
    $("[data-n]", box).textContent = ex.size ? `${num(LISTS[k].length - ex.size)} of ${num(LISTS[k].length)}` : `all ${num(LISTS[k].length)}`;
  };
  const advRead = () => { adv.from = fromStr($("#ex-from", m).value, false); adv.to = fromStr($("#ex-to", m).value, true); adv.sev = +$("#ex-sev", m).value; };
  const advWrite = () => { $("#ex-from", m).value = wallStr(adv.from); $("#ex-to", m).value = wallStr(adv.to); $("#ex-sev", m).value = String(adv.sev); drawList("host"); drawList("acct"); };
  const advSum = () => {
    advRead();
    const o = opts(true), sc = expScope(o);
    $("#ex-advs", m).innerHTML = sc.adv ? `<b>${num(sc.L.length)}</b> findings in scope · ${esc(scopeText(o))}` : `<span class="muted">All hosts, accounts, dates and severities</span>`;
  };
  $("#ex-advt", m).onclick = () => { const p = $("#ex-adv", m); p.hidden = !p.hidden; if (!p.hidden) advWrite(); };
  ["#ex-from", "#ex-to", "#ex-sev"].forEach(s => $(s, m).addEventListener("change", advSum));
  $$("input[name=ex-scope]", m).forEach(x => x.addEventListener("change", advSum));
  $$(".advl", m).forEach(box => {
    const k = box.dataset.k, ex = exOf(k);
    $("input[type=search]", box).addEventListener("input", debounce(() => drawList(k), 150));
    $(".advi", box).addEventListener("change", e => { const c = e.target.closest("[data-v]"); if (!c) return; if (c.checked) ex.delete(c.dataset.v); else ex.add(c.dataset.v); drawList(k); advSum(); });
    const vis = () => { const q = $("input[type=search]", box).value.trim().toLowerCase(); return LISTS[k].filter(x => !q || x.label.toLowerCase().includes(q)); };
    $("[data-all]", box).onclick = () => { vis().forEach(x => ex.delete(x.v)); drawList(k); advSum(); };
    $("[data-none]", box).onclick = () => { vis().forEach(x => ex.add(x.v)); drawList(k); advSum(); };
  });
  $("#ex-cur", m).onclick = () => {
    adv.from = FS.from; adv.to = FS.to; adv.sev = FS.sev; adv.hostEx = new Set(FS.hostEx); adv.acctEx = new Set(FS.acctEx);
    const a = $("input[name=ex-scope][value=all]", m); if (a) a.checked = true;
    advWrite(); advSum();
    if (FS.q) toast("The search text is not copied: use “Only the findings that match the current filters” to keep it.", 6000);
  };
  $("#ex-rst", m).onclick = () => { adv.from = adv.to = null; adv.sev = 0; adv.hostEx.clear(); adv.acctEx.clear(); advWrite(); advSum(); };
  const opts = quiet => {
    const o = {
      title: $("#ex-title", m).value.trim() || "Lateral movement investigation report", caseRef: $("#ex-case", m).value.trim(),
      author: $("#ex-author", m).value.trim(), org: $("#ex-org", m).value.trim(), cls: $("#ex-cls", m).value, min: +$("#ex-min", m).value,
      filtered: !!$("input[name=ex-scope][value=flt]:checked", m), notes: $("#ex-notes", m).value.trim(),
      secs: new Set($$("[data-sec]", m).filter(x => x.checked).map(x => x.dataset.sec)),
      adv: {from: adv.from, to: adv.to, sev: adv.sev, hostEx: new Set(adv.hostEx), acctEx: new Set(adv.acctEx)}
    };
    if (quiet) return o;
    try { localStorage.setItem(EXP_KEY, JSON.stringify({title: o.title, author: o.author, org: o.org, cls: o.cls, min: o.min, off: EXP_SECS.map(s => s[0]).filter(k => !o.secs.has(k))})); } catch (e) { /* ignore */ }
    return o;
  };
  const run = how => {
    const btn = $(`[data-a=${how}]`, m), lbl = btn.innerHTML;
    btn.disabled = true; btn.innerHTML = `<span class="spin"></span> Building…`;
    advRead();
    if (how === "xlsx") {
      const o = opts();
      setTimeout(() => expXlsx(o, p => { btn.innerHTML = `<span class="spin"></span> Building… ${Math.round(p * 100)}%`; }).then(blob => {
        const name = `LateralTrace_workbook_${fileSafe(o.caseRef || CASE)}.xlsx`;
        download(name, blob, blob.type);
        toast(`Saved ${name} (${fmtKB(blob.size)}) to your downloads folder.`, 6000);
        close();
      }).catch(err => { console.error(err); btn.disabled = false; btn.innerHTML = lbl; toast("Could not build the workbook: " + err.message, 8000); }), 30);
      return;
    }
    // let the button repaint before the (possibly long) build
    setTimeout(() => {
      let html, o;
      try { o = opts(); html = expBuild(o); }
      catch (err) { btn.disabled = false; btn.innerHTML = lbl; toast("Could not build the report: " + err.message, 8000); return; }
      const name = `LateralTrace_forensic-report_${fileSafe(o.caseRef || CASE)}.html`;
      const blob = new Blob([html], {type: "text/html"});
      if (how === "open") {
        const w = window.open(URL.createObjectURL(blob), "_blank");
        if (!w) { download(name, blob, "text/html"); toast("The browser blocked the new tab, so the report was downloaded instead. Open it and press Ctrl+P.", 7000); }
        else toast("Report opened in a new tab. Use its Print / Save as PDF button (or Ctrl+P).", 6000);
      } else { download(name, blob, "text/html"); toast(`Saved ${name} (${fmtKB(blob.size)}) to your downloads folder.`, 6000); }
      close();
    }, 30);
  };
  $("[data-a=html]", m).onclick = () => run("html");
  $("[data-a=xlsx]", m).onclick = () => run("xlsx");
  advSum();
  $("[data-a=open]", m).onclick = () => run("open");
  setTimeout(() => $("#ex-author", m).focus(), 30);
}
const fmtKB = n => n >= 1048576 ? (n / 1048576).toFixed(1) + " MB" : Math.max(1, Math.round(n / 1024)) + " KB";

/* the findings, paths, hosts and accounts an export covers: all, the current filters, and/or the
   dialog's advanced settings (time range, minimum severity, hosts, accounts) */
function expScope(o) {
  const A = o.adv || {};
  const adv = A.from != null || A.to != null || A.sev > 0 || !!(A.hostEx && A.hostEx.size) || !!(A.acctEx && A.acctEx.size);
  const from = A.from != null ? A.from : -Infinity, to = A.to != null ? A.to : Infinity, timed = A.from != null || A.to != null;
  const ok = f => f.s >= (A.sev || 0) && (!timed || (okTs(f.t) && f.t >= from && f.t <= to)) && !(A.hostEx && A.hostEx.has(f.h || "")) && !(A.acctEx && A.acctEx.has(acctOf(f)));
  const base = o.filtered ? FV() : F;
  const L = (adv ? base.filter(ok) : base.slice()).sort((a, b) => (okTs(a.t) ? a.t : 0) - (okTs(b.t) ? b.t : 0) || a.i - b.i);
  const limited = o.filtered || adv;
  const inL = new Set(L.map(f => f.i));
  const E = limited ? EDGES.filter(e => (e.f || []).some(i => inL.has(i))) : EDGES.slice();
  const EI = new Set(E.map(e => e.id));
  const lm = E.filter(lmEdge);
  const chains = (D.chains || []).filter(c => c.steps.some(s => EI.has(s.e)));
  const acctIn = new Set(L.map(acctOf).filter(Boolean));
  const ACC = (D.accounts || []).filter(a => !limited || acctIn.has(a.name));
  const hostIn = new Set(L.map(f => f.h).filter(Boolean));
  lm.forEach(e => { hostIn.add(nodeLabel(e.s)); hostIn.add(nodeLabel(e.t)); });
  const HS = HOSTS.filter(h => (!limited || hostIn.has(h.name)) && !(A.hostEx && A.hostEx.has(h.name)));
  const st = {F: L, lm, reached: new Set(lm.map(e => e.t)), failOnly: E.filter(e => e.ok + e.oth === 0 && e.fail > 0).length,
    accts: ACC.filter(a => a.ok > 0 && (a.meth || []).length), tech: new Set(), tac: new Set(), a: Infinity, b: -Infinity, sc: [0, 0, 0, 0, 0], methods: {}};
  for (const f of L) {
    st.sc[f.s]++;
    if (f.s >= 1) for (const t of f.m || []) { st.tech.add(t); ((D.mitre[t] || ["", ""])[1] || "").split(/\s*,\s*/).forEach(x => x && st.tac.add(x)); }
    if (f.s >= 2 && actTs(f)) { st.a = Math.min(st.a, f.t); st.b = Math.max(st.b, okTs(f.t2) ? f.t2 : f.t); }
  }
  if (st.a === Infinity) for (const f of L) if (okTs(f.t)) { st.a = Math.min(st.a, f.t); st.b = Math.max(st.b, f.t); }
  lm.forEach(e => { const x = st.methods[e.m] = st.methods[e.m] || {n: 0, ev: 0}; x.n++; x.ev += e.ok + e.oth; });
  return {L, inL, E, EI, lm, chains, ACC, HS, st, limited, adv, A};
}
/* what an export is limited to, in words */
function scopeText(o) {
  const A = o.adv || {}, p = [];
  if (o.filtered) {
    p.push("current filters: " + rangeLabel());
    if (FS.hostEx.size) p.push(plural(FS.hostEx.size, "host") + " excluded");
    if (FS.acctEx.size) p.push(plural(FS.acctEx.size, "account") + " excluded");
    if (FS.sev) p.push(SEVN[FS.sev] + " and above");
    if (FS.q) p.push("search “" + FS.q + "”");
  }
  if (A.from != null || A.to != null) p.push((A.from != null ? fmtTs(A.from, "dthm") : "start") + " → " + (A.to != null ? fmtTs(A.to, "dthm") : "end") + " " + TZ.short());
  if (A.sev > 0) p.push(SEVN[A.sev] + (A.sev < 4 ? " and above" : " only"));
  if (A.hostEx && A.hostEx.size) { const n = HOSTLIST().length; p.push(`${num(n - A.hostEx.size)} of ${plural(n, "host")}` + (n - A.hostEx.size <= 4 ? " (" + HOSTLIST().filter(h => !A.hostEx.has(h.v)).map(h => h.label).join(", ") + ")" : "")); }
  if (A.acctEx && A.acctEx.size) { const n = ACCTS().length; p.push(`${num(n - A.acctEx.size)} of ${plural(n, "account")}` + (n - A.acctEx.size <= 4 ? " (" + ACCTS().filter(a => !A.acctEx.has(a.v)).map(a => a.label).join(", ") + ")" : "")); }
  return p.join("; ");
}
/* investigation phases, as the analyzer's story groups them */
const PHASES = [
  ["Remote execution and tool transfer", ["psexec", "service", "wmi", "winrm", "task", "dcom", "remreg", "exec", "transfer", "powershell"], 2],
  ["Credential access and authentication attacks", ["cred", "kerberos", "ntlm", "auth"], 2],
  ["Remote access tools, tunnels and VPN", ["rat", "tunnel", "vpn"], 1],
  ["Account and group changes", ["account"], 2],
  ["Discovery", ["discovery"], 2],
  ["Defence evasion and security alerts", ["evasion", "defense"], 2]
];
const exitRoute = f => f.d === "out" && (isPublicIp(f.di) || (f.c === "transfer" && f.s >= 3) || f.c === "tunnel");

function expBuild(o) {
  const {L, inL, E, EI, lm, chains, ACC, HS, st, limited} = expScope(o);

  /* helpers */
  const refs = new Set();
  const R = id => { if (!byId.get(id)) return ""; refs.add(id); return `<a class="ref" href="#ev-${id}">#${id}</a>`; };
  const T = (t, mode) => okTs(t) ? esc(fmtTs(t, mode)) : "–";
  // date over time, for narrow columns
  const T2 = (t, sec) => okTs(t) ? `<span class="nowrap">${esc(fmtTs(t, "date"))}</span><br><span class="nowrap">${esc(fmtTs(t, sec ? "time" : "hm"))}</span>` : "–";
  const sev = s => `<span class="sev s${s}">${SEVN[s]}</span>`;
  const seg = s => {
    const tk = x => esc(x).replace(/\u0001(-?\d+)\u0001/g, (q, v) => `<span class="ts">${esc(fmtTs(+v, "dthm"))}</span>`).replace(/\n/g, "<br>");
    if (s.r != null) return (s.t && !/^#\d+$/.test(s.t) ? esc(s.t) + " " : "") + R(s.r);
    if (s.b != null) return `<b>${tk(s.b)}</b>`;
    return tk(s.t || "");
  };
  const strip = html => html.replace(/<span class="acc">/g, "<b>").replace(/<\/span>/g, "</b>");
  const tbl = (head, rows, cls) => rows.length ? `<table class="${cls || ""}"><thead><tr>${head.map(h => `<th>${h}</th>`).join("")}</tr></thead><tbody>${rows.join("")}</tbody></table>` : `<p class="muted">None.</p>`;
  const tr = cells => `<tr>${cells.map(c => `<td>${c}</td>`).join("")}</tr>`;
  const top = (L2, n) => (L2 || []).slice(0, n).map(x => `${esc(x[0])}${x[1] > 1 ? ` <span class="muted">×${num(x[1])}</span>` : ""}`).join("<br>") + ((L2 || []).length > n ? `<br><span class="muted">+${(L2 || []).length - n} more</span>` : "");
  const fname = i => { const fi = FILES[i]; return fi ? fi.path.split(/[\\/]/).pop() : "?"; };
  // evidence item (numbered in "Scope and evidence") plus row, or line for line-based formats,
  // or "<log> record <id>" for event logs read natively
  const loc = f => { if (!f.ev) return ""; const fi = FILES[f.ev.f];
    if (isNat(fi)) { const lg = evPos(fi, f.ev.row, f.ev.line); return `E${f.ev.f + 1}` + (lg ? ` ${lg}` : ""); }
    return `E${f.ev.f + 1}` + (f.ev.row ? ` row ${num(f.ev.row)}` : f.ev.line ? ` line ${num(f.ev.line)}` : ""); };
  const toc = [];
  let secN = 0, body = "";
  const open = (id, title, appendix) => { const n = appendix ? "" : String(++secN); toc.push([id, n, title]); return `<section id="s-${id}"><h1>${n ? `<span class="n">${n}</span>` : ""}${esc(title)}</h1>`; };
  const has = k => o.secs.has(k);
  const tzl = esc(TZ.label());
  const headText = headline(st, lm, L, L.length === F.length ? D.peak : null);

  /* figures, numbered in order of appearance */
  let figN = 0;
  const figure = (svg, cap) => svg ? `<figure>${svg}<figcaption><b>Figure ${++figN}.</b> ${cap}</figcaption></figure>` : "";
  const refsOf = (fs, n) => fs.slice().sort((a, b) => b.s - a.s || (a.t || 0) - (b.t || 0)).slice(0, n || 3).map(f => R(f.i)).join(" ");
  const fa = D.first && byId.get(D.first.id), faIn = fa && inL.has(fa.i);
  const mapEntry = faIn ? (lm.find(e => (e.f || []).includes(fa.i)) || {}).s : null;

  /* 1 executive summary */
  if (has("exec")) {
    const gl = [];
    const row = (k, v, ev) => gl.push(`<tr><th>${k}</th><td>${v || `<span class="muted">None identified</span>`}</td><td>${ev || ""}</td></tr>`);
    row("Initial access", faIn ? `${esc(D.first.label)}: ${esc(fa.n)} on <b>${esc(fa.h)}</b>${srcOf(fa) ? ` from <b>${esc(srcOf(fa))}</b>` : ""}${acctOf(fa) ? ` as <b>${esc(acctOf(fa))}</b>` : ""}, <span class="ts">${T(fa.t)}</span>` : "", faIn ? R(fa.i) : "");
    const pub = new Map();
    for (const f of L) if (f.d === "in" && f.o === "success" && isPublicIp(f.si)) { const x = pub.get(f.si) || {n: 0, hosts: new Set(), fs: []}; x.n += f.cnt || 1; if (f.h) x.hosts.add(f.h); if (x.fs.length < 3 || f.s > x.fs[0].s) x.fs.push(f); pub.set(f.si, x); }
    const pubL = [...pub].sort((a, b) => b[1].n - a[1].n);
    row("Access from the internet", pubL.length ? `${plural(pubL.length, "public address", "public addresses")} with successful inbound access: ${pubL.slice(0, 5).map(([ip, x]) => `<span class="mono">${esc(ip)}</span> <span class="muted">(${num(x.n)} on ${esc([...x.hosts].slice(0, 3).join(", "))})</span>`).join("; ")}${pubL.length > 5 ? "; …" : ""}` : "", refsOf(pubL.flatMap(x => x[1].fs)));
    const brute = L.filter(f => f.r === "COR-BRUTE" && f.s >= 2);
    row("Password guessing", brute.length ? `${plural(brute.length, "burst")} of failed logons from ${plural(new Set(brute.map(srcOf).filter(Boolean)).size, "source")} against ${plural(new Set(brute.map(f => f.h)).size, "host")}` : "", refsOf(brute));
    const ms = Object.entries(st.methods).sort((a, b) => b[1].n - a[1].n);
    row("Lateral movement", lm.length ? `<b>${plural(st.reached.size, "host")}</b> reached over ${plural(lm.length, "path")}${st.a !== Infinity ? `, <span class="ts">${T(st.a, "dthm")}</span> → <span class="ts">${T(st.b, "dthm")}</span>` : ""}. Methods: ${ms.slice(0, 6).map(([m, x]) => `<span class="dot" style="background:${mColor(m)}"></span>${esc(m)} (${num(x.n)})`).join(", ")}${ms.length > 6 ? ", …" : ""}` : "", refsOf(lm.map(e => byId.get((e.f || [])[0])).filter(f => f && inL.has(f.i))));
    const ch = chains.map(c => c.steps.filter(x => EDGE.get(x.e))).filter(x => x.length).sort((a, b) => b.length - a.length);
    row("Pivot chains", ch.length ? `${plural(ch.length, "chain")}; the longest: ${[nodeLabel(EDGE.get(ch[0][0].e).s)].concat(ch[0].map(x => nodeLabel(EDGE.get(x.e).t))).map(esc).join(" → ")} (${plural(ch[0].length, "hop")})` : "", ch.length ? ch[0].filter(x => x.f != null).slice(0, 4).map(x => R(x.f)).join(" ") : "");
    const acc = st.accts.slice().sort((a, b) => b.sev - a.sev || b.hosts.length - a.hosts.length);
    row("Accounts used remotely", acc.length ? `${plural(acc.length, "account")}: ${acc.slice(0, 5).map(a => `<b>${esc(a.name)}</b> <span class="muted">(${plural(a.hosts.length, "host")}${a.admin ? ", admin logons" : ""}${a.created ? ", created" : ""}${a.priv ? ", privileged group" : ""})</span>`).join("; ")}${acc.length > 5 ? "; …" : ""}` : "", "");
    for (const [name, cats, min] of PHASES) {
      const x = L.filter(f => cats.includes(f.c) && f.s >= min);
      if (!x.length && (name === "Discovery" || name === "Account and group changes")) continue;
      const by = new Map(); x.forEach(f => by.set(f.n, (by.get(f.n) || 0) + (f.cnt || 1)));
      row(esc(name), x.length ? `${plural(x.length, "finding")}: ${[...by].sort((a, b) => b[1] - a[1]).slice(0, 3).map(([n, c]) => `${esc(n)}${c > 1 ? ` <span class="muted">×${num(c)}</span>` : ""}`).join("; ")}${by.size > 3 ? "; …" : ""}` : "", refsOf(x));
    }
    const ex = L.filter(f => f.s >= 1 && exitRoute(f));
    row("Exit routes and outbound access", ex.length ? `${plural(ex.length, "outbound event")} towards public addresses, tunnels or transfer tools, from ${esc([...new Set(ex.map(f => f.h))].slice(0, 4).join(", "))}` : "", refsOf(ex));
    const lastM = L.filter(f => f.s >= 2 && okTs(f.t)).pop();
    row("Last significant activity", lastM ? `${esc(lastM.n)} on <b>${esc(lastM.h)}</b>, <span class="ts">${T(lastM.t)}</span>` : "", lastM ? R(lastM.i) : "");
    body += open("exec", "Executive summary") + `<p class="lead"><b>${esc(headText)}.</b> ${strip(heroLead(st))}</p>` +
      `<div class="kpis">${[
        [num(st.reached.size), "hosts reached by lateral movement"], [num(lm.length), "distinct source → target paths"], [num(st.accts.length), "accounts used remotely"],
        [num(st.sc[4]), "critical findings"], [num(st.sc[3]), "high findings"], [num(st.tech.size), "ATT&CK techniques"],
        [st.a !== Infinity ? esc(spanText(Math.max(0, st.b - st.a)) || "0 s") : "–", "activity window (medium+)"], [num(L.length), "findings in scope"]
      ].map(k => `<div><b>${k[0]}</b><span>${k[1]}</span></div>`).join("")}</div>` +
      (o.notes ? `<div class="note"><h3>Analyst notes</h3><p>${esc(o.notes).replace(/\n/g, "<br>")}</p></div>` : "") +
      (limited ? `<p class="callout">This report is limited to the findings that match: ${esc(scopeText(o))}. Paths, hosts, accounts and indicators follow the same scope.</p>` : "") +
      `<h2>Incident at a glance</h2><table class="glance"><thead><tr><th>Aspect</th><th>What the evidence shows</th><th>Evidence</th></tr></thead><tbody>${gl.join("")}</tbody></table>` +
      (lm.length ? `<h2>Propagation map</h2>` + figure(figMap(lm, {entry: mapEntry}), "Hosts reached by lateral movement, left to right in the order they were reached. Line colour: access method; width: number of successful logons; dashed: seen on one side only (inferred)." + (mapEntry ? " The orange outline marks the first access." : "")) : "") +
      `<h2>Activity over time</h2>` + (figure(figActivity(L), `Findings of medium severity or higher over time, by severity (${tzl}).`) || `<p class="muted">Too few timestamped findings to chart.</p>`) +
      `<h2>Findings by severity</h2>` + figSevBar(st.sc) + tbl(["Severity", "Findings", "Share"], [4, 3, 2, 1, 0].map(s => tr([sev(s), num(st.sc[s]), L.length ? (100 * st.sc[s] / L.length).toFixed(1) + " %" : "–"])), "narrow") + `</section>`;
  }

  /* 2 scope and evidence */
  if (has("scope")) {
    body += open("scope", "Scope and evidence") +
      `<p>The analysis covers ${srcCount()} with ${num(META.rows)} events in total, recorded between <b>${T(META.min, "dthm")}</b> and <b>${T(META.max, "dthm")}</b> (${tzl}). Hosts that have no evidence item of their own appear only through the evidence of other hosts.</p>` +
      `<h2>Evidence items</h2>` + tbl(["#", "File", "Format", "Host", "Events", "Size", "First event", "Last event", "Parse errors"],
        FILES.map((fi, i) => tr([`E${i + 1}`, `<b>${esc(fi.path.split(/[\\/]/).pop())}</b><div class="path">${esc(fi.path)}</div>`, esc(fi.format), esc(fi.host) + (fi.host_source ? `<div class="muted small">${esc(fi.host_source)}</div>` : ""), num(fi.rows), human(fi.size || 0), T(fi.min, "dthm"), T(fi.max, "dthm"), fi.errors ? `<span class="bad">${num(fi.errors)}</span>` : "0"])), "small") +
      FILES.map((fi, i) => (fi.facts || []).length ? `<h3>E${i + 1}: details of the image</h3>` + tbl(["Property", "Value"], fi.facts.map(x => tr([esc(x[0]), `<span class="path">${esc(x[1])}</span>`])), "narrow") : "").join("") +
      FILES.map((fi, i) => { const a = (fi.arts || []).filter(x => x[1]), none = (fi.arts || []).filter(x => !x[1]).map(x => x[0]);
        return a.length ? `<h3>E${i + 1}: artifacts read</h3>` + tbl(["Artifact", "Files", "Records", "Unreadable", "Earliest", "Latest"], a.map(x => tr([esc(x[0]), num(x[1]), num(x[3]), x[4] ? `<span class="bad">${num(x[4])}</span>` : "0", x[5] ? T(x[5], "dthm") : "", x[6] ? T(x[6], "dthm") : ""])), "small") +
          (none.length ? `<p class="small muted">Looked for and not found: ${esc(none.join("; "))}.</p>` : "") : ""; }).join("") +
      ((D.net || []).length ? `<h2>Host network configuration</h2><p>Read from each host's own registry (Tcpip\\Parameters\\Interfaces). Events from a host's own address are local activity; connections from a default gateway may hide the real source behind NAT.</p>` +
        tbl(["Address", "Host", "Role"], D.net.map(n => tr([`<span class="mono">${esc(n.ip)}</span>`, esc(n.host), n.kind === "gateway" ? "default gateway" : "own address"])), "narrow") : "") +
      `<h2>Time reference</h2><p>All times in this report are shown in <b>${tzl}</b>. ${srcTime()}. LateralTrace converts times for display only, so the evidence values are unchanged. Appendix B gives, for every finding cited, its ${srcWhere()}.</p>` +
      ((D.tz || []).length ? `<p>The hosts' own time zone settings, read from their registry, are listed below. Windows records event times in UTC whatever this setting is, so events from hosts in different zones are compared on one time line.</p>` +
        tbl(["Host", "Windows time zone", "Standard offset", "Read from"], D.tz.map(z => tr([`<b>${esc(z[0])}</b>`, esc(z[1]), `<span class="mono">${esc(z[2])}</span>`, esc(z[3])])), "narrow") : "") + `</section>`;
  }

  /* 3 methodology */
  if (has("method")) {
    const hows = {}; (D.res || []).forEach(r => hows[r.how || "evidence"] = (hows[r.how || "evidence"] || 0) + 1);
    body += open("method", "Methodology") +
      `<p>The evidence was processed with <b>${esc(META.tool || "LateralTrace")} ${esc(META.version || "")}</b> on ${T(META.generated, "dthm")} (${tzl}) in ${(+META.elapsed || 0).toFixed(1)} s. LateralTrace reads plaso output (dynamic CSV, l2tcsv, json_line and .plaso storage), disk images, collected artifact files and Windows event logs (.evtx) directly, and applies ${num((D.rules || []).length)} documented detection rules for remote access and lateral movement on Windows and Linux.${srcKinds().img ? " Disk images were read with its built-in image and NTFS readers, including volume shadow copies, without mounting them; the images were opened for reading only." : ""}${srcKinds().img || srcKinds().col ? " Registry hives were read together with their transaction logs." : ""}${srcKinds().logs ? " Event logs were read with its built-in EVTX reader, which renders each record as Windows\u2019 own event log API does; records still intact in unused space of a log (left by clearing or overwriting) are recovered and marked as recovered." : ""}</p>` +
      `<ol class="steps">
        <li><b>Detection.</b> Each event-log record, registry value, prefetch entry, log line and shell-history entry is matched against the rules (Appendix A). Every match keeps where it was found (${srcWhere()}) and its original fields.</li>
        <li><b>Normalisation.</b> Host names, accounts (DOMAIN\\user, UPN) and addresses are normalised; machine-account logons (${num(META.machine_logons)}) are counted but not reported as lateral movement.${META.dup_records ? ` ${num(META.dup_records)} findings from event-log records that appear more than once in the input were counted once.` : ""}</li>
        <li><b>Address resolution.</b> IP addresses are linked to host names when events name both (${num(hows.evidence || 0)}), from a host's own interface configuration (${num(hows.interface || 0)}), or per event by the name seen within 12 hours when an address changed hands (${num(hows.time || 0)}).</li>
        <li><b>Correlation.</b> Logon sessions are rebuilt from logon IDs; brute force and password spraying are detected as bursts of failures; source and target evidence is joined into one movement graph; time-ordered pivot chains are reconstructed through that graph.</li>
        <li><b>Reporting.</b> Findings are graded informational to critical. This document cites findings as <span class="mono">#number</span>; Appendix B maps each to its evidence.</li></ol>` +
      (META.command ? `<p class="small">Command line: <span class="mono">${esc(META.command)}</span></p>` : "") +
      `<p class="small muted">Automated results support, and do not replace, examination of the original evidence. Key findings should be confirmed against the source artefacts before they are relied on.</p></section>`;
  }

  /* 4 key findings */
  if (has("key")) {
    const keyIds = (D.key || []).filter(i => inL.has(i));
    const seen = new Set(keyIds);
    for (const f of L) { if (keyIds.length >= 40) break; if (f.s >= 3 && !seen.has(f.i)) { keyIds.push(f.i); seen.add(f.i); } }
    const KF = keyIds.map(i => byId.get(i)).filter(Boolean).sort((a, b) => (a.t || 0) - (b.t || 0));
    body += open("key", "Key findings and evidence") +
      `<p>The most significant findings, in time order. ${KF.length > 25 ? "The first 25 are described in detail below the table." : "Each is described in detail below the table."}</p>` +
      tbl(["Ref", `Time (${esc(TZ.short())})`, "Severity", "Finding", "Host", "Source", "Account"], KF.map(f => tr([R(f.i), `<span class="nowrap">${T(f.t)}</span>`, sev(f.s), esc(f.n) + (f.cnt > 1 ? ` <span class="muted">×${num(f.cnt)}</span>` : ""), esc(f.h), esc(srcOf(f)), esc(acctOf(f))])), "small") +
      KF.slice(0, 25).map(f => {
        const kv = [["Time", T(f.t, "full") + (okTs(f.t2) ? " → " + T(f.t2, "full") : "")], ["Host", esc(f.h)], ["Direction", esc(DIRN[f.d] || f.d || "")], ["Source", esc(srcOf(f))],
          ["Destination", esc(f.di ? f.di + (f.dh ? " (" + f.dh + ")" : "") : f.dh || "")], ["Account", esc(acctOf(f) || userOf(f))], ["Logon type", f.ty ? esc(f.ty + " – " + (LT[f.ty] || "")) : ""],
          ["Method", esc(f.me || "")], ["Outcome", esc(f.o || "")], ["Process", f.p && f.p !== "-" ? `<span class="mono">${esc(f.p)}</span>` : ""], ["Command line", f.cl ? `<span class="mono">${esc(f.cl.slice(0, 600))}</span>` : ""],
          ["Target", esc(f.tg || "")], ["Detail", esc(tsTok(f.x || ""))], ["ATT&CK", esc((f.m || []).map(t => t + " " + ((D.mitre[t] || [""])[0] || "")).join("; "))],
          ["Rule", `<span class="mono">${esc(f.r)}</span> – ${esc((RULE[f.r] || {}).title || "")}`], ["Evidence", loc(f) + (f.ev ? ` <span class="muted">(${esc(fname(f.ev.f))})</span>` : "") + (f.ev && f.ev.ls ? `<div class="mono small">${esc(f.ev.ls)}</div>` : "") + (f.ev && f.ev.tsd ? `<div class="muted small">${esc(f.ev.tsd)}${f.ev.par ? " · parser " + esc(f.ev.par) : ""}</div>` : "")]];
        // the most telling original fields only (the interactive report keeps all of them)
        const RAWK = ["message", "desc", "short", "strings", "key_path", "values", "filename", "display_name", "body", "command", "source_long", "timestamp_desc"];
        const raw0 = rawOf(f).filter(r => r[1] && r[1] !== "-");
        const pick = raw0.filter(r => RAWK.includes(String(r[0]).toLowerCase()));
        const raw = (pick.length ? pick : raw0).slice(0, 5);
        return `<div class="fcard"><div class="fh">${sev(f.s)}<b>${R(f.i)} ${esc(f.n)}</b></div><dl>${kv.filter(x => x[1]).map(x => `<dt>${x[0]}</dt><dd>${x[1]}</dd>`).join("")}</dl>` +
          (f.why && f.why.length ? `<div class="why"><b>Why it matters:</b> ${f.why.map(w => esc(tsTok(w))).join(" · ")}</div>` : "") +
          (raw.length ? `<details open><summary>${isNat(FILES[(f.ev || {}).f]) ? "Original fields" : "Original plaso fields"}</summary><table class="raw">${raw.map(r => `<tr><th>${esc(r[0])}</th><td>${esc(String(r[1]).slice(0, 500))}${String(r[1]).length > 500 ? "…" : ""}</td></tr>`).join("")}</table></details>` : "") + `</div>`;
      }).join("") + `</section>`;
  }

  /* 5 attack path */
  if (has("path")) {
    const fa = D.first && byId.get(D.first.id);
    const node = id => { const ni = nodeInfo(id); return `<span class="nd ${ni.kind === "internet" ? "ext" : ""}"><b>${esc(ni.label)}</b><small>${esc(ni.ip && ni.ip !== ni.label ? ni.ip : KINDNAME[ni.kind] || "")}</small></span>`; };
    body += open("path", "Attack path and lateral movement") +
      (fa && inL.has(fa.i) ? `<h2>First access</h2><p>${esc(D.first.label)}: ${esc(fa.n)} on <b>${esc(fa.h)}</b>${srcOf(fa) ? ` from <b>${esc(srcOf(fa))}</b>` : ""}${acctOf(fa) ? ` as <b>${esc(acctOf(fa))}</b>` : ""} at <span class="ts">${T(fa.t)}</span> ${R(fa.i)}.</p>` : "") +
      (chains.length ? `<h2>Pivot chains</h2><p>Each chain is a time-ordered path: every hop starts after the previous hop reached its source host.</p>` + chains.slice(0, 10).map((c, k) => {
        const st0 = c.steps.filter(s => EDGE.get(s.e));
        if (!st0.length) return "";
        let h = `<div class="chain"><div class="ch">Chain ${k + 1} · ${plural(st0.length, "hop")} · ${T(st0[0].t, "dthm")} → ${T(st0[st0.length - 1].t, "dthm")}</div><div class="cflow">${node(EDGE.get(st0[0].e).s)}`;
        for (const s of st0) { const e = EDGE.get(s.e), u = (e.users || [])[0]; h += `<span class="hop"><i style="background:${mColor(e.m)};color:${mColor(e.m)}"></i><b>${esc(e.m)}</b><small>${T(s.t, "dthm")}${u ? "<br>" + esc(u[0]) : ""}</small>${s.f != null ? R(s.f) : ""}</span>${node(e.t)}`; }
        return h + `</div></div>`;
      }).join("") : "") +
      (has("exec") && lm.length ? `<p class="small muted">The propagation map is in the executive summary (Figure 1).</p>` : lm.length ? `<h2>Propagation map</h2>` + figure(figMap(lm, {entry: mapEntry}), "Hosts reached by lateral movement, left to right in the order they were reached. Line colour: access method; width: number of successful logons; dashed: inferred.") : "") +
      `<h2>Host activity over time</h2>` + (figure(figLanes(L, lm), `Findings of medium severity or higher per host over time (bar colour: highest severity in that interval); triangles mark when lateral movement reached the host (colour: method). ${tzl}.`) || `<p class="muted">No findings of medium severity or higher with a host and time.</p>`) +
      `<h2>Source → target paths</h2><p>${plural(lm.length, "path")} carried successful remote access${st.failOnly ? `; another ${plural(st.failOnly, "path")} had failed attempts only` : ""}. Paths marked <i>inferred</i> are seen on one side only.</p>` +
      tbl(["Source", "Target", "Method", "OK", "Failed", "Accounts", "First", "Last", "Ref"], lm.slice().sort((a, b) => a.first - b.first).slice(0, 300).map(e => tr([esc(nodeLabel(e.s)), esc(nodeLabel(e.t)), `<span class="dot" style="background:${mColor(e.m)}"></span>${esc(e.m)}${e.inf ? " <i class='muted'>inferred</i>" : ""}`,
        num(e.ok + e.oth), e.fail ? num(e.fail) : "", top(e.users, 3), `<span class="nowrap">${T(e.first, "dthm")}</span>`, `<span class="nowrap">${T(e.last, "dthm")}</span>`, (e.f || []).length ? R(e.f[0]) : ""])), "small") +
      (lm.length > 300 ? `<p class="muted small">The first 300 of ${num(lm.length)} paths are listed.</p>` : "") + `</section>`;
  }

  /* activity by phase: distinct findings per phase, with where and when */
  if (has("phases")) {
    const blocks = [];
    const group = (fs, cap) => {
      const by = new Map();
      for (const f of fs) { const x = by.get(f.n) || {n: f.n, c: 0, s: 0, hosts: new Set(), accts: new Set(), a: Infinity, b: -Infinity, fs: []}; x.c += f.cnt || 1; x.s = Math.max(x.s, f.s); if (f.h) x.hosts.add(f.h); const ac = acctOf(f); if (ac) x.accts.add(ac); if (okTs(f.t)) { x.a = Math.min(x.a, f.t); x.b = Math.max(x.b, okTs(f.t2) ? f.t2 : f.t); } x.fs.push(f); by.set(f.n, x); }
      const rows = [...by.values()].sort((a, b) => b.s - a.s || a.a - b.a);
      return tbl(["Finding", "Severity", "Count", "Hosts", "Accounts", "First", "Last", "Evidence"], rows.slice(0, cap).map(x => tr([esc(x.n), sev(x.s), num(x.c), esc([...x.hosts].slice(0, 4).join(", ") + (x.hosts.size > 4 ? ` +${x.hosts.size - 4}` : "")),
        esc([...x.accts].slice(0, 3).join(", ") + (x.accts.size > 3 ? ` +${x.accts.size - 3}` : "")), T2(x.a), T2(x.b), refsOf(x.fs)])), "small phase") +
        (rows.length > cap ? `<p class="muted small">The ${cap} most significant of ${num(rows.length)} kinds of finding are listed.</p>` : "");
    };
    for (const [name, cats, min] of PHASES) {
      const x = L.filter(f => cats.includes(f.c) && f.s >= min);
      if (x.length) blocks.push(`<h2>${esc(name)}</h2>` + group(x, 40));
    }
    const ex = L.filter(f => f.s >= 1 && exitRoute(f));
    if (ex.length) blocks.push(`<h2>Exit routes and outbound access</h2>` + group(ex, 40));
    body += open("phases", "Activity by phase") + `<p>Findings grouped by what they show, each kind of finding once with how often, where and when it was seen. ${PHASES.map(p => p[2]).includes(1) ? "Remote access tools are listed from low severity; the other phases from medium severity." : ""}</p>` +
      (blocks.length ? blocks.join("") : `<p class="muted">No findings of medium severity or higher in these phases.</p>`) + `</section>`;
  }

  /* 6 timeline */
  if (has("timeline")) {
    const TL = L.filter(f => f.s >= o.min && okTs(f.t)), CAP = 1500;
    let day = null;
    const rows = [];
    for (const f of TL.slice(0, CAP)) {
      const d = fmtTs(f.t, "long");
      if (d !== day) { day = d; rows.push(`<tr class="day"><td colspan="7">${esc(d)}</td></tr>`); }
      // the timeline cites its evidence directly, so Appendix B stays an index of the findings cited elsewhere
      rows.push(tr([`<span class="nowrap mono">${T(f.t, "time")}</span>`, sev(f.s), esc(f.h), esc(f.n) + (f.cnt > 1 ? ` <span class="muted">×${num(f.cnt)}</span>` : ""), esc(srcOf(f)), esc(acctOf(f)), `<span class="mono small">#${f.i}<br><span class="loc">${loc(f)}</span></span>`]));
    }
    body += open("timeline", "Timeline of significant events") + `<p>${plural(TL.length, "finding")} of ${SEVN[o.min]} severity or higher, in ${tzl}.${TL.length > CAP ? ` The first ${num(CAP)} are listed; the interactive report has all of them.` : ""}</p>` +
      tbl(["Time", "Severity", "Host", "Event", "Source", "Account", "Finding / evidence"], rows, "small tl") + `</section>`;
  }

  /* 7 hosts */
  if (has("hosts")) {
    const hs = HS.slice().sort((a, b) => b.sev[4] - a.sev[4] || b.sev[3] - a.sev[3] || (b.ins.length + b.outs.length) - (a.ins.length + a.outs.length)).slice(0, 80);
    body += open("hosts", "Hosts") + `<p>${plural(HS.length, "host")} appear in the evidence${HS.length > 80 ? "; the 80 most significant are listed" : ""}.</p>` +
      tbl(["Host", "First seen", "Last seen", "Inbound from", "Outbound to", "Findings (C / H / M)"], hs.map(h => tr([`<b>${esc(h.name)}</b>${(h.roles || []).length ? `<div class="muted small">${esc(h.roles.join("; "))}</div>` : ""}${(h.aliases || []).length ? `<div class="muted small">aka ${esc(h.aliases.slice(0, 4).join(", "))}</div>` : ""}`,
        `<span class="nowrap">${T(h.first, "dthm")}</span>`, `<span class="nowrap">${T(h.last, "dthm")}</span>`, top(h.ins, 4), top(h.outs, 4), `${num(h.sev[4])} / ${num(h.sev[3])} / ${num(h.sev[2])}`])), "small") + `</section>`;
  }

  /* 8 accounts */
  if (has("accounts")) {
    const as = ACC.filter(a => a.ok > 0 || a.sev >= 2).sort((a, b) => b.sev - a.sev || b.hosts.length - a.hosts.length || b.ok - a.ok).slice(0, 80);
    body += open("accounts", "Accounts") + `<p>Accounts with successful remote logons or significant findings${as.length >= 80 ? " (the 80 most significant)" : ""}.</p>` +
      tbl(["Account", "Flags", "OK / failed", "Hosts", "Sources", "Methods"], as.map(a => tr([`<b>${esc(a.name)}</b>`, esc([a.admin ? "admin logons" : "", a.created ? "created" : "", a.priv ? "added to privileged group" : ""].filter(Boolean).join(", ")),
        `${num(a.ok)} / ${num(a.fail)}`, top(a.hosts, 4), top(a.srcs, 3), top(a.meth, 3)])), "small") + `</section>`;
  }

  /* 9 indicators */
  if (has("ioc")) {
    const own = new Map((D.net || []).map(n => [n.ip, n]));
    const resN = new Map((D.res || []).map(r => [r.ip, r.names.map(x => x[0])]));
    const ips = new Map();
    const addIp = (ip, f) => {
      if (!ip || ip === "-" || /^(127\.|::1$|0\.0\.0\.0)/.test(ip)) return;
      const x = ips.get(ip) || {ip, n: 0, a: Infinity, b: -Infinity, hosts: new Set(), s: 0, ref: f.i};
      x.n++; if (okTs(f.t)) { x.a = Math.min(x.a, f.t); x.b = Math.max(x.b, f.t); } if (f.h) x.hosts.add(f.h); if (f.s > x.s) { x.s = f.s; x.ref = f.i; }
      ips.set(ip, x);
    };
    const RE_IP = /\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b/g, RE_URL = /\b(?:https?|ftp):\/\/[^\s'"<>)]+/gi;
    const urls = new Map(), cmds = new Map(), files = new Map(), persist = [];
    for (const f of L) {
      if (f.s < 2) continue;
      addIp(f.si, f); if (f.d === "out") addIp(f.di, f);
      for (const m of (f.cl || "").match(RE_IP) || []) addIp(m, f);
      for (const u of (f.cl || "").match(RE_URL) || []) if (!urls.has(u)) urls.set(u, f);
      if (f.cl && f.s >= 3 && !cmds.has(f.cl)) cmds.set(f.cl, f);
      if (f.p && f.p !== "-" && f.s >= 3 && /cred|psexec|transfer|tunnel|exec|rat|discovery|service|powershell/.test(f.c) && !files.has(f.p.toLowerCase())) files.set(f.p.toLowerCase(), f);
      if (/^SVC-|^SEC-TASK|^SEC-ACCOUNT|^SEC-GROUP/.test(f.r) && persist.length < 120) persist.push(f);
    }
    const IP = [...ips.values()].sort((a, b) => b.s - a.s || b.n - a.n).slice(0, 150);
    const tried = ACC.filter(a => !a.ok && a.fail > 0).sort((a, b) => b.fail - a.fail);
    body += open("ioc", "Indicators of compromise") + `<p>Observables taken from findings of medium severity or higher. Review each one before sharing it: internal addresses and administrator accounts can be legitimate.</p>` +
      `<h2>Network addresses</h2>` + tbl(["Address", "Type", "Known as", "Findings", "Hosts", "First", "Last", "Ref"], IP.map(x => tr([`<span class="mono">${esc(x.ip)}</span>`,
        own.has(x.ip) ? (own.get(x.ip).kind === "gateway" ? "gateway of " + esc(own.get(x.ip).host) : "own address of " + esc(own.get(x.ip).host)) : isPublicIp(x.ip) ? "<b>public</b>" : "internal",
        esc((resN.get(x.ip) || []).slice(0, 3).join(", ")), num(x.n), esc([...x.hosts].slice(0, 3).join(", ")), `<span class="nowrap">${T(x.a, "dthm")}</span>`, `<span class="nowrap">${T(x.b, "dthm")}</span>`, R(x.ref)])), "small") +
      (urls.size ? `<h2>URLs in command lines</h2>` + tbl(["URL", "Host", "Ref"], [...urls].slice(0, 60).map(([u, f]) => tr([`<span class="mono">${esc(u)}</span>`, esc(f.h), R(f.i)])), "small") : "") +
      `<h2>Accounts used for remote access</h2>` + tbl(["Account", "Successful", "Failed", "Hosts", "Flags"], st.accts.slice().sort((a, b) => b.sev - a.sev || b.ok - a.ok).slice(0, 60).map(a => tr([`<b>${esc(a.name)}</b>`, num(a.ok), num(a.fail), top(a.hosts, 3), esc([a.admin ? "admin" : "", a.created ? "created" : "", a.priv ? "privileged group" : ""].filter(Boolean).join(", "))])), "small") +
      (tried.length ? `<p class="small"><b>Targeted by failed logons only:</b> ${tried.slice(0, 40).map(a => `${esc(a.name)} <span class="muted">(${num(a.fail)})</span>`).join(", ")}${tried.length > 40 ? ` and ${tried.length - 40} more` : ""}.</p>` : "") +
      (persist.length ? `<h2>Persistence: services, tasks and accounts</h2>` + tbl(["Time", "Host", "Finding", "Image / target", "Ref"], persist.map(f => tr([`<span class="nowrap">${T(f.t, "dthm")}</span>`, esc(f.h), esc(f.n), `<span class="mono">${esc(f.p && f.p !== "-" ? f.p : f.tg || "")}</span>`, R(f.i)])), "small") : "") +
      (files.size ? `<h2>Tools and binaries</h2>` + tbl(["Path", "Host", "Finding", "Ref"], [...files.values()].slice(0, 80).map(f => tr([`<span class="mono">${esc(f.p)}</span>`, esc(f.h), esc(f.n), R(f.i)])), "small") : "") +
      (cmds.size ? `<h2>Command lines (high and critical)</h2>` + tbl(["Command line", "Host", "Ref"], [...cmds].slice(0, 60).map(([c, f]) => tr([`<span class="mono">${esc(c.slice(0, 500))}</span>`, esc(f.h), R(f.i)])), "small") : "") + `</section>`;
  }

  /* 10 ATT&CK */
  if (has("attack")) {
    const tq = new Map();
    for (const f of L) if (f.s >= 1) for (const t of f.m || []) { const x = tq.get(t) || {t, n: 0, hosts: new Set(), a: Infinity, ref: f.i, s: 0}; x.n++; if (f.h) x.hosts.add(f.h); if (okTs(f.t)) x.a = Math.min(x.a, f.t); if (f.s > x.s) { x.s = f.s; x.ref = f.i; } tq.set(t, x); }
    const order = D.tactics || [];
    const tacOf = t => ((D.mitre[t] || ["", ""])[1] || "Other").split(/\s*,\s*/)[0];
    const rows = [...tq.values()].sort((a, b) => ((order.indexOf(tacOf(a.t)) + 1) || 99) - ((order.indexOf(tacOf(b.t)) + 1) || 99) || a.t.localeCompare(b.t));
    body += open("attack", "MITRE ATT&CK mapping") + `<p>${plural(rows.length, "technique")} across ${plural(st.tac.size, "tactic")}, from findings of low severity or higher.</p>` +
      tbl(["Tactic", "Technique", "Name", "Findings", "Hosts", "First seen", "Ref"], rows.map(x => tr([esc(((D.mitre[x.t] || ["", ""])[1]) || "Other"), `<span class="mono">${esc(x.t)}</span>`, esc((D.mitre[x.t] || [x.t])[0]), num(x.n), esc([...x.hosts].slice(0, 3).join(", ") + (x.hosts.size > 3 ? " …" : "")), `<span class="nowrap">${T(x.a, "dthm")}</span>`, R(x.ref)])), "small") + `</section>`;
  }

  /* 11 recommendations */
  if (has("reco")) body += open("reco", "Recommendations") + `<ol class="reco">${recoList(st).map(r => `<li><b>${esc(r[2])}.</b> ${r[3]}</li>`).join("")}</ol></section>`;

  /* 12 limitations */
  if (has("limits")) {
    const cav = (D.story || []).find(p => p.kind === "caveats");
    const W = D.warnings || [];
    body += open("limits", "Limitations and analyst notes") +
      `<ul class="lim"><li>The findings are limited to the evidence in the timelines listed in section “Scope and evidence”. Activity on hosts without a timeline is visible only where another host recorded it, and logs that had rolled over or were cleared before collection cannot be assessed.</li>
        <li>Timestamps are those recorded by each source system. Clock drift between hosts can change the apparent order of events that are close in time.</li>
        <li>Source addresses can be translated by gateways, VPNs and load balancers; an address does not prove which device or person was involved.</li>
        <li>Severity is assigned by rule and context and is not a finding of malicious intent. Administrators' legitimate activity can match the same rules.</li></ul>` +
      (cav ? `<p>${cav.segs.map(seg).join("")}</p>` : "") +
      (W.length ? `<h2>Processing notes</h2><ul class="small">${W.slice(0, 40).map(w => `<li>${esc(tsTok(w))}</li>`).join("")}</ul>${W.length > 40 ? `<p class="muted small">+${W.length - 40} more in the interactive report (Sources &amp; method).</p>` : ""}` : "") +
      ((D.caps || []).length ? `<h2>Detail caps</h2><p class="small">To keep the interactive report responsive, low and informational findings of very noisy rules were capped (the earliest are kept); every finding still counts in sessions, paths and summaries.</p>` + tbl(["Rule", "Kept", "Total"], D.caps.map(c => tr([`<span class="mono">${esc(c[0])}</span>`, num(c[1]), num(c[2])])), "narrow small") : "") + `</section>`;
  }

  /* appendix A */
  if (has("rules")) {
    const rc = new Map(); L.forEach(f => rc.set(f.r, (rc.get(f.r) || 0) + 1));
    body += open("rules", "Appendix A: detection rules that fired", true) +
      tbl(["Rule", "Title", "Logic", "Findings"], [...rc].sort((a, b) => a[0].localeCompare(b[0])).map(([r, n]) => { const x = RULE[r] || {}; return tr([`<span class="mono">${esc(r)}</span>`, esc(x.title || ""), `<span class="small">${esc(x.logic || "")}</span>`, num(n)]); }), "small rules") + `</section>`;
  }

  /* appendix B (last, so it lists every reference made above) */
  if (has("refs") && refs.size) {
    const ids = [...refs].sort((a, b) => a - b);
    body += open("refs", "Appendix B: evidence references", true) + `<p>Where each finding cited in this report comes from: the evidence item (E1, E2 … as listed in “Scope and evidence”), the row or line in it, and the original log source. Timeline entries give their evidence in place.</p>` +
      tbl(["Ref", "Time", "Finding", "Evidence", "Log source / artefact"], ids.map(i => { const f = byId.get(i); return `<tr id="ev-${i}">${[`<b>#${i}</b>`, T2(f.t, true), esc(f.n), `<span class="loc">${loc(f)}</span>`, `<span class="mono small">${esc(((f.ev && (f.ev.ls || f.ev.art)) || "").replace(/ \| /g, " · "))}</span>`].map(c => `<td>${c}</td>`).join("")}</tr>`; }), "small refs") + `</section>`;
  }

  /* sign-off */
  body += `<section class="sign"><h1>Sign-off</h1><table class="signt"><tr><th></th><th>Name</th><th>Signature</th><th>Date</th></tr><tr><td>Prepared by</td><td>${esc(o.author)}</td><td></td><td></td></tr><tr><td>Reviewed by</td><td></td><td></td><td></td></tr><tr><td>Approved by</td><td></td><td></td><td></td></tr></table></section>`;

  /* cover, document control, contents */
  const logo = (() => { const s = document.getElementById("lt-logo"); return s ? `<svg viewBox="0 0 256 256" width="64" height="64">${s.innerHTML}</svg>` : ""; })();
  const gen = Date.now() * 1000;
  const ref = `LT-${fileSafe(o.caseRef || CASE).toUpperCase().slice(0, 24)}-${fmtTs(gen, "date").replace(/-/g, "")}`;
  const cover = `<div class="cover"><div class="cls">${esc(o.cls)}</div><div class="brand">${logo}<div><b>LateralTrace</b><span>Lateral movement analysis</span></div></div>
    <div class="ctitle"><div class="kick">Digital forensics &amp; incident response</div><h1>${esc(o.title)}</h1><p>${esc(headText)}</p></div>
    <table class="cmeta"><tr><th>Case / reference</th><td>${esc(o.caseRef || "–")}</td></tr><tr><th>Report reference</th><td class="mono">${esc(ref)}</td></tr><tr><th>Prepared by</th><td>${esc(o.author || "–")}</td></tr>${o.org ? `<tr><th>Organisation</th><td>${esc(o.org)}</td></tr>` : ""}
      <tr><th>Report date</th><td>${T(gen, "dmy")}</td></tr><tr><th>Evidence period</th><td>${T(META.min, "dmy")} – ${T(META.max, "dmy")}</td></tr><tr><th>Time zone</th><td>${tzl}</td></tr>${limited ? `<tr><th>Scope</th><td>${esc(scopeText(o))}</td></tr>` : ""}<tr><th>Classification</th><td><b>${esc(o.cls)}</b></td></tr></table>
    <div class="cfoot">Generated with ${esc(META.tool || "LateralTrace")} ${esc(META.version || "")} from ${esc(srcNoun())}. Distribution is limited to the recipients named by the case owner.</div></div>`;
  const control = `<section class="ctl"><h1>Document control</h1><table class="narrow"><tr><th>Version</th><th>Date</th><th>Author</th><th>Change</th></tr><tr><td>1.0</td><td>${T(gen, "dmy")}</td><td>${esc(o.author || "–")}</td><td>Initial report</td></tr></table>
    <h2>Contents</h2><ol class="toc">${toc.map(t => `<li${t[1] ? "" : ' class="app"'}><a href="#s-${t[0]}">${t[1] ? `<span>${t[1]}</span>` : ""}${esc(t[2])}</a></li>`).join("")}</ol></section>`;
  // the footer is a CSS string: drop quotes, backslashes and line breaks
  const footL = `${o.caseRef || CASE || "LateralTrace report"} · ${o.cls}`.replace(/["\\\r\n<>]/g, " ");
  return `<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>${esc(o.title)}${o.caseRef ? " – " + esc(o.caseRef) : ""}</title><style>${EXP_CSS.replace("__FOOT__", () => footL).replace("__CLS__", () => String(o.cls).replace(/["\\<>]/g, ""))}</style></head><body>
<div class="bar"><b>${esc(o.title)}</b><span>${esc(o.cls)}</span><button onclick="window.print()">Print / Save as PDF</button></div>
<main>${cover}${control}${body}</main></body></html>`;
}
const isPublicIp = ip => /^\d+\.\d+\.\d+\.\d+$/.test(ip) && !/^(10\.|127\.|0\.|169\.254\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.|22[4-9]\.|2[3-5]\d\.)/.test(ip);

/* Excel workbook: the export scope as sheets (every finding in scope, with its evidence) */
async function expXlsx(o, progress) {
  const {L, E, lm, chains, ACC, HS, st, limited} = expScope(o);
  const z = TZ.short(), tsx = t => okTs(t) ? fmtTs(t, "full").replace(/ \S+$/, "") : "", utc = t => okTs(t) ? new Date(Math.floor(t / 1000)).toISOString().replace("T", " ").replace("Z", "") : "";
  const S = s => ({v: SEVN[s], s: 3 + s});
  const fpath = i => (FILES[i] || {}).path || "";
  const evLoc = ev => { const fi = FILES[ev.f] || {}; return isNat(fi) ? [evLog(fi, ev.line) || "", ev.row || "", ""] : ["", ev.row || "", ev.line || ""]; };
  const sum = [
    [{v: o.title, s: 9}, ""], ["", ""],
    ["Case / reference", o.caseRef || CASE || ""], ["Prepared by", o.author || ""], ["Organisation", o.org || ""], ["Classification", o.cls || ""],
    ["Generated", fmtTs(Date.now() * 1000, "full")], ["Times in", TZ.label()], ["Scope", limited ? scopeText(o) : "All findings"],
    ["Evidence period", `${fmtTs(META.min, "dthm")} – ${fmtTs(META.max, "dthm")} ${z}`], ["Events analysed", META.rows || 0], ["Evidence items", FILES.length],
    ["Findings in scope", L.length], ["Critical", st.sc[4]], ["High", st.sc[3]], ["Medium", st.sc[2]], ["Low", st.sc[1]], ["Informational", st.sc[0]],
    ["Hosts reached by lateral movement", st.reached.size], ["Source → target paths", lm.length], ["Accounts used remotely", st.accts.length], ["ATT&CK techniques", st.tech.size],
    ["Tool", `${META.tool || "LateralTrace"} ${META.version || ""}`], ["Command line", META.command || ""], ["", ""],
    [{v: "Sheets", s: 8}, ""], ["Findings", "Every finding in scope with its evidence location (file, log, record or row)"], ["Raw event fields", "The original event fields of each finding of the timeline severity or higher, one field per row"],
    ["Paths", "Source → target access paths"], ["Chains", "Time-ordered pivot chains, hop by hop"], ["Hosts", "Hosts in scope"], ["Accounts", "Accounts in scope"], ["Addresses", "IP addresses in findings of medium severity or higher"],
    ["ATT&CK", "Techniques and where they were seen"], ["Evidence", "Evidence items (E1, E2 …)"], ...(FILES.some(f => f.arts) ? [["Artifacts", "What was looked for in each disk image or collected folder, and what was found"], ["Image details", "Acquisition details and layout of each disk image"]] : []), ["Rules", "Detection rules that fired"]
  ];
  function* findings() {
    for (const f of L) {
      const ev = f.ev || {}, [lg, rec, line] = evLoc(ev);
      yield [f.i, tsx(f.t), utc(f.t), okTs(f.t2) ? tsx(f.t2) : "", S(f.s), CAT[f.c] || f.c || "", f.r || "", f.n || "", f.h || "", DIRN[f.d] || f.d || "", f.si || "", f.sh || "", f.di || "", f.dh || "",
        acctOf(f) || userOf(f), f.ty || "", f.lid || "", f.me || "", f.o || "", f.st || "", f.au || "", f.p && f.p !== "-" ? f.p : "", f.cl || "", f.tg || "", tsTok(f.x || ""),
        (f.why || []).map(tsTok).join("; "), (f.m || []).join(", "), (f.tags || []).join(", "), f.cnt || 1, f.inf ? "yes" : "", ev.f != null ? "E" + (ev.f + 1) : "", fpath(ev.f), lg, rec, line, ev.ls || "", ev.art || "", ev.par || "", ev.tsd || ""];
    }
  }
  function* raws() {
    for (const f of L) {
      if (f.s < o.min) continue;
      for (const [k, v] of rawOf(f)) if (v !== "" && v !== "-") yield [f.i, tsx(f.t), f.n, k, v];
    }
  }
  const own = new Map((D.net || []).map(n => [n.ip, n])), resN = new Map((D.res || []).map(r => [r.ip, r.names.map(x => x[0])]));
  const ips = new Map(), RE_IP = /\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b/g;
  const addIp = (ip, f) => { if (!ip || ip === "-" || /^(127\.|0\.0\.0\.0)/.test(ip)) return; const x = ips.get(ip) || {ip, n: 0, a: Infinity, b: -Infinity, hosts: new Set(), s: 0, ref: f.i}; x.n++; if (okTs(f.t)) { x.a = Math.min(x.a, f.t); x.b = Math.max(x.b, f.t); } if (f.h) x.hosts.add(f.h); if (f.s > x.s) { x.s = f.s; x.ref = f.i; } ips.set(ip, x); };
  for (const f of L) { if (f.s < 2) continue; addIp(f.si, f); if (f.d === "out") addIp(f.di, f); for (const m of (f.cl || "").match(RE_IP) || []) addIp(m, f); }
  const tq = new Map();
  for (const f of L) if (f.s >= 1) for (const t of f.m || []) { const x = tq.get(t) || {t, n: 0, hosts: new Set(), a: Infinity, ref: f.i, s: 0}; x.n++; if (f.h) x.hosts.add(f.h); if (okTs(f.t)) x.a = Math.min(x.a, f.t); if (f.s > x.s) { x.s = f.s; x.ref = f.i; } tq.set(t, x); }
  const rc = new Map(); L.forEach(f => rc.set(f.r, (rc.get(f.r) || 0) + 1));
  const top = (a, n) => (a || []).slice(0, n).map(x => x[1] > 1 ? `${x[0]} (${x[1]})` : x[0]).join(", ");
  const T = `Time (${z})`;
  const sheets = [
    {name: "Summary", cols: [[o.title, 34], ["", 100]], rows: sum.slice(1), head: false, headStyle: 9, freeze: false, filter: false, grid: false},
    {name: "Findings", cols: [["Ref", 8], [T, 22], ["Time (UTC)", 22], ["Last time", 20], ["Severity", 11], ["Category", 18], ["Rule", 16], ["Finding", 44], ["Host", 18], ["Direction", 11], ["Source IP", 15], ["Source host", 18], ["Destination IP", 15], ["Destination host", 18],
      ["Account", 24], ["Logon type", 8], ["Logon ID", 12], ["Method", 14], ["Outcome", 10], ["Status", 14], ["Authentication", 14], ["Process", 36], ["Command line", 50], ["Target", 24], ["Detail", 40],
      ["Why it matters", 40], ["ATT&CK", 14], ["Tags", 14], ["Count", 7], ["Inferred", 8], ["Evidence item", 9], ["Evidence file", 50], ["Event log / artifact file", 40], ["Record / entry / row", 12], ["Line", 9], ["Log source", 40], ["Artifact", 24], ["Parser", 16], ["Timestamp meaning", 22]], rows: findings()},
    {name: "Raw event fields", cols: [["Ref", 8], [T, 22], ["Finding", 40], ["Field", 22], ["Value", 100]], rows: raws()},
    {name: "Paths", cols: [["Source", 22], ["Target", 22], ["Method", 16], ["Successful", 10], ["Failed", 9], ["Other", 8], ["Accounts", 40], [`First (${z})`, 18], [`Last (${z})`, 18], ["Highest severity", 12], ["Inferred", 9], ["Lateral movement", 10], ["Example ref", 10]],
      rows: E.slice().sort((a, b) => a.first - b.first).map(e => [nodeLabel(e.s), nodeLabel(e.t), e.m, e.ok + e.oth, e.fail, e.oth, top(e.users, 8), tsx(e.first), tsx(e.last), S(e.sev || 0), e.inf ? "yes" : "", lmEdge(e) ? "yes" : "", (e.f || [])[0] || ""])},
    {name: "Chains", cols: [["Chain", 7], ["Hop", 6], ["From", 22], ["To", 22], ["Method", 16], [T, 22], ["Account", 26], ["Ref", 9]],
      rows: chains.flatMap((c, k) => c.steps.filter(x => EDGE.get(x.e)).map((x, h) => { const e = EDGE.get(x.e); return [k + 1, h + 1, nodeLabel(e.s), nodeLabel(e.t), e.m, tsx(x.t), ((e.users || [])[0] || [""])[0], x.f != null ? x.f : ""]; }))},
    {name: "Hosts", cols: [["Host", 24], ["Roles", 30], ["Also known as", 30], [`First seen (${z})`, 18], [`Last seen (${z})`, 18], ["Inbound from", 40], ["Outbound to", 40], ["Critical", 8], ["High", 8], ["Medium", 8], ["Low", 8], ["Info", 8]],
      rows: HS.map(h => [h.name, (h.roles || []).join("; "), (h.aliases || []).join(", "), tsx(h.first), tsx(h.last), top(h.ins, 10), top(h.outs, 10), h.sev[4], h.sev[3], h.sev[2], h.sev[1], h.sev[0]])},
    {name: "Accounts", cols: [["Account", 30], ["Admin logons", 10], ["Created", 9], ["Privileged group", 12], ["Successful", 10], ["Failed", 9], ["Hosts", 40], ["Sources", 40], ["Methods", 30], ["Highest severity", 12]],
      rows: ACC.map(a => [a.name, a.admin ? "yes" : "", a.created ? "yes" : "", a.priv ? "yes" : "", a.ok, a.fail, top(a.hosts, 12), top(a.srcs, 8), top(a.meth, 6), S(a.sev || 0)])},
    {name: "Addresses", cols: [["Address", 16], ["Type", 26], ["Known as", 30], ["Findings", 9], ["Hosts", 34], [`First (${z})`, 18], [`Last (${z})`, 18], ["Highest severity", 12], ["Example ref", 10]],
      rows: [...ips.values()].sort((a, b) => b.s - a.s || b.n - a.n).map(x => [x.ip, own.has(x.ip) ? (own.get(x.ip).kind === "gateway" ? "gateway of " : "own address of ") + own.get(x.ip).host : isPublicIp(x.ip) ? "public" : "internal",
        (resN.get(x.ip) || []).slice(0, 4).join(", "), x.n, [...x.hosts].slice(0, 6).join(", "), tsx(x.a), tsx(x.b), S(x.s), x.ref])},
    {name: "ATT&CK", cols: [["Tactic", 26], ["Technique", 12], ["Name", 40], ["Findings", 9], ["Hosts", 40], [`First seen (${z})`, 18], ["Example ref", 10]],
      rows: [...tq.values()].sort((a, b) => a.t.localeCompare(b.t)).map(x => [((D.mitre[x.t] || ["", ""])[1]) || "Other", x.t, (D.mitre[x.t] || [x.t])[0], x.n, [...x.hosts].slice(0, 8).join(", "), tsx(x.a), x.ref])},
    {name: "Evidence", cols: [["Item", 7], ["File", 34], ["Path", 70], ["Format", 30], ["Host", 18], ["Events", 11], ["Bytes", 13], [`First event (${z})`, 18], [`Last event (${z})`, 18], ["Parse errors", 10]],
      rows: FILES.map((fi, i) => ["E" + (i + 1), fi.path.split(/[\\/]/).pop(), fi.path, fi.format, fi.host, fi.rows || 0, fi.size || 0, tsx(fi.min), tsx(fi.max), fi.errors || 0])},
    {name: "Artifacts", cols: [["Item", 7], ["Host", 18], ["Artifact", 52], ["Files", 9], ["Bytes", 14], ["Records", 11], ["Unreadable files", 10], [`Earliest (${z})`, 18], [`Latest (${z})`, 18], ["Remarks", 90]],
      rows: FILES.flatMap((fi, i) => (fi.arts || []).map(x => ["E" + (i + 1), fi.host, x[0], x[1], x[2], x[3], x[4], x[5] ? tsx(x[5]) : "", x[6] ? tsx(x[6]) : "", {v: (x[7] || []).join("\n"), s: 2}]))},
    {name: "Image details", cols: [["Item", 7], ["Host", 18], ["Property", 30], ["Value", 100]], rows: FILES.flatMap((fi, i) => (fi.facts || []).map(x => ["E" + (i + 1), fi.host, x[0], {v: x[1], s: 2}]))},
    {name: "Rules", cols: [["Rule", 18], ["Title", 40], ["Logic", 100], ["Findings", 9]],
      rows: [...rc].sort((a, b) => a[0].localeCompare(b[0])).map(([r, n]) => { const x = RULE[r] || {}; return [r, x.title || "", {v: x.logic || "", s: 2}, n]; })}
  ].filter(x => !["Artifacts", "Image details"].includes(x.name) || x.rows.length);
  return xlsxBuild(sheets, progress);
}
const EXP_CSS = `
@page { size: A4; margin: 18mm 15mm 18mm 15mm;
  @top-center { content: "__CLS__"; font: 600 8pt "Segoe UI", Arial, sans-serif; color: #b91c1c; letter-spacing: .08em; text-transform: uppercase; }
  @bottom-left { content: "__FOOT__"; font: 8pt "Segoe UI", Arial, sans-serif; color: #64748b; }
  @bottom-right { content: "Page " counter(page) " of " counter(pages); font: 8pt "Segoe UI", Arial, sans-serif; color: #64748b; } }
@page :first { @top-center { content: none; } @bottom-left { content: none; } @bottom-right { content: none; } }
* { box-sizing: border-box; }
html { -webkit-print-color-adjust: exact; print-color-adjust: exact; }
body { margin: 0; font: 10pt/1.5 "Segoe UI", system-ui, -apple-system, Arial, sans-serif; color: #0f172a; background: #eef0f5; }
main { max-width: 210mm; margin: 0 auto; }
.bar { position: sticky; top: 0; z-index: 5; display: flex; gap: 14px; align-items: center; padding: 10px 18px; background: #0f172a; color: #fff; font-size: 13px; }
.bar span { color: #fca5a5; font-weight: 700; letter-spacing: .06em; text-transform: uppercase; font-size: 11px; }
.bar button { margin-left: auto; background: #6366f1; color: #fff; border: 0; border-radius: 8px; padding: 8px 14px; font: 600 13px "Segoe UI", sans-serif; cursor: pointer; }
section { scroll-margin-top: 48px; }
section, .cover { background: #fff; padding: 14mm 14mm; margin: 14px 0; box-shadow: 0 1px 4px rgba(15, 23, 42, .12); }
h1 { font-size: 17pt; margin: 0 0 10px; color: #1e1b4b; border-bottom: 2px solid #c7d2fe; padding-bottom: 6px; break-after: avoid; }
h1 .n { display: inline-block; min-width: 30px; color: #6366f1; }
h2 { font-size: 12pt; margin: 18px 0 6px; color: #312e81; break-after: avoid; }
h3 { font-size: 10.5pt; margin: 12px 0 2px; break-after: avoid; }
p { margin: 6px 0; } a { color: #4338ca; text-decoration: none; }
.muted { color: #64748b; } .small { font-size: 8.5pt; } .nowrap { white-space: nowrap; } .bad { color: #b91c1c; font-weight: 700; }
.mono, .path { font-family: Consolas, "Cascadia Mono", monospace; font-size: 8.5pt; word-break: break-all; }
.path { color: #64748b; font-size: 7.5pt; }
.ts { font-family: Consolas, monospace; font-size: 9pt; white-space: nowrap; }
.ref { font-family: Consolas, monospace; font-size: 8.5pt; color: #4338ca; background: #eef2ff; border-radius: 4px; padding: 0 3px; white-space: nowrap; }
table { width: 100%; border-collapse: collapse; margin: 6px 0 10px; font-size: 9pt; }
table.small { font-size: 8pt; } table.narrow { width: auto; min-width: 50%; }
table.refs td:nth-child(5) { width: 38%; }
th { text-align: left; background: #f1f5f9; color: #334155; font-weight: 700; padding: 4px 6px; border-bottom: 1.5px solid #cbd5e1; vertical-align: bottom; }
td { padding: 3.5px 6px; border-bottom: 1px solid #e2e8f0; vertical-align: top; overflow-wrap: anywhere; }
th { overflow-wrap: anywhere; } td .nowrap, td .ts, td .sev, td .ref { overflow-wrap: normal; }
.loc { font-family: Consolas, "Cascadia Mono", monospace; font-size: 8pt; overflow-wrap: anywhere; }
table.refs, table.rules, table.glance, table.phase { table-layout: fixed; }
table.refs th:nth-child(1) { width: 8%; } table.refs th:nth-child(2) { width: 13%; } table.refs th:nth-child(3) { width: 31%; } table.refs th:nth-child(4) { width: 21%; } table.refs th:nth-child(5) { width: 27%; }
table.rules th:nth-child(1) { width: 17%; } table.rules th:nth-child(2) { width: 25%; } table.rules th:nth-child(3) { width: 48%; } table.rules th:nth-child(4) { width: 10%; }
table.glance th:nth-child(1) { width: 22%; } table.glance th:nth-child(3) { width: 17%; } table.glance tbody th { background: #f8fafc; color: #312e81; font-weight: 700; vertical-align: top; border-bottom: 1px solid #e2e8f0; }
table.phase th:nth-child(1) { width: 26%; } table.phase th:nth-child(2) { width: 10%; } table.phase th:nth-child(3) { width: 6%; } table.phase th:nth-child(4) { width: 13%; } table.phase th:nth-child(5) { width: 15%; } table.phase th:nth-child(6), table.phase th:nth-child(7) { width: 10%; } table.phase th:nth-child(8) { width: 10%; }
figure { margin: 8px 0 14px; break-inside: avoid; } figure svg.fig { display: block; width: 100%; height: auto; }
figcaption { font-size: 8pt; color: #64748b; margin-top: 4px; }
.legend { display: flex; flex-wrap: wrap; gap: 3px 14px; font-size: 8pt; color: #334155; margin-top: 4px; } .legend i { display: inline-block; width: 16px; height: 3px; border-radius: 2px; margin-right: 5px; vertical-align: middle; }
svg.fig + table.narrow { margin-top: 4px; }
thead { display: table-header-group; } tr { break-inside: avoid; }
tr.day td { background: #eef2ff; color: #312e81; font-weight: 700; padding-top: 6px; }
.sev { display: inline-block; border-radius: 4px; padding: 0 6px; font-size: 7.5pt; font-weight: 700; text-transform: uppercase; letter-spacing: .03em; color: #fff; white-space: nowrap; }
.s0 { background: #94a3b8; } .s1 { background: #3b82f6; } .s2 { background: #d97706; } .s3 { background: #ea580c; } .s4 { background: #dc2626; }
.dot { display: inline-block; width: 8px; height: 8px; border-radius: 50%; margin-right: 5px; }
.lead { font-size: 11pt; }
.kpis { display: grid; grid-template-columns: repeat(4, 1fr); gap: 8px; margin: 12px 0; }
.kpis div { border: 1px solid #e2e8f0; border-radius: 8px; padding: 8px 10px; break-inside: avoid; }
.kpis b { display: block; font-size: 15pt; color: #1e1b4b; } .kpis span { font-size: 8pt; color: #64748b; }
.note { border-left: 4px solid #6366f1; background: #f8fafc; padding: 6px 12px; margin: 10px 0; } .note h3 { margin-top: 2px; }
.callout { border: 1px solid #fcd34d; background: #fffbeb; padding: 6px 10px; border-radius: 6px; font-size: 9pt; }
ol.steps li, ul.lim li, ol.reco li { margin-bottom: 5px; }
.fcard { border: 1px solid #e2e8f0; border-radius: 8px; padding: 8px 10px; margin: 10px 0; break-inside: avoid; }
.fcard .fh { display: flex; gap: 8px; align-items: baseline; margin-bottom: 4px; }
.fcard dl { display: grid; grid-template-columns: 110px 1fr; gap: 1px 10px; margin: 4px 0; font-size: 8.5pt; }
.fcard dt { color: #64748b; } .fcard dd { margin: 0; min-width: 0; overflow-wrap: anywhere; }
.why { font-size: 8.5pt; background: #f8fafc; padding: 4px 8px; border-radius: 6px; margin: 4px 0; }
details summary { font-size: 8pt; color: #64748b; cursor: pointer; margin-top: 4px; }
table.raw { font-size: 7.5pt; } table.raw th { width: 130px; background: #f8fafc; font-family: Consolas, monospace; font-weight: 600; border-bottom: 1px solid #e2e8f0; }
table.raw td { font-family: Consolas, monospace; word-break: break-all; }
.chain { border: 1px solid #e2e8f0; border-radius: 8px; padding: 8px 10px; margin: 8px 0; break-inside: avoid; }
.chain .ch { font-size: 8.5pt; color: #64748b; margin-bottom: 6px; font-weight: 600; }
.cflow { display: flex; flex-wrap: wrap; align-items: center; gap: 6px; }
.nd { border: 1.5px solid #1e1b4b; border-radius: 6px; padding: 3px 8px; display: inline-flex; flex-direction: column; line-height: 1.25; }
.nd.ext { border-color: #dc2626; } .nd small { color: #64748b; font-size: 7.5pt; }
.hop { display: inline-flex; flex-direction: column; align-items: center; font-size: 8pt; line-height: 1.2; padding: 0 4px; position: relative; }
.hop i { display: block; width: 70px; height: 3px; border-radius: 2px; margin: 3px 0; position: relative; }
.hop i:after { content: ""; position: absolute; right: -2px; top: -4px; border-left: 7px solid currentColor; border-top: 5.5px solid transparent; border-bottom: 5.5px solid transparent; }
.hop small { color: #64748b; font-size: 7pt; text-align: center; }
.cover { min-height: 260mm; display: flex; flex-direction: column; position: relative; padding: 18mm; }
.cover .cls { position: absolute; top: 10mm; right: 14mm; border: 2px solid #b91c1c; color: #b91c1c; font-weight: 800; letter-spacing: .12em; text-transform: uppercase; padding: 3px 10px; font-size: 9pt; }
.cover .brand { display: flex; gap: 12px; align-items: center; } .cover .brand b { display: block; font-size: 15pt; color: #1e1b4b; } .cover .brand span { font-size: 9pt; color: #64748b; }
.ctitle { margin: 50mm 0 18mm; } .ctitle .kick { color: #6366f1; font-weight: 700; letter-spacing: .14em; text-transform: uppercase; font-size: 9pt; }
.ctitle h1 { font-size: 26pt; border: 0; margin: 6px 0 8px; line-height: 1.15; } .ctitle p { font-size: 12pt; color: #334155; margin: 0; }
.cmeta { width: auto; min-width: 60%; font-size: 10pt; } .cmeta th { background: none; border: 0; color: #64748b; font-weight: 600; padding: 3px 20px 3px 0; width: 150px; } .cmeta td { border: 0; padding: 3px 0; }
.cfoot { margin-top: auto; font-size: 8pt; color: #64748b; border-top: 1px solid #e2e8f0; padding-top: 6px; }
ol.toc { list-style: none; padding: 0; } ol.toc li { padding: 3px 0; border-bottom: 1px dotted #cbd5e1; } ol.toc li span { display: inline-block; width: 28px; color: #6366f1; font-weight: 700; } ol.toc li.app a { padding-left: 28px; }
.signt { margin-top: 10px; } .signt td { height: 34px; } .signt td:first-child { width: 120px; color: #64748b; }
@media print {
  body { background: #fff; } .bar { display: none; } main { max-width: none; }
  section, .cover { box-shadow: none; margin: 0; padding: 0; break-before: page; }
  .cover { break-before: auto; min-height: 255mm; padding: 6mm 4mm; }
  details > summary { display: none; }
}`;
