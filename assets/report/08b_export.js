
/* ============================================================== forensic report export
   Builds a self-contained, print-ready (A4) HTML document from the analysis: cover, document
   control, executive summary, scope and evidence, methodology, key findings with their evidence,
   attack path, timeline, hosts, accounts, indicators, ATT&CK, recommendations, limitations and
   appendices. Every statement cites finding numbers (#id) that resolve to file and row in Appendix B. */
const EXP_KEY = "lateraltrace.export";
const EXP_SECS = [
  ["exec", "Executive summary"], ["scope", "Scope and evidence"], ["method", "Methodology"], ["key", "Key findings and evidence"],
  ["path", "Attack path and lateral movement"], ["timeline", "Timeline of significant events"], ["hosts", "Hosts"], ["accounts", "Accounts"],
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
      <label class="chk"${filt ? "" : ' style="opacity:.5"'}><input type="radio" name="ex-scope" value="flt"${filt ? " checked" : " disabled"}> Only the ${num(FV().length)} that match the current filters${filt ? ` <span class="muted">(${esc(rangeLabel())})</span>` : ""}</label></div>
    <div class="msecs"><b>Sections</b><div>${EXP_SECS.map(([k, n]) => `<label class="chk"><input type="checkbox" data-sec="${k}"${off.has(k) ? "" : " checked"}> ${esc(n)}</label>`).join("")}</div></div>
    <label class="mnotes"><span>Analyst notes <span class="muted" style="font-weight:400">(optional; shown in the executive summary)</span></span><textarea id="ex-notes" rows="3" placeholder="Context, scope agreed with the client, conclusions you want to state in your own words…"></textarea></label>
    <div class="mft"><span class="small muted">${ico("clock")} Times in <b>${esc(TZ.label())}</b> (change it with “Show times in”)</span><span class="sp"></span>
      <button class="btn" data-a="html">${ico("down")} Download HTML</button><button class="btn pri" data-a="open">${ico("print")} Open, print or save as PDF</button></div></div>`;
  document.body.appendChild(m);
  const close = () => { m.remove(); document.removeEventListener("keydown", esck, true); };
  const esck = e => { if (e.key === "Escape") { e.stopPropagation(); close(); } };
  document.addEventListener("keydown", esck, true);
  m.addEventListener("mousedown", e => { if (e.target === m) close(); });
  $("[data-x]", m).onclick = close;
  const opts = () => {
    const o = {
      title: $("#ex-title", m).value.trim() || "Lateral movement investigation report", caseRef: $("#ex-case", m).value.trim(),
      author: $("#ex-author", m).value.trim(), org: $("#ex-org", m).value.trim(), cls: $("#ex-cls", m).value, min: +$("#ex-min", m).value,
      filtered: !!$("input[name=ex-scope][value=flt]:checked", m), notes: $("#ex-notes", m).value.trim(),
      secs: new Set($$("[data-sec]", m).filter(x => x.checked).map(x => x.dataset.sec))
    };
    try { localStorage.setItem(EXP_KEY, JSON.stringify({title: o.title, author: o.author, org: o.org, cls: o.cls, min: o.min, off: EXP_SECS.map(s => s[0]).filter(k => !o.secs.has(k))})); } catch (e) { /* ignore */ }
    return o;
  };
  const run = how => {
    const btn = $(`[data-a=${how}]`, m), lbl = btn.innerHTML;
    btn.disabled = true; btn.innerHTML = `<span class="spin"></span> Building…`;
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
  $("[data-a=open]", m).onclick = () => run("open");
  setTimeout(() => $("#ex-author", m).focus(), 30);
}
const fmtKB = n => n >= 1048576 ? (n / 1048576).toFixed(1) + " MB" : Math.max(1, Math.round(n / 1024)) + " KB";

function expBuild(o) {
  const L = (o.filtered ? FV() : F).slice().sort((a, b) => (okTs(a.t) ? a.t : 0) - (okTs(b.t) ? b.t : 0) || a.i - b.i);
  const inL = new Set(L.map(f => f.i));
  const E = o.filtered ? EDGES.filter(e => (e.f || []).some(i => inL.has(i))) : EDGES.slice();
  const EI = new Set(E.map(e => e.id));
  const lm = E.filter(lmEdge);
  const chains = (D.chains || []).filter(c => c.steps.some(s => EI.has(s.e)));
  const acctIn = new Set(L.map(acctOf).filter(Boolean));
  const ACC = (D.accounts || []).filter(a => !o.filtered || acctIn.has(a.name));
  const hostIn = new Set(L.map(f => f.h).filter(Boolean));
  lm.forEach(e => { hostIn.add(nodeLabel(e.s)); hostIn.add(nodeLabel(e.t)); });
  const HS = HOSTS.filter(h => !o.filtered || hostIn.has(h.name));
  // statistics in the shape reportStats() returns, so heroLead() and recoList() can be reused
  const st = {F: L, lm, reached: new Set(lm.map(e => e.t)), failOnly: E.filter(e => e.ok + e.oth === 0 && e.fail > 0).length,
    accts: ACC.filter(a => a.ok > 0 && (a.meth || []).length), tech: new Set(), tac: new Set(), a: Infinity, b: -Infinity, sc: [0, 0, 0, 0, 0], methods: {}};
  for (const f of L) {
    st.sc[f.s]++;
    if (f.s >= 1) for (const t of f.m || []) { st.tech.add(t); ((D.mitre[t] || ["", ""])[1] || "").split(/\s*,\s*/).forEach(x => x && st.tac.add(x)); }
    if (f.s >= 2 && okTs(f.t)) { st.a = Math.min(st.a, f.t); st.b = Math.max(st.b, okTs(f.t2) ? f.t2 : f.t); }
  }
  if (st.a === Infinity) for (const f of L) if (okTs(f.t)) { st.a = Math.min(st.a, f.t); st.b = Math.max(st.b, f.t); }
  lm.forEach(e => { const x = st.methods[e.m] = st.methods[e.m] || {n: 0, ev: 0}; x.n++; x.ev += e.ok + e.oth; });

  /* helpers */
  const refs = new Set();
  const R = id => { if (!byId.get(id)) return ""; refs.add(id); return `<a class="ref" href="#ev-${id}">#${id}</a>`; };
  const T = (t, mode) => okTs(t) ? esc(fmtTs(t, mode)) : "–";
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
    if (fi && fi.logs) { const lg = evLog(fi, f.ev.line); return `E${f.ev.f + 1}` + (lg ? ` ${lg}` : "") + (f.ev.row ? ` record ${f.ev.row}` : ""); }
    return `E${f.ev.f + 1}` + (f.ev.row ? ` row ${num(f.ev.row)}` : f.ev.line ? ` line ${num(f.ev.line)}` : ""); };
  const toc = [];
  let secN = 0, body = "";
  const open = (id, title, appendix) => { const n = appendix ? "" : String(++secN); toc.push([id, n, title]); return `<section id="s-${id}"><h1>${n ? `<span class="n">${n}</span>` : ""}${esc(title)}</h1>`; };
  const has = k => o.secs.has(k);
  const tzl = esc(TZ.label());
  const headline = lm.length ? `Lateral movement across ${plural(st.reached.size, "host")}${st.a !== Infinity && st.b > st.a ? (st.b - st.a > 60 * 864e8 ? " over " : " in ") + spanText(st.b - st.a) : ""}` : (L.length ? "Remote access review" : "No lateral movement found");

  /* 1 executive summary */
  if (has("exec")) {
    const paras = (D.story || []).filter(p => p.kind !== "caveats");
    body += open("exec", "Executive summary") + `<p class="lead"><b>${esc(headline)}.</b> ${strip(heroLead(st))}</p>` +
      `<div class="kpis">${[
        [num(st.reached.size), "hosts reached by lateral movement"], [num(lm.length), "distinct source → target paths"], [num(st.accts.length), "accounts used remotely"],
        [num(st.sc[4]), "critical findings"], [num(st.sc[3]), "high findings"], [num(st.tech.size), "ATT&CK techniques"],
        [st.a !== Infinity ? esc(spanText(Math.max(0, st.b - st.a)) || "0 s") : "–", "activity window (medium+)"], [num(L.length), "findings in scope"]
      ].map(k => `<div><b>${k[0]}</b><span>${k[1]}</span></div>`).join("")}</div>` +
      (o.notes ? `<div class="note"><h3>Analyst notes</h3><p>${esc(o.notes).replace(/\n/g, "<br>")}</p></div>` : "") +
      (o.filtered ? `<p class="callout">This report is limited to the findings that matched the filters active when it was exported (${esc(rangeLabel())}${FS.hostEx.size ? `; ${plural(FS.hostEx.size, "host")} excluded` : ""}${FS.acctEx.size ? `; ${plural(FS.acctEx.size, "account")} excluded` : ""}${FS.sev ? `; ${SEVN[FS.sev]} and above` : ""}${FS.q ? `; search “${esc(FS.q)}”` : ""}). The narrative below describes the whole analysis.</p>` : "") +
      `<h2>Narrative</h2>` + (paras.length ? paras.map(p => `<h3>${esc(p.head)}</h3><p>${p.segs.map(seg).join("")}</p>`).join("") : `<p>No narrative could be generated.</p>`) +
      `<h2>Findings by severity</h2>` + tbl(["Severity", "Findings", "Share"], [4, 3, 2, 1, 0].map(s => tr([sev(s), num(st.sc[s]), L.length ? (100 * st.sc[s] / L.length).toFixed(1) + " %" : "–"])), "narrow") + `</section>`;
  }

  /* 2 scope and evidence */
  if (has("scope")) {
    body += open("scope", "Scope and evidence") +
      `<p>The analysis covers ${srcCount()} with ${num(META.rows)} events in total, recorded between <b>${T(META.min, "dthm")}</b> and <b>${T(META.max, "dthm")}</b> (${tzl}). Hosts that have no evidence item of their own appear only through the evidence of other hosts.</p>` +
      `<h2>Evidence items</h2>` + tbl(["#", "File", "Format", "Host", "Events", "Size", "First event", "Last event", "Parse errors"],
        FILES.map((fi, i) => tr([`E${i + 1}`, `<b>${esc(fi.path.split(/[\\/]/).pop())}</b><div class="path">${esc(fi.path)}</div>`, esc(fi.format), esc(fi.host) + (fi.host_source ? `<div class="muted small">${esc(fi.host_source)}</div>` : ""), num(fi.rows), fmtKB(fi.size || 0), T(fi.min, "dthm"), T(fi.max, "dthm"), fi.errors ? `<span class="bad">${num(fi.errors)}</span>` : "0"])), "small") +
      ((D.net || []).length ? `<h2>Host network configuration</h2><p>Read from each host's own registry (Tcpip\\Parameters\\Interfaces). Events from a host's own address are local activity; connections from a default gateway may hide the real source behind NAT.</p>` +
        tbl(["Address", "Host", "Role"], D.net.map(n => tr([`<span class="mono">${esc(n.ip)}</span>`, esc(n.host), n.kind === "gateway" ? "default gateway" : "own address"])), "narrow") : "") +
      `<h2>Time reference</h2><p>All times in this report are shown in <b>${tzl}</b>. ${srcKinds().pl ? "plaso stores every timestamp in UTC" + (srcKinds().nat ? ", and event logs" : "") : "Event logs"}${srcKinds().nat ? " record each event\u2019s time as a Windows FILETIME in UTC" : ""}; LateralTrace converts it for display only, so the evidence values are unchanged. Appendix B gives, for every finding cited, its ${srcWhere()}.</p></section>`;
  }

  /* 3 methodology */
  if (has("method")) {
    const hows = {}; (D.res || []).forEach(r => hows[r.how || "evidence"] = (hows[r.how || "evidence"] || 0) + 1);
    body += open("method", "Methodology") +
      `<p>The evidence was processed with <b>${esc(META.tool || "LateralTrace")} ${esc(META.version || "")}</b> on ${T(META.generated, "dthm")} (${tzl}) in ${(+META.elapsed || 0).toFixed(1)} s. LateralTrace reads plaso output (dynamic CSV, l2tcsv, json_line and .plaso storage) and Windows event logs (.evtx) directly, and applies ${num((D.rules || []).length)} documented detection rules for remote access and lateral movement on Windows and Linux.${srcKinds().nat ? " Event logs were read with its built-in EVTX reader, which renders each record as Windows\u2019 own event log API does; records still intact in unused space of a log (left by clearing or overwriting) are recovered and marked as recovered." : ""}</p>` +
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
        const raw0 = (f.ev && f.ev.raw || []).filter(r => r[1] && r[1] !== "-");
        const pick = raw0.filter(r => RAWK.includes(String(r[0]).toLowerCase()));
        const raw = (pick.length ? pick : raw0).slice(0, 5);
        return `<div class="fcard"><div class="fh">${sev(f.s)}<b>${R(f.i)} ${esc(f.n)}</b></div><dl>${kv.filter(x => x[1]).map(x => `<dt>${x[0]}</dt><dd>${x[1]}</dd>`).join("")}</dl>` +
          (f.why && f.why.length ? `<div class="why"><b>Why it matters:</b> ${f.why.map(w => esc(tsTok(w))).join(" · ")}</div>` : "") +
          (raw.length ? `<details open><summary>${(FILES[(f.ev || {}).f] || {}).logs ? "Original event fields" : "Original plaso fields"}</summary><table class="raw">${raw.map(r => `<tr><th>${esc(r[0])}</th><td>${esc(String(r[1]).slice(0, 500))}${String(r[1]).length > 500 ? "…" : ""}</td></tr>`).join("")}</table></details>` : "") + `</div>`;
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
      `<h2>Source → target paths</h2><p>${plural(lm.length, "path")} carried successful remote access${st.failOnly ? `; another ${plural(st.failOnly, "path")} had failed attempts only` : ""}. Paths marked <i>inferred</i> are seen on one side only.</p>` +
      tbl(["Source", "Target", "Method", "OK", "Failed", "Accounts", "First", "Last", "Ref"], lm.slice().sort((a, b) => a.first - b.first).slice(0, 300).map(e => tr([esc(nodeLabel(e.s)), esc(nodeLabel(e.t)), `<span class="dot" style="background:${mColor(e.m)}"></span>${esc(e.m)}${e.inf ? " <i class='muted'>inferred</i>" : ""}`,
        num(e.ok + e.oth), e.fail ? num(e.fail) : "", top(e.users, 3), `<span class="nowrap">${T(e.first, "dthm")}</span>`, `<span class="nowrap">${T(e.last, "dthm")}</span>`, (e.f || []).length ? R(e.f[0]) : ""])), "small") +
      (lm.length > 300 ? `<p class="muted small">The first 300 of ${num(lm.length)} paths are listed.</p>` : "") + `</section>`;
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
      rows.push(tr([`<span class="nowrap mono">${T(f.t, "time")}</span>`, sev(f.s), esc(f.h), esc(f.n) + (f.cnt > 1 ? ` <span class="muted">×${num(f.cnt)}</span>` : ""), esc(srcOf(f)), esc(acctOf(f)), `<span class="mono small nowrap">#${f.i}<br>${loc(f)}</span>`]));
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
      tbl(["Rule", "Title", "Logic", "Findings"], [...rc].sort((a, b) => a[0].localeCompare(b[0])).map(([r, n]) => { const x = RULE[r] || {}; return tr([`<span class="mono">${esc(r)}</span>`, esc(x.title || ""), `<span class="small">${esc(x.logic || "")}</span>`, num(n)]); }), "small") + `</section>`;
  }

  /* appendix B (last, so it lists every reference made above) */
  if (has("refs") && refs.size) {
    const ids = [...refs].sort((a, b) => a - b);
    body += open("refs", "Appendix B: evidence references", true) + `<p>Where each finding cited in this report comes from: the evidence item (E1, E2 … as listed in “Scope and evidence”), the row or line in it, and the original log source. Timeline entries give their evidence in place.</p>` +
      tbl(["Ref", "Time", "Finding", "Evidence", "Log source / artefact"], ids.map(i => { const f = byId.get(i); return `<tr id="ev-${i}">${[`<b>#${i}</b>`, `<span class="nowrap">${T(f.t)}</span>`, esc(f.n), `<span class="nowrap">${loc(f)}</span>`, `<span class="mono small">${esc(((f.ev && (f.ev.ls || f.ev.art)) || "").replace(/ \| /g, " · "))}</span>`].map(c => `<td>${c}</td>`).join("")}</tr>`; }), "small refs") + `</section>`;
  }

  /* sign-off */
  body += `<section class="sign"><h1>Sign-off</h1><table class="signt"><tr><th></th><th>Name</th><th>Signature</th><th>Date</th></tr><tr><td>Prepared by</td><td>${esc(o.author)}</td><td></td><td></td></tr><tr><td>Reviewed by</td><td></td><td></td><td></td></tr><tr><td>Approved by</td><td></td><td></td><td></td></tr></table></section>`;

  /* cover, document control, contents */
  const logo = (() => { const s = document.getElementById("lt-logo"); return s ? `<svg viewBox="0 0 256 256" width="64" height="64">${s.innerHTML}</svg>` : ""; })();
  const gen = Date.now() * 1000;
  const ref = `LT-${fileSafe(o.caseRef || CASE).toUpperCase().slice(0, 24)}-${fmtTs(gen, "date").replace(/-/g, "")}`;
  const cover = `<div class="cover"><div class="cls">${esc(o.cls)}</div><div class="brand">${logo}<div><b>LateralTrace</b><span>Lateral movement analysis</span></div></div>
    <div class="ctitle"><div class="kick">Digital forensics &amp; incident response</div><h1>${esc(o.title)}</h1><p>${esc(headline)}</p></div>
    <table class="cmeta"><tr><th>Case / reference</th><td>${esc(o.caseRef || "–")}</td></tr><tr><th>Report reference</th><td class="mono">${esc(ref)}</td></tr><tr><th>Prepared by</th><td>${esc(o.author || "–")}</td></tr>${o.org ? `<tr><th>Organisation</th><td>${esc(o.org)}</td></tr>` : ""}
      <tr><th>Report date</th><td>${T(gen, "dmy")}</td></tr><tr><th>Evidence period</th><td>${T(META.min, "dmy")} – ${T(META.max, "dmy")}</td></tr><tr><th>Time zone</th><td>${tzl}</td></tr><tr><th>Classification</th><td><b>${esc(o.cls)}</b></td></tr></table>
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
td { padding: 3.5px 6px; border-bottom: 1px solid #e2e8f0; vertical-align: top; }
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
.fcard dt { color: #64748b; } .fcard dd { margin: 0; }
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
