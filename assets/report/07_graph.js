
/* ============================================================== attack flow + propagation map */
const KCOL = {internet: "#e11d48", dc: "#7c3aed", server: "#ea580c", ws: "#2563eb", linux: "#059669", ip: "#64748b", remote: "#0284c7", host: "#2563eb"};
const KICON = k => ({internet: "internet", dc: "dc", server: "server", linux: "linux", ip: "ip", remote: "remote"}[k] || "ws");
const STEP_SEC = 1.35;
/* chain hops: edge id -> earliest chain step {t, f}; the first-access edge counts as part of the path */
const CHAIN_E = (function () {
  const m = new Map();
  for (const c of D.chains || []) for (const s of c.steps) { if (!okTs(s.t)) continue; const o = m.get(s.e); if (!o || s.t < o.t) m.set(s.e, {t: s.t, f: s.f}); }
  const fa = D.first && byId.get(D.first.id);
  if (fa) { const e = EDGES.find(x => (x.f || []).indexOf(fa.i) >= 0); if (e && !m.has(e.id)) m.set(e.id, {t: fa.t, f: fa.i}); }
  return m;
})();
const GV = {mode: CHAIN_E.size ? "path" : "all", failed: false, inferred: true, off: new Set()};
function hopTime(e) {
  if (GV.mode === "path" && CHAIN_E.has(e.id)) { const t = CHAIN_E.get(e.id).t; if (inRange(t)) return t; }
  if (e.ts && e.ts.length) { if (FS.from == null) return e.ts[0]; const x = e.ts.find(inRange); if (x != null) return x; }
  if (FS.from == null) return okTs(e.first) ? e.first : null;
  if (e.last >= FS.from && e.first <= FS.to && !(e.ts && e.ts.length && e.ok + e.oth === e.ts.length)) return Math.max(e.first, FS.from);
  return null;
}
function edgeHay(e) {
  if (!e._h) { const a = NODE.get(e.s) || {}, b = NODE.get(e.t) || {}; e._h = [nodeLabel(e.s), nodeLabel(e.t), e.m, (e.users || []).map(u => u[0]).join(" "), (a.aliases || []).join(" "), (b.aliases || []).join(" ")].join(" ").toLowerCase(); }
  return e._h;
}
function visibleHops() {
  const out = [];
  for (const e of EDGES) {
    if (GV.off.has(e.m) || e.s === e.t) continue;
    if (GV.mode === "path" && !CHAIN_E.has(e.id)) continue;
    const ok = e.ok + e.oth > 0;
    if (!ok && !GV.failed) continue;
    if (e.inf && !GV.inferred) continue;
    if (FS.sev && e.sev < FS.sev) continue;
    if (FS.hostEx.size && (FS.hostEx.has(nodeLabel(e.s)) || FS.hostEx.has(nodeLabel(e.t)))) continue;
    if (FS.acctEx.size) { const A = edgeAccounts(e); if (A.length && A.every(a => FS.acctEx.has(a))) continue; }
    if (FS.q && edgeHay(e).indexOf(FS.q) < 0) continue;
    const t = hopTime(e);
    if (t == null || !okTs(t)) continue;
    const f = GV.mode === "path" && CHAIN_E.has(e.id) ? CHAIN_E.get(e.id).f : (e.f || []).find(i => byId.has(i));
    const fo = byId.get(f);
    const acct = fo && fo.u ? (acctOf(fo) || userOf(fo)) : (e.users && e.users[0] ? e.users[0][0] : "");
    out.push({e, t, f, ok, acct, more: Math.max(0, (e.users || []).length - 1)});
  }
  out.sort((a, b) => a.t - b.t || a.e.id - b.e.id);
  return out;
}
function methodStats() {
  const m = new Map();
  for (const e of EDGES) { const x = m.get(e.m) || {n: 0, ev: 0}; x.n++; x.ev += e.ok + e.oth + e.fail; m.set(e.m, x); }
  return [...m].sort((a, b) => b[1].ev - a[1].ev);
}
const hopSub = h => h.ok ? `${num(h.e.ok + h.e.oth)} event${h.e.ok + h.e.oth === 1 ? "" : "s"}${h.e.fail ? ` · ${num(h.e.fail)} failed` : ""}${h.e.cfg ? " · saved only" : h.e.inf ? " · inferred" : ""}` : `${num(h.e.fail)} failed attempt${h.e.fail === 1 ? "" : "s"} only`;
function hopTip(h) {
  const e = h.e;
  return `<b>${esc(nodeLabel(e.s))} → ${esc(nodeLabel(e.t))}</b><br><span class="dot" style="background:${mColor(e.m)}"></span>${esc(e.m)} · ${esc(fmtTs(h.t))} ${esc(TZ.short())}<br>${esc(hopSub(h))}<br>${(e.users || []).slice(0, 4).map(u => esc(u[0]) + " ×" + num(u[1])).join("<br>")}${(e.users || []).length > 4 ? "<br>…" : ""}<br><span style="color:#94a3b8">Click for the evidence</span>`;
}

/* ---------- shared controller: DOM, method chips, player, recording */
function GraphView(kind, el, opts) {
  const V = {kind, el, hops: [], dirty: true, raf: 0, rec: null, recPhase: null, recInfo: null, hover: null, sel: null, drag: null};
  el.innerHTML = `<div class="ph"><div><h1>${opts.title}</h1><div class="sub">${opts.sub}</div></div><div class="acts">
      <button class="btn" data-a="png" title="Save the current view as a PNG image">${ico("image")} Save image</button>
      <button class="btn rec" data-a="rec" title="Replay from the first hop and save it as a video file">${ico("rec")} <span>Record video</span></button></div></div>
    <div class="gtool"><div class="seg" data-a="mode"><button data-m="path" title="Only the reconstructed pivot chains and the first access">${ico("route")} Attack path</button><button data-m="all" title="Every source → target path">All hops</button></div>
      <label class="chk" title="Paths with failed attempts only"><input type="checkbox" data-a="failed"> Failed-only paths</label>
      <label class="chk" title="Hops seen on one side only"><input type="checkbox" data-a="inferred" checked> Inferred hops</label>
      ${opts.tools || ""}<span class="sp"></span><span class="small muted" data-a="count"></span><button class="btn" data-a="fit">${ico("fit")} ${opts.fitLabel || "Fit"}</button></div>
    <div class="gmeth" data-a="meth"></div>
    <div class="gplay"><button class="btn pri" data-a="play" style="min-width:92px">${ico("play")} Play</button><select data-a="speed" title="Playback speed"><option value=".5">0.5×</option><option value="1" selected>1×</option><option value="2">2×</option><option value="4">4×</option><option value="8">8×</option></select><input type="range" data-a="slider" min="0" max="1000" value="1000"><span class="clk" data-a="clock"></span></div>
    <div class="gwrap"><canvas></canvas><div class="reclbl"></div><div class="ghint">${opts.hint}</div></div>`;
  const q = a => $(`[data-a="${a}"]`, el);
  V.cv = $("canvas", el);
  V.wrap = $(".gwrap", el);
  /* player */
  const P = V.player = {p: 0, N: 0, playing: false, speed: 1, last: 0, onEnd: null};
  P.time = () => { const H = V.hops; if (!H.length) return null; const i = Math.floor(P.p), fr = P.p - i; if (i >= H.length) return H[H.length - 1].t; const prev = i > 0 ? H[i - 1].t : H[0].t; return prev + (H[i].t - prev) * Math.min(1, fr * 2); };
  P.prog = i => P.p >= P.N ? 1 : i < Math.floor(P.p) ? 1 : i > Math.floor(P.p) ? 0 : Math.max(0, Math.min(1, (P.p - i - .35) / .6));
  P.play = () => { if (!P.N) return; if (P.p >= P.N) P.p = 0; P.playing = true; P.last = performance.now(); ui(); V.kick(); };
  P.pause = () => { P.playing = false; ui(); V.invalidate(); };
  P.tick = now => {
    if (!P.playing) return;
    const dt = Math.min(.1, (now - P.last) / 1000); P.last = now;
    P.p = Math.min(P.N, P.p + dt * P.speed / STEP_SEC);
    if (P.p >= P.N) { P.playing = false; ui(); P.onEnd && P.onEnd(); }
    uiClock();
  };
  function uiClock() {
    const t = P.time(), i = Math.min(P.N, Math.ceil(P.p));
    q("clock").textContent = t == null ? "no hops" : `${fmtTs(t)} ${TZ.short()} · hop ${i} of ${P.N}`;
    q("slider").value = P.N ? Math.round(P.p / P.N * 1000) : 1000;
  }
  function ui() {
    q("play").innerHTML = P.playing ? `${ico("pause")} Pause` : `${ico("play")} ${P.p >= P.N || P.p === 0 ? "Play" : "Resume"}`;
    q("rec").classList.toggle("live", !!V.recPhase);
    q("rec").classList.toggle("busy", V.recPhase === "prep" || V.recPhase === "save");
    $("span", q("rec")).textContent = {prep: "Starting…", rec: "Stop recording", save: "Saving…"}[V.recPhase] || "Record video";
    uiClock();
  }
  V.ui = ui;
  q("play").onclick = () => { if (V.rec) return; P.playing ? P.pause() : P.play(); };
  q("speed").onchange = e => { P.speed = +e.target.value; };
  q("slider").oninput = e => { P.playing = false; P.p = +e.target.value / 1000 * P.N; ui(); V.invalidate(); };
  /* toolbar */
  q("mode").onclick = e => { const b = e.target.closest("[data-m]"); if (!b) return; GV.mode = b.dataset.m; BUS.emit("gv"); };
  q("failed").onchange = e => { GV.failed = e.target.checked; BUS.emit("gv"); };
  q("inferred").onchange = e => { GV.inferred = e.target.checked; BUS.emit("gv"); };
  q("fit").onclick = () => { V.fit && V.fit(); V.invalidate(); };
  q("png").onclick = () => { V.draw(performance.now() / 1000); V.cv.toBlob(b => download(`LateralTrace_${kind === "flow" ? "attack-flow" : "propagation-map"}_${fileSafe(CASE)}.png`, b, "image/png")); };
  q("rec").onclick = () => recordView(V);
  q("meth").addEventListener("click", e => {
    const a = e.target.closest("[data-all]");
    if (a) { if (a.dataset.all === "1") GV.off.clear(); else methodStats().forEach(m => GV.off.add(m[0])); BUS.emit("gv"); return; }
    const c = e.target.closest("[data-mc]"); if (!c) return;
    const m = c.dataset.mc;
    if (e.shiftKey || e.ctrlKey) { GV.off.clear(); methodStats().forEach(x => x[0] !== m && GV.off.add(x[0])); }
    else GV.off.has(m) ? GV.off.delete(m) : GV.off.add(m);
    BUS.emit("gv");
  });
  V.syncTools = function () {
    $$("[data-m]", q("mode")).forEach(b => b.classList.toggle("on", b.dataset.m === GV.mode));
    $("[data-m=path]", q("mode")).disabled = !CHAIN_E.size;
    q("failed").checked = GV.failed; q("inferred").checked = GV.inferred;
    const vis = new Map(); for (const h of V.hops) vis.set(h.e.m, (vis.get(h.e.m) || 0) + 1);
    q("meth").innerHTML = `<span class="small muted" style="margin-right:4px">Methods</span>` + methodStats().map(([m, s]) => `<span class="mchip${GV.off.has(m) ? " off" : ""}" data-mc="${esc(m)}" title="Click to show or hide · Ctrl+click to show only this method"><i style="background:${mColor(m)}"></i>${esc(m)}<span class="n">${num(vis.get(m) || 0)}/${num(s.n)}</span></span>`).join("") +
      `<a class="small" data-all="1" style="margin-left:6px">all</a><a class="small" data-all="0">none</a>`;
    q("count").textContent = `${plural(V.hops.length, "hop")} shown`;
  };
  /* render loop */
  V.fitWrap = () => {
    const top = V.wrap.getBoundingClientRect().top + window.scrollY;
    const h = Math.max(440, Math.round(innerHeight - top - 16));
    if (Math.abs(V.wrap.offsetHeight - h) > 2) V.wrap.style.height = h + "px";
  };
  V.loop = now => {
    V.raf = 0;
    if (CUR !== kind) return;
    V.fitWrap();
    P.tick(now);
    V.draw(now / 1000);
    if (V.recPhase && now - (V.recDrawn || 0) > 250) { V.recDrawn = now; recStatus(V); }
    if (P.playing || V.rec || V.recPhase || V.anim) V.raf = requestAnimationFrame(V.loop);
  };
  V.kick = () => { if (!V.raf) V.raf = requestAnimationFrame(V.loop); };
  V.invalidate = () => V.kick();
  /* pointer */
  const cv = V.cv;
  cv.addEventListener("mousemove", e => {
    const r = cv.getBoundingClientRect(), x = e.clientX - r.left, y = e.clientY - r.top;
    if (V.drag) { V.pan(x - V.drag.x, y - V.drag.y); V.drag.x = x; V.drag.y = y; V.drag.moved = true; tip(); V.invalidate(); return; }
    const h = V.rec ? null : V.hit(x, y);
    const key = h ? h.type + ":" + (h.hop ? h.hop.e.id : h.id) : null;
    if (key !== V.hoverKey) { V.hoverKey = key; V.hover = h; V.invalidate(); }
    cv.style.cursor = h ? "pointer" : "grab";
    if (h && h.hop) tip(e, hopTip(h.hop)); else if (h && h.id) tip(e, `<b>${esc(nodeLabel(h.id))}</b><br>${esc(KINDNAME[nodeInfo(h.id).kind])}<br><span style="color:#94a3b8">Click for in / out details${kind === "map" ? " · double-click to focus" : ""}</span>`); else tip();
  });
  cv.addEventListener("mouseleave", () => { tip(); if (V.hover) { V.hover = null; V.hoverKey = null; V.invalidate(); } });
  cv.addEventListener("mousedown", e => { const r = cv.getBoundingClientRect(); V.drag = {x: e.clientX - r.left, y: e.clientY - r.top, moved: false}; cv.style.cursor = "grabbing"; });
  window.addEventListener("mouseup", e => {
    if (!V.drag) return;
    const d = V.drag; V.drag = null; cv.style.cursor = "grab";
    if (d.moved || e.target !== cv) return;
    const h = V.hit(d.x, d.y);
    if (h && h.hop) openEdge(h.hop.e);
    else if (h && h.id) { V.sel = V.sel === h.id ? null : h.id; openNode(h.id); V.invalidate(); }
    else if (V.sel) { V.sel = null; V.invalidate(); }
  });
  cv.addEventListener("wheel", e => { e.preventDefault(); V.wheel(e); V.invalidate(); }, {passive: false});
  window.addEventListener("resize", () => { if (CUR === kind) V.invalidate(); });
  return V;
}
/* Recording runs in phases so the user always sees what is happening:
   prep (the browser starts its video encoder, which can take a few seconds) → rec (replaying,
   with elapsed time, hop and time left) → save (closing the file) → a toast with the file name and size. */
function recordView(V) {
  if (V.recPhase === "prep" || V.recPhase === "save") return;
  if (V.rec) { stopRecording(V, true); return; }
  if (!window.MediaRecorder || !V.cv.captureStream) { toast("This browser cannot record the canvas. Open the report in Edge or Chrome."); return; }
  if (!V.hops.length) { toast("Nothing to record: no hops match the current filters."); return; }
  V.player.pause();
  V.recPhase = "prep"; V.recInfo = {t0: performance.now()};
  V.ui(); recStatus(V);
  // let the browser paint "Preparing" before the encoder start-up blocks it
  requestAnimationFrame(() => setTimeout(() => startRecording(V), 40));
}
function startRecording(V) {
  const types = ["video/mp4;codecs=avc1.640028", "video/mp4;codecs=avc1.42E01E", "video/mp4", "video/webm;codecs=vp9", "video/webm;codecs=vp8", "video/webm"];
  const mime = types.find(t => { try { return MediaRecorder.isTypeSupported(t); } catch (e) { return false; } }) || "";
  let stream, rec;
  const fail = msg => { V.rec = null; V.recPhase = null; V.ui(); recStatus(V); toast(msg, 6000); };
  try { stream = V.cv.captureStream(30); rec = new MediaRecorder(stream, mime ? {mimeType: mime, videoBitsPerSecond: 10e6} : {videoBitsPerSecond: 10e6}); }
  catch (err) { fail("Recording is not available here: " + err.message); return; }
  const chunks = [];
  const name = `LateralTrace_${V.kind === "flow" ? "attack-flow" : "propagation-map"}_${fileSafe(CASE)}`;
  rec.ondataavailable = ev => { if (ev.data && ev.data.size) { chunks.push(ev.data); V.recInfo.bytes = (V.recInfo.bytes || 0) + ev.data.size; } };
  rec.onerror = ev => { try { stream.getTracks().forEach(t => t.stop()); } catch (e) { /* already stopped */ } fail("Recording failed: " + ((ev.error && ev.error.message) || "the browser stopped the encoder")); };
  rec.onstart = () => {
    // the encoder is running: replay from the first hop
    V.recPhase = "rec"; V.recInfo.start = performance.now();
    V.player.p = 0; V.player.play();
    V.ui(); recStatus(V);
  };
  rec.onstop = () => {
    stream.getTracks().forEach(t => t.stop());
    V.recPhase = "save"; recStatus(V); V.ui();
    setTimeout(() => {
      const type = (rec.mimeType || mime || "video/webm").split(";")[0], ext = /mp4/.test(type) ? "mp4" : "webm";
      const cancelled = V.recInfo.cancelled;
      V.rec = null; V.recPhase = null; V.player.onEnd = null; V.ui(); recStatus(V); V.invalidate();
      if (!chunks.length) { toast("The browser produced no video data. Try again, or use Edge or Chrome.", 6000); return; }
      const blob = new Blob(chunks, {type});
      download(`${name}.${ext}`, blob, type);
      toast(`${cancelled ? "Stopped early. " : ""}Saved ${name}.${ext} (${fmtBytes(blob.size)}, ${fmtSecs((performance.now() - V.recInfo.start) / 1000)}) to your downloads folder.`, 6000);
    }, 30);
  };
  V.rec = rec; V.hover = null; V.hoverKey = null; tip();
  V.player.onEnd = () => setTimeout(() => stopRecording(V, false), 1600);
  try { rec.start(250); }
  catch (err) { stream.getTracks().forEach(t => t.stop()); fail("Recording could not start: " + err.message); }
}
function stopRecording(V, byUser) {
  const rec = V.rec;
  if (!rec) return;
  V.recInfo.cancelled = byUser && V.player.p < V.player.N;
  V.player.onEnd = null; V.player.playing = false;
  if (rec.state !== "inactive") { V.recPhase = "save"; V.ui(); recStatus(V); rec.stop(); }
}
const fmtSecs = s => { s = Math.max(0, Math.round(s)); return Math.floor(s / 60) + ":" + String(s % 60).padStart(2, "0"); };
const fmtBytes = n => n >= 1048576 ? (n / 1048576).toFixed(1) + " MB" : Math.max(1, Math.round(n / 1024)) + " KB";
/* the status pill over the canvas (a DOM element, so it never appears in the video itself) */
function recStatus(V) {
  const el = $(".reclbl", V.el), ph = V.recPhase;
  el.className = "reclbl" + (ph ? " on " + ph : "");
  if (!ph) return;
  const I = V.recInfo || {}, P = V.player;
  let txt, pct = 0;
  if (ph === "prep") txt = `Preparing the video encoder… ${fmtSecs((performance.now() - I.t0) / 1000)}`;
  else if (ph === "save") { txt = "Finishing the video file…"; pct = 100; }
  else {
    const el2 = (performance.now() - I.start) / 1000, left = Math.max(0, (P.N - P.p) * STEP_SEC / P.speed) + (P.p < P.N ? 1.6 : 0);
    pct = P.N ? Math.min(100, P.p / P.N * 100) : 100;
    txt = `REC ${fmtSecs(el2)} · hop ${Math.min(P.N, Math.ceil(P.p))} of ${P.N} · about ${fmtSecs(left)} left${I.bytes ? " · " + fmtBytes(I.bytes) : ""}`;
  }
  el.innerHTML = `<i class="d"></i><span>${esc(txt)}</span><span class="bar"><i style="width:${pct.toFixed(1)}%"></i></span>${ph === "rec" ? `<small>Click “Stop recording” to end early</small>` : ""}`;
}
function clockCard(g, x, y, w, t, sub, light) {
  rrect(g, x, y, w, 64, 12); g.fillStyle = light ? "rgba(255,255,255,.96)" : "#0b1020"; g.fill();
  g.strokeStyle = light ? "#e5e7ef" : "#0b1020"; g.lineWidth = 1; g.stroke();
  g.textAlign = "left"; g.textBaseline = "alphabetic";
  g.font = FONT(700, 10, "mono"); g.fillStyle = light ? "#64748b" : "#94a3b8";
  g.fillText(t == null ? "" : fmtTs(t, "long").toUpperCase(), x + 12, y + 18);
  g.font = FONT(500, 22, "mono"); g.fillStyle = light ? "#0f172a" : "#fff";
  g.fillText(t == null ? "--:--:--" : fmtTs(t, "time"), x + 12, y + 42);
  g.font = FONT(500, 10.5, "mono"); g.fillStyle = light ? "#64748b" : "#94a3b8";
  g.fillText(fitText(g, sub, w - 24), x + 12, y + 57);
}
function legend(g, x, y, hops) {
  const ms = [...new Set(hops.map(h => h.e.m))];
  if (!ms.length) return;
  g.font = FONT(600, 11);
  let w = 16; for (const m of ms) w += g.measureText(m).width + 34;
  w = Math.min(w, 900);
  rrect(g, x, y - 13, w, 26, 13); g.fillStyle = "rgba(255,255,255,.94)"; g.fill(); g.strokeStyle = "#e5e7ef"; g.lineWidth = 1; g.stroke();
  let cx = x + 12;
  g.textBaseline = "middle"; g.textAlign = "left";
  for (const m of ms) { const tw = g.measureText(m).width; if (cx + tw + 30 > x + w) break; g.strokeStyle = mColor(m); g.lineWidth = 3; g.beginPath(); g.moveTo(cx, y); g.lineTo(cx + 14, y); g.stroke(); g.fillStyle = "#334155"; g.fillText(m, cx + 19, y + .5); cx += tw + 34; }
}

/* ---------- attack flow (swimlanes, time downwards) */
const FLOW = {V: null, lanes: [], L: new Map(), sx: 0, sy: 0, laneW: 0, lw: 196, gaps: [], contentH: 0};
const HEAD_H = 96, GUT = 148, ROW_H = 74, GAP_THR = 30 * 60e6;
INIT.flow = function () {
  const V = FLOW.V = GraphView("flow", $("#v-flow"), {
    title: "Attack flow", sub: "Hosts left to right in the order they were first involved; time runs downwards. Each arrow is one hop: who went where, how, and when.",
    tools: `<div class="seg" data-a="lw" title="Lane width"><button data-w="0" class="on">Fit width</button><button data-w="150">Compact</button><button data-w="250">Wide</button></div>`,
    fitLabel: "Back to top", hint: "Scroll to move through time · Shift+scroll or drag to pan · click an arrow for its evidence, a host card for its in / out"
  });
  $("[data-a=lw]", V.el).onclick = e => { const b = e.target.closest("[data-w]"); if (!b) return; FLOW.laneW = +b.dataset.w; $$("[data-w]", V.el).forEach(x => x.classList.toggle("on", x === b)); V.invalidate(); };
  V.fit = () => { FLOW.sx = 0; FLOW.sy = 0; };
  V.pan = (dx, dy) => { FLOW.sx -= dx; FLOW.sy -= dy; };
  V.wheel = e => { if (e.shiftKey || Math.abs(e.deltaX) > Math.abs(e.deltaY)) FLOW.sx += (e.deltaX || e.deltaY); else FLOW.sy += e.deltaY; };
  V.hit = flowHit;
  V.draw = drawFlow;
  RENDER.flow();
};
RENDER.flow = function () {
  const V = FLOW.V;
  V.hops = visibleHops();
  const lanes = [], L = new Map();
  for (const h of V.hops) for (const id of [h.e.s, h.e.t]) if (!L.has(id)) { const o = {id, ni: nodeInfo(id), ins: 0, outs: 0, reach: null, first: h.t, firstY: 0, depth: 0, idx: lanes.length}; L.set(id, o); lanes.push(o); }
  /* depth = hops from an entry point, in time order */
  for (const h of V.hops) { const s = L.get(h.e.s), t = L.get(h.e.t); s.outs++; t.ins++; if (t.reach == null && h.ok) { t.reach = h.t; t.depth = s.depth + 1; t.reachHop = h; } }
  FLOW.lanes = lanes; FLOW.L = L;
  let y = HEAD_H + 40; FLOW.gaps = [];
  V.hops.forEach((h, i) => {
    if (i > 0 && h.t - V.hops[i - 1].t > GAP_THR) { FLOW.gaps.push({y: y - 12, d: h.t - V.hops[i - 1].t}); y += 30; }
    h.y = y; y += ROW_H;
  });
  for (const l of lanes) { const h = l.reachHop || V.hops.find(x => x.e.s === l.id || x.e.t === l.id); l.firstY = h ? h.y : HEAD_H; }
  FLOW.contentH = y + 30;
  V.player.N = V.hops.length; V.player.p = V.player.N; V.player.playing = false;
  V.syncTools(); V.ui(); V.invalidate();
};
ENTER.flow = () => { if (FLOW.V) { FLOW.V.fitWrap(); FLOW.V.invalidate(); } };
function flowLaneX(i) { return GUT + i * FLOW.lw + FLOW.lw / 2 - FLOW.sx; }
function flowHit(x, y) {
  const V = FLOW.V;
  if (y < HEAD_H && x > GUT) { const i = Math.floor((x + FLOW.sx - GUT) / FLOW.lw); const l = FLOW.lanes[i]; return l ? {type: "node", id: l.id} : null; }
  if (x < GUT || y < HEAD_H) return null;
  const cy = y + FLOW.sy;
  let best = null, bd = 20;
  V.hops.forEach((h, i) => {
    if (V.player.prog(i) <= 0) return;
    const d = Math.abs(h.y - cy); if (d > bd) return;
    const a = flowLaneX(FLOW.L.get(h.e.s).idx), b = flowLaneX(FLOW.L.get(h.e.t).idx);
    if (x < Math.min(a, b) - 14 || x > Math.max(a, b) + 14) return;
    bd = d; best = {type: "hop", hop: h};
  });
  return best;
}
function drawFlow(now) {
  const V = FLOW.V, {g, W, H} = sizeCanvas(V.cv), P = V.player, hops = V.hops;
  const LW = FLOW.lw = FLOW.laneW || Math.max(128, Math.min(280, (W - GUT - 16) / Math.max(1, FLOW.lanes.length)));
  g.fillStyle = "#fff"; g.fillRect(0, 0, W, H);
  if (!hops.length) {
    g.fillStyle = "#64748b"; g.font = FONT(500, 15); g.textAlign = "center"; g.textBaseline = "middle";
    g.fillText(GV.mode === "path" ? "No attack-path hops match the current filters — try “All hops”." : "No hops match the current filters.", W / 2, H / 2);
    return;
  }
  const contentW = GUT + FLOW.lanes.length * LW + 24;
  /* follow the playhead */
  const cur = Math.min(hops.length - 1, Math.floor(P.p));
  if (P.playing || V.rec) {
    const h = hops[cur], ty = (h.y + (P.p >= P.N ? 0 : 0)) - H * .58;
    FLOW.sy += (ty - FLOW.sy) * .12;
    const a = flowLaneX(FLOW.L.get(h.e.s).idx) + FLOW.sx, b = flowLaneX(FLOW.L.get(h.e.t).idx) + FLOW.sx;
    if (contentW > W) { const tx = (a + b) / 2 - (W + GUT) / 2; FLOW.sx += (tx - FLOW.sx) * .1; }
  }
  FLOW.sx = Math.max(0, Math.min(FLOW.sx, Math.max(0, contentW - W)));
  FLOW.sy = Math.max(0, Math.min(FLOW.sy, Math.max(0, FLOW.contentH - H + 20)));
  const sy = FLOW.sy, Y = y => y - sy;
  const curT = P.time();
  const cursorY = P.p >= P.N ? Infinity : (() => { const i = Math.floor(P.p), fr = P.p - i, prev = i > 0 ? hops[i - 1].y : hops[0].y - ROW_H * .6; return prev + (hops[i].y - prev) * Math.min(1, fr * 2); })();
  const hl = V.hover && V.hover.type === "node" ? V.hover.id : V.sel;
  /* lanes */
  FLOW.lanes.forEach((l, i) => {
    const cx = flowLaneX(i), x0 = cx - LW / 2;
    if (x0 > W || x0 + LW < GUT) return;
    if (i % 2) { g.fillStyle = "#fafbfd"; g.fillRect(x0, HEAD_H, LW, H - HEAD_H); }
    if (hl === l.id) { g.fillStyle = "rgba(79,70,229,.05)"; g.fillRect(x0, HEAD_H, LW, H - HEAD_H); }
    g.strokeStyle = "#e2e6ef"; g.lineWidth = 1.5; g.setLineDash([4, 6]);
    g.beginPath(); g.moveTo(cx, HEAD_H); g.lineTo(cx, H); g.stroke(); g.setLineDash([]);
    const ya = Math.max(HEAD_H, Y(l.firstY)), yb = Math.min(H, Y(Math.min(FLOW.contentH, cursorY)));
    if (yb > ya) { g.strokeStyle = rgba(KCOL[l.ni.kind] || "#2563eb", l.reach != null ? .55 : .3); g.lineWidth = l.reach != null ? 4 : 2.5; g.beginPath(); g.moveTo(cx, ya); g.lineTo(cx, yb); g.stroke(); }
  });
  /* gap bands */
  g.textAlign = "left"; g.textBaseline = "middle";
  for (const gp of FLOW.gaps) {
    const y = Y(gp.y); if (y < HEAD_H - 20 || y > H + 20) continue;
    g.fillStyle = "#f4f5f9"; g.fillRect(GUT, y - 11, W - GUT, 22);
    g.font = FONT(600, 11); g.fillStyle = "#94a3b8"; g.fillText("…  " + fmtDur(gp.d) + " later", GUT + 12, y + .5);
  }
  /* hops */
  hops.forEach((h, i) => {
    const y = Y(h.y); if (y < HEAD_H - 40 || y > H + 40) return;
    const pr = P.prog(i);
    const s = FLOW.L.get(h.e.s), t = FLOW.L.get(h.e.t), x1 = flowLaneX(s.idx), x2 = flowLaneX(t.idx);
    const dim = hl && h.e.s !== hl && h.e.t !== hl;
    const hov = V.hover && V.hover.hop === h;
    if (pr <= 0) { g.globalAlpha = .07; drawFlowHop(g, h, x1, x2, y, 1, false, LW); g.globalAlpha = 1; return; }
    g.globalAlpha = dim ? .18 : 1;
    drawFlowHop(g, h, x1, x2, y, pr, hov || (i === Math.floor(P.p) && P.p < P.N), LW, now);
    g.globalAlpha = 1;
  });
  /* playhead */
  if (cursorY !== Infinity) {
    const y = Y(cursorY);
    g.strokeStyle = "rgba(79,70,229,.55)"; g.lineWidth = 1.5; g.setLineDash([2, 4]);
    g.beginPath(); g.moveTo(GUT, y); g.lineTo(W, y); g.stroke(); g.setLineDash([]);
  }
  /* gutter (sticky left) */
  g.fillStyle = "#fff"; g.fillRect(0, HEAD_H, GUT, H - HEAD_H);
  g.strokeStyle = "#e5e7ef"; g.lineWidth = 1; g.beginPath(); g.moveTo(GUT + .5, HEAD_H); g.lineTo(GUT + .5, H); g.stroke();
  let lastDay = null;
  const T0 = hops[0].t;
  hops.forEach((h, i) => {
    const y = Y(h.y), day = dayKey(h.t), newDay = day !== lastDay; lastDay = day;
    if (y < HEAD_H - 30 || y > H + 30) return;
    g.globalAlpha = P.prog(i) > 0 ? 1 : .3;
    g.textAlign = "right"; g.textBaseline = "alphabetic";
    if (newDay) { g.font = FONT(700, 10.5); g.fillStyle = "#4f46e5"; g.fillText(fmtTs(h.t, "long").toUpperCase(), GUT - 14, y - 15); }
    g.font = FONT(600, 13, "mono"); g.fillStyle = "#0f172a"; g.fillText(fmtTs(h.t, "time"), GUT - 14, y + 4);
    g.font = FONT(400, 10.5); g.fillStyle = "#94a3b8"; g.fillText(i === 0 ? "T+0" : "T+" + fmtDur(h.t - T0), GUT - 14, y + 18);
    g.globalAlpha = 1;
  });
  /* headers (sticky top) */
  g.fillStyle = "#fff"; g.fillRect(0, 0, W, HEAD_H);
  g.strokeStyle = "#e5e7ef"; g.beginPath(); g.moveTo(0, HEAD_H + .5); g.lineTo(W, HEAD_H + .5); g.stroke();
  g.save(); g.beginPath(); g.rect(GUT, 0, W - GUT, HEAD_H); g.clip();
  FLOW.lanes.forEach((l, i) => {
    const cx = flowLaneX(i); if (cx + LW / 2 < GUT || cx - LW / 2 > W) return;
    const reached = curT == null || P.p >= P.N || l.first <= curT;
    flowCard(g, l, cx - LW / 2 + 7, 10, LW - 14, HEAD_H - 20, reached, hl === l.id);
  });
  g.restore();
  /* corner clock */
  const ct = P.p >= P.N ? hops[hops.length - 1].t : curT;
  clockCard(g, 8, 14, GUT - 16, ct, `${TZ.short()} · ${Math.min(P.N, Math.ceil(P.p))}/${P.N}`, true);
  /* legend + watermark */
  legend(g, GUT + 12, H - 22, hops);
  g.font = FONT(600, 11); g.fillStyle = "#94a3b8"; g.textAlign = "right"; g.textBaseline = "alphabetic";
  g.fillText("LateralTrace" + (CASE ? " · " + CASE : ""), W - 12, H - 10);
}
function flowCard(g, l, x, y, w, h, reached, hl) {
  const col = KCOL[l.ni.kind] || "#2563eb";
  g.globalAlpha = reached ? 1 : .35;
  g.shadowColor = "rgba(15,23,42,.08)"; g.shadowBlur = 8; g.shadowOffsetY = 2;
  rrect(g, x, y, w, h, 12); g.fillStyle = "#fff"; g.fill();
  g.shadowBlur = 0; g.shadowOffsetY = 0;
  g.lineWidth = hl ? 2 : 1; g.strokeStyle = hl ? "#4f46e5" : "#e2e6ef";
  if (!l.ni.timeline && l.ni.kind !== "internet") g.setLineDash([4, 3]);
  g.stroke(); g.setLineDash([]);
  g.fillStyle = col; rrect(g, x + 1, y + 12, 3, h - 24, 2); g.fill();
  const small = w < 150;
  const ic = small ? 26 : 32;
  rrect(g, x + 10, y + 10, ic, ic, 9); g.fillStyle = rgba(col, .12); g.fill();
  cIcon(g, KICON(l.ni.kind), x + 10 + ic / 2, y + 10 + ic / 2, ic * .6, col, rgba(col, .18));
  g.textAlign = "left"; g.textBaseline = "alphabetic";
  g.font = FONT(700, small ? 12 : 13); g.fillStyle = "#0f172a";
  g.fillText(fitText(g, l.ni.label, w - ic - 22), x + ic + 16, y + 24);
  g.font = FONT(400, 10.5, "mono"); g.fillStyle = "#64748b";
  g.fillText(fitText(g, l.ni.ip && l.ni.ip !== l.ni.label ? l.ni.ip : (l.ni.nick || KINDNAME[l.ni.kind]), w - ic - 22), x + ic + 16, y + 39);
  /* badge + in/out */
  const badge = l.ni.kind === "internet" ? ["INTERNET", "#e11d48"] : l.ins === 0 ? ["ENTRY", "#e11d48"] : l.ni.kind === "dc" ? ["DC · HOP " + l.depth, "#7c3aed"] : ["HOP " + l.depth, "#4f46e5"];
  g.font = FONT(750, 9.5);
  const bw = g.measureText(badge[0]).width + 12;
  rrect(g, x + 10, y + h - 22, bw, 16, 5); g.fillStyle = rgba(badge[1], .1); g.fill();
  g.fillStyle = badge[1]; g.textBaseline = "middle"; g.fillText(badge[0], x + 16, y + h - 13.5);
  g.font = FONT(700, 11.5); g.textAlign = "right";
  const o1 = `↑${l.outs}`, i1 = `↓${l.ins}`, ow = g.measureText(o1).width, iw = g.measureText(i1).width;
  if (x + 10 + bw + 12 + ow + iw + 8 < x + w - 8) { g.fillStyle = "#ea580c"; g.fillText(o1, x + w - 10, y + h - 13.5); g.fillStyle = "#2563eb"; g.fillText(i1, x + w - 18 - ow, y + h - 13.5); }
  g.globalAlpha = 1;
}
function drawFlowHop(g, h, x1, x2, y, pr, hot, LW, now) {
  const col = mColor(h.e.m), dir = x2 >= x1 ? 1 : -1;
  const xs = x1 + dir * 6, xe = x2 - dir * 10, xm = xs + (xe - xs) * pr;
  g.lineCap = "round";
  if (hot) { g.strokeStyle = rgba(col, .18); g.lineWidth = 12; g.beginPath(); g.moveTo(xs, y); g.lineTo(xm, y); g.stroke(); }
  g.strokeStyle = col; g.lineWidth = hot ? 3.2 : 2.4;
  if (!h.ok) g.setLineDash([7, 5]);
  g.beginPath(); g.moveTo(xs, y); g.lineTo(xm, y); g.stroke(); g.setLineDash([]);
  g.beginPath(); g.arc(x1, y, 5.5, 0, 7); g.fillStyle = "#fff"; g.fill(); g.lineWidth = 2.4; g.strokeStyle = col; g.stroke();
  if (pr < 1) { g.beginPath(); g.arc(xm, y, 4, 0, 7); g.fillStyle = col; g.fill(); return; }
  arrowHead(g, x2 - dir * 5, y, dir > 0 ? 0 : Math.PI, 12, col);
  if (!h.ok) { g.font = FONT(800, 13); g.fillStyle = "#dc2626"; g.textAlign = "center"; g.textBaseline = "middle"; g.fillText("✕", x2 + dir * 14, y - 12); }
  const span = Math.abs(x2 - x1), mid = (x1 + x2) / 2;
  g.font = FONT(700, 11.5);
  const label = h.e.m, lw = g.measureText(label).width + 18;
  const roomy = span > lw + 30;
  pill(g, mid, y, label, col, "#fff", {align: "center", font: FONT(700, 11.5), h: 21});
  if (roomy || hot) {
    const maxW = Math.max(LW - 20, span - 24);
    g.textAlign = "center"; g.textBaseline = "alphabetic";
    if (h.acct) { g.font = FONT(650, 11.5); g.fillStyle = "#1e293b"; g.fillText(fitText(g, h.acct + (h.more ? `  +${h.more}` : ""), maxW), mid, y - 16); }
    g.font = FONT(400, 10.5); g.fillStyle = h.ok ? "#64748b" : "#dc2626"; g.fillText(fitText(g, hopSub(h), maxW), mid, y + 25);
  }
}

/* ---------- propagation map (left to right by hop depth, or in / out around one host) */
const MAP = {V: null, focus: "", nodes: [], N: new Map(), links: [], cam: {x: 40, y: 40, k: 1}, cols: [], fitted: false};
const NW = 220, NH = 66;
INIT.map = function () {
  const V = MAP.V = GraphView("map", $("#v-map"), {
    title: "Propagation map", sub: "Where access came in and where it went next: entry points on the left, each hop one column further right. Pick a host to see only its inbound (left) and outbound (right) connections.",
    tools: `<label class="small muted" style="display:flex;gap:6px;align-items:center">Focus <select data-a="focus" style="max-width:260px"></select></label>`,
    hint: "Drag to pan · scroll to zoom · click a host for details · double-click a host to focus on its in / out"
  });
  $("[data-a=focus]", V.el).onchange = e => { MAP.focus = e.target.value; MAP.fitted = false; RENDER.map(); };
  V.cv.addEventListener("dblclick", e => { const r = V.cv.getBoundingClientRect(), h = V.hit(e.clientX - r.left, e.clientY - r.top); if (h && h.id) { MAP.focus = MAP.focus === h.id ? "" : h.id; MAP.fitted = false; closeDrawer(); RENDER.map(); } });
  V.fit = mapFit;
  V.pan = (dx, dy) => { MAP.cam.x += dx; MAP.cam.y += dy; };
  V.wheel = e => { const r = V.cv.getBoundingClientRect(), mx = e.clientX - r.left, my = e.clientY - r.top, c = MAP.cam, k2 = Math.max(.12, Math.min(2.5, c.k * Math.exp(-e.deltaY * .0015))); c.x = mx - (mx - c.x) * k2 / c.k; c.y = my - (my - c.y) * k2 / c.k; c.k = k2; };
  V.hit = mapHit;
  V.draw = drawMap;
  RENDER.map();
};
ENTER.map = () => { if (MAP.V) { MAP.V.fitWrap(); if (!MAP.fitted) { mapFit(); } MAP.V.invalidate(); } };
RENDER.map = function () {
  const V = MAP.V;
  const all = visibleHops();
  /* focus selector */
  const deg = new Map(); for (const h of all) { deg.set(h.e.s, (deg.get(h.e.s) || 0) + 1); deg.set(h.e.t, (deg.get(h.e.t) || 0) + 1); }
  if (MAP.focus && !deg.has(MAP.focus)) MAP.focus = "";
  const fs = $("[data-a=focus]", V.el);
  fs.innerHTML = `<option value="">Whole network</option>` + [...deg].sort((a, b) => b[1] - a[1]).slice(0, 400).map(([id, n]) => `<option value="${esc(id)}"${id === MAP.focus ? " selected" : ""}>${esc(nodeLabel(id))} (${n})</option>`).join("");
  const N = new Map(), nodes = [];
  const get = (id, key) => { key = key || id; let n = N.get(key); if (!n) { n = {key, id, ni: nodeInfo(id), depth: 0, reach: null, first: null, ins: 0, outs: 0}; N.set(key, n); nodes.push(n); } return n; };
  let hops;
  MAP.cols = [];
  if (MAP.focus) {
    const F0 = MAP.focus;
    hops = all.filter(h => h.e.s === F0 || h.e.t === F0);
    const c = get(F0);
    const ins = [], outs = [];
    for (const h of hops) {
      if (h.e.t === F0) { const n = get(h.e.s, "in:" + h.e.s); if (n.first == null) { n.first = h.t; ins.push(n); } n.outs++; c.ins++; h.sk = n.key; h.tk = F0; }
      else { const n = get(h.e.t, "out:" + h.e.t); if (n.first == null) { n.first = h.t; outs.push(n); } n.ins++; c.outs++; h.sk = F0; h.tk = n.key; }
      if (c.first == null || h.t < c.first) c.first = h.t;
    }
    const gap = 96, col = (L, x) => L.forEach((n, i) => { n.x = x; n.y = (i - (L.length - 1) / 2) * gap - NH / 2; });
    col(ins, -460 - NW / 2); col(outs, 460 - NW / 2); c.x = -NW / 2; c.y = -NH / 2;
    c.reach = c.first;
    const topY = -((Math.max(ins.length, outs.length, 1) - 1) / 2) * gap - NH / 2 - 40;
    MAP.cols = [{x: -460, y: topY, label: `INBOUND — came from (${ins.length})`, col: "#2563eb"}, {x: 0, y: topY, label: "FOCUS HOST", col: "#4f46e5"}, {x: 460, y: topY, label: `OUTBOUND — went to (${outs.length})`, col: "#ea580c"}];
    for (const n of ins) n.reach = n.first;
    for (const n of outs) n.reach = n.first;
  } else {
    hops = all;
    for (const h of hops) {
      const s = get(h.e.s), t = get(h.e.t);
      if (s.first == null) s.first = h.t;
      if (t.first == null) t.first = h.t;
      s.outs++; t.ins++;
      if (t.reach == null && h.ok) { t.reach = h.t; t.depth = Math.min(12, s.depth + 1); }
      h.sk = s.key; h.tk = t.key;
    }
    const cols = [];
    for (const n of nodes) (cols[n.depth] = cols[n.depth] || []).push(n);
    const C = cols.map(c => c || []);
    const gx = 390, gy = 92, tallest = Math.max(1, ...C.map(c => c.length));
    C.forEach((col, d) => {
      col.sort((a, b) => (a.reach == null ? a.first : a.reach) - (b.reach == null ? b.first : b.reach));
      const off = (tallest - col.length) * gy / 2;
      col.forEach((n, i) => { n.x = d * gx; n.y = off + i * gy; });
      if (col.length) MAP.cols.push({x: d * gx + NW / 2, y: -36, label: d === 0 ? "ENTRY POINTS" : "HOP " + d, col: d === 0 ? "#e11d48" : "#4f46e5"});
    });
  }
  /* parallel links between the same pair get offsets */
  const pairN = new Map();
  for (const h of hops) { const k = h.sk + ">" + h.tk; h.pi = pairN.get(k) || 0; pairN.set(k, h.pi + 1); }
  for (const h of hops) h.pn = pairN.get(h.sk + ">" + h.tk);
  MAP.nodes = nodes; MAP.N = N;
  V.hops = hops;
  V.player.N = hops.length; V.player.p = hops.length; V.player.playing = false;
  V.syncTools(); V.ui();
  if (!MAP.fitted && CUR === "map") { V.fitWrap(); mapFit(); }
  V.invalidate();
};
function mapFit() {
  const V = MAP.V, W = V.cv.clientWidth, H = V.cv.clientHeight;
  if (!MAP.nodes.length || !W) return;
  let x0 = Infinity, y0 = Infinity, x1 = -Infinity, y1 = -Infinity;
  for (const n of MAP.nodes) { x0 = Math.min(x0, n.x); y0 = Math.min(y0, n.y); x1 = Math.max(x1, n.x + NW); y1 = Math.max(y1, n.y + NH); }
  for (const c of MAP.cols) { y0 = Math.min(y0, c.y - 10); }
  const k = Math.max(.12, Math.min(1.25, (W - 60) / (x1 - x0 + 40), (H - 140) / (y1 - y0 + 20)));
  MAP.cam = {k, x: (W - (x1 - x0) * k) / 2 - x0 * k, y: Math.max(86, 86 + (H - 140 - (y1 - y0) * k) / 2) - y0 * k};
  MAP.fitted = true;
}
function mapEnds(h) {
  const s = MAP.N.get(h.sk), t = MAP.N.get(h.tk);
  const off = (h.pi - (h.pn - 1) / 2) * 9;
  const back = t.x <= s.x;
  const p0 = [s.x + NW, s.y + NH / 2 + off], p3 = [t.x, t.y + NH / 2 + off];
  const dx = back ? 160 : Math.max(60, (p3[0] - p0[0]) * .45);
  return {p0, p1: [p0[0] + dx, p0[1] + (back ? 40 : 0)], p2: [p3[0] - dx, p3[1] + (back ? 40 : 0)], p3, back};
}
function mapHit(x, y) {
  const c = MAP.cam, wx = (x - c.x) / c.k, wy = (y - c.y) / c.k, V = MAP.V;
  for (let i = MAP.nodes.length - 1; i >= 0; i--) { const n = MAP.nodes[i]; if (wx >= n.x && wx <= n.x + NW && wy >= n.y && wy <= n.y + NH && mapNodeVisible(n)) return {type: "node", id: n.id}; }
  let best = null, bd = 9 / c.k;
  V.hops.forEach((h, i) => {
    if (V.player.prog(i) <= 0) return;
    const E = mapEnds(h);
    for (let k = 0; k <= 24; k++) { const p = bez(E.p0, E.p1, E.p2, E.p3, k / 24), d = Math.hypot(p[0] - wx, p[1] - wy); if (d < bd) { bd = d; best = {type: "hop", hop: h}; } }
  });
  return best;
}
function mapNodeVisible(n) {
  const P = MAP.V.player;
  if (P.p >= P.N) return true;
  const t = P.time();
  return n.first != null && t != null && n.first <= t;
}
function drawMap(now) {
  const V = MAP.V, {g, W, H, dpr} = sizeCanvas(V.cv), P = V.player, c = MAP.cam;
  g.fillStyle = "#fff"; g.fillRect(0, 0, W, H);
  /* dotted background */
  g.fillStyle = "#e9ecf3";
  const step = 26 * c.k; if (step > 8) { for (let x = ((c.x % step) + step) % step; x < W; x += step) for (let y = ((c.y % step) + step) % step; y < H; y += step) g.fillRect(x, y, 1.4, 1.4); }
  if (!V.hops.length) {
    g.fillStyle = "#64748b"; g.font = FONT(500, 15); g.textAlign = "center"; g.textBaseline = "middle";
    g.fillText(GV.mode === "path" ? "No attack-path hops match the current filters — try “All hops”." : "No hops match the current filters.", W / 2, H / 2);
    return;
  }
  g.setTransform(dpr * c.k, 0, 0, dpr * c.k, dpr * c.x, dpr * c.y);
  const hlId = V.hover && V.hover.type === "node" ? V.hover.id : V.sel;
  const curI = Math.floor(P.p), playing = P.p < P.N;
  const showAll = V.hops.length <= 14 || (!!MAP.focus && V.hops.length <= 60);
  /* column headings */
  g.textAlign = "center"; g.textBaseline = "alphabetic";
  for (const col of MAP.cols) { g.font = FONT(750, 11); g.fillStyle = col.col; g.fillText(col.label, col.x, col.y); }
  /* links */
  V.hops.forEach((h, i) => {
    const pr = P.prog(i); if (pr <= 0) return;
    const E = mapEnds(h), col = mColor(h.e.m);
    const rel = !hlId || h.e.s === hlId || h.e.t === hlId;
    const hot = (V.hover && V.hover.hop === h) || (playing && i === curI);
    g.globalAlpha = rel ? 1 : .12;
    g.lineCap = "round";
    if (hot) { g.strokeStyle = rgba(col, .2); g.lineWidth = 12; bezPartial(g, E.p0, E.p1, E.p2, E.p3, pr); g.stroke(); }
    g.strokeStyle = col; g.lineWidth = (hot ? 1.2 : 0) + 1.6 + Math.min(2.6, Math.log10(1 + h.e.ok + h.e.oth));
    if (!h.ok || E.back) g.setLineDash(h.ok ? [10, 6] : [6, 5]);
    bezPartial(g, E.p0, E.p1, E.p2, E.p3, pr); g.stroke(); g.setLineDash([]);
    if (pr >= 1) {
      arrowHead(g, E.p3[0] - 2, E.p3[1], bezAng(E.p0, E.p1, E.p2, E.p3, .995), 12, col);
      if ((showAll || hot || (hlId && rel)) && !(V.rec && !showAll && !hot)) {
        const m = bez(E.p0, E.p1, E.p2, E.p3, h.pn > 1 ? .3 + .4 * h.pi / (h.pn - 1) : .52);
        const lab = `${h.e.m} · ${fmtTs(h.t, "hm")}`;
        pill(g, m[0], m[1], lab, "#fff", "#1e293b", {align: "center", font: FONT(650, 11), stroke: rgba(col, .8), icon: col, h: 21});
        if (h.acct && (hot || MAP.focus || V.hops.length <= 16)) { g.font = FONT(500, 10.5); g.fillStyle = "#475569"; g.textAlign = "center"; g.textBaseline = "alphabetic"; g.fillText(fitText(g, h.acct, 200), m[0], m[1] + 24); }
      }
    } else { const p = bez(E.p0, E.p1, E.p2, E.p3, pr); g.beginPath(); g.arc(p[0], p[1], 5, 0, 7); g.fillStyle = col; g.fill(); }
    g.globalAlpha = 1;
  });
  /* nodes */
  const curHop = playing ? V.hops[Math.min(curI, V.hops.length - 1)] : null;
  for (const n of MAP.nodes) {
    if (!mapNodeVisible(n)) { g.globalAlpha = .08; mapCard(g, n, false, now); g.globalAlpha = 1; continue; }
    const rel = !hlId || n.id === hlId || V.hops.some(h => (h.e.s === hlId && h.e.t === n.id) || (h.e.t === hlId && h.e.s === n.id));
    g.globalAlpha = rel ? 1 : .25;
    const pulse = curHop && curHop.tk === n.key && P.prog(curI) > .6;
    if (pulse) { const k = (Math.sin(now * 5) + 1) / 2; rrect(g, n.x - 6 - k * 4, n.y - 6 - k * 4, NW + 12 + k * 8, NH + 12 + k * 8, 18); g.strokeStyle = rgba(mColor(curHop.e.m), .55 - k * .4); g.lineWidth = 3; g.stroke(); }
    mapCard(g, n, n.id === hlId || n.id === MAP.focus, now);
    g.globalAlpha = 1;
  }
  g.setTransform(dpr, 0, 0, dpr, 0, 0);
  const ct = P.p >= P.N ? V.hops[V.hops.length - 1].t : P.time();
  clockCard(g, 12, 12, 210, ct, `${TZ.short()} · hop ${Math.min(P.N, Math.ceil(P.p))} of ${P.N}${MAP.focus ? " · " + nodeLabel(MAP.focus) : ""}`, true);
  legend(g, 12, H - 22, V.hops);
  g.font = FONT(600, 11); g.fillStyle = "#94a3b8"; g.textAlign = "right"; g.textBaseline = "alphabetic";
  g.fillText("LateralTrace" + (CASE ? " · " + CASE : ""), W - 12, H - 10);
}
function mapCard(g, n, hl) {
  const x = n.x, y = n.y, w = NW, h = NH, col = KCOL[n.ni.kind] || "#2563eb";
  g.shadowColor = "rgba(15,23,42,.10)"; g.shadowBlur = 12; g.shadowOffsetY = 3;
  rrect(g, x, y, w, h, 14); g.fillStyle = "#fff"; g.fill();
  g.shadowBlur = 0; g.shadowOffsetY = 0;
  g.lineWidth = hl ? 2.5 : 1.2; g.strokeStyle = hl ? "#4f46e5" : "#dfe3ee";
  if (!n.ni.timeline && n.ni.kind !== "internet") g.setLineDash([5, 4]);
  g.stroke(); g.setLineDash([]);
  g.fillStyle = col; rrect(g, x + 1, y + 13, 3.5, h - 26, 2); g.fill();
  rrect(g, x + 13, y + 14, 38, 38, 11); g.fillStyle = rgba(col, .12); g.fill();
  cIcon(g, KICON(n.ni.kind), x + 32, y + 33, 22, col, rgba(col, .18));
  g.textAlign = "left"; g.textBaseline = "alphabetic";
  g.font = FONT(700, 13.5); g.fillStyle = "#0f172a"; g.fillText(fitText(g, n.ni.label, w - 92), x + 60, y + 24);
  g.font = FONT(400, 11); g.fillStyle = "#64748b";
  const sub = n.ni.kind === "internet" ? "internet · " + (n.ni.nick || "external") : n.reach != null && n.depth ? `reached ${fmtTs(n.reach, "dm")} ${fmtTs(n.reach, "hm")}` : (n.ni.ip && n.ni.ip !== n.ni.label ? n.ni.ip : KINDNAME[n.ni.kind]);
  g.fillText(fitText(g, sub, w - 70), x + 60, y + 41);
  g.font = FONT(650, 11);
  g.fillStyle = "#2563eb"; g.fillText(`↓ ${n.ins} in`, x + 60, y + 57);
  g.fillStyle = "#ea580c"; g.fillText(`↑ ${n.outs} out`, x + 60 + g.measureText(`↓ ${n.ins} in`).width + 12, y + 57);
  if (n.ni.sev >= 2) { g.beginPath(); g.arc(x + w - 14, y + 14, 5, 0, 7); g.fillStyle = SEVC[n.ni.sev]; g.fill(); }
  if (n.depth && !MAP.focus) { g.font = FONT(750, 9.5); g.fillStyle = "#4f46e5"; g.textAlign = "right"; g.fillText("HOP " + n.depth, x + w - 12, y + h - 10); }
}
BUS.on("gv", () => { if (inited.flow) { if (CUR === "flow") RENDER.flow(); else dirty.flow = true; } if (inited.map) { MAP.fitted = false; if (CUR === "map") RENDER.map(); else dirty.map = true; } });
