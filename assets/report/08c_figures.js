
/* ============================================================== report figures (static SVG)
   Drawn for the forensic report export: they print as vectors and need no script. */
const FSEVC = ["#94a3b8", "#3b82f6", "#d97706", "#ea580c", "#dc2626"];
const svgEsc = s => esc(String(s == null ? "" : s));
const clip = (s, n) => { s = String(s || ""); return s.length > n ? s.slice(0, n - 1) + "…" : s; };

/* findings per severity as one stacked bar with a legend */
function figSevBar(sc) {
  const tot = sc.reduce((a, b) => a + b, 0);
  if (!tot) return "";
  const W = 1000;
  let x = 0, bars = "", leg = "";
  [4, 3, 2, 1, 0].forEach((s, k) => {
    const w = sc[s] / tot * W;
    if (w > 0) bars += `<rect x="${x.toFixed(1)}" y="0" width="${Math.max(w, 1.5).toFixed(1)}" height="26" fill="${FSEVC[s]}"/>`;
    x += w;
    leg += `<g transform="translate(${k * 200},44)"><rect width="12" height="12" rx="2" fill="${FSEVC[s]}"/><text x="18" y="11" font-size="13" fill="#334155"><tspan font-weight="700">${SEVN[s]}</tspan> ${num(sc[s])} (${(100 * sc[s] / tot).toFixed(1)} %)</text></g>`;
  });
  return `<svg class="fig" viewBox="0 0 ${W} 62" width="100%" role="img" aria-label="Findings by severity"><g>${bars}</g>${leg}</svg>`;
}

/* significant findings over time: stacked bars (medium, high, critical) */
function figActivity(L) {
  const P = L.filter(f => f.s >= 2 && okTs(f.t));
  if (P.length < 2) return "";
  let a = Infinity, b = -Infinity;
  for (const f of P) { const w = TZ.wall(f.t); if (w < a) a = w; if (w > b) b = w; }
  const span = b - a, H = 36e5, DAY = 864e5;
  const unit = span <= 3 * DAY ? (span <= 6 * H ? 6e5 : H) : span <= 150 * DAY ? DAY : 7 * DAY;
  const label = {6e5: "10 minutes", 36e5: "hour", 864e5: "day", 6048e5: "week"}[unit];
  const k0 = Math.floor(a / unit), n = Math.floor(b / unit) - k0 + 1;
  const bins = Array.from({length: n}, () => [0, 0, 0, 0, 0]);
  for (const f of P) bins[Math.floor(TZ.wall(f.t) / unit) - k0][f.s]++;
  const max = Math.max(...bins.map(x => x[2] + x[3] + x[4]), 1);
  const W = 860, PH = 150, L0 = 46, top = 10, bw = (W - L0 - 10) / n;
  let g = "";
  bins.forEach((x, i) => {
    let y = top + PH;
    for (const s of [2, 3, 4]) {
      if (!x[s]) continue;
      const h = x[s] / max * PH;
      y -= h;
      g += `<rect x="${(L0 + i * bw + (bw > 4 ? bw * 0.12 : 0)).toFixed(2)}" y="${y.toFixed(2)}" width="${Math.max(bw * (bw > 4 ? 0.76 : 1), 0.8).toFixed(2)}" height="${Math.max(h, 0.6).toFixed(2)}" fill="${FSEVC[s]}"/>`;
    }
  });
  // x ticks: about 6 labels
  const step = Math.max(1, Math.ceil(n / 6));
  let ticks = "";
  for (let i = 0; i < n; i += step) {
    const us = TZ.fromWall((k0 + i) * unit);
    const t = unit < DAY ? (i === 0 || Math.floor((k0 + i) * unit / DAY) !== Math.floor((k0 + i - step) * unit / DAY) ? fmtTs(us, "dm") + " " : "") + fmtTs(us, "hm") : fmtTs(us, "dm");
    ticks += `<line x1="${(L0 + i * bw).toFixed(1)}" y1="${top + PH}" x2="${(L0 + i * bw).toFixed(1)}" y2="${top + PH + 5}" stroke="#94a3b8"/><text x="${(L0 + i * bw).toFixed(1)}" y="${top + PH + 19}" font-size="12" fill="#475569">${svgEsc(t)}</text>`;
  }
  const yl = `<text x="${L0 - 8}" y="${top + 5}" font-size="12" text-anchor="end" fill="#475569">${num(max)}</text><text x="${L0 - 8}" y="${top + PH}" font-size="12" text-anchor="end" fill="#475569">0</text>`;
  const leg = [4, 3, 2].map((s, k) => `<g transform="translate(${L0 + k * 120},${top + PH + 36})"><rect width="11" height="11" rx="2" fill="${FSEVC[s]}"/><text x="16" y="10" font-size="12" fill="#334155">${SEVN[s]}</text></g>`).join("") +
    `<text x="${W - 10}" y="${top + PH + 46}" font-size="12" text-anchor="end" fill="#64748b">${num(P.length)} findings of medium severity or higher, per ${label} (${svgEsc(TZ.short())})</text>`;
  return `<svg class="fig" viewBox="0 0 ${W} ${top + PH + 54}" width="100%" role="img" aria-label="Significant findings over time"><line x1="${L0}" y1="${top + PH}" x2="${W - 10}" y2="${top + PH}" stroke="#cbd5e1"/>${g}${ticks}${yl}${leg}</svg>`;
}

/* propagation map: hosts reached by lateral movement, left to right in the order reached */
function figMap(lm, opt) {
  opt = opt || {};
  if (!lm.length) return "";
  const MAXN = 36;
  const score = e => (e.sev || 0) * 1e6 + (e.ok + e.oth) * 10 - e.first / 1e15;
  const edges = [], keep = new Set();
  for (const e of lm.slice().sort((a, b) => score(b) - score(a))) {
    const add = [e.s, e.t].filter(x => !keep.has(x));
    if (keep.size + add.length > MAXN) continue;
    add.forEach(x => keep.add(x));
    edges.push(e);
  }
  const allN = new Set(); lm.forEach(e => { allN.add(e.s); allN.add(e.t); });
  // levels: entry points first, then each host one step after the host it was first reached from
  const inc = new Map(), rank = new Map(), firstIn = new Map();
  for (const e of edges) { if (e.s === e.t) continue; (inc.get(e.t) || inc.set(e.t, []).get(e.t)).push(e); if (!firstIn.has(e.t) || e.first < firstIn.get(e.t)) firstIn.set(e.t, e.first); }
  const byTime = edges.slice().sort((a, b) => a.first - b.first);
  const firstSeen = new Map();
  for (const e of byTime) { if (!firstSeen.has(e.s)) firstSeen.set(e.s, e.first); if (!firstSeen.has(e.t)) firstSeen.set(e.t, e.first); }
  for (const n of keep) if (!inc.has(n)) rank.set(n, 0);
  for (let guard = 0; rank.size < keep.size && guard < 200; guard++) {
    let changed = true;
    while (changed) {
      changed = false;
      for (const e of byTime) if (rank.has(e.s) && !rank.has(e.t) && e.s !== e.t) { rank.set(e.t, rank.get(e.s) + 1); changed = true; }
    }
    if (rank.size < keep.size) { const rest = [...keep].filter(n => !rank.has(n)).sort((a, b) => (firstSeen.get(a) || 0) - (firstSeen.get(b) || 0)); rank.set(rest[0], 0); }
  }
  const nl = Math.max(...rank.values()) + 1;
  const cols = Array.from({length: nl}, () => []);
  for (const n of keep) cols[rank.get(n)].push(n);
  // a column of more than 10 hosts keeps its 9 most significant; the rest share one box
  const MAXC = 10, agg = new Map(), aggN = new Map(), sig = new Map();
  for (const e of edges) { const v = (e.sev || 0) * 1e6 + e.ok + e.oth; sig.set(e.s, (sig.get(e.s) || 0) + v); sig.set(e.t, (sig.get(e.t) || 0) + v); }
  cols.forEach((col, c) => {
    if (col.length <= MAXC) return;
    col.sort((a, b) => (sig.get(b) || 0) - (sig.get(a) || 0));
    const rest = col.splice(MAXC - 1), id = "\u0002more" + c;
    rest.forEach(n => { agg.set(n, id); keep.delete(n); });
    col.push(id); keep.add(id); rank.set(id, c); aggN.set(id, rest.length);
  });
  if (agg.size) {
    const remap = e => agg.has(e.s) || agg.has(e.t) ? Object.assign({}, e, {s: agg.get(e.s) || e.s, t: agg.get(e.t) || e.t}) : e;
    // paths into or out of the shared box are merged per method
    const mg = new Map();
    for (const e of edges.map(remap)) {
      if (e.s === e.t) continue;
      const k = e.s + "\u0001" + e.t + "\u0001" + e.m, x = mg.get(k);
      if (!x) { mg.set(k, Object.assign({}, e)); continue; }
      x.ok += e.ok; x.oth += e.oth; x.sev = Math.max(x.sev || 0, e.sev || 0); x.first = Math.min(x.first, e.first); x.inf = x.inf && e.inf;
    }
    edges.length = 0; mg.forEach(e => edges.push(e));
    inc.clear(); for (const e of edges) (inc.get(e.t) || inc.set(e.t, []).get(e.t)).push(e);
  }
  const last = n => aggN.has(n) ? 1 : 0;
  const pos = new Map();
  cols[0].sort((a, b) => last(a) - last(b) || (firstSeen.get(a) || 0) - (firstSeen.get(b) || 0));
  cols[0].forEach((n, i) => pos.set(n, i));
  for (let c = 1; c < nl; c++) {
    const bc = n => { const ps = (inc.get(n) || []).filter(e => pos.has(e.s)).map(e => pos.get(e.s)); return ps.length ? ps.reduce((a, b) => a + b, 0) / ps.length : 1e9; };
    cols[c].sort((a, b) => last(a) - last(b) || bc(a) - bc(b) || (firstIn.get(a) || 0) - (firstIn.get(b) || 0));
    cols[c].forEach((n, i) => pos.set(n, i));
  }
  const W = 820, NW = Math.max(88, Math.min(138, Math.floor((W - 40) / nl) - 96)), NH = 38, GAPY = 34;
  const rows = Math.max(...cols.map(c => c.length));
  const H = rows * (NH + GAPY) + 70;
  const cx = c => 20 + c * ((W - 40 - NW) / Math.max(1, nl - 1));
  const xy = new Map();
  cols.forEach((col, c) => {
    const off = (rows - col.length) * (NH + GAPY) / 2;
    col.forEach((n, i) => xy.set(n, [nl === 1 ? (W - NW) / 2 : cx(c), 14 + off + i * (NH + GAPY)]));
  });
  // parallel paths between the same two hosts are drawn side by side, with one label
  const pairs = new Map();
  for (const e of edges) if (e.s !== e.t) { const k = e.s + "\u0001" + e.t; (pairs.get(k) || pairs.set(k, []).get(k)).push(e); }
  for (const grp of pairs.values()) grp.sort((a, b) => (b.sev || 0) - (a.sev || 0) || (b.ok + b.oth) - (a.ok + a.oth));
  const meths = [...new Set([...pairs.values()].flatMap(g => g.slice(0, 3).map(e => e.m)))];
  const markers = meths.map((m, i) => `<marker id="ar${i}" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="${mColor(m)}"/></marker>`).join("");
  const lw = e => Math.min(4.5, 1.3 + Math.log10(1 + e.ok + e.oth) * 1.1).toFixed(2);
  let paths = "", labels = "", maxY = 0;
  const placed = [];
  const showLbl = pairs.size <= 30;
  for (const grp of pairs.values()) {
    const e0 = grp[0], [x1, y1] = xy.get(e0.s), [x2, y2] = xy.get(e0.t), fwd = rank.get(e0.t) > rank.get(e0.s);
    let lx = 0, ly = 0;
    // at most three lines side by side; the label counts the other methods
    const drawn = grp.slice(0, 3);
    drawn.forEach((e, i) => {
      const o = (i - (drawn.length - 1) / 2) * 4.5, mi = meths.indexOf(e.m);
      let d;
      if (fwd) {
        const sx = x1 + NW, sy = y1 + NH / 2 + o, tx = x2, ty = y2 + NH / 2 + o, k = (tx - sx) * 0.45;
        d = `M${sx},${sy} C${sx + k},${sy} ${tx - k},${ty} ${tx},${ty}`; if (!i) { lx = (sx + tx) / 2; ly = (sy + ty) / 2; }
      } else {
        // back or same-level path: an arc below the boxes
        const sx = x1 + NW / 2 + o, sy = y1 + NH, tx = x2 + NW / 2 + 8 + o, ty = y2 + NH, dip = 26 + Math.abs(sx - tx) * 0.1;
        d = `M${sx},${sy} C${sx},${Math.max(sy, ty) + dip} ${tx},${Math.max(sy, ty) + dip} ${tx},${ty}`; if (!i) { lx = (sx + tx) / 2; ly = Math.max(sy, ty) + dip * 0.78; }
        maxY = Math.max(maxY, Math.max(sy, ty) + dip * 0.78 + 8);
      }
      paths += `<path d="${d}" fill="none" stroke="${mColor(e.m)}" stroke-width="${lw(e)}" stroke-opacity=".9"${e.inf ? ' stroke-dasharray="5 4"' : ""} marker-end="url(#ar${mi})"/>`;
    });
    if (showLbl) {
      const n = grp.reduce((s, e) => s + e.ok + e.oth, 0), more = n > 1 ? ` ×${num(n)}` : "";
      // as much as fits the gap between the two boxes: both methods, the first one, or none
      const room = fwd ? Math.abs(x2 - (x1 + NW)) - 8 : 150;
      let txt = grp.slice(0, 2).map(e => e.m).join(" · ") + (grp.length > 2 ? ` +${grp.length - 2}` : "") + more;
      if (txt.length * 5.3 > room) txt = grp[0].m + (grp.length > 1 ? ` +${grp.length - 1}` : "") + more;
      if (txt.length * 5.3 > room) txt = clip(grp[0].m, Math.max(4, Math.floor(room / 5.3) - 1));
      // move it up or down until it overlaps no label placed before it
      const w = txt.length * 5.3 + 6, h = 12.5;
      const hit = yy => placed.some(r => Math.abs(r[0] - lx) * 2 < r[2] + w && Math.abs(r[1] - yy) < h);
      let y = ly - 4, k = 0;
      for (const d of [0, 13, -13, 26, -26, 39, -39]) { k++; if (!hit(ly - 4 + d)) { y = ly - 4 + d; k = 0; break; } }
      if (k) continue;
      placed.push([lx, y, w]);
      maxY = Math.max(maxY, y + 6);
      labels += `<text x="${lx.toFixed(1)}" y="${y.toFixed(1)}" font-size="9.5" text-anchor="middle" fill="#334155" stroke="#fff" stroke-width="3" paint-order="stroke" font-weight="600">${svgEsc(txt)}</text>`;
    }
  }
  let nodes = "";
  for (const n of keep) {
    if (aggN.has(n)) {
      const [x, y] = xy.get(n);
      nodes += `<g><rect x="${x}" y="${y}" width="${NW}" height="${NH}" rx="7" fill="#f8fafc" stroke="#94a3b8" stroke-dasharray="4 3" stroke-width="1.4"/><text x="${x + NW / 2}" y="${y + 17}" font-size="12" font-weight="700" text-anchor="middle" fill="#334155">+${aggN.get(n)} more hosts</text><text x="${x + NW / 2}" y="${y + 31}" font-size="9.5" text-anchor="middle" fill="#64748b">see the paths table</text></g>`;
      continue;
    }
    const [x, y] = xy.get(n), ni = nodeInfo(n), ext = ni.kind === "internet", entry = opt.entry && (opt.entry === n);
    const sub = ni.ip && ni.ip !== ni.label ? ni.ip : (KINDNAME[ni.kind] || "");
    nodes += `<g><rect x="${x}" y="${y}" width="${NW}" height="${NH}" rx="7" fill="${ext ? "#fef2f2" : ni.kind === "dc" ? "#eef2ff" : "#fff"}" stroke="${ext ? "#dc2626" : entry ? "#ea580c" : "#1e1b4b"}" stroke-width="${entry || ni.kind === "dc" ? 2.4 : 1.4}"/>` +
      `<text x="${x + NW / 2}" y="${y + 17}" font-size="12.5" font-weight="700" text-anchor="middle" fill="#0f172a">${svgEsc(clip(ni.label, Math.floor(NW / 7.4)))}</text>` +
      `<text x="${x + NW / 2}" y="${y + 32}" font-size="10" text-anchor="middle" fill="#64748b">${svgEsc(clip(sub, Math.floor(NW / 5.6)))}</text></g>`;
  }
  const shown = keep.size - aggN.size;
  const note = allN.size > shown ? `<span class="muted">${shown} of ${allN.size} hosts drawn individually (the most significant paths); the paths table lists all of them</span>` : "";
  return `<svg class="fig map" viewBox="0 0 ${W} ${Math.ceil(Math.max(H - 50, maxY + 6))}" width="100%" role="img" aria-label="Propagation map"><defs>${markers}</defs>${paths}${nodes}${labels}</svg>` +
    `<div class="legend">${meths.map(m => `<span><i style="background:${mColor(m)}"></i>${esc(m)}</span>`).join("")}${[...pairs.values()].some(g => g.slice(0, 3).some(e => e.inf)) ? `<span><i style="background:repeating-linear-gradient(90deg,#64748b 0 5px,transparent 5px 9px)"></i>inferred or saved only</span>` : ""}${note}</div>`;
}

/* host activity lanes: one row per host, significant findings over time, arrivals marked */
function figLanes(L, lm) {
  const P = L.filter(f => f.s >= 2 && okTs(f.t) && f.h);
  if (!P.length) return "";
  const per = new Map();
  for (const f of P) { const x = per.get(f.h) || {h: f.h, n: 0, s: 0, a: Infinity}; x.n++; x.s = Math.max(x.s, f.s); x.a = Math.min(x.a, f.t); per.set(f.h, x); }
  const hosts = [...per.values()].sort((a, b) => b.s - a.s || b.n - a.n).slice(0, 18).sort((a, b) => a.a - b.a);
  const sel = new Set(hosts.map(h => h.h));
  let a = Infinity, b = -Infinity;
  for (const f of P) if (sel.has(f.h)) { if (f.t < a) a = f.t; if (f.t > b) b = f.t; }
  if (b <= a) b = a + 6e7;
  const W = 860, LW = 150, RH = 24, top = 8, PW = W - LW - 16, NB = 220;
  const X = t => LW + (t - a) / (b - a) * PW;
  let g = "";
  hosts.forEach((h, i) => {
    const y = top + i * RH;
    g += `<rect x="${LW}" y="${y + 3}" width="${PW}" height="${RH - 6}" fill="${i % 2 ? "#f8fafc" : "#f1f5f9"}"/><text x="${LW - 8}" y="${y + RH / 2 + 4}" font-size="11.5" text-anchor="end" fill="#0f172a">${svgEsc(clip(h.h, 24))}</text>`;
    const bins = new Map();
    for (const f of P) if (f.h === h.h) { const k = Math.min(NB - 1, Math.floor((f.t - a) / (b - a) * NB)); bins.set(k, Math.max(bins.get(k) || 0, f.s)); }
    for (const [k, s] of bins) g += `<rect x="${(LW + k * PW / NB).toFixed(1)}" y="${y + 5}" width="${Math.max(PW / NB, 2.2).toFixed(1)}" height="${RH - 10}" rx="1" fill="${FSEVC[s]}"/>`;
  });
  // arrivals by lateral movement
  const rowOf = new Map(hosts.map((h, i) => [h.h, i]));
  for (const e of lm) {
    const t = nodeLabel(e.t);
    if (!rowOf.has(t) || !okTs(e.first) || e.first < a || e.first > b) continue;
    const x = X(e.first), y = top + rowOf.get(t) * RH;
    g += `<path d="M${x.toFixed(1)},${y + 1} l-5,-7 h10 z" fill="${mColor(e.m)}" stroke="#fff" stroke-width=".8"/>`;
  }
  const H = top + hosts.length * RH;
  let ticks = "";
  const oneDay = fmtTs(a, "date") === fmtTs(b, "date"), long = b - a > 5 * 864e8;
  for (let i = 0; i <= 5; i++) { const t = a + (b - a) * i / 5, lbl = long ? fmtTs(t, "dmy") : oneDay && i ? fmtTs(t, "hm") : fmtTs(t, "dm") + " " + fmtTs(t, "hm"); ticks += `<text x="${X(t).toFixed(1)}" y="${H + 16}" font-size="11" text-anchor="${i === 0 ? "start" : i === 5 ? "end" : "middle"}" fill="#475569">${svgEsc(lbl)}</text>`; }
  return `<svg class="fig" viewBox="0 0 ${W} ${H + 22}" width="100%" role="img" aria-label="Host activity over time">${g}${ticks}</svg>`;
}

/* ============================================================== Excel workbook (.xlsx)
   SpreadsheetML written directly and zipped; deflate through the browser's CompressionStream
   when it has one, else stored. */
const CRCT = (() => { const t = new Int32Array(256); for (let n = 0; n < 256; n++) { let c = n; for (let k = 0; k < 8; k++) c = c & 1 ? 0xEDB88320 ^ (c >>> 1) : c >>> 1; t[n] = c; } return t; })();
function crc32(u8, crc) { crc = ~crc; for (let i = 0; i < u8.length; i++) crc = CRCT[(crc ^ u8[i]) & 255] ^ (crc >>> 8); return (~crc) >>> 0; }
const XML_BAD = /[\u0000-\u0008\u000b\u000c\u000e-\u001f￾￿]/g;
const xmlEsc = s => String(s).replace(XML_BAD, "�").replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");
const colName = i => { let s = ""; i++; while (i > 0) { const m = (i - 1) % 26; s = String.fromCharCode(65 + m) + s; i = Math.floor((i - 1) / 26); } return s; };
/* sheet: {name, cols: [[header, width], …], rows: iterable of arrays; a cell is a string, a number,
   or {v, s} with a style index (1 header, 2 wrapped, 3..7 severity 0..4, 8 bold)} */
function* sheetXml(sh) {
  const nc = sh.cols.length;
  let x = `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">` +
    `<sheetViews><sheetView workbookViewId="0"${sh.grid === false ? ' showGridLines="0"' : ""}>${sh.freeze === false ? "" : `<pane ySplit="1" topLeftCell="A2" activePane="bottomLeft" state="frozen"/>`}</sheetView></sheetViews>` +
    `<cols>${sh.cols.map((c, i) => `<col min="${i + 1}" max="${i + 1}" width="${c[1] || 14}" customWidth="1"/>`).join("")}</cols><sheetData>`;
  const cell = (v, r, c) => {
    let s = 0;
    if (v && typeof v === "object") { s = v.s || 0; v = v.v; }
    const ref = colName(c) + r, st = s ? ` s="${s}"` : "";
    if (v == null || v === "") return s ? `<c r="${ref}"${st}/>` : "";
    if (typeof v === "number" && isFinite(v)) return `<c r="${ref}"${st}><v>${v}</v></c>`;
    v = String(v); if (v.length > 32000) v = v.slice(0, 32000) + "…";
    return `<c r="${ref}"${st} t="inlineStr"><is><t xml:space="preserve">${xmlEsc(v)}</t></is></c>`;
  };
  x += `<row r="1">${sh.cols.map((c, i) => cell({v: c[0], s: sh.head === false ? (i ? 0 : sh.headStyle || 0) : 1}, 1, i)).join("")}</row>`;
  let r = 1;
  for (const row of sh.rows) {
    r++;
    if (r > 1048576) break;
    x += `<row r="${r}">${row.map((v, i) => cell(v, r, i)).join("")}</row>`;
    if (x.length > 1 << 20) { yield x; x = ""; }
  }
  x += `</sheetData>${sh.filter === false || r < 2 ? "" : `<autoFilter ref="A1:${colName(nc - 1)}${r}"/>`}</worksheet>`;
  yield x;
}
const XLSX_STYLES = `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<styleSheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><fonts count="4"><font><sz val="10"/><name val="Calibri"/><family val="2"/></font><font><b/><sz val="10"/><color rgb="FFFFFFFF"/><name val="Calibri"/><family val="2"/></font><font><b/><sz val="10"/><name val="Calibri"/><family val="2"/></font><font><b/><sz val="14"/><color rgb="FF1E1B4B"/><name val="Calibri"/><family val="2"/></font></fonts>
<fills count="8"><fill><patternFill patternType="none"/></fill><fill><patternFill patternType="gray125"/></fill><fill><patternFill patternType="solid"><fgColor rgb="FF312E81"/><bgColor indexed="64"/></patternFill></fill>${FSEVC.map(c => `<fill><patternFill patternType="solid"><fgColor rgb="FF${c.slice(1).toUpperCase()}"/><bgColor indexed="64"/></patternFill></fill>`).join("")}</fills>
<borders count="1"><border><left/><right/><top/><bottom/><diagonal/></border></borders><cellStyleXfs count="1"><xf numFmtId="0" fontId="0" fillId="0" borderId="0"/></cellStyleXfs>
<cellXfs count="10"><xf numFmtId="0" fontId="0" fillId="0" borderId="0" xfId="0"/><xf numFmtId="0" fontId="1" fillId="2" borderId="0" xfId="0" applyFont="1" applyFill="1"/><xf numFmtId="0" fontId="0" fillId="0" borderId="0" xfId="0" applyAlignment="1"><alignment wrapText="1" vertical="top"/></xf>${FSEVC.map((c, i) => `<xf numFmtId="0" fontId="1" fillId="${3 + i}" borderId="0" xfId="0" applyFont="1" applyFill="1" applyAlignment="1"><alignment horizontal="center"/></xf>`).join("")}<xf numFmtId="0" fontId="2" fillId="0" borderId="0" xfId="0" applyFont="1"/><xf numFmtId="0" fontId="3" fillId="0" borderId="0" xfId="0" applyFont="1"/></cellXfs>
<cellStyles count="1"><cellStyle name="Normal" xfId="0" builtinId="0"/></cellStyles></styleSheet>`;
async function zipFiles(files, progress) {
  const enc = new TextEncoder(), parts = [], cd = [];
  const canZ = typeof CompressionStream === "function";
  const now = new Date(), dt = ((now.getHours() << 11) | (now.getMinutes() << 5) | (now.getSeconds() >> 1)) & 0xffff, dd = (((now.getFullYear() - 1980) << 9) | ((now.getMonth() + 1) << 5) | now.getDate()) & 0xffff;
  let off = 0, k = 0;
  for (const [name, gen] of files) {
    let crc = 0, usize = 0, csize = 0;
    const data = [];
    let w = null, rd = null;
    if (canZ) {
      const cs = new CompressionStream("deflate-raw");
      w = cs.writable.getWriter();
      rd = (async () => { const r = cs.readable.getReader(); for (;;) { const x = await r.read(); if (x.done) break; data.push(x.value); csize += x.value.length; } })();
    }
    for (const s of (typeof gen === "string" ? [gen] : gen)) {
      const u = enc.encode(s);
      crc = crc32(u, crc); usize += u.length;
      if (w) await w.write(u); else { data.push(u); csize += u.length; }
    }
    if (w) { await w.close(); await rd; }
    const nm = enc.encode(name), h = new DataView(new ArrayBuffer(30));
    h.setUint32(0, 0x04034b50, true); h.setUint16(4, 20, true); h.setUint16(6, 0x0800, true); h.setUint16(8, canZ ? 8 : 0, true);
    h.setUint16(10, dt, true); h.setUint16(12, dd, true); h.setUint32(14, crc, true); h.setUint32(18, csize, true); h.setUint32(22, usize, true); h.setUint16(26, nm.length, true);
    parts.push(new Uint8Array(h.buffer), nm, ...data);
    const c = new DataView(new ArrayBuffer(46));
    c.setUint32(0, 0x02014b50, true); c.setUint16(4, 20, true); c.setUint16(6, 20, true); c.setUint16(8, 0x0800, true); c.setUint16(10, canZ ? 8 : 0, true);
    c.setUint16(12, dt, true); c.setUint16(14, dd, true); c.setUint32(16, crc, true); c.setUint32(20, csize, true); c.setUint32(24, usize, true); c.setUint16(28, nm.length, true); c.setUint32(42, off, true);
    cd.push(new Uint8Array(c.buffer), nm);
    off += 30 + nm.length + csize;
    if (progress) progress(++k / files.length);
  }
  const cdSize = cd.reduce((s, x) => s + x.length, 0), e = new DataView(new ArrayBuffer(22));
  e.setUint32(0, 0x06054b50, true); e.setUint16(8, files.length, true); e.setUint16(10, files.length, true); e.setUint32(12, cdSize, true); e.setUint32(16, off, true);
  return new Blob([...parts, ...cd, new Uint8Array(e.buffer)], {type: "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"});
}
async function xlsxBuild(sheets, progress) {
  const safe = sheets.map((s, i) => ({...s, name: (String(s.name).replace(/[\[\]:*?\/\\]/g, " ").slice(0, 31) || "Sheet" + (i + 1))}));
  const files = [
    ["[Content_Types].xml", `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/><Override PartName="/xl/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.styles+xml"/>${safe.map((s, i) => `<Override PartName="/xl/worksheets/sheet${i + 1}.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>`).join("")}</Types>`],
    ["_rels/.rels", `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/></Relationships>`],
    ["xl/workbook.xml", `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><bookViews><workbookView/></bookViews><sheets>${safe.map((s, i) => `<sheet name="${xmlEsc(s.name)}" sheetId="${i + 1}" r:id="rId${i + 1}"/>`).join("")}</sheets></workbook>`],
    ["xl/_rels/workbook.xml.rels", `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">${safe.map((s, i) => `<Relationship Id="rId${i + 1}" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet${i + 1}.xml"/>`).join("")}<Relationship Id="rId${safe.length + 1}" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" Target="styles.xml"/></Relationships>`],
    ["xl/styles.xml", XLSX_STYLES]
  ].concat(safe.map((s, i) => [`xl/worksheets/sheet${i + 1}.xml`, sheetXml(s)]));
  return zipFiles(files, progress);
}
