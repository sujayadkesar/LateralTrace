
/* ============================================================== canvas helpers (shared by the story stage and both graph views) */
const ICONP = {
  ws: new Path2D("M4 4.5h16a1.5 1.5 0 0 1 1.5 1.5v9.5a1.5 1.5 0 0 1-1.5 1.5H4A1.5 1.5 0 0 1 2.5 15.5V6A1.5 1.5 0 0 1 4 4.5zM1 19.5h22"),
  wsin: new Path2D("M10 8.5h4.6v4.6H10zM5.4 8.5H9v4.6H5.4z"),
  server: new Path2D("M5 3h14a1.5 1.5 0 0 1 1.5 1.5v4A1.5 1.5 0 0 1 19 10H5a1.5 1.5 0 0 1-1.5-1.5v-4A1.5 1.5 0 0 1 5 3zM5 14h14a1.5 1.5 0 0 1 1.5 1.5v4A1.5 1.5 0 0 1 19 21H5a1.5 1.5 0 0 1-1.5-1.5v-4A1.5 1.5 0 0 1 5 14zM7.5 6.5h.01M7.5 17.5h.01M11 6.5h5M11 17.5h5"),
  dc: new Path2D("M12 2.5 4 5.5v6c0 4.6 3.4 8.3 8 9.5 4.6-1.2 8-4.9 8-9.5v-6zM8.5 11.5l2.5 2.5 4.8-5"),
  linux: new Path2D("M4.5 4h15A1.5 1.5 0 0 1 21 5.5v13a1.5 1.5 0 0 1-1.5 1.5h-15A1.5 1.5 0 0 1 3 18.5v-13A1.5 1.5 0 0 1 4.5 4zM7 9l3 3-3 3M12.5 15h4.5"),
  internet: new Path2D("M12 3a9 9 0 1 0 0 18 9 9 0 1 0 0-18zM3 12h18M12 3c2.5 2.6 3.7 5.6 3.7 9S14.5 18.4 12 21c-2.5-2.6-3.7-5.6-3.7-9S9.5 5.6 12 3"),
  ip: new Path2D("M12 9.5a2.5 2.5 0 1 0 0 5 2.5 2.5 0 1 0 0-5zM5 3.5a2 2 0 1 0 0 4 2 2 0 1 0 0-4zM19 3.5a2 2 0 1 0 0 4 2 2 0 1 0 0-4zM12 18.5a2 2 0 1 0 0 4 2 2 0 1 0 0-4zM6.5 6.8l3.7 3.6M17.5 6.8l-3.7 3.6M12 14.5v4"),
  remote: new Path2D("M10 14a4 4 0 0 0 5.7 0l3.5-3.5a4 4 0 0 0-5.7-5.7L12 6.3M14 10a4 4 0 0 0-5.7 0l-3.5 3.5a4 4 0 0 0 5.7 5.7l1.5-1.5"),
  host: new Path2D("M3 4h18v12H3zM8 20h8M12 16v4"),
  warn: new Path2D("M12 3 2 20h20zM12 10v4M12 17h.01")
};
function cIcon(g, kind, x, y, s, col, fillCol) {
  const p = ICONP[kind] || ICONP.host;
  g.save();
  g.translate(x - s / 2, y - s / 2);
  g.scale(s / 24, s / 24);
  g.lineWidth = 1.9; g.lineJoin = "round"; g.lineCap = "round";
  g.strokeStyle = col;
  if (kind === "ws") { g.fillStyle = fillCol || "rgba(56,189,248,.18)"; g.fill(new Path2D("M4 4.5h16a1.5 1.5 0 0 1 1.5 1.5v9.5a1.5 1.5 0 0 1-1.5 1.5H4A1.5 1.5 0 0 1 2.5 15.5V6A1.5 1.5 0 0 1 4 4.5z")); }
  g.stroke(p);
  g.restore();
}
function rrect(g, x, y, w, h, r) {
  g.beginPath();
  if (g.roundRect) g.roundRect(x, y, w, h, r);
  else { g.moveTo(x + r, y); g.arcTo(x + w, y, x + w, y + h, r); g.arcTo(x + w, y + h, x, y + h, r); g.arcTo(x, y + h, x, y, r); g.arcTo(x, y, x + w, y, r); g.closePath(); }
}
function fitText(g, s, w) {
  s = String(s == null ? "" : s);
  if (g.measureText(s).width <= w) return s;
  let lo = 0, hi = s.length;
  while (lo < hi) { const m = (lo + hi + 1) >> 1; if (g.measureText(s.slice(0, m) + "…").width <= w) lo = m; else hi = m - 1; }
  return s.slice(0, lo) + "…";
}
function rgba(hex, a) {
  const h = hex.replace("#", ""), n = parseInt(h.length === 3 ? h.split("").map(c => c + c).join("") : h, 16);
  return `rgba(${n >> 16 & 255},${n >> 8 & 255},${n & 255},${a})`;
}
function sizeCanvas(cv) {
  const dpr = Math.min(2, window.devicePixelRatio || 1), W = cv.clientWidth, H = cv.clientHeight;
  if (cv.width !== Math.round(W * dpr) || cv.height !== Math.round(H * dpr)) { cv.width = Math.round(W * dpr); cv.height = Math.round(H * dpr); }
  const g = cv.getContext("2d");
  g.setTransform(dpr, 0, 0, dpr, 0, 0);
  return {g, W, H, dpr};
}
function arrowHead(g, x, y, ang, s, col) {
  g.save(); g.translate(x, y); g.rotate(ang); g.fillStyle = col;
  g.beginPath(); g.moveTo(0, 0); g.lineTo(-s, -s * .55); g.lineTo(-s * .78, 0); g.lineTo(-s, s * .55); g.closePath(); g.fill();
  g.restore();
}
/* point and tangent on a cubic bezier */
function bez(p0, p1, p2, p3, t) {
  const u = 1 - t;
  return [u * u * u * p0[0] + 3 * u * u * t * p1[0] + 3 * u * t * t * p2[0] + t * t * t * p3[0], u * u * u * p0[1] + 3 * u * u * t * p1[1] + 3 * u * t * t * p2[1] + t * t * t * p3[1]];
}
function bezAng(p0, p1, p2, p3, t) {
  const u = 1 - t;
  const dx = 3 * u * u * (p1[0] - p0[0]) + 6 * u * t * (p2[0] - p1[0]) + 3 * t * t * (p3[0] - p2[0]);
  const dy = 3 * u * u * (p1[1] - p0[1]) + 6 * u * t * (p2[1] - p1[1]) + 3 * t * t * (p3[1] - p2[1]);
  return Math.atan2(dy, dx);
}
/* draw a bezier from 0 to t (partial) */
function bezPartial(g, p0, p1, p2, p3, t) {
  if (t >= 1) { g.beginPath(); g.moveTo(p0[0], p0[1]); g.bezierCurveTo(p1[0], p1[1], p2[0], p2[1], p3[0], p3[1]); return; }
  const lerp = (a, b, k) => [a[0] + (b[0] - a[0]) * k, a[1] + (b[1] - a[1]) * k];
  const a = lerp(p0, p1, t), b = lerp(p1, p2, t), c = lerp(p2, p3, t), d = lerp(a, b, t), e = lerp(b, c, t), f = lerp(d, e, t);
  g.beginPath(); g.moveTo(p0[0], p0[1]); g.bezierCurveTo(a[0], a[1], d[0], d[1], f[0], f[1]);
}
const ease = t => t < .5 ? 2 * t * t : 1 - Math.pow(-2 * t + 2, 2) / 2;
const FONT = (w, px, fam) => `${w} ${px}px ${fam === "mono" ? "Cascadia Mono, Consolas, monospace" : "Segoe UI Variable Text, Segoe UI, system-ui, sans-serif"}`;
/* pill with text; returns width */
function pill(g, x, y, text, bg, fg, opt) {
  opt = opt || {};
  g.font = opt.font || FONT(650, 11.5);
  const w = Math.ceil(g.measureText(text).width) + (opt.padX || 9) * 2 + (opt.icon ? 14 : 0), h = opt.h || 20;
  const x0 = opt.align === "center" ? x - w / 2 : x;
  rrect(g, x0, y - h / 2, w, h, h / 2); g.fillStyle = bg; g.fill();
  if (opt.stroke) { g.strokeStyle = opt.stroke; g.lineWidth = 1; g.stroke(); }
  g.fillStyle = fg; g.textBaseline = "middle"; g.textAlign = "left";
  if (opt.icon) { g.beginPath(); g.arc(x0 + (opt.padX || 9) + 4, y, 4, 0, 7); g.fillStyle = opt.icon; g.fill(); g.fillStyle = fg; }
  g.fillText(text, x0 + (opt.padX || 9) + (opt.icon ? 14 : 0), y + .5);
  return w;
}
