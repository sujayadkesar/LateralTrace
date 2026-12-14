
/* ============================================================== start */
(function () {
  /* time zone */
  const sel = $("#tzsel");
  let saved = "UTC";
  try { saved = localStorage.getItem("lateraltrace.tz") || "UTC"; } catch (e) { /* file:// storage may be blocked */ }
  const custom = saved && !ZONES.some(z => z[0] === saved) ? [[saved, saved]] : [];
  sel.innerHTML = ZONES.concat([]).map(z => z[0] === "other" ? custom.map(c => `<option value="${esc(c[0])}">${esc(c[1])}</option>`).join("") + `<option value="other">${esc(z[1])}</option>` : `<option value="${esc(z[0])}">${esc(z[1])}</option>`).join("");
  TZ.set(saved); sel.value = TZ.sel();
  sel.onchange = () => {
    let v = sel.value;
    if (v === "other") {
      v = (prompt("IANA time zone name, e.g. Asia/Kolkata, Europe/Paris, America/Toronto:", TZ.zone()) || "").trim();
      if (!v) { sel.value = TZ.sel(); return; }
      try { new Intl.DateTimeFormat("en-US", {timeZone: v}); } catch (e) { toast("Unknown time zone: " + v); sel.value = TZ.sel(); return; }
      if (![...sel.options].some(o => o.value === v)) sel.insertAdjacentHTML("afterbegin", `<option value="${esc(v)}">${esc(v)}</option>`);
      sel.value = v;
    }
    TZ.set(v);
    try { localStorage.setItem("lateraltrace.tz", v); } catch (e) { /* ignore */ }
    toast("Times now shown in " + TZ.label());
    BUS.emit("tz");
  };
  /* side card */
  $("#sidecase").textContent = CASE || "Untitled case";
  $("#sidemeta").textContent = `${num(META.rows)} rows · ${plural(FILES.length, "file")} · ${META.tool || "LateralTrace"} ${META.version || ""}`;
  buildNav();
  buildFbar();
  window.addEventListener("hashchange", () => { const h = location.hash.slice(1); if (INIT[h] && h !== CUR) show(h); });
  const h0 = location.hash.slice(1);
  show(INIT[h0] ? h0 : "report");
})();
