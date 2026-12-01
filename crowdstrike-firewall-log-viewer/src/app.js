/* SPDX-License-Identifier: Apache-2.0 */
(function () {
  "use strict";
  const E = CSFW;
  const $ = (s, r) => (r || document).querySelector(s);
  const esc = (s) => String(s).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
  const store = {
    get(k, d) { try { const v = localStorage.getItem("csfw." + k); return v == null ? d : JSON.parse(v); } catch (e) { return d; } },
    set(k, v) { try { localStorage.setItem("csfw." + k, JSON.stringify(v)); } catch (e) { /* storage may be blocked */ } },
    del(k) { try { localStorage.removeItem("csfw." + k); } catch (e) { /* ignore */ } },
  };
  const RH = 24, TOOLW = 58;
  const S = {
    ds: null, view: null, files: [], sig: "", order: null, filtered: null, sort: { name: "time", dir: "desc" },
    ast: null, filterText: "", quick: "", vis: [], widths: {}, sel: -1, tz: store.get("tz", "local"),
    range: { preset: "all", from: null, to: null, anchor: "latest" }, tmin: NaN, tmax: NaN,
    policyMode: ["auto", "monitor", "enforce"].includes(store.get("policyMode", "auto")) ? store.get("policyMode", "auto") : "auto", lastPattern: "", widgets: [], showSum: store.get("showSum", true), hideEmpty: true, queryMs: 0, loadMs: 0, blockFlag: null,
  };
  window.__csfw = S; /* read-only handle for tests and debugging */

  /* ---------------------------------------------------------------- theme, help, toast */
  const body = document.body;
  if ((store.get("theme", window.matchMedia && matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light")) === "dark") body.classList.add("dark");
  function themeBtn() { $("#btn-dark").textContent = body.classList.contains("dark") ? "Light" : "Dark"; }
  themeBtn();
  $("#btn-dark").onclick = () => { body.classList.toggle("dark"); store.set("theme", body.classList.contains("dark") ? "dark" : "light"); themeBtn(); drawHist(); };
  $("#btn-help").onclick = () => { $("#help").hidden = !$("#help").hidden; };
  $("#help-close").onclick = () => { $("#help").hidden = true; };
  let toastT;
  function toast(msg) { const t = $("#toast"); t.textContent = msg; t.classList.add("on"); clearTimeout(toastT); toastT = setTimeout(() => t.classList.remove("on"), 1800); }
  function copyText(text, msg) {
    const done = () => toast(msg || "Copied");
    const fallback = () => { const ta = document.createElement("textarea"); ta.value = text; ta.style.cssText = "position:fixed;left:-999px;top:0"; document.body.appendChild(ta); ta.select(); try { document.execCommand("copy"); done(); } catch (e) { toast("Copy failed"); } ta.remove(); };
    if (navigator.clipboard && navigator.clipboard.writeText) navigator.clipboard.writeText(text).then(done, fallback); else fallback();
  }

  /* ---------------------------------------------------------------- loading files */
  const dropEl = $("#drop"), fi = $("#fi");
  dropEl.onclick = () => fi.click();
  dropEl.onkeydown = (e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); fi.click(); } };
  $("#btn-open").onclick = () => fi.click();
  fi.onchange = () => { if (fi.files.length) loadFiles(Array.from(fi.files)); fi.value = ""; };
  let dragN = 0;
  window.addEventListener("dragenter", (e) => { e.preventDefault(); dragN++; body.classList.add("dragging"); });
  window.addEventListener("dragleave", () => { if (--dragN <= 0) { dragN = 0; body.classList.remove("dragging"); } });
  window.addEventListener("dragover", (e) => e.preventDefault());
  window.addEventListener("drop", (e) => { e.preventDefault(); dragN = 0; body.classList.remove("dragging"); const fl = Array.from((e.dataTransfer && e.dataTransfer.files) || []); if (fl.length) loadFiles(fl); });

  function showLoading(msg, pct) {
    let l = $("#loading");
    if (!l) { l = document.createElement("div"); l.id = "loading"; l.innerHTML = '<div><span class="m"></span><div class="pb"><i></i></div></div>'; document.body.appendChild(l); }
    $(".m", l).textContent = msg; $(".pb i", l).style.width = Math.round((pct || 0) * 100) + "%";
  }
  const hideLoading = () => { const l = $("#loading"); if (l) l.remove(); };
  const tick = () => new Promise((r) => setTimeout(r, 0));

  async function readFileInto(file, parser, totalBytes, doneBytes) {
    const dec = new TextDecoder("utf-8");
    let pend = "", last = performance.now();
    const flush = async (force) => {
      if (pend.length >= 1 << 20 || (force && pend)) { parser.push(pend); pend = ""; }
      if (performance.now() - last > 60) { showLoading("Reading " + file.name + "…", (doneBytes.v) / Math.max(1, totalBytes)); last = performance.now(); await tick(); }
    };
    if (file.stream) {
      const rd = file.stream().getReader();
      for (;;) {
        const { value, done } = await rd.read();
        if (done) break;
        doneBytes.v += value.length;
        pend += dec.decode(value, { stream: true });
        await flush(false);
      }
      pend += dec.decode();
    } else { pend = await file.text(); doneBytes.v += file.size; }
    await flush(true);
  }

  async function loadFiles(files) {
    const t0 = performance.now();
    try {
      showLoading("Reading " + files[0].name + "…", 0);
      await tick();
      const ds = E.createDataset();
      const total = files.reduce((a, f) => a + f.size, 0), done = { v: 0 };
      let delimiter = ",", skipped = 0;
      for (let fi_ = 0; fi_ < files.length; fi_++) {
        let first = true, mismatch = false;
        const parser = E.createCsvParser((rec) => {
          if (first) {
            first = false;
            if (fi_ > 0) {
              const same = ds.headers.length === rec.length && ds.headers.every((h, k) => h.toLowerCase() === String(rec[k]).trim().toLowerCase());
              if (!same) mismatch = true;
              return;
            }
          }
          if (!mismatch) ds.addRecord(rec);
        });
        await readFileInto(files[fi_], parser, total, done);
        parser.end();
        if (fi_ === 0) delimiter = parser.delimiter;
        if (mismatch) { skipped++; ds.warnings.push("Skipped " + files[fi_].name + ": its columns differ from the first file."); }
      }
      void skipped;
      const data = ds.finish();
      if (!data.headers.length || !data.n) { hideLoading(); toast(data.headers.length ? "No data rows found in that file" : "That file looks empty"); return; }
      data.delimiter = delimiter;
      showLoading("Indexing " + data.n.toLocaleString() + " rows…", 1);
      await tick();
      S.files = files.map((f) => f.name);
      useDataset(data);
      S.loadMs = performance.now() - t0;
      hideLoading();
      renderAll();
      statusLine();
    } catch (e) {
      hideLoading();
      console.error(e);
      toast("Could not read the file: " + e.message);
    }
  }

  const hash = (s) => { let h = 5381; for (let i = 0; i < s.length; i++) h = ((h << 5) + h + s.charCodeAt(i)) | 0; return (h >>> 0).toString(36); };
  function useDataset(data) {
    S.ds = data;
    S.sig = hash(data.headers.map(E.norm).join("|"));
    const settings = store.get("map." + S.sig, null) || E.defaultSettings(data.headers);
    settings.labels = Object.assign({}, E.DEFAULT_LABELS, settings.labels || {});
    rebuildView(settings, true);
    $("#start").hidden = true; $("#app").hidden = false; $("#btn-map").hidden = false; renderPolicyBar();
  }

  function defaultCols(v) {
    const rc = v.roleCols, names = ["time", rc.host && rc.host.name, "action", "effective", "dir", "proto", "src_ip", "src_port", "dst_ip", "dst_port", rc.rule && rc.rule.name, rc.policy && rc.policy.name, "process"];
    let out = names.filter(Boolean).map((n) => v.byName.get(n.toLowerCase())).filter(Boolean);
    out = out.filter((c, i) => out.indexOf(c) === i);
    if (out.length < 4) out = v.cols.filter((c) => !c.derived).slice(0, 10);
    return out;
  }
  function rebuildView(settings, fresh) {
    settings = Object.assign({}, settings, { policyMode: S.policyMode });
    S.view = E.buildView(S.ds, settings);
    const v = S.view, saved = store.get("layout." + S.sig, null);
    let vis = saved && saved.vis ? saved.vis.map((n) => v.byName.get(String(n).toLowerCase())).filter(Boolean) : [];
    vis = vis.filter((c, i) => vis.indexOf(c) === i);
    S.vis = vis.length ? vis : defaultCols(v);
    S.widths = (saved && saved.widths) || {};
    S.widgets = (saved && saved.widgets) || null;
    if (!S.widgets) { const rc = v.roleCols; S.widgets = ["effective", "mode", "action", "src_ip", "dst_ip", "dst_port", rc.rule && rc.rule.name, rc.host && rc.host.name, "process", "dir"].filter((n) => n && v.byName.has(n.toLowerCase())); }
    S.widgets = S.widgets.filter((n) => v.byName.has(String(n).toLowerCase()));
    const t = v.timeCol;
    S.tmin = NaN; S.tmax = NaN;
    if (t) { let mn = Infinity, mx = -Infinity; for (let i = 0; i < t.ts.length; i++) { const x = t.ts[i]; if (x === x) { if (x < mn) mn = x; if (x > mx) mx = x; } } if (mn <= mx) { S.tmin = mn; S.tmax = mx; } }
    /* result column drives row tint and the histogram: effective result when present, otherwise the action */
    const ac = v.byName.get("effective") || v.byName.get("action");
    S.resCol = ac && ac.kind === "dict" ? ac : null;
    S.blockFlag = null;
    if (S.resCol) { S.blockFlag = new Uint8Array(ac.dict.length); for (let k = 0; k < ac.dict.length; k++) S.blockFlag[k] = ac.dict[k] === "block" || ac.dict[k] === "blocked" ? 1 : ac.dict[k] === "would-block" ? 2 : 0; }
    if (!v.byName.has(S.sort.name)) S.sort = { name: t ? "time" : S.vis[0].name, dir: t ? "desc" : "asc" };
    S.order = null; S.sel = -1; closeDrawer(true);
    if (fresh) { S.ast = null; S.filterText = ""; S.quick = ""; S.range = { preset: "all", from: null, to: null, anchor: S.range.anchor || "latest" }; $("#f").value = ""; $("#q").value = ""; }
    else if (S.filterText) { try { S.ast = E.parseFilter(S.filterText, v); } catch (e) { S.ast = null; S.filterText = ""; $("#f").value = ""; } }
    $("#t-preset").value = S.range.preset; $("#t-anchor").value = S.range.anchor; $("#tz").value = S.tz;
    $("#t-preset").disabled = !t; $("#t-anchor").disabled = !t;
  }
  function saveLayout() { store.set("layout." + S.sig, { vis: S.vis.map((c) => c.name), widths: S.widths, widgets: S.widgets }); }

  /* ---------------------------------------------------------------- query pipeline */
  function timeBounds() {
    const r = S.range;
    if (r.preset === "all" || !S.view.timeCol) return null;
    if (r.preset === "custom") return { from: r.from == null ? -Infinity : r.from, to: r.to == null ? Infinity : r.to };
    const dur = { "15m": 15 * 60e3, "1h": 3600e3, "6h": 6 * 3600e3, "24h": 86400e3, "7d": 7 * 86400e3, "30d": 30 * 86400e3 }[r.preset];
    const end = r.anchor === "now" ? Date.now() : S.tmax;
    return { from: end - dur, to: end };
  }
  function ctxOpts() { return { tz: S.tz }; }
  function runQuery() {
    const t0 = performance.now(), v = S.view, n = v.n;
    if (!S.order) S.order = E.sortOrder(v, v.byName.get(S.sort.name.toLowerCase()), S.sort.dir);
    let m0 = null;
    if (S.ast) m0 = E.evalAst(S.ast, v, ctxOpts());
    const qm = E.quickMask(v, S.quick);
    if (qm) { if (m0) for (let i = 0; i < n; i++) m0[i] &= qm[i]; else m0 = qm; }
    S.maskNoTime = m0;
    const tb = timeBounds();
    let m1 = m0;
    if (tb) {
      const ts = v.timeCol.ts;
      m1 = new Uint8Array(n);
      for (let i = 0; i < n; i++) { const x = ts[i]; m1[i] = (m0 ? m0[i] : 1) && x >= tb.from && x <= tb.to ? 1 : 0; }
    }
    if (!m1) S.filtered = S.order;
    else { let c = 0; for (let i = 0; i < n; i++) c += m1[i]; const out = new Uint32Array(c); let k = 0; const o = S.order; for (let j = 0; j < n; j++) if (m1[o[j]]) out[k++] = o[j]; S.filtered = out; }
    S.queryMs = performance.now() - t0;
  }

  /* ---------------------------------------------------------------- rendering: everything */
  function renderAll() { runQuery(); renderHead(); updateScrollSize(); renderRows(); renderSummary(); drawHist(); renderCount(); renderTimeLabel(); if (S.sel >= 0) { if (S.sel >= S.filtered.length) closeDrawer(); else renderDrawer(); } }
  function afterQuery() { runQuery(); S.sel = -1; closeDrawer(true); updateScrollSize(); $("#scroller").scrollTop = 0; renderRows(); renderSummary(); drawHist(); renderCount(); renderTimeLabel(); statusLine(); }
  /* policy mode: Auto | Monitor | Enforce override of the monitor flag */
  function baseSettings() { const st = JSON.parse(JSON.stringify(S.view.settings)); delete st.policyMode; return st; }
  function applyPolicy() { rebuildView(baseSettings(), false); renderAll(); statusLine(); renderPolicyBar(); }
  function renderPolicyBar() {
    const pm = S.policyMode, v = S.view;
    document.querySelectorAll("#polbar .seg button").forEach((b) => b.setAttribute("aria-checked", b.dataset.pm === pm ? "true" : "false"));
    $("#polbar .seg").className = "seg" + (pm === "monitor" ? " ov-monitor" : "");
    const inf = $("#polinfer"); inf.hidden = pm !== "monitor";
    $("#pol-inf").checked = !!(v && v.settings.inferBlock);
    inf.title = v && v.settings.inferBlock ? "Pattern: " + v.settings.inferBlock + " (edit in Field mapping)" : "Same as the pattern in Field mapping. Off by default; a guess based on rule names.";
    const ban = $("#polban");
    ban.hidden = pm === "auto";
    ban.className = "polban" + (pm === "enforce" ? " enf" : "");
    if (pm !== "auto") {
      ban.innerHTML = (pm === "monitor"
        ? "<b>Override: Monitor.</b> Every row is treated as monitor mode (traffic was allowed; blocks are would-be blocks), whatever the file says."
        : "<b>Override: Enforce.</b> Every row is treated as enforced: allowed and blocked straight from RuleAction, whatever the file says.") + ' <button type="button" id="pol-auto">Back to Auto</button>';
    }
    let info = "";
    if (pm === "auto") {
      const mc = v.byName.get("mode");
      if (mc) { const n = [0, 0]; for (let i = 0; i < v.n; i++) { const w = mc.dict[mc.codes[i]]; if (w === "monitor") n[0]++; else if (w === "enforced") n[1]++; } info = "From the file: " + n[0].toLocaleString() + " monitor · " + n[1].toLocaleString() + " enforced rows"; }
      else info = "No monitor flag column found: rows count as enforced. Pick Monitor if the policy was in monitor mode.";
    }
    $("#polinfo").textContent = info;
  }
  function setPolicy(pm) { if (pm === S.policyMode) return; S.policyMode = pm; store.set("policyMode", pm); applyPolicy(); }
  document.querySelectorAll("#polbar .seg button").forEach((b) => { b.onclick = () => setPolicy(b.dataset.pm); });
  $("#polban").addEventListener("click", (e) => { if (e.target.id === "pol-auto") setPolicy("auto"); });
  $("#pol-inf").onchange = (e) => {
    const st = baseSettings();
    if (e.target.checked) st.inferBlock = S.lastPattern || E.DEFAULT_INFER_PATTERN; else { if (st.inferBlock) S.lastPattern = st.inferBlock; st.inferBlock = ""; }
    store.set("map." + S.sig, st); rebuildView(st, false); renderAll(); statusLine(); renderPolicyBar();
  };
  function renderCount() {
    const n = S.filtered.length, tot = S.view.n;
    $("#count").innerHTML = "<b>" + n.toLocaleString() + "</b> of " + tot.toLocaleString() + " log entries" + (n < tot ? " (filtered)" : "");
  }
  function statusLine() {
    const v = S.view;
    const el = $("#status");
    el.innerHTML = "<span>" + esc(S.files.join(", ")) + ": " + v.n.toLocaleString() + " rows, " + v.headers.length + " columns, delimiter " + (v.delimiter === "\t" ? "tab" : "“" + esc(v.delimiter) + "”") + "</span><span>Loaded in " + Math.round(S.loadMs) + " ms</span><span>Last query " + S.queryMs.toFixed(1) + " ms</span>" +
      "<span>Source/destination: " + ({ direction: "from connection direction", local: "local = source", remote: "remote = source", explicit: "explicit columns", none: "not available" }[v.srcInfo.mode]) + "</span>" +
      (S.range.preset !== "all" && S.view.timeCol ? "" : "") + v.warnings.map((w) => '<span class="w">⚠ ' + esc(w) + "</span>").join("") + (!v.timeCol ? '<span class="w">⚠ No time column recognised. Set one in Field mapping.</span>' : "");
  }

  /* ---------------------------------------------------------------- table */
  const COLW = { time: 168, src_ip: 140, dst_ip: 140, src_port: 100, dst_port: 118, action: 74, dir: 86, proto: 76, process: 150 };
  function colWidth(c) {
    if (S.widths[c.name]) return S.widths[c.name];
    if (COLW[c.name]) return COLW[c.name];
    const rc = S.view.roleCols;
    if (rc.rule === c) return 200; if (rc.policy === c) return 170; if (rc.host === c) return 140;
    const l = c.name.toLowerCase();
    if (l === "commandline" || l === "cmdline") return 320; if (l === "id") return 280; if (c.kind === "dict" && c.dict.length && c.dict[0].length > 30) return 200;
    return 130;
  }
  const totalW = () => TOOLW + S.vis.reduce((a, c) => a + colWidth(c), 0);
  function renderHead() {
    const th = $("#thead");
    th.style.width = totalW() + "px"; $("#vp").style.width = totalW() + "px";
    let h = '<div class="tl" title="Details and copy">&nbsp;</div>';
    S.vis.forEach((c, i) => {
      const arrow = S.sort.name === c.name ? '<span class="ar">' + (S.sort.dir === "asc" ? "▲" : "▼") + "</span>" : "";
      h += '<div class="h" draggable="true" data-i="' + i + '" style="width:' + colWidth(c) + 'px" title="' + esc(c.name + (c.derived ? " (derived)" : "")) + '">' + esc(c.derived ? c.label : c.name) + arrow + '<i class="rz" data-rz="' + i + '"></i></div>';
    });
    th.innerHTML = h;
  }
  function updateScrollSize() { $("#vp").style.height = S.filtered.length * RH + "px"; }
  let rafP = 0;
  function schedRender() { if (!rafP) rafP = requestAnimationFrame(() => { rafP = 0; renderRows(); }); }
  function cellHtml(c, i) {
    const w = colWidth(c);
    if (c.kind === "time") { const ms = c.ts[i]; const t = E.fmtTime(ms, S.tz); return '<div class="c m" data-c="' + c.index + '" style="width:' + w + 'px" title="' + esc(t ? E.fmtTime(ms, "local") + " local · " + E.fmtTime(ms, "utc") + " UTC" : "") + '">' + esc(t) + "</div>"; }
    const s = c.dict[c.codes[i]];
    const mono = c.ip || c.num || c.name === "src_port" ? " m" : "";
    let inner = esc(s), cls = c.num ? " nm" : "";
    if (c.name === "action" && s) inner = '<span class="pill ' + (s === "allow" ? "allow" : s === "block" ? "block" : "other") + '">' + inner + "</span>";
    else if (c.name === "effective" && s) inner = '<span class="pill ' + PILL[s] + '">' + inner + "</span>";
    else if (c.name === "mode" && s) inner = '<span class="pill ' + (s === "monitor" ? "wblock" : "other2") + '">' + inner + "</span>";
    if (s === "") cls += " em";
    return '<div class="c' + mono + cls + '" data-c="' + c.index + '" style="width:' + w + 'px" title="' + esc(s) + '">' + inner + "</div>";
  }
  const PILL = { allowed: "allow", blocked: "block", "would-block": "wblock", "would-allow": "wallow" };
  function renderRows() {
    if (!S.filtered) return;
    const sc = $("#scroller"), n = S.filtered.length, rowsEl = $("#rows"), v = S.view;
    if (!n) { rowsEl.innerHTML = ""; $("#vp").style.height = "120px"; rowsEl.innerHTML = '<div class="empty-msg" style="position:sticky;left:0;width:min(100%,600px)">No log entries match this filter.</div>'; return; }
    const first = Math.max(0, Math.floor(sc.scrollTop / RH) - 6), cnt = Math.ceil(sc.clientHeight / RH) + 14, last = Math.min(n, first + cnt);
    const ac = v.byName.get("action"), ev = v.roleCols.event;
    let h = "";
    for (let j = first; j < last; j++) {
      const i = S.filtered[j];
      let cls = "r";
      if (S.blockFlag) { const f = S.blockFlag[S.resCol.codes[i]]; if (f === 1) cls += " block"; else if (f === 2) cls += " wb"; }
      if (ev && /fail|error/i.test(ev.dict[ev.codes[i]])) cls += " err";
      if (j === S.sel) cls += " sel";
      h += '<div class="' + cls + '" data-j="' + j + '" style="width:' + totalW() + 'px"><div class="tl"><b data-act="detail" title="Show all fields">ⓘ</b><b data-act="copy" title="Copy visible columns of this row">⧉</b></div>';
      for (const c of S.vis) h += cellHtml(c, i);
      h += "</div>";
    }
    rowsEl.style.top = first * RH + "px";
    rowsEl.innerHTML = h;
  }
  $("#scroller").addEventListener("scroll", schedRender, { passive: true });
  window.addEventListener("resize", () => { schedRender(); drawHist(); });
  if (window.ResizeObserver) new ResizeObserver(() => schedRender()).observe($("#scroller"));

  function sortBy(name) {
    S.sort = S.sort.name === name ? { name, dir: S.sort.dir === "asc" ? "desc" : "asc" } : { name, dir: "asc" };
    S.order = null; S.sel = -1; closeDrawer(true);
    runQuery(); renderHead(); updateScrollSize(); $("#scroller").scrollTop = 0; renderRows(); statusLine();
  }
  /* header interactions: sort, resize, reorder */
  let resizing = null, dragFrom = -1;
  $("#thead").addEventListener("mousedown", (e) => {
    const rz = e.target.closest(".rz");
    if (rz) { e.preventDefault(); e.stopPropagation(); const i = +rz.dataset.rz, c = S.vis[i]; resizing = { c, x: e.clientX, w: colWidth(c) }; document.body.style.cursor = "col-resize"; }
  });
  window.addEventListener("mousemove", (e) => { if (resizing) { S.widths[resizing.c.name] = Math.max(40, Math.round(resizing.w + e.clientX - resizing.x)); renderHead(); schedRender(); } });
  window.addEventListener("mouseup", () => { if (resizing) { resizing = null; document.body.style.cursor = ""; saveLayout(); renderHead(); renderRows(); } });
  $("#thead").addEventListener("click", (e) => { if (e.target.closest(".rz")) return; const h = e.target.closest(".h"); if (h) sortBy(S.vis[+h.dataset.i].name); });
  $("#thead").addEventListener("dragstart", (e) => { const h = e.target.closest(".h"); if (!h || resizing) { e.preventDefault(); return; } dragFrom = +h.dataset.i; e.dataTransfer.setData("text/plain", "col"); e.dataTransfer.effectAllowed = "move"; });
  $("#thead").addEventListener("dragover", (e) => { const h = e.target.closest(".h"); if (h && dragFrom >= 0) { e.preventDefault(); document.querySelectorAll("#thead .over").forEach((x) => x.classList.remove("over")); h.classList.add("over"); } });
  $("#thead").addEventListener("drop", (e) => {
    const h = e.target.closest(".h"); e.preventDefault(); e.stopPropagation();
    if (h && dragFrom >= 0) { const to = +h.dataset.i; const [c] = S.vis.splice(dragFrom, 1); S.vis.splice(to, 0, c); saveLayout(); renderHead(); renderRows(); }
    dragFrom = -1;
  });
  $("#thead").addEventListener("dragend", () => { dragFrom = -1; document.querySelectorAll("#thead .over").forEach((x) => x.classList.remove("over")); });

  /* cell click = filter; shift/alt = exclude */
  const KEYWORDS = new Set(["and", "or", "not", "in", "eq", "neq", "contains", "ncontains", "notcontains", "startswith", "endswith", "nin", "notin", "gt", "lt", "geq", "leq", "gte", "lte", "ge", "le", "matches", "regex", "re", "like", "ne"]);
  function quoteVal(s) {
    if (s !== "" && /^[^\s(),"'=<>!]+$/.test(s) && !KEYWORDS.has(s.toLowerCase())) return s;
    if (s.indexOf('"') < 0) return '"' + s + '"';
    if (s.indexOf("'") < 0) return "'" + s + "'";
    return '"' + s.replace(/"/g, '""') + '"';
  }
  const quoteField = (n) => (/^[A-Za-z_][\w.\-]*$/.test(n) && !KEYWORDS.has(n.toLowerCase()) ? n : quoteVal(n));
  function condFor(c, i, exclude) {
    if (c.kind === "time") return quoteField(c.name) + (exclude ? " neq " : " eq ") + quoteVal(E.fmtIso(c.ts[i]));
    return quoteField(c.name) + (exclude ? " neq " : " eq ") + quoteVal(c.dict[c.codes[i]]);
  }
  function addFilterText(cond) {
    const cur = $("#f").value.trim();
    if (cur.indexOf(cond) >= 0) { toast("Already in the filter"); return; }
    const next = !cur ? cond : (/\bor\b|\|\|/i.test(cur) ? "(" + cur + ")" : cur) + " and " + cond;
    $("#f").value = next;
    applyFilter();
  }
  $("#vp").addEventListener("click", (e) => {
    const row = e.target.closest(".r");
    if (!row) return;
    const j = +row.dataset.j, act = e.target.closest("[data-act]");
    if (act) { if (act.dataset.act === "detail") openDrawer(j); else copyRow(j); return; }
    const cell = e.target.closest(".c[data-c]");
    if (!cell) return;
    const c = S.view.cols[+cell.dataset.c];
    addFilterText(condFor(c, S.filtered[j], e.shiftKey || e.altKey));
  });
  function rowTSV(i) { return S.vis.map((c) => E.cellText(S.view, c, i, S.tz)).join("\t"); }
  function copyRow(j) { copyText(rowTSV(S.filtered[j]), "Row copied (tab-separated)"); }
  /* keyboard */
  $("#scroller").addEventListener("keydown", (e) => {
    const n = S.filtered.length; if (!n) return;
    if (e.key === "ArrowDown" || e.key === "ArrowUp") {
      e.preventDefault(); S.sel = Math.max(0, Math.min(n - 1, (S.sel < 0 ? (e.key === "ArrowDown" ? -1 : n) : S.sel) + (e.key === "ArrowDown" ? 1 : -1)));
      ensureVisible(S.sel); renderRows(); if (!$("#drawer").hidden) renderDrawer();
    } else if (e.key === "Enter" && S.sel >= 0) { e.preventDefault(); openDrawer(S.sel); }
    else if (e.key === "Escape") closeDrawer();
  });
  function ensureVisible(j) { const sc = $("#scroller"), top = j * RH + 30, bot = top + RH; if (top - 30 < sc.scrollTop) sc.scrollTop = j * RH; else if (bot > sc.scrollTop + sc.clientHeight) sc.scrollTop = bot - sc.clientHeight; }

  /* ---------------------------------------------------------------- detail drawer */
  function openDrawer(j) { S.sel = j; $("#drawer").hidden = false; renderRows(); renderDrawer(); }
  function closeDrawer(silent) { $("#drawer").hidden = true; if (!silent) { S.sel = -1; renderRows(); } }
  function rowObject(i) { const o = {}; S.view.cols.forEach((c) => { if (!c.derived) o[c.name] = c.dict[c.codes[i]]; }); return o; }
  function renderDrawer() {
    const j = S.sel, i = S.filtered[j], v = S.view, d = $("#drawer");
    if (i === undefined) { d.hidden = true; return; }
    const kv = (c) => {
      const s = c.kind === "time" ? E.fmtIso(c.ts[i]) : c.dict[c.codes[i]];
      let dec = "";
      if (!c.derived && c.alt && c.alt[c.codes[i]] && c.alt[c.codes[i]].length) dec = ' <i>= ' + esc(c.alt[c.codes[i]].join(", ")) + "</i>";
      if (c.derived && c.alt && c.alt[c.codes[i]] && c.alt[c.codes[i]].length && c.alt[c.codes[i]][0] !== s) dec = ' <i>(raw ' + esc(c.alt[c.codes[i]].join(", ")) + ")</i>";
      const empty = s === "" || s === undefined;
      return '<div class="kv"><div class="k">' + esc(c.derived ? c.label : c.name) + (c.derived ? '<span class="tg">derived</span>' : "") + '</div><div class="v' + (empty ? " e" : "") + '">' + (empty ? "(empty)" : esc(s)) + dec + '</div><div class="ops"><button data-df="' + c.index + '" data-ex="0" title="Add to filter">+</button><button data-df="' + c.index + '" data-ex="1" title="Exclude from filter">−</button><button data-dc="' + c.index + '" title="Copy value">⧉</button></div></div>';
    };
    let h = '<div class="dh"><b>Entry ' + (j + 1).toLocaleString() + " of " + S.filtered.length.toLocaleString() + '</b><button data-d="prev" title="Previous (↑)">◀</button><button data-d="next" title="Next (↓)">▶</button><button data-d="json" title="Copy all raw fields as JSON">JSON</button><button data-d="text" title="Copy as name: value lines">Text</button><button data-d="x" title="Close (Esc)">✕</button></div><div class="db">';
    const tc = v.timeCol;
    if (tc) h += '<h4>Time</h4><div class="kv"><div class="k">Local</div><div class="v">' + esc(E.fmtTime(tc.ts[i], "local")) + '</div><div></div></div><div class="kv"><div class="k">UTC</div><div class="v">' + esc(E.fmtTime(tc.ts[i], "utc")) + "</div><div></div></div>";
    h += "<h4>Derived</h4>" + v.cols.filter((c) => c.derived && c.kind !== "time").map(kv).join("");
    h += '<h4>Raw fields <label style="text-transform:none;letter-spacing:0;font-weight:400"><input type="checkbox" id="d-hide" style="padding:0" ' + (S.hideEmpty ? "checked" : "") + "> hide empty</label></h4>";
    h += v.cols.filter((c) => !c.derived).filter((c) => !S.hideEmpty || c.dict[c.codes[i]] !== "").map(kv).join("");
    h += "</div>";
    d.innerHTML = h;
  }
  $("#drawer").addEventListener("click", (e) => {
    const b = e.target.closest("button"); if (!b) return;
    const i = S.filtered[S.sel];
    if (b.dataset.d === "x") closeDrawer();
    else if (b.dataset.d === "prev" && S.sel > 0) { S.sel--; ensureVisible(S.sel); renderRows(); renderDrawer(); }
    else if (b.dataset.d === "next" && S.sel < S.filtered.length - 1) { S.sel++; ensureVisible(S.sel); renderRows(); renderDrawer(); }
    else if (b.dataset.d === "json") copyText(JSON.stringify(rowObject(i), null, 2), "Row copied as JSON");
    else if (b.dataset.d === "text") copyText(S.view.cols.filter((c) => !c.derived && c.dict[c.codes[i]] !== "").map((c) => c.name + ": " + c.dict[c.codes[i]]).join("\n"), "Row copied as text");
    else if (b.dataset.df !== undefined) addFilterText(condFor(S.view.cols[+b.dataset.df], i, b.dataset.ex === "1"));
    else if (b.dataset.dc !== undefined) { const c = S.view.cols[+b.dataset.dc]; copyText(E.cellText(S.view, c, i, "utc"), "Value copied"); }
  });
  $("#drawer").addEventListener("change", (e) => { if (e.target.id === "d-hide") { S.hideEmpty = e.target.checked; renderDrawer(); } });

  /* ---------------------------------------------------------------- filter bar, validation, autocomplete */
  const fEl = $("#f");
  function showErr(err, text) {
    const el = $("#ferr");
    if (!err) { el.textContent = ""; fEl.classList.remove("bad"); fEl.classList.toggle("good", !!text.trim()); return; }
    fEl.classList.add("bad"); fEl.classList.remove("good");
    const pos = Math.max(0, Math.min(err.pos, text.length)), len = Math.max(1, Math.min(err.end - err.pos, text.length - pos || 1));
    el.innerHTML = "Filter error at character " + (pos + 1) + ": " + esc(err.message) + "<pre>" + esc(text) + "\n" + " ".repeat(pos) + "^".repeat(len) + "</pre>";
  }
  function validate() {
    const text = fEl.value;
    if (!S.view) return null;
    if (!text.trim()) { showErr(null, ""); return { ast: null }; }
    try { const ast = E.parseFilter(text, S.view); showErr(null, text); return { ast }; }
    catch (e) { if (e instanceof E.FilterError) { showErr(e, text); return null; } throw e; }
  }
  function applyFilter() {
    const r = validate();
    if (!r) { return; }
    S.ast = r.ast; S.filterText = fEl.value.trim();
    hideAc(); afterQuery();
  }
  $("#b-apply").onclick = applyFilter;
  $("#b-clear").onclick = () => { fEl.value = ""; $("#q").value = ""; S.quick = ""; S.range.preset = "all"; $("#t-preset").value = "all"; $("#t-custom").hidden = true; S.ast = null; S.filterText = ""; showErr(null, ""); hideAc(); afterQuery(); };
  let vT;
  fEl.addEventListener("input", () => { clearTimeout(vT); vT = setTimeout(() => { validate(); updateAc(false); }, 120); });
  let acItems = [], acSel = -1, acRange = [0, 0];
  const hideAc = () => { $("#ac").hidden = true; acItems = []; acSel = -1; };
  function colCounts(c) { if (!c._cnt) { const k = new Uint32Array(c.dict.length); for (let i = 0; i < c.codes.length; i++) k[c.codes[i]]++; c._cnt = k; } return c._cnt; }
  function suggest(force) {
    const text = fEl.value, caret = fEl.selectionStart == null ? text.length : fEl.selectionStart, v = S.view;
    let toks;
    try { toks = E.tokenize(text.slice(0, caret)); } catch (e) { return []; }
    let part = "", start = caret;
    const lt = toks[toks.length - 1];
    if (lt && lt.end === caret && (lt.t === "word" || lt.t === "str") && !/\s$/.test(text.slice(0, caret))) { part = lt.t === "str" ? text.slice(lt.pos + 1, caret) : lt.v; start = lt.pos; toks.pop(); }
    const p1 = toks[toks.length - 1], p2 = toks[toks.length - 2], p3 = toks[toks.length - 3];
    const isKw = (t, w) => t && t.t === "word" && t.v.toLowerCase() === w;
    const opWord = (t) => t && (t.t === "op" || (t.t === "word" && E.OPS_LIST.concat(["ne", "nin", "ncontains", "notcontains", "like", "regex", "re", "gte", "lte", "ge", "le"]).includes(t.v.toLowerCase())));
    const lp = part.toLowerCase();
    acRange = [start, caret];
    let out = [];
    const valuesFor = (fieldTok) => {
      const c = fieldTok && v.findCol(fieldTok.v);
      if (!c || c.kind !== "dict") return [];
      const cnt = colCounts(c), hits = [];
      for (let k = 0; k < c.dict.length; k++) { const s = c.dict[k]; if (!s) continue; const l = s.toLowerCase(); const ix = lp ? l.indexOf(lp) : 0; if (ix >= 0) hits.push([k, ix === 0 ? 0 : 1, cnt[k]]); }
      hits.sort((a, b) => a[1] - b[1] || b[2] - a[2]);
      return hits.slice(0, 14).map(([k, , n]) => ({ k: "value", label: c.dict[k], insert: quoteVal(c.dict[k]), d: n.toLocaleString() }));
    };
    let valueCtx = null;
    if (opWord(p1)) valueCtx = isKw(p2, "not") ? p3 : p2;
    else if (p1 && (p1.t === "(" || p1.t === ",")) {
      for (let q = toks.length - 1; q >= 1; q--) { if (opWord(toks[q]) && /^(in|nin|notin)$/i.test(toks[q].v || "")) { valueCtx = isKw(toks[q - 1], "not") ? toks[q - 2] : toks[q - 1]; break; } if (toks[q].t === ")") break; }
    }
    if (valueCtx) out = valuesFor(valueCtx);
    else if (p1 && (p1.t === "word" || p1.t === "str") && !(p1.kw) && v.findCol(p1.v) && (!p2 || p2.t === "(" || isKw(p2, "and") || isKw(p2, "or") || isKw(p2, "not"))) {
      const ops = { eq: "equals", neq: "not equal", contains: "substring", "not contains": "", startswith: "", endswith: "", in: "any of a list", "not in": "", gt: "greater than", lt: "less than", geq: "", leq: "", matches: "regex" };
      out = Object.keys(ops).filter((o) => !lp || o.startsWith(lp)).map((o) => ({ k: "op", label: o, insert: o, d: ops[o] }));
    } else if (isKw(p1, "not") && p2 && v.findCol(p2.v || "")) {
      out = ["in", "contains"].filter((o) => !lp || o.startsWith(lp)).map((o) => ({ k: "op", label: o, insert: o, d: "" }));
    } else {
      const fields = v.fieldNames().filter((n) => !lp || n.toLowerCase().includes(lp));
      fields.sort((a, b) => (b.toLowerCase().startsWith(lp) ? 1 : 0) - (a.toLowerCase().startsWith(lp) ? 1 : 0) || (v.byName.get(a.toLowerCase()).derived ? 0 : 1) - (v.byName.get(b.toLowerCase()).derived ? 0 : 1));
      out = fields.slice(0, 40).map((n) => { const c = v.byName.get(n.toLowerCase()); return { k: "field", label: n, insert: quoteField(n), d: c && c.derived ? c.label : "" }; });
      if (!lp) { out.unshift({ k: "kw", label: "not", insert: "not", d: "negate" }, { k: "kw", label: "(", insert: "(", d: "group" }); }
    }
    if (!force && !part && !valueCtx && out.length > 0 && p1 && !opWord(p1)) { /* after a complete value: offer and/or */
      if (p1.t === "word" || p1.t === "str" || p1.t === ")") { const isFieldPos = p1.t !== ")" && v.findCol(p1.v) && (!p2 || p2.t === "(" || isKw(p2, "and") || isKw(p2, "or") || isKw(p2, "not")); if (!isFieldPos) out = [{ k: "kw", label: "and", insert: "and", d: "" }, { k: "kw", label: "or", insert: "or", d: "" }]; }
    }
    return out.slice(0, 40);
  }
  function renderAc() {
    const box = $("#ac");
    if (!acItems.length) { box.hidden = true; return; }
    box.innerHTML = acItems.map((it, i) => '<div data-i="' + i + '" class="' + (i === acSel ? "on" : "") + '"><span class="k">' + it.k + "</span><span>" + esc(it.label) + '</span><span class="d">' + esc(it.d || "") + "</span></div>").join("");
    box.hidden = false;
    const on = box.querySelector(".on"); if (on) on.scrollIntoView({ block: "nearest" });
  }
  function updateAc(force) { if (document.activeElement !== fEl) return; acItems = suggest(force); acSel = -1; renderAc(); }
  function acceptAc(i) {
    const it = acItems[i]; if (!it) return;
    const t = fEl.value, ins = it.insert + (it.insert === "(" ? "" : " ");
    fEl.value = t.slice(0, acRange[0]) + ins + t.slice(acRange[1]);
    const p = acRange[0] + ins.length; fEl.setSelectionRange(p, p);
    hideAc(); validate(); setTimeout(() => updateAc(false), 0);
  }
  fEl.addEventListener("keydown", (e) => {
    const open = !$("#ac").hidden && acItems.length;
    if (e.key === " " && e.ctrlKey) { e.preventDefault(); updateAc(true); return; }
    if (open && e.key === "ArrowDown") { e.preventDefault(); acSel = (acSel + 1) % acItems.length; renderAc(); return; }
    if (open && e.key === "ArrowUp") { e.preventDefault(); acSel = (acSel <= 0 ? acItems.length : acSel) - 1; renderAc(); return; }
    if (open && (e.key === "Tab" || (e.key === "Enter" && acSel >= 0))) { e.preventDefault(); acceptAc(acSel >= 0 ? acSel : 0); return; }
    if (e.key === "Escape") { hideAc(); return; }
    if (e.key === "Enter") { e.preventDefault(); applyFilter(); }
  });
  fEl.addEventListener("blur", () => setTimeout(hideAc, 150));
  fEl.addEventListener("focus", () => setTimeout(() => updateAc(false), 0));
  $("#ac").addEventListener("mousedown", (e) => { const d = e.target.closest("[data-i]"); if (d) { e.preventDefault(); acceptAc(+d.dataset.i); } });

  /* quick search (live) */
  let qT;
  $("#q").addEventListener("input", () => { clearTimeout(qT); qT = setTimeout(() => { S.quick = $("#q").value.trim(); afterQuery(); }, 200); });

  /* ---------------------------------------------------------------- time range */
  const tzAbbr = (ms) => { try { return new Date(ms).toLocaleTimeString("en-US", { timeZoneName: "short" }).split(" ").pop(); } catch (e) { return "local"; } };
  function toInput(ms) { const t = E.fmtTime(ms, S.tz); return t ? t.replace(" ", "T") : ""; }
  function renderTimeLabel() {
    const el = $("#t-label"), tb = timeBounds(), tc = S.view.timeCol;
    if (!tc) { el.textContent = "No time column"; return; }
    if (isNaN(S.tmin)) { el.textContent = "No readable times"; return; }
    const f = (ms) => E.fmtTime(ms, "local") + " " + tzAbbr(ms) + " (" + E.fmtTime(ms, "utc") + " UTC)";
    if (!tb) { el.textContent = "Data: " + f(S.tmin) + " → " + f(S.tmax); el.title = ""; return; }
    el.textContent = (isFinite(tb.from) ? f(tb.from) : "start") + " → " + (isFinite(tb.to) ? f(tb.to) : "end");
  }
  $("#t-preset").onchange = () => {
    const p = $("#t-preset").value; S.range.preset = p;
    $("#t-custom").hidden = p !== "custom";
    if (p === "custom") { const tb = S.range.from == null ? { from: S.tmin, to: S.tmax } : { from: S.range.from, to: S.range.to }; S.range.from = tb.from; S.range.to = tb.to; $("#t-from").value = toInput(tb.from); $("#t-to").value = toInput(tb.to); }
    afterQuery();
  };
  $("#t-anchor").onchange = () => { S.range.anchor = $("#t-anchor").value; afterQuery(); };
  function customChanged() {
    const f = $("#t-from").value, t = $("#t-to").value;
    S.range.preset = "custom";
    S.range.from = f ? E.parseTime(f.replace("T", " "), S.tz) : null;
    S.range.to = t ? E.parseTime(t.replace("T", " ") + (t.length === 16 ? ":59" : ""), S.tz) : null;
    afterQuery();
  }
  $("#t-from").onchange = customChanged; $("#t-to").onchange = customChanged;
  $("#tz").onchange = () => {
    S.tz = $("#tz").value; store.set("tz", S.tz);
    if (S.range.preset === "custom") { $("#t-from").value = toInput(S.range.from); $("#t-to").value = toInput(S.range.to); }
    renderRows(); renderTimeLabel(); drawHist();
    if (!$("#drawer").hidden) renderDrawer();
  };
  /* histogram with drag-to-zoom */
  const BUCKETS = 120;
  function drawHist() {
    const box = $("#hist"), cv = $("canvas", box);
    if (!S.view || !S.view.timeCol || isNaN(S.tmin)) { box.style.display = "none"; return; }
    box.style.display = "";
    const w = box.clientWidth, h = box.clientHeight, dpr = window.devicePixelRatio || 1;
    cv.width = Math.max(1, w * dpr); cv.height = Math.max(1, h * dpr);
    const g = cv.getContext("2d"); g.setTransform(dpr, 0, 0, dpr, 0, 0); g.clearRect(0, 0, w, h);
    const ts = S.view.timeCol.ts, m = S.maskNoTime, n = S.view.n, span = Math.max(1, S.tmax - S.tmin);
    const a = new Uint32Array(BUCKETS), b = new Uint32Array(BUCKETS), o = new Uint32Array(BUCKETS), ac = S.resCol;
    for (let i = 0; i < n; i++) {
      if (m && !m[i]) continue; const x = ts[i]; if (x !== x) continue;
      const k = Math.min(BUCKETS - 1, Math.floor(((x - S.tmin) / span) * BUCKETS));
      const f = S.blockFlag ? S.blockFlag[ac.codes[i]] : 0;
      if (f === 1) b[k]++; else if (f === 2) o[k]++; else a[k]++;
    }
    let mx = 1; for (let k = 0; k < BUCKETS; k++) mx = Math.max(mx, a[k] + b[k] + o[k]);
    const cs = getComputedStyle(document.body), bw = w / BUCKETS;
    const col = (v) => cs.getPropertyValue(v).trim();
    for (let k = 0; k < BUCKETS; k++) {
      const ha = (a[k] / mx) * (h - 14), hb = (b[k] / mx) * (h - 14), ho = (o[k] / mx) * (h - 14);
      g.fillStyle = col("--b"); g.globalAlpha = 0.75; g.fillRect(k * bw + 0.5, h - ha - ho - hb - 12, Math.max(1, bw - 1), ha);
      g.fillStyle = col("--o"); g.globalAlpha = 0.9; g.fillRect(k * bw + 0.5, h - ho - hb - 12, Math.max(1, bw - 1), ho);
      g.fillStyle = col("--r"); g.globalAlpha = 0.9; g.fillRect(k * bw + 0.5, h - hb - 12, Math.max(1, bw - 1), hb);
    }
    g.globalAlpha = 1;
    const tb = timeBounds(), sb = $(".selbox", box);
    if (tb && (isFinite(tb.from) || isFinite(tb.to))) {
      const x0 = Math.max(0, ((isFinite(tb.from) ? tb.from : S.tmin) - S.tmin) / span) * w, x1 = Math.min(1, ((isFinite(tb.to) ? tb.to : S.tmax) - S.tmin) / span) * w;
      sb.hidden = false; sb.style.left = x0 + "px"; sb.style.width = Math.max(2, x1 - x0) + "px";
    } else sb.hidden = true;
    const ax = box.querySelectorAll(".ax"); ax[0].textContent = E.fmtTime(S.tmin, S.tz); ax[1].textContent = E.fmtTime(S.tmax, S.tz) + (S.tz === "utc" ? " UTC" : "");
  }
  (function histDrag() {
    const box = $("#hist"); let x0 = null;
    const tOf = (clientX) => { const r = box.getBoundingClientRect(); const f = Math.max(0, Math.min(1, (clientX - r.left) / r.width)); return S.tmin + f * (S.tmax - S.tmin); };
    box.addEventListener("mousedown", (e) => { if (isNaN(S.tmin)) return; x0 = e.clientX; e.preventDefault(); });
    window.addEventListener("mousemove", (e) => { if (x0 === null) return; const sb = $(".selbox", box), r = box.getBoundingClientRect(); const a = Math.min(x0, e.clientX) - r.left, b = Math.max(x0, e.clientX) - r.left; sb.hidden = false; sb.style.left = Math.max(0, a) + "px"; sb.style.width = Math.max(1, Math.min(r.width, b) - Math.max(0, a)) + "px"; });
    window.addEventListener("mouseup", (e) => {
      if (x0 === null) return;
      const moved = Math.abs(e.clientX - x0) > 4, a = tOf(Math.min(x0, e.clientX)), b = tOf(Math.max(x0, e.clientX)); x0 = null;
      if (!moved) { drawHist(); return; }
      S.range.preset = "custom"; S.range.from = Math.floor(a / 1000) * 1000; S.range.to = Math.ceil(b / 1000) * 1000;
      $("#t-preset").value = "custom"; $("#t-custom").hidden = false; $("#t-from").value = toInput(S.range.from); $("#t-to").value = toInput(S.range.to);
      afterQuery();
    });
    box.addEventListener("dblclick", () => { S.range.preset = "all"; $("#t-preset").value = "all"; $("#t-custom").hidden = true; afterQuery(); });
  })();

  /* ---------------------------------------------------------------- summary widgets */
  const TITLES = { effective: "Effective result", mode: "Monitor vs enforced", action: "Action (RuleAction)", dir: "Direction", src_ip: "Top sources", dst_ip: "Top destinations", dst_port: "Top destination ports", src_port: "Top source ports", process: "Top processes", proto: "Protocols" };
  function wTitle(c) { const rc = S.view.roleCols; if (TITLES[c.name]) return TITLES[c.name]; if (rc.rule === c) return "Top rules"; if (rc.host === c) return "Top hosts"; if (rc.policy === c) return "Top policies"; return "Top " + c.name; }
  function renderSummary() {
    const side = $("#sum");
    $("#b-sum").setAttribute("aria-pressed", S.showSum ? "true" : "false");
    side.hidden = !S.showSum; if (!S.showSum) return;
    const v = S.view; let h = "";
    S.widgets.forEach((name, wi) => {
      const c = v.byName.get(name.toLowerCase()); if (!c) return;
      const top = E.topCounts(v, c, S.filtered, 8), mx = top.length ? top[0].count : 1, tot = S.filtered.length || 1;
      h += '<div class="wg" data-w="' + wi + '"><h3><span>' + esc(wTitle(c)) + '</span><button data-rm="' + wi + '" title="Remove widget">×</button></h3>';
      h += top.length ? top.map((t) => '<div class="it ' + (c.name === "action" ? t.value : c.name === "effective" ? PILL[t.value] || "" : c.name === "mode" ? (t.value === "monitor" ? "wblock" : t.value === "enforced" ? "enf" : "") : "") + (t.value === "" ? " empty" : "") + '" data-f="' + c.index + '" data-v="' + esc(t.value) + '" title="' + esc(t.value) + " — " + t.count.toLocaleString() + " (" + ((t.count / tot) * 100).toFixed(1) + '%). Click to filter, Shift/Alt+click to exclude"><span class="n">' + (t.value === "" ? "(empty)" : esc(t.value)) + '</span><span class="c">' + t.count.toLocaleString() + '</span><span class="bar" style="width:' + Math.max(2, (t.count / mx) * 100) + '%"></span></div>').join("") : '<div class="tip">No entries</div>';
      h += "</div>";
    });
    h += '<select id="addw"><option value="">+ Add summary widget…</option>' + v.cols.filter((c) => c.kind === "dict").map((c) => '<option value="' + esc(c.name) + '">' + esc(c.derived ? c.label + " (" + c.name + ")" : c.name) + "</option>").join("") + "</select>";
    side.innerHTML = h;
  }
  $("#sum").addEventListener("click", (e) => {
    const rm = e.target.closest("[data-rm]");
    if (rm) { S.widgets.splice(+rm.dataset.rm, 1); saveLayout(); renderSummary(); return; }
    const it = e.target.closest(".it");
    if (it) { const c = S.view.cols[+it.dataset.f]; const cond = quoteField(c.name) + (e.shiftKey || e.altKey ? " neq " : " eq ") + quoteVal(it.dataset.v); addFilterText(cond); }
  });
  $("#sum").addEventListener("change", (e) => { if (e.target.id === "addw" && e.target.value) { S.widgets.push(e.target.value); saveLayout(); renderSummary(); } });
  $("#b-sum").onclick = () => { S.showSum = !S.showSum; store.set("showSum", S.showSum); renderSummary(); schedRender(); };

  /* ---------------------------------------------------------------- popovers: columns, filters, export */
  let popEl = null;
  function closePop() { if (popEl) { popEl.remove(); popEl = null; } }
  function openPop(anchor, html, wire) {
    closePop();
    const p = document.createElement("div"); p.className = "pop"; p.innerHTML = html; document.body.appendChild(p); popEl = p;
    const r = anchor.getBoundingClientRect();
    p.style.top = r.bottom + 4 + "px"; p.style.left = Math.max(8, Math.min(r.left, window.innerWidth - p.offsetWidth - 8)) + "px";
    if (wire) wire(p);
    return p;
  }
  document.addEventListener("mousedown", (e) => { if (popEl && !popEl.contains(e.target) && !e.target.closest("#b-cols,#b-saved,#b-save,#b-export")) closePop(); });
  document.addEventListener("keydown", (e) => { if (e.key === "Escape") { closePop(); closeModal(); } });

  $("#b-cols").onclick = (e) => {
    if (popEl && popEl.dataset.k === "cols") return closePop();
    const build = () => {
      const v = S.view, shown = S.vis.slice(), rest = v.cols.filter((c) => !shown.includes(c));
      return '<h4>Columns <button data-a="reset" style="padding:1px 8px;font-size:12px">Reset</button> <button data-a="all" style="padding:1px 8px;font-size:12px">Show all</button></h4><div class="tip" style="font-size:12px;margin-bottom:4px">Check to show. Drag or use ▲▼ to reorder.</div>' +
        shown.concat(rest).map((c) => '<div class="ci" draggable="true" data-n="' + esc(c.name) + '"><label><input type="checkbox" ' + (S.vis.includes(c) ? "checked" : "") + ' data-n="' + esc(c.name) + '" style="padding:0"> ' + esc(c.derived ? c.label : c.name) + (c.derived ? ' <span class="tg">derived</span>' : "") + '</label><button data-up="' + esc(c.name) + '">▲</button><button data-dn="' + esc(c.name) + '">▼</button></div>').join("");
    };
    const p = openPop(e.currentTarget, build(), (p) => {
      p.dataset.k = "cols"; p.style.maxHeight = "70vh";
      const refresh = () => { const st = p.scrollTop; p.innerHTML = build(); p.scrollTop = st; saveLayout(); renderHead(); updateScrollSize(); renderRows(); };
      const move = (name, d) => { const c = S.view.byName.get(name.toLowerCase()); let i = S.vis.indexOf(c); if (i < 0) return; const j = i + d; if (j < 0 || j >= S.vis.length) return; S.vis.splice(i, 1); S.vis.splice(j, 0, c); refresh(); };
      p.addEventListener("change", (ev) => { const n = ev.target.dataset.n; if (n === undefined) return; const c = S.view.byName.get(n.toLowerCase()); if (ev.target.checked) { if (!S.vis.includes(c)) S.vis.push(c); } else { if (S.vis.length > 1) S.vis = S.vis.filter((x) => x !== c); else ev.target.checked = true; } refresh(); });
      p.addEventListener("click", (ev) => {
        const b = ev.target.closest("button"); if (!b) return;
        if (b.dataset.up) move(b.dataset.up, -1); else if (b.dataset.dn) move(b.dataset.dn, 1);
        else if (b.dataset.a === "reset") { S.vis = defaultCols(S.view); S.widths = {}; refresh(); }
        else if (b.dataset.a === "all") { S.vis = S.view.cols.slice(); refresh(); }
      });
      let from = null;
      p.addEventListener("dragstart", (ev) => { const ci = ev.target.closest(".ci"); if (ci) { from = ci.dataset.n; ev.dataTransfer.setData("text/plain", from); } });
      p.addEventListener("dragover", (ev) => { const ci = ev.target.closest(".ci"); if (ci && from) { ev.preventDefault(); p.querySelectorAll(".over").forEach((x) => x.classList.remove("over")); ci.classList.add("over"); } });
      p.addEventListener("drop", (ev) => {
        const ci = ev.target.closest(".ci"); ev.preventDefault();
        if (ci && from && ci.dataset.n !== from) { const c = S.view.byName.get(from.toLowerCase()), t = S.view.byName.get(ci.dataset.n.toLowerCase()); if (S.vis.includes(c) && S.vis.includes(t)) { S.vis.splice(S.vis.indexOf(c), 1); S.vis.splice(S.vis.indexOf(t), 0, c); refresh(); } }
        from = null;
      });
    });
    void p;
  };

  function savedList() { return store.get("savedFilters", []); }
  function builtIns() {
    const v = S.view, out = [
      { name: "Blocked traffic", expr: "action eq block" },
      { name: "Inbound to common admin ports", expr: "dir eq inbound and dst_port in (22,23,445,3389,5985,5986)" },
      { name: "Outbound web", expr: "dir eq outbound and dst_port in (80,443)" },
      { name: "Traffic from private addresses to public", expr: "src_ip in (10.0.0.0/8,172.16.0.0/12,192.168.0.0/16) and not dst_ip in (10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,224.0.0.0/4,127.0.0.0/8)" },
      { name: "Rules that failed to apply", expr: "EventType contains Failed" },
    ];
    return out.filter((b) => { try { E.parseFilter(b.expr, v); return true; } catch (e) { return false; } });
  }
  $("#b-saved").onclick = (e) => {
    if (popEl && popEl.dataset.k === "saved") return closePop();
    const sv = savedList(), bi = builtIns();
    const row = (f, i, user) => '<div class="sf"><a data-e="' + esc(f.expr) + '" title="' + esc(f.expr) + '">' + esc(f.name) + "<small>" + esc(f.expr) + "</small></a>" + (user ? '<button data-del="' + i + '" title="Delete">✕</button>' : "") + "</div>";
    const html = '<h4>Saved filters</h4>' + (sv.length ? sv.map((f, i) => row(f, i, true)).join("") : '<div class="tip">None yet. Type a filter and use <b>Save filter</b>.</div>') + '<h4 style="margin-top:10px">Examples</h4>' + bi.map((f) => row(f, 0, false)).join("");
    openPop(e.currentTarget, html, (p) => {
      p.dataset.k = "saved"; p.style.minWidth = "360px";
      p.addEventListener("click", (ev) => {
        const d = ev.target.closest("[data-del]");
        if (d) { const l = savedList(); l.splice(+d.dataset.del, 1); store.set("savedFilters", l); closePop(); $("#b-saved").click(); return; }
        const a = ev.target.closest("a[data-e]"); if (a) { fEl.value = a.dataset.e; closePop(); applyFilter(); }
      });
    });
  };
  $("#b-save").onclick = (e) => {
    if (!validate() || !fEl.value.trim()) { toast("Type a valid filter first"); return; }
    openPop(e.currentTarget, '<h4>Save this filter</h4><div class="mono" style="max-width:420px;word-break:break-all;color:var(--mu)">' + esc(fEl.value.trim()) + '</div><div class="row"><input type="text" id="sf-name" placeholder="Name" maxlength="80"><button class="pri" id="sf-ok">Save</button></div>', (p) => {
      const inp = $("#sf-name", p); inp.focus();
      const go = () => { const name = inp.value.trim(); if (!name) { inp.focus(); return; } const l = savedList().filter((f) => f.name !== name); l.push({ name, expr: fEl.value.trim() }); store.set("savedFilters", l); closePop(); toast("Filter saved"); };
      $("#sf-ok", p).onclick = go; inp.onkeydown = (ev) => { if (ev.key === "Enter") go(); };
    });
  };

  $("#b-export").onclick = (e) => {
    if (popEl && popEl.dataset.k === "exp") return closePop();
    const n = S.filtered.length;
    openPop(e.currentTarget, '<h4>Export ' + n.toLocaleString() + ' filtered rows to CSV</h4><label style="display:block"><input type="radio" name="xc" value="vis" checked style="padding:0"> Visible columns, in this order</label><label style="display:block"><input type="radio" name="xc" value="raw" style="padding:0"> All original columns</label><label style="display:block;margin-top:6px"><input type="checkbox" id="x-prot" checked style="padding:0"> Prefix <code>= + - @</code> values with an apostrophe (spreadsheet safety)</label><div class="tip" style="font-size:12px;margin:6px 0">Times are written as UTC ISO 8601.</div><div class="row"><button class="pri" id="x-go">Download CSV</button></div>', (p) => {
      p.dataset.k = "exp";
      $("#x-go", p).onclick = () => {
        const mode = p.querySelector("input[name=xc]:checked").value, prot = $("#x-prot", p).checked;
        const cols = mode === "vis" ? S.vis : S.view.cols.filter((c) => !c.derived);
        const chunks = E.exportCsv(S.view, S.filtered, cols, { protect: prot });
        const blob = new Blob(chunks, { type: "text/csv" });
        const a = document.createElement("a"); a.href = URL.createObjectURL(blob);
        a.download = "falcon-firewall-" + new Date().toISOString().slice(0, 19).replace(/[:T]/g, "") + ".csv"; document.body.appendChild(a); a.click(); a.remove();
        setTimeout(() => URL.revokeObjectURL(a.href), 4000);
        closePop(); toast("Exported " + n.toLocaleString() + " rows");
      };
    });
  };

  /* ---------------------------------------------------------------- field mapping modal */
  function closeModal() { const m = $("#modal"); if (m) m.remove(); }
  $("#btn-map").onclick = () => {
    if (!S.view) return;
    closeModal();
    const st = JSON.parse(JSON.stringify(S.view.settings)), hs = S.ds.headers;
    const opt = (cur) => '<option value="">(none)</option>' + hs.map((h) => '<option value="' + esc(h) + '"' + (cur === h ? " selected" : "") + ">" + esc(h) + "</option>").join("");
    let g = "";
    for (const r of Object.keys(E.ROLE_LABELS)) g += "<label for=\"m-" + r + '">' + esc(E.ROLE_LABELS[r]) + '</label><select id="m-' + r + '" data-role="' + r + '">' + opt(st.roles[r]) + "</select>";
    const m = document.createElement("div"); m.id = "modal";
    m.innerHTML = '<div class="box" role="dialog" aria-label="Field mapping"><h2>Field mapping</h2><div class="tip">Tell the viewer which column is which. It guesses from the header names; change anything it got wrong. Saved for files with these same columns.</div><div class="g">' + g +
      '<label for="m-srcdst">Source / destination</label><select id="m-srcdst"><option value="auto">Automatic</option><option value="direction">From connection direction (inbound: remote is source)</option><option value="local">Local is always the source</option><option value="remote">Remote is always the source</option><option value="explicit">Use explicit source/destination columns</option></select>' +
      '<label for="m-naive">Times without a zone are</label><select id="m-naive"><option value="utc">UTC</option><option value="local">Local time of this computer</option></select>' +
      '<label for="m-mon">Monitor flag means</label><select id="m-mon"><option value="flag">true = monitor-only (default)</option><option value="inverted">false = monitor-only</option><option value="ignore">ignore the flag (everything is enforced)</option></select>' +
      '<label for="m-monv">Values that mean "true"</label><input id="m-monv" type="text">' +
      '<label for="m-inf" title="Optional, unverified heuristic">Allow rows count as would-block when rule name or description matches (regex)</label><input id="m-inf" type="text" placeholder="e.g. block|deny (leave empty to turn off)">' +
      '<label for="m-la">Action labels (raw=label)</label><input id="m-la" type="text"><label for="m-ld">Direction labels</label><input id="m-ld" type="text"><label for="m-lp">Protocol labels</label><input id="m-lp" type="text"><label for="m-lf">Network profile labels</label><input id="m-lf" type="text"></div>' +
      '<div class="tip">Labels: comma-separated <code>raw=label</code>. Action labels may use allow or block/deny. Direction labels use inbound or outbound.</div><div class="btns"><button id="m-reset" type="button">Reset to auto-detect</button><button id="m-cancel" type="button">Cancel</button><button id="m-ok" class="pri" type="button">Apply</button></div></div>';
    document.body.appendChild(m);
    $("#m-srcdst").value = st.srcdst; $("#m-naive").value = st.naiveTz;
    $("#m-mon").value = st.monitor || E.DEFAULT_MONITOR.monitor; $("#m-monv").value = st.monitorValues == null ? E.DEFAULT_MONITOR.monitorValues : st.monitorValues; $("#m-inf").value = st.inferBlock || "";
    $("#m-la").value = st.labels.action; $("#m-ld").value = st.labels.direction; $("#m-lp").value = st.labels.protocol; $("#m-lf").value = st.labels.profile;
    m.addEventListener("mousedown", (e) => { if (e.target === m) closeModal(); });
    $("#m-cancel").onclick = closeModal;
    $("#m-reset").onclick = () => { store.del("map." + S.sig); store.del("layout." + S.sig); closeModal(); rebuildView(E.defaultSettings(S.ds.headers), false); renderAll(); statusLine(); renderPolicyBar(); };
    $("#m-ok").onclick = () => {
      const ns = { roles: {}, monitor: $("#m-mon").value, monitorValues: $("#m-monv").value, inferBlock: $("#m-inf").value.trim(), srcdst: $("#m-srcdst").value, naiveTz: $("#m-naive").value, labels: { action: $("#m-la").value, direction: $("#m-ld").value, protocol: $("#m-lp").value, profile: $("#m-lf").value } };
      for (const r of Object.keys(E.ROLE_LABELS)) ns.roles[r] = $("#m-" + r).value;
      store.set("map." + S.sig, ns); closeModal(); rebuildView(ns, false); renderAll(); statusLine(); renderPolicyBar(); toast("Mapping applied");
    };
  };

  /* test and automation hook: load from a File list programmatically */
  window.__csfwLoad = loadFiles;
})();
