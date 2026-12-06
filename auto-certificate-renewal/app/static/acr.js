/* Auto-Certificate-Renewal GUI behavior. Local file, no external libraries. Every page works without it (forms post normally). */
(function () {
  "use strict";
  var $ = function (s, r) { return (r || document).querySelector(s); };
  var $$ = function (s, r) { return Array.prototype.slice.call((r || document).querySelectorAll(s)); };
  document.documentElement.classList.add("js");

  // theme
  var tb = $("#acr-theme");
  if (tb) tb.addEventListener("click", function () {
    var r = document.documentElement, n = r.getAttribute("data-theme") === "dark" ? "light" : "dark";
    r.setAttribute("data-theme", n); try { localStorage.setItem("acr-theme", n); } catch (e) {}
  });
  // mobile menu
  var mb = $("#acr-menu"), side = $("#side");
  if (mb && side) {
    mb.addEventListener("click", function () { var o = side.classList.toggle("open"); mb.setAttribute("aria-expanded", o); if (o) { var a = $("a", side); a && a.focus(); } });
    document.addEventListener("keydown", function (e) { if (e.key === "Escape" && side.classList.contains("open")) { side.classList.remove("open"); mb.setAttribute("aria-expanded", "false"); mb.focus(); } });
  }
  // copy link to the current filtered view
  $$("[data-copy]").forEach(function (b) {
    b.addEventListener("click", function () {
      var done = function () { b.textContent = "Link copied"; };
      if (navigator.clipboard) navigator.clipboard.writeText(location.href).then(done, function () { prompt("Copy this link:", location.href); });
      else prompt("Copy this link:", location.href);
    });
  });
  // copy a single value (truncated cells)
  document.addEventListener("click", function (e) {
    var b = e.target.closest && e.target.closest("[data-copy-text]");
    if (!b) return;
    var t = b.getAttribute("data-copy-text"), ok = function () { b.classList.add("ok"); b.title = "Copied"; setTimeout(function () { b.classList.remove("ok"); b.title = "Copy"; }, 1500); };
    if (navigator.clipboard) navigator.clipboard.writeText(t).then(ok, function () { prompt("Copy:", t); }); else prompt("Copy:", t);
  });
  // buttons that POST their form and show a JSON {ok, message} answer next to it (device connection tests, token)
  $$("[data-post-json]").forEach(function (b) {
    b.addEventListener("click", function () {
      var f = b.closest("form"), box = $(".test-result", f); box.hidden = false; box.className = "test-result"; box.textContent = "Working… this can take up to 30 seconds.";
      b.disabled = true;
      fetch(b.getAttribute("data-post-json"), { method: "POST", body: new FormData(f), credentials: "same-origin" }).then(function (r) { return r.json(); }).then(function (j) {
        box.className = "test-result " + (j.ok ? "ok" : "err"); box.textContent = (j.ok ? "✓ " : "✕ ") + j.message;
        if (!j.ok && j.guide) { var g = $("details.guide"); if (g) { var a = document.createElement("a"); a.href = "#connection"; a.textContent = " Open the setup guide"; a.addEventListener("click", function () { g.open = true; }); box.appendChild(a); } }
        if (j.ok && b.hasAttribute("data-reload") && j.stored) setTimeout(function () { location.reload(); }, 1500);
        $$('input[type="password"]', f).forEach(function (p) { p.value = ""; });
      }).catch(function () { box.className = "test-result err"; box.textContent = "This could not run. Check that you are still signed in."; })
        .finally(function () { b.disabled = false; });
    });
  });
  // certificate wizard: public CAs cannot issue for internal names (single-label, .local/.corp/..., private IPs)
  var cnIn = $("input[name=common_name]");
  if (cnIn && $('input[name=issuer][data-public]')) {
    var TLDS = ["local","lan","corp","internal","intranet","private","home","localdomain","localhost","test","example","invalid","arpa","domain","ad","priv"];
    var internal = function (n) {
      n = (n || "").trim().toLowerCase().replace(/\.$/, "").replace(/^\*\./, ""); if (!n) return "";
      var m = n.match(/^(\d+)\.(\d+)\.(\d+)\.(\d+)$/);
      if (m) { var a = +m[1], b = +m[2]; return (a === 10 || a === 127 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) || (a === 169 && b === 254)) ? n + " is a private IP address" : ""; }
      if (/^[0-9a-f:]+$/.test(n) && n.indexOf(":") >= 0) return /^(fc|fd|fe80|::1)/.test(n) ? n + " is a private IP address" : "";
      if (n.indexOf(".") < 0) return n + " is a single-label name (no domain)";
      var tld = n.split(".").pop(); return (TLDS.indexOf(tld) >= 0 || /\.home\.arpa$/.test(n)) ? n + " ends in ." + tld + ", which is not a public domain" : "";
    };
    var check = function () {
      var sans = $("input[name=sans]"), names = [cnIn.value].concat(sans ? sans.value.split(/[\s,]+/) : []), why = "";
      names.forEach(function (n) { if (!why) why = internal(n); });
      $$('input[name=issuer][data-public="1"]').forEach(function (r) {
        var card = r.closest(".icard"), w = $(".why", card);
        r.disabled = !!why || card.classList.contains("off"); card.classList.toggle("blocked", !!why);
        if (w) { w.hidden = !why; w.textContent = why ? "Cannot use: " + why + ". Public CAs only issue for public names." : ""; }
        if (why && r.checked) r.checked = false;
      });
    };
    cnIn.addEventListener("input", check); var sn = $("input[name=sans]"); if (sn) sn.addEventListener("input", check); check();
  }
  // long-running forms: disable the button and say what is happening
  $$("form[data-busy]").forEach(function (f) { f.addEventListener("submit", function () { var b = $("button", f); if (b) { b.disabled = true; b.textContent = f.getAttribute("data-busy"); } }); });
  $$("[data-print]").forEach(function (b) { b.addEventListener("click", function () { window.print(); }); });
  // filter bar: auto-apply selects; custom days wins over the preset
  $$(".filterbar").forEach(function (f) {
    $$("select", f).forEach(function (s) { s.addEventListener("change", function () { f.requestSubmit ? f.requestSubmit() : f.submit(); }); });
    f.addEventListener("submit", function () {
      var c = $("[data-within]", f), w = $(".within", f);
      if (c && c.value) { w.disabled = true; } else if (c) { c.disabled = true; }
      $$("select,input", f).forEach(function (el) { if (!el.value && el.name !== "within") el.disabled = true; });
    });
  });
  // type-to-filter card lists
  $$("[data-cardfilter]").forEach(function (inp) {
    var box = document.getElementById(inp.getAttribute("data-cardfilter"));
    inp.addEventListener("input", function () {
      var q = inp.value.trim().toLowerCase();
      $$("[data-search]", box).forEach(function (c) { c.style.display = !q || c.getAttribute("data-search").indexOf(q) >= 0 ? "" : "none"; });
      $$(".vgroup", box).forEach(function (g) { g.style.display = $$("[data-search]", g).some(function (c) { return c.style.display !== "none"; }) ? "" : "none"; });
    });
  });

  // ---------------- wizard engine ----------------
  $$("[data-wizard]").forEach(function (form) {
    var steps = $$(".step", form), marks = $$(".wiz-steps li", form), cur = 0, err = $(".wiz-err", form);
    function show(i) {
      cur = Math.max(0, Math.min(steps.length - 1, i));
      steps.forEach(function (s, k) { s.classList.toggle("on", k === cur); });
      marks.forEach(function (m, k) { m.classList.toggle("on", k === cur); m.classList.toggle("done", k < cur); if (k === cur) m.setAttribute("aria-current", "step"); else m.removeAttribute("aria-current"); });
      form.classList.toggle("first", cur === 0); form.classList.toggle("last", cur === steps.length - 1);
      err.textContent = "";
      form.dispatchEvent(new CustomEvent("step", { detail: cur + 1 }));
      var lg = $("legend", steps[cur]); if (lg) { lg.setAttribute("tabindex", "-1"); lg.focus({ preventScroll: false }); }
      if (history.replaceState) history.replaceState(null, "", "#step-" + (cur + 1));
    }
    function valid() {
      var bad = null;
      $$("input,select,textarea", steps[cur]).forEach(function (el) {
        if (bad || el.disabled || el.closest(".hide") || el.offsetParent === null && el.type !== "radio") return;
        if (el.type === "radio") { if (el.required && !$$('input[name="' + el.name + '"]', form).some(function (r) { return r.checked; })) bad = el; return; }
        if (!el.checkValidity()) bad = el;
      });
      var custom = form.dispatchEvent(new CustomEvent("validate", { detail: cur + 1, cancelable: true }));
      if (bad) { err.textContent = bad.type === "radio" ? "Please pick one to continue." : "Please fill in: " + ((bad.closest("label") || {}).firstChild || {}).textContent; try { bad.focus(); } catch (e) {} return false; }
      return custom;
    }
    $("[data-next]", form).addEventListener("click", function () { if (valid()) show(cur + 1); });
    $("[data-back]", form).addEventListener("click", function () { show(cur - 1); });
    form.addEventListener("submit", function (e) { if (cur !== steps.length - 1) { e.preventDefault(); if (valid()) show(cur + 1); } });
    form.addEventListener("keydown", function (e) { if (e.key === "Enter" && e.target.tagName === "INPUT" && cur !== steps.length - 1) { e.preventDefault(); if (valid()) show(cur + 1); } });
    form._show = show;
    var m = /#step-(\d+)/.exec(location.hash);
    setTimeout(function () { show(m ? parseInt(m[1], 10) - 1 : 0); window.scrollTo(0, 0); }, 0);
  });

  function review(form, rows) {
    var dl = $("[data-review]", form); if (!dl) return;
    dl.innerHTML = "";
    rows.forEach(function (r) { var dt = document.createElement("dt"), dd = document.createElement("dd"); dt.textContent = r[0]; dd.textContent = r[1] || "-"; dl.appendChild(dt); dl.appendChild(dd); });
  }
  function val(form, name) { var el = form.querySelector('[name="' + name + '"]'); return el ? el.value.trim() : ""; }
  function checked(form, name) { return $$('input[name="' + name + '"]:checked', form); }

  // ---------------- add-device wizard ----------------
  var dev = $("#dev-wiz");
  if (dev) {
    var apply = function () {
      var k = checked(dev, "kind")[0]; if (!k) return;
      var creds = (k.getAttribute("data-creds") || "").split(",").filter(Boolean), binds = (k.getAttribute("data-bindings") || "").split(",").filter(Boolean);
      $$(".cred", dev).forEach(function (c) { c.classList.toggle("hide", creds.indexOf(c.getAttribute("data-cred")) < 0); });
      $$(".bcard[data-binding]", dev).forEach(function (c) { var on = binds.indexOf(c.getAttribute("data-binding")) >= 0; c.classList.toggle("hide", !on); if (!on) $("input", c).checked = false; });
      var hl = $("[data-helplink]", dev); if (hl) hl.href = k.getAttribute("data-help");
      connMethods(k.value);
      var hint = $("[data-hintline]", dev); if (hint) hint.textContent = k.getAttribute("data-hint") ? "Example: " + k.getAttribute("data-hint") : "Only if the setup guide tells you to. Leave {} otherwise.";
    };
    // connection methods (step 3): group the login fields into API / SSH / WinRM boxes with Required / Optional badges
    var cmap = {}; try { cmap = JSON.parse(($("#conn-map") || {}).textContent || "{}"); } catch (e) {}
    var connMethods = function (kind) {
      var host = $(".conn-methods", dev), pool = $(".cred-pool", dev), cm = cmap[kind]; if (!host || !pool) return;
      $$(".cred", host).forEach(function (c) { pool.appendChild(c); });
      host.innerHTML = "";
      $$(".wiz-guide", dev).forEach(function (g) { g.hidden = !cm || g.getAttribute("data-guide") !== cm.guide; });
      if (!cm) return;
      var badge = { "required": "bad", "optional": "", "one of": "warn" };
      cm.methods.forEach(function (m) {
        var box = document.createElement("div"); box.className = "method-box"; box.setAttribute("data-method", m.id);
        var h = document.createElement("div"); h.className = "method-h";
        var t = document.createElement("h3"); t.textContent = m.title; var p = document.createElement("span");
        p.className = "pill " + (badge[m.status] || ""); p.textContent = m.status.charAt(0).toUpperCase() + m.status.slice(1);
        h.appendChild(t); h.appendChild(p); box.appendChild(h);
        var u = document.createElement("p"); u.className = "small"; u.textContent = m.use + (m.port ? " (port " + m.port + ")" : ""); box.appendChild(u);
        var grid = document.createElement("div"); grid.className = "creds"; var moved = 0;
        m.creds.forEach(function (key) { var c = $('.cred[data-cred="' + key + '"]', pool); if (c) { grid.appendChild(c); moved++; } });
        if (moved) box.appendChild(grid); else { var s = document.createElement("p"); s.className = "muted small"; s.textContent = "Uses the same login as above."; box.appendChild(s); }
        host.appendChild(box);
      });
      var tk = $(".wiz-token", dev), nt = $(".wiz-notoken", dev);
      if (tk) {
        tk.hidden = !cm.token;
        if (cm.token) {
          $("[data-tok-how]", tk).textContent = cm.token.how;
          var tt = $("[data-tok-tested]", tk); tt.textContent = cm.token.tested; tt.className = "pill " + (cm.token.tested.indexOf("lab") === 0 ? "ok" : "warn");
          var w = $("[data-tok-warn]", tk); w.hidden = false; w.classList.toggle("hide", !cm.token.warning); $("span", w).textContent = cm.token.warning || "";
          var au = $(".tok-apiuser", tk); au.hidden = false; au.classList.toggle("hide", kind !== "fortigate"); var kp = $(".tok-keep", tk); kp.classList.toggle("hide", !cm.token.stores);
          $("[data-token] span", tk).textContent = cm.token.stores ? "Retrieve API token" : "Test login (token)";
          $("[data-tok-hint]", tk).textContent = kind === "fortigate" ? "Type an SSH admin username and password in the SSH box above, then click the button." : "Type the username and password above, then click the button. ACR asks the device for a token once.";
        }
      }
      if (nt) { nt.hidden = !!cm.token || !cm.no_token; $("span", nt).textContent = " " + (cm.no_token || "") + " The setup guide above shows how to create the account by hand."; }
    };
    var tokBtn = $("[data-token]", dev);
    if (tokBtn) tokBtn.addEventListener("click", function () {
      var box = $(".tok-result", dev), fd = new FormData(dev);
      box.hidden = false; box.className = "test-result tok-result"; box.textContent = "Asking the device for a token…";
      tokBtn.disabled = true;
      fetch(tokBtn.getAttribute("data-token"), { method: "POST", body: fd, credentials: "same-origin" }).then(function (r) { return r.json(); }).then(function (j) {
        box.className = "test-result tok-result " + (j.ok ? "ok" : "err"); box.textContent = (j.ok ? "✓ " : "✕ ") + j.message;
        if (j.ok && j.handle) {
          $('input[name="token_handle"]', dev).value = j.handle;
          var ak = $('input[name="api_key"]', dev); if (ak) { ak.value = ""; ak.placeholder = "Retrieved: it will be saved with the device"; }
          if (!$('input[name="keep_password"]', dev).checked) { $$('input[name="password"], input[name="cred_ssh_password"]', dev).forEach(function (p) { p.value = ""; p.placeholder = "Not kept (the token is used instead)"; }); }
        }
      }).catch(function () { box.className = "test-result tok-result err"; box.textContent = "Could not ask for a token. Check that you are still signed in."; })
        .finally(function () { tokBtn.disabled = false; });
    });
    dev.addEventListener("change", function (e) { if (e.target.name === "kind") apply(); });
    apply();
    dev.addEventListener("step", function (e) {
      if (e.detail === 6) {
        var k = checked(dev, "kind")[0], b = checked(dev, "binding_type")[0];
        review(dev, [["Manufacturer / type", k ? k.getAttribute("data-label") : ""], ["Name", val(dev, "name")], ["Address", val(dev, "host") + (val(dev, "port") ? ":" + val(dev, "port") : "")],
          ["Customer", val(dev, "customer") || "Default"], ["Device type", val(dev, "device_type") || (k ? k.getAttribute("data-type") + " (automatic)" : "")],
          ["Login", $$(".cred:not(.hide) input, .cred:not(.hide) textarea", dev).filter(function (i) { return i.value; }).map(function (i) { return (i.closest("label").firstChild.textContent || "").trim(); }).join(", ") || "none given"],
          ["Certificate goes to", b && b.value ? b.closest("label").querySelector("b").textContent + (val(dev, "binding_name") ? " (" + val(dev, "binding_name") + ")" : "") : "Decide later"]]);
      }
    });
    var tbtn = $("[data-test]", dev);
    if (tbtn) tbtn.addEventListener("click", function () {
      var box = $(".test-result", tbtn.closest("fieldset")), fd = new FormData(dev);
      box.hidden = false; box.className = "test-result"; box.textContent = "Testing… this can take up to 30 seconds.";
      tbtn.disabled = true;
      fetch(tbtn.getAttribute("data-test"), { method: "POST", body: fd, credentials: "same-origin" }).then(function (r) { return r.json(); }).then(function (j) {
        box.className = "test-result " + (j.ok ? "ok" : "err"); box.textContent = (j.ok ? "✓ " : "✕ ") + j.message;
        if (j.detail) { var s = document.createElement("span"); s.className = "mono"; s.textContent = j.detail; box.appendChild(s); }
      }).catch(function () { box.className = "test-result err"; box.textContent = "The test could not run. Check that you are still signed in."; })
        .then(function () { tbtn.disabled = false; });
    });
  }

  // ---------------- certificate wizard ----------------
  var cw = $("#cert-wiz");
  if (cw) {
    var data = JSON.parse(($("#level-data") || {}).textContent || "{}");
    var levelState = function () {
      var devs = checked(cw, "devices"), iss = checked(cw, "issuer")[0], acme = iss && data.acme.indexOf(parseInt(iss.value, 10)) >= 0;
      var refused = {};
      $$(".lcard", cw).forEach(function (card) {
        var lid = card.getAttribute("data-level"), why = [], warn = [];
        if (acme && data.acme_levels.indexOf(lid) < 0) why.push(data.acme_reason);
        devs.forEach(function (d) {
          var s = (data.support[d.value] || {})[lid]; if (!s) return;
          if (s[0] === "no") why.push(d.getAttribute("data-name") + ": " + s[1]);
          else if (s[0] === "warn" || s[0] === "unknown") warn.push(d.getAttribute("data-name") + ": " + s[1]);
        });
        var inp = $("input", card), w = $(".why", card);
        refused[lid] = why.length > 0;
        card.classList.toggle("off", why.length > 0); inp.disabled = why.length > 0;
        w.className = "why small" + (why.length ? "" : " warn"); w.textContent = why.length ? "Not available: " + why.join(" · ") : (warn.length ? "Check first: " + warn.join(" · ") : "");
        card.title = why.join("\n");
        if (inp.disabled && inp.checked) inp.checked = false;
      });
      // recommended = first preset nobody refuses
      var rec = data.recommend.filter(function (l) { return !refused[l]; })[0];
      var badge = $("[data-rec]", cw);
      if (badge && rec) { var host = $('.lcard[data-level="' + rec + '"] .lc-h', cw); if (host) host.appendChild(badge); }
      if (!checked(cw, "level").length && rec) { var r = $('.lcard[data-level="' + rec + '"] input', cw); if (r) r.checked = true; }
      var ex = $(".exc", cw), lv = checked(cw, "level")[0];
      if (ex) { ex.hidden = !(lv && lv.value === "rsa2048"); $("input", ex).required = !ex.hidden; if (!ex.hidden) ex.closest("details").open = true; }
    };
    cw.addEventListener("change", levelState); levelState();
    cw.addEventListener("step", function (e) {
      if (e.detail === 4) levelState();
      if (e.detail === 6) {
        var devs = checked(cw, "devices").map(function (d) { return d.getAttribute("data-name"); }), iss = checked(cw, "issuer")[0], lv = checked(cw, "level")[0], sch = checked(cw, "schedule")[0];
        var auto = $('input[name="auto_install"]', cw);
        review(cw, [["Devices", devs.join(", ") || "none yet (add later)"], ["Main address", val(cw, "common_name") || "(unchanged)"], ["Other names", val(cw, "sans")],
          ["Customer", val(cw, "customer") || "Default"], ["Issuer", iss ? iss.closest("label").querySelector("b").textContent : "(unchanged)"],
          ["Strength", lv ? data.labels[lv.value] : ""], ["Renews", sch && sch.value === "days" ? val(cw, "renew_days") + " days before it runs out" : "Automatic"],
          ["Install", auto && auto.checked ? "Automatically" : "Safe mode: practice runs only (you install with one click)"]]);
      }
    });
    cw.addEventListener("validate", function (e) {
      if (e.detail === 4 && !checked(cw, "level").length) { e.preventDefault(); $(".wiz-err", cw).textContent = "Pick a strength level."; }
    });
  }

  // ---------------- smart tables ----------------
  // <table class="smart" data-table="id">; <th data-col="key" data-opt [data-off] [data-prio="n"] [data-export="k1,k2"]>.
  // Optional columns can be switched off in the Columns menu (remembered per table). Whatever does not fit the width is
  // hidden automatically, lowest priority first, and shown in the row's Details drawer, so nothing needs a side scroll.
  function smart(tbl) {
    var id = tbl.getAttribute("data-table"), key = "acr-cols-" + id;
    var ths = $$("thead th", tbl), wrap = tbl.parentElement;
    if (!ths.length) return;
    var saved = null;
    try { saved = JSON.parse(localStorage.getItem(key) || "null"); } catch (e) {}
    ths.forEach(function (th, i) { th.dataset.idx = i; });
    var labels = ths.map(function (th) { return (th.getAttribute("aria-label") || th.textContent || "").trim(); });
    // cards on narrow screens: label every cell
    $$("tbody tr", tbl).forEach(function (tr) { $$(":scope > td", tr).forEach(function (td, i) { if (labels[i]) td.setAttribute("data-label", labels[i]); }); });
    // details column
    var more = document.createElement("th"); more.className = "c-more"; more.setAttribute("aria-label", "Details"); $("thead tr", tbl).appendChild(more);
    $$("tbody tr", tbl).forEach(function (tr) {
      var tds = $$(":scope > td", tr);
      if (tds.length === 1 && tds[0].colSpan > 1) { tds[0].colSpan += 1; return; }  // "nothing here" row
      var td = document.createElement("td"); td.className = "c-more";
      var b = document.createElement("button"); b.type = "button"; b.className = "more-btn"; b.textContent = "Details"; b.setAttribute("aria-expanded", "false");
      td.appendChild(b); tr.appendChild(td);
      b.addEventListener("click", function () { toggle(tr, b); });
    });
    var opt = ths.filter(function (th) { return th.hasAttribute("data-opt"); });
    function userOff(th) { var k = th.getAttribute("data-col"); return saved ? saved.indexOf(k) >= 0 : th.hasAttribute("data-off"); }
    function setCol(i, hide) {
      ths[i].classList.toggle("c-hide", hide);
      $$("tbody tr:not(.drawer)", tbl).forEach(function (tr) { var c = tr.children[i]; if (c && c.colSpan === 1) c.classList.toggle("c-hide", hide); });
    }
    function fit() {
      ths.forEach(function (th, i) { if (!th.classList.contains("c-more")) setCol(i, th.hasAttribute("data-opt") && userOff(th)); });
      if (window.matchMedia("(max-width: 820px)").matches) return refresh();
      var auto = opt.filter(function (th) { return !userOff(th); })
        .sort(function (a, b) { return (+b.getAttribute("data-prio") || 1) - (+a.getAttribute("data-prio") || 1) || (+b.dataset.idx) - (+a.dataset.idx); });
      var n = 0;
      while (wrap.scrollWidth > wrap.clientWidth && n < auto.length) { setCol(+auto[n].dataset.idx, true); n++; }
      refresh();
    }
    function hiddenCount(tr) { return $$(":scope > td.c-hide", tr).length + $$(":scope template.more", tr).length; }
    function refresh() {
      $$("tbody tr:not(.drawer)", tbl).forEach(function (tr) {
        var b = $(".more-btn", tr); if (!b) return;
        var n = hiddenCount(tr);
        b.parentElement.style.visibility = n ? "" : "hidden";
        b.textContent = (b.getAttribute("aria-expanded") === "true" ? "Hide" : "Details") + (n ? " (" + n + ")" : "");
        var d = tr.nextElementSibling;
        if (d && d.classList.contains("drawer")) { d.remove(); if (n) open(tr); else b.setAttribute("aria-expanded", "false"); }
      });
      updateExport();
    }
    function open(tr) {
      var d = document.createElement("tr"); d.className = "drawer";
      var td = document.createElement("td"); td.colSpan = ths.length + 1;
      var dl = document.createElement("dl");
      $$(":scope > td.c-hide", tr).forEach(function (c) {
        var i = Array.prototype.indexOf.call(tr.children, c), div = document.createElement("div");
        var dt = document.createElement("dt"); dt.textContent = labels[i] || "";
        var dd = document.createElement("dd"); dd.innerHTML = c.innerHTML;
        div.appendChild(dt); div.appendChild(dd); dl.appendChild(div);
      });
      $$(":scope template.more", tr).forEach(function (t) { var div = document.createElement("div"); div.appendChild(t.content.cloneNode(true)); dl.appendChild(div); });
      td.appendChild(dl); d.appendChild(td); tr.parentNode.insertBefore(d, tr.nextSibling);
    }
    function toggle(tr, b) {
      var d = tr.nextElementSibling, on = !(d && d.classList.contains("drawer"));
      if (!on) d.remove(); else open(tr);
      b.setAttribute("aria-expanded", on ? "true" : "false"); refresh();
    }
    // column chooser
    var tools = wrap.previousElementSibling && wrap.previousElementSibling.classList.contains("tbl-tools") ? wrap.previousElementSibling : null;
    if (!tools) { tools = document.createElement("div"); tools.className = "tbl-tools"; wrap.parentNode.insertBefore(tools, wrap); }
    if (opt.length) {
      var dp = document.createElement("details"); dp.className = "colpick";
      dp.innerHTML = '<summary class="btn secondary sm"><svg class="ic" aria-hidden="true"><use href="#i-columns"/></svg>Columns</summary><div class="menu" role="group" aria-label="Choose columns"><div class="muted">Hidden columns stay in each row\u2019s Details. Your choice is remembered on this computer.</div></div>';
      var menu = $(".menu", dp);
      opt.forEach(function (th) {
        var l = document.createElement("label"), cb = document.createElement("input"); cb.type = "checkbox"; cb.checked = !userOff(th);
        cb.addEventListener("change", function () {
          var off = opt.filter(function (t) { return userOff(t); }).map(function (t) { return t.getAttribute("data-col"); });
          var k = th.getAttribute("data-col"); off = off.filter(function (x) { return x !== k; }); if (!cb.checked) off.push(k);
          saved = off; try { localStorage.setItem(key, JSON.stringify(off)); } catch (e) {}
          fit();
        });
        l.appendChild(cb); l.appendChild(document.createTextNode(" " + labels[+th.dataset.idx])); menu.appendChild(l);
      });
      var row = document.createElement("div"); row.className = "row";
      var reset = document.createElement("button"); reset.type = "button"; reset.className = "more-btn"; reset.textContent = "Reset";
      reset.addEventListener("click", function () { saved = null; try { localStorage.removeItem(key); } catch (e) {} $$("input", menu).forEach(function (cb, j) { cb.checked = !opt[j].hasAttribute("data-off"); }); fit(); });
      row.appendChild(reset); menu.appendChild(row);
      tools.insertBefore(dp, tools.firstChild);
      document.addEventListener("click", function (e) { if (!dp.contains(e.target)) dp.removeAttribute("open"); });
    }
    // downloads follow the column choice (columns switched off in the menu are left out; auto-hidden ones stay in)
    function updateExport() {
      var links = $$('a[data-export="' + id + '"]'); if (!links.length) return;
      var cols = [];
      ths.forEach(function (th) { var ex = th.getAttribute("data-export"); if (ex && !(th.hasAttribute("data-opt") && userOff(th))) cols = cols.concat(ex.split(",")); });
      links.forEach(function (a) {
        var u = new URL(a.getAttribute("href"), location.href); u.searchParams.delete("cols");
        if (saved && cols.length) u.searchParams.set("cols", cols.join(","));
        a.setAttribute("href", u.pathname + u.search);
      });
    }
    var t; window.addEventListener("resize", function () { clearTimeout(t); t = setTimeout(fit, 120); });
    fit();
    window.addEventListener("load", fit);  // web fonts / images can change widths after first layout
    if (document.fonts && document.fonts.ready) document.fonts.ready.then(fit);
  }
  $$("table.smart").forEach(smart);
})();
