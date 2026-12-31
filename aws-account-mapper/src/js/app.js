// Main UI controller for AWS Account Mapper (dual-mode: Local Launcher + Standalone Offline Viewer)
(function (root) {
  const GOV_REGIONS = ["us-gov-west-1", "us-gov-east-1"];
  const COM_REGIONS = ["us-east-1", "us-east-2", "us-west-2", "us-west-1", "eu-west-1", "ap-southeast-1"];

  const state = {
    serverMode: false,
    sessionToken: null,
    bundles: [],
    model: null,
    layout: null,
    activeTab: "diagram",
    diagramViewMode: "high-level",
    selectedVpcId: "",
    filterAccount: "",
    filterRegion: "",
    filterRole: "",
    showNotes: true,
    expandedEpSubnets: new Set(),
    globalSearch: "",
    navHistory: [],
    activeTableSubtab: "vpcs",
    collapsedAccounts: new Set(),
    collapsedVpcs: new Set(),
    attachedCollapsed: null, // null = automatic (collapsed when more than 8 referenced accounts)
    diagramFilter: "",
    zoom: 1,
    panX: 0,
    panY: 0,
    svgRef: null,
    viewportRef: null,
    pollTimer: null,
  };

  function $(id) { return document.getElementById(id); }
  let renderAccountNamesList = () => {};

  function clearEl(el) {
    while (el && el.firstChild) el.removeChild(el.firstChild);
  }

  function setAlert(el, kind, text) {
    if (!el) return;
    clearEl(el);
    if (!text) return;
    const div = document.createElement("div");
    div.className = "alert " + kind;
    div.textContent = text;
    el.appendChild(div);
  }

  // Client-side AWS Access Portal credential block parser (never echoes key values!)
  function parsePortalCredentials(rawText) {
    const out = {
      accessKeyId: "",
      secretAccessKey: "",
      sessionToken: "",
      profileHint: "",
      format: "unknown",
      warnings: [],
    };
    if (!rawText || !rawText.trim()) return out;
    const lines = rawText.replace(/\r\n/g, "\n").replace(/\r/g, "\n").split("\n");
    const plain = [];
    const stripQuotes = (v) => {
      let s = v.trim();
      if ((s.startsWith('"') && s.endsWith('"')) || (s.startsWith("'") && s.endsWith("'"))) {
        if (s.length >= 2) s = s.slice(1, -1);
      }
      return s.trim();
    };
    for (const rawLine of lines) {
      const line = rawLine.trim();
      if (!line || line.startsWith("#")) continue;
      let m;
      if ((m = line.match(/^\[([^\]]+)\]$/))) {
        out.profileHint = m[1].trim();
        if (out.format === "unknown") out.format = "ini";
        continue;
      }
      if ((m = line.match(/^(?:export\s+)?(AWS_ACCESS_KEY_ID|AWS_SECRET_ACCESS_KEY|AWS_SESSION_TOKEN)\s*=\s*(.+)$/i))) {
        if (out.format === "unknown") out.format = "bash";
        const k = m[1].toUpperCase(), v = stripQuotes(m[2]);
        if (k === "AWS_ACCESS_KEY_ID") out.accessKeyId = v;
        else if (k === "AWS_SECRET_ACCESS_KEY") out.secretAccessKey = v;
        else if (k === "AWS_SESSION_TOKEN") out.sessionToken = v;
        continue;
      }
      if ((m = line.match(/^\$Env:(AWS_ACCESS_KEY_ID|AWS_SECRET_ACCESS_KEY|AWS_SESSION_TOKEN)\s*=\s*(.+)$/i))) {
        out.format = "powershell";
        const k = m[1].toUpperCase(), v = stripQuotes(m[2]);
        if (k === "AWS_ACCESS_KEY_ID") out.accessKeyId = v;
        else if (k === "AWS_SECRET_ACCESS_KEY") out.secretAccessKey = v;
        else if (k === "AWS_SESSION_TOKEN") out.sessionToken = v;
        continue;
      }
      if ((m = line.match(/^set\s+(AWS_ACCESS_KEY_ID|AWS_SECRET_ACCESS_KEY|AWS_SESSION_TOKEN)\s*=\s*(.+)$/i))) {
        out.format = "cmd";
        const k = m[1].toUpperCase(), v = stripQuotes(m[2]);
        if (k === "AWS_ACCESS_KEY_ID") out.accessKeyId = v;
        else if (k === "AWS_SECRET_ACCESS_KEY") out.secretAccessKey = v;
        else if (k === "AWS_SESSION_TOKEN") out.sessionToken = v;
        continue;
      }
      if ((m = line.match(/^(aws_access_key_id|aws_secret_access_key|aws_session_token)\s*=\s*(.+)$/i))) {
        out.format = "ini";
        const k = m[1].toLowerCase(), v = stripQuotes(m[2]);
        if (k === "aws_access_key_id") out.accessKeyId = v;
        else if (k === "aws_secret_access_key") out.secretAccessKey = v;
        else if (k === "aws_session_token") out.sessionToken = v;
        continue;
      }
      plain.push(line);
    }
    if (!out.accessKeyId && plain.length >= 2) {
      out.format = "plain";
      out.accessKeyId = stripQuotes(plain[0]);
      out.secretAccessKey = stripQuotes(plain[1]);
      if (plain.length >= 3) out.sessionToken = stripQuotes(plain[2]);
    }
    if (out.accessKeyId && out.accessKeyId.startsWith("ASIA") && !out.sessionToken) {
      out.warnings.push("Temporary access key (ASIA...) detected without a Session Token. Copy all three lines from your AWS access portal.");
    }
    if (out.accessKeyId && out.accessKeyId.startsWith("AKIA")) {
      out.warnings.push("Long-term IAM user key (AKIA...) detected. Temporary SSO / access-portal credentials are recommended.");
    }
    if (!out.accessKeyId || !out.secretAccessKey) {
      out.warnings.push("Could not detect both Access Key ID and Secret Access Key in the pasted text.");
    }
    return out;
  }

  root.MapperCredParser = { parsePortalCredentials };

  function switchTab(tab, viewMode, opts) {
    if (!(opts && opts.noHistory) && (state.activeTab !== tab || (viewMode && state.diagramViewMode !== viewMode))) {
      state.navHistory.push({ tab: state.activeTab, viewMode: state.diagramViewMode, selectedVpcId: state.selectedVpcId });
      if (state.navHistory.length > 25) state.navHistory.shift();
    }
    state.activeTab = tab;
    if (viewMode) state.diagramViewMode = viewMode;
    if (opts && opts.selectedVpcId !== undefined) {
      state.selectedVpcId = opts.selectedVpcId;
      if ($("flt-vpc")) $("flt-vpc").value = state.selectedVpcId;
    }
    document.querySelectorAll(".nav-tabs button[data-tab]").forEach((b) => {
      const bt = b.getAttribute("data-tab");
      const bv = b.getAttribute("data-view");
      const isAct = bt === tab && (!bv || bv === state.diagramViewMode);
      b.classList.toggle("active", isAct);
    });
    document.querySelectorAll(".view-pane").forEach((p) => {
      p.classList.toggle("active", p.id === "view-" + tab);
    });
    updateBreadcrumb();
    if (tab === "diagram") { renderAllDiagram(); fitDiagram(); }
    else if (tab === "routetables") renderRouteTablesDrill();
    else if (tab === "secgroups") renderSecGroupsDrill();
    else if (tab === "tables") renderTables();
    else if (tab === "paths") populatePathSelectors();
  }

  function updateBreadcrumb() {
    const bc = $("breadcrumb");
    const back = $("btn-nav-back");
    if (back) back.style.display = state.navHistory.length > 0 ? "" : "none";
    if (!bc) return;
    const labels = {
      "high-level": "High Level",
      "all-assets": "All Assets",
      "per-vpc": "Per VPC",
    };
    let text = state.activeTab === "diagram" ? (labels[state.diagramViewMode] || "Diagram") : state.activeTab;
    if (state.selectedVpcId && (state.diagramViewMode === "per-vpc" || state.activeTab === "routetables" || state.activeTab === "secgroups")) {
      text += " › " + state.selectedVpcId;
    }
    bc.textContent = text;
  }

  function populateFilterBar() {
    if (!state.model) return;
    const aSel = $("flt-account"), rSel = $("flt-region"), vSel = $("flt-vpc");
    const prevA = aSel.value, prevR = rSel.value, prevV = state.selectedVpcId || vSel.value;
    clearEl(aSel); clearEl(rSel); clearEl(vSel);
    aSel.appendChild(new Option("All Accounts", ""));
    rSel.appendChild(new Option("All Regions", ""));
    vSel.appendChild(new Option("Select VPC / TGW...", ""));

    const regSet = new Set();
    for (const a of state.model.accounts.values()) {
      if (a.loaded) {
        aSel.appendChild(new Option(root.MapperAccounts.label(a), a.accountId));
        for (const r of a.regions) regSet.add(r);
      }
    }
    for (const r of Array.from(regSet).sort()) rSel.appendChild(new Option(r, r));
    for (const v of state.model.vpcs.values()) {
      vSel.appendChild(new Option("VPC: " + v.name + " (" + v.id + " · " + root.MapperAccounts.label(v.accountId, state.model) + ")", v.id));
    }
    for (const t of state.model.tgws.values()) {
      vSel.appendChild(new Option("TGW: " + t.name + " (" + t.id + ")", t.id));
    }
    aSel.value = prevA; rSel.value = prevR;
    if (prevV && (state.model.vpcs.has(prevV) || state.model.tgws.has(prevV))) {
      vSel.value = prevV;
      state.selectedVpcId = prevV;
    } else if (state.model.vpcs.size > 0 && !state.selectedVpcId) {
      const firstVpc = Array.from(state.model.vpcs.keys())[0];
      state.selectedVpcId = firstVpc;
      vSel.value = firstVpc;
    }
  }

  function renderRouteTablesDrill() {
    if (!state.model) return;
    root.MapperDrillViews.renderRouteTablesView($("routetables-container"), state.model, state.selectedVpcId, state.globalSearch);
  }

  function renderSecGroupsDrill() {
    if (!state.model) return;
    root.MapperDrillViews.renderSecurityGroupsView($("secgroups-container"), state.model, state.selectedVpcId, state.globalSearch);
  }

  let pendingAccountName = "";
  // Friendly account name from the typed field, or from the pasted access-portal block
  // (a line such as "Account name: foo", "Account: foo", or "foo (123456789012)").
  window.detectAccountName = function detectAccountName(typed, block) {
    const t = String(typed || "").trim();
    if (t) return t.slice(0, 80);
    for (const raw of String(block || "").split(/\r?\n/)) {
      const line = raw.trim().replace(/^#\s*/, "");
      let m = line.match(/^(?:aws\s+)?account(?:\s+name)?\s*[:=]\s*(.+)$/i);
      if (m) return m[1].trim().replace(/\s*\(\d{12}\)\s*$/, "").slice(0, 80);
      m = line.match(/^(.+?)\s*\(\d{12}\)\s*$/);
      if (m && !/AWS_|KEY|TOKEN/i.test(m[1])) return m[1].trim().slice(0, 80);
    }
    return "";
  }

  function rebuildModel() {
    state.model = root.MapperParser.buildModel(state.bundles);
    populateFilterBar();
    updateSummaryStrip();
    renderAllDiagram();
    renderTables();
    populatePathSelectors();
    if (state.activeTab === "routetables") renderRouteTablesDrill();
    if (state.activeTab === "secgroups") renderSecGroupsDrill();
  }

  function updateSummaryStrip() {
    const strip = $("summary-strip");
    clearEl(strip);
    if (!state.model || state.bundles.length === 0) {
      const span = document.createElement("span");
      span.className = "muted";
      span.textContent = "No account bundles loaded yet. Drop JSON/ZIP files, click Load Demo, or collect from AWS.";
      strip.appendChild(span);
      return;
    }
    const m = state.model;
    const loadedAccts = Array.from(m.accounts.values()).filter((a) => a.loaded).length;
    const unloadedAccts = m.accounts.size - loadedAccts;
    const deniedCount = m.manifest.filter((x) => x.status === "access_denied").length;
    const stats = [
      ["Loaded Accounts", loadedAccts],
      ["Referenced (Not Loaded)", unloadedAccts],
      ["VPCs", m.vpcs.size],
      ["Subnets", m.subnets.size],
      ["TGWs", m.tgws.size],
      ["VPCEs / GWLB", m.vpces.size + m.gwlbs.size],
      ["NVAs", (m.nvas ? m.nvas.size : 0)],
      ["Cross-Links", m.edges.length],
    ];
    if (deniedCount > 0) stats.push(["AccessDenied Calls", deniedCount]);
    for (const [label, num] of stats) {
      const pill = document.createElement("div");
      pill.className = "stat-pill";
      const n = document.createElement("span");
      n.className = "num";
      n.textContent = String(num);
      const l = document.createElement("span");
      l.textContent = label;
      pill.appendChild(n);
      pill.appendChild(l);
      strip.appendChild(pill);
    }
  }

  function applyTransform() {
    if (state.viewportRef) {
      state.viewportRef.setAttribute("transform", "translate(" + state.panX + "," + state.panY + ") scale(" + state.zoom + ")");
    }
    updateScrollbars();
  }

  function isDetailView() {
    return state.diagramViewMode === "all-assets" || state.diagramViewMode === "per-vpc";
  }

  // Detail views stay readable: the main resource labels are 11px, secondary text is 10px.
  // Use 110% so even 10px secondary text renders at about 11px on screen.
  const READABLE_ZOOM = 1.1;

  function firstVpc(layout) {
    let found = null;
    (function walk(list, ax, ay, parent) {
      for (const n of list || []) {
        const x = ax + (n.x || 0), y = ay + (n.y || 0);
        if (n.kind === "vpc") {
          const ctx = parent && parent.kind === "region" ? parent : { x, y };
          if (!found || y < found.y || (y === found.y && x < found.x)) found = { x, y, ctxX: ctx.x, ctxY: ctx.y };
          return;
        }
        walk(n.children, x, y, { kind: n.kind, x, y });
      }
    })(layout.nodes, 0, 0, null);
    return found;
  }

  function fitDiagram() {
    if (!state.layout || !state.svgRef) return;
    const wrap = $("canvas-wrap");
    const ww = wrap.clientWidth || 1000;
    const wh = wrap.clientHeight || 600;
    const sx = ww / Math.max(1, state.layout.width);
    const sy = wh / Math.max(1, state.layout.height);
    const desired = Math.min(sx, sy) * 0.96;
    state.manualZoom = false;

    const fitBtn = $("btn-zoom-fit");
    if (fitBtn) {
      fitBtn.textContent = isDetailView() ? "Fit (overview)" : "Fit";
      fitBtn.title = isDetailView()
        ? "Show as much as possible while keeping text readable. Use Zoom − or Ctrl + scroll to zoom out further."
        : "Fit the diagram to the window";
    }

    if (isDetailView()) {
      if (desired >= READABLE_ZOOM) {
        state.zoom = Math.min(1.15, desired);
        state.panX = Math.max(0, (ww - state.layout.width * state.zoom) / 2);
        state.panY = 12;
      } else {
        state.zoom = READABLE_ZOOM;
        const v = firstVpc(state.layout);
        if (v) {
          // Include the VPC borders and a little of the surrounding region.
          state.panX = 20 - Math.max(0, v.ctxX - 14) * state.zoom;
          // Start at the VPC itself when the account/TGW headers above it would take space.
          state.panY = 20 - v.y * state.zoom;
        } else {
          state.panX = 12;
          state.panY = 12;
        }
        if (state.layout.width * state.zoom + 24 <= ww) {
          state.panX = Math.max(0, (ww - state.layout.width * state.zoom) / 2);
        }
      }
      applyTransform();
      return;
    }

    state.zoom = Math.max(0.65, Math.min(1.15, desired));
    state.panX = Math.max(0, (ww - state.layout.width * state.zoom) / 2);
    state.panY = 12;
    applyTransform();
  }

  // Native scrollbars for zoomed-in detail views. The SVG itself remains transform-based.
  function updateScrollbars() {
    const wrap = $("canvas-wrap");
    if (!wrap || !state.layout || !state.svgRef) return;
    let spacer = $("diagram-scroll-space");
    const detail = isDetailView();
    wrap.classList.toggle("scrollable", detail);
    if (!detail) {
      if (spacer) spacer.remove();
      wrap.scrollLeft = 0; wrap.scrollTop = 0;
      return;
    }
    if (!spacer || spacer.parentNode !== wrap) {
      spacer = document.createElement("div");
      spacer.id = "diagram-scroll-space";
      spacer.setAttribute("aria-hidden", "true");
      wrap.appendChild(spacer);
    }
    const ww = wrap.clientWidth, wh = wrap.clientHeight;
    const right = state.layout.width * state.zoom + 24;
    const bottom = state.layout.height * state.zoom + 24;
    spacer.style.width = Math.max(ww, right) + "px";
    spacer.style.height = Math.max(wh, bottom) + "px";
    wrap.scrollLeft = Math.max(0, -state.panX);
    wrap.scrollTop = Math.max(0, -state.panY);
  }

  function zoomAt(factor, manual, cx, cy) {
    const wrap = $("canvas-wrap");
    const min = 0.05;
    let nextZoom = Math.max(min, Math.min(3.5, state.zoom * factor));
    if (isDetailView() && !manual) nextZoom = Math.max(Math.min(state.zoom, READABLE_ZOOM), nextZoom);
    if (factor < 1 && manual) state.manualZoom = true;
    if (nextZoom >= READABLE_ZOOM) state.manualZoom = false;
    const x = cx === undefined ? (wrap.clientWidth || 1000) / 2 : cx;
    const y = cy === undefined ? (wrap.clientHeight || 600) / 2 : cy;
    const ratio = nextZoom / state.zoom;
    state.panX = x - (x - state.panX) * ratio;
    state.panY = y - (y - state.panY) * ratio;
    state.zoom = nextZoom;
    applyTransform();
  }

  function showInspector(kind, title, dataObj) {
    const panel = $("inspector");
    panel.classList.remove("hidden");
    $("inspector-title").textContent = kind + ": " + title;
    const body = $("inspector-body");
    clearEl(body);

    if (dataObj && (kind === "VPC" || kind === "Transit Gateway" || kind === "RTB" || kind === "NVA")) {
      const actions = document.createElement("div");
      actions.style.display = "flex";
      actions.style.gap = "6px";
      actions.style.flexWrap = "wrap";
      actions.style.marginBottom = "10px";
      const vid = kind === "VPC" ? dataObj.id : (dataObj.vpcId || dataObj.id);
      if (kind === "VPC" && vid) {
        const b1 = document.createElement("button"); b1.className = "btn primary"; b1.textContent = "Per-VPC View";
        b1.addEventListener("click", () => switchTab("diagram", "per-vpc", { selectedVpcId: vid }));
        const b2 = document.createElement("button"); b2.className = "btn"; b2.textContent = "Route Tables";
        b2.addEventListener("click", () => switchTab("routetables", null, { selectedVpcId: vid }));
        const b3 = document.createElement("button"); b3.className = "btn"; b3.textContent = "Security Groups";
        b3.addEventListener("click", () => switchTab("secgroups", null, { selectedVpcId: vid }));
        actions.appendChild(b1); actions.appendChild(b2); actions.appendChild(b3);
      } else if (kind === "Transit Gateway" && dataObj.id) {
        const b = document.createElement("button"); b.className = "btn primary"; b.textContent = "TGW Route Tables";
        b.addEventListener("click", () => switchTab("routetables", null, { selectedVpcId: dataObj.id }));
        actions.appendChild(b);
      } else if (kind === "RTB" && dataObj.vpcId) {
        const b = document.createElement("button"); b.className = "btn primary"; b.textContent = "Open in Route Tables";
        b.addEventListener("click", () => switchTab("routetables", null, { selectedVpcId: dataObj.vpcId }));
        actions.appendChild(b);
      }
      if (actions.childNodes.length > 0) body.appendChild(actions);
    }
    if (dataObj && Array.isArray(dataObj.evidence) && dataObj.evidence.length > 0) {
      const evBox = document.createElement("div");
      evBox.className = "alert warn";
      evBox.textContent = "NVA Evidence (" + (dataObj.confidence || "") + "): " + dataObj.evidence.join(" · ") + (dataObj.haPattern ? " | HA: " + dataObj.haPattern : "");
      body.appendChild(evBox);
    }
    const tbl = document.createElement("table");
    tbl.className = "kv-table";
    const summaryKeys = ["accountId", "alias", "partition", "loaded", "id", "name", "cidr", "region", "az", "tier", "type", "serviceName", "state", "routeTableId", "tgwId", "ownerId"];
    for (const k of summaryKeys) {
      if (dataObj && dataObj[k] !== undefined && dataObj[k] !== null && typeof dataObj[k] !== "object") {
        const tr = document.createElement("tr");
        const td1 = document.createElement("td");
        td1.textContent = k;
        const td2 = document.createElement("td");
        td2.className = "mono";
        td2.textContent = (k === "accountId" || k === "ownerId") && /^\d{12}$/.test(String(dataObj[k])) ? root.MapperAccounts.label(String(dataObj[k]), state.model) : String(dataObj[k]);
        tr.appendChild(td1);
        tr.appendChild(td2);
        tbl.appendChild(tr);
      }
    }
    body.appendChild(tbl);

    const h = document.createElement("div");
    h.className = "muted";
    h.style.marginBottom = "4px";
    h.style.fontWeight = "600";
    h.textContent = "Raw AWS JSON";
    body.appendChild(h);

    const pre = document.createElement("pre");
    pre.className = "json-box";
    const rawPayload = (dataObj && dataObj.raw) ? dataObj.raw : dataObj;
    try {
      pre.textContent = JSON.stringify(rawPayload, (k, v) => (v instanceof Set ? Array.from(v) : v), 2);
    } catch {
      pre.textContent = String(rawPayload);
    }
    body.appendChild(pre);
  }

  function renderAllDiagram() {
    const wrap = $("canvas-wrap");
    clearEl(wrap);
    if (!state.model || state.model.accounts.size === 0) {
      const empty = document.createElement("div");
      empty.style.padding = "40px";
      empty.style.textAlign = "center";
      empty.className = "muted";
      empty.textContent = "Load one or more AWS account bundles (or click 'Load MSP + GovCloud Demo') to draw the architecture diagram.";
      wrap.appendChild(empty);
      return;
    }
    state.layout = root.MapperLayout.computeLayout(state.model, {
      viewMode: state.diagramViewMode,
      selectedVpcId: state.selectedVpcId,
      filterAccount: state.filterAccount,
      filterRegion: state.filterRegion,
      filterRole: state.filterRole,
      showNotes: state.showNotes,
      expandedEpSubnets: state.expandedEpSubnets,
      collapsedAccounts: state.collapsedAccounts,
      collapsedVpcs: state.collapsedVpcs,
      attachedCollapsed: state.attachedCollapsed,
      filter: state.diagramFilter || state.globalSearch,
    });
    const rendered = root.MapperDiagram.renderDiagram(wrap, state.layout, {
      onToggleAccount: (acctId) => {
        if (state.collapsedAccounts.has(acctId)) state.collapsedAccounts.delete(acctId);
        else state.collapsedAccounts.add(acctId);
        renderAllDiagram();
      },
      onAddAccountName: (acctId) => {
        const pnl = $("account-names-panel");
        if (!pnl) return;
        pnl.style.display = "";
        renderAccountNamesList();
        const inp = pnl.querySelector('input[data-account-id="' + acctId + '"]');
        if (inp) { inp.scrollIntoView({ block: "center" }); inp.focus(); inp.select(); }
      },
      onToggleAttached: () => {
        const g = state.layout && (state.layout.nodes || []).find((n) => n.kind === "attached-group");
        state.attachedCollapsed = g ? !g.collapsed : !state.attachedCollapsed;
        renderAllDiagram();
      },
      onToggleVpc: (vpcId) => {
        if (state.collapsedVpcs.has(vpcId)) state.collapsedVpcs.delete(vpcId);
        else state.collapsedVpcs.add(vpcId);
        renderAllDiagram();
      },
      onToggleEpGroup: (subnetId) => {
        if (!subnetId) return;
        if (state.expandedEpSubnets.has(subnetId)) state.expandedEpSubnets.delete(subnetId);
        else state.expandedEpSubnets.add(subnetId);
        renderAllDiagram();
      },
      onEditNote: (acctId, currentText) => {
        const panel = $("inspector");
        panel.classList.remove("hidden");
        $("inspector-title").textContent = "Edit Talking Points: " + root.MapperAccounts.label(acctId, state.model);
        const body = $("inspector-body");
        clearEl(body);
        const p = document.createElement("p");
        p.className = "muted";
        p.style.fontSize = "12px";
        p.textContent = "Saved in your browser (localStorage) by account ID and included in SVG, PNG, and draw.io exports.";
        const ta = document.createElement("textarea");
        ta.id = "note-editor-text";
        ta.value = currentText || "";
        ta.rows = 7;
        ta.style.cssText = "width:100%; padding:8px; border-radius:6px; border:1px solid var(--border); background:var(--surface); color:var(--text); font-family:inherit; font-size:12.5px; margin:8px 0;";
        const row = document.createElement("div");
        row.style.cssText = "display:flex; gap:8px; flex-wrap:wrap;";
        const bSave = document.createElement("button");
        bSave.className = "btn primary";
        bSave.textContent = "Save Note";
        bSave.addEventListener("click", () => {
          if (root.MapperNotes) root.MapperNotes.saveNote(acctId, ta.value);
          renderAllDiagram();
        });
        const bReset = document.createElement("button");
        bReset.className = "btn";
        bReset.textContent = "Reset to Auto";
        bReset.addEventListener("click", () => {
          if (root.MapperNotes) root.MapperNotes.clearSavedNote(acctId);
          renderAllDiagram();
          panel.classList.add("hidden");
        });
        row.appendChild(bSave);
        row.appendChild(bReset);
        body.appendChild(p);
        body.appendChild(ta);
        body.appendChild(row);
      },
      onSelect: showInspector,
    });
    state.svgRef = rendered.svg;
    state.viewportRef = rendered.viewport;
    applyTransform();
  }

  function renderTables() {
    const wrap = $("tables-container");
    if (!state.model) { clearEl(wrap); return; }
    root.MapperTables.renderTableView(wrap, state.model, state.activeTableSubtab, $("table-search").value);
  }

  function populatePathSelectors() {
    const srcSel = $("path-src-vpc");
    const subSel = $("path-src-subnet");
    const dstSel = $("path-dst-vpc");
    const prevSrc = srcSel.value;
    clearEl(srcSel);
    clearEl(dstSel);
    const optAny = document.createElement("option");
    optAny.value = "";
    optAny.textContent = "-- or pick a loaded destination VPC --";
    dstSel.appendChild(optAny);

    if (!state.model) return;
    for (const v of state.model.vpcs.values()) {
      const label = v.name + " (" + v.id + " · " + v.cidr + " · Acct " + root.MapperAccounts.label(v.accountId, state.model) + ")";
      const o1 = document.createElement("option");
      o1.value = v.id;
      o1.textContent = label;
      srcSel.appendChild(o1);
      const o2 = document.createElement("option");
      o2.value = v.cidr;
      o2.textContent = label;
      dstSel.appendChild(o2);
    }
    if (prevSrc && state.model.vpcs.has(prevSrc)) srcSel.value = prevSrc;
    refreshSourceSubnets();
  }

  function refreshSourceSubnets() {
    const subSel = $("path-src-subnet");
    clearEl(subSel);
    const def = document.createElement("option");
    def.value = "";
    def.textContent = "(Main / first route table)";
    subSel.appendChild(def);
    if (!state.model) return;
    const vpc = state.model.vpcs.get($("path-src-vpc").value);
    if (!vpc) return;
    for (const s of vpc.subnets) {
      const o = document.createElement("option");
      o.value = s.id;
      o.textContent = s.name + " (" + s.cidr + " · " + s.tier + ")";
      subSel.appendChild(o);
    }
  }

  function runPathTrace() {
    const out = $("path-results");
    clearEl(out);
    if (!state.model || state.model.vpcs.size === 0) {
      setAlert(out, "warn", "Load an account bundle first.");
      return;
    }
    const srcVpcId = $("path-src-vpc").value;
    const srcSubId = $("path-src-subnet").value;
    const dest = $("path-dst-cidr").value.trim();
    const res = root.MapperPaths.tracePath(state.model, srcVpcId, srcSubId, dest);
    if (!res.ok) {
      setAlert(out, "err", res.error || "Could not trace path.");
      return;
    }
    const ol = document.createElement("ol");
    ol.className = "hop-list";
    res.hops.forEach((h, i) => {
      const li = document.createElement("li");
      li.className = "hop-item";
      const num = document.createElement("div");
      num.className = "hop-num";
      num.textContent = String(i + 1);
      const body = document.createElement("div");
      const t = document.createElement("div");
      t.style.fontWeight = "700";
      t.textContent = h.title;
      const d = document.createElement("div");
      d.className = "muted mono";
      d.textContent = h.detail;
      body.appendChild(t);
      body.appendChild(d);
      li.appendChild(num);
      li.appendChild(body);
      ol.appendChild(li);
    });
    out.appendChild(ol);
    for (const note of res.notes) {
      const div = document.createElement("div");
      div.className = "alert warn";
      div.textContent = note;
      out.appendChild(div);
    }
  }

  async function ingestJsonText(text, fileName) {
    const decoded = root.MapperParser.normalizePsJson(JSON.parse(text));
    const P = root.MapperParser;
    const merge = (b) => { state.bundles = P.mergeBundles(state.bundles, P.normalizeBundle(b)); };
    const obj = decoded;
    if (obj && obj.schema === "aws-account-mapper-redacted/v1" && obj.bundles) {
      const list = Array.isArray(obj.bundles) ? obj.bundles : [obj.bundles];
      for (const b of list) merge(b);
      return list.length;
    }
    if (obj && obj.schema === "aws-account-mapper-bundle/v1") {
      merge(obj);
      return 1;
    }
    if (Array.isArray(obj)) {
      let count = 0;
      for (const item of obj) {
        if (item && item.schema === "aws-account-mapper-bundle/v1") {
          merge(item);
          count++;
        }
      }
      if (count > 0) return count;
    }
    const wrapped = P.wrapRawCliJson(obj, fileName);
    if (wrapped) {
      merge(wrapped);
      return 1;
    }
    throw new Error("Unrecognized JSON format in " + (fileName || "file"));
  }

  async function handleFiles(fileList) {
    let loaded = 0;
    const errors = [];
    for (const file of Array.from(fileList || [])) {
      try {
        if (file.name.toLowerCase().endsWith(".zip")) {
          const buf = await file.arrayBuffer();
          const entries = await root.MapperZip.unzipJsonFiles(buf);
          for (const e of entries) loaded += await ingestJsonText(e.text, e.name);
        } else {
          const txt = await file.text();
          loaded += await ingestJsonText(txt, file.name);
        }
      } catch (err) {
        errors.push(file.name + ": " + (err && err.message ? err.message : String(err)));
      }
    }
    if (loaded > 0) {
      rebuildModel();
      fitDiagram();
      switchTab("diagram");
    }
    if (errors.length > 0) {
      setAlert($("load-feedback"), "err", "Some files failed to load: " + errors.join("; "));
    } else if (loaded > 0) {
      setAlert($("load-feedback"), "ok", "Loaded " + loaded + " bundle/file(s). Total accounts in map: " + state.model.accounts.size);
    }
  }

  // Launcher API helpers (only used when state.serverMode === true)
  async function apiCall(method, path, bodyObj) {
    const opts = {
      method,
      headers: { "X-Session-Token": state.sessionToken },
    };
    if (bodyObj !== undefined) {
      opts.headers["Content-Type"] = "application/json";
      opts.body = JSON.stringify(bodyObj);
    }
    const resp = await fetch(path, opts);
    const data = await resp.json();
    if (!resp.ok && !data.error) data.error = "HTTP " + resp.status;
    return data;
  }

  function populateRegionCheckboxes(partition) {
    const box = $("collect-regions");
    clearEl(box);
    const list = partition === "aws" ? COM_REGIONS : GOV_REGIONS;
    const all = $("collect-all-regions");
    all.checked = partition === "aws";
    list.forEach((reg) => {
      const lbl = document.createElement("label");
      const cb = document.createElement("input");
      cb.type = "checkbox";
      cb.name = "collect-region";
      cb.value = reg;
      cb.checked = true;
      cb.addEventListener("change", () => {
        // A manual change means the user wants only the regions they selected.
        all.checked = false;
      });
      lbl.appendChild(cb);
      lbl.appendChild(document.createTextNode(reg));
      box.appendChild(lbl);
    });
  }

  function asList(v) {
    const n = root.MapperParser.normalizePsJson(v);
    if (n == null || n === "") return [];
    return Array.isArray(n) ? n : [n];
  }

  function buildAuthPayload() {
    const authMode = document.querySelector('input[name="auth-mode"]:checked').value;
    const partition = document.querySelector('input[name="collect-partition"]:checked').value;
    const payload = { authMode, partition };
    if (authMode === "profile") {
      payload.profile = $("collect-profile").value;
    } else {
      payload.credentialBlock = $("collect-cred-block").value;
    }
    return payload;
  }

  async function initLauncherMode() {
    const params = new URLSearchParams(window.location.search);
    const tok = params.get("token");
    if (!tok || (window.location.protocol !== "http:" && window.location.protocol !== "https:")) {
      return;
    }
    // Strip token from URL bar immediately so it doesn't linger in browser history
    try {
      window.history.replaceState({}, document.title, window.location.pathname);
    } catch {}
    state.sessionToken = tok;

    try {
      const status = await apiCall("GET", "/api/status");
      if (!status || !status.ok) return;
      state.serverMode = true;
      $("tab-btn-collect").style.display = "";
      $("btn-stop-server").style.display = "";
      $("mode-badge").textContent = "Local Launcher";
      $("mode-badge").className = "badge ro";

      const cliNote = $("cli-status-box");
      if (status.awsCliAvailable) {
        setAlert(cliNote, "ok", "AWS CLI detected: " + (status.awsCliVersion || "ready") + " (read-only allowlist active).");
      } else {
        setAlert(cliNote, "err", "AWS CLI ('aws') was not found in PATH. Install AWS CLI v2, or use CloudShell / offline bundle upload.");
      }

      const profSel = $("collect-profile");
      clearEl(profSel);
      const defOpt = document.createElement("option");
      defOpt.value = "";
      defOpt.textContent = "(Default AWS CLI credentials / environment)";
      profSel.appendChild(defOpt);
      for (const p of asList(status.profiles)) {
        const o = document.createElement("option");
        o.value = p;
        o.textContent = p;
        profSel.appendChild(o);
      }
      populateRegionCheckboxes("aws-us-gov");
      switchTab("collect");
    } catch {
      state.sessionToken = null;
      state.serverMode = false;
    }
  }

  function wireEvents() {
    // Nav tabs
    document.querySelectorAll(".nav-tabs button[data-tab]").forEach((btn) => {
      btn.addEventListener("click", () => switchTab(btn.getAttribute("data-tab"), btn.getAttribute("data-view")));
    });
    $("btn-nav-back").addEventListener("click", () => {
      const prev = state.navHistory.pop();
      if (prev) switchTab(prev.tab, prev.viewMode, { noHistory: true, selectedVpcId: prev.selectedVpcId });
    });
    $("flt-account").addEventListener("change", (e) => { state.filterAccount = e.target.value; renderAllDiagram(); fitDiagram(); });
    $("flt-region").addEventListener("change", (e) => { state.filterRegion = e.target.value; renderAllDiagram(); fitDiagram(); });
    if ($("flt-role")) $("flt-role").addEventListener("change", (e) => { state.filterRole = e.target.value; renderAllDiagram(); fitDiagram(); });
    if ($("btn-toggle-notes")) $("btn-toggle-notes").addEventListener("click", () => { state.showNotes = !state.showNotes; $("btn-toggle-notes").textContent = state.showNotes ? "Hide Notes" : "Show Notes"; renderAllDiagram(); });
    $("flt-vpc").addEventListener("change", (e) => {
      state.selectedVpcId = e.target.value;
      updateBreadcrumb();
      if (state.activeTab === "diagram" && state.diagramViewMode === "per-vpc") { renderAllDiagram(); fitDiagram(); }
      else if (state.activeTab === "routetables") renderRouteTablesDrill();
      else if (state.activeTab === "secgroups") renderSecGroupsDrill();
    });
    $("flt-search").addEventListener("input", (e) => {
      state.globalSearch = e.target.value;
      if (state.activeTab === "diagram") renderAllDiagram();
      else if (state.activeTab === "routetables") renderRouteTablesDrill();
      else if (state.activeTab === "secgroups") renderSecGroupsDrill();
      else if (state.activeTab === "tables") { $("table-search").value = e.target.value; renderTables(); }
    });

    // Light / dark mode toggle (header, visible on every screen)
    const themeKey = "aws-account-mapper-theme";
    const systemDark = window.matchMedia ? window.matchMedia("(prefers-color-scheme: dark)") : null;
    let chosenTheme = null;
    try {
      const saved = window.localStorage.getItem(themeKey);
      if (saved === "light" || saved === "dark") chosenTheme = saved;
    } catch {}
    const applyTheme = (theme) => {
      document.documentElement.setAttribute("data-theme", theme);
      $("btn-theme").textContent = theme === "dark" ? "Light Mode" : "Dark Mode";
      $("btn-theme").setAttribute("aria-label", theme === "dark" ? "Switch to light mode" : "Switch to dark mode");
    };
    applyTheme(chosenTheme || (systemDark && systemDark.matches ? "dark" : "light"));
    $("btn-theme").addEventListener("click", () => {
      const cur = document.documentElement.getAttribute("data-theme");
      const next = cur === "dark" ? "light" : "dark";
      chosenTheme = next;
      applyTheme(next);
      try { window.localStorage.setItem(themeKey, next); } catch {}
      if (state.model) renderAllDiagram();
    });
    if (systemDark) {
      const onSystemChange = (e) => {
        if (chosenTheme) return;
        applyTheme(e.matches ? "dark" : "light");
        if (state.model) renderAllDiagram();
      };
      if (systemDark.addEventListener) systemDark.addEventListener("change", onSystemChange);
      else if (systemDark.addListener) systemDark.addListener(onSystemChange);
    }

    // File input & drag-drop
    const dz = $("dropzone");
    const fi = $("file-input");
    dz.addEventListener("click", () => fi.click());
    fi.addEventListener("change", (e) => { handleFiles(e.target.files); fi.value = ""; });
    dz.addEventListener("dragover", (e) => { e.preventDefault(); dz.classList.add("dragover"); });
    dz.addEventListener("dragleave", () => dz.classList.remove("dragover"));
    dz.addEventListener("drop", (e) => {
      e.preventDefault();
      dz.classList.remove("dragover");
      handleFiles(e.dataTransfer.files);
    });
    $("btn-upload-top").addEventListener("click", () => fi.click());

    // Load built-in MSP + GovCloud demo
    const loadDemo = () => {
      state.bundles = [];
      for (const b of root.EMBEDDED_MSP_DEMO || []) {
        state.bundles = root.MapperParser.mergeBundles(state.bundles, root.MapperParser.normalizeBundle(b));
      }
      state.collapsedAccounts.clear();
      state.collapsedVpcs.clear();
      rebuildModel();
      switchTab("diagram");
      fitDiagram();
      setAlert($("load-feedback"), "ok", "Loaded built-in MSP + GovCloud demo (4 accounts + 1 referenced-not-loaded account).");
    };
    $("btn-load-demo").addEventListener("click", loadDemo);
    $("btn-load-demo-2").addEventListener("click", loadDemo);
    $("btn-clear-all").addEventListener("click", () => {
      state.bundles = [];
      state.collapsedAccounts.clear();
      state.collapsedVpcs.clear();
      $("inspector").classList.add("hidden");
      rebuildModel();
    });

    // Diagram pan/zoom/search
    $("btn-zoom-in").addEventListener("click", () => {
      if (isDetailView()) { if (state.zoom < 3) zoomAt(Math.min(1.2, 3 / state.zoom), false); }
      else { state.zoom = Math.min(3, state.zoom * 1.2); applyTransform(); }
    });
    $("btn-zoom-out").addEventListener("click", () => {
      if (isDetailView()) {
        if (state.zoom > 0.15) zoomAt(Math.max(1 / 1.2, 0.15 / state.zoom), true);
      } else { state.zoom = Math.max(0.15, state.zoom / 1.2); applyTransform(); }
    });
    $("btn-zoom-fit").addEventListener("click", fitDiagram);
    $("btn-expand-all").addEventListener("click", () => { state.collapsedAccounts.clear(); state.collapsedVpcs.clear(); renderAllDiagram(); });
    $("btn-collapse-all").addEventListener("click", () => {
      if (state.model) {
        for (const a of state.model.accounts.values()) if (a.loaded) state.collapsedAccounts.add(a.accountId);
        renderAllDiagram();
      }
    });
    $("diagram-search").addEventListener("input", (e) => { state.diagramFilter = e.target.value; renderAllDiagram(); });
    $("btn-close-inspector").addEventListener("click", () => $("inspector").classList.add("hidden"));

    const wrap = $("canvas-wrap");
    let dragging = false, sx = 0, sy = 0, ox = 0, oy = 0;
    wrap.addEventListener("mousedown", (e) => {
      if (e.button !== 0) return;
      // Leave native scrollbar interaction to the browser.
      const rect = wrap.getBoundingClientRect();
      if (e.target === wrap && (e.clientX - rect.left >= wrap.clientLeft + wrap.clientWidth || e.clientY - rect.top >= wrap.clientTop + wrap.clientHeight)) return;
      dragging = true;
      wrap.classList.add("dragging");
      sx = e.clientX; sy = e.clientY; ox = state.panX; oy = state.panY;
    });
    window.addEventListener("mousemove", (e) => {
      if (!dragging) return;
      state.panX = ox + (e.clientX - sx);
      state.panY = oy + (e.clientY - sy);
      applyTransform();
    });
    window.addEventListener("mouseup", () => { dragging = false; wrap.classList.remove("dragging"); });
    wrap.addEventListener("scroll", () => {
      if (!isDetailView() || !state.svgRef) return;
      // Native scrollbars only move the diagram; ignore scroll events caused by our own sync.
      const left = wrap.scrollLeft, top = wrap.scrollTop;
      let moved = false;
      if (Math.abs(left - Math.max(0, -state.panX)) > 1.5) { state.panX = -left; moved = true; }
      if (Math.abs(top - Math.max(0, -state.panY)) > 1.5) { state.panY = -top; moved = true; }
      if (moved && state.viewportRef) {
        state.viewportRef.setAttribute("transform", "translate(" + state.panX + "," + state.panY + ") scale(" + state.zoom + ")");
      }
    });
    wrap.addEventListener("wheel", (e) => {
      e.preventDefault();
      const scale = e.deltaMode === 1 ? 16 : (e.deltaMode === 2 ? wrap.clientHeight : 1);
      if (isDetailView() && !e.ctrlKey && !e.metaKey) {
        if (e.shiftKey && !e.deltaX) state.panX -= e.deltaY * scale;
        else {
          state.panX -= e.deltaX * scale;
          state.panY -= e.deltaY * scale;
        }
        applyTransform();
        return;
      }
      if (!e.deltaY) return;
      const factor = e.deltaY < 0 ? 1.12 : 0.89;
      if (isDetailView()) {
        const rect = wrap.getBoundingClientRect();
        const nextZoom = Math.max(0.15, Math.min(3.5, state.zoom * factor));
        zoomAt(nextZoom / state.zoom, factor < 1, e.clientX - rect.left, e.clientY - rect.top);
        return;
      }
      state.zoom = Math.max(0.15, Math.min(3.5, state.zoom * factor));
      applyTransform();
    }, { passive: false });

    // Tables
    document.querySelectorAll("#table-subtabs button").forEach((b) => {
      b.addEventListener("click", () => {
        state.activeTableSubtab = b.getAttribute("data-subtab");
        document.querySelectorAll("#table-subtabs button").forEach((x) => x.classList.toggle("active", x === b));
        renderTables();
      });
    });
    $("table-search").addEventListener("input", renderTables);

    // Paths
    $("path-src-vpc").addEventListener("change", refreshSourceSubnets);
    $("path-dst-vpc").addEventListener("change", (e) => {
      if (e.target.value) $("path-dst-cidr").value = e.target.value;
    });
    $("btn-trace-path").addEventListener("click", runPathTrace);

    // Exports
    $("btn-exp-drawio").addEventListener("click", () => {
      if (!state.layout) return;
      const xml = root.MapperExports.buildDrawioXml(state.layout);
      root.MapperExports.triggerDownload("aws-account-map.drawio", xml, "application/xml;charset=utf-8");
    });
    if ($("btn-exp-drawio-all")) $("btn-exp-drawio-all").addEventListener("click", () => {
      if (!state.model || !state.model.accounts.size) return;
      const pages = [];
      const base = { collapsedAccounts: new Set(), collapsedVpcs: new Set(), attachedCollapsed: null };
      pages.push({ name: "High Level", xml: root.MapperExports.buildDrawioXml(root.MapperLayout.computeLayout(state.model, Object.assign({ viewMode: "high-level" }, base))) });
      pages.push({ name: "All Assets", xml: root.MapperExports.buildDrawioXml(root.MapperLayout.computeLayout(state.model, Object.assign({ viewMode: "all-assets" }, base))) });
      const vpcs = Array.from(state.model.vpcs.values()).sort((a, b) => String(a.accountId + a.name).localeCompare(String(b.accountId + b.name)));
      for (const v of vpcs) {
        pages.push({ name: "VPC " + v.name + " (" + root.MapperAccounts.label(v.accountId, state.model) + ")", xml: root.MapperExports.buildDrawioXml(root.MapperLayout.computeLayout(state.model, { viewMode: "per-vpc", selectedVpcId: v.id })) });
      }
      if (root.MapperDrawioPages) {
        pages.push(root.MapperDrawioPages.buildTgwRoutingPage(state.model));
        pages.push(root.MapperDrawioPages.buildLegendPage());
      }
      const xml = root.MapperExports.combineDrawioPages(pages);
      root.MapperExports.triggerDownload("aws-account-map-everything.drawio", xml, "application/xml;charset=utf-8");
    });
    function getExportSvg(lightBg) {
      if (!state.layout) return null;
      if (lightBg && root.MapperTopologyDiagram && state.layout.topology) {
        const tmp = document.createElement("div");
        const r = root.MapperTopologyDiagram.renderTopology(tmp, state.layout, { forceLight: true });
        const s = r.svg;
        s.setAttribute("viewBox", "0 0 " + state.layout.width + " " + state.layout.height);
        s.setAttribute("width", String(state.layout.width));
        s.setAttribute("height", String(state.layout.height));
        const bg = document.createElementNS("http://www.w3.org/2000/svg", "rect");
        bg.setAttribute("x", "0"); bg.setAttribute("y", "0");
        bg.setAttribute("width", String(state.layout.width)); bg.setAttribute("height", String(state.layout.height));
        bg.setAttribute("fill", "#ffffff");
        s.insertBefore(bg, s.firstChild);
        return s;
      }
      const clone = state.svgRef.cloneNode(true);
      clone.setAttribute("viewBox", "0 0 " + state.layout.width + " " + state.layout.height);
      clone.setAttribute("width", String(state.layout.width));
      clone.setAttribute("height", String(state.layout.height));
      const vp = clone.querySelector("#diagram-viewport"); if (vp) vp.removeAttribute("transform");
      return clone;
    }
    $("btn-exp-svg").addEventListener("click", () => {
      if (!state.svgRef) return;
      const lightBg = Boolean($("exp-light-bg") && $("exp-light-bg").checked);
      const s = getExportSvg(lightBg);
      const xml = new XMLSerializer().serializeToString(s);
      root.MapperExports.triggerDownload("aws-account-map.svg", xml, "image/svg+xml;charset=utf-8");
    });
    $("btn-exp-png").addEventListener("click", () => {
      if (!state.svgRef) return;
      const lightBg = Boolean($("exp-light-bg") && $("exp-light-bg").checked);
      const s = getExportSvg(lightBg);
      root.MapperExports.exportPngFromSvg(s, "aws-account-map.png", { lightBg });
    });
    const zipFiles = (files) => root.MapperZipWriter.createZip(Object.entries(files).map(([name, data]) => ({ name, data })));
    const iacRedact = () => { const c = $("exp-redact-iac"); return Boolean(c && c.checked); };
    $("btn-exp-visio").addEventListener("click", () => {
      if (!state.layout || !root.MapperVisio) return;
      const base = { collapsedAccounts: new Set(), collapsedVpcs: new Set(), attachedCollapsed: null };
      const vpages = [
        { name: "High Level", layout: root.MapperLayout.computeLayout(state.model, Object.assign({ viewMode: "high-level" }, base)) },
        { name: "All Assets", layout: root.MapperLayout.computeLayout(state.model, Object.assign({ viewMode: "all-assets" }, base)) },
      ];
      const vpcs = Array.from(state.model.vpcs.values()).sort((a, b) => String(a.accountId + a.name).localeCompare(String(b.accountId + b.name)));
      for (const v of vpcs) vpages.push({ name: ("VPC " + v.name + " (" + root.MapperAccounts.label(v.accountId, state.model) + ")").slice(0, 60), layout: root.MapperLayout.computeLayout(state.model, { viewMode: "per-vpc", selectedVpcId: v.id }) });
      if (root.MapperDrawioPages && root.MapperDrawioPages.tgwRoutingVisio) {
        vpages.push(root.MapperDrawioPages.tgwRoutingVisio(state.model));
        vpages.push(root.MapperDrawioPages.legendVisio());
      }
      const bytes = root.MapperVisio.buildVsdxPages ? root.MapperVisio.buildVsdxPages(vpages, {}) : root.MapperVisio.buildVsdx(state.layout, {});
      root.MapperExports.triggerDownload("aws-account-map.vsdx", new Blob([bytes], { type: "application/vnd.ms-visio.drawing" }), "application/vnd.ms-visio.drawing");
    });
    $("btn-exp-tf").addEventListener("click", () => {
      if (!state.bundles.length) return;
      const out = root.MapperIac.buildTerraform(state.bundles, { redact: iacRedact() });
      root.MapperExports.triggerDownload("aws-account-mapper-terraform.zip", new Blob([zipFiles(out.files)], { type: "application/zip" }), "application/zip");
    });
    $("btn-exp-cfn").addEventListener("click", () => {
      if (!state.bundles.length) return;
      const out = root.MapperIac.buildCloudFormation(state.bundles, { redact: iacRedact() });
      root.MapperExports.triggerDownload("aws-account-mapper-cloudformation.zip", new Blob([zipFiles(out.files)], { type: "application/zip" }), "application/zip");
    });
    // Account names panel: rename/label accounts, import/export CSV mapping
    const refreshAfterLabel = () => {
      rebuildModel();
      populateFilterBar();
      if (state.activeTab === "tables") renderTables(); else renderAllDiagram();
      renderAccountNamesList();
    };
    renderAccountNamesList = () => {
      const box = $("account-names-list");
      if (!box) return;
      clearEl(box);
      if (!state.model) { box.textContent = "Load or collect an account first."; return; }
      const tbl = document.createElement("table");
      tbl.style.cssText = "width:100%; border-collapse:collapse; font-size:12px;";
      const head = tbl.insertRow();
      for (const h of ["Account", "Source", "Your label"]) { const th = document.createElement("th"); th.textContent = h; th.style.textAlign = "left"; head.appendChild(th); }
      const accts = Array.from(state.model.accounts.values()).sort((a, b) => String(a.accountId).localeCompare(String(b.accountId)));
      for (const a of accts) {
        const tr = tbl.insertRow();
        const c0 = tr.insertCell(); c0.textContent = root.MapperAccounts.label(a) + (a.loaded ? "" : " (referenced)");
        const c1 = tr.insertCell(); c1.textContent = root.MapperAccounts.userLabel(a.accountId) ? "your label" : (a.nameSource || "none");
        const c2 = tr.insertCell();
        const inp = document.createElement("input");
        inp.type = "text"; inp.value = root.MapperAccounts.userLabel(a.accountId); inp.placeholder = a.name || "label";
        inp.setAttribute("data-account-id", a.accountId);
        inp.style.cssText = "width:140px; padding:3px 6px; border-radius:5px; border:1px solid var(--border); background:var(--surface); color:var(--text);";
        inp.addEventListener("change", () => { root.MapperAccounts.setLabel(a.accountId, inp.value); setTimeout(refreshAfterLabel, 0); });
        c2.appendChild(inp);
      }
      box.appendChild(tbl);
    };
    $("btn-account-names").addEventListener("click", () => {
      const pnl = $("account-names-panel");
      pnl.style.display = pnl.style.display === "none" ? "" : "none";
      renderAccountNamesList();
    });
    $("btn-account-names-close").addEventListener("click", () => { $("account-names-panel").style.display = "none"; });
    $("btn-account-names-export").addEventListener("click", () => {
      root.MapperExports.triggerDownload("aws-account-names.csv", root.MapperAccounts.exportCsv(state.model), "text/csv;charset=utf-8");
    });
    $("btn-account-names-import").addEventListener("click", () => $("account-names-file").click());
    $("account-names-file").addEventListener("change", (e) => {
      const f = e.target.files && e.target.files[0];
      if (!f) return;
      const rd = new FileReader();
      rd.onload = () => { root.MapperAccounts.importCsv(String(rd.result || ""), state.model); refreshAfterLabel(); };
      rd.readAsText(f);
      e.target.value = "";
    });

    if (root.MapperIconPack) {
      const packBtn = $("btn-icon-pack"), clearBtn = $("btn-icon-pack-clear"), packFile = $("icon-pack-file");
      const refreshPackUi = () => {
        const n = root.MapperIconPack.loaded().length;
        packBtn.textContent = n ? "Official AWS icons loaded (" + n + ")" : "Load official AWS icon pack";
        clearBtn.style.display = n ? "" : "none";
        if (state.layout && state.activeTab === "diagram") renderAllDiagram();
      };
      root.MapperIconPack.onChange(refreshPackUi);
      packBtn.addEventListener("click", () => packFile.click());
      packFile.addEventListener("change", async (e) => {
        const f = e.target.files && e.target.files[0];
        if (!f) return;
        try { await root.MapperIconPack.loadZip(await f.arrayBuffer()); }
        catch (err) { alert("Could not load the icon pack: " + (err && err.message ? err.message : err)); }
        e.target.value = "";
      });
      clearBtn.addEventListener("click", () => root.MapperIconPack.clear());
      root.MapperIconPack.restore();
    }

    $("btn-exp-csv").addEventListener("click", () => {
      if (!state.model) return;
      const csv = root.MapperExports.buildCsvInventory(state.model);
      root.MapperExports.triggerDownload("aws-inventory.csv", csv, "text/csv;charset=utf-8");
    });
    $("btn-exp-redacted").addEventListener("click", () => {
      if (!state.bundles.length) return;
      const red = root.MapperExports.redactBundles(state.bundles);
      root.MapperExports.triggerDownload("aws-bundles-redacted.json", JSON.stringify(red, null, 2), "application/json;charset=utf-8");
    });
    $("btn-exp-raw").addEventListener("click", () => {
      if (!state.bundles.length) return;
      const payload = state.bundles.length === 1 ? state.bundles[0] : state.bundles;
      root.MapperExports.triggerDownload("aws-bundles-raw.json", JSON.stringify(payload, null, 2), "application/json;charset=utf-8");
    });

    // Collect screen (Launcher mode)
    document.querySelectorAll('input[name="collect-partition"]').forEach((r) => {
      r.addEventListener("change", () => populateRegionCheckboxes(r.value));
    });
    $("collect-all-regions").addEventListener("change", () => {
      if ($("collect-all-regions").checked) {
        document.querySelectorAll('input[name="collect-region"]').forEach((c) => { c.checked = true; });
      }
    });
    document.querySelectorAll('input[name="auth-mode"]').forEach((r) => {
      r.addEventListener("change", () => {
        const isPortal = r.value === "portal";
        $("auth-portal-panel").style.display = isPortal ? "" : "none";
        $("auth-profile-panel").style.display = isPortal ? "none" : "";
      });
    });

    $("collect-cred-block").addEventListener("input", (e) => {
      const parsed = parsePortalCredentials(e.target.value);
      const box = $("cred-parse-status");
      clearEl(box);
      if (!e.target.value.trim()) return;
      const parts = [];
      parts.push("Format: " + parsed.format);
      parts.push("Access Key ID: " + (parsed.accessKeyId ? "detected" : "missing"));
      parts.push("Secret Key: " + (parsed.secretAccessKey ? "detected" : "missing"));
      parts.push("Session Token: " + (parsed.sessionToken ? "detected" : "none"));
      const div = document.createElement("div");
      div.className = "alert " + (parsed.warnings.length ? "warn" : "ok");
      div.textContent = parts.join(" · ") + (parsed.warnings.length ? " — " + parsed.warnings.join(" ") : "");
      box.appendChild(div);
    });

    $("btn-clear-creds").addEventListener("click", () => {
      $("collect-cred-block").value = "";
      clearEl($("cred-parse-status"));
    });

    $("btn-test-conn").addEventListener("click", async () => {
      const out = $("collect-feedback");
      setAlert(out, "warn", "Testing read-only connection (sts get-caller-identity)...");
      try {
        const res = await apiCall("POST", "/api/test-connection", buildAuthPayload());
        if (res.ok) {
          setAlert(out, "ok", "Connected! Account: " + res.accountId + " · Partition: " + res.partition + " · Caller: " + res.arn);
        } else {
          const msg = res.expired
            ? "Your temporary session token has expired. Copy fresh credentials from your AWS access portal."
            : ("Connection failed: " + (res.error || "Unknown error"));
          setAlert(out, "err", msg);
        }
      } catch (err) {
        setAlert(out, "err", "Request error: " + String(err));
      }
    });

    $("btn-start-collect").addEventListener("click", async () => {
      const out = $("collect-feedback");
      const allSelected = $("collect-all-regions").checked;
      // Send no explicit regions when collecting all, otherwise the collector gives the explicit list priority.
      const regions = allSelected ? [] : Array.from(document.querySelectorAll('input[name="collect-region"]:checked')).map((c) => c.value);
      if (!allSelected && regions.length === 0) {
        setAlert(out, "warn", "Select at least one region, or check All enabled regions.");
        return;
      }
      const body = Object.assign(buildAuthPayload(), {
        regions,
        allRegions: $("collect-all-regions").checked,
        includeSecurityGroups: $("collect-inc-sg").checked,
        includeInstances: $("collect-inc-inst").checked,
        includeResolver: $("collect-inc-res").checked,
      });
      pendingAccountName = detectAccountName($("collect-account-name") ? $("collect-account-name").value : "", $("collect-cred-block").value);
      $("btn-start-collect").disabled = true;
      setAlert(out, "warn", "Starting read-only collection...");
      try {
        const res = await apiCall("POST", "/api/collect/start", body);
        // Clear pasted credentials from the UI textarea immediately once handed to the local server
        $("collect-cred-block").value = "";
        clearEl($("cred-parse-status"));
        if (!res.ok) {
          $("btn-start-collect").disabled = false;
          setAlert(out, "err", res.error || "Failed to start collection.");
          return;
        }
        if (state.pollTimer) clearInterval(state.pollTimer);
        state.pollTimer = setInterval(async () => {
          try {
            const p = await apiCall("GET", "/api/collect/progress");
            $("collect-progress-fill").style.width = (p.percent || 0) + "%";
            $("collect-log").textContent = asList(p.logs).join("\n");
            if (p.status === "done") {
              clearInterval(state.pollTimer);
              state.pollTimer = null;
              $("btn-start-collect").disabled = false;
              const r = await apiCall("GET", "/api/collect/result");
              if (r.ok && r.bundle) {
                const friendly = pendingAccountName;
                pendingAccountName = "";
                if (friendly) r.bundle.friendlyName = friendly;
                state.bundles = root.MapperParser.mergeBundles(state.bundles, root.MapperParser.normalizeBundle(r.bundle));
                rebuildModel();
                setAlert(out, "ok", "Collected account " + root.MapperAccounts.label(r.bundle.accountId, state.model) + "! Switched to Diagram (you can collect another account to add it to this map).");
                switchTab("diagram");
                fitDiagram();
              }
            } else if (p.status === "error") {
              clearInterval(state.pollTimer);
              state.pollTimer = null;
              $("btn-start-collect").disabled = false;
              setAlert(out, "err", "Collection error: " + (p.error || "Unknown error"));
            }
          } catch (e) {
            clearInterval(state.pollTimer);
            state.pollTimer = null;
            $("btn-start-collect").disabled = false;
            setAlert(out, "err", "Lost connection to local server: " + String(e));
          }
        }, 450);
      } catch (err) {
        $("btn-start-collect").disabled = false;
        setAlert(out, "err", "Failed to start collection: " + String(err));
      }
    });

    $("btn-stop-server").addEventListener("click", async () => {
      try {
        await apiCall("POST", "/api/shutdown", {});
        setAlert($("collect-feedback"), "ok", "Local server stopped. You can still use this tab as an offline viewer or close it.");
        $("btn-stop-server").disabled = true;
      } catch {}
    });
  }

  document.addEventListener("DOMContentLoaded", () => {
    wireEvents();
    rebuildModel();
    initLauncherMode();
  });
})(window);
