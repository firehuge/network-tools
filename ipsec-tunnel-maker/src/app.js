/* IPSEC Tunnel Maker UI. Depends on ITM (core.js) and ITM_SAMPLES (samples.js). */
(function () {
  "use strict";
  const I = window.ITM, SAMPLES = window.ITM_SAMPLES;
  const $ = (s) => document.querySelector(s);
  const el = (tag, attrs, ...children) => {
    const e = document.createElement(tag);
    for (const [k, v] of Object.entries(attrs || {})) {
      if (k === "class") e.className = v;
      else if (k === "text") e.textContent = v;
      else if (k.startsWith("on")) e.addEventListener(k.slice(2), v);
      else if (v !== false && v !== null && v !== undefined) e.setAttribute(k, v === true ? "" : v);
    }
    for (const c of children.flat()) if (c !== null && c !== undefined) e.append(c.nodeType ? c : document.createTextNode(String(c)));
    return e;
  };

  let model = I.importModel(JSON.stringify(SAMPLES["forti-palo-bp"].model));
  let psk = "";
  const vendorMemory = [{}, {}]; // per side: fields the user edited for each vendor (memory only)
  let imports = []; // parsed backups, memory only
  let curSide = 0, curKind = "cli";
  const VENDORS = [["fortigate", "FortiGate (FortiOS 7.4)"], ["panos", "Palo Alto firewall (PAN-OS)"], ["panorama", "Palo Alto via Panorama"], ["ftd", "Cisco FTD (FDM)"], ["iosxe", "Cisco IOS XE (Catalyst 8000V)"], ["routeros", "MikroTik RouterOS 7 (CHR)"], ["vyos", "VyOS (1.4+ / rolling)"], ["pfsense", "pfSense (CE / Plus)"], ...((I.EXT && I.EXT.vendors) || [])];
  const vkey = (v) => (v === "panorama" || v === "scm" ? "panos" : v);
  const PH = (I.EXT && I.EXT.placeholders) || {}; // placeholders registered by vendor modules
  const isPan = (v) => v === "panos" || v === "panorama" || v === "scm";
  const CLOUD_OPTION = ["cloud", "Cloud / SASE provider (AWS, Azure, Google, Oracle, IBM, Zscaler, Prisma)"];
  // Display name of a side: site name, then the user's device label, then the vendor (or cloud provider) label.
  const vendorLabel = (s) => (s.vendor === "cloud" && I.PROVIDERS && I.PROVIDERS[s.provider] ? I.PROVIDERS[s.provider].label : I.VENDOR_LABELS[s.vendor] || s.vendor);
  const sideName = (s) => [s.siteName, s.label || vendorLabel(s)].filter(Boolean).join(" · ");
  const isCloud = () => model.sides[1].vendor === "cloud";

  // ---------- dark mode (only remembered preference)
  try { if (localStorage.getItem("itm-dark") === "1") document.body.classList.add("dark"); } catch (e) { /* storage may be blocked */ }
  $("#btn-dark").addEventListener("click", () => {
    document.body.classList.toggle("dark");
    try { localStorage.setItem("itm-dark", document.body.classList.contains("dark") ? "1" : "0"); } catch (e) { /* ignore */ }
  });
  $("#btn-help").addEventListener("click", () => $("#help").showModal());
  // ---------- version (no network update checks: the link only opens the page)
  document.querySelectorAll("[data-version]").forEach((n) => { n.textContent = `IPSEC Tunnel Maker ${I.VERSION} (built ${I.BUILD_DATE})`; });
  document.querySelectorAll("a[data-latest]").forEach((a) => { a.href = I.LATEST_URL; });
  $("#btn-help-close").addEventListener("click", () => $("#help").close());

  // ---------- examples gallery and built-in samples
  const G = window.ITM_GALLERY;
  function loadSample(k) {
    const s = SAMPLES[k]; if (!s) return;
    model = I.importModel(JSON.stringify(s.model)); vendorMemory[0] = {}; vendorMemory[1] = {}; fillForm(); update();
  }
  function loadPreset(id) {
    const p = G && G.byId(id); if (!p) return;
    model = G.modelOf(p); vendorMemory[0] = {}; vendorMemory[1] = {}; fillForm(); update();
  }
  function fillDeviceSelect(sel, values, current) {
    const cur = current || "";
    sel.textContent = "";
    sel.append(el("option", { value: "", text: "All" }));
    values.forEach((v) => sel.append(el("option", { value: v, text: v, selected: v === cur || undefined })));
    sel.value = values.includes(cur) ? cur : "";
  }
  function renderGallery() {
    if (!G) return;
    const q = $("#gallery-q").value, first = $("#gallery-first").value, second = $("#gallery-second").value;
    fillDeviceSelect($("#gallery-first"), G.firstDevices(), first);
    fillDeviceSelect($("#gallery-second"), G.secondDevices(null, $("#gallery-first").value), second);
    const rows = G.filter(null, { q, first: $("#gallery-first").value, second: $("#gallery-second").value });
    $("#gallery-count").textContent = rows.length + " of " + G.catalog().length + " presets";
    const list = $("#gallery-list"); list.textContent = "";
    rows.forEach((p) => {
      const badges = [
        el("span", { class: "badge " + String(p.code || "s").toLowerCase(), text: p.status }),
        el("span", { class: "badge", text: p.scenario }),
      ];
      const lim = (p.limitations || []).length
        ? el("ul", { class: "glim muted" }, p.limitations.map((x) => el("li", { text: x })))
        : null;
      const load = el("button", { type: "button", class: "primary", text: "Load", onclick: () => { loadPreset(p.id); $("#gallery").close(); } });
      list.append(el("div", { class: "gcard", "data-id": p.id },
        el("div", { class: "gmeta" },
          el("h3", { text: p.aLabel + "  ↔  " + p.bLabel }),
          el("div", null, badges),
          p.statusDetail ? el("div", { class: "muted", text: p.statusDetail }) : null,
          lim),
        load));
    });
  }
  $("#btn-examples").addEventListener("click", () => { renderGallery(); $("#gallery").showModal(); $("#gallery-q").focus(); });
  $("#btn-gallery-close").addEventListener("click", () => $("#gallery").close());
  ["#gallery-q"].forEach((s) => $(s).addEventListener("input", renderGallery));
  ["#gallery-first", "#gallery-second"].forEach((s) => $(s).addEventListener("change", renderGallery));

  // ---------- shared fields
  const fillSel = (sel, vals, fmt) => { sel.textContent = ""; vals.forEach((v) => sel.append(el("option", { value: String(v), text: fmt ? fmt(v) : String(v) }))); };
  fillSel($("#c-ike-enc"), I.ENC); fillSel($("#c-esp-enc"), I.ENC);
  fillSel($("#c-ike-integ"), I.INTEG); fillSel($("#c-esp-integ"), I.INTEG.concat(["none"]));
  fillSel($("#c-ike-dh"), I.DH, (g) => "group " + g); fillSel($("#c-esp-pfs"), I.DH, (g) => "group " + g);
  const splitList = (s) => String(s || "").split(/[\s,;]+/).map((x) => x.trim()).filter(Boolean);

  function fillForm() {
    $("#t-name").value = model.name; $("#t-profile").value = model.profile; $("#t-routing").value = model.routing.type;
    $("#t-mgmt").value = (model.mgmtNets || []).join(", "); $("#t-natt").value = String(!!model.natT); $("#t-dpd").value = String(!!model.dpd); $("#t-exist").value = String(!!model.existingTunnel); $("#t-nat").value = String(!!model.natExempt);
    const c = model.custom;
    $("#c-ike-enc").value = c.ike.enc; $("#c-ike-integ").value = c.ike.integ; $("#c-ike-dh").value = String(c.ike.dh); $("#c-ike-life").value = c.ike.life;
    $("#c-esp-enc").value = c.esp.enc; $("#c-esp-integ").value = c.esp.integ; $("#c-esp-pfs").value = String(c.esp.pfs); $("#c-esp-life").value = c.esp.life;
    $("#t-prefix").value = String(model.itmPrefix !== false); $("#t-sitenaming").value = String(model.siteNaming !== false);
    $("#t-cis").value = model.cis || "off";
    $("#t-ike").value = model.ikeVersion === "ikev1" ? "ikev1" : "ikev2";
    $("#b-asa").value = model.routing.bgp.asA; $("#b-asb").value = model.routing.bgp.asB; $("#b-adv").value = String(!!model.routing.bgp.advertise);
    buildSide(0); buildSide(1);
  }
  function readShared() {
    model.name = $("#t-name").value.trim(); model.profile = $("#t-profile").value; model.routing.type = $("#t-routing").value;
    model.mgmtNets = splitList($("#t-mgmt").value); model.natT = $("#t-natt").value === "true"; model.dpd = $("#t-dpd").value === "true"; model.existingTunnel = $("#t-exist").value === "true"; model.natExempt = $("#t-nat").value === "true";
    model.custom = {
      ike: { enc: $("#c-ike-enc").value, integ: $("#c-ike-integ").value, dh: +$("#c-ike-dh").value, life: +$("#c-ike-life").value || 28800 },
      esp: { enc: $("#c-esp-enc").value, integ: $("#c-esp-integ").value, pfs: +$("#c-esp-pfs").value, life: +$("#c-esp-life").value || 3600 },
    };
    model.routing.bgp = { asA: +$("#b-asa").value, asB: +$("#b-asb").value, advertise: $("#b-adv").value === "true" };
    model.itmPrefix = $("#t-prefix").value === "true"; model.siteNaming = $("#t-sitenaming").value === "true";
    model.cis = $("#t-cis").value;
    model.ikeVersion = $("#t-ike").value === "ikev1" ? "ikev1" : "ikev2";
  }
  ["#t-name", "#t-mgmt", "#c-ike-life", "#c-esp-life", "#b-asa", "#b-asb"].forEach((s) => $(s).addEventListener("input", () => { readShared(); update(); }));
  ["#t-profile", "#t-ike", "#t-routing", "#t-natt", "#t-dpd", "#t-exist", "#t-nat", "#c-ike-enc", "#c-ike-integ", "#c-ike-dh", "#c-esp-enc", "#c-esp-integ", "#c-esp-pfs", "#b-adv", "#t-prefix", "#t-sitenaming", "#t-cis"].forEach((s) => $(s).addEventListener("change", () => { readShared(); update(); }));

  // ---------- PSK (memory only)
  $("#t-psk").addEventListener("input", (e) => { psk = e.target.value; update(); });
  $("#btn-genpsk").addEventListener("click", () => {
    const abc = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789";
    const buf = new Uint32Array(40); crypto.getRandomValues(buf);
    psk = Array.from(buf, (x) => abc[x % abc.length]).join(""); $("#t-psk").value = psk; update();
  });
  $("#btn-showpsk").addEventListener("click", () => { const f = $("#t-psk"); f.type = f.type === "password" ? "text" : "password"; });
  $("#t-pskout").addEventListener("change", update);

  // ---------- side cards
  function field(i, key, label, termKey, opts) {
    const s = model.sides[i];
    const id = `s${i}-${key}`;
    let input;
    if (opts && opts.options) {
      input = el("select", { id });
      opts.options.forEach(([v, t]) => input.append(el("option", { value: v, text: t })));
      input.value = String(opts.get ? opts.get(s) : s[key] ?? "");
    } else {
      input = el("input", { id, list: opts && opts.list ? opts.list : null, placeholder: (opts && opts.ph) || "" });
      input.value = opts && opts.get ? opts.get(s) : (s[key] ?? "");
    }
    input.addEventListener(input.tagName === "SELECT" ? "change" : "input", () => {
      const v = input.value;
      if (opts && opts.set) opts.set(s, v); else s[key] = v;
      if (opts && opts.rebuild) { buildSide(i); }
      else if (I.VENDOR_FIELDS.includes(key)) (vendorMemory[i][s.vendor] = vendorMemory[i][s.vendor] || {})[key] = model.sides[i][key];
      update();
    });
    const term = termKey ? el("span", { class: "term", text: (I.TERMS[termKey] || {})[vkey(s.vendor)] || "" }) : null;
    return el("label", { class: "f" }, label, term, input);
  }
  function datalists(i) {
    // suggestions from imported backups assigned to this side
    const imp = imports.filter((x) => x.side === i);
    const mk = (id, vals) => { const d = el("datalist", { id }); [...new Set(vals)].forEach((v) => d.append(el("option", { value: v }))); return d; };
    return [
      mk(`dl${i}-if`, imp.flatMap((x) => x.interfaces.map((f) => f.name))),
      mk(`dl${i}-ip`, imp.flatMap((x) => x.interfaces.filter((f) => f.ip).map((f) => f.ip))),
      mk(`dl${i}-zone`, imp.flatMap((x) => x.zones.map((z) => z.name))),
      mk(`dl${i}-vr`, imp.flatMap((x) => (x.vrs || []).map((v) => v.name))),
      mk(`dl${i}-tpl`, imp.flatMap((x) => (x.templates || []).map((t) => t.name))),
      mk(`dl${i}-ts`, imp.flatMap((x) => (x.templateStacks || []).map((t) => t.name))),
      mk(`dl${i}-dg`, imp.flatMap((x) => x.deviceGroups || [])),
      mk(`dl${i}-vdom`, imp.flatMap((x) => x.vdoms || [])),
    ];
  }
  function setVendor(i, v) {
    const cur = model.sides[i];
    if (v === "cloud") { if (cur.vendor !== "cloud") { vendorMemory[i].__onprem = cur; model.sides[1] = I.cloudSide("aws"); model.routing.bgp.asB = I.cloudAsn("aws"); $("#b-asb").value = model.routing.bgp.asB; } }
    else if (cur.vendor === "cloud") { const back = vendorMemory[i].__onprem; model.sides[i] = back && back.vendor === v ? back : I.switchVendor(back || I.defaultModel().sides[1], v, vendorMemory[i]); }
    else model.sides[i] = I.switchVendor(cur, v, vendorMemory[i]);
    buildSide(i);
  }
  function buildCloudSide(i) {
    const box = $(`#side-${i}`), s = model.sides[i], prov = I.PROVIDERS[s.provider];
    const provOpts = Object.entries(I.PROVIDERS).map(([k, p]) => [k, `${p.label}${p.kind === "internet-forwarding" ? " (internet forwarding)" : ""}`]);
    const g = el("div", { class: "grid" },
      field(i, "vendor", "Vendor", null, { options: VENDORS.concat([CLOUD_OPTION]), set: (x, v) => setVendor(i, v) }),
      field(i, "provider", "Cloud / SASE provider", null, { options: provOpts, set: (x, v) => { const n = I.cloudSide(v); n.siteName = x.siteName; model.sides[i] = n; model.routing.bgp.asB = I.cloudAsn(v); $("#b-asb").value = model.routing.bgp.asB; if (!I.PROVIDERS[v].routing.includes(model.routing.type)) { model.routing.type = I.PROVIDERS[v].routing[0]; $("#t-routing").value = model.routing.type; } buildSide(i); } }),
      field(i, "variant", "Gateway type", null, { options: Object.entries(prov.variants), set: (x, v) => { const n = I.cloudSide(x.provider, v); n.siteName = x.siteName; n.localNets = x.localNets; model.sides[i] = n; if (x.provider === "gcp") { model.routing.type = v === "classic" ? "static" : "bgp"; $("#t-routing").value = model.routing.type; } buildSide(i); } }),
      field(i, "siteName", "Site / customer name (optional, drives object names)", null, { ph: "e.g. Acme HQ" }),
      ...(prov.kind === "internet-forwarding" ? [
        field(i, "credentialType", "VPN credential type", null, { options: [["IP", "IP address (static IP)"], ["UFQDN", "User FQDN"]], rebuild: true }),
        ...(s.credentialType === "UFQDN" ? [field(i, "ufqdn", "UFQDN (user@domain)", null, { ph: "branch1@example.com" })] : []),
      ] : [field(i, "localNets", `Networks in ${prov.short}`, "selectors", { get: (x) => (x.localNets || []).join(", "), set: (x, v) => { x.localNets = splitList(v); } })]),
      ...(s.provider === "azure" && s.variant !== "active-standby" ? [field(i, "bgpLoopback", "On-prem BGP loopback (Azure active-active)", null, { ph: "169.254.21.250/32" })] : []),
    );
    const tbox = el("div", { class: "tunnels" });
    s.tunnels.forEach((t, k) => tbox.append(el("div", { class: "grid tun" },
      el("b", { text: `Tunnel ${k + 1}` }),
      tfield(i, k, "publicIp", `${prov.short} public IP`, "203.0.113.10"),
      tfield(i, k, "inside", "Inside /30 (cloud .1, you .2)", "169.254.100.0/30"),
      tfield(i, k, "onpremIp", "Your public IP (blank = underlay)", ""),
      t.psk ? el("span", { class: "muted psk-mask", text: `imported PSK ${"•".repeat(8)} (memory only)` }) : null)));
    const n = s.tunnels.length, allowed = prov.tunnels.allowed;
    tbox.append(el("div", { class: "row" },
      el("button", { type: "button", id: `s${i}-add-tunnel`, disabled: !allowed.some((a) => a > n) || null, text: "＋ Add tunnel", onclick: () => { s.tunnels.push(I.cloudTunnelDefault(s.provider, s.tunnels.length)); buildSide(i); update(); } }),
      el("button", { type: "button", id: `s${i}-del-tunnel`, disabled: n <= 1 || null, text: "－ Remove last tunnel", onclick: () => { s.tunnels.pop(); buildSide(i); update(); } }),
      el("span", { class: "muted", text: prov.tunnels.note })));
    box.append(el("div", { class: "sideh" }, el("h2", { id: `side-h${i}`, text: sideName(s) })), g, tbox);
  }
  function tfield(i, k, key, label, ph) {
    const s = model.sides[i], input = el("input", { id: `s${i}-t${k}-${key}`, placeholder: ph });
    input.value = s.tunnels[k][key] || "";
    input.addEventListener("input", () => { const v = input.value.trim(); if (v) s.tunnels[k][key] = v; else delete s.tunnels[k][key]; if (k === 0 && key === "publicIp") s.underlayIp = `${v}/32`; if (k === 0 && key === "inside") s.tunnelIp = v; update(); });
    return el("label", { class: "f" }, label, input);
  }
  function buildSide(i) {
    if (model.sides[i].vendor === "cloud") { $(`#side-${i}`).textContent = ""; return buildCloudSide(i); }
    const box = $(`#side-${i}`); box.textContent = "";
    const s = model.sides[i];
    const capOpts = Object.entries(I.CAPS).filter(([, c]) => c.vendor === vkey(s.vendor)).map(([k, c]) => [k, c.label]);
    if (!capOpts.some(([k]) => k === s.caps)) s.caps = I.DEFAULT_CAPS[s.vendor];
    const lb = s.testLoopback || {};
    const g = el("div", { class: "grid" },
      field(i, "vendor", "Vendor", null, { options: i === 1 ? VENDORS.concat([CLOUD_OPTION]) : VENDORS, set: (x, v) => setVendor(i, v) }),
      ...(isPan(s.vendor) && I.PAN_MODES ? [field(i, "mgmtMode", "Management mode", null, { options: I.PAN_MODES.map(([k, t]) => [k, t]), rebuild: true, get: (x) => I.panModeOf(x), set: (x, v) => { x.vendor = I.PAN_MODES.find((p) => p[0] === v)[2]; } })] : []),
      field(i, "caps", "Capability (what this device accepts)", null, { options: capOpts }),
      field(i, "label", "Device label (optional)", null, { ph: I.VENDOR_LABELS[s.vendor] || s.vendor }),
      field(i, "siteName", "Site / customer name (optional, drives object names)", null, { ph: "e.g. Acme HQ" }),
      field(i, "underlayIf", "Underlay interface", "underlay", { list: `dl${i}-if`, ph: PH[s.vendor] ? PH[s.vendor].underlayIf : s.vendor === "ftd" ? "outside" : s.vendor === "iosxe" ? "GigabitEthernet2" : s.vendor === "routeros" ? "ether2" : s.vendor === "vyos" ? "eth1" : s.vendor === "pfsense" ? "lan" : "ethernet1/1" }),
      field(i, "underlayIp", "Underlay address / prefix", null, { list: `dl${i}-ip`, ph: "198.51.100.1/30" }),
      field(i, "tunnelIf", s.vendor === "ftd" ? "Tunnel ID (VTI)" : "Tunnel interface", "tunnelIf", { ph: PH[s.vendor] ? PH[s.vendor].tunnelIf : s.vendor === "fortigate" ? "same as tunnel name, max 15 chars" : s.vendor === "ftd" ? "1" : s.vendor === "iosxe" ? "Tunnel10" : s.vendor === "routeros" ? "ITM-T10 (bridge that holds the /30)" : s.vendor === "vyos" ? "vti10" : s.vendor === "pfsense" ? "ipsec1" : "tunnel.10" }),
      field(i, "tunnelIp", "Tunnel address / prefix (/30)", null, { ph: "169.254.10.1/30" }),
      field(i, "localNets", "Protected networks behind this side", "selectors", { get: (x) => (x.localNets || []).join(", "), set: (x, v) => { x.localNets = splitList(v); } }),
      field(i, "lbName", "Test loopback name (optional)", null, { get: () => lb.name || "", set: (x, v) => { x.testLoopback = Object.assign({}, x.testLoopback || {}, { name: v.trim() }); if (!v.trim() && !(x.testLoopback.ip || "").trim()) x.testLoopback = null; } }),
      field(i, "lbIp", "Test loopback address", null, { get: () => lb.ip || "", set: (x, v) => { x.testLoopback = Object.assign({}, x.testLoopback || {}, { ip: v.trim() }); if (!v.trim() && !(x.testLoopback.name || "").trim()) x.testLoopback = null; } }),
    );
    if (s.vendor === "fortigate") g.append(
      field(i, "vdom", "VDOM", "vr", { list: `dl${i}-vdom`, ph: "root" }),
      field(i, "lanIf", "LAN interface for policies (if no loopback)", "zone", { list: `dl${i}-if` }),
      field(i, "bgpRouterId", "BGP router ID (blank = tunnel address)", null, { ph: "e.g. loopback address" }),
      field(i, "blackhole", "Blackhole routes for remote networks", null, { options: [["true", "Yes (recommended)"], ["false", "No"]], get: (x) => String(x.blackhole !== false), set: (x, v) => { x.blackhole = v === "true"; } }),
    );
    if (isPan(s.vendor)) g.append(
      field(i, "vr", "Virtual router", "vr", { list: `dl${i}-vr`, ph: "default" }),
      field(i, "vsys", "vsys", null, { ph: "vsys1" }),
      field(i, "multiVsys", "Multi-vsys firewall", null, { options: [["false", "No"], ["true", "Yes"]], get: (x) => String(!!x.multiVsys), set: (x, v) => { x.multiVsys = v === "true"; } }),
      field(i, "zoneLan", "LAN zone", "zone", { list: `dl${i}-zone`, ph: "trust" }),
      field(i, "zoneVpn", "VPN zone (created if new)", "zone", { list: `dl${i}-zone`, ph: "<name>-VPN" }),
      field(i, "mgmtProfile", "Ping-only management profile", null, { ph: "ITM-PING" }),
    );
    if (s.vendor === "panorama") g.append(
      field(i, "template", "Template", null, { list: `dl${i}-tpl` }),
      field(i, "templateStack", "Template stack", null, { list: `dl${i}-ts` }),
      field(i, "deviceGroup", "Device group", null, { list: `dl${i}-dg` }),
      field(i, "deviceSerial", "Firewall serial (optional, checked against the imported Panorama)", null, { ph: "000000000001" }),
      field(i, "panoramaVersion", "Panorama PAN-OS version", null, { ph: "11.1.6" }),
      field(i, "osVersion", "Firewall PAN-OS version", null, { ph: "11.1.4" }),
    );
    if (s.vendor === "scm") g.append(
      field(i, "folder", "SCM folder", null, { ph: "e.g. Branch-East (not All Firewalls)" }),
      field(i, "snippet", "SCM snippet (optional, instead of the folder)", null, { ph: "blank = configure in the folder" }),
      field(i, "deviceSerial", "Firewall serial (optional)", null, { ph: "000000000001" }),
      field(i, "osVersion", "Firewall PAN-OS version", null, { ph: "11.1.4" }),
    );
    if (s.vendor === "asa") g.append(
      field(i, "policyBased", "Tunnel type", null, { options: [["false", "Route-based (VTI, 9.8+)"], ["true", "Policy-based (crypto map)"]], get: (x) => String(!!x.policyBased), set: (x, v) => { x.policyBased = v === "true"; } }),
      field(i, "zoneLan", "Inside interface (nameif)", "zone", { ph: "inside" }),
    );
    if (s.vendor === "unifi" || s.vendor === "edgerouter") g.append(
      field(i, "policyBased", "Tunnel type", null, { options: [["false", "Route-based (VTI)"], ["true", "Policy-based (selectors)"]], get: (x) => String(!!x.policyBased), set: (x, v) => { x.policyBased = v === "true"; } }),
      ...(s.vendor === "edgerouter" ? [field(i, "blackhole", "Blackhole routes for remote networks", null, { options: [["true", "Yes (recommended)"], ["false", "No"]], get: (x) => String(x.blackhole !== false), set: (x, v) => { x.blackhole = v === "true"; } })] : []),
    );
    if (s.vendor === "junos" || s.vendor === "checkpoint" || s.vendor === "sophos" || s.vendor === "sonicwall" || s.vendor === "forcepoint" || s.vendor === "barracuda") g.append(
      field(i, "zoneLan", "LAN zone / interface", "zone", { ph: { junos: "trust", checkpoint: "(access rule source)", sophos: "LAN", sonicwall: "LAN", forcepoint: "(policy source)", barracuda: "(rule source)" }[s.vendor] }),
      ...(s.vendor === "junos" ? [field(i, "zoneVpn", "VPN zone (created if new)", "zone", { ph: "<name>-VPN" })] : []),
    );
    if (s.vendor === "iosxe") g.append(
      field(i, "vrf", "VRF (blank = global)", "vr", { ph: "global" }),
      field(i, "ikePolicy", "Existing IKEv2 policy to join (second tunnel from the same address)", null, { ph: "blank = create <name>-POL" }),
      field(i, "blackhole", "Null0 routes for remote networks", null, { options: [["true", "Yes (recommended)"], ["false", "No"]], get: (x) => String(x.blackhole !== false), set: (x, v) => { x.blackhole = v === "true"; } }),
    );
    if (s.vendor === "routeros" || s.vendor === "vyos" || s.vendor === "pfsense") g.append(
      field(i, "blackhole", "Blackhole routes for remote networks", null, { options: [["true", "Yes (recommended)"], ["false", "No"]], get: (x) => String(x.blackhole !== false), set: (x, v) => { x.blackhole = v === "true"; } }),
    );
    if (s.vendor === "ftd") g.append(field(i, "zoneLan", "Inside zone", "zone", { ph: "inside_zone" }), field(i, "zoneVpn", "VPN zone", "zone", { ph: "VPN" }));
    box.append(el("div", { class: "sideh" }, el("h2", { id: `side-h${i}`, text: sideName(s) })), g, ...datalists(i));
  }

  // ---------- render
  let lastOut = null;
  function update() {
    $("#custom-crypto").hidden = model.profile !== "custom";
    $("#t-cis").disabled = model.profile !== "best-practice";
    model.sides.forEach((s, i) => showGuide(i));
    $("#bgp-fields").hidden = model.routing.type !== "bgp";
    model.sides.forEach((s, i) => { const h = $(`#side-h${i}`); if (h) h.textContent = sideName(s); });
    $("#b-asa-l").textContent = `BGP AS, ${sideName(model.sides[0])}`; $("#b-asb-l").textContent = `BGP AS, ${sideName(model.sides[1])}`;
    const pskOut = $("#t-pskout").checked, usePsk = pskOut && psk ? psk : undefined;
    let res;
    try { res = I.renderAll(model, { psk: usePsk, pskOut, ctx: { pskLength: psk.length, imports } }); }
    catch (e) { $("#checks").textContent = ""; $("#checks").append(el("div", { class: "chk error" }, el("b", { text: "error" }), String(e.message || e))); $("#out").textContent = ""; return; }
    const cs = I.cryptoSummary(model);
    $("#crypto-summary").textContent = `Effective crypto: ${cs.ike} | ${cs.esp}\nFortiGate: phase1 proposal ${cs.forti.p1}, phase2 proposal ${cs.forti.p2}\nPAN-OS: IKE crypto ${cs.pan.ike}; IPSec crypto ${cs.pan.esp}\nCisco FTD: IKEv2 policy ${cs.ftd.ike}; IPsec proposal ${cs.ftd.esp}` + model.sides.filter((x) => I.CAPS[x.caps] && I.CAPS[x.caps].note && I.EXT && I.EXT.renderers[x.vendor] && x.vendor !== "panorama").map((x) => `\n${sideName(x)}: ${I.CAPS[x.caps].note}`).join("");
    document.querySelectorAll("[data-term]").forEach((n) => { const t = I.TERMS[n.dataset.term]; n.textContent = model.sides.map((s) => `${sideName(s)}: ${t[vkey(s.vendor)] || "-"}`).join(" | "); });
    // checks
    const box = $("#checks"); box.textContent = "";
    const cnt = { error: 0, warn: 0, info: 0 };
    res.checks.forEach((c) => { cnt[c.level]++; box.append(el("div", { class: `chk ${c.level}` }, el("b", { text: c.level }), c.msg, c.fix ? el("div", { class: "fix", text: "Fix: " + c.fix }) : null)); });
    const bd = $("#chk-badges"); bd.textContent = "";
    bd.append(el("span", { class: "badge r", text: `${cnt.error} errors` }), el("span", { class: "badge y", text: `${cnt.warn} warnings` }), el("span", { class: "badge g", text: `${cnt.info} notes` }));
    lastOut = res; renderTabs(); renderTerms();
  }
  const KINDS = [["cli", "CLI"], ["gui", "GUI steps"], ["api", "API"], ["terraform", "Terraform"], ["cis", "CIS"], ["verify", "Verify"], ["rollback", "Rollback"]];
  const kindLabel = (k, t, cloud) => (cloud ? { cli: "Native CLI", gui: "Console GUI", api: "API notes" }[k] || t : t);
  function renderTabs() {
    const st = $("#side-tabs"); st.textContent = "";
    lastOut.sides.forEach((r, i) => st.append(el("button", { type: "button", class: i === curSide ? "on" : "", text: tabTitle(i, r), onclick: () => { curSide = i; renderTabs(); } })));
    const kt = $("#kind-tabs"); kt.textContent = "";
    const s = model.sides[curSide], cloudTab = s.vendor === "cloud";
    const kinds = KINDS.filter(([k]) => (k !== "terraform" || cloudTab) && (k !== "cis" || lastOut.sides[curSide].cis));
    if (!kinds.some(([k]) => k === curKind)) curKind = "cli";
    kinds.forEach(([k, t]) => kt.append(el("button", { type: "button", class: k === curKind ? "on" : "", "data-kind": k, text: kindLabel(k, t, cloudTab), onclick: () => { curKind = k; renderTabs(); } })));
    const r = lastOut.sides[curSide]; const out = $("#out"); out.textContent = "";
    const API_NOTE = { junos: "Junos NETCONF <load-configuration> (set format)", asa: "ASA: no config API output; use the CLI (or ASDM)", checkpoint: "Check Point Management API (mgmt_cli / web_api) calls", sophos: "Sophos Firewall XML API (APIController) requests", sonicwall: "SonicOS API: use the CLI tab (or SonicOS API /api/sonicos with the same objects)", forcepoint: "SMC REST API notes (the CLI tab holds an smc-python script)", barracuda: "Barracuda CloudGen REST API notes", panorama: "Panorama XML API: config set calls, commit, then commit-all push", scm: "Strata Cloud Manager config API: method, path, JSON body per object, then candidate:push" };
    $("#out-note").textContent = cloudTab ? (curKind === "terraform" ? "Terraform for the cloud side (encodes the selected profile's crypto); the PSK is a sensitive variable." : curKind === "api" ? "Provider API notes (Zscaler ZIA / Strata Cloud Manager)" : (r.notes || []).join(" ")) : curKind === "api" ? (API_NOTE[s.vendor] ? API_NOTE[s.vendor] : s.vendor === "ftd" ? "Cisco FDM and FMC REST calls" : s.vendor === "iosxe" || s.vendor === "routeros" || s.vendor === "vyos" || s.vendor === "pfsense" ? "No API output for this vendor yet; use the CLI tab" : s.vendor === "fortigate" ? "FortiOS REST API v2 (Bearer token): method, path, JSON body per block" : "PAN-OS XML API: one type=config&action=set call per line") : (r.notes || []).join(" ");
    if (curKind === "gui") { const ol = el("ol", { class: "steps" }); r.gui.forEach((g) => ol.append(el("li", { text: g }))); out.append(ol); }
    else out.append(el("pre", { class: "out", text: textFor(r, curKind) || "(nothing for this vendor)" }));
  }
  // Tab title: the side's name, plus the vendor when the name is a site or device label.
  function tabTitle(i, r) {
    const s = model.sides[i], n = sideName(s), v = vendorLabel(s);
    const base = n === v ? n : `${n} (${v})`;
    return i === 0 && isCloud() ? `${base} to ${vendorLabel(model.sides[1])}` : base;
  }
  function textFor(r, k) {
    const hdr = lastOut.crypto.notes.length ? lastOut.crypto.notes.map((n) => "# " + n).join("\n") + "\n" : "";
    const fips = model.profile === "fips" ? I.fipsNotes(model).map((n) => "# " + n).join("\n") + "\n" : "";
    if (k === "gui") return r.gui.map((g, n) => `${n + 1}. ${g}`).join("\n");
    if (k === "cli") return (s => s ? fips + hdr + s : s)(r.cli);
    return r[k];
  }
  function renderTerms() {
    const box = $("#terms"); box.textContent = "";
    const t = el("table", { class: "terms" });
    t.append(el("tr", {}, el("th", { text: "Concept" }), ...model.sides.map((s) => el("th", { text: `${sideName(s)} (${vendorLabel(s)})` }))));
    const lbl = { ike: "IKE negotiation", esp: "IPsec negotiation", pfs: "Perfect forward secrecy", selectors: "Traffic selectors", tunnelIf: "Tunnel interface", underlay: "Underlay / local address", zone: "Policy attachment", dpd: "Dead peer detection", vr: "Routing table", gui: "GUI menu paths", bgp: "BGP configuration", nat: "NAT exemption" };
    for (const [k, v] of Object.entries(I.TERMS)) t.append(el("tr", {}, el("td", { text: lbl[k] || k }), ...model.sides.map((s) => el("td", { text: v[vkey(s.vendor)] || "" }))));
    box.append(t);
    // every vendor side by side (one column per vendor; vendor modules add columns through ITM.registerVendor)
    const cols = [...new Set(VENDORS.map(([k]) => vkey(k)))];
    const nameOf = (k) => (VENDORS.find((v) => vkey(v[0]) === k) || [k, k])[1];
    const det = el("details", { class: "allterms" }, el("summary", { text: `All vendors (${cols.length})` }));
    const wrap = el("div", { class: "tscroll" });
    const ta = el("table", { class: "terms" });
    ta.append(el("tr", {}, el("th", { text: "Concept" }), ...cols.map((k) => el("th", { text: nameOf(k) }))));
    for (const [k, v] of Object.entries(I.TERMS)) ta.append(el("tr", {}, el("td", { text: lbl[k] || k }), ...cols.map((c) => el("td", { text: v[c] || "" }))));
    wrap.append(ta); det.append(wrap); box.append(det);
  }
  $("#btn-copy").addEventListener("click", () => {
    const txt = curKind === "gui" ? textFor(lastOut.sides[curSide], "gui") : textFor(lastOut.sides[curSide], curKind);
    navigator.clipboard.writeText(txt || "").catch(() => {});
  });
  const download = (name, text, type) => {
    const a = el("a", { href: URL.createObjectURL(new Blob([text], { type: type || "text/plain" })), download: name });
    document.body.append(a); a.click(); setTimeout(() => { URL.revokeObjectURL(a.href); a.remove(); }, 1000);
  };
  $("#btn-dl").addEventListener("click", () => {
    const r = lastOut.sides[curSide];
    const who = I.sanitizeName(sideName(model.sides[curSide]), 40) || "side";
    download(`${I.sanitizeName(model.name, 40) || "tunnel"}-${who}-${curKind}.${curKind === "terraform" ? "tf" : "txt"}`, textFor(r, curKind) || "");
  });
  // Excel record of the whole design. The PSK (typed or imported) goes in only with the separate workbook opt-in.
  function exportXlsx() {
    const inc = $("#x-psk").checked;
    const out = I.renderAll(model, { psk: inc && psk ? psk : undefined, pskOut: inc, ctx: { pskLength: psk.length, imports } });
    const secrets = [psk, ...((model.sides[1] && model.sides[1].tunnels) || []).map((t) => t.psk)].filter((x) => x && x.length >= 4);
    const bytes = I.buildXlsx(model, out, { pskIncluded: inc, redact: inc ? [] : secrets, sideNames: model.sides.map(sideName), generatedAt: new Date() });
    const d = new Date(), ymd = `${d.getFullYear()}${String(d.getMonth() + 1).padStart(2, "0")}${String(d.getDate()).padStart(2, "0")}`;
    download(`${I.sanitizeName(I.siteStem(model) || model.name, 40) || "tunnel"}-${ymd}.xlsx`, bytes, "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet");
    return bytes;
  }
  $("#btn-xlsx").addEventListener("click", exportXlsx);
  $("#btn-save").addEventListener("click", () => download(`${model.name || "tunnel"}.itm.json`, I.exportModel(model), "application/json"));
  $("#btn-load").addEventListener("click", () => $("#fi-design").click());
  $("#fi-design").addEventListener("change", (ev) => {
    const f = ev.target.files[0]; if (!f) return;
    const r = new FileReader();
    r.onload = () => { try { model = I.importModel(String(r.result)); vendorMemory[0] = {}; vendorMemory[1] = {}; fillForm(); update(); } catch (e) { alert("Could not load design: " + e.message); } ev.target.value = ""; };
    r.readAsText(f);
  });

  // ---------- backup loading, memory only
  const MAX = 50 * 1024 * 1024;
  function readBackups(files, side) {
    [...files].forEach((f) => {
      if (f.size > MAX) { alert(`${f.name} is larger than 50 MB`); return; }
      const r = new FileReader();
      r.onload = () => {
        try {
          const text = String(r.result);
          if (I.awsFormat && I.awsFormat(text)) { importCloud(f.name, text, side); return; }
          const res = I.importBackup(f.name, text);
          res.file = f.name; res.side = side;
          const v = model.sides[side].vendor, fits = res.kind === "fortigate" ? v === "fortigate" : ["panos", "panorama", "scm"].includes(v);
          res.warn = fits ? "" : `This looks like a ${res.kind === "fortigate" ? "FortiGate" : "PAN-OS / Panorama"} file but ${sideName(model.sides[side])} is ${vendorLabel(model.sides[side])}; check the side.`;
          imports.push(res); showImports(); buildSide(0); buildSide(1); update();
        } catch (e) { alert(e.message); }
      };
      r.readAsText(f);
    });
  }
  // What to upload for each side, from that side's vendor.
  function showGuide(i) {
    const s = model.sides[i], g = I.BACKUP_GUIDE[s.vendor] || { parsed: false, file: "", how: "" };
    $(`#drop-h${i}`).textContent = `${sideName(s)} (${vendorLabel(s)}): ${g.parsed ? "upload a backup" : "export steps (not parsed)"}`;
    const box = $(`#drop-g${i}`); box.textContent = "";
    box.append(el("div", {}, el("b", { text: "File: " }), g.file || "none"), el("div", {}, el("b", { text: "How to export: " }), g.how || ""), ...(g.fills ? [el("div", {}, el("b", { text: "Fills: " }), g.fills)] : []));
  }
  // Cloud provider downloads (AWS today): fills the cloud side; PSKs stay in this tab's memory and are shown masked.
  function importCloud(file, text, side) {
    const imp = I.parseAwsConfig(text);
    model = I.applyCloudImport(model, imp);
    fillForm(); update();
    const box = $("#cloud-import"); box.textContent = "";
    box.append(el("div", { class: "imp" }, el("b", { text: file }), side === 0 ? " (dropped on side A; AWS files always fill the cloud side B)" : "", ` AWS ${imp.format} format: ${imp.tunnels.length} tunnels (${imp.tunnels.map((t) => t.publicIp).join(", ")})${imp.asOn ? `, BGP ${imp.asOn} <-> ${imp.asCloud}` : ", static"}; PSKs ${imp.tunnels.map((t) => (t.psk ? "•".repeat(8) : "none")).join(" / ")} (memory only, never saved). Tick "Put the PSK into the output" to use them. The AWS CLI tab now lists modify-vpn-tunnel-options to move AWS to the selected profile.`,
      ...(imp.notes.length ? [el("div", { class: "muted", text: imp.notes.join("; ") })] : [])));
  }
  function showImports() {
    const box = $("#imports"); box.textContent = "";
    imports.forEach((x, n) => {
      const sel = el("select", {}, el("option", { value: "0", text: sideName(model.sides[0]) }), el("option", { value: "1", text: sideName(model.sides[1]) }));
      sel.value = String(x.side);
      sel.addEventListener("change", () => { x.side = +sel.value; buildSide(0); buildSide(1); update(); });
      const facts = `${x.kind}: ${x.interfaces.length} interfaces, ${x.zones.length} zones` + (x.vrs ? `, ${x.vrs.length} virtual routers` : "") +
        (x.vdoms && x.vdoms.length ? `, VDOMs ${x.vdoms.join(", ")}` : "") + (x.templates && x.templates.length ? `, templates ${x.templates.map((t) => t.name).join(", ")}` : "") +
        (x.deviceGroups && x.deviceGroups.length ? `, device groups ${x.deviceGroups.join(", ")}` : "");
      box.append(el("div", { class: "imp" }, el("b", { text: x.file }), ` (${x.name}) `, facts, " → used for ", sel, ...(x.warn ? [el("div", { class: "muted", text: "⚠ " + x.warn })] : []),
        el("button", { type: "button", text: "Remove", onclick: () => { imports.splice(n, 1); showImports(); buildSide(0); buildSide(1); update(); } })));
    });
    $("#btn-clear").hidden = imports.length === 0;
  }
  $("#btn-clear").addEventListener("click", () => { imports = []; showImports(); buildSide(0); buildSide(1); update(); });
/* File intake shared by the tools (community feedback, Firefox drag-and-drop): a drop is accepted anywhere on the page
   (otherwise Firefox opens the dropped file in the tab), the picker is cleared after each pick so the same file can be
   chosen again, dropped files are copied before the handler returns (Firefox empties the drop data afterwards), and the
   file input is never re-created. targets: [{zone, input, onFiles}]. anywhere: index of the target that receives drops
   outside every zone (-1 = just stop the browser from opening them). */
function installFileDrop(targets, anywhere) {
  const hasFiles = (e) => { const t = e.dataTransfer && e.dataTransfer.types; return !!t && Array.prototype.indexOf.call(t, "Files") >= 0; };
  const filesOf = (dt) => {
    let f = Array.from((dt && dt.files) || []);
    if (!f.length && dt && dt.items) f = Array.from(dt.items).filter((i) => i.kind === "file").map((i) => i.getAsFile()).filter(Boolean);
    return f;
  };
  const pick = (e) => targets.find((t) => t.zone.contains(e.target)) || (anywhere >= 0 ? targets[anywhere] : null);
  const mark = (hot) => targets.forEach((t) => t.zone.classList.toggle("over", t === hot));
  ["dragenter", "dragover"].forEach((n) => document.addEventListener(n, (e) => {
    if (!hasFiles(e)) return;
    e.preventDefault();
    e.dataTransfer.dropEffect = "copy";
    mark(pick(e));
  }, true));
  document.addEventListener("dragleave", (e) => { if (hasFiles(e) && !e.relatedTarget) mark(null); }, true);
  document.addEventListener("dragend", () => mark(null), true);
  document.addEventListener("drop", (e) => {
    if (!hasFiles(e)) return;
    e.preventDefault();
    mark(null);
    const t = pick(e), f = filesOf(e.dataTransfer);
    if (t && f.length) t.onFiles(f);
  }, true);
  targets.forEach((t) => {
    t.zone.addEventListener("click", (e) => { if (e.target !== t.input && !(e.target.closest && e.target.closest("button,a,label"))) t.input.click(); });
    t.zone.addEventListener("keydown", (e) => { if (e.target === t.zone && (e.key === "Enter" || e.key === " ")) { e.preventDefault(); t.input.click(); } });
    t.input.addEventListener("click", (e) => e.stopPropagation());
    t.input.addEventListener("change", () => { const f = Array.from(t.input.files); t.input.value = ""; if (f.length) t.onFiles(f); });
  });
}
  // Drops outside either box go to side A (the message on the entry says which side it landed on; the side can be changed there).
  installFileDrop([0, 1].map((i) => ({ zone: $(`#drop-${i}`), input: $(`#fi-backup-${i}`), onFiles: (fs) => readBackups(fs, i) })), 0);

  // test hook (read-only)
  window.__itm = { get model() { return model; }, get last() { return lastOut; }, get imports() { return imports; }, get kind() { return curKind; }, exportXlsx, loadSample, loadPreset, get sampleKeys() { return Object.keys(SAMPLES); } };
  fillForm(); update();
})();
