// Topology renderer (v0.3.1-beta): nested AWS-style containers, inline AWS-style icons,
// Lucid-style yellow sticky-note talking points, per-VPC IGW badges, orthogonal polyline edges,
// hover tooltips, GWLBe/GWLB highlight, and light-mode export support.
(function (root) {
  const SVG_NS = "http://www.w3.org/2000/svg";
  function svgEl(tag, attrs, text) {
    const el = document.createElementNS(SVG_NS, tag);
    if (attrs) for (const [k, v] of Object.entries(attrs)) if (v !== undefined && v !== null) el.setAttribute(k, String(v));
    if (text !== undefined && text !== null) el.textContent = String(text);
    return el;
  }
  function trunc(str, max) { const s = String(str || ""); return s.length > max ? s.slice(0, Math.max(1, max - 1)) + "…" : s; }

  const ICON = {
    account:  { bg: "#E7157B", glyph: "acct" },
    region:   { bg: "#00A4A6", glyph: "region" },
    vpc:      { bg: "#8C4FFF", glyph: "vpc" },
    tgw:      { bg: "#8C4FFF", glyph: "tgw" },
    tgwatt:   { bg: "#8C4FFF", glyph: "tgw" },
    alb:      { bg: "#8C4FFF", glyph: "lb" },
    nlb:      { bg: "#8C4FFF", glyph: "lb" },
    clb:      { bg: "#8C4FFF", glyph: "lb" },
    gwlbe:    { bg: "#8C4FFF", glyph: "ep" },
    peering:  { bg: "#8C4FFF", glyph: "vpc" },
    dxgw:     { bg: "#8C4FFF", glyph: "dx" },
    internet: { bg: "#8C4FFF", glyph: "net" },
    onprem:   { bg: "#7D8998", glyph: "dc" },
    igw:      { bg: "#8C4FFF", glyph: "net" },
    nat:      { bg: "#8C4FFF", glyph: "nat" },
    gwlb:     { bg: "#8C4FFF", glyph: "lb" },
    vpce:     { bg: "#8C4FFF", glyph: "ep" },
    nfw:      { bg: "#DD344C", glyph: "fw" },
    nva:      { bg: "#DD344C", glyph: "fw" },
    vgw:      { bg: "#8C4FFF", glyph: "vpn" },
    inst:     { bg: "#ED7100", glyph: "ec2" },
    group:    { bg: "#D9822B", glyph: "acct" },
  };
  function glyph(kind, s) {
    const g = svgEl("g", { stroke: "#fff", fill: "none", "stroke-width": 1.4, "stroke-linecap": "round", "stroke-linejoin": "round" });
    const u = s / 16;
    const P = (d, extra) => g.appendChild(svgEl("path", Object.assign({ d }, extra || {})));
    switch (kind) {
      case "acct": P("M" + 4*u + " " + 13*u + "V" + 4*u + "h" + 5*u + "v" + 9*u + "M" + 9*u + " " + 7*u + "h" + 3*u + "v" + 6*u + "M" + 3*u + " " + 13*u + "h" + 10*u); P("M" + 5.5*u + " " + 6.5*u + "h1M" + 5.5*u + " " + 9*u + "h1", {}); break;
      case "region": g.appendChild(svgEl("circle", { cx: 8*u, cy: 8*u, r: 5*u })); P("M" + 3*u + " " + 8*u + "h" + 10*u + "M" + 8*u + " " + 3*u + "c" + 2.5*u + " " + 2*u + " " + 2.5*u + " " + 8*u + " 0 " + 10*u + "M" + 8*u + " " + 3*u + "c-" + 2.5*u + " " + 2*u + " -" + 2.5*u + " " + 8*u + " 0 " + 10*u); break;
      case "vpc": P("M" + 3.5*u + " " + 3.5*u + "h" + 9*u + "v" + 9*u + "h-" + 9*u + "z"); P("M" + 6*u + " " + 8*u + "h" + 4*u); break;
      case "tgw": g.appendChild(svgEl("circle", { cx: 8*u, cy: 8*u, r: 2.2*u, fill: "#fff" })); P("M" + 8*u + " " + 2.5*u + "v" + 3.3*u + "M" + 8*u + " " + 10.2*u + "v" + 3.3*u + "M" + 2.5*u + " " + 8*u + "h" + 3.3*u + "M" + 10.2*u + " " + 8*u + "h" + 3.3*u); break;
      case "dx": P("M" + 3*u + " " + 8*u + "h" + 10*u); g.appendChild(svgEl("circle", { cx: 4*u, cy: 8*u, r: 1.6*u, fill: "#fff" })); g.appendChild(svgEl("circle", { cx: 12*u, cy: 8*u, r: 1.6*u, fill: "#fff" })); break;
      case "net": g.appendChild(svgEl("circle", { cx: 8*u, cy: 8*u, r: 5*u })); P("M" + 3*u + " " + 8*u + "h" + 10*u); break;
      case "dc": P("M" + 3*u + " " + 6*u + "h" + 10*u + "v" + 3*u + "h-" + 10*u + "zM" + 3*u + " " + 10*u + "h" + 10*u + "v" + 3*u + "h-" + 10*u + "z"); break;
      case "nat": P("M" + 3*u + " " + 6*u + "h" + 8*u + "M" + 9*u + " " + 4*u + "l" + 2*u + " " + 2*u + " -" + 2*u + " " + 2*u + "M" + 13*u + " " + 10*u + "H" + 5*u + "M" + 7*u + " " + 8*u + "l-" + 2*u + " " + 2*u + " " + 2*u + " " + 2*u); break;
      case "lb": g.appendChild(svgEl("circle", { cx: 4*u, cy: 8*u, r: 1.5*u, fill: "#fff" })); P("M" + 5.5*u + " " + 8*u + "h" + 3*u + "M" + 8.5*u + " " + 8*u + "l" + 3*u + " -" + 3.5*u + "M" + 8.5*u + " " + 8*u + "h" + 3*u + "M" + 8.5*u + " " + 8*u + "l" + 3*u + " " + 3.5*u); break;
      case "ep": g.appendChild(svgEl("circle", { cx: 8*u, cy: 8*u, r: 4.5*u })); g.appendChild(svgEl("circle", { cx: 8*u, cy: 8*u, r: 1.5*u, fill: "#fff" })); break;
      case "fw": P("M" + 3*u + " " + 4*u + "h" + 10*u + "v" + 8*u + "h-" + 10*u + "zM" + 3*u + " " + 8*u + "h" + 10*u + "M" + 6.5*u + " " + 4*u + "v" + 4*u + "M" + 9.5*u + " " + 8*u + "v" + 4*u); break;
      case "vpn": P("M" + 3*u + " " + 8*u + "h" + 10*u); P("M" + 6*u + " " + 5.5*u + "h" + 4*u + "v" + 5*u + "h-" + 4*u + "z"); break;
      case "ec2": P("M" + 4*u + " " + 4*u + "h" + 8*u + "v" + 8*u + "h-" + 8*u + "zM" + 6.5*u + " " + 6.5*u + "h" + 3*u + "v" + 3*u + "h-" + 3*u + "z"); break;
      default: g.appendChild(svgEl("circle", { cx: 8*u, cy: 8*u, r: 3*u, fill: "#fff" }));
    }
    return g;
  }
  function icon(kind, x, y, size) {
    const spec = ICON[kind] || ICON.vpce;
    const g = svgEl("g", { transform: "translate(" + x + "," + y + ")", "pointer-events": "none", "class": "aws-icon aws-icon-" + kind });
    const official = root.MapperIconPack && root.MapperIconPack.forKind(kind);
    if (official) {
      g.appendChild(svgEl("image", { x: 0, y: 0, width: size, height: size, href: official }));
      return g;
    }
    g.appendChild(svgEl("rect", { x: 0, y: 0, width: size, height: size, rx: size * 0.14, fill: spec.bg }));
    g.appendChild(glyph(spec.glyph, size));
    return g;
  }

  const EDGE_STYLE = {
    tgw:      { color: "#8C4FFF", dash: "", width: 2.2 },
    tgwpeer:  { color: "#C2185B", dash: "7,4", width: 2.2 },
    gwlb:     { color: "#0D9488", dash: "", width: 2.2 },
    lb:       { color: "#8C4FFF", dash: "", width: 1.8 },
    peering:  { color: "#2563EB", dash: "6,4", width: 2.1 },
    vpn:      { color: "#DC2626", dash: "4,3", width: 2.1 },
    dx:       { color: "#EA580C", dash: "8,4", width: 2.3 },
    ram:      { color: "#4F46E5", dash: "2,4", width: 1.6 },
    internet: { color: "#5A6B85", dash: "", width: 1.6 },
  };

  function renderTopology(svgContainer, layout, callbacks) {
    while (svgContainer.firstChild) svgContainer.removeChild(svgContainer.firstChild);
    const cb = callbacks || {};
    const svg = svgEl("svg", { xmlns: SVG_NS, "data-width": layout.width, "data-height": layout.height });
    const defs = svgEl("defs");
    for (const [kind, st] of Object.entries(EDGE_STYLE)) {
      const m = svgEl("marker", { id: "tarrow-" + kind, viewBox: "0 0 10 10", refX: 9, refY: 5, markerWidth: 6, markerHeight: 6, orient: "auto-start-reverse" });
      m.appendChild(svgEl("path", { d: "M 0 1 L 10 5 L 0 9 z", fill: st.color }));
      defs.appendChild(m);
    }
    svg.appendChild(defs);
    const viewport = svgEl("g", { id: "diagram-viewport" });
    const nodesLayer = svgEl("g", { id: "diagram-nodes" });
    const edgesLayer = svgEl("g", { id: "diagram-edges" });
    viewport.appendChild(nodesLayer);
    viewport.appendChild(edgesLayer);
    svg.appendChild(viewport);

    const dark = !cb.forceLight && document.documentElement.getAttribute("data-theme") === "dark";
    const T = dark ? {
      bg: "#0f1623", text: "#e8eef8", muted: "#a5b4cf", acctBg: "#141c2c", regionBg: "#172033", vpcBg: "#1b2338",
      pubBg: "#14301f", privBg: "#13283a", azBd: "#3b82c4", tileBg: "#332711", chipBg: "#22304b", hubBg: "#241c3d",
      labelBg: "#141c2c", noteBg: "#383214", noteBd: "#c9a61a", noteText: "#f5ecc1",
    } : {
      bg: "#ffffff", text: "#232F3E", muted: "#5A6B85", acctBg: "#ffffff", regionBg: "#ffffff", vpcBg: "#ffffff",
      pubBg: "#F2F6EC", privBg: "#E8F4FA", azBd: "#147EBA", tileBg: "#FFF8E6", chipBg: "#F4F6F9", hubBg: "#F7F3FF",
      labelBg: "#ffffff", noteBg: "#FFF9C4", noteBd: "#E0BE00", noteText: "#2E2A12",
    };
    const FONT = "system-ui, -apple-system, Segoe UI, sans-serif";

    function toggleBtn(parent, x, y, collapsed, size, fn) {
      const b = svgEl("g", { transform: "translate(" + x + "," + y + ")", style: "cursor:pointer;" });
      b.appendChild(svgEl("rect", { x: 0, y: 0, width: size, height: size, rx: 3, fill: T.acctBg, stroke: "#8A9BB5" }));
      b.appendChild(svgEl("text", { x: size / 2, y: size / 2 + 4, "text-anchor": "middle", fill: T.text, "font-size": 12, "font-weight": 700 }, collapsed ? "+" : "−"));
      b.addEventListener("click", (ev) => { ev.stopPropagation(); fn(); });
      parent.appendChild(b);
    }
    function select(kind, title, data) { return (ev) => { ev.stopPropagation(); if (cb.onSelect) cb.onSelect(kind, title, data); }; }

    function highlightService(svcName, on) {
      if (!svcName) return;
      svg.querySelectorAll('[data-gwlbe-service="' + CSS.escape(svcName) + '"]').forEach((el) => {
        el.style.outline = on ? "2px solid #0D9488" : "";
        el.style.filter = on ? "drop-shadow(0 0 4px #0D9488)" : "";
      });
    }

    function drawNode(node, parentG) {
      const attrs = { transform: "translate(" + node.x + "," + node.y + ")", style: "cursor:pointer;", "data-kind": node.kind, "data-id": node.id };
      if (node.gwlbeService) attrs["data-gwlbe-service"] = node.gwlbeService;
      if (node.gwlbArn) attrs["data-gwlb-arn"] = node.gwlbArn;
      const g = svgEl("g", attrs);
      const k = node.kind;

      if (k === "account") {
        g.appendChild(svgEl("rect", { x: 0, y: 0, width: node.w, height: node.h, rx: 4, fill: T.acctBg, stroke: "#E7157B", "stroke-width": 1.8 }));
        g.appendChild(icon("account", 10, 10, 24));
        const titleMax = Math.floor((node.w - 80) / 7.6);
        let titleLines = [node.title];
        if (node.titleWrap && String(node.title).length > titleMax) {
          const m = String(node.title).match(/^(.*)\s(\(\d{12}\))$/);
          titleLines = m ? [m[1], m[2]] : [node.title];
        }
        titleLines.forEach((ln, i) => {
          g.appendChild(svgEl("text", { x: 42, y: 24 + i * 16, fill: "#E7157B", "font-size": 13, "font-weight": 700, "font-family": FONT }, trunc(ln, titleMax + 2)));
        });
        const subY = 41 + (titleLines.length - 1) * 16;
        const subText = node.subtitle + (node.role === "hub" ? " · hub" : "");
        g.appendChild(svgEl("text", { x: 42, y: subY, fill: T.muted, "font-size": 11, "font-family": "ui-monospace, monospace" }, subText));
        if (node.unnamed && node.loaded && cb.onAddAccountName) {
          const hint = svgEl("g", { style: "cursor:pointer;", "class": "add-name-hint", "data-account-id": node.accountId });
          const hx = 42 + Math.ceil(subText.length * 6.7) + 12;
          hint.appendChild(svgEl("text", { x: hx, y: subY, fill: T.muted, "font-size": 10.5, "font-style": "italic", "text-decoration": "underline", "font-family": FONT }, "Add name"));
          hint.appendChild(svgEl("title", {}, "No alias or Organizations name was collected for " + node.accountId + ". Click to label this account."));
          hint.addEventListener("click", (ev) => { ev.stopPropagation(); cb.onAddAccountName(node.accountId); });
          g.appendChild(hint);
        }
        if (node.loaded) toggleBtn(g, node.w - 30, 10, node.collapsed, 20, () => cb.onToggleAccount && cb.onToggleAccount(node.accountId));
        g.addEventListener("click", select("Account", node.title, node.data));
      } else if (k === "region") {
        g.appendChild(svgEl("rect", { x: 0, y: 0, width: node.w, height: node.h, rx: 3, fill: "none", stroke: "#00A4A6", "stroke-width": 1.4, "stroke-dasharray": "5,3" }));
        g.appendChild(icon("region", 8, 6, 18));
        g.appendChild(svgEl("text", { x: 32, y: 19, fill: "#00838A", "font-size": 11.5, "font-weight": 600, "font-family": FONT }, node.title));
      } else if (k === "vpc") {
        g.appendChild(svgEl("rect", { x: 0, y: 0, width: node.w, height: node.h, rx: 3, fill: T.vpcBg, stroke: "#8C4FFF", "stroke-width": 1.6 }));
        g.appendChild(icon("vpc", 8, 7, 20));
        g.appendChild(svgEl("text", { x: 34, y: 21, fill: T.text, "font-size": 12.5, "font-weight": 700, "font-family": FONT }, trunc(node.title, Math.floor((node.w - 68) / 7.2))));
        g.appendChild(svgEl("text", { x: 34, y: 38, fill: T.muted, "font-size": 11, "font-family": "ui-monospace, monospace" }, trunc(node.subtitle, Math.floor((node.w - 44) / 6.5))));
        if (node.summaryLine) {
          const sl = node.summaryLines && node.summaryLines.length ? node.summaryLines : [node.summaryLine];
          sl.forEach((ln, i) => {
            g.appendChild(svgEl("text", { x: 34, y: 58 + i * 15, fill: dark ? "#c4b5fd" : "#6D28D9", "font-size": 11, "font-weight": 600, "font-family": FONT }, ln));
          });
        }
        if (layout.viewMode === "all-assets") toggleBtn(g, node.w - 26, 7, node.collapsed, 18, () => cb.onToggleVpc && cb.onToggleVpc(node.id));
        g.addEventListener("click", select("VPC", node.title, node.data));
      } else if ((k === "tgw" || k === "dxgw") && (node.w <= 170 || node.iconStyle)) {
        const isz = 50;
        g.appendChild(icon(k, (node.w - isz) / 2, 0, isz));
        g.appendChild(svgEl("text", { x: node.w / 2, y: isz + 16, "text-anchor": "middle", fill: T.text, "font-size": 12, "font-weight": 700, "font-family": FONT }, k === "tgw" ? "Transit Gateway" : "DX Gateway"));
        g.appendChild(svgEl("text", { x: node.w / 2, y: isz + 31, "text-anchor": "middle", fill: T.muted, "font-size": 11, "font-family": FONT }, trunc(node.title, 22)));
        if (node.h >= isz + 44) {
          const ot = String(node.ownerText || node.subtitle || "");
          const maxCh = Math.max(12, Math.floor((node.w - 4) / 6.3));
          let ol = [ot];
          if (ot.length > maxCh) {
            ol = [];
            let cur = "";
            const words = [];
            for (const w0 of ot.split(/\s+/).filter(Boolean)) {
              let w = w0;
              while (w.length > maxCh) { words.push(w.slice(0, maxCh - 1) + "-"); w = w.slice(maxCh - 1); }
              words.push(w);
            }
            for (const w of words) {
              if (!cur) cur = w;
              else if ((cur + " " + w).length <= maxCh) cur += " " + w;
              else { ol.push(cur); cur = w; }
            }
            if (cur) ol.push(cur);
            // A trailing "(123456789012)" may push the last line over the limit: move it to its own line.
            const last = ol[ol.length - 1] || "";
            const tm = last.match(/^(.*\S)\s+(\(\d{12}\))$/);
            if (tm && last.length > maxCh) { ol[ol.length - 1] = tm[1]; ol.push(tm[2]); }
            if (ol.length > 4) ol = ol.slice(0, 2).concat([ol.slice(2).join(" ")]);
          }
          ol.forEach((ln, i) => g.appendChild(svgEl("text", { x: node.w / 2, y: isz + 45 + i * 13, "text-anchor": "middle", fill: T.muted, "font-size": 10, "font-family": "ui-monospace, monospace" }, ln)));
        }
        g.appendChild(svgEl("title", {}, (k === "tgw" ? "Transit Gateway: " : "DX Gateway: ") + node.title + "\n" + node.subtitle + (node.ownerText ? "\n" + node.ownerText : "")));
        g.addEventListener("click", select(k === "tgw" ? "Transit Gateway" : "Direct Connect Gateway", node.title, node.data));
      } else if (k === "tgw" || k === "dxgw") {
        g.appendChild(svgEl("rect", { x: 0, y: 0, width: node.w, height: node.h, rx: 6, fill: T.hubBg, stroke: "#8C4FFF", "stroke-width": 1.3 }));
        g.appendChild(icon(k, 10, 10, 34));
        g.appendChild(svgEl("text", { x: 52, y: 24, fill: T.text, "font-size": 12, "font-weight": 700, "font-family": FONT }, trunc((k === "tgw" ? "TGW: " : "DX GW: ") + node.title, 24)));
        g.appendChild(svgEl("text", { x: 52, y: 41, fill: T.muted, "font-size": 10.5, "font-family": "ui-monospace, monospace" }, trunc(node.subtitle, 26)));
        g.addEventListener("click", select(k === "tgw" ? "Transit Gateway" : "Direct Connect Gateway", node.title, node.data));
      } else if (k === "az") {
        g.appendChild(svgEl("rect", { x: 0, y: 0, width: node.w, height: node.h, fill: "none", stroke: T.azBd, "stroke-width": 1.1, "stroke-dasharray": "4,3" }));
        g.appendChild(svgEl("text", { x: 8, y: 17, fill: T.azBd, "font-size": 11, "font-weight": 600, "font-family": FONT }, trunc(node.title, 28)));
      } else if (k === "subnet") {
        const pub = node.tier === "public";
        g.appendChild(svgEl("rect", { x: 0, y: 0, width: node.w, height: node.h, rx: 3, fill: pub ? T.pubBg : T.privBg, stroke: pub ? "#7AA116" : "#00A4A6", "stroke-width": 1.1 }));
        g.appendChild(svgEl("text", { x: 8, y: 15, fill: T.text, "font-size": 11, "font-weight": 700, "font-family": FONT }, trunc(node.title, Math.floor(node.w / 6.4))));
        g.appendChild(svgEl("text", { x: 8, y: 29, fill: T.muted, "font-size": 10, "font-family": "ui-monospace, monospace" }, trunc(node.subtitle, Math.floor(node.w / 5.8))));
        g.addEventListener("click", select("Subnet", node.title, node.data));
      } else if (k === "external") {
        const onp = node.extKind === "onprem";
        g.appendChild(svgEl("rect", { x: 0, y: 0, width: node.w, height: node.h, rx: 6, fill: T.acctBg, stroke: onp ? "#7D8998" : "#8C4FFF", "stroke-width": 1.6 }));
        g.appendChild(icon(onp ? "onprem" : "internet", 10, Math.round((node.h - 38) / 2), 38));
        g.appendChild(svgEl("text", { x: 56, y: 31, fill: T.text, "font-size": 13, "font-weight": 700, "font-family": FONT }, node.title));
        g.appendChild(svgEl("text", { x: 56, y: 49, fill: T.muted, "font-size": 11, "font-family": FONT }, trunc(node.subtitle, 24)));
        g.addEventListener("click", select(node.title, node.title, node.data));
      } else if (k === "peertgw") {
        const isz = 46;
        g.appendChild(svgEl("rect", { x: (node.w - isz) / 2 - 6, y: -4, width: isz + 12, height: isz + 8, rx: 8, fill: "none", stroke: "#C2185B", "stroke-width": 1.4, "stroke-dasharray": "6,4" }));
        g.appendChild(icon("tgw", (node.w - isz) / 2, 0, isz));
        g.appendChild(svgEl("text", { x: node.w / 2, y: isz + 16, "text-anchor": "middle", fill: T.text, "font-size": 12, "font-weight": 700, "font-family": FONT }, "Peer TGW"));
        g.appendChild(svgEl("text", { x: node.w / 2, y: isz + 30, "text-anchor": "middle", fill: T.muted, "font-size": 10.5, "font-family": "ui-monospace, monospace" }, node.peerTgwId || "peer gateway"));
        g.appendChild(svgEl("text", { x: node.w / 2, y: isz + 43, "text-anchor": "middle", fill: T.muted, "font-size": 10, "font-family": FONT }, node.ownerText + (node.regionText ? " · " + node.regionText : "")));
        g.appendChild(svgEl("title", {}, "Peer Transit Gateway " + (node.peerTgwId || "") + "\n" + node.ownerText + (node.regionText ? "\nRegion: " + node.regionText : "")));
        g.addEventListener("click", select("Transit Gateway peering", "Peer TGW " + (node.peerTgwId || ""), node.data));
      } else if (k === "attached-group") {
        g.appendChild(svgEl("rect", { x: 0, y: 0, width: node.w, height: node.h, rx: 6, fill: "none", stroke: "#D9822B", "stroke-width": 1.8, "stroke-dasharray": "7,4" }));
        g.appendChild(icon("group", 10, 10, 26));
        g.appendChild(svgEl("text", { x: 44, y: 23, fill: dark ? "#f0b46a" : "#9A5B00", "font-size": 13, "font-weight": 700, "font-family": FONT }, node.title));
        g.appendChild(svgEl("text", { x: 44, y: 39, fill: T.muted, "font-size": 11, "font-family": FONT }, node.subtitle));
        toggleBtn(g, node.w - 30, 10, node.collapsed, 20, () => cb.onToggleAttached && cb.onToggleAttached());
        g.addEventListener("click", select("Attached accounts", node.title, node.data));
      } else if (k === "igwbadge") {
        g.appendChild(icon("igw", 0, 0, node.w));
        g.appendChild(svgEl("title", {}, node.title || "Internet Gateway"));
        g.addEventListener("click", select("Internet Gateway", node.title || "IGW", node.data));
      } else if (k === "tgwatt") {
        const colors = { vpc: "#8C4FFF", vpn: "#DC2626", "direct-connect-gateway": "#EA580C", peering: "#C2185B", connect: "#0D9488" };
        const col = colors[node.attType] || "#8C4FFF";
        const officialAtt = root.MapperIconPack && root.MapperIconPack.forKind("tgwatt");
        if (officialAtt) g.appendChild(svgEl("image", { x: 0, y: 0, width: node.w, height: node.h, href: officialAtt }));
        else {
          g.appendChild(svgEl("rect", { x: 1, y: 1, width: node.w - 2, height: node.h - 2, rx: 4, fill: "#ffffff", stroke: col, "stroke-width": 2 }));
          g.appendChild(svgEl("path", { d: "M5 " + (node.h / 2) + " H" + (node.w - 5) + " M" + (node.w / 2) + " 5 V" + (node.h - 5), stroke: col, "stroke-width": 2, fill: "none" }));
        }
        g.appendChild(svgEl("title", {}, "Transit Gateway attachment: " + ((node.data && node.data.id) || "")));
        g.addEventListener("click", select("Transit Gateway Attachment", (node.data && node.data.name) || "attachment", node.data));
      } else if (k === "resource") {
        const isz = 32;
        g.appendChild(svgEl("rect", { x: 0, y: 0, width: node.w, height: node.h, rx: 4, fill: node.resKind === "vpce-group" ? T.hubBg : T.acctBg, stroke: node.nva ? "#DD344C" : (node.resKind === "vpce-group" ? "#8C4FFF" : "#CBD5E1"), "stroke-width": node.nva || node.resKind === "vpce-group" ? 1.2 : 0.8 }));
        g.appendChild(icon(node.icon || "vpce", 5, Math.round((node.h - isz) / 2), isz));
        if (node.badge) {
          g.appendChild(svgEl("rect", { x: node.w - 30, y: 5, width: 24, height: 14, rx: 3, fill: "#C0392B" }));
          g.appendChild(svgEl("text", { x: node.w - 18, y: 15, "text-anchor": "middle", fill: "#fff", "font-size": 8.5, "font-weight": 700, "font-family": FONT }, node.badge));
        }
        const lines = node.lines || [];
        g.appendChild(svgEl("text", { x: isz + 12, y: 16, fill: T.text, "font-size": 11, "font-weight": 700, "font-family": FONT }, trunc(node.title, Math.floor((node.w - isz - 18) / 6.3))));
        lines.forEach((ln, i) => {
          g.appendChild(svgEl("text", { x: isz + 12, y: 31 + i * 13, fill: T.muted, "font-size": 10, "font-family": "ui-monospace, monospace" }, trunc(ln, Math.floor((node.w - isz - 18) / 5.7))));
        });
        const tip = [node.title].concat(lines).concat(node.tipLines || []).join("\n");
        g.appendChild(svgEl("title", {}, tip));
        if (node.gwlbeService) {
          g.addEventListener("mouseenter", () => highlightService(node.gwlbeService, true));
          g.addEventListener("mouseleave", () => highlightService(node.gwlbeService, false));
        }
        if (node.resKind === "vpce-group") {
          g.addEventListener("click", (ev) => {
            ev.stopPropagation();
            if (cb.onToggleEpGroup) cb.onToggleEpGroup(node.subnetId);
            if (cb.onSelect) cb.onSelect(node.resLabel || "Endpoints", node.title, node.data);
          });
        } else {
          g.addEventListener("click", select(node.resLabel || "Resource", node.title, node.data));
        }
      } else if (k === "peer") {
        g.appendChild(svgEl("rect", { x: 0, y: 0, width: node.w, height: node.h, rx: 6, fill: node.loaded === false ? T.tileBg : T.acctBg, stroke: node.loaded === false ? "#D9822B" : "#8C4FFF", "stroke-width": 1.4, "stroke-dasharray": node.loaded === false ? "5,3" : "" }));
        g.appendChild(icon(node.icon || "vpc", 10, Math.round((node.h - 32) / 2), 32));
        g.appendChild(svgEl("text", { x: 50, y: 20, fill: T.text, "font-size": 12, "font-weight": 700, "font-family": FONT }, trunc(node.title, Math.floor((node.w - 58) / 6.8))));
        g.appendChild(svgEl("text", { x: 50, y: 36, fill: T.muted, "font-size": 10.5, "font-family": "ui-monospace, monospace" }, trunc(node.subtitle, Math.floor((node.w - 58) / 6.0))));
        if (node.subtitle2) g.appendChild(svgEl("text", { x: 50, y: 52, fill: T.muted, "font-size": 10.5, "font-family": FONT }, trunc(node.subtitle2, Math.floor((node.w - 58) / 5.8))));
        g.addEventListener("click", select(node.resLabel || "Connection target", node.title, node.data));
      } else if (k === "note") {
        g.appendChild(svgEl("rect", { x: 0, y: 0, width: node.w, height: node.h, rx: 4, fill: T.acctBg, stroke: "#8C4FFF", "stroke-width": 1.2 }));
        (node.lines || []).forEach((ln, i) => {
          const attrs = { x: 12, y: 20 + i * 17, fill: i === 0 || ln.bold ? T.text : T.muted, "font-size": i === 0 ? 12.5 : 11, "font-weight": i === 0 || ln.bold ? 700 : 400, "font-family": i === 0 ? FONT : "ui-monospace, monospace" };
          let textEl;
          if (ln.route) {
            const R = root.MapperRoutes, r = ln.route;
            textEl = svgEl("text", Object.assign(attrs, { "data-route": "1" }));
            const add = (s, a) => { if (s) textEl.appendChild(svgEl("tspan", a || {}, s)); };
            const value = (d) => {
              add(d.label, d === r.target ? { fill: T.text } : {});
              if (R.showId(d)) add(" " + d.id, { "font-size": 9.2, fill: T.muted });
            };
            add("  ");
            textEl.setAttribute("xml:space", "preserve");
            value(r.dest);
            add(" → ");
            value(r.target);
            for (const t of r.target.tags) {
              const color = t === "blackhole" ? (dark ? "#fca5a5" : "#b42318") : (dark ? "#5eead4" : "#0f766e");
              add(" [" + t + "]", { fill: color, "font-size": 9.8, "font-weight": 700 });
            }
            if (r.otherState) add(" (" + r.otherState + ")");
          } else {
            const t = String(ln.text !== undefined ? ln.text : ln);
            textEl = svgEl("text", attrs, String(node.id || "").startsWith("rtnote:") ? t : trunc(t, Math.floor((node.w - 22) / 6.4)));
            textEl.setAttribute("xml:space", "preserve");
          }
          if (ln.tooltip) textEl.appendChild(svgEl("title", {}, ln.tooltip));
          g.appendChild(textEl);
        });
      } else if (k === "stickynote") {
        // Lucid-style yellow sticky-note talking-point callout (clickable to edit!)
        const fold = 14;
        const d = "M 0 0 H " + (node.w - fold) + " L " + node.w + " " + fold + " V " + node.h + " H 0 Z";
        g.appendChild(svgEl("path", { d, fill: T.noteBg, stroke: T.noteBd, "stroke-width": 1.4 }));
        g.appendChild(svgEl("path", { d: "M " + (node.w - fold) + " 0 V " + fold + " H " + node.w, fill: "none", stroke: T.noteBd, "stroke-width": 1.2 }));
        g.appendChild(svgEl("text", { x: 12, y: 20, fill: T.noteText, "font-size": 11.5, "font-weight": 700, "font-family": FONT }, (node.title || "Talking points") + (node.custom ? " (edited)" : "")));
        g.appendChild(svgEl("text", { x: node.w - 20, y: 20, "text-anchor": "end", fill: T.muted, "font-size": 9.5, "font-family": FONT }, "click to edit"));
        (node.lines || []).forEach((ln, i) => {
          g.appendChild(svgEl("text", { x: 12, y: 38 + i * 16, fill: T.noteText, "font-size": 11, "font-family": FONT }, ln));
        });
        g.appendChild(svgEl("title", {}, "Click to edit talking-point note\n\n" + (node.text || "")));
        g.addEventListener("click", (ev) => {
          ev.stopPropagation();
          if (cb.onEditNote) cb.onEditNote(node.accountId, node.text || "");
        });
      } else if (k === "acctile") {
        g.appendChild(svgEl("rect", { x: 0, y: 0, width: node.w, height: node.h, rx: 5, fill: T.tileBg, stroke: "#D9822B", "stroke-width": 1.3, "stroke-dasharray": "5,3" }));
        // Always display node.title (Name (ID) or 12-digit account ID), NEVER literal "referenced"!
        const badge = (node.badges || []).join(" · ") || "Referenced";
        if (node.compact) {
          // Compact tile: ID/name on the first line, one badge line underneath.
          g.appendChild(svgEl("text", { x: 8, y: 17, fill: T.text, "font-size": 11, "font-weight": 700, "font-family": "ui-monospace, monospace" }, trunc(node.title || node.accountId, Math.floor((node.w - 14) / 6.7))));
          g.appendChild(svgEl("text", { x: 8, y: Math.min(node.h - 7, 33), fill: dark ? "#f0b46a" : "#9A5B00", "font-size": 10, "font-weight": 600, "font-family": FONT }, trunc(badge, Math.floor((node.w - 14) / 5.6))));
        } else {
          g.appendChild(svgEl("text", { x: 10, y: 20, fill: T.text, "font-size": 11.5, "font-weight": 700, "font-family": "ui-monospace, monospace" }, trunc(node.title || node.accountId, 28)));
          g.appendChild(svgEl("text", { x: 10, y: 36, fill: T.muted, "font-size": 10.5, "font-family": FONT }, "Referenced, not loaded"));
          g.appendChild(svgEl("text", { x: 10, y: 54, fill: dark ? "#f0b46a" : "#9A5B00", "font-size": 10.5, "font-weight": 600, "font-family": FONT }, trunc(badge, 32)));
        }
        g.appendChild(svgEl("title", {}, (node.title || node.accountId) + "\n" + badge));
        g.addEventListener("click", select("Account", node.title || node.accountId, node.data));
      }
      for (const ch of node.children || []) drawNode(ch, g);
      parentG.appendChild(g);
    }
    for (const n of layout.nodes) drawNode(n, nodesLayer);

    for (const e of layout.edges) {
      const st = EDGE_STYLE[e.kind] || EDGE_STYLE.tgw;
      const pts = e.points && e.points.length ? e.points : [{ x: e.x1, y: e.y1 }, { x: e.x2, y: e.y2 }];
      const d = pts.map((p, i) => (i ? "L " : "M ") + p.x + " " + p.y).join(" ");
      const eg = svgEl("g", { style: "cursor:pointer;", "data-edge-kind": e.kind });
      const path = svgEl("path", { d, fill: "none", stroke: st.color, "stroke-width": st.width, "stroke-dasharray": st.dash, "stroke-linejoin": "round", opacity: 0.94 });
      if (!e.noArrow) path.setAttribute("marker-end", "url(#tarrow-" + (EDGE_STYLE[e.kind] ? e.kind : "tgw") + ")");
      eg.appendChild(path);
      eg.appendChild(svgEl("path", { d, fill: "none", stroke: "transparent", "stroke-width": 10 }));
      eg.appendChild(svgEl("title", {}, e.tip || e.label || e.kind));
      if (e.showLabel && e.label) {
        let best = 0, bl = -1;
        for (let i = 0; i < pts.length - 1; i++) { const l = Math.abs(pts[i + 1].x - pts[i].x) + Math.abs(pts[i + 1].y - pts[i].y); if (l > bl) { bl = l; best = i; } }
        const lx = e.labelAt ? e.labelAt.x : (pts[best].x + pts[best + 1].x) / 2;
        const ly = e.labelAt ? e.labelAt.y : (pts[best].y + pts[best + 1].y) / 2;
        const w = Math.max(44, e.label.length * 6.6 + 14);
        eg.appendChild(svgEl("rect", { x: lx - w / 2, y: ly - 9, width: w, height: 18, rx: 4, fill: T.labelBg, stroke: st.color, "stroke-width": 0.9 }));
        eg.appendChild(svgEl("text", { x: lx, y: ly + 4, "text-anchor": "middle", fill: T.text, "font-size": 11, "font-weight": 500, "font-family": FONT }, e.label));
      }
      eg.addEventListener("click", (ev) => { ev.stopPropagation(); if (cb.onSelect) cb.onSelect("Connection (" + e.kind.toUpperCase() + ")", e.tip || e.label, e.raw || { links: e.raws }); });
      edgesLayer.appendChild(eg);
    }
    svgContainer.appendChild(svg);
    return { svg, viewport };
  }

  root.MapperTopologyDiagram = { renderTopology, icon };
})(window);
