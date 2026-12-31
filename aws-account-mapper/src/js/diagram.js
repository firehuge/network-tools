// Interactive SVG diagram renderer (pan/zoom, collapse/expand, click inspect, zero innerHTML with data)
(function (root) {
  const SVG_NS = "http://www.w3.org/2000/svg";

  function svgEl(tag, attrs, text) {
    const el = document.createElementNS(SVG_NS, tag);
    if (attrs) {
      for (const [k, v] of Object.entries(attrs)) {
        if (v !== undefined && v !== null) el.setAttribute(k, String(v));
      }
    }
    if (text !== undefined && text !== null) el.textContent = String(text);
    return el;
  }

  function trunc(str, max) {
    const s = String(str || "");
    return s.length > max ? s.slice(0, max - 1) + "…" : s;
  }

  const EDGE_STYLE = {
    tgw:     { color: "#7c3aed", dash: "", width: 2.2 },
    gwlb:    { color: "#0d9488", dash: "", width: 2.4 },
    peering: { color: "#2563eb", dash: "6,4", width: 2 },
    vpn:     { color: "#dc2626", dash: "3,3", width: 2 },
    dx:      { color: "#ea580c", dash: "8,4", width: 2.2 },
    ram:     { color: "#4f46e5", dash: "2,4", width: 1.6 },
  };

  function renderDiagram(svgContainer, layout, callbacks) {
    if (layout && layout.topology && root.MapperTopologyDiagram) return root.MapperTopologyDiagram.renderTopology(svgContainer, layout, callbacks);
    while (svgContainer.firstChild) svgContainer.removeChild(svgContainer.firstChild);

    const svg = svgEl("svg", {
      xmlns: SVG_NS,
      "data-width": layout.width,
      "data-height": layout.height,
    });

    const defs = svgEl("defs");
    for (const [kind, st] of Object.entries(EDGE_STYLE)) {
      const marker = svgEl("marker", {
        id: "arrow-" + kind,
        viewBox: "0 0 10 10",
        refX: 9,
        refY: 5,
        markerWidth: 6,
        markerHeight: 6,
        orient: "auto-start-reverse",
      });
      marker.appendChild(svgEl("path", { d: "M 0 1 L 10 5 L 0 9 z", fill: st.color }));
      defs.appendChild(marker);
    }
    svg.appendChild(defs);

    const viewport = svgEl("g", { id: "diagram-viewport" });
    const nodesLayer = svgEl("g", { id: "diagram-nodes" });
    const edgesLayer = svgEl("g", { id: "diagram-edges" });
    viewport.appendChild(nodesLayer);
    viewport.appendChild(edgesLayer);
    svg.appendChild(viewport);

    const isDark = document.documentElement.getAttribute("data-theme") === "dark";
    const C = isDark ? {
      acctBg: "#172033", acctBd: "#35496e", acctHdr: "#1f2d47",
      unloadedBg: "#332711", unloadedBd: "#e39a3b",
      vpcBg: "#1b2840", vpcBd: "#3c5888",
      subPub: "#143828", subPriv: "#1a2438", subInsp: "#16353a",
      hubBg: "#281e42", hubBd: "#7c3aed",
      dxBg: "#3d2211", dxBd: "#ea580c",
      chipBg: "#22304b", text: "#e8eef8", muted: "#9aa9c4",
    } : {
      acctBg: "#ffffff", acctBd: "#b9c7db", acctHdr: "#edf2fa",
      unloadedBg: "#fff8e6", unloadedBd: "#d9822b",
      vpcBg: "#f8fafd", vpcBd: "#7aa0d6",
      subPub: "#e7f7ef", subPriv: "#eef3fa", subInsp: "#e4f6f5",
      hubBg: "#f3ecff", hubBd: "#7c3aed",
      dxBg: "#fff1e6", dxBd: "#ea580c",
      chipBg: "#edf2f8", text: "#142033", muted: "#55667f",
    };

    for (const card of layout.nodes) {
      const g = svgEl("g", { transform: "translate(" + card.x + "," + card.y + ")", style: "cursor:pointer;" });
      const bg = card.loaded ? C.acctBg : C.unloadedBg;
      const bd = card.loaded ? C.acctBd : C.unloadedBd;
      g.appendChild(svgEl("rect", {
        x: 0, y: 0, width: card.w, height: card.h, rx: 10,
        fill: bg, stroke: bd, "stroke-width": card.loaded ? 1.5 : 2,
        "stroke-dasharray": card.loaded ? "" : "6,4",
      }));

      // Account header bar
      g.appendChild(svgEl("rect", {
        x: 0, y: 0, width: card.w, height: 42, rx: 10,
        fill: card.loaded ? C.acctHdr : C.unloadedBg,
      }));
      const titleEl = svgEl("text", { x: 12, y: 18, fill: C.text, "font-size": 13, "font-weight": 700, "font-family": "system-ui, sans-serif" }, trunc(card.title, 44));
      const subEl = svgEl("text", { x: 12, y: 34, fill: C.muted, "font-size": 11, "font-family": "ui-monospace, monospace" }, trunc(card.subtitle, 54));
      g.appendChild(titleEl);
      g.appendChild(subEl);

      // Collapse button on loaded accounts
      if (card.loaded) {
        const btn = svgEl("g", { transform: "translate(" + (card.w - 30) + ", 10)", style: "cursor:pointer;" });
        btn.appendChild(svgEl("rect", { x: 0, y: 0, width: 20, height: 20, rx: 4, fill: C.acctBg, stroke: C.acctBd }));
        btn.appendChild(svgEl("text", { x: 10, y: 14, "text-anchor": "middle", fill: C.text, "font-size": 12, "font-weight": 700 }, card.collapsed ? "+" : "−"));
        btn.addEventListener("click", (ev) => {
          ev.stopPropagation();
          if (callbacks && callbacks.onToggleAccount) callbacks.onToggleAccount(card.accountId);
        });
        g.appendChild(btn);
      }

      g.addEventListener("click", (ev) => {
        ev.stopPropagation();
        if (callbacks && callbacks.onSelect) callbacks.onSelect("Account", card.title, card.data);
      });

      // Children inside account
      for (const ch of card.children) {
        if (ch.kind === "tgw" || ch.kind === "dxgw") {
          const hg = svgEl("g", { transform: "translate(" + ch.x + "," + ch.y + ")", style: "cursor:pointer;" });
          const isDx = ch.kind === "dxgw";
          hg.appendChild(svgEl("rect", { x: 0, y: 0, width: ch.w, height: ch.h, rx: 8, fill: isDx ? C.dxBg : C.hubBg, stroke: isDx ? C.dxBd : C.hubBd, "stroke-width": 1.6 }));
          hg.appendChild(svgEl("text", { x: 10, y: 19, fill: C.text, "font-size": 12, "font-weight": 700, "font-family": "system-ui, sans-serif" }, trunc((isDx ? "DX GW: " : "TGW: ") + ch.title, 30)));
          hg.appendChild(svgEl("text", { x: 10, y: 36, fill: C.muted, "font-size": 10, "font-family": "ui-monospace, monospace" }, trunc(ch.subtitle, 34)));
          hg.addEventListener("click", (ev) => {
            ev.stopPropagation();
            if (callbacks && callbacks.onSelect) callbacks.onSelect(isDx ? "Direct Connect Gateway" : "Transit Gateway", ch.title, ch.data);
          });
          g.appendChild(hg);
        } else if (ch.kind === "subnet") {
          const sg = svgEl("g", { transform: "translate(" + ch.x + "," + ch.y + ")", style: "cursor:pointer;" });
          const fill = ch.tier === "public" ? C.subPub : (ch.tier === "inspected" ? C.subInsp : C.subPriv);
          sg.appendChild(svgEl("rect", { x: 0, y: 0, width: ch.w, height: ch.h, rx: 5, fill, stroke: C.acctBd, "stroke-width": 0.9 }));
          sg.appendChild(svgEl("text", { x: 8, y: 14, fill: C.text, "font-size": 11, "font-weight": 600, "font-family": "system-ui, sans-serif" }, trunc(ch.title, 38)));
          sg.appendChild(svgEl("text", { x: 8, y: 27, fill: C.muted, "font-size": 9.5, "font-family": "ui-monospace, monospace" }, trunc(ch.subtitle, 44)));
          sg.addEventListener("click", (ev) => { ev.stopPropagation(); if (callbacks && callbacks.onSelect) callbacks.onSelect("Subnet", ch.title, ch.data); });
          g.appendChild(sg);
        } else if (ch.kind === "chip") {
          const cg = svgEl("g", { transform: "translate(" + ch.x + "," + ch.y + ")", style: "cursor:pointer;" });
          const isNva = ch.chipKind === "nva";
          cg.appendChild(svgEl("rect", { x: 0, y: 0, width: ch.w, height: ch.h, rx: 5, fill: isNva ? C.dxBg : C.chipBg, stroke: isNva ? C.dxBd : C.acctBd, "stroke-width": isNva ? 1.3 : 0.8 }));
          cg.appendChild(svgEl("text", { x: 8, y: 15, fill: C.text, "font-size": 10.5, "font-weight": isNva ? 700 : 500, "font-family": "system-ui, sans-serif" }, trunc(ch.title, 48)));
          cg.addEventListener("click", (ev) => { ev.stopPropagation(); if (callbacks && callbacks.onSelect) callbacks.onSelect(ch.chipKind.toUpperCase(), ch.title, ch.data); });
          g.appendChild(cg);
        } else if (ch.kind === "vpc") {
          const vg = svgEl("g", { transform: "translate(" + ch.x + "," + ch.y + ")", style: "cursor:pointer;" });
          vg.appendChild(svgEl("rect", { x: 0, y: 0, width: ch.w, height: ch.h, rx: 8, fill: C.vpcBg, stroke: C.vpcBd, "stroke-width": 1.4 }));
          vg.appendChild(svgEl("text", { x: 10, y: 17, fill: C.text, "font-size": 12, "font-weight": 700, "font-family": "system-ui, sans-serif" }, trunc(ch.title, 32)));
          vg.appendChild(svgEl("text", { x: 10, y: 32, fill: C.muted, "font-size": 10, "font-family": "ui-monospace, monospace" }, trunc(ch.subtitle, 36)));

          // Collapse VPC button
          const vbtn = svgEl("g", { transform: "translate(" + (ch.w - 24) + ", 7)", style: "cursor:pointer;" });
          vbtn.appendChild(svgEl("rect", { x: 0, y: 0, width: 17, height: 17, rx: 3, fill: C.acctBg, stroke: C.vpcBd }));
          vbtn.appendChild(svgEl("text", { x: 8.5, y: 12.5, "text-anchor": "middle", fill: C.text, "font-size": 11, "font-weight": 700 }, ch.collapsed ? "+" : "−"));
          vbtn.addEventListener("click", (ev) => {
            ev.stopPropagation();
            if (callbacks && callbacks.onToggleVpc) callbacks.onToggleVpc(ch.id);
          });
          vg.appendChild(vbtn);

          vg.addEventListener("click", (ev) => {
            ev.stopPropagation();
            if (callbacks && callbacks.onSelect) callbacks.onSelect("VPC", ch.title, ch.data);
          });

          for (const vc of ch.children || []) {
            if (vc.kind === "subnet") {
              const sg = svgEl("g", { transform: "translate(" + vc.x + "," + vc.y + ")", style: "cursor:pointer;" });
              const fill = vc.tier === "public" ? C.subPub : (vc.tier === "inspected" ? C.subInsp : C.subPriv);
              sg.appendChild(svgEl("rect", { x: 0, y: 0, width: vc.w, height: vc.h, rx: 4, fill, stroke: C.acctBd, "stroke-width": 0.8 }));
              sg.appendChild(svgEl("text", { x: 7, y: 11, fill: C.text, "font-size": 10, "font-weight": 600, "font-family": "system-ui, sans-serif" }, trunc(vc.title, 34)));
              sg.appendChild(svgEl("text", { x: 7, y: 22, fill: C.muted, "font-size": 9, "font-family": "ui-monospace, monospace" }, trunc(vc.subtitle, 40)));
              sg.addEventListener("click", (ev) => {
                ev.stopPropagation();
                if (callbacks && callbacks.onSelect) callbacks.onSelect("Subnet", vc.title, vc.data);
              });
              vg.appendChild(sg);
            } else if (vc.kind === "chip") {
              const cg = svgEl("g", { transform: "translate(" + vc.x + "," + vc.y + ")", style: "cursor:pointer;" });
              const isNva = vc.chipKind === "nva";
              cg.appendChild(svgEl("rect", { x: 0, y: 0, width: vc.w, height: vc.h, rx: 4, fill: isNva ? C.dxBg : C.chipBg, stroke: isNva ? C.dxBd : C.acctBd, "stroke-width": isNva ? 1.3 : 0.7 }));
              cg.appendChild(svgEl("text", { x: 7, y: 14, fill: C.text, "font-size": 10, "font-family": "system-ui, sans-serif" }, trunc(vc.title, 36)));
              cg.addEventListener("click", (ev) => {
                ev.stopPropagation();
                if (callbacks && callbacks.onSelect) callbacks.onSelect(vc.chipKind.toUpperCase(), vc.title, vc.data);
              });
              vg.appendChild(cg);
            } else if (vc.kind === "more") {
              vg.appendChild(svgEl("text", { x: vc.x + 6, y: vc.y + 13, fill: C.muted, "font-size": 10, "font-style": "italic" }, vc.title));
            }
          }
          g.appendChild(vg);
        }
      }

      nodesLayer.appendChild(g);
    }

    // Draw cross-account & cross-VPC edges with gentle quadratic curves
    for (const e of layout.edges) {
      const st = EDGE_STYLE[e.kind] || EDGE_STYLE.tgw;
      const mx = (e.x1 + e.x2) / 2;
      const my = (e.y1 + e.y2) / 2;
      const dx = e.x2 - e.x1;
      const dy = e.y2 - e.y1;
      const len = Math.max(1, Math.hypot(dx, dy));
      const offset = Math.min(48, len * 0.14) * (e.kind === "gwlb" ? -1 : 1);
      const cx = mx - (dy / len) * offset;
      const cy = my + (dx / len) * offset;
      const pathD = "M " + e.x1 + " " + e.y1 + " Q " + cx + " " + cy + " " + e.x2 + " " + e.y2;

      const eg = svgEl("g", { style: "cursor:pointer;" });
      eg.appendChild(svgEl("path", {
        d: pathD,
        fill: "none",
        stroke: st.color,
        "stroke-width": st.width,
        "stroke-dasharray": st.dash,
        "marker-end": "url(#arrow-" + (EDGE_STYLE[e.kind] ? e.kind : "tgw") + ")",
        opacity: 0.85,
      }));
      const lx = (e.x1 + 2 * cx + e.x2) / 4;
      const ly = (e.y1 + 2 * cy + e.y2) / 4;
      const pillW = Math.min(180, Math.max(66, e.label.length * 6.2 + 12));
      eg.appendChild(svgEl("rect", { x: lx - pillW / 2, y: ly - 9, width: pillW, height: 17, rx: 4, fill: C.acctBg, stroke: st.color, "stroke-width": 0.9, opacity: 0.95 }));
      eg.appendChild(svgEl("text", { x: lx, y: ly + 3, "text-anchor": "middle", fill: C.text, "font-size": 9.5, "font-weight": 600, "font-family": "system-ui, sans-serif" }, trunc(e.label, 28)));
      eg.addEventListener("click", (ev) => {
        ev.stopPropagation();
        if (callbacks && callbacks.onSelect) callbacks.onSelect("Connection (" + e.kind.toUpperCase() + ")", e.label, e.raw);
      });
      edgesLayer.appendChild(eg);
    }

    svgContainer.appendChild(svg);
    return { svg, viewport };
  }

  root.MapperDiagram = { renderDiagram };
})(window);
