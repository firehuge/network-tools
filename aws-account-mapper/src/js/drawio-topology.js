// Draw.io export for topology layouts (High Level / All Assets / Per VPC), v0.3.4-beta.
// Uses native mxgraph.aws4 group and resource icon styles (no AWS artwork bundled),
// yellow sticky-note callouts, Edit Data custom properties, readable fonts (>=11px),
// white-backed edge labels, and tight page dimensions.
(function (root) {
  function xmlEsc(s) {
    return String(s === undefined || s === null ? "" : s)
      .replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;").replace(/'/g, "&apos;");
  }
  const GROUP = "points=[[0,0],[0.25,0],[0.5,0],[0.75,0],[1,0],[1,0.25],[1,0.5],[1,0.75],[1,1],[0.75,1],[0.5,1],[0.25,1],[0,1],[0,0.75],[0,0.5],[0,0.25]];outlineConnect=0;gradientColor=none;html=1;whiteSpace=wrap;fontSize=12;fontStyle=1;container=1;pointerEvents=0;collapsible=0;recursiveResize=0;shape=mxgraph.aws4.group;";
  const ICON = "sketch=0;outlineConnect=0;fontColor=#232F3E;gradientColor=none;strokeColor=#ffffff;dashed=0;verticalLabelPosition=bottom;verticalAlign=top;align=center;html=1;fontSize=11;fontStyle=0;aspect=fixed;shape=mxgraph.aws4.resourceIcon;";
  const STYLE = {
    account: GROUP + "grIcon=mxgraph.aws4.group_account;strokeColor=#CD2264;fillColor=#FFFFFF;verticalAlign=top;align=left;spacingLeft=30;fontColor=#CD2264;dashed=0;fontSize=12;",
    region: GROUP + "grIcon=mxgraph.aws4.group_region;strokeColor=#00A4A6;fillColor=none;verticalAlign=top;align=left;spacingLeft=30;fontColor=#147EBA;dashed=1;fontSize=11;",
    vpc: GROUP + "grIcon=mxgraph.aws4.group_vpc2;strokeColor=#8C4FFF;fillColor=#FFFFFF;verticalAlign=top;align=left;spacingLeft=30;fontColor=#232F3E;dashed=0;fontSize=12;",
    az: "fillColor=none;strokeColor=#147EBA;dashed=1;verticalAlign=top;fontStyle=1;fontColor=#147EBA;whiteSpace=wrap;html=1;fontSize=11;",
    subnetPublic: GROUP + "grIcon=mxgraph.aws4.group_security_group;grStroke=0;strokeColor=#7AA116;fillColor=#E9F3E6;verticalAlign=top;align=left;spacingLeft=30;fontColor=#248814;dashed=0;fontSize=11;",
    subnetPrivate: GROUP + "grIcon=mxgraph.aws4.group_security_group;grStroke=0;strokeColor=#147EBA;fillColor=#E6F2F8;verticalAlign=top;align=left;spacingLeft=30;fontColor=#147EBA;dashed=0;fontSize=11;",
    attached: "rounded=0;whiteSpace=wrap;html=1;dashed=1;strokeColor=#D9822B;fillColor=none;fontColor=#9A5B00;fontStyle=1;verticalAlign=top;align=left;spacingLeft=12;fontSize=12;container=1;",
    tile: "rounded=0;whiteSpace=wrap;html=1;dashed=1;strokeColor=#D9822B;fillColor=#FFF8E6;fontColor=#232F3E;fontSize=11;align=left;spacingLeft=8;",
    external: "rounded=1;whiteSpace=wrap;html=1;strokeColor=#5A6B85;fillColor=#FFFFFF;fontColor=#232F3E;fontStyle=1;align=left;spacingLeft=8;fontSize=12;",
    chip: "rounded=1;whiteSpace=wrap;html=1;fillColor=#F5F5F5;strokeColor=#666666;fontSize=11;align=left;spacingLeft=6;",
    stickynote: "shape=note;whiteSpace=wrap;html=1;backgroundOutline=1;darkOpacity=0.05;fillColor=#FFF9C4;strokeColor=#E0BE00;fontColor=#2E2A12;align=left;verticalAlign=top;spacing=8;fontSize=11;size=14;",
  };
  const RES = { tgw: ["transit_gateway", "#8C4FFF"], dxgw: ["direct_connect", "#8C4FFF"], internet: ["internet_gateway", "#8C4FFF"], onprem: ["corporate_data_center", "#7D8998"] };
  const EDGE = { tgw: "#8C4FFF", tgwpeer: "#C2185B", gwlb: "#0D9488", lb: "#8C4FFF", peering: "#2563EB", vpn: "#DC2626", dx: "#EA580C", ram: "#4F46E5", internet: "#5A6B85" };

  function buildDrawioTopology(layout) {
    const cells = ['<mxCell id="0"/>', '<mxCell id="1" parent="0"/>'];
    let next = 2;
    const idMap = new Map();
    const cellOfNode = new Map();
    const richLabels = new Map();
    function emit(node, parentCell) {
      const id = "c" + next++;
      cellOfNode.set(node, id);
      idMap.set(node.id, id);

      if (node.kind === "tgw" || node.kind === "dxgw") {
        const [res, fill] = RES[node.kind];
        const iw = 48;
        const val = (node.kind === "tgw" ? "TGW: " : "DX GW: ") + node.title;
        cells.push('<mxCell id="' + id + '" value="' + xmlEsc(val) + '" style="' + ICON + "fillColor=" + fill + ";resIcon=mxgraph.aws4." + res + ';fontSize=11;fontStyle=1;" vertex="1" parent="' + parentCell + '">' +
          '<mxGeometry x="' + Math.round(node.x + (node.w - iw) / 2) + '" y="' + Math.round(node.y) + '" width="' + iw + '" height="' + iw + '" as="geometry"/></mxCell>');
        return;
      }
      if (node.kind === "external") {
        const [res, fill] = RES[node.extKind] || RES.onprem;
        const size = Math.min(node.h - 14, 44);
        const iconId = "c" + next++;
        cells.push('<mxCell id="' + iconId + '" value="" style="' + ICON + "fillColor=" + fill + ";resIcon=mxgraph.aws4." + res + ';" vertex="1" parent="' + parentCell + '">' +
          '<mxGeometry x="' + (node.x + 10) + '" y="' + Math.round(node.y + (node.h - size) / 2) + '" width="' + size + '" height="' + size + '" as="geometry"/></mxCell>');
        const lines = xmlEsc(node.title) + "&lt;br&gt;&lt;font style=&quot;font-size:10px&quot; color=&quot;#5A6B85&quot;&gt;" + xmlEsc(node.subtitle || "") + "&lt;/font&gt;";
        cells.push('<mxCell id="' + id + '" value="' + lines + '" style="rounded=1;whiteSpace=wrap;html=1;strokeColor=' + (node.extKind === "onprem" ? "#7D8998" : "#8C4FFF") + ';fillColor=none;dashed=0;align=left;verticalAlign=middle;spacingLeft=' + (size + 16) + ';fontSize=12;fontStyle=1;fontColor=#232F3E;" vertex="1" parent="' + parentCell + '">' +
          '<mxGeometry x="' + node.x + '" y="' + node.y + '" width="' + node.w + '" height="' + node.h + '" as="geometry"/></mxCell>');
        return;
      }
      if (node.kind === "peertgw") {
        const iw = 46;
        const iconId = "c" + next++;
        cells.push('<mxCell id="' + iconId + '" value="" style="' + ICON + 'fillColor=#8C4FFF;resIcon=mxgraph.aws4.transit_gateway;" vertex="1" parent="' + parentCell + '">' +
          '<mxGeometry x="' + Math.round(node.x + (node.w - iw) / 2) + '" y="' + Math.round(node.y + 6) + '" width="' + iw + '" height="' + iw + '" as="geometry"/></mxCell>');
        const small = (t) => '&lt;font style=&quot;font-size:10px&quot; color=&quot;#5A6B85&quot;&gt;' + xmlEsc(t) + '&lt;/font&gt;';
        const val = '&lt;b&gt;Peer TGW&lt;/b&gt;&lt;br&gt;' + small(node.peerTgwId || "peer gateway") + '&lt;br&gt;' + small((node.ownerText || "") + (node.regionText ? " · " + node.regionText : ""));
        cells.push('<mxCell id="' + id + '" value="' + val + '" style="rounded=1;whiteSpace=wrap;html=1;dashed=1;dashPattern=6 4;strokeColor=#C2185B;fillColor=none;align=center;verticalAlign=bottom;spacingBottom=4;fontSize=12;fontColor=#232F3E;" vertex="1" parent="' + parentCell + '">' +
          '<mxGeometry x="' + node.x + '" y="' + node.y + '" width="' + node.w + '" height="' + node.h + '" as="geometry"/></mxCell>');
        return;
      }
      if (node.kind === "igwbadge") {
        cells.push('<mxCell id="' + id + '" value="" style="' + ICON + 'fillColor=#8C4FFF;resIcon=mxgraph.aws4.internet_gateway;" vertex="1" parent="' + parentCell + '">' +
          '<mxGeometry x="' + node.x + '" y="' + node.y + '" width="' + node.w + '" height="' + node.h + '" as="geometry"/></mxCell>');
        return;
      }
      if (node.kind === "tgwatt") {
        const col = { vpc: "#8C4FFF", vpn: "#DC2626", "direct-connect-gateway": "#EA580C", peering: "#C2185B", connect: "#0D9488" }[node.attType] || "#8C4FFF";
        cells.push('<mxCell id="' + id + '" value="" style="' + ICON + "fillColor=" + col + ';resIcon=mxgraph.aws4.transit_gateway_attachment;" vertex="1" parent="' + parentCell + '">' +
          '<mxGeometry x="' + node.x + '" y="' + node.y + '" width="' + node.w + '" height="' + node.h + '" as="geometry"/></mxCell>');
        return;
      }
      if (node.kind === "resource") {
        const RESMAP = { alb: ["application_load_balancer", "#8C4FFF"], nlb: ["network_load_balancer", "#8C4FFF"], gwlb: ["gateway_load_balancer", "#8C4FFF"], clb: ["classic_load_balancer", "#8C4FFF"], inst: ["ec2", "#ED7100"], nfw: ["network_firewall", "#DD344C"], nat: ["nat_gateway", "#8C4FFF"], vpce: ["endpoint", "#8C4FFF"], gwlbe: ["endpoints", "#8C4FFF"], igw: ["internet_gateway", "#8C4FFF"], vgw: ["vpn_gateway", "#8C4FFF"], tgw: ["transit_gateway_attachment", "#8C4FFF"] };
        const [res, fill] = RESMAP[node.icon] || ["ec2", "#ED7100"];
        const text = [node.title].concat(node.lines || []).join("\n") + (node.badge ? " [" + node.badge + "]" : "");
        cells.push('<mxCell id="' + id + '" value="' + xmlEsc(text).replace(/\n/g, "&lt;br&gt;") + '" style="' + ICON + "fillColor=" + fill + ";resIcon=mxgraph.aws4." + res + ';align=left;verticalLabelPosition=middle;verticalAlign=middle;labelPosition=right;spacingLeft=6;fontSize=11;' + (node.nva ? "fontStyle=1;" : "") + '" vertex="1" parent="' + parentCell + '">' +
          '<mxGeometry x="' + node.x + '" y="' + Math.round(node.y + Math.max(0, (node.h - 32) / 2)) + '" width="32" height="32" as="geometry"/></mxCell>');
        return;
      }
      if (node.kind === "note") {
        const text = (node.lines || []).map((ln) => (ln.text !== undefined ? ln.text : ln)).join("\n");
        if (node.kind === "note" && String(node.id || "").startsWith("rtnote:") && root.MapperRoutes) {
          const R = root.MapperRoutes;
          richLabels.set(id, (node.lines || []).map((ln) => {
            if (!ln.route) return ln.bold ? "<b>" + xmlEsc(ln.text) + "</b>" : xmlEsc(ln.text !== undefined ? ln.text : ln);
            const r = ln.route;
            const value = (d) => xmlEsc(d.label) + (R.showId(d) ? ' <font color="#5A6B85" style="font-size:9px">' + xmlEsc(d.id) + "</font>" : "");
            const tags = r.target.tags.map((t) => ' <b><font color="' + (t === "blackhole" ? "#b42318" : "#0f766e") + '" style="font-size:10px">[' + t + "]</font></b>").join("");
            return "&nbsp;&nbsp;" + value(r.dest) + " → " + value(r.target) + tags + (r.otherState ? " (" + xmlEsc(r.otherState) + ")" : "");
          }).join("<br>"));
        }
        cells.push('<mxCell id="' + id + '" value="' + xmlEsc(text).replace(/\n/g, "&lt;br&gt;") + '" style="rounded=0;whiteSpace=wrap;html=1;align=left;verticalAlign=top;spacingLeft=10;spacingTop=6;fontSize=11;strokeColor=#8C4FFF;fillColor=#F8F5FF;fontFamily=Courier New;" vertex="1" parent="' + parentCell + '">' +
          '<mxGeometry x="' + node.x + '" y="' + node.y + '" width="' + node.w + '" height="' + node.h + '" as="geometry"/></mxCell>');
        return;
      }
      if (node.kind === "stickynote") {
        const text = (node.title || "Talking points") + "\n" + (node.text || "");
        cells.push('<mxCell id="' + id + '" value="' + xmlEsc(text).replace(/\n/g, "&lt;br&gt;") + '" style="' + STYLE.stickynote + '" vertex="1" parent="' + parentCell + '">' +
          '<mxGeometry x="' + node.x + '" y="' + node.y + '" width="' + node.w + '" height="' + node.h + '" as="geometry"/></mxCell>');
        return;
      }
      if (node.kind === "peer") {
        const st = node.loaded === false ? STYLE.tile : "rounded=1;whiteSpace=wrap;html=1;strokeColor=#8C4FFF;fillColor=#FFFFFF;fontColor=#232F3E;fontSize=11;align=left;spacingLeft=12;verticalAlign=middle;";
        const text = [node.title, node.subtitle, node.subtitle2].filter(Boolean).join("\n");
        cells.push('<mxCell id="' + id + '" value="' + xmlEsc(text).replace(/\n/g, "&lt;br&gt;") + '" style="' + st + '" vertex="1" parent="' + parentCell + '">' +
          '<mxGeometry x="' + node.x + '" y="' + node.y + '" width="' + node.w + '" height="' + node.h + '" as="geometry"/></mxCell>');
        return;
      }

      let style = STYLE.chip, value = node.title;
      switch (node.kind) {
        case "account": style = STYLE.account; value = node.title + " (" + node.subtitle + ")"; break;
        case "region": style = STYLE.region; break;
        case "vpc": style = STYLE.vpc + (node.hasIgw && layout.viewMode === "high-level" ? "spacingRight=36;" : ""); value = node.title + " (" + node.subtitle + ")" + (node.summaryLine ? "\n" + (node.summaryLines && node.summaryLines.length ? node.summaryLines.join("\n") : node.summaryLine) : ""); break;
        case "az": style = STYLE.az; break;
        case "subnet": style = node.tier === "public" ? STYLE.subnetPublic : STYLE.subnetPrivate; value = node.title + "\n" + node.subtitle; break;
        case "attached-group": style = STYLE.attached; value = node.title + " — " + node.subtitle; break;
        case "acctile": style = STYLE.tile; value = node.compact ? (node.title || node.accountId) + "\n" + ((node.badges || []).join(" · ") || "Referenced") : (node.title || node.accountId) + "\nReferenced, not loaded\n" + ((node.badges || []).join(" · ") || "Referenced"); break;
      }
      cells.push('<mxCell id="' + id + '" value="' + xmlEsc(value).replace(/\n/g, "&lt;br&gt;") + '" style="' + style + '" vertex="1" parent="' + parentCell + '">' +
        '<mxGeometry x="' + node.x + '" y="' + node.y + '" width="' + node.w + '" height="' + node.h + '" as="geometry"/></mxCell>');
      for (const ch of node.children || []) emit(ch, id);
    }
    for (const n of layout.nodes) emit(n, "1");

    // Custom data properties (draw.io Edit Data) and clean labels.
    if (root.MapperDrawioData) {
      const nodeByCell = new Map();
      (function walk(list) { for (const n of list || []) { const cid = cellOfNode.get(n); if (cid) nodeByCell.set(cid, n); walk(n.children); } })(layout.nodes);
      for (let i = 0; i < cells.length; i++) {
        const m = cells[i].match(/^<mxCell id="(c\d+)" value="([^"]*)"/);
        if (!m || !nodeByCell.has(m[1])) continue;
        const node = nodeByCell.get(m[1]);
        const info = root.MapperDrawioData.describe(node, layout.model);
        let label = m[2].replace(/&lt;/g, "<").replace(/&gt;/g, ">").replace(/&quot;/g, '"').replace(/&apos;/g, "'").replace(/&amp;/g, "&");
        if (info.short != null && ["vpc", "subnet", "resource", "tgw"].includes(node.kind)) {
          label = info.short + (node.kind === "vpc" && node.summaryLine ? "\n" + (node.summaryLines && node.summaryLines.length ? node.summaryLines.join("\n") : node.summaryLine) : "");
        }
        const rawLabel = richLabels.has(m[1]) ? richLabels.get(m[1]) : label.replace(/\n/g, "<br>");
        const inner = cells[i].replace(/^<mxCell id="c\d+" value="[^"]*"/, '<mxCell value="' + xmlEsc(rawLabel) + '"');
        cells[i] = root.MapperDrawioData.objectOpen(m[1], rawLabel, info.props) + inner + "</object>";
      }
    }

    for (const e of layout.edges) {
      const pts = e.points && e.points.length ? e.points : [{ x: e.x1, y: e.y1 }, { x: e.x2, y: e.y2 }];
      const col = EDGE[e.kind] || "#8C4FFF";
      const dashed = ["peering", "tgwpeer", "vpn", "dx", "ram"].includes(e.kind) ? 1 : 0;
      const id = "c" + next++;
      const style = "edgeStyle=none;rounded=0;html=1;strokeWidth=2;strokeColor=" + col + ";dashed=" + dashed + ";endArrow=" + (e.noArrow ? "none" : "block") + ";endFill=1;fontSize=11;fontColor=#232F3E;labelBackgroundColor=#FFFFFF;";
      const mid = pts.slice(1, -1).map((p) => '<mxPoint x="' + p.x + '" y="' + p.y + '"/>').join("");
      const label = e.showLabel && e.label ? e.label : "";
      let geoAttr = "";
      let offsetEl = "";
      if (label && e.labelAt && pts.length > 1) {
        let total = 0; const segs = [];
        for (let i = 0; i < pts.length - 1; i++) { const l = Math.abs(pts[i + 1].x - pts[i].x) + Math.abs(pts[i + 1].y - pts[i].y); segs.push(l); total += l; }
        let bestD = Infinity, bestAlong = total / 2, bestPt = pts[0], acc = 0;
        for (let i = 0; i < pts.length - 1; i++) {
          const a = pts[i], b = pts[i + 1];
          const px = Math.max(Math.min(a.x, b.x), Math.min(Math.max(a.x, b.x), e.labelAt.x));
          const py = Math.max(Math.min(a.y, b.y), Math.min(Math.max(a.y, b.y), e.labelAt.y));
          const d = Math.hypot(px - e.labelAt.x, py - e.labelAt.y);
          if (d < bestD) { bestD = d; bestAlong = acc + Math.abs(px - a.x) + Math.abs(py - a.y); bestPt = { x: px, y: py }; }
          acc += segs[i];
        }
        const rel = total ? Math.max(-0.92, Math.min(0.92, (bestAlong / total) * 2 - 1)) : 0;
        geoAttr = ' x="' + rel.toFixed(3) + '" y="0"';
        const ox = Math.round(e.labelAt.x - bestPt.x);
        const oy = Math.round(e.labelAt.y - bestPt.y);
        if (Math.abs(ox) > 2 || Math.abs(oy) > 2) {
          offsetEl = '<mxPoint x="' + ox + '" y="' + oy + '" as="offset"/>';
        }
      }
      cells.push('<mxCell id="' + id + '" value="' + xmlEsc(label) + '" style="' + style + '" edge="1" parent="1">' +
        '<mxGeometry' + geoAttr + ' relative="1" as="geometry"><mxPoint x="' + pts[0].x + '" y="' + pts[0].y + '" as="sourcePoint"/><mxPoint x="' + pts[pts.length - 1].x + '" y="' + pts[pts.length - 1].y + '" as="targetPoint"/>' +
        (mid ? '<Array as="points">' + mid + "</Array>" : "") + offsetEl + "</mxGeometry></mxCell>");
    }
    return '<?xml version="1.0" encoding="UTF-8"?>\n' +
      '<mxfile host="aws-account-mapper" modified="' + xmlEsc(new Date().toISOString()) + '" version="0.3.4-beta">\n' +
      '  <diagram id="aws-map-1" name="AWS Account Map">\n' +
      '    <mxGraphModel dx="1420" dy="900" grid="1" gridSize="10" guides="1" tooltips="1" connect="1" arrows="1" fold="1" page="1" pageScale="1" pageWidth="' + Math.ceil(layout.width) + '" pageHeight="' + Math.ceil(layout.height) + '" background="#ffffff" adaptiveColors="none">\n' +
      '      <root>\n        ' + cells.join("\n        ") + "\n      </root>\n    </mxGraphModel>\n  </diagram>\n</mxfile>\n";
  }
  root.MapperDrawioTopology = { buildDrawioTopology };
})(window);
