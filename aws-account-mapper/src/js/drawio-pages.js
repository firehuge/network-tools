// Extra draw.io pages: TGW routing and legend. Native mxgraph.aws4 shapes only.
(function (root) {
  const D = () => root.MapperDrawioData;
  const esc = (s) => D().xmlEsc(s);
  const ICON = "sketch=0;outlineConnect=0;fontColor=#232F3E;gradientColor=none;strokeColor=#ffffff;dashed=0;verticalLabelPosition=bottom;verticalAlign=top;align=center;html=1;fontSize=11;aspect=fixed;shape=mxgraph.aws4.resourceIcon;";
  const GROUP = "points=[[0,0],[0.25,0],[0.5,0],[0.75,0],[1,0],[1,0.25],[1,0.5],[1,0.75],[1,1],[0.75,1],[0.5,1],[0.25,1],[0,1],[0,0.75],[0,0.5],[0,0.25]];outlineConnect=0;gradientColor=none;html=1;whiteSpace=wrap;fontSize=12;fontStyle=1;container=1;pointerEvents=0;collapsible=0;recursiveResize=0;shape=mxgraph.aws4.group;";

  function page(name, cells, w, h) {
    return '<?xml version="1.0" encoding="UTF-8"?>\n<mxfile host="aws-account-mapper" version="0.3.4-beta">\n  <diagram id="p" name="' + esc(name) + '">\n    <mxGraphModel dx="1420" dy="900" grid="1" gridSize="10" guides="1" tooltips="1" connect="1" arrows="1" fold="1" page="1" pageScale="1" pageWidth="' + Math.ceil(w) + '" pageHeight="' + Math.ceil(h) + '" background="#ffffff" adaptiveColors="none">\n      <root>\n        <mxCell id="0"/>\n        <mxCell id="1" parent="0"/>\n        ' + cells.join("\n        ") + "\n      </root>\n    </mxGraphModel>\n  </diagram>\n</mxfile>\n";
  }
  function box(id, label, style, x, y, w, h, props) {
    const cell = '<mxCell value="' + esc(label).replace(/\n/g, "&lt;br&gt;") + '" style="' + style + '" vertex="1" parent="1"><mxGeometry x="' + x + '" y="' + y + '" width="' + w + '" height="' + h + '" as="geometry"/></mxCell>';
    return props ? D().objectOpen(id, String(label).replace(/\n/g, "<br>"), props) + cell + "</object>" : '<mxCell id="' + id + '" ' + cell.slice(8);
  }
  function line(id, pts, color, dashed, label) {
    const mid = pts.slice(1, -1).map((p) => '<mxPoint x="' + p.x + '" y="' + p.y + '"/>').join("");
    return '<mxCell id="' + id + '" value="' + esc(label || "") + '" style="edgeStyle=none;rounded=0;html=1;strokeWidth=2;strokeColor=' + color + ";dashed=" + (dashed ? 1 : 0) + ';endArrow=block;endFill=1;fontSize=10;labelBackgroundColor=#FFFFFF;" edge="1" parent="1"><mxGeometry relative="1" as="geometry"><mxPoint x="' + pts[0].x + '" y="' + pts[0].y + '" as="sourcePoint"/><mxPoint x="' + pts[pts.length - 1].x + '" y="' + pts[pts.length - 1].y + '" as="targetPoint"/>' + (mid ? '<Array as="points">' + mid + "</Array>" : "") + "</mxGeometry></mxCell>";
  }

  function attName(model, a) {
    const res = a.resourceType === "vpc" && model.vpcs.has(a.resourceId) ? model.vpcs.get(a.resourceId).name : a.resourceId;
    return (a.name && a.name !== a.id ? a.name : a.id) + "\n" + (a.resourceType || "") + ": " + res;
  }

  function buildTgwRoutingPage(model) {
    const cells = [];
    let n = 2;
    const id = () => "r" + n++;
    cells.push(box(id(), "Transit Gateway routing", "text;html=1;fontSize=20;fontStyle=1;align=left;fontColor=#232F3E;", 40, 20, 500, 34));
    const tgws = Array.from(model.tgws.values()).sort((a, b) => String(a.id).localeCompare(b.id));
    let y = 80;
    const maxX = 1500;
    if (!tgws.length) cells.push(box(id(), "No Transit Gateway in the loaded data.", "text;html=1;fontSize=13;align=left;", 40, y, 400, 30));
    for (const t of tgws) {
      const atts = Array.from(model.tgwAttachments.values()).filter((a) => a.tgwId === t.id).sort((a, b) => String(a.routeTableId || "~").localeCompare(String(b.routeTableId || "~")) || String(a.id).localeCompare(b.id));
      const rtbs = Array.from(model.tgwRouteTables.values()).filter((r) => r.tgwId === t.id).sort((a, b) => String(a.id).localeCompare(b.id));
      const ax = 40, aw = 380, rowH = 62;
      cells.push(box(id(), "Attachments (" + atts.length + ")", "text;html=1;fontSize=13;fontStyle=1;align=left;fontColor=#232F3E;", ax, y, aw, 24));
      const top = y + 36;
      const attY = new Map();
      atts.forEach((a, i) => {
        const ay = top + i * rowH;
        attY.set(a.id, ay + 24);
        cells.push(box(id(), attName(model, a), "rounded=0;whiteSpace=wrap;html=1;align=left;spacingLeft=38;fontSize=11;strokeColor=#8C4FFF;fillColor=#FFFFFF;", ax, ay, aw, 48, {
          Type: "Transit Gateway Attachment", AttachmentId: a.id, Name: a.name, AttachmentType: a.resourceType, ResourceId: a.resourceId,
          ResourceOwner: D().acct(model, a.resourceOwnerId), TransitGatewayId: a.tgwId, AssociatedRouteTable: a.routeTableId || "", State: a.state,
        }));
        cells.push(box(id(), "", ICON + "fillColor=#8C4FFF;resIcon=mxgraph.aws4.transit_gateway_attachment;", ax + 7, ay + 12, 24, 24));
      });
      const busX = ax + aw + 50;
      const tgwX = busX + 70;
      const midY = top + Math.max(0, atts.length * rowH - rowH) / 2 + 24;
      const noArrow = (c) => c.replace("endArrow=block", "endArrow=none");
      atts.forEach((a) => cells.push(noArrow(line(id(), [{ x: ax + aw, y: attY.get(a.id) }, { x: busX, y: attY.get(a.id) }], "#8C4FFF", false, ""))));
      if (atts.length) {
        const ys = atts.map((a) => attY.get(a.id));
        cells.push(noArrow(line(id(), [{ x: busX, y: Math.min(...ys) }, { x: busX, y: Math.max(...ys) }], "#8C4FFF", false, "")));
        cells.push(line(id(), [{ x: busX, y: midY }, { x: tgwX, y: midY }], "#8C4FFF", false, ""));
      }
      cells.push(box(id(), "TGW: " + t.name, ICON + "fillColor=#8C4FFF;resIcon=mxgraph.aws4.transit_gateway;", tgwX, midY - 32, 64, 64,
        { Type: "Transit Gateway", TransitGatewayId: t.id, Name: t.name, OwnerAccount: D().acct(model, t.ownerId) }));
      cells.push(box(id(), t.id + "\nOwner " + D().acct(model, t.ownerId), "text;html=1;fontSize=10;align=center;fontColor=#5A6B85;", tgwX - 80, midY + 62, 224, 32));

      const rx = tgwX + 190, rw = 560;
      cells.push(box(id(), "Transit Gateway route tables (" + rtbs.length + ")", "text;html=1;fontSize=13;fontStyle=1;align=left;fontColor=#232F3E;", rx, y, rw, 24));
      let ry = top;
      const rtbMid = new Map();
      rtbs.forEach((r) => {
        const routes = r.routes || [];
        const associated = atts.filter((a) => a.routeTableId === r.id);
        const propagated = new Set();
        for (const rt of routes) if (rt.Type === "propagated") for (const ta of rt.TransitGatewayAttachments || []) propagated.add(ta.TransitGatewayAttachmentId);
        const nm = (pid) => { const a = model.tgwAttachments.get(pid); return a && a.name ? a.name : pid; };
        const head = r.name + "\n" + r.id + "\nAssociated attachments: " + (associated.map((a) => a.name || a.id).join(", ") || "none") +
          "\nPropagating attachments: " + (Array.from(propagated).map(nm).join(", ") || "none");
        const rowsTxt = routes.length ? routes.map((rt) => {
          const via = (rt.TransitGatewayAttachments || []).map((ta) => nm(ta.TransitGatewayAttachmentId)).join(", ");
          return (rt.DestinationCidrBlock || rt.DestinationPrefixListId || "") + "    " + (rt.Type || "") + "    " + (rt.State || "") + (via ? "    via " + via : "");
        }) : ["(no routes collected)"];
        const label = head + "\n\nDestination    type    state    next hop\n" + rowsTxt.join("\n");
        const h = 24 + label.split("\n").length * 16;
        cells.push(box(id(), label, "rounded=0;whiteSpace=wrap;html=1;align=left;verticalAlign=top;spacingLeft=10;spacingTop=6;fontSize=11;strokeColor=#8C4FFF;fillColor=#F8F5FF;", rx, ry, rw, h, {
          Type: "Transit Gateway Route Table", TransitGatewayRouteTableId: r.id, Name: r.name, TransitGatewayId: r.tgwId,
          Associations: associated.map((a) => a.id), Propagations: Array.from(propagated),
          Routes: routes.map((rt) => (rt.DestinationCidrBlock || "") + " " + (rt.Type || "") + " " + (rt.State || "")),
        }));
        rtbMid.set(r.id, ry + 22);
        ry += h + 24;
      });
      if (rtbs.length) {
        const rb = rx - 50;
        const ys = rtbs.map((r) => rtbMid.get(r.id));
        cells.push(noArrow(line(id(), [{ x: tgwX + 64, y: midY }, { x: rb, y: midY }], "#8C4FFF", false, "")));
        cells.push(noArrow(line(id(), [{ x: rb, y: Math.min(midY, ...ys) }, { x: rb, y: Math.max(midY, ...ys) }], "#8C4FFF", false, "")));
        rtbs.forEach((r) => cells.push(line(id(), [{ x: rb, y: rtbMid.get(r.id) }, { x: rx, y: rtbMid.get(r.id) }], "#8C4FFF", false, "")));
      }
      y = Math.max(top + atts.length * rowH, ry, midY + 90) + 60;
    }
    return { name: "TGW Routing", xml: page("TGW Routing", cells, maxX, y + 20) };
  }

  function buildLegendPage() {
    const cells = [];
    let n = 2;
    const id = () => "l" + n++;
    cells.push(box(id(), "Legend", "text;html=1;fontSize=20;fontStyle=1;align=left;fontColor=#232F3E;", 40, 20, 300, 34));
    const icons = [
      ["transit_gateway", "#8C4FFF", "Transit Gateway"], ["transit_gateway_attachment", "#8C4FFF", "TGW attachment"],
      ["direct_connect", "#8C4FFF", "Direct Connect gateway"], ["internet_gateway", "#8C4FFF", "Internet gateway"],
      ["nat_gateway", "#8C4FFF", "NAT gateway"], ["application_load_balancer", "#8C4FFF", "Application Load Balancer"],
      ["network_load_balancer", "#8C4FFF", "Network Load Balancer"], ["gateway_load_balancer", "#8C4FFF", "Gateway Load Balancer"],
      ["endpoints", "#8C4FFF", "GWLB endpoint"], ["endpoint", "#8C4FFF", "VPC endpoint"],
      ["vpn_gateway", "#8C4FFF", "Virtual private gateway"], ["ec2", "#ED7100", "EC2 instance"],
      ["network_firewall", "#DD344C", "Firewall / NVA"], ["corporate_data_center", "#7D8998", "On-premises"],
    ];
    cells.push(box(id(), "Resources", "text;html=1;fontSize=13;fontStyle=1;align=left;", 40, 70, 200, 22));
    icons.forEach((ic, i) => {
      const col = i % 4, row = Math.floor(i / 4);
      const x = 40 + col * 230, y = 104 + row * 96;
      cells.push(box(id(), ic[2], ICON + "fillColor=" + ic[1] + ";resIcon=mxgraph.aws4." + ic[0] + ";", x, y, 44, 44));
    });
    const gy = 104 + Math.ceil(icons.length / 4) * 96 + 10;
    cells.push(box(id(), "Groups", "text;html=1;fontSize=13;fontStyle=1;align=left;", 40, gy, 200, 22));
    const groups = [
      [GROUP + "grIcon=mxgraph.aws4.group_account;strokeColor=#CD2264;fillColor=none;verticalAlign=top;align=left;spacingLeft=30;fontColor=#CD2264;", "AWS account"],
      [GROUP + "grIcon=mxgraph.aws4.group_region;strokeColor=#00A4A6;fillColor=none;verticalAlign=top;align=left;spacingLeft=30;fontColor=#147EBA;dashed=1;", "Region"],
      [GROUP + "grIcon=mxgraph.aws4.group_vpc2;strokeColor=#8C4FFF;fillColor=none;verticalAlign=top;align=left;spacingLeft=30;fontColor=#8C4FFF;", "VPC"],
      [GROUP + "grIcon=mxgraph.aws4.group_security_group;grStroke=0;strokeColor=#7AA116;fillColor=#E9F3E6;verticalAlign=top;align=left;spacingLeft=30;fontColor=#248814;fontSize=10;", "Public subnet"],
      [GROUP + "grIcon=mxgraph.aws4.group_security_group;grStroke=0;strokeColor=#147EBA;fillColor=#E6F2F8;verticalAlign=top;align=left;spacingLeft=30;fontColor=#147EBA;fontSize=10;", "Private subnet"],
    ];
    groups.forEach((g, i) => cells.push(box(id(), g[1], g[0], 40 + i * 180, gy + 32, 160, 70)));
    const ly = gy + 130;
    cells.push(box(id(), "Connections", "text;html=1;fontSize=13;fontStyle=1;align=left;", 40, ly, 200, 22));
    const lines = [["#8C4FFF", false, "TGW attachment"], ["#C2185B", true, "TGW peering"], ["#2563EB", true, "VPC peering"], ["#0D9488", false, "GWLB endpoint"], ["#DC2626", true, "Site-to-Site VPN (IPsec)"], ["#EA580C", true, "Direct Connect"], ["#5A6B85", false, "Internet"]];
    lines.forEach((l, i) => {
      const y = ly + 40 + i * 30;
      cells.push(line(id(), [{ x: 40, y }, { x: 140, y }], l[0], l[1], ""));
      cells.push(box(id(), l[2], "text;html=1;fontSize=11;align=left;", 156, y - 10, 260, 20));
    });
    cells.push(box(id(), "Every shape carries its AWS details (IDs, CIDRs, route tables, account) in Edit Data.", "text;html=1;fontSize=11;align=left;fontColor=#5A6B85;", 460, ly + 40, 460, 40));
    return { name: "Legend", xml: page("Legend", cells, 1000, ly + 40 + lines.length * 30 + 40) };
  }

  // Route table summary panel for a VPC page, placed to the right of the existing content.
  function routeSummaryXml(model, vpcId, x, y) {
    return null;
  }

  // Same content as simple boxes for Visio.
  function tgwRoutingVisio(model) {
    const boxes = [], lines = [];
    const tgws = Array.from(model.tgws.values()).sort((a, b) => String(a.id).localeCompare(b.id));
    let y = 80, maxY = 300;
    boxes.push({ text: "Transit Gateway routing", x: 40, y: 20, w: 500, h: 34, style: { fill: "#FFFFFF", line: "#FFFFFF", left: true, bold: true, fontSize: 16 } });
    for (const t of tgws) {
      const atts = Array.from(model.tgwAttachments.values()).filter((a) => a.tgwId === t.id).sort((a, b) => String(a.routeTableId || "~").localeCompare(String(b.routeTableId || "~")) || String(a.id).localeCompare(b.id));
      const rtbs = Array.from(model.tgwRouteTables.values()).filter((r) => r.tgwId === t.id);
      const ax = 40, aw = 380, rowH = 62, top = y + 36;
      boxes.push({ text: "Attachments (" + atts.length + ")", x: ax, y, w: aw, h: 24, style: { fill: "#FFFFFF", line: "#FFFFFF", left: true, bold: true, fontSize: 11 } });
      const busX = ax + aw + 50, tgwX = busX + 70;
      const ys = [];
      atts.forEach((a, i) => {
        const ay = top + i * rowH;
        ys.push(ay + 24);
        boxes.push({ text: attName(model, a), x: ax, y: ay, w: aw, h: 48, style: { fill: "#FFFFFF", line: "#8C4FFF", left: true, fontSize: 8 } });
        lines.push({ points: [{ x: ax + aw, y: ay + 24 }, { x: busX, y: ay + 24 }], arrow: false });
      });
      const midY = top + Math.max(0, atts.length * rowH - rowH) / 2 + 24;
      if (ys.length) {
        lines.push({ points: [{ x: busX, y: Math.min(...ys) }, { x: busX, y: Math.max(...ys) }], arrow: false });
        lines.push({ points: [{ x: busX, y: midY }, { x: tgwX, y: midY }] });
      }
      boxes.push({ text: "TGW: " + t.name + "\n" + t.id + "\nOwner " + D().acct(model, t.ownerId), x: tgwX, y: midY - 40, w: 150, h: 80, style: { fill: "#F8F5FF", line: "#8C4FFF", fontSize: 8 } });
      const rx = tgwX + 190, rw = 560;
      boxes.push({ text: "Transit Gateway route tables (" + rtbs.length + ")", x: rx, y, w: rw, h: 24, style: { fill: "#FFFFFF", line: "#FFFFFF", left: true, bold: true, fontSize: 11 } });
      let ry = top;
      const mids = [];
      rtbs.forEach((r) => {
        const routes = r.routes || [];
        const associated = atts.filter((a) => a.routeTableId === r.id);
        const propagated = new Set();
        for (const rt of routes) if (rt.Type === "propagated") for (const ta of rt.TransitGatewayAttachments || []) propagated.add(ta.TransitGatewayAttachmentId);
        const nm = (pid) => { const a = model.tgwAttachments.get(pid); return a && a.name ? a.name : pid; };
        const txt = [r.name, r.id, "Associated attachments: " + (associated.map((a) => a.name || a.id).join(", ") || "none"), "Propagating attachments: " + (Array.from(propagated).map(nm).join(", ") || "none"), ""]
          .concat(routes.map((rt) => (rt.DestinationCidrBlock || rt.DestinationPrefixListId || "") + "    " + (rt.Type || "") + "    " + (rt.State || "") + "    via " + (rt.TransitGatewayAttachments || []).map((ta) => nm(ta.TransitGatewayAttachmentId)).join(", ")));
        const h = 24 + txt.length * 16;
        boxes.push({ text: txt.join("\n"), x: rx, y: ry, w: rw, h, style: { fill: "#F8F5FF", line: "#8C4FFF", left: true, top: true, fontSize: 8 } });
        mids.push(ry + 22);
        lines.push({ points: [{ x: rx - 50, y: ry + 22 }, { x: rx, y: ry + 22 }] });
        ry += h + 24;
      });
      if (mids.length) {
        const rb = rx - 50;
        lines.push({ points: [{ x: tgwX + 150, y: midY }, { x: rb, y: midY }], arrow: false });
        lines.push({ points: [{ x: rb, y: Math.min(midY, ...mids) }, { x: rb, y: Math.max(midY, ...mids) }], arrow: false });
      }
      y = Math.max(top + atts.length * rowH, ry, midY + 90) + 60;
      maxY = y;
    }
    return { name: "TGW Routing", boxes, lines, width: 1500, height: maxY + 20 };
  }

  function legendVisio() {
    const boxes = [], lines = [];
    boxes.push({ text: "Legend", x: 40, y: 20, w: 300, h: 34, style: { fill: "#FFFFFF", line: "#FFFFFF", left: true, bold: true, fontSize: 16 } });
    const items = ["Transit Gateway", "TGW attachment", "Direct Connect gateway", "Internet gateway", "NAT gateway", "Application Load Balancer", "Network Load Balancer", "Gateway Load Balancer", "GWLB endpoint", "VPC endpoint", "Virtual private gateway", "EC2 instance", "Firewall / NVA", "On-premises"];
    items.forEach((t, i) => boxes.push({ text: t, x: 40 + (i % 4) * 230, y: 80 + Math.floor(i / 4) * 50, w: 210, h: 36, style: { fill: "#F8F5FF", line: "#8C4FFF", left: true, fontSize: 9 } }));
    const ly = 80 + Math.ceil(items.length / 4) * 50 + 20;
    const ls = [["#8C4FFF", false, "TGW attachment"], ["#C2185B", true, "TGW peering"], ["#2563EB", true, "VPC peering"], ["#0D9488", false, "GWLB endpoint"], ["#DC2626", true, "Site-to-Site VPN (IPsec)"], ["#EA580C", true, "Direct Connect"], ["#5A6B85", false, "Internet"]];
    ls.forEach((l, i) => {
      const y = ly + i * 30;
      lines.push({ points: [{ x: 40, y }, { x: 140, y }], color: l[0], dashed: l[1] });
      boxes.push({ text: l[2], x: 156, y: y - 10, w: 260, h: 20, style: { fill: "#FFFFFF", line: "#FFFFFF", left: true, fontSize: 9 } });
    });
    return { name: "Legend", boxes, lines, width: 1000, height: ly + ls.length * 30 + 40 };
  }

  root.MapperDrawioPages = { buildTgwRoutingPage, buildLegendPage, routeSummaryXml, tgwRoutingVisio, legendVisio };
})(window);
