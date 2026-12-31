// Visio (.vsdx) export built in the browser: OPC package + Visio XML, no external libraries.
// Uses the same layout tree as the draw.io export (account > VPC > subnet/asset), with Visio groups.
(function (root) {
  const NS = "http://schemas.microsoft.com/office/visio/2012/main";
  const REL = "http://schemas.openxmlformats.org/officeDocument/2006/relationships";
  const PX = 96; // layout pixels per inch

  function x(s) {
    return String(s === undefined || s === null ? "" : s)
      .replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F]/g, "")
      .replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");
  }
  function n(v) { return (Math.round(v * 10000) / 10000).toString(); }

  function geometryRect() {
    return '<Section N="Geometry" IX="0">' +
      '<Cell N="NoFill" V="0"/><Cell N="NoLine" V="0"/><Cell N="NoShow" V="0"/><Cell N="NoSnap" V="0"/><Cell N="NoQuickDrag" V="0"/>' +
      '<Row T="RelMoveTo" IX="1"><Cell N="X" V="0"/><Cell N="Y" V="0"/></Row>' +
      '<Row T="RelLineTo" IX="2"><Cell N="X" V="1"/><Cell N="Y" V="0"/></Row>' +
      '<Row T="RelLineTo" IX="3"><Cell N="X" V="1"/><Cell N="Y" V="1"/></Row>' +
      '<Row T="RelLineTo" IX="4"><Cell N="X" V="0"/><Cell N="Y" V="1"/></Row>' +
      '<Row T="RelLineTo" IX="5"><Cell N="X" V="0"/><Cell N="Y" V="0"/></Row>' +
      "</Section>";
  }

  // node: {x,y,w,h} in parent-local pixels, parentH in pixels
  function shapeXml(id, node, parentH, style, childrenXml) {
    const w = node.w / PX, h = node.h / PX;
    const pinX = (node.x + node.w / 2) / PX;
    const pinY = (parentH - node.y - node.h / 2) / PX;
    const isGroup = childrenXml !== undefined;
    const cells = [
      '<Cell N="PinX" V="' + n(pinX) + '"/>',
      '<Cell N="PinY" V="' + n(pinY) + '"/>',
      '<Cell N="Width" V="' + n(w) + '"/>',
      '<Cell N="Height" V="' + n(h) + '"/>',
      '<Cell N="LocPinX" V="' + n(w / 2) + '" F="Width*0.5"/>',
      '<Cell N="LocPinY" V="' + n(h / 2) + '" F="Height*0.5"/>',
      '<Cell N="Angle" V="0"/>',
      '<Cell N="FillForegnd" V="' + style.fill + '"/>',
      '<Cell N="FillPattern" V="' + (style.noFill ? 0 : 1) + '"/>',
      '<Cell N="LineColor" V="' + style.line + '"/>',
      '<Cell N="LineWeight" V="' + n(style.weight || 0.01) + '"/>',
      '<Cell N="LinePattern" V="' + (style.dashed ? 2 : 1) + '"/>',
      '<Cell N="VerticalAlign" V="' + (style.top ? 0 : 1) + '"/>',
      '<Cell N="LeftMargin" V="' + (style.tightMargins ? "0" : "0.04") + '"/><Cell N="RightMargin" V="' + (style.tightMargins ? "0" : "0.04") + '"/><Cell N="TopMargin" V="0.02"/><Cell N="BottomMargin" V="0.02"/>',
    ];
    if (isGroup) {
      cells.push('<Cell N="SelectMode" V="1"/>');
      cells.push('<Cell N="DisplayMode" V="0"/>');
    }
    const para = '<Section N="Paragraph"><Row IX="0"><Cell N="HorzAlign" V="' + (style.left ? 0 : 1) + '"/></Row></Section>';
    if (style.rightMargin) cells.push('<Cell N="RightMargin" V="' + n(style.rightMargin) + '"/>');
    const chars = '<Section N="Character"><Row IX="0"><Cell N="Color" V="' + (style.font || "#232F3E") + '"/><Cell N="Size" V="' + n((style.fontSize || 10) / 72) + '"/><Cell N="Style" V="' + (style.bold ? 1 : 0) + '"/></Row></Section>';
    const text = node.text ? "<Text>" + x(node.text) + "</Text>" : "";
    return '<Shape ID="' + id + '" NameU="' + x(node.name || "Shape." + id) + '" Type="' + (isGroup ? "Group" : "Shape") + '" LineStyle="0" FillStyle="0" TextStyle="0">' +
      cells.join("") + geometryRect() + para + chars + text +
      (isGroup ? "<Shapes>" + childrenXml + "</Shapes>" : "") +
      "</Shape>";
  }

  function connectorXml(id, x1, y1, x2, y2, pageH, color, dashed, label) {
    const bx = x1 / PX, by = (pageH - y1) / PX, ex = x2 / PX, ey = (pageH - y2) / PX;
    const w = ex - bx, h = ey - by;
    const cells = [
      '<Cell N="BeginX" V="' + n(bx) + '"/><Cell N="BeginY" V="' + n(by) + '"/>',
      '<Cell N="EndX" V="' + n(ex) + '"/><Cell N="EndY" V="' + n(ey) + '"/>',
      '<Cell N="PinX" V="' + n((bx + ex) / 2) + '" F="(BeginX+EndX)/2"/>',
      '<Cell N="PinY" V="' + n((by + ey) / 2) + '" F="(BeginY+EndY)/2"/>',
      '<Cell N="Width" V="' + n(w) + '" F="EndX-BeginX"/>',
      '<Cell N="Height" V="' + n(h) + '" F="EndY-BeginY"/>',
      '<Cell N="LocPinX" V="' + n(w / 2) + '" F="Width*0.5"/>',
      '<Cell N="LocPinY" V="' + n(h / 2) + '" F="Height*0.5"/>',
      '<Cell N="LineColor" V="' + color + '"/>',
      '<Cell N="LineWeight" V="0.02"/>',
      '<Cell N="LinePattern" V="' + (dashed ? 2 : 1) + '"/>',
      '<Cell N="EndArrow" V="0"/>',
      '<Cell N="ObjType" V="2"/>',
    ];
    const geom = '<Section N="Geometry" IX="0"><Cell N="NoFill" V="1"/><Cell N="NoLine" V="0"/>' +
      '<Row T="MoveTo" IX="1"><Cell N="X" V="0" F="Width*0"/><Cell N="Y" V="0" F="Height*0"/></Row>' +
      '<Row T="LineTo" IX="2"><Cell N="X" V="' + n(w) + '" F="Width*1"/><Cell N="Y" V="' + n(h) + '" F="Height*1"/></Row></Section>';
    const chars = '<Section N="Character"><Row IX="0"><Cell N="Color" V="' + color + '"/><Cell N="Size" V="0.1111"/></Row></Section>';
    return '<Shape ID="' + id + '" NameU="Connector.' + id + '" Type="Shape" LineStyle="0" FillStyle="0" TextStyle="0">' +
      cells.join("") + geom + chars + (label ? "<Text>" + x(label) + "</Text>" : "") + "</Shape>";
  }

  const CHIP_STYLE = {
    subnetPublic: { fill: "#E7F7EF", line: "#16794B", left: true, fontSize: 9 },
    subnet: { fill: "#EEF3FA", line: "#1D5FD1", left: true, fontSize: 9 },
    chip: { fill: "#F3ECFF", line: "#7C3AED", left: true, fontSize: 9 },
    more: { fill: "#FFFFFF", line: "#9AA9C4", left: true, fontSize: 8, dashed: true },
  };

  function redactText(s, redactor) {
    return redactor ? redactor(String(s || "")) : String(s || "");
  }

  const TOPO_STYLE = {
    account: { fill: "#FFFFFF", line: "#CD2264", weight: 0.02, top: true, left: true, bold: true, font: "#CD2264", fontSize: 11 },
    region: { fill: "#FFFFFF", noFill: true, line: "#00A4A6", dashed: true, top: true, left: true, font: "#147EBA", fontSize: 9 },
    vpc: { fill: "#FFFFFF", line: "#8C4FFF", weight: 0.015, top: true, left: true, bold: true, font: "#8C4FFF", fontSize: 10 },
    az: { fill: "#FFFFFF", noFill: true, line: "#147EBA", dashed: true, top: true, left: true, font: "#147EBA", fontSize: 8 },
    subnetPublic: { fill: "#E9F3E6", line: "#7AA116", left: true, fontSize: 8 },
    subnetPrivate: { fill: "#E6F2F8", line: "#147EBA", left: true, fontSize: 8 },
    hub: { fill: "#8C4FFF", line: "#FFFFFF", bold: true, font: "#FFFFFF", fontSize: 8 },
    chip: { fill: "#F5F5F5", line: "#666666", left: true, fontSize: 8 },
    external: { fill: "#F5F5F5", line: "#5A6B85", bold: true, fontSize: 9 },
    group: { fill: "#FFFFFF", noFill: true, line: "#D9822B", dashed: true, top: true, left: true, bold: true, font: "#9A5B00", fontSize: 11 },
    tile: { fill: "#FFF8E6", line: "#D9822B", dashed: true, left: true, font: "#9A5B00", fontSize: 8 },
  };

  // Polyline connector: bounding box of all points, geometry rows relative to begin point.
  function polylineXml(id, pts, pageH, color, dashed, label, arrow) {
    const xs = pts.map((p) => p.x), ys = pts.map((p) => (pageH - p.y));
    const minX = Math.min(...xs), minY = Math.min(...ys);
    const w = Math.max(...xs) - minX, h = Math.max(...ys) - minY;
    const bx = pts[0].x, by = pageH - pts[0].y, ex = pts[pts.length - 1].x, ey = pageH - pts[pts.length - 1].y;
    const cells = [
      '<Cell N="PinX" V="' + n(minX / PX + w / PX / 2) + '"/><Cell N="PinY" V="' + n(minY / PX + h / PX / 2) + '"/>',
      '<Cell N="Width" V="' + n(w / PX) + '"/><Cell N="Height" V="' + n(h / PX) + '"/>',
      '<Cell N="LocPinX" V="' + n(w / PX / 2) + '"/><Cell N="LocPinY" V="' + n(h / PX / 2) + '"/>',
      '<Cell N="BeginX" V="' + n(bx / PX) + '"/><Cell N="BeginY" V="' + n(by / PX) + '"/>',
      '<Cell N="EndX" V="' + n(ex / PX) + '"/><Cell N="EndY" V="' + n(ey / PX) + '"/>',
      '<Cell N="LineColor" V="' + color + '"/><Cell N="LineWeight" V="0.02"/>',
      '<Cell N="LinePattern" V="' + (dashed ? 2 : 1) + '"/>',
      '<Cell N="EndArrow" V="' + (arrow ? 4 : 0) + '"/>',
    ];
    const rows = pts.map((p, i) => '<Row T="' + (i ? "LineTo" : "MoveTo") + '" IX="' + (i + 1) + '"><Cell N="X" V="' + n((p.x - minX) / PX) + '"/><Cell N="Y" V="' + n((pageH - p.y - minY) / PX) + '"/></Row>').join("");
    const geom = '<Section N="Geometry" IX="0"><Cell N="NoFill" V="1"/><Cell N="NoLine" V="0"/>' + rows + "</Section>";
    const chars = '<Section N="Character"><Row IX="0"><Cell N="Color" V="' + color + '"/><Cell N="Size" V="0.1111"/></Row></Section>';
    return '<Shape ID="' + id + '" NameU="Connector.' + id + '" Type="Shape" LineStyle="0" FillStyle="0" TextStyle="0">' +
      cells.join("") + geom + chars + (label ? "<Text>" + x(label) + "</Text>" : "") + "</Shape>";
  }

  function buildTopologyPageXml(layout, redactor) {
    const pageH = layout.height;
    let nextId = 1;
    const shapes = [];
    function emit(node, parentH) {
      const id = nextId++;
      let st = TOPO_STYLE.chip;
      let text = node.title;
      switch (node.kind) {
        case "account": st = TOPO_STYLE.account; text = node.title + " (" + node.subtitle + ")" + (node.summaryLine ? "\n" + (node.summaryLines && node.summaryLines.length ? node.summaryLines.join("\n") : node.summaryLine) : ""); break;
        case "region": st = TOPO_STYLE.region; break;
        case "vpc": st = Object.assign({}, TOPO_STYLE.vpc, node.hasIgw ? { rightMargin: 0.36 } : {}); text = node.title + " (" + node.subtitle + ")" + (node.summaryLine ? "\n" + (node.summaryLines && node.summaryLines.length ? node.summaryLines.join("\n") : node.summaryLine) : ""); break;
        case "az": st = TOPO_STYLE.az; break;
        case "subnet": st = node.tier === "public" ? TOPO_STYLE.subnetPublic : TOPO_STYLE.subnetPrivate; text = node.title + "\n" + node.subtitle; break;
        case "tgw": case "dxgw": st = TOPO_STYLE.hub; text = (node.kind === "tgw" ? "TGW: " : "DX GW: ") + node.title; break;
        case "external": st = TOPO_STYLE.external; text = node.title + "\n" + node.subtitle; break;
        case "peertgw": st = { fill: "#FFFFFF", line: "#C2185B", font: "#232F3E", fontSize: 8 }; text = "Peer TGW\n" + (node.peerTgwId || "") + "\n" + (node.ownerText || "") + (node.regionText ? "\n" + node.regionText : ""); break;
        case "attached-group": st = TOPO_STYLE.group; text = node.collapsed ? node.title + "\n" + node.subtitle : node.title + " — " + node.subtitle; break;
        case "resource": st = node.nva ? { fill: "#FDEDEC", line: "#C0392B", left: true, fontSize: 8 } : TOPO_STYLE.chip; text = [node.title].concat(node.lines || []).join("\n") + (node.badge ? " [" + node.badge + "]" : ""); break;
        case "tgwatt": st = { fill: "#FFFFFF", line: "#8C4FFF", weight: 0.02, fontSize: 6 }; text = ""; break;
        case "peer": st = node.loaded === false ? TOPO_STYLE.tile : TOPO_STYLE.vpc; text = [node.title, node.subtitle, node.subtitle2].filter(Boolean).join("\n"); break;
        case "note": st = { fill: "#F8F5FF", line: "#8C4FFF", left: true, top: true, fontSize: 8 }; text = (node.lines || []).map((ln) => (ln.text !== undefined ? ln.text : ln)).join("\n"); break;
        case "acctile": st = TOPO_STYLE.tile; text = node.compact ? (node.title || node.accountId) + "\n" + ((node.badges || []).join(" · ") || "Referenced") : (node.title || node.accountId) + "\nReferenced, not loaded\n" + ((node.badges || []).join(" · ") || "Referenced"); break;
        case "stickynote": st = { fill: "#FFF9C4", line: "#E0BE00", top: true, left: true, font: "#2E2A12", fontSize: 9 }; text = (node.title || "Talking points") + "\n" + (node.text || ""); break;
        case "igwbadge": st = { fill: "#8C4FFF", line: "#FFFFFF", bold: true, font: "#FFFFFF", fontSize: 6, tightMargins: true }; text = "IGW"; break;
      }
      const kids = (node.children || []).map((ch) => emit(ch, node.h));
      const isContainer = ["account", "region", "vpc", "az", "subnet", "attached-group"].includes(node.kind);
      return shapeXml(id, { x: node.x, y: node.y, w: node.w, h: node.h, text: redactText(text, redactor) }, parentH, st, isContainer ? kids.join("") : undefined);
    }
    for (const nd of layout.nodes || []) shapes.push(emit(nd, pageH));
    const colors = { tgw: "#8C4FFF", tgwpeer: "#C2185B", gwlb: "#0D9488", peering: "#2563EB", vpn: "#DC2626", dx: "#EA580C", internet: "#5A6B85" };
    for (const e of layout.edges || []) {
      const pts = e.points && e.points.length ? e.points : [{ x: e.x1, y: e.y1 }, { x: e.x2, y: e.y2 }];
      const dashed = ["peering", "tgwpeer", "vpn", "dx"].includes(e.kind);
      shapes.push(polylineXml(nextId++, pts, pageH, colors[e.kind] || "#8C4FFF", dashed, "", !e.noArrow));
      if (e.showLabel && e.label && e.labelAt) {
        const lbl = redactText(e.label, redactor);
        const lw = Math.max(48, lbl.length * 6.4 + 12), lh = 18;
        shapes.push(shapeXml(nextId++, { x: e.labelAt.x - lw / 2, y: e.labelAt.y - lh / 2, w: lw, h: lh, text: lbl }, pageH, { fill: "#FFFFFF", line: colors[e.kind] || "#8C4FFF", weight: 0.008, font: "#232F3E", fontSize: 8.5 }));
      }
    }
    return '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n' +
      '<PageContents xmlns="' + NS + '" xmlns:r="' + REL + '" xml:space="preserve"><Shapes>' +
      shapes.join("") + "</Shapes></PageContents>";
  }

  function buildPageXml(layout, redactor) {
    if (layout && layout.topology) return buildTopologyPageXml(layout, redactor);
    const pageH = layout.height;
    let nextId = 1;
    const abs = new Map(); // layout id -> absolute rect px
    const shapes = [];

    for (const card of layout.nodes || []) {
      const acctStyle = card.loaded
        ? { fill: "#FFFFFF", line: "#CD2264", weight: 0.02, top: true, left: true, bold: true, font: "#CD2264", fontSize: 11 }
        : { fill: "#FFF8E6", line: "#D9822B", dashed: true, top: true, left: true, bold: true, font: "#9A5B00", fontSize: 11 };
      const acctId = nextId++;
      abs.set(card.id, { x: card.x, y: card.y, w: card.w, h: card.h });
      const kids = [];
      for (const ch of card.children || []) {
        const ax = card.x + ch.x, ay = card.y + ch.y;
        abs.set(ch.id, { x: ax, y: ay, w: ch.w, h: ch.h });
        if (ch.kind === "vpc") {
          const vpcId = nextId++;
          const inner = [];
          for (const vc of ch.children || []) {
            abs.set(vc.id, { x: ax + vc.x, y: ay + vc.y, w: vc.w, h: vc.h });
            let st = CHIP_STYLE.chip;
            let text = vc.title;
            if (vc.kind === "subnet") { st = vc.tier === "public" ? CHIP_STYLE.subnetPublic : CHIP_STYLE.subnet; text = vc.title + " — " + vc.subtitle; }
            else if (vc.kind === "more") st = CHIP_STYLE.more;
            inner.push(shapeXml(nextId++, { x: vc.x, y: vc.y, w: vc.w, h: vc.h, text: redactText(text, redactor) }, ch.h, st));
          }
          kids.push(shapeXml(vpcId, { x: ch.x, y: ch.y, w: ch.w, h: ch.h, text: redactText(ch.title + " (" + ch.subtitle + ")", redactor) }, card.h,
            { fill: "#FFFFFF", line: "#8C4FFF", weight: 0.015, top: true, left: true, bold: true, fontSize: 10 }, inner.join("")));
        } else if (ch.kind === "tgw" || ch.kind === "dxgw") {
          const label = ch.kind === "dxgw" ? "DX GW: " + ch.title : "TGW: " + ch.title;
          kids.push(shapeXml(nextId++, { x: ch.x, y: ch.y, w: ch.w, h: ch.h, text: redactText(label, redactor) }, card.h,
            { fill: "#8C4FFF", line: "#FFFFFF", bold: true, font: "#FFFFFF", fontSize: 9 }));
        } else {
          kids.push(shapeXml(nextId++, { x: ch.x, y: ch.y, w: ch.w, h: ch.h, text: redactText(ch.title, redactor) }, card.h, CHIP_STYLE.chip));
        }
      }
      shapes.push(shapeXml(acctId, { x: card.x, y: card.y, w: card.w, h: card.h, text: redactText(card.title + " (" + card.subtitle + ")", redactor) }, pageH, acctStyle, kids.join("")));
    }

    const colors = { tgw: "#7C3AED", gwlb: "#0D9488", peering: "#2563EB", vpn: "#DC2626", dx: "#EA580C" };
    for (const e of layout.edges || []) {
      const a = abs.get(e.from), b = abs.get(e.to);
      if (!a || !b) continue;
      const dashed = e.kind === "peering" || e.kind === "vpn" || e.kind === "dx";
      shapes.push(connectorXml(nextId++, e.x1, e.y1, e.x2, e.y2, pageH, colors[e.kind] || "#7C3AED", dashed, redactText(e.label, redactor)));
    }

    return '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n' +
      '<PageContents xmlns="' + NS + '" xmlns:r="' + REL + '" xml:space="preserve"><Shapes>' +
      shapes.join("") + "</Shapes></PageContents>";
  }

  // Simple page from boxes and polylines (TGW routing, legend).
  function simplePageXml(pg, redactor) {
    const pageH = pg.height;
    let id = 1;
    const shapes = [];
    for (const b of pg.boxes || []) {
      shapes.push(shapeXml(id++, { x: b.x, y: b.y, w: b.w, h: b.h, text: redactText(b.text || "", redactor) }, pageH, b.style || { fill: "#FFFFFF", line: "#8C4FFF", left: true, top: true, fontSize: 8 }));
    }
    for (const e of pg.lines || []) shapes.push(polylineXml(id++, e.points, pageH, e.color || "#8C4FFF", Boolean(e.dashed), "", e.arrow !== false));
    return '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n' +
      '<PageContents xmlns="' + NS + '" xmlns:r="' + REL + '" xml:space="preserve"><Shapes>' + shapes.join("") + "</Shapes></PageContents>";
  }

  function buildVsdx(layout, opts) {
    return buildVsdxPages([{ name: "AWS Account Map", layout }], opts);
  }

  // pages: [{ name, layout }] or [{ name, shapes: [{ text, x, y, w, h, style }] , edges, width, height }]
  function buildVsdxPages(pages, opts) {
    const redactor = opts && opts.redactor;
    const layout = pages[0].layout || pages[0];
    const pw = Math.max(1, layout.width / PX), ph = Math.max(1, layout.height / PX);
    const decl = '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n';
    const files = [
      { name: "[Content_Types].xml", data: decl +
        '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">' +
        '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>' +
        '<Default Extension="xml" ContentType="application/xml"/>' +
        '<Override PartName="/visio/document.xml" ContentType="application/vnd.ms-visio.drawing.main+xml"/>' +
        '<Override PartName="/visio/pages/pages.xml" ContentType="application/vnd.ms-visio.pages+xml"/>' +
        pages.map((_, i) => '<Override PartName="/visio/pages/page' + (i + 1) + '.xml" ContentType="application/vnd.ms-visio.page+xml"/>').join("") +
        '<Override PartName="/visio/windows.xml" ContentType="application/vnd.ms-visio.windows+xml"/>' +
        '<Override PartName="/docProps/core.xml" ContentType="application/vnd.openxmlformats-package.core-properties+xml"/>' +
        '<Override PartName="/docProps/app.xml" ContentType="application/vnd.openxmlformats-officedocument.extended-properties+xml"/>' +
        "</Types>" },
      { name: "_rels/.rels", data: decl +
        '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">' +
        '<Relationship Id="rId1" Type="http://schemas.microsoft.com/visio/2010/relationships/document" Target="visio/document.xml"/>' +
        '<Relationship Id="rId2" Type="http://schemas.openxmlformats.org/package/2006/relationships/metadata/core-properties" Target="docProps/core.xml"/>' +
        '<Relationship Id="rId3" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/extended-properties" Target="docProps/app.xml"/>' +
        "</Relationships>" },
      { name: "docProps/app.xml", data: decl +
        '<Properties xmlns="http://schemas.openxmlformats.org/officeDocument/2006/extended-properties"><Application>AWS Account Mapper</Application></Properties>' },
      { name: "docProps/core.xml", data: decl +
        '<cp:coreProperties xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties" xmlns:dc="http://purl.org/dc/elements/1.1/"><dc:title>AWS Account Map</dc:title><dc:creator>AWS Account Mapper</dc:creator></cp:coreProperties>' },
      { name: "visio/document.xml", data: decl +
        '<VisioDocument xmlns="' + NS + '" xmlns:r="' + REL + '" xml:space="preserve">' +
        '<DocumentSettings TopPage="0" DefaultTextStyle="0" DefaultLineStyle="0" DefaultFillStyle="0" DefaultGuideStyle="0"/>' +
        '<Colors><ColorEntry IX="0" RGB="#000000"/><ColorEntry IX="1" RGB="#FFFFFF"/></Colors>' +
        '<FaceNames><FaceName NameU="Calibri" UnicodeRanges="-1 -1 0 0" CharSets="0" Panose="2 15 5 2 2 2 4 3 2 4" Flags="325"/></FaceNames>' +
        '<StyleSheets><StyleSheet ID="0" NameU="No Style" Name="No Style">' +
        '<Cell N="EnableLineProps" V="1"/><Cell N="EnableFillProps" V="1"/><Cell N="EnableTextProps" V="1"/>' +
        '<Cell N="LineWeight" V="0.01"/><Cell N="LineColor" V="0"/><Cell N="LinePattern" V="1"/>' +
        '<Cell N="FillForegnd" V="1"/><Cell N="FillPattern" V="1"/>' +
        "</StyleSheet></StyleSheets>" +
        "</VisioDocument>" },
      { name: "visio/_rels/document.xml.rels", data: decl +
        '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">' +
        '<Relationship Id="rId1" Type="http://schemas.microsoft.com/visio/2010/relationships/pages" Target="pages/pages.xml"/>' +
        '<Relationship Id="rId2" Type="http://schemas.microsoft.com/visio/2010/relationships/windows" Target="windows.xml"/>' +
        "</Relationships>" },
      { name: "visio/windows.xml", data: decl +
        '<Windows xmlns="' + NS + '" xmlns:r="' + REL + '" ClientWidth="1600" ClientHeight="900">' +
        '<Window ID="0" WindowType="Drawing" WindowState="1073741824" Document="visio/document.xml" Page="0" ViewScale="0.5" ViewCenterX="' + n(pw / 2) + '" ViewCenterY="' + n(ph / 2) + '"/>' +
        "</Windows>" },
      { name: "visio/pages/pages.xml", data: decl +
        '<Pages xmlns="' + NS + '" xmlns:r="' + REL + '" xml:space="preserve">' +
        pages.map((pg, i) => {
          const L = pg.layout || pg;
          const w = Math.max(1, (L.width || 1000) / PX), h = Math.max(1, (L.height || 700) / PX);
          return '<Page ID="' + i + '" NameU="' + x(pg.name) + '" Name="' + x(pg.name) + '" ViewScale="0.5" ViewCenterX="' + n(w / 2) + '" ViewCenterY="' + n(h / 2) + '">' +
            '<PageSheet LineStyle="0" FillStyle="0" TextStyle="0">' +
            '<Cell N="PageWidth" V="' + n(w) + '"/><Cell N="PageHeight" V="' + n(h) + '"/>' +
            '<Cell N="PageScale" V="1" U="IN"/><Cell N="DrawingScale" V="1" U="IN"/>' +
            '<Cell N="DrawingSizeType" V="3"/><Cell N="DrawingScaleType" V="0"/>' +
            '</PageSheet><Rel r:id="rId' + (i + 1) + '"/></Page>';
        }).join("") + "</Pages>" },
      { name: "visio/pages/_rels/pages.xml.rels", data: decl +
        '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">' +
        pages.map((_, i) => '<Relationship Id="rId' + (i + 1) + '" Type="http://schemas.microsoft.com/visio/2010/relationships/page" Target="page' + (i + 1) + '.xml"/>').join("") +
        "</Relationships>" },
    ];
    pages.forEach((pg, i) => {
      files.push({ name: "visio/pages/page" + (i + 1) + ".xml", data: pg.layout ? buildPageXml(pg.layout, redactor) : simplePageXml(pg, redactor) });
    });

    return root.MapperZipWriter.createZip(files);
  }

  root.MapperVisio = { buildVsdx, buildVsdxPages };
})(window);
