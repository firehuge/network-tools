// Exports: draw.io (.drawio with AWS4 shapes), SVG, PNG, CSV inventory, Redacted bundle JSON
(function (root) {
  function xmlEsc(s) {
    return String(s === undefined || s === null ? "" : s)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&apos;");
  }

  function buildDrawioXml(layout) {
    if (layout && layout.topology && root.MapperDrawioTopology) return root.MapperDrawioTopology.buildDrawioTopology(layout);
    const cells = [];
    cells.push('<mxCell id="0"/>');
    cells.push('<mxCell id="1" parent="0"/>');

    let nextId = 2;
    const idMap = new Map();
    const alloc = (key) => { const id = "c" + (nextId++); if (key) idMap.set(key, id); return id; };

    for (const card of layout.nodes) {
      const cid = alloc(card.id);
      const acctStyle = card.loaded
        ? "points=[[0,0],[0.25,0],[0.5,0],[0.75,0],[1,0],[1,0.25],[1,0.5],[1,0.75],[1,1],[0.75,1],[0.5,1],[0.25,1],[0,1],[0,0.75],[0,0.5],[0,0.25]];outlineConnect=0;gradientColor=none;html=1;whiteSpace=wrap;fontSize=12;fontStyle=1;container=1;pointerEvents=0;collapsible=0;recursiveResize=0;shape=mxgraph.aws4.group;grIcon=mxgraph.aws4.group_account;strokeColor=#CD2264;fillColor=none;verticalAlign=top;align=left;spacingLeft=30;fontColor=#CD2264;dashed=0;"
        : "rounded=1;whiteSpace=wrap;html=1;dashed=1;strokeColor=#D9822B;fillColor=#FFF8E6;fontColor=#9A5B00;fontStyle=1;verticalAlign=top;align=left;spacingLeft=10;";
      cells.push(
        '<mxCell id="' + cid + '" value="' + xmlEsc(card.title + " (" + card.subtitle + ")") + '" style="' + acctStyle + '" vertex="1" parent="1">' +
        '<mxGeometry x="' + card.x + '" y="' + card.y + '" width="' + card.w + '" height="' + card.h + '" as="geometry"/></mxCell>'
      );

      for (const ch of card.children) {
        const chId = alloc(ch.id);
        if (ch.kind === "tgw") {
          const st = "sketch=0;outlineConnect=0;fontColor=#232F3E;gradientColor=none;fillColor=#8C4FFF;strokeColor=#ffffff;dashed=0;verticalLabelPosition=bottom;verticalAlign=top;align=center;html=1;fontSize=11;fontStyle=1;aspect=fixed;shape=mxgraph.aws4.resourceIcon;resIcon=mxgraph.aws4.transit_gateway;";
          cells.push(
            '<mxCell id="' + chId + '" value="' + xmlEsc(ch.title) + '" style="' + st + '" vertex="1" parent="' + cid + '">' +
            '<mxGeometry x="' + ch.x + '" y="' + ch.y + '" width="48" height="48" as="geometry"/></mxCell>'
          );
        } else if (ch.kind === "dxgw") {
          const st = "sketch=0;outlineConnect=0;fontColor=#232F3E;gradientColor=none;fillColor=#8C4FFF;strokeColor=#ffffff;dashed=0;verticalLabelPosition=bottom;verticalAlign=top;align=center;html=1;fontSize=11;fontStyle=1;aspect=fixed;shape=mxgraph.aws4.resourceIcon;resIcon=mxgraph.aws4.direct_connect;";
          cells.push(
            '<mxCell id="' + chId + '" value="' + xmlEsc("DX GW: " + ch.title) + '" style="' + st + '" vertex="1" parent="' + cid + '">' +
            '<mxGeometry x="' + ch.x + '" y="' + ch.y + '" width="48" height="48" as="geometry"/></mxCell>'
          );
        } else if (ch.kind === "vpc") {
          const vst = "points=[[0,0],[0.25,0],[0.5,0],[0.75,0],[1,0],[1,0.25],[1,0.5],[1,0.75],[1,1],[0.75,1],[0.5,1],[0.25,1],[0,1],[0,0.75],[0,0.5],[0,0.25]];outlineConnect=0;gradientColor=none;html=1;whiteSpace=wrap;fontSize=11;fontStyle=1;container=1;pointerEvents=0;collapsible=0;recursiveResize=0;shape=mxgraph.aws4.group;grIcon=mxgraph.aws4.group_vpc2;strokeColor=#8C4FFF;fillColor=none;verticalAlign=top;align=left;spacingLeft=30;fontColor=#232F3E;dashed=0;";
          cells.push(
            '<mxCell id="' + chId + '" value="' + xmlEsc(ch.title + " (" + ch.subtitle + ")") + '" style="' + vst + '" vertex="1" parent="' + cid + '">' +
            '<mxGeometry x="' + ch.x + '" y="' + ch.y + '" width="' + ch.w + '" height="' + ch.h + '" as="geometry"/></mxCell>'
          );
          for (const vc of ch.children || []) {
            if (vc.kind === "subnet") {
              const sid = alloc(vc.id);
              const sst = vc.tier === "public"
                ? "rounded=1;whiteSpace=wrap;html=1;fillColor=#E7F7EF;strokeColor=#16794B;fontSize=10;align=left;spacingLeft=6;"
                : "rounded=1;whiteSpace=wrap;html=1;fillColor=#EEF3FA;strokeColor=#1D5FD1;fontSize=10;align=left;spacingLeft=6;";
              cells.push(
                '<mxCell id="' + sid + '" value="' + xmlEsc(vc.title + " — " + vc.subtitle) + '" style="' + sst + '" vertex="1" parent="' + chId + '">' +
                '<mxGeometry x="' + vc.x + '" y="' + vc.y + '" width="' + vc.w + '" height="' + vc.h + '" as="geometry"/></mxCell>'
              );
            } else if (vc.kind === "chip") {
              const gid = alloc(vc.id);
              const gst = "rounded=1;whiteSpace=wrap;html=1;fillColor=#F3ECFF;strokeColor=#7C3AED;fontSize=10;align=left;spacingLeft=6;";
              cells.push(
                '<mxCell id="' + gid + '" value="' + xmlEsc(vc.title) + '" style="' + gst + '" vertex="1" parent="' + chId + '">' +
                '<mxGeometry x="' + vc.x + '" y="' + vc.y + '" width="' + vc.w + '" height="' + vc.h + '" as="geometry"/></mxCell>'
              );
            }
          }
        }
      }
    }

    const edgeColors = { tgw: "#7C3AED", gwlb: "#0D9488", peering: "#2563EB", vpn: "#DC2626", dx: "#EA580C" };
    for (const e of layout.edges) {
      const src = idMap.get(e.from);
      const dst = idMap.get(e.to);
      if (!src || !dst) continue;
      const eid = alloc();
      const col = edgeColors[e.kind] || "#7C3AED";
      const dashed = (e.kind === "peering" || e.kind === "vpn" || e.kind === "dx") ? "1" : "0";
      const est = "edgeStyle=orthogonalEdgeStyle;rounded=1;orthogonalLoop=1;jettySize=auto;html=1;strokeWidth=2;strokeColor=" + col + ";dashed=" + dashed + ";fontSize=10;";
      cells.push(
        '<mxCell id="' + eid + '" value="' + xmlEsc(e.label) + '" style="' + est + '" edge="1" parent="1" source="' + src + '" target="' + dst + '">' +
        '<mxGeometry relative="1" as="geometry"/></mxCell>'
      );
    }

    return (
      '<?xml version="1.0" encoding="UTF-8"?>\n' +
      '<mxfile host="aws-account-mapper" modified="' + xmlEsc(new Date().toISOString()) + '" version="0.3.4-beta">\n' +
      '  <diagram id="aws-map-1" name="AWS Account Map">\n' +
      '    <mxGraphModel dx="1420" dy="900" grid="1" gridSize="10" guides="1" tooltips="1" connect="1" arrows="1" fold="1" page="1" pageScale="1" pageWidth="' + Math.ceil(layout.width) + '" pageHeight="' + Math.ceil(layout.height) + '" background="#ffffff" adaptiveColors="none">\n' +
      '      <root>\n        ' + cells.join("\n        ") + '\n      </root>\n' +
      '    </mxGraphModel>\n' +
      '  </diagram>\n' +
      '</mxfile>\n'
    );
  }

  // Multi-page draw.io file: pages = [{ name, xml }] where xml is a single-page mxfile.
  function combineDrawioPages(pages) {
    const parts = [];
    pages.forEach((pg, i) => {
      const m = String(pg.xml).match(/<diagram [^>]*>[\s\S]*<\/diagram>/);
      if (!m) return;
      const safe = xmlEsc(pg.name);
      parts.push(m[0].replace(/<diagram [^>]*>/, '<diagram id="aws-map-' + (i + 1) + '" name="' + safe + '">'));
    });
    return '<?xml version="1.0" encoding="UTF-8"?>\n<mxfile host="aws-account-mapper" version="0.3.4-beta" pages="' + parts.length + '">\n  ' + parts.join("\n  ") + "\n</mxfile>\n";
  }

  function buildCsvInventory(model) {
    const acctLabel = (id) => root.MapperAccounts.label(id, model);
    const esc = (v) => {
      const s = String(v === undefined || v === null ? "" : v);
      return /[",\r\n]/.test(s) ? '"' + s.replace(/"/g, '""') + '"' : s;
    };
    const lines = [
      ["ResourceType", "Account", "Region", "Id", "Name", "CidrOrService", "ParentOrTarget", "StateOrTier", "Destination", "DestinationId", "TargetId", "VpcId", "Flags"].map(esc).join(","),
    ];
    for (const v of model.vpcs.values()) {
      lines.push(["VPC", acctLabel(v.accountId), v.region, v.id, v.name, v.cidr, "", v.state].map(esc).join(","));
    }
    for (const s of model.subnets.values()) {
      lines.push(["Subnet", acctLabel(s.accountId), s.region, s.id, s.name, s.cidr, s.vpcId, s.tier + " (" + s.az + ")"].map(esc).join(","));
    }
    for (const a of model.tgwAttachments.values()) {
      lines.push(["TGWAttachment", acctLabel(a.resourceOwnerId), a.region, a.id, a.name, a.resourceType, a.tgwId + " -> " + a.resourceId, a.state].map(esc).join(","));
    }
    for (const i of (model.instances || new Map()).values()) {
      const nva = model.nvas && model.nvas.get(i.id);
      lines.push(["EC2Instance", acctLabel(i.accountId), i.region, i.id, i.name, [i.privateIp].concat(i.secondaryIps || []).filter(Boolean).join(" "), i.vpcId + " / " + i.subnetId, (i.state || "") + " " + (i.instanceType || "") + (nva ? " firewall: " + nva.vendor : "")].map(esc).join(","));
    }
    for (const lb of (model.gwlbs || new Map()).values()) {
      const typeName = { application: "ALB", network: "NLB", gateway: "GWLB", classic: "ClassicELB" }[lb.type] || "LoadBalancer";
      const listeners = (lb.listeners || []).map((l) => (l.Protocol || "") + (l.Port ? ":" + l.Port : "")).join(" ");
      lines.push([typeName, acctLabel(lb.accountId), lb.region, lb.classic ? lb.name : lb.arn, lb.name, listeners, lb.vpcId, lb.state || ""].map(esc).join(","));
    }
    for (const e of model.vpces.values()) {
      lines.push(["VPCEndpoint", acctLabel(e.accountId), e.region, e.id, e.name, e.serviceName, e.vpcId, e.type + "/" + e.state].map(esc).join(","));
    }
    for (const p of model.peerings.values()) {
      lines.push(["VPCPeering", acctLabel(p.requester.OwnerId), p.region, p.id, p.name, p.requester.VpcId || "", p.accepter.VpcId || "", p.status].map(esc).join(","));
    }
    const R = root.MapperRoutes;
    const firstRouteRow = lines.length;
    for (const rt of model.routeTables.values()) {
      for (const r of rt.routes || []) {
        const t = R.resolve(r, model), d = R.destination(r, model);
        lines.push(["Route", acctLabel(rt.accountId), rt.region, rt.id, rt.name, rt.vpcId, t.label, r.State || "", d.label, d.id, t.id, rt.vpcId, t.tags.join(" ")].map(esc).join(","));
      }
    }
    for (const rt of (model.tgwRouteTables || new Map()).values()) {
      for (const r of rt.routes || []) {
        const d = R.destination(r, model);
        const atts = r.TransitGatewayAttachments && r.TransitGatewayAttachments.length ? r.TransitGatewayAttachments : [{}];
        for (const att of atts) {
          const id = att.TransitGatewayAttachmentId || "";
          const t = R.describe(id, model);
          const res = R.describe(att.ResourceId || "", model);
          const a = model.tgwAttachments.get(id);
          const tags = R.tagsFor(r, { inspected: res.inspected || Boolean(a && a.applianceMode === "enable") });
          const tg = model.tgws.get(rt.tgwId) || {};
          lines.push(["TGWRoute", acctLabel(rt.accountId || tg.ownerId || ""), rt.region || tg.region || "", rt.id, rt.name, rt.tgwId, t.label, r.State || "", d.label, d.id, id, att.ResourceType === "vpc" ? (att.ResourceId || "") : "", tags.join(" ")].map(esc).join(","));
        }
      }
    }
    // Every row has the same number of columns; the added route columns are empty for other resources.
    const normalized = lines.map((line, i) => (i === 0 || i >= firstRouteRow ? line : line + ",,,,,"));
    return normalized.join("\r\n") + "\r\n";
  }

  function redactBundles(bundles) {
    const acctMap = new Map();
    const aliasMap = new Map();
    const nameMap = new Map();
    let acctSeq = 1;
    let nameSeq = 1;

    function maskAcct(id) {
      const s = String(id || "");
      if (!/^\d{12}$/.test(s)) return s;
      if (!acctMap.has(s)) acctMap.set(s, "ACCT-" + String(acctSeq++).padStart(3, "0"));
      return acctMap.get(s);
    }

    function maskName(val) {
      const s = String(val || "");
      if (!s) return s;
      if (!nameMap.has(s)) nameMap.set(s, "name-" + String(nameSeq++).padStart(3, "0"));
      return nameMap.get(s);
    }

    function walk(node, parentKey) {
      if (Array.isArray(node)) return node.map((x) => walk(x, parentKey));
      if (node && typeof node === "object") {
        const out = {};
        for (const [rawK, v] of Object.entries(node)) {
          if (rawK === "CustomerGatewayConfiguration" || rawK === "PreSharedKey") continue;
          const k = rawK.replace(/\b\d{12}\b/g, (m) => maskAcct(m));
          if (k === "Key" && v === "Name" && "Value" in node) {
            out[k] = v;
            continue;
          }
          if (k === "Value" && node.Key === "Name") {
            out[k] = maskName(v);
            continue;
          }
          if (k === "friendlyName") {
            out[k] = v ? maskName(v) : v;
            continue;
          }
          if (k === "Name" && (parentKey === "Account" || parentKey === "Accounts")) {
            out[k] = v ? maskName(v) : v;
            continue;
          }
          if (k === "accountAlias") {
            if (v && !aliasMap.has(v)) aliasMap.set(v, "account-alias-" + (aliasMap.size + 1));
            out[k] = v ? aliasMap.get(v) : "";
            continue;
          }
          if (k === "AccountAliases" && Array.isArray(v)) {
            out[k] = v.map((a) => {
              if (!aliasMap.has(a)) aliasMap.set(a, "account-alias-" + (aliasMap.size + 1));
              return aliasMap.get(a);
            });
            continue;
          }
          out[k] = walk(v, k);
        }
        return out;
      }
      if (typeof node === "string") {
        // Mask any 12-digit account IDs embedded in ARNs or fields
        return node.replace(/\b\d{12}\b/g, (m) => maskAcct(m));
      }
      return node;
    }

    return {
      schema: "aws-account-mapper-redacted/v1",
      redactedAt: new Date().toISOString(),
      accountCount: bundles.length,
      bundles: bundles.map((b) => walk(b, "")),
    };
  }

  function triggerDownload(filename, content, mime) {
    const blob = content instanceof Blob ? content : new Blob([content], { type: mime || "application/octet-stream" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }

  function exportPngFromSvg(svgEl, filename, opts) {
    const lightBg = opts && opts.lightBg !== undefined ? Boolean(opts.lightBg) : false;
    return new Promise((resolve, reject) => {
      const xml = new XMLSerializer().serializeToString(svgEl);
      const blob = new Blob([xml], { type: "image/svg+xml;charset=utf-8" });
      const url = URL.createObjectURL(blob);
      const img = new Image();
      img.onload = () => {
        const w = Number(svgEl.getAttribute("data-width")) || 1200;
        const h = Number(svgEl.getAttribute("data-height")) || 800;
        const scale = Math.min(2, 4096 / Math.max(w, h, 1));
        const canvas = document.createElement("canvas");
        canvas.width = Math.max(1, Math.ceil(w * scale));
        canvas.height = Math.max(1, Math.ceil(h * scale));
        const ctx = canvas.getContext("2d");
        ctx.fillStyle = lightBg ? "#ffffff" : (document.documentElement.getAttribute("data-theme") === "dark" ? "#0f1623" : "#ffffff");
        ctx.fillRect(0, 0, canvas.width, canvas.height);
        ctx.drawImage(img, 0, 0, canvas.width, canvas.height);
        URL.revokeObjectURL(url);
        canvas.toBlob((pngBlob) => {
          if (pngBlob) { triggerDownload(filename, pngBlob, "image/png"); resolve(true); }
          else reject(new Error("PNG render failed"));
        }, "image/png");
      };
      img.onerror = (e) => { URL.revokeObjectURL(url); reject(e); };
      img.src = url;
    });
  }

  root.MapperExports = { combineDrawioPages, buildDrawioXml, buildCsvInventory, redactBundles, triggerDownload, exportPngFromSvg };
})(window);
