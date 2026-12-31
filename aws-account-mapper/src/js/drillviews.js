// Dedicated drill-down views: Route Tables (VPC & TGW) and Security Groups (with SG-to-SG SVG graph)
(function (root) {
  const SVG_NS = "http://www.w3.org/2000/svg";

  function el(tag, cls, text) {
    const n = document.createElement(tag);
    if (cls) n.className = cls;
    if (text !== undefined && text !== null) n.textContent = String(text);
    return n;
  }

  function classifyRouteTarget(r, model) {
    if (r.State === "blackhole") return { kind: "blackhole", label: "BLACKHOLE", target: r.GatewayId || r.NatGatewayId || r.TransitGatewayId || r.VpcPeeringConnectionId || r.NetworkInterfaceId || "blackhole", color: "#b42318", bg: "#fdeceb" };
    if (r.GatewayId === "local") return { kind: "local", label: "local", target: "local", color: "#55667f", bg: "#edf2f8" };
    if (r.GatewayId && r.GatewayId.startsWith("igw-")) return { kind: "igw", label: "IGW", target: r.GatewayId, color: "#16794b", bg: "#e7f7ef" };
    if (r.NatGatewayId) return { kind: "nat", label: "NAT", target: r.NatGatewayId, color: "#0284c7", bg: "#e0f2fe" };
    if (r.TransitGatewayId) return { kind: "tgw", label: "TGW", target: r.TransitGatewayId, color: "#7c3aed", bg: "#f3ecff" };
    if (r.VpcPeeringConnectionId) return { kind: "peering", label: "Peering", target: r.VpcPeeringConnectionId, color: "#2563eb", bg: "#e8eefc" };
    if (r.GatewayId && r.GatewayId.startsWith("vpce-")) return { kind: "vpce", label: "VPCE/GWLBe", target: r.GatewayId, color: "#0d9488", bg: "#e4f6f5" };
    if (r.NetworkInterfaceId || r.InstanceId) {
      const nva = (r.NetworkInterfaceId && model.eniToNva && model.eniToNva.get(r.NetworkInterfaceId)) || (r.InstanceId && model.nvas && model.nvas.get(r.InstanceId));
      const extra = nva ? (" -> " + nva.vendor + " (" + nva.confidence + ")") : "";
      return { kind: "nva", label: nva ? "NVA/ENI" : "ENI/Inst", target: (r.NetworkInterfaceId || r.InstanceId) + extra, color: "#c2410c", bg: "#fff1e6" };
    }
    if (r.GatewayId && r.GatewayId.startsWith("vgw-")) return { kind: "vgw", label: "VGW", target: r.GatewayId, color: "#dc2626", bg: "#fdeceb" };
    return { kind: "other", label: "Route", target: r.GatewayId || "", color: "#55667f", bg: "#edf2f8" };
  }

  function findMoreSpecificOverrides(routes) {
    // Flag routes that are more-specific than a broader non-local route (e.g. /16 overriding /8 or 0.0.0.0/0)
    const parsed = (routes || []).map((r) => ({ r, c: root.MapperPaths.parseCidr(r.DestinationCidrBlock) })).filter((x) => x.c);
    const flags = new Map();
    for (const a of parsed) {
      if (a.r.GatewayId === "local") continue;
      for (const b of parsed) {
        if (a === b || b.r.GatewayId === "local") continue;
        if (a.c.prefix > b.c.prefix && ((a.c.ip & b.c.mask) >>> 0) === b.c.ip) {
          flags.set(a.r.DestinationCidrBlock, "Overrides " + b.r.DestinationCidrBlock);
          break;
        }
      }
    }
    return flags;
  }

  function renderRouteTablesView(container, model, selectedId, filterText, onSelectItem) {
    while (container.firstChild) container.removeChild(container.firstChild);
    const flt = String(filterText || "").trim().toLowerCase();

    if (selectedId && selectedId.startsWith("tgw-")) {
      const tgw = model.tgws.get(selectedId);
      if (!tgw) { container.appendChild(el("div", "muted", "Transit Gateway not found.")); return; }
      const rts = Array.from(model.tgwRouteTables.values()).filter((rt) => rt.tgwId === selectedId);
      const hdr = el("div", "card");
      hdr.appendChild(el("h2", "", "Transit Gateway Route Tables: " + tgw.name + " (" + tgw.id + ")"));
      hdr.appendChild(el("div", "muted", "Owner Account " + tgw.ownerId + " · " + tgw.region + " · " + rts.length + " route table(s)"));
      container.appendChild(hdr);

      for (const rt of rts) {
        const card = el("div", "card");
        card.appendChild(el("h3", "", rt.name + " (" + rt.id + ")"));
        const assocAtts = Array.from(model.tgwAttachments.values()).filter((a) => a.routeTableId === rt.id);
        card.appendChild(el("div", "muted", "Associated attachments (" + assocAtts.length + "): " + (assocAtts.map((a) => a.name + " [" + a.resourceType + ":" + a.resourceId + "]").join(", ") || "none")));
        const tbl = el("table", "data-table");
        tbl.style.marginTop = "8px";
        const thead = el("thead");
        const htr = el("tr");
        ["Destination CIDR", "Route Type", "Target Attachment", "Resource", "State"].forEach((h) => htr.appendChild(el("th", "", h)));
        thead.appendChild(htr);
        tbl.appendChild(thead);
        const tbody = el("tbody");
        for (const r of rt.routes || []) {
          const R = root.MapperRoutes;
          const atts = r.TransitGatewayAttachments || [];
          const dest = R.destination(r, model);
          const attInfos = atts.map((att) => R.describe(att.TransitGatewayAttachmentId || "", model));
          const resInfos = atts.map((att) => {
            const d = R.describe(att.ResourceId || "", model);
            if (!d.id && att.ResourceType) d.label = att.ResourceType;
            return d;
          });
          const tags = R.tagsFor(r, { inspected: atts.some((att, i) => {
            if (resInfos[i].inspected) return true;
            const a = model.tgwAttachments.get(att.TransitGatewayAttachmentId);
            return Boolean(a && a.applianceMode === "enable");
          }) });
          const text = (d) => d.label + " " + d.id;
          const rowText = [text(dest), r.Type, atts.map((a) => a.ResourceType), attInfos.map(text), resInfos.map(text), r.State, tags].flat().join(" ").toLowerCase();
          if (flt && !rowText.includes(flt)) continue;
          const tr = el("tr");
          const many = (list) => {
            const td = el("td");
            list.filter((d) => d.id || d.label).forEach((d, i) => {
              if (i) td.appendChild(el("br"));
              R.html(td, d, []);
            });
            return td;
          };
          tr.appendChild(R.html(el("td", dest.name ? "" : "mono"), dest, []));
          tr.appendChild(el("td", "", r.Type || ""));
          tr.appendChild(many(attInfos));
          tr.appendChild(many(resInfos));
          const stateTd = el("td", r.State === "blackhole" ? "status-err" : "status-ok", r.State === "blackhole" ? "" : (r.State || ""));
          tags.forEach((t) => { stateTd.appendChild(R.tag(t)); stateTd.appendChild(document.createTextNode(" ")); });
          tr.appendChild(stateTd);
          tbody.appendChild(tr);
        }
        tbl.appendChild(tbody);
        card.appendChild(tbl);
        container.appendChild(card);
      }
      return;
    }

    const vpc = selectedId ? model.vpcs.get(selectedId) : Array.from(model.vpcs.values())[0];
    if (!vpc) {
      container.appendChild(el("div", "card muted", "Load an account bundle with VPCs or Transit Gateways to inspect route tables."));
      return;
    }

    const hdr = el("div", "card");
    hdr.appendChild(el("h2", "", "VPC Route Tables & NACLs: " + vpc.name + " (" + vpc.id + " · " + vpc.cidr + ")"));
    const naclText = (vpc.nacls || []).length
      ? "Network ACLs: " + vpc.nacls.map((n) => n.id + (n.isDefault ? " (default)" : "") + " [" + n.entries.length + " rules]").join(", ")
      : "No Network ACLs collected for this VPC.";
    hdr.appendChild(el("div", "muted", "Account " + vpc.accountId + " · " + vpc.region + " · " + naclText));
    container.appendChild(hdr);

    for (const rt of vpc.routeTables) {
      const card = el("div", "card");
      const titleRow = el("div", "");
      titleRow.style.display = "flex";
      titleRow.style.justifyContent = "space-between";
      titleRow.style.alignItems = "center";
      titleRow.appendChild(el("h3", "", rt.name + " (" + rt.id + ")" + (rt.isMain ? " [Main]" : "")));
      const subLabels = rt.subnetIds.map((sid) => {
        const s = model.subnets.get(sid);
        return s ? (s.name + " (" + s.cidr + ", " + s.tier + ")") : sid;
      });
      card.appendChild(titleRow);
      card.appendChild(el("div", "muted", "Associated Subnets: " + (subLabels.length ? subLabels.join(" · ") : "(Main fallback only)")));

      const overrides = findMoreSpecificOverrides(rt.routes);
      const tbl = el("table", "data-table");
      tbl.style.marginTop = "8px";
      const thead = el("thead");
      const htr = el("tr");
      ["Destination", "Type", "Target", "State", "Flags"].forEach((h) => htr.appendChild(el("th", "", h)));
      thead.appendChild(htr);
      tbl.appendChild(thead);
      const tbody = el("tbody");

      for (const r of rt.routes || []) {
        const R = root.MapperRoutes;
        const c = classifyRouteTarget(r, model);
        const d = R.destination(r, model);
        const t = R.resolve(r, model);
        const dest = d.id;
        const override = overrides.get(dest);
        const rowStr = (dest + " " + d.label + " " + (t.detail || "") + " " + c.label + " " + t.label + " " + t.id + " " + t.tags.join(" ") + " " + (override || "")).toLowerCase();
        if (flt && !rowStr.includes(flt)) continue;

        const tr = el("tr");
        tr.appendChild(R.html(el("td", d.name ? "" : "mono"), d, []));
        const typeTd = el("td");
        const pill = el("span", "badge", c.kind === "vpce" ? t.type : (c.kind === "blackhole" && t.type ? t.type : c.label));
        pill.style.background = c.bg;
        pill.style.color = c.color;
        pill.style.borderColor = "transparent";
        typeTd.appendChild(pill);
        tr.appendChild(typeTd);
        const targetTd = R.html(el("td", ""), t, []);
        const nvaId = r.NetworkInterfaceId && model.eniToNva && model.eniToNva.get(r.NetworkInterfaceId)
          ? model.eniToNva.get(r.NetworkInterfaceId)
          : (r.InstanceId && model.nvas ? model.nvas.get(r.InstanceId) : null);
        if (nvaId) {
          targetTd.appendChild(el("div", "route-vendor", nvaId.vendor + " (" + nvaId.confidence + ")"));
        }
        tr.appendChild(targetTd);
        tr.appendChild(el("td", r.State === "blackhole" ? "status-err" : "status-ok", r.State || "active"));
        const flagTd = el("td", "muted");
        for (const f of t.tags) { flagTd.appendChild(R.tag(f)); flagTd.appendChild(document.createTextNode(" ")); }
        if (override) flagTd.appendChild(document.createTextNode(override));
        tr.appendChild(flagTd);
        tbody.appendChild(tr);
      }
      tbl.appendChild(tbody);
      card.appendChild(tbl);
      container.appendChild(card);
    }
  }

  function formatPerm(p) {
    const proto = p.IpProtocol === "-1" ? "ALL" : String(p.IpProtocol || "").toUpperCase();
    const ports = p.IpProtocol === "-1" ? "All ports" : (p.FromPort === p.ToPort ? String(p.FromPort) : (p.FromPort + "-" + p.ToPort));
    const srcs = [];
    for (const r of p.IpRanges || []) srcs.push(r.CidrIp + (r.Description ? " (" + r.Description + ")" : ""));
    for (const r of p.Ipv6Ranges || []) srcs.push(r.CidrIpv6);
    for (const g of p.UserIdGroupPairs || []) srcs.push("SG:" + g.GroupId + (g.Description ? " (" + g.Description + ")" : ""));
    for (const pl of p.PrefixListIds || []) srcs.push(pl.PrefixListId);
    return proto + " " + ports + " <- " + (srcs.join(", ") || "none");
  }

  function renderSecurityGroupsView(container, model, vpcId, filterText) {
    while (container.firstChild) container.removeChild(container.firstChild);
    const flt = String(filterText || "").trim().toLowerCase();
    const vpc = vpcId ? model.vpcs.get(vpcId) : Array.from(model.vpcs.values()).find((v) => (v.securityGroups || []).length > 0) || Array.from(model.vpcs.values())[0];
    if (!vpc) {
      container.appendChild(el("div", "card muted", "Load an account bundle with Security Groups to inspect them."));
      return;
    }

    const sgs = vpc.securityGroups || [];
    const hdr = el("div", "card");
    hdr.appendChild(el("h2", "", "Security Groups: " + vpc.name + " (" + vpc.id + ")"));
    hdr.appendChild(el("div", "muted", "Account " + vpc.accountId + " · " + vpc.region + " · " + sgs.length + " security group(s)"));
    container.appendChild(hdr);

    if (sgs.length === 0) {
      container.appendChild(el("div", "card muted", "No security groups were collected for this VPC."));
      return;
    }

    // Build SG usage count from ENIs
    const sgUsage = new Map();
    for (const eni of model.enis.values()) {
      if (eni.vpcId !== vpc.id) continue;
      for (const g of eni.groups || []) {
        if (!sgUsage.has(g.GroupId)) sgUsage.set(g.GroupId, []);
        sgUsage.get(g.GroupId).push(eni.id + (eni.privateIp ? " (" + eni.privateIp + ")" : ""));
      }
    }

    // Draw SG-to-SG reference mini SVG diagram if any SG references exist
    const sgEdges = [];
    for (const sg of sgs) {
      for (const p of sg.ingress || []) {
        for (const pair of p.UserIdGroupPairs || []) {
          sgEdges.push({ from: pair.GroupId, to: sg.id, label: (p.IpProtocol === "-1" ? "ALL" : p.IpProtocol + ":" + p.FromPort) });
        }
      }
    }

    if (sgs.length > 0) {
      const graphCard = el("div", "card");
      graphCard.appendChild(el("h3", "", "SG-to-SG Reference Graph (" + sgEdges.length + " link(s))"));
      const svgW = Math.max(600, sgs.length * 220 + 40);
      const svgH = 140;
      const svg = document.createElementNS(SVG_NS, "svg");
      svg.setAttribute("viewBox", "0 0 " + svgW + " " + svgH);
      svg.style.width = "100%";
      svg.style.maxHeight = "150px";

      const pos = new Map();
      sgs.forEach((sg, idx) => {
        const x = 20 + idx * 220, y = 42, w = 185, h = 56;
        pos.set(sg.id, { x: x + w / 2, y: y + h / 2, right: x + w, left: x });
        const rect = document.createElementNS(SVG_NS, "rect");
        rect.setAttribute("x", x); rect.setAttribute("y", y); rect.setAttribute("width", w); rect.setAttribute("height", h); rect.setAttribute("rx", 7);
        rect.setAttribute("fill", "#eef3fa"); rect.setAttribute("stroke", "#1d5fd1"); rect.setAttribute("stroke-width", 1.4);
        svg.appendChild(rect);
        const t1 = document.createElementNS(SVG_NS, "text");
        t1.setAttribute("x", x + 10); t1.setAttribute("y", y + 22); t1.setAttribute("font-size", 12); t1.setAttribute("font-weight", 700); t1.setAttribute("fill", "#142033");
        t1.textContent = sg.name.slice(0, 24);
        const t2 = document.createElementNS(SVG_NS, "text");
        t2.setAttribute("x", x + 10); t2.setAttribute("y", y + 40); t2.setAttribute("font-size", 10); t2.setAttribute("fill", "#55667f");
        t2.textContent = sg.id;
        svg.appendChild(t1); svg.appendChild(t2);
      });

      for (const e of sgEdges) {
        const a = pos.get(e.from), b = pos.get(e.to);
        if (!a || !b) continue;
        const path = document.createElementNS(SVG_NS, "path");
        path.setAttribute("d", "M " + a.right + " " + a.y + " Q " + ((a.right + b.left) / 2) + " " + (a.y - 34) + " " + b.left + " " + b.y);
        path.setAttribute("fill", "none"); path.setAttribute("stroke", "#7c3aed"); path.setAttribute("stroke-width", 2);
        svg.appendChild(path);
        const lbl = document.createElementNS(SVG_NS, "text");
        lbl.setAttribute("x", (a.right + b.left) / 2); lbl.setAttribute("y", a.y - 22); lbl.setAttribute("text-anchor", "middle");
        lbl.setAttribute("font-size", 10); lbl.setAttribute("fill", "#7c3aed"); lbl.setAttribute("font-weight", 700);
        lbl.textContent = e.label;
        svg.appendChild(lbl);
      }
      graphCard.appendChild(svg);
      container.appendChild(graphCard);
    }

    // SG detail table with flags
    const tblCard = el("div", "card");
    const tbl = el("table", "data-table");
    const thead = el("thead");
    const htr = el("tr");
    ["Group ID", "Name & Description", "Inbound Rules", "Outbound Rules", "Attached ENIs", "Flags"].forEach((h) => htr.appendChild(el("th", "", h)));
    thead.appendChild(htr);
    tbl.appendChild(thead);
    const tbody = el("tbody");

    for (const sg of sgs) {
      const inRules = (sg.ingress || []).map(formatPerm);
      const outRules = (sg.egress || []).map(formatPerm);
      const usedBy = sgUsage.get(sg.id) || [];
      const flags = [];
      const hasWorld = (sg.ingress || []).some((p) => (p.IpRanges || []).some((r) => r.CidrIp === "0.0.0.0/0") || (p.Ipv6Ranges || []).some((r) => r.CidrIpv6 === "::/0"));
      const hasAllPorts = (sg.ingress || []).some((p) => p.IpProtocol === "-1" || (p.FromPort === 0 && p.ToPort === 65535));
      if (hasWorld) flags.push("0.0.0.0/0 or ::/0 inbound");
      if (hasAllPorts) flags.push("All ports open");
      if (usedBy.length === 0) flags.push("Unused SG");

      const rowStr = (sg.id + " " + sg.name + " " + inRules.join(" ") + " " + flags.join(" ")).toLowerCase();
      if (flt && !rowStr.includes(flt)) continue;

      const tr = el("tr");
      tr.appendChild(el("td", "mono", sg.id));
      tr.appendChild(el("td", "", sg.name + (sg.description ? " — " + sg.description : "")));
      tr.appendChild(el("td", "mono", inRules.join("\n") || "(none)"));
      tr.appendChild(el("td", "mono", outRules.join("\n") || "(none)"));
      tr.appendChild(el("td", "mono", usedBy.join(", ") || "0 ENIs"));
      tr.appendChild(el("td", flags.length ? "status-err" : "status-ok", flags.join(" · ") || "OK"));
      tbody.appendChild(tr);
    }
    tbl.appendChild(tbody);
    tblCard.appendChild(tbl);
    container.appendChild(tblCard);
  }

  root.MapperDrillViews = { renderRouteTablesView, renderSecurityGroupsView };
})(window);
