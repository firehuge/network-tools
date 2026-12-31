// Inventory tables & Collection Manifest renderer (safe DOM only, zero innerHTML with data)
(function (root) {
  function cell(text, cls) {
    const td = document.createElement("td");
    if (cls) td.className = cls;
    td.textContent = text === undefined || text === null ? "" : String(text);
    return td;
  }

  function buildTable(headers, rows, filterText) {
    const flt = String(filterText || "").trim().toLowerCase();
    const table = document.createElement("table");
    table.className = "data-table";
    const thead = document.createElement("thead");
    const htr = document.createElement("tr");
    for (const h of headers) {
      const th = document.createElement("th");
      th.textContent = h;
      htr.appendChild(th);
    }
    thead.appendChild(htr);
    table.appendChild(thead);

    const tbody = document.createElement("tbody");
    let shown = 0;
    for (const r of rows) {
      if (flt && !r.map((x) => (typeof x === "object" && x !== null ? x.text + (x.routeInfo && x.routeInfo.id ? " " + x.routeInfo.id : "") : x)).join(" ").toLowerCase().includes(flt)) {
        continue;
      }
      const tr = document.createElement("tr");
      for (const c of r) {
        if (typeof c === "object" && c !== null && c.routeInfo) {
          const td = cell("", c.cls);
          root.MapperRoutes.html(td, c.routeInfo, c.tags || []);
          tr.appendChild(td);
        } else if (typeof c === "object" && c !== null && "text" in c) {
          tr.appendChild(cell(c.text, c.cls));
        } else {
          tr.appendChild(cell(c));
        }
      }
      tbody.appendChild(tr);
      shown++;
    }
    if (shown === 0) {
      const tr = document.createElement("tr");
      const td = document.createElement("td");
      td.colSpan = headers.length;
      td.className = "muted";
      td.textContent = "No matching records.";
      tr.appendChild(td);
      tbody.appendChild(tr);
    }
    table.appendChild(tbody);
    return table;
  }

  function renderTableView(container, model, subtab, filterText) {
    const acctLabel = (id) => root.MapperAccounts.label(id, model);
    while (container.firstChild) container.removeChild(container.firstChild);

    if (subtab === "vpcs") {
      const rows = Array.from(model.vpcs.values()).map((v) => [
        acctLabel(v.accountId), v.region, v.id, v.name, { text: v.cidr, cls: "mono" },
        v.subnets.length, v.igws.length, v.nats.length, v.vpces.length, v.state,
      ]);
      container.appendChild(buildTable(["Account", "Region", "VPC ID", "Name", "CIDR", "Subnets", "IGWs", "NATs", "VPCEs", "State"], rows, filterText));
    } else if (subtab === "subnets") {
      const rows = Array.from(model.subnets.values()).map((s) => [
        acctLabel(s.accountId), s.region, s.vpcId, s.id, s.name, { text: s.cidr, cls: "mono" }, s.az, s.tier, s.routeTableId || "",
      ]);
      container.appendChild(buildTable(["Account", "Region", "VPC", "Subnet ID", "Name", "CIDR", "AZ", "Inferred Tier", "Route Table"], rows, filterText));
    } else if (subtab === "routes") {
      const rows = [];
      for (const rt of model.routeTables.values()) {
        for (const r of rt.routes) {
          const R = root.MapperRoutes;
          const t = R.resolve(r, model);
          const d = R.destination(r, model);
          const flags = { id: "", name: "", label: "", tooltip: t.tags.join(", ") };
          rows.push([acctLabel(rt.accountId), rt.region, rt.vpcId, rt.id, rt.name,
            { text: d.label, cls: d.name ? "" : "mono", routeInfo: d },
            { text: [t.label].concat(t.tags).join(" "), routeInfo: t, tags: [] },
            { text: t.id, cls: "mono" },
            { text: t.tags.join(" "), routeInfo: t.tags.length ? flags : null, tags: t.tags },
            r.State || ""]);
        }
      }
      container.appendChild(buildTable(["Account", "Region", "VPC", "Route Table", "Name", "Destination", "Target", "Target ID", "Flags", "State"], rows, filterText));
    } else if (subtab === "tgw") {
      const rows = Array.from(model.tgwAttachments.values()).map((a) => [
        a.region, a.tgwId, acctLabel(a.tgwOwnerId), a.id, a.name, a.resourceType, a.resourceId, acctLabel(a.resourceOwnerId),
        a.tgwOwnerId !== a.resourceOwnerId ? "Cross-Account" : "Same-Account", a.routeTableId || "", a.state,
      ]);
      container.appendChild(buildTable(["Region", "TGW ID", "TGW Owner", "Attachment ID", "Name", "Type", "Resource ID", "Resource Owner", "Scope", "TGW Route Table", "State"], rows, filterText));
    } else if (subtab === "endpoints") {
      const rows = Array.from(model.vpces.values()).map((e) => [
        acctLabel(e.accountId), e.region, e.vpcId, e.id, e.name, e.type, { text: e.serviceName, cls: "mono" }, e.state,
      ]);
      container.appendChild(buildTable(["Account", "Region", "VPC", "Endpoint ID", "Name", "Type", "Service Name", "State"], rows, filterText));
    } else if (subtab === "hybrid") {
      const rows = [];
      for (const p of model.peerings.values()) {
        rows.push(["VPC Peering", p.region, p.id, p.name, acctLabel(p.requester.OwnerId) + " / " + (p.requester.VpcId || ""), acctLabel(p.accepter.OwnerId) + " / " + (p.accepter.VpcId || ""), p.status]);
      }
      for (const v of model.vpns.values()) {
        const cgw = model.cgws.get(v.cgwId);
        rows.push(["Site-to-Site VPN", v.region, v.id, v.name, v.tgwId || v.vgwId || "", (cgw ? cgw.ip + " (ASN " + cgw.asn + ")" : v.cgwId), v.state]);
      }
      for (const d of model.dxGateways.values()) {
        rows.push(["Direct Connect GW", d.region, d.id, d.name, acctLabel(d.ownerAccount), "ASN " + (d.asn || ""), d.state]);
      }
      container.appendChild(buildTable(["Kind", "Region", "ID", "Name", "Local / Requester", "Remote / Peer", "State"], rows, filterText));
    } else if (subtab === "nvas") {
      const rows = Array.from((model.nvas || new Map()).values()).map((n) => [
        acctLabel(n.accountId), n.region, n.vpcId, n.instanceId, n.name, n.vendor,
        { text: n.confidence, cls: n.confidence === "likely" ? "status-ok" : "status-denied" },
        n.az, n.haRole, n.haPattern || "", (n.evidence || []).join("; "),
      ]);
      container.appendChild(buildTable(["Account", "Region", "VPC", "Instance ID", "Name", "Vendor", "Confidence", "AZ", "HA Role", "HA Pattern", "Evidence"], rows, filterText));
    } else if (subtab === "instances") {
      const rows = Array.from((model.instances || new Map()).values()).sort((a, b) => String(a.accountId + a.vpcId + a.name).localeCompare(String(b.accountId + b.vpcId + b.name))).map((i) => {
        const nva = model.nvas && model.nvas.get(i.id);
        const sub = model.subnets.get(i.subnetId);
        const enis = (i.enis || []).map((e) => e.NetworkInterfaceId + (e.PrivateIpAddress ? " (" + e.PrivateIpAddress + ")" : ""));
        return [
          acctLabel(i.accountId), i.region, i.vpcId, sub ? sub.name : i.subnetId, i.id, i.name, i.instanceType, i.state,
          { text: [i.privateIp].concat(i.secondaryIps || []).filter(Boolean).join(", "), cls: "mono" }, i.publicIp || "",
          { text: enis.join(", "), cls: "mono" }, i.imageId + (i.amiName ? " (" + i.amiName + ")" : ""),
          nva ? { text: nva.vendor + " · " + nva.confidence, cls: "status-denied" } : "",
        ];
      });
      container.appendChild(buildTable(["Account", "Region", "VPC", "Subnet", "Instance ID", "Name", "Type", "State", "Private IPs", "Public IP", "ENIs", "AMI", "Firewall / NVA"], rows, filterText));
    } else if (subtab === "lbs") {
      const rows = [];
      const all = Array.from(model.gwlbs.values());
      for (const lb of all) {
        const tgs = Array.from(model.targetGroups.values()).filter((t) => (t.lbArns || []).includes(lb.arn));
        const targets = [];
        for (const tg of tgs) for (const th of model.targetHealth.get(tg.arn) || []) if (th.Target) targets.push(th.Target.Id + (th.TargetHealth && th.TargetHealth.State ? " (" + th.TargetHealth.State + ")" : ""));
        for (const iid of lb.instanceIds || []) targets.push(iid);
        const listeners = (lb.listeners || []).map((l) => (l.Protocol || "") + (l.Port ? ":" + l.Port : "")).join(", ");
        const typeName = { application: "ALB", network: "NLB", gateway: "GWLB", classic: "Classic ELB" }[lb.type] || lb.type;
        rows.push([acctLabel(lb.accountId), lb.region, lb.vpcId, typeName, lb.name, lb.scheme || "", lb.state || "", (lb.subnetIds || []).join(", "), listeners, tgs.map((t) => t.name + (t.protocol ? " [" + t.protocol + "]" : "")).join(", "), targets.join(", ")]);
      }
      container.appendChild(buildTable(["Account", "Region", "VPC", "Type", "Name", "Scheme", "State", "Subnets", "Listeners", "Target Groups", "Targets"], rows, filterText));
    } else if (subtab === "manifest") {
      const rows = model.manifest.map((m) => {
        const cls = m.status === "ok" ? "status-ok" : (m.status === "access_denied" ? "status-denied" : (m.status === "not_available_in_partition" ? "status-na" : "status-err"));
        return [acctLabel(m.accountId), m.scope, m.service, m.operation, { text: m.status, cls }, m.error || ""];
      });
      container.appendChild(buildTable(["Account", "Scope/Region", "Service", "Operation", "Status", "Message"], rows, filterText));
    }
  }

  root.MapperTables = { renderTableView };
})(window);
