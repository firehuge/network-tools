// Shared friendly route labels: names plus resource type, with the original AWS IDs kept available.
(function (root) {
  const cache = new WeakMap();
  const vals = (m) => (m ? Array.from(m.values()) : []);
  const named = (name, id) => (name && String(name) !== String(id) ? String(name) : "");

  // Longest prefixes first because several AWS ID prefixes contain hyphens.
  const TYPES = [
    ["tgw-attach-", "TGW attachment"], ["tgw-", "TGW"], ["vpce-", "VPC endpoint"],
    ["nat-", "NAT"], ["igw-", "IGW"], ["eigw-", "egress-only IGW"], ["pcx-", "peering"],
    ["eni-", "ENI"], ["i-", "EC2 instance"], ["vgw-", "VGW"], ["vpc-", "VPC"],
    ["vpn-", "VPN"], ["cgw-", "customer gateway"], ["core-network-", "core network"],
    ["cagw-", "carrier gateway"], ["lgw-", "local gateway"], ["pl-", "prefix list"],
    ["dxgw-", "Direct Connect gateway"],
  ];
  function typeOf(id) {
    if (id === "local") return "local";
    for (const [p, t] of TYPES) if (String(id || "").startsWith(p)) return t;
    return "route target";
  }

  function index(model) {
    if (!model) return { ids: new Map(), prefixes: new Map() };
    if (cache.has(model)) return cache.get(model);
    const ids = new Map();
    const prefixes = new Map();
    const put = (id, name, type, extra) => {
      if (!id) return;
      ids.set(id, Object.assign({ name: named(name, id), type }, extra || {}));
    };
    for (const [map, type] of [
      [model.tgws, "TGW"], [model.nats, "NAT"], [model.igws, "IGW"], [model.vgws, "VGW"],
      [model.vpcs, "VPC"], [model.vpns, "VPN"], [model.cgws, "customer gateway"],
      [model.dxGateways, "Direct Connect gateway"], [model.tgwAttachments, "TGW attachment"],
    ]) for (const r of vals(map)) put(r.id, r.name, type);

    for (const t of vals(model.tgws)) {
      const e = ids.get(t.id);
      if (e && !e.name && t.description) e.name = t.description;
    }
    for (const a of vals(model.tgwAttachments)) {
      const e = ids.get(a.id);
      if (e && !e.name) {
        const v = model.vpcs && model.vpcs.get(a.resourceId);
        const acc = a.resourceOwnerId && model.accounts && model.accounts.get(a.resourceOwnerId);
        if (v) e.name = v.name;
        else if (acc && (acc.name || acc.alias)) e.name = acc.name || acc.alias;
      }
    }
    for (const pcx of vals(model.peerings)) {
      let name = named(pcx.name, pcx.id);
      if (!name) {
        const side = (s) => {
          const v = s && s.VpcId && model.vpcs && model.vpcs.get(s.VpcId);
          return v ? v.name : ((s && (s.CidrBlock || s.VpcId)) || "");
        };
        const a = side(pcx.requester), b = side(pcx.accepter);
        if (a && b) name = a + " ↔ " + b;
      }
      put(pcx.id, name, "peering");
    }
    const firewallEndpoints = new Map();
    for (const fw of vals(model.firewalls)) {
      const st = (fw.raw && fw.raw.FirewallStatus) || {};
      for (const s of Object.values(st.SyncStates || {})) {
        const ep = s && s.Attachment && s.Attachment.EndpointId;
        if (ep) firewallEndpoints.set(ep, fw.name);
      }
    }
    for (const ep of vals(model.vpces)) {
      const gwlbe = ep.type === "GatewayLoadBalancer";
      const fw = firewallEndpoints.get(ep.id);
      let name = named(ep.name, ep.id) || fw || "";
      if (!name && ep.serviceName && !ep.serviceName.includes(".vpce-svc-")) {
        name = ep.serviceName.split(".").pop();
      }
      if (!name && ep.serviceName && model.vpceServices) {
        const svc = model.vpceServices.get(ep.serviceName);
        if (svc) name = named(svc.name, svc.serviceId);
      }
      put(ep.id, name, gwlbe ? "GWLB endpoint" : fw ? "Network Firewall endpoint" : "VPC endpoint", { inspected: gwlbe || Boolean(fw) });
    }
    for (const [ep, name] of firewallEndpoints) {
      if (!ids.has(ep)) put(ep, name, "Network Firewall endpoint", { inspected: true });
    }
    // An endpoint owned by another account may still be visible to the service provider.
    for (const c of model.endpointConnections || []) {
      if (!c.endpointId || ids.has(c.endpointId)) continue;
      const svc = vals(model.vpceServices).find((s) => s.serviceId === c.serviceId);
      if (svc) {
        const gwlbe = (svc.gwlbArns || []).length > 0 || (svc.serviceTypes || []).includes("GatewayLoadBalancer");
        put(c.endpointId, "", gwlbe ? "GWLB endpoint" : "VPC endpoint", { inspected: gwlbe });
      }
    }
    const nvas = model.nvas || new Map();
    for (const inst of vals(model.instances)) {
      const nva = nvas.get(inst.id);
      put(inst.id, inst.name, nva ? "firewall instance" : "EC2 instance", { inspected: Boolean(nva), detail: nva ? nva.vendor : "" });
      for (const eni of inst.enis || []) {
        put(eni.NetworkInterfaceId, inst.name || root.MapperParser.tagName(eni.Tags, ""), nva ? "firewall ENI" : "ENI", { inspected: Boolean(nva), detail: nva ? nva.vendor : "" });
      }
    }
    for (const eni of vals(model.enis)) {
      const raw = eni.raw || {};
      const iid = raw.Attachment && raw.Attachment.InstanceId;
      const inst = iid && model.instances && model.instances.get(iid);
      if (inst && ids.has(eni.id)) continue;
      const nva = (model.eniToNva && model.eniToNva.get(eni.id)) || (iid && nvas.get(iid));
      const tag = root.MapperParser.tagName(raw.TagSet || raw.Tags, "");
      const desc = raw.Description || "";
      const fw = Array.from(firewallEndpoints.entries()).find(([id]) => desc.includes(id));
      if (inst) {
        const name = named(inst.name, inst.id) || tag;
        put(eni.id, name, nva ? "firewall ENI" : "ENI", { inspected: Boolean(nva), detail: nva ? nva.vendor : "" });
      } else {
        put(eni.id, fw ? fw[1] : (tag || desc), nva || fw ? "firewall ENI" : "ENI", { inspected: Boolean(nva || fw), detail: nva ? nva.vendor : "" });
      }
    }
    for (const g of vals(model.egressIgws)) put(g.id, g.name, "egress-only IGW");
    for (const p of vals(model.prefixLists)) prefixes.set(p.id, p.name);
    const out = { ids, prefixes };
    cache.set(model, out);
    return out;
  }

  function describe(id, model) {
    id = id === undefined || id === null ? "" : String(id);
    const e = index(model).ids.get(id);
    if (id === "local") return { id, name: "", label: "local", type: "local", tags: [], inspected: false };
    const type = e ? e.type : typeOf(id);
    const name = e ? e.name : "";
    return {
      id, name, type, label: id ? (name || id) + " (" + type + ")" : "",
      inspected: Boolean(e && e.inspected), detail: e ? e.detail || "" : "",
    };
  }

  function targetId(r) {
    // AWS returns both InstanceId and NetworkInterfaceId for some routes; keep the explicit ENI.
    return r.GatewayId || r.NatGatewayId || r.TransitGatewayId || r.VpcPeeringConnectionId ||
      r.NetworkInterfaceId || r.InstanceId || r.VpcEndpointId || r.EgressOnlyInternetGatewayId ||
      r.CarrierGatewayId || r.LocalGatewayId || r.CoreNetworkArn || "";
  }

  function tagsFor(r, d) {
    const tags = [];
    if (d.inspected) tags.push("inspected");
    if (r.State === "blackhole") tags.push("blackhole");
    return tags;
  }

  function resolve(r, model) {
    const id = String(targetId(r) || "");
    const d = describe(id, model);
    if (r.InstanceId && model && model.instances && model.instances.has(r.InstanceId) && id.startsWith("eni-")) {
      const inst = model.instances.get(r.InstanceId);
      if (!d.name && named(inst.name, inst.id)) {
        d.name = inst.name;
        d.label = d.name + " (" + d.type + ")";
      }
    }
    const nva = model && ((r.NetworkInterfaceId && model.eniToNva && model.eniToNva.get(r.NetworkInterfaceId)) ||
      (r.InstanceId && model.nvas && model.nvas.get(r.InstanceId)));
    if (nva) d.inspected = true;
    d.tags = tagsFor(r, d);
    if (!id && r.State === "blackhole") d.label = "no target";
    d.tooltip = [d.label, id ? "ID: " + id : "", d.detail || "", d.tags.join(", ")].filter(Boolean).join("\n");
    return d;
  }

  function destination(r, model) {
    const pl = r.DestinationPrefixListId || r.PrefixListId || "";
    if (!r.DestinationCidrBlock && pl) {
      const name = index(model).prefixes.get(pl) || "";
      return { id: pl, name, label: name || pl + " (prefix list)", tooltip: (name ? name + "\n" : "") + "Prefix list ID: " + pl };
    }
    const id = r.DestinationCidrBlock || r.DestinationIpv6CidrBlock || "";
    return { id, name: "", label: id, tooltip: id, cidr: true };
  }

  function showId(d) { return Boolean(d.name && d.id && d.name !== d.id); }

  // Width estimate for an 11px monospace line, counting smaller raw IDs proportionally.
  function width(text) { return String(text || "").length * 6.8; }
  function lineWidth(l) {
    if (!l.route) return width(l.text !== undefined ? l.text : l);
    const r = l.route;
    return width("  " + r.dest.label) + (showId(r.dest) ? width(" " + r.dest.id) * 0.84 : 0) +
      width(" → " + r.target.label) + (showId(r.target) ? width(" " + r.target.id) * 0.84 : 0) +
      r.target.tags.reduce((s, t) => s + width(" [" + t + "]") * 0.9, 0);
  }

  function line(r, model) {
    const dest = destination(r, model);
    const target = resolve(r, model);
    const full = (d) => d.label + (showId(d) ? " " + d.id : "");
    let tags = target.tags.map((t) => "[" + t + "]").join(" ");
    if (r.State && r.State !== "active" && r.State !== "blackhole") tags += (tags ? " " : "") + "(" + r.State + ")";
    const l = { text: "  " + full(dest) + " → " + full(target) + (tags ? " " + tags : ""), route: { dest, target } };
    if (r.State && r.State !== "active" && r.State !== "blackhole") l.route.otherState = r.State;
    l.tooltip = ["Destination: " + (dest.tooltip || ""), "Target: " + target.tooltip].join("\n") + (r.State ? "\nState: " + r.State : "");
    return l;
  }

  function html(container, d, modelTags) {
    const main = document.createElement("span");
    main.className = "route-name";
    main.textContent = d.label;
    container.appendChild(main);
    container.title = d.tooltip || d.label;
    if (showId(d)) {
      const raw = document.createElement("span");
      raw.className = "route-id";
      raw.textContent = d.id;
      container.appendChild(document.createTextNode(" "));
      container.appendChild(raw);
    }
    for (const t of modelTags || d.tags || []) container.appendChild(document.createTextNode(" ")), container.appendChild(tag(t));
    return container;
  }
  function tag(t) {
    const s = document.createElement("span");
    s.className = "route-tag route-tag-" + t;
    s.textContent = t;
    return s;
  }

  root.MapperRoutes = { resolve, describe, destination, targetId, tagsFor, line, lineWidth, showId, html, tag };
})(window);
