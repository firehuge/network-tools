// Detail layouts (v0.3.1-beta): All Assets VPC contents and the Per VPC view.
// - Every EC2 instance is drawn individually inside its subnet (name, type, state, private IPs,
//   ENIs, AMI name, firewall badge when detected).
// - GWLB is a regional VPC-level resource drawn once in the VPC-level bottom strip (never stuffed
//   into a single AZ subnet), with its target count and full target metadata in tooltip / Edit Data.
// - GWLBe cards carry a clear "→ <service>" badge; cross-VPC GWLBe -> GWLB connections are drawn
//   as one aggregated connector per (VPC -> endpoint service) in the channel outside VPC boxes.
// - Intra-VPC lines NEVER cross other resource cards.
// - Subnets with >6 Interface VPC endpoints collapse into an expandable "Interface endpoints (N)"
//   card (keeping all endpoint IDs and service names in tooltip and draw.io Edit Data).
(function (root) {
  const byId = (a, b) => String(a).localeCompare(String(b), "en", { numeric: true });
  const RES_H = 54;
  const SMALL_H = 42;

  function lbKind(lb) {
    if (lb.type === "gateway") return { icon: "gwlb", tag: "GWLB" };
    if (lb.type === "application") return { icon: "alb", tag: "ALB" };
    if (lb.type === "network") return { icon: "nlb", tag: "NLB" };
    if (lb.type === "classic") return { icon: "clb", tag: "CLB" };
    return { icon: "gwlb", tag: "LB" };
  }
  function lbTypeName(lb) {
    return { gateway: "Gateway Load Balancer", application: "Application Load Balancer", network: "Network Load Balancer", classic: "Classic Load Balancer" }[lb.type] || "Load Balancer";
  }

  function shortSvc(serviceName) {
    const s = String(serviceName || "");
    if (!s) return "";
    const parts = s.split(".");
    if (parts.length >= 2) {
      const last = parts[parts.length - 1];
      if (last.startsWith("vpce-svc-")) return last;
      return parts.slice(-2).join(".");
    }
    return s;
  }

  function lbTargetSummary(model, lb) {
    const targets = [];
    for (const tg of (model.targetGroups || new Map()).values()) {
      if (!(tg.lbArns || []).includes(lb.arn)) continue;
      for (const th of (model.targetHealth && model.targetHealth.get(tg.arn)) || []) {
        const tid = th.Target && th.Target.Id;
        if (tid) targets.push(tid);
      }
    }
    for (const iid of lb.instanceIds || []) targets.push(iid);
    return Array.from(new Set(targets));
  }

  function instanceNode(model, inst) {
    const nva = model.nvas && model.nvas.get(inst.id);
    const enis = inst.enis || [];
    const ips = [inst.privateIp].concat(inst.secondaryIps || []).filter(Boolean);
    const lines = [
      (inst.instanceType || "?") + " · " + (inst.state || "?") + " · " + (ips.join(", ") || "no private IP"),
      enis.length + " ENI" + (enis.length === 1 ? "" : "s") + (enis.length > 1 ? " (" + enis.map((e) => e.NetworkInterfaceId).join(", ") + ")" : (enis[0] ? " (" + enis[0].NetworkInterfaceId + ")" : "")) + (inst.amiName ? " · " + inst.amiName : (inst.imageId ? " · " + inst.imageId : "")),
    ];
    return {
      kind: "resource", resKind: nva ? "nva" : "instance", icon: nva ? "nfw" : "inst", id: inst.id, h: RES_H,
      title: inst.name && inst.name !== inst.id ? inst.name + " (" + inst.id + ")" : inst.id,
      lines, badge: nva ? "FW" : "", data: inst, nva: nva || null,
      resLabel: nva ? "Firewall / NVA (EC2)" : "EC2 Instance",
      tipLines: nva ? [nva.vendor + " · " + nva.confidence + " · " + nva.haRole].concat(nva.evidence || []) : [],
    };
  }

  function lbNode(model, lb) {
    const k = lbKind(lb);
    const listeners = (lb.listeners || []).map((l) => (l.Protocol || "") + (l.Port ? ":" + l.Port : "")).filter(Boolean);
    const targets = lbTargetSummary(model, lb);
    const line2 = lb.type === "gateway"
      ? (targets.length ? "Targets: " + targets.length + " (" + targets.slice(0, 2).join(", ") + (targets.length > 2 ? "…" : "") + ")" : (lb.state || "regional"))
      : (listeners.length ? "Listeners: " + listeners.join(", ") : (lb.state || ""));
    return {
      kind: "resource", resKind: "lb", icon: k.icon, id: lb.arn, h: RES_H,
      title: k.tag + ": " + lb.name,
      lines: [lbTypeName(lb) + (lb.scheme ? " · " + lb.scheme : ""), line2],
      data: lb, resLabel: lbTypeName(lb),
      gwlbArn: lb.type === "gateway" ? lb.arn : "",
      tipLines: targets.length ? ["Targets: " + targets.join(", ")] : [],
    };
  }

  // Build the expanded content of one VPC. Returns {w, h, children}.
  function vpcContents(model, vpc, opts) {
    const o = opts || {};
    const expandedEpSubnets = o.expandedEpSubnets || new Set();
    const children = [];
    const byAz = new Map();
    for (const s of vpc.subnets) {
      const az = s.az || "unknown-az";
      if (!byAz.has(az)) byAz.set(az, []);
      byAz.get(az).push(s);
    }
    const azs = Array.from(byAz.keys()).sort(byId);
    const tierRank = { public: 0, inspected: 1, private: 2 };

    // Resources per subnet
    const subnetItems = new Map();
    const addItem = (sid, node) => { if (!subnetItems.has(sid)) subnetItems.set(sid, []); subnetItems.get(sid).push(node); };
    const subnetIds = new Set(vpc.subnets.map((s) => s.id));
    const loose = [];
    const vpcLevelGwlbs = [];

    for (const lb of (vpc.gwlbs || []).slice().sort((a, b) => byId(a.name, b.name))) {
      if (lb.type === "gateway") {
        // GWLB is regional across AZs: place once in the VPC-level bottom strip.
        vpcLevelGwlbs.push(lbNode(model, lb));
        continue;
      }
      const sid = (lb.subnetIds || []).find((s) => subnetIds.has(s));
      if (sid) addItem(sid, lbNode(model, lb)); else loose.push(lbNode(model, lb));
    }
    for (const n of vpc.nats || []) {
      const node = { kind: "resource", resKind: "nat", icon: "nat", id: n.id, h: SMALL_H, title: "NAT: " + n.name, lines: [n.publicIp || n.id], data: n, resLabel: "NAT Gateway" };
      if (n.subnetId && subnetIds.has(n.subnetId)) addItem(n.subnetId, node); else loose.push(node);
    }

    // Group interface endpoints per subnet so a subnet with 20 endpoints doesn't become a huge tower.
    const ifaceEpsBySubnet = new Map();
    for (const ep of (vpc.vpces || []).slice().sort((a, b) => byId(a.name, b.name) || byId(a.id, b.id))) {
      const gwlbe = ep.type === "GatewayLoadBalancer";
      if (gwlbe) {
        const svc = shortSvc(ep.serviceName);
        const node = {
          kind: "resource", resKind: "gwlbe", icon: "gwlbe", id: ep.id, h: SMALL_H,
          title: "GWLBe: " + ep.name,
          lines: ["→ " + (svc || ep.serviceName || "GWLB service")],
          data: ep, resLabel: "Gateway Load Balancer Endpoint",
          gwlbeService: ep.serviceName || "",
          tipLines: ep.serviceName ? ["Service: " + ep.serviceName] : [],
        };
        const sid = (ep.subnetIds || []).find((s) => subnetIds.has(s));
        if (sid) addItem(sid, node); else loose.push(node);
      } else {
        const sid = (ep.subnetIds || []).find((s) => subnetIds.has(s));
        if (sid) {
          if (!ifaceEpsBySubnet.has(sid)) ifaceEpsBySubnet.set(sid, []);
          ifaceEpsBySubnet.get(sid).push(ep);
        } else {
          loose.push({ kind: "resource", resKind: "vpce", icon: "vpce", id: ep.id, h: SMALL_H, title: "VPCE: " + ep.name, lines: [ep.type + " · " + shortSvc(ep.serviceName)], data: ep, resLabel: "VPC Endpoint" });
        }
      }
    }

    for (const [sid, eps] of ifaceEpsBySubnet.entries()) {
      const groupId = "vpce-group:" + sid;
      if (eps.length > 6 && !expandedEpSubnets.has(sid)) {
        const svcs = eps.map((e) => shortSvc(e.serviceName)).filter(Boolean);
        const preview = svcs.slice(0, 3).join(", ") + (svcs.length > 3 ? " +" + (svcs.length - 3) + " more" : "");
        addItem(sid, {
          kind: "resource", resKind: "vpce-group", icon: "vpce", id: groupId, subnetId: sid, h: RES_H,
          title: "Interface endpoints (" + eps.length + ")",
          lines: [preview, "Click to expand / inspect all " + eps.length],
          data: { subnetId: sid, vpcId: vpc.id, accountId: vpc.accountId, count: eps.length, endpoints: eps },
          resLabel: "Interface VPC Endpoints",
          tipLines: eps.map((e) => e.id + " · " + (e.serviceName || e.name)),
        });
      } else {
        for (const ep of eps) {
          addItem(sid, {
            kind: "resource", resKind: "vpce", icon: "vpce", id: ep.id, h: SMALL_H,
            title: "VPCE: " + ep.name, lines: [ep.type + " · " + shortSvc(ep.serviceName)],
            data: ep, resLabel: "VPC Endpoint", compactGrid: eps.length >= 4,
          });
        }
      }
    }

    for (const inst of (vpc.instances || []).slice().sort((a, b) => byId(a.name, b.name) || byId(a.id, b.id))) {
      const node = instanceNode(model, inst);
      if (inst.subnetId && subnetIds.has(inst.subnetId)) addItem(inst.subnetId, node); else loose.push(node);
    }

    const colW = o.colW || 340;
    const azCount = Math.max(1, azs.length);
    const w = Math.max(580, 24 + azCount * colW + (azCount - 1) * 12 + (o.rightGutter || 0));
    const azW = Math.floor((w - 24 - (o.rightGutter || 0) - (azCount - 1) * 12) / azCount);
    let y = 52;
    let maxBottom = y;
    azs.forEach((az, i) => {
      const subs = byAz.get(az).slice().sort((a, b) => ((tierRank[a.tier] ?? 3) - (tierRank[b.tier] ?? 3)) || byId(a.name, b.name));
      const azNode = { kind: "az", id: vpc.id + ":az:" + az, x: 12 + i * (azW + 12), y, w: azW, h: 0, title: az, children: [] };
      let sy = 26;
      for (const s of subs) {
        const items = subnetItems.get(s.id) || [];
        const sub = { kind: "subnet", id: s.id, x: 8, y: sy, w: azW - 16, h: 0, title: s.name, subtitle: s.cidr + " · " + s.tier + (s.routeTableId ? " · " + s.routeTableId : ""), tier: s.tier, data: s, children: [] };
        let iy = 38;
        // Lay out compactGrid items (4-6 interface endpoints) in a 2-column grid; others full-width.
        let gridIdx = 0;
        const innerW = sub.w - 16;
        const halfW = Math.floor((innerW - 8) / 2);
        for (let k = 0; k < items.length; k++) {
          const it = items[k];
          if (it.compactGrid) {
            const col = gridIdx % 2;
            sub.children.push(Object.assign(it, { x: 8 + col * (halfW + 8), y: iy, w: halfW }));
            gridIdx++;
            if (col === 1 || k === items.length - 1 || !items[k + 1].compactGrid) {
              iy += it.h + 6;
              gridIdx = 0;
            }
          } else {
            if (gridIdx > 0) { iy += SMALL_H + 6; gridIdx = 0; }
            sub.children.push(Object.assign(it, { x: 8, y: iy, w: innerW }));
            iy += it.h + 6;
          }
        }
        sub.h = items.length ? iy + 4 : 40;
        azNode.children.push(sub);
        sy += sub.h + 8;
      }
      azNode.h = Math.max(48, sy + 2);
      children.push(azNode);
      maxBottom = Math.max(maxBottom, y + azNode.h);
    });
    y = azs.length ? maxBottom + 12 : y;

    // VPC-level strip: regional GWLBs, IGW, Network Firewall, VGW, TGW attachments, unplaced resources
    const chips = [];
    for (const glb of vpcLevelGwlbs) chips.push(glb);
    for (const g of vpc.igws || []) chips.push({ kind: "resource", resKind: "igw", icon: "igw", id: g.id, h: SMALL_H, title: "IGW: " + g.name, lines: [g.id], data: g, resLabel: "Internet Gateway" });
    for (const fw of vpc.firewalls || []) chips.push({ kind: "resource", resKind: "nfw", icon: "nfw", id: fw.arn, h: SMALL_H, title: "Network Firewall: " + fw.name, lines: [fw.status || ""], data: fw, resLabel: "AWS Network Firewall" });
    for (const vg of vpc.vgws || []) chips.push({ kind: "resource", resKind: "vgw", icon: "vgw", id: vg.id, h: SMALL_H, title: "VGW: " + vg.name, lines: [vg.id], data: vg, resLabel: "Virtual Private Gateway" });
    for (const it of loose) chips.push(it);
    const atts = Array.from(model.tgwAttachments.values()).filter((a) => a.resourceType === "vpc" && a.resourceId === vpc.id).sort((a, b) => byId(a.id, b.id));
    for (const a of atts) chips.push({ kind: "resource", resKind: "tgwatt", icon: "tgw", id: a.id, h: SMALL_H, title: "TGW attachment: " + a.name, lines: [a.id + " → " + a.tgwId + (a.applianceMode === "enable" ? " · appliance mode" : "")], data: a, resLabel: "Transit Gateway Attachment", attachment: true });

    const cols = Math.max(1, Math.min(3, azs.length || 2));
    const cw = Math.floor((w - 24 - (o.rightGutter || 0) - (cols - 1) * 10) / cols);
    let rowY = y;
    for (let r = 0; r < Math.ceil(chips.length / cols); r++) {
      let rowH = SMALL_H;
      for (let c = 0; c < cols; c++) {
        const ch = chips[r * cols + c];
        if (!ch) continue;
        rowH = Math.max(rowH, ch.h || SMALL_H);
        children.push(Object.assign(ch, { x: 12 + c * (cw + 10), y: rowY, w: cw }));
      }
      rowY += rowH + 8;
    }
    y = rowY;
    return { w, h: Math.max(80, y + 8), children, attachments: atts };
  }

  // ---------- Per VPC ----------
  function computePerVpc(model, rawOpts) {
    const o = rawOpts || {};
    const vpc = model.vpcs.get(o.selectedVpcId) || Array.from(model.vpcs.values())[0];
    if (!vpc) return { width: 800, height: 420, nodes: [], edges: [], topology: true, viewMode: "per-vpc" };
    const acct = model.accounts.get(vpc.accountId);
    const content = vpcContents(model, vpc, { colW: 350, expandedEpSubnets: o.expandedEpSubnets });
    const vpcNode = { kind: "vpc", id: vpc.id, x: 14, y: 38, w: content.w, h: content.h, collapsed: false, title: vpc.name, subtitle: vpc.cidr + " · " + vpc.id, data: vpc, children: content.children };
    const region = { kind: "region", id: "region:" + vpc.region, x: 14, y: 54, w: content.w + 28, h: content.h + 52, title: "Region: " + vpc.region, children: [vpcNode] };
    const part = acct && acct.partition === "aws-us-gov" ? "GovCloud" : "Commercial";
    const account = {
      kind: "account", id: "acct:" + vpc.accountId, accountId: vpc.accountId, loaded: true, collapsed: false, role: "",
      title: root.MapperAccounts.label(acct || vpc.accountId, model), subtitle: part, data: acct || {}, children: [region],
      x: 36, y: 36, w: content.w + 56, h: region.y + region.h + 16,
    };
    const nodes = [account];
    const abs = new Map();
    function index(n, ax, ay) { abs.set(n.id, { x: ax, y: ay, w: n.w, h: n.h, node: n }); for (const c of n.children || []) index(c, ax + c.x, ay + c.y); }
    index(account, account.x, account.y);
    const edges = [];
    const overlays = [];

    // External connections of this VPC. One neighbor node per target; relationships of the
    // same type to the same target are aggregated, and each relationship type gets its own connector.
    const related = model.edges.filter((e) => e.from === vpc.id || e.to === vpc.id);
    const peersByTarget = new Map();
    for (const e of related) {
      const other = e.from === vpc.id ? e.to : e.from;
      if (!peersByTarget.has(other)) peersByTarget.set(other, { other, rels: new Map() });
      const rels = peersByTarget.get(other).rels;
      if (!rels.has(e.kind)) rels.set(e.kind, { e, other, count: 0 });
      rels.get(e.kind).count++;
    }
    const peers = Array.from(peersByTarget.values()).map((p) => Object.assign(p, { relList: Array.from(p.rels.values()) }));
    const connectorCount = peers.reduce((n, p) => n + p.relList.length, 0);

    // Open channel strictly OUTSIDE the account box so labels and lanes never touch borders!
    const channelW = Math.max(260, 180 + connectorCount * 18);
    const px = account.x + account.w + channelW;
    let py = 54;
    const peerNodes = [];
    for (const p of peers) {
      const e = p.relList[0].e;
      const other = p.other;
      const kinds = p.relList.map((r) => r.e.kind);
      let node;
      if ((model.tgws && model.tgws.has(other)) || /^tgw-[0-9a-f]+$/.test(other)) {
        const t = model.tgws && model.tgws.get(other);
        const owner = t ? t.ownerId : (e.raw && e.raw.tgwOwnerId) || "";
        const ownerAcct = owner && model.accounts.get(owner);
        node = { kind: "tgw", id: "peer:" + other, w: 148, h: 98, title: t ? t.name : other, subtitle: other, data: t || e.raw, peerTarget: other, ownerText: owner ? "Owner " + root.MapperAccounts.label(ownerAcct || owner, model) : "" };
      } else if (model.vpcs.has(other)) {
        const v = model.vpcs.get(other);
        const a = model.accounts.get(v.accountId);
        node = { kind: "peer", icon: "vpc", id: "peer:" + other, w: 290, h: 66, title: v.name, subtitle: v.id + " · " + v.cidr, subtitle2: "Account " + root.MapperAccounts.label(a || v.accountId, model), data: v, loaded: true, resLabel: "VPC" };
      } else {
        const acctId = other.startsWith("acct:") ? other.slice(5) : other;
        const a = model.accounts.get(acctId);
        const isAcct = /^\d{12}$/.test(acctId);
        node = {
          kind: "peer", icon: e.kind === "vpn" || e.kind === "dx" ? "onprem" : (e.kind === "gwlb" ? "gwlb" : "account"), id: "peer:" + other, w: 290, h: 66,
          title: isAcct ? root.MapperAccounts.label(a || acctId, model) : other,
          subtitle: isAcct ? acctId + (a && a.loaded ? "" : " · referenced, not loaded") : (e.label || ""),
          subtitle2: e.label || "", data: (a || e.raw), loaded: !(a && !a.loaded), resLabel: isAcct ? "Account" : "Target",
        };
      }
      // Make room for several connectors landing on one neighbor.
      if (p.relList.length > 1) node.h = Math.max(node.h, 30 + p.relList.length * 22);
      node.x = px; node.y = py; node.edge = e; node.other = other; node.edgeCount = p.relList[0].count; node.relKinds = kinds;
      node.rels = p.relList;
      nodes.push(node); index(node, node.x, node.y);
      peerNodes.push(node);
      py += node.h + 36;
    }

    const V = abs.get(vpc.id);
    const ABox = abs.get(account.id);
    let lane = 0;
    for (const n of peerNodes) {
      const P = abs.get(n.id);
      const rels = n.rels;
      const multi = rels.length > 1;
      const gap = 22;
      rels.forEach((rel, ri) => {
        const e = rel.e;
        const isTgw = n.kind === "tgw";
        const off = multi ? (ri - (rels.length - 1) / 2) * gap : 0;
        const vy = Math.round(Math.min(Math.max(P.y + P.h / 2 + off, V.y + 38), V.y + V.h - 28));
        const laneX = ABox.x + ABox.w + 38 + lane * 18;
        lane++;
        const kind = e.kind === "tgw" && e.raw && e.raw.resourceType === "peering" ? "tgwpeer" : e.kind;
        if (isTgw && ri === 0) {
          const icon = { kind: "tgwatt", id: "att:" + n.id, x: V.x + V.w - 12, y: vy - 12, w: 24, h: 24, attType: (e.raw && e.raw.resourceType) || "vpc", data: e.raw };
          overlays.push(icon);
          abs.set(icon.id, { x: icon.x, y: icon.y, w: icon.w, h: icon.h, node: icon });
        }
        const label = isTgw
          ? "TGW attachment"
          : (e.kind === "gwlb" ? (rel.count > 1 ? rel.count + " GWLB endpoints" : "GWLB endpoint") : (e.kind === "peering" && rel.count > 1 ? rel.count + " VPC peerings" : (e.label || "")));
        const pyMid = Math.round(Math.min(Math.max(P.y + P.h / 2 + off, P.y + 12), P.y + P.h - 12));
        edges.push({
          kind, from: vpc.id, to: n.id, raw: e.raw, label, showLabel: Boolean(label), tip: e.label,
          points: [{ x: V.x + V.w, y: vy }, { x: laneX, y: vy }, { x: laneX, y: pyMid }, { x: P.x, y: pyMid }],
          x1: V.x + V.w, y1: vy, x2: P.x, y2: pyMid,
          labelAt: { x: Math.round((laneX + P.x) / 2), y: pyMid - 13 },
        });
      });
    }
    for (const n of overlays) nodes.push(n);

    // Intra-VPC LB target links: ONLY when collision-free (never crossing sibling resource cards!).
    linkLbTargets(model, nodes, edges, abs, index);

    // Route table summary under the peers, sized cleanly to fit its longest line.
    const rts = (vpc.routeTables || []).slice().sort((a, b) => byId(a.id, b.id));
    if (rts.length) {
      const lines = [{ text: "Route tables", bold: true }];
      for (const rt of rts) {
        lines.push({ text: (rt.name && rt.name !== rt.id ? rt.name + " · " : "") + rt.id + (rt.isMain ? " (main)" : ""), bold: true });
        const subNames = (rt.subnetIds || []).map((sid) => { const s = model.subnets.get(sid); return s && s.name && s.name !== sid ? s.name : sid; });
        lines.push({ text: "  subnets: " + (subNames.join(", ") || (rt.isMain ? "unassociated subnets" : "none")), tooltip: (rt.subnetIds || []).length ? "Subnets: " + rt.subnetIds.join(", ") : "" });
        for (const r of rt.routes || []) {
          lines.push(root.MapperRoutes.line(r, model));
        }
      }
      // Wrap only exceptionally long lines; never drop a route or its IDs.
      const maxW = 1000;
      const wrapped = [];
      for (const l of lines) {
        const lw = root.MapperRoutes.lineWidth(l);
        if (lw <= maxW - 32) { wrapped.push(l); continue; }
        if (l.route) {
          const r = l.route;
          const d = r.dest.label + (root.MapperRoutes.showId(r.dest) ? " " + r.dest.id : "");
          wrapped.push({ text: "  " + d, tooltip: l.tooltip });
          const rest = l.text.slice(l.text.indexOf(" → ") + 1);
          wrapped.push({ text: "    " + rest, tooltip: l.tooltip });
        } else {
          let cur = "";
          for (const word of String(l.text).split(" ")) {
            if (cur && root.MapperRoutes.lineWidth({ text: cur + " " + word }) > maxW - 32) {
              wrapped.push({ text: cur, bold: l.bold, tooltip: l.tooltip });
              cur = "    " + word;
            } else cur = cur ? cur + " " + word : word;
          }
          if (cur) wrapped.push({ text: cur, bold: l.bold, tooltip: l.tooltip });
        }
      }
      const longest = wrapped.reduce((m, l) => Math.max(m, root.MapperRoutes.lineWidth(l)), 36 * 6.8);
      // Courier New used by draw.io is slightly wider than the browser monospace font.
      const noteW = Math.max(430, Math.ceil(longest * 1.03 + 32));
      const note = { kind: "note", id: "rtnote:" + vpc.id, x: px, y: py + 12, w: noteW, h: 24 + wrapped.length * 17, title: "Route tables", lines: wrapped, data: { vpcId: vpc.id, routeTables: rts.map((r) => r.id) } };
      nodes.push(note);
      index(note, note.x, note.y);
    }

    if (root.MapperHighLevel && root.MapperHighLevel.deoverlapLabels) {
      root.MapperHighLevel.deoverlapLabels(edges, abs);
    }

    let maxX = 0, maxY = 0;
    for (const n of nodes) { maxX = Math.max(maxX, n.x + n.w); maxY = Math.max(maxY, n.y + n.h); }
    for (const e of edges) for (const p of e.points) { maxX = Math.max(maxX, p.x); maxY = Math.max(maxY, p.y); }
    return { width: Math.max(920, maxX + 40), height: Math.max(440, maxY + 40), nodes, edges, topology: true, viewMode: "per-vpc" };
  }

  function segIntersectsBox(p1, p2, b) {
    const minX = Math.min(p1.x, p2.x), maxX = Math.max(p1.x, p2.x);
    const minY = Math.min(p1.y, p2.y), maxY = Math.max(p1.y, p2.y);
    if (p1.x === p2.x) {
      return p1.x > b.x + 1 && p1.x < b.x + b.w - 1 && maxY > b.y + 1 && minY < b.y + b.h - 1;
    }
    if (p1.y === p2.y) {
      return p1.y > b.y + 1 && p1.y < b.y + b.h - 1 && maxX > b.x + 1 && minX < b.x + b.w - 1;
    }
    return false;
  }

  function pathHitsAnyResource(pts, fromId, toId, resBoxes) {
    for (let i = 0; i < pts.length - 1; i++) {
      for (const b of resBoxes) {
        if (b.id === fromId || b.id === toId) continue;
        if (segIntersectsBox(pts[i], pts[i + 1], b)) return true;
      }
    }
    return false;
  }

  // Link non-GWLB load balancers to their targets ONLY when a clean, non-crossing route exists.
  // GWLB -> firewall and GWLBe -> GWLB relationships are shown via card badges, Edit Data,
  // hover highlight, and (for cross-VPC) aggregated channel connectors — never crossing cards!
  function linkLbTargets(model, nodes, edges, abs) {
    const resBoxes = [];
    for (const [id, r] of abs.entries()) {
      if (r.node && r.node.kind === "resource") resBoxes.push({ id, x: r.x, y: r.y, w: r.w, h: r.h });
    }
    const instByIp = new Map();
    for (const i of model.instances.values()) {
      if (i.privateIp) instByIp.set(i.vpcId + "|" + i.privateIp, i.id);
      for (const ip of i.secondaryIps || []) instByIp.set(i.vpcId + "|" + ip, i.id);
      for (const eni of i.enis || []) if (eni.PrivateIpAddress) instByIp.set(i.vpcId + "|" + eni.PrivateIpAddress, i.id);
    }
    const lbByArn = model.gwlbs;

    function tryShortLink(fromId, toId, kind, tip) {
      const A = abs.get(fromId), B = abs.get(toId);
      if (!A || !B) return;
      // Only draw short vertical links within the same column (same AZ) that do not cross any other resource card!
      if (Math.abs(A.x - B.x) > 40) return;
      let pts = null;
      if (B.y >= A.y + A.h) {
        const cx = Math.round(A.x + A.w / 2);
        pts = [{ x: cx, y: A.y + A.h }, { x: cx, y: B.y }];
      } else if (A.y >= B.y + B.h) {
        const cx = Math.round(A.x + A.w / 2);
        pts = [{ x: cx, y: A.y }, { x: cx, y: B.y + B.h }];
      }
      if (pts && !pathHitsAnyResource(pts, fromId, toId, resBoxes)) {
        edges.push({ kind, from: fromId, to: toId, label: "", showLabel: false, tip, points: pts, x1: pts[0].x, y1: pts[0].y, x2: pts[1].x, y2: pts[1].y, noArrow: false });
      }
    }

    for (const tg of model.targetGroups.values()) {
      const health = model.targetHealth.get(tg.arn) || [];
      for (const lbArn of tg.lbArns || []) {
        if (!abs.has(lbArn)) continue;
        const lb = lbByArn.get(lbArn);
        if (lb && lb.type === "gateway") continue; // GWLB is regional at VPC bottom; badges + hover highlight show targets cleanly
        for (const th of health) {
          const tid = th.Target && th.Target.Id;
          if (!tid) continue;
          let targetId = null;
          if (abs.has(tid)) targetId = tid;
          else if (lb && instByIp.has(lb.vpcId + "|" + tid) && abs.has(instByIp.get(lb.vpcId + "|" + tid))) targetId = instByIp.get(lb.vpcId + "|" + tid);
          else {
            for (const l of lbByArn.values()) if (l.arn === tid && abs.has(l.arn)) targetId = l.arn;
          }
          if (!targetId || targetId === lbArn) continue;
          const state = (th.TargetHealth && th.TargetHealth.State) || "";
          tryShortLink(lbArn, targetId, "lb", "Target " + tid + (state ? " (" + state + ")" : "") + " in " + tg.name);
        }
      }
    }
    for (const lb of (model.classicLbs || new Map()).values()) {
      if (!abs.has(lb.arn)) continue;
      for (const iid of lb.instanceIds || []) {
        if (!abs.has(iid)) continue;
        tryShortLink(lb.arn, iid, "lb", "Registered instance " + iid);
      }
    }
  }

  root.MapperDetail = { vpcContents, computePerVpc, linkLbTargets };
})(window);
