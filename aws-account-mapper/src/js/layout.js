// Auto-layout engine supporting 3 diagram modes: high-level, all-assets, and per-vpc
(function (root) {
  function perimeterPoint(rect, tx, ty) {
    const cx = rect.x + rect.w / 2;
    const cy = rect.y + rect.h / 2;
    const dx = tx - cx;
    const dy = ty - cy;
    if (dx === 0 && dy === 0) return { x: cx, y: cy };
    const hw = rect.w / 2;
    const hh = rect.h / 2;
    const scale = Math.min(dx !== 0 ? Math.abs(hw / dx) : Infinity, dy !== 0 ? Math.abs(hh / dy) : Infinity);
    return { x: cx + dx * scale, y: cy + dy * scale };
  }

  function computePerVpcLayout(model, vpcId) {
    const vpc = model.vpcs.get(vpcId) || Array.from(model.vpcs.values())[0];
    if (!vpc) return { width: 800, height: 420, nodes: [], edges: [] };

    const byAz = new Map();
    for (const s of vpc.subnets) {
      const az = s.az || "unknown-az";
      if (!byAz.has(az)) byAz.set(az, []);
      byAz.get(az).push(s);
    }
    const azKeys = Array.from(byAz.keys()).sort();
    const azCols = Math.max(1, azKeys.length);
    const colW = 290;
    const vpcW = Math.max(540, azCols * colW + (azCols - 1) * 16 + 36);

    const children = [];
    let maxAzH = 90;
    azKeys.forEach((az, idx) => {
      const ax = 18 + idx * (colW + 16);
      let sy = 56;
      for (const s of byAz.get(az)) {
        children.push({
          kind: "subnet",
          id: s.id,
          x: ax,
          y: sy,
          w: colW,
          h: 34,
          title: s.name + " (" + s.tier + ")",
          subtitle: s.cidr + " · " + s.az + (s.routeTableId ? " · " + s.routeTableId : ""),
          tier: s.tier,
          data: s,
        });
        sy += 40;
      }
      if (sy > maxAzH) maxAzH = sy;
    });

    // Gateways, Endpoints, NVAs, NACLs row below AZ subnets
    let gy = maxAzH + 14;
    const chips = [];
    for (const g of vpc.igws) chips.push({ kind: "igw", id: g.id, label: "IGW: " + g.name, data: g });
    for (const n of vpc.nats) chips.push({ kind: "nat", id: n.id, label: "NAT: " + n.name + (n.publicIp ? " (" + n.publicIp + ")" : ""), data: n });
    for (const lb of vpc.gwlbs) chips.push({ kind: "gwlb", id: lb.arn, label: (lb.type === "gateway" ? "GWLB: " : "LB: ") + lb.name, data: lb });
    for (const ep of vpc.vpces) chips.push({ kind: "vpce", id: ep.id, label: (ep.type === "GatewayLoadBalancer" ? "GWLBe: " : "VPCE: ") + ep.name, data: ep });
    for (const fw of vpc.firewalls) chips.push({ kind: "nfw", id: fw.arn, label: "NFW: " + fw.name, data: fw });
    for (const nva of vpc.nvas || []) chips.push({ kind: "nva", id: nva.instanceId, label: "NVA: " + nva.vendor + " [" + nva.confidence + " · " + nva.haRole + "] (" + nva.name + ")", data: nva });
    for (const vg of vpc.vgws) chips.push({ kind: "vgw", id: vg.id, label: "VGW: " + vg.name, data: vg });
    for (const rt of vpc.routeTables) chips.push({ kind: "rtb", id: rt.id, label: "RT: " + rt.name + " (" + rt.routes.length + " routes)", data: rt });
    for (const acl of vpc.nacls || []) chips.push({ kind: "nacl", id: acl.id, label: "NACL: " + acl.id + (acl.isDefault ? " (default)" : ""), data: acl });
    const nonNvaInsts = (vpc.instances || []).filter((i) => !(model.nvas && model.nvas.has(i.id)));
    if (nonNvaInsts.length > 0) {
      chips.push({ kind: "inst", id: vpc.id + ":insts", label: "EC2 Instances: " + nonNvaInsts.length + " workload(s)", data: { instances: nonNvaInsts } });
    }

    const chipCols = 2;
    const chipW = Math.floor((vpcW - 52) / chipCols);
    chips.forEach((ch, idx) => {
      const cx = 18 + (idx % chipCols) * (chipW + 16);
      const cy = gy + Math.floor(idx / chipCols) * 30;
      children.push({ kind: "chip", chipKind: ch.kind, id: ch.id, x: cx, y: cy, w: chipW, h: 24, title: ch.label, data: ch.data });
    });
    const vpcH = gy + Math.ceil(chips.length / chipCols) * 30 + 20;

    const nodes = [];
    const anchorById = new Map();
    const vpcCard = {
      kind: "account",
      id: vpc.id,
      accountId: vpc.accountId,
      x: 40,
      y: 40,
      w: vpcW,
      h: vpcH,
      loaded: true,
      collapsed: false,
      title: "VPC: " + vpc.name + " (" + vpc.id + ")",
      subtitle: vpc.cidr + " · Account " + vpc.accountId + " · " + vpc.region,
      data: vpc,
      children,
    };
    nodes.push(vpcCard);
    anchorById.set(vpc.id, { x: vpcCard.x + vpcCard.w / 2, y: vpcCard.y + vpcCard.h / 2, rect: vpcCard });

    // External connection stubs on the right
    const relatedEdges = model.edges.filter((e) => e.from === vpc.id || e.to === vpc.id);
    let stubY = 50;
    const stubX = 40 + vpcW + 130;
    const placedEdges = [];
    relatedEdges.forEach((e, idx) => {
      const otherId = e.from === vpc.id ? e.to : e.from;
      const stubId = "stub:" + idx + ":" + otherId;
      const stubCard = {
        kind: "account",
        id: stubId,
        accountId: otherId,
        x: stubX,
        y: stubY,
        w: 250,
        h: 64,
        loaded: !otherId.startsWith("acct:"),
        collapsed: true,
        title: e.label,
        subtitle: "Peer / Target: " + otherId,
        data: e.raw,
        children: [],
      };
      nodes.push(stubCard);
      const p1 = perimeterPoint(vpcCard, stubCard.x + stubCard.w / 2, stubCard.y + stubCard.h / 2);
      const p2 = perimeterPoint(stubCard, vpcCard.x + vpcCard.w / 2, vpcCard.y + vpcCard.h / 2);
      placedEdges.push(Object.assign({}, e, { x1: p1.x, y1: p1.y, x2: p2.x, y2: p2.y }));
      stubY += 86;
    });

    return {
      width: Math.max(960, stubX + 300),
      height: Math.max(440, Math.max(vpcH + 80, stubY + 40)),
      nodes,
      edges: placedEdges,
    };
  }

  function computeLayout(model, opts) {
    const lay = computeLayoutInner(model, opts);
    if (lay && typeof lay === "object") lay.model = model;
    return lay;
  }
  function computeLayoutInner(model, opts) {
    const viewMode = (opts && opts.viewMode) || "high-level";
    if (viewMode === "per-vpc") {
      if (root.MapperDetail) return root.MapperDetail.computePerVpc(model, opts || {});
      return computePerVpcLayout(model, opts && opts.selectedVpcId);
    }
    if (viewMode === "high-level" && root.MapperHighLevel) return root.MapperHighLevel.computeHighLevel(model, opts);
    if (root.MapperTopology) return root.MapperTopology.computeTopologyLayout(model, opts);

    const collapsedAccounts = (opts && opts.collapsedAccounts) || new Set();
    const collapsedVpcs = (opts && opts.collapsedVpcs) || new Set();
    const filterAcct = (opts && opts.filterAccount) || "";
    const filterReg = (opts && opts.filterRegion) || "";
    const filter = ((opts && opts.filter) || "").trim().toLowerCase();
    const isHighLevel = viewMode === "high-level";

    let acctList = Array.from(model.accounts.values()).sort((a, b) => {
      const score = (x) => (x.loaded ? (x.tgws.length > 0 ? 0 : 1) : 2);
      const d = score(a) - score(b);
      return d !== 0 ? d : a.accountId.localeCompare(b.accountId);
    });
    if (filterAcct) acctList = acctList.filter((a) => a.accountId === filterAcct || !a.loaded);

    const cols = acctList.length <= 2 ? acctList.length : (acctList.length <= 6 ? 2 : 4);
    const padX = 48, padY = 48, colGap = 120, rowGap = 90;

    const nodes = [];
    const anchorById = new Map();

    const measured = acctList.map((acct) => {
      const isCollapsed = collapsedAccounts.has(acct.accountId);
      const visibleVpcs = filterReg ? acct.vpcs.filter((v) => v.region === filterReg) : acct.vpcs;
      const acctW = acct.loaded ? (visibleVpcs.length > 1 ? 620 : (isHighLevel ? 360 : 420)) : 280;
      let y = 52;
      const children = [];

      if (!acct.loaded) {
        y += 34;
      } else if (!isCollapsed) {
        const hubItems = [];
        for (const tgw of acct.tgws) {
          if (filterReg && tgw.region !== filterReg) continue;
          hubItems.push({ kind: "tgw", id: tgw.id, title: tgw.name, subtitle: tgw.id + " (" + tgw.region + ")", data: tgw });
        }
        for (const dxgw of acct.dxgws) {
          if (filterReg && dxgw.region !== filterReg) continue;
          hubItems.push({ kind: "dxgw", id: dxgw.id, title: dxgw.name, subtitle: "DX GW · ASN " + (dxgw.asn || ""), data: dxgw });
        }
        if (hubItems.length > 0) {
          const itemW = Math.min(250, Math.floor((acctW - 36 - (hubItems.length - 1) * 12) / hubItems.length));
          let hx = 18;
          for (const hi of hubItems) {
            children.push({ kind: hi.kind, id: hi.id, x: hx, y, w: itemW, h: 48, title: hi.title, subtitle: hi.subtitle, data: hi.data });
            hx += itemW + 12;
          }
          y += 62;
        }

        const vpcCols = visibleVpcs.length > 1 ? 2 : 1;
        const vpcW = vpcCols === 2 ? Math.floor((acctW - 48) / 2) : (acctW - 36);
        let rowY = y;
        for (let i = 0; i < visibleVpcs.length; i += vpcCols) {
          let maxRowH = 0;
          for (let c = 0; c < vpcCols && i + c < visibleVpcs.length; c++) {
            const vpc = visibleVpcs[i + c];
            const vx = 18 + c * (vpcW + 12);
            const vCollapsed = isHighLevel || collapsedVpcs.has(vpc.id);
            let vh = isHighLevel ? 58 : 44;
            const vpcChildren = [];
            if (!vCollapsed) {
              let sy = 44;
              const maxSubs = Math.min(vpc.subnets.length, 6);
              for (let s = 0; s < maxSubs; s++) {
                const sub = vpc.subnets[s];
                vpcChildren.push({ kind: "subnet", id: sub.id, x: 10, y: sy, w: vpcW - 20, h: 26, title: sub.name, subtitle: sub.cidr + " · " + sub.az + " · " + sub.tier, tier: sub.tier, data: sub });
                sy += 30;
              }
              if (vpc.subnets.length > maxSubs) {
                vpcChildren.push({ kind: "more", id: vpc.id + ":more-subs", x: 10, y: sy, w: vpcW - 20, h: 20, title: "+ " + (vpc.subnets.length - maxSubs) + " more subnets" });
                sy += 24;
              }
              const chips = [];
              for (const g of vpc.igws) chips.push({ kind: "igw", id: g.id, label: "IGW: " + g.name, data: g });
              for (const n of vpc.nats) chips.push({ kind: "nat", id: n.id, label: "NAT: " + n.name, data: n });
              for (const lb of vpc.gwlbs) chips.push({ kind: "gwlb", id: lb.arn, label: (lb.type === "gateway" ? "GWLB: " : "LB: ") + lb.name, data: lb });
              for (const ep of vpc.vpces) chips.push({ kind: "vpce", id: ep.id, label: (ep.type === "GatewayLoadBalancer" ? "GWLBe: " : "VPCE: ") + ep.name, data: ep });
              for (const fw of vpc.firewalls) chips.push({ kind: "nfw", id: fw.arn, label: "NFW: " + fw.name, data: fw });
              for (const nva of vpc.nvas || []) chips.push({ kind: "nva", id: nva.instanceId, label: "FW: " + nva.vendor + " (" + nva.confidence + ")", data: nva });
              for (const vg of vpc.vgws) chips.push({ kind: "vgw", id: vg.id, label: "VGW: " + vg.name, data: vg });
              const nonNvaCount = (vpc.instances || []).filter((x) => !(model.nvas && model.nvas.has(x.id))).length;
              if (nonNvaCount > 0) chips.push({ kind: "inst", id: vpc.id + ":inst", label: "EC2: " + nonNvaCount + " instance(s)", data: { instances: vpc.instances } });

              const chipLimit = Math.min(chips.length, 8);
              for (let k = 0; k < chipLimit; k++) {
                const ch = chips[k];
                vpcChildren.push({ kind: "chip", chipKind: ch.kind, id: ch.id, x: 10, y: sy, w: vpcW - 20, h: 22, title: ch.label, data: ch.data });
                sy += 26;
              }
              if (chips.length > chipLimit) {
                vpcChildren.push({ kind: "more", id: vpc.id + ":more-chips", x: 10, y: sy, w: vpcW - 20, h: 18, title: "+ " + (chips.length - chipLimit) + " more assets" });
                sy += 22;
              }
              vh = Math.max(58, sy + 8);
            }
            const subSummary = isHighLevel
              ? (vpc.cidr + " · " + vpc.subnets.length + " sub" + ((vpc.nvas || []).length ? " · " + vpc.nvas.length + " NVA" : ""))
              : (vpc.cidr + " · " + vpc.region);
            children.push({
              kind: "vpc",
              id: vpc.id,
              x: vx,
              y: rowY,
              w: vpcW,
              h: vh,
              collapsed: vCollapsed,
              title: vpc.name,
              subtitle: subSummary,
              data: vpc,
              children: vpcChildren,
            });
            if (vh > maxRowH) maxRowH = vh;
          }
          rowY += maxRowH + 14;
        }
        y = rowY + 6;
      }

      return { acct, w: acctW, h: Math.max(88, y), collapsed: isCollapsed, children };
    });

    let curY = padY;
    let totalW = padX * 2;
    for (let i = 0; i < measured.length; i += cols) {
      let curX = padX;
      let rowH = 0;
      for (let c = 0; c < cols && i + c < measured.length; c++) {
        const m = measured[i + c];
        const card = {
          kind: "account",
          id: "acct:" + m.acct.accountId,
          accountId: m.acct.accountId,
          x: curX,
          y: curY,
          w: m.w,
          h: m.h,
          collapsed: m.collapsed,
          loaded: m.acct.loaded,
          partition: m.acct.partition,
          title: root.MapperAccounts.label(m.acct),
          subtitle: m.acct.loaded ? (m.acct.partition === "aws-us-gov" ? "GovCloud" : "Commercial") : "Referenced, not loaded",
          data: m.acct,
          children: m.children,
          matched: !filter || root.MapperAccounts.searchText(m.acct).includes(filter),
        };
        nodes.push(card);
        anchorById.set(card.id, { x: card.x + card.w / 2, y: card.y + card.h / 2, rect: card });

        for (const ch of card.children) {
          const ax = card.x + ch.x, ay = card.y + ch.y;
          anchorById.set(ch.id, { x: ax + ch.w / 2, y: ay + ch.h / 2, rect: { x: ax, y: ay, w: ch.w, h: ch.h } });
        }
        curX += m.w + colGap;
        if (m.h > rowH) rowH = m.h;
      }
      if (curX > totalW) totalW = curX;
      curY += rowH + rowGap;
    }

    const totalH = Math.max(420, curY + padY);
    const placedEdges = [];
    for (const e of model.edges) {
      const a = anchorById.get(e.from);
      const b = anchorById.get(e.to);
      if (!a || !b || e.from === e.to) continue;
      const p1 = perimeterPoint(a.rect, b.x, b.y);
      const p2 = perimeterPoint(b.rect, a.x, a.y);
      placedEdges.push(Object.assign({}, e, { x1: p1.x, y1: p1.y, x2: p2.x, y2: p2.y }));
    }

    return { width: totalW, height: totalH, nodes, edges: placedEdges };
  }

  root.MapperLayout = { computeLayout };
})(window);
