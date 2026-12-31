// Topology layout for All Assets view (v0.3.1-beta).
// Deterministic hub-and-spoke layout:
//   On-premises (VPN / Direct Connect) column on the left -> hub account (TGW owner) ->
//   loaded spoke accounts stacked on the right -> referenced-not-loaded accounts grouped
//   in a compact "Attached accounts (N)" container below, fed by ONE clean trunk (no per-tile
//   spaghetti crossing the grid).
// Every cross-container link attaches at container edges and is routed strictly through gutters,
// so lines never pass through unrelated boxes.
(function (root) {
  const C = {
    PAD: 32,
    EXT_W: 204,
    EXT_H: 72,
    GAP_X: 160,
    GAP_Y: 56,
    ACCT_HDR: 54,
    REGION_HDR: 30,
  };

  const byId = (a, b) => String(a).localeCompare(String(b), "en", { numeric: true });
  function loadedOwner(model, ownerId) { const a = model.accounts.get(ownerId); return Boolean(a && a.loaded); }

  function buildVpc(model, vpc, opts, detail) {
    const collapsed = !detail || opts.collapsedVpcs.has(vpc.id);
    const children = [];
    if (detail && root.MapperDetail) {
      if (collapsed) {
        return { kind: "vpc", id: vpc.id, w: 500, h: 64, collapsed, title: vpc.name, subtitle: vpc.cidr + " · " + vpc.region, data: vpc, children, hasIgw: vpc.igws.length > 0 };
      }
      const c = root.MapperDetail.vpcContents(model, vpc, { colW: 340, expandedEpSubnets: opts.expandedEpSubnets });
      return { kind: "vpc", id: vpc.id, w: c.w, h: c.h, collapsed, title: vpc.name, subtitle: vpc.cidr + " · " + vpc.region, data: vpc, children: c.children, hasIgw: vpc.igws.length > 0 };
    }
    const nva = (vpc.nvas || []).length;
    return {
      kind: "vpc", id: vpc.id, w: 260, h: 64, collapsed: true, title: vpc.name,
      subtitle: vpc.cidr + " · " + vpc.subnets.length + " subnet" + (vpc.subnets.length === 1 ? "" : "s") + (nva ? " · " + nva + " NVA" : ""),
      data: vpc, children, hasIgw: vpc.igws.length > 0,
    };
  }

  // Same-account GWLB endpoints -> GWLB VPC, aggregated per (source VPC -> target VPC).
  function collectSameAccountGwlb(model) {
    const svcByName = model.vpceServices || new Map();
    const gwlbByArn = model.gwlbs || new Map();
    const sameAcctGwlb = new Map();
    for (const ep of (model.vpces || new Map()).values()) {
      if (ep.type !== "GatewayLoadBalancer") continue;
      const svc = svcByName.get(ep.serviceName);
      if (!svc) continue;
      for (const arn of svc.gwlbArns || []) {
        const lb = gwlbByArn.get(arn);
        if (!lb || !lb.vpcId || lb.vpcId === ep.vpcId) continue;
        if (lb.accountId !== ep.accountId) continue; // cross-account already handled above
        const k = ep.vpcId + "->" + lb.vpcId;
        if (!sameAcctGwlb.has(k)) sameAcctGwlb.set(k, { from: ep.vpcId, to: lb.vpcId, acctId: ep.accountId, count: 0, svcName: ep.serviceName });
        sameAcctGwlb.get(k).count++;
      }
    }
    return sameAcctGwlb;
  }

  function buildAccount(model, acct, opts, detail) {
    const collapsed = opts.collapsedAccounts.has(acct.accountId);
    const children = [];
    const part = acct.partition === "aws-us-gov" ? "GovCloud" : "Commercial";
    const base = {
      kind: "account", id: "acct:" + acct.accountId, accountId: acct.accountId, loaded: true, collapsed,
      partition: acct.partition, title: root.MapperAccounts.label(acct),
      subtitle: part, data: acct, children,
      matched: !opts.filter || root.MapperAccounts.searchText(acct).includes(opts.filter),
    };
    if (collapsed) return Object.assign(base, { w: 300, h: 68 });

    const regions = new Set();
    for (const v of acct.vpcs) regions.add(v.region);
    for (const t of acct.tgws) regions.add(t.region);
    for (const d of acct.dxgws) regions.add(d.region);
    let regList = Array.from(regions).filter(Boolean).sort(byId);
    if (opts.filterRegion) regList = regList.filter((r) => r === opts.filterRegion);
    if (!regList.length) regList = [opts.filterRegion || (Array.from(acct.regions || [])[0]) || ""];

    const regionNodes = regList.map((reg) => {
      const hubs = [];
      for (const t of acct.tgws.filter((t) => t.region === reg && (!t.ownerId || t.ownerId === acct.accountId || !loadedOwner(model, t.ownerId))).sort((a, b) => byId(a.id, b.id))) {
        hubs.push({ kind: "tgw", id: t.id, w: 220, h: 56, title: t.name, subtitle: t.id, data: t });
      }
      for (const d of acct.dxgws.filter((d) => d.region === reg).sort((a, b) => byId(a.id, b.id))) {
        hubs.push({ kind: "dxgw", id: d.id, w: 220, h: 56, title: d.name, subtitle: "ASN " + (d.asn || ""), data: d });
      }
      const vpcs = acct.vpcs.filter((v) => v.region === reg).sort((a, b) => byId(a.name, b.name) || byId(a.id, b.id)).map((v) => buildVpc(model, v, opts, detail));
      return { reg, hubs, vpcs };
    });

    // Reserve internal corridors only for connections that cannot be a short link between adjacent VPCs.
    const localLinks = detail ? Array.from(collectSameAccountGwlb(model).values()).filter((g) => g.acctId === acct.accountId) : [];
    let crossRegionLinks = 0;
    for (const g of localLinks) {
      const f = model.vpcs.get(g.from), t = model.vpcs.get(g.to);
      if (f && t && f.region !== t.region) crossRegionLinks++;
    }
    let innerW = 0;
    for (const r of regionNodes) {
      const hubRow = r.hubs.length ? r.hubs.length * 220 + (r.hubs.length - 1) * 16 : 0;
      const w = Math.max(500, ...r.vpcs.map((v) => v.w), hubRow);
      const ids = r.vpcs.map((v) => v.id);
      r.gaps = new Map();
      let corridor = 0;
      for (const g of localLinks) {
        const i = ids.indexOf(g.from), j = ids.indexOf(g.to);
        if (i < 0 || j < 0) continue;
        if (Math.abs(i - j) === 1) r.gaps.set(r.vpcs[Math.min(i, j)].id, 40);
        else corridor++;
      }
      // Right corridor holds one lane per non-adjacent connection plus its label.
      r.w = w + 28 + (corridor ? 150 + corridor * 18 : 0);
      innerW = Math.max(innerW, r.w);
    }
    let y = C.ACCT_HDR + 10;
    for (const r of regionNodes) {
      const rn = { kind: "region", id: "acct:" + acct.accountId + ":region:" + r.reg, x: 14, y, w: innerW, h: 0, title: "Region: " + (r.reg || "unknown"), children: [] };
      let ry = C.REGION_HDR + 10;
      if (r.hubs.length) {
        const total = r.hubs.length * 220 + (r.hubs.length - 1) * 16;
        let hx = Math.round((innerW - total) / 2);
        for (const hb of r.hubs) { rn.children.push(Object.assign({}, hb, { x: hx, y: ry })); hx += 236; }
        ry += 56 + 16;
      }
      for (const v of r.vpcs) { rn.children.push(Object.assign({}, v, { x: 14, y: ry })); ry += v.h + (r.gaps.get(v.id) || 16); }
      rn.h = ry + 4;
      children.push(rn);
      y += rn.h + 14;
    }
    return Object.assign(base, { w: innerW + 28 + (crossRegionLinks ? 150 + crossRegionLinks * 18 : 0), h: y + 4 });
  }

  function computeTopologyLayout(model, rawOpts) {
    const o = rawOpts || {};
    const opts = {
      collapsedAccounts: o.collapsedAccounts || new Set(),
      collapsedVpcs: o.collapsedVpcs || new Set(),
      expandedEpSubnets: o.expandedEpSubnets || new Set(),
      filterAccount: o.filterAccount || "",
      filterRegion: o.filterRegion || "",
      filterRole: o.filterRole || "",
      filter: String(o.filter || "").trim().toLowerCase(),
      attachedCollapsed: (o.attachedCollapsed === undefined || o.attachedCollapsed === null) ? null : Boolean(o.attachedCollapsed),
    };
    const detail = o.viewMode === "all-assets";

    const all = Array.from(model.accounts.values());
    let loaded = all.filter((a) => a.loaded).sort((a, b) => byId(a.accountId, b.accountId));
    if (opts.filterAccount) loaded = loaded.filter((a) => a.accountId === opts.filterAccount);
    let referenced = all.filter((a) => !a.loaded).sort((a, b) => byId(a.accountId, b.accountId));

    let hubs = loaded.filter((a) => Array.from(model.tgws.values()).some((t) => (t.ownerId || t.accountId) === a.accountId));
    if (!hubs.length && loaded.length) {
      hubs = [loaded.slice().sort((a, b) => (b.vpcs.length - a.vpcs.length) || byId(a.accountId, b.accountId))[0]];
    }
    const hubIds = new Set(hubs.map((a) => a.accountId));
    if (opts.filterRole === "hub") { loaded = loaded.filter((a) => hubIds.has(a.accountId)); referenced = []; }
    else if (opts.filterRole === "spoke") { loaded = loaded.filter((a) => !hubIds.has(a.accountId)); referenced = []; }
    else if (opts.filterRole === "referenced") { loaded = []; }
    hubs = loaded.filter((a) => hubIds.has(a.accountId));
    const spokes = loaded.filter((a) => !hubIds.has(a.accountId));

    const nodes = [];
    const abs = new Map();
    const parentOf = new Map();
    function index(node, ax, ay, parent) {
      abs.set(node.id, { x: ax, y: ay, w: node.w, h: node.h, node });
      if (parent) parentOf.set(node.id, parent);
      for (const ch of node.children || []) index(ch, ax + ch.x, ay + ch.y, node.id);
    }

    const vpns = Array.from((model.vpns || new Map()).values());
    const cgws = Array.from((model.cgws || new Map()).values());
    const dxgws = Array.from(model.accounts.values()).flatMap((a) => a.dxgws || []);
    const hasOnprem = vpns.length > 0 || dxgws.length > 0 || cgws.length > 0;

    const topY = C.PAD;
    const leftX = C.PAD;
    const hubX = hasOnprem ? leftX + C.EXT_W + C.GAP_X : leftX;

    // Build hub column
    const hubNodes = hubs.map((a) => buildAccount(model, a, opts, detail));
    let hubW = 0;
    for (const h of hubNodes) hubW = Math.max(hubW, h.w);
    let y = topY;
    for (const h of hubNodes) {
      h.x = hubX; h.y = y; h.role = "hub";
      nodes.push(h); index(h, h.x, h.y, null);
      y += h.h + C.GAP_Y;
    }
    const hubBottom = hubNodes.length ? y - C.GAP_Y : topY;
    const hubRight = hubX + hubW;

    // Spokes stacked vertically in one column right of the hub
    const spokeNodes = spokes.map((a) => buildAccount(model, a, opts, detail));
    const sx = hubRight + C.GAP_X;
    let spokesRight = hubRight;
    let spokesBottom = topY;
    let sy = topY;
    for (const s of spokeNodes) {
      s.x = sx; s.y = sy; s.role = "spoke";
      nodes.push(s); index(s, s.x, s.y, null);
      spokesRight = Math.max(spokesRight, s.x + s.w);
      sy += s.h + C.GAP_Y;
    }
    spokesBottom = spokeNodes.length ? sy - C.GAP_Y : topY;
    const loadedBottom = Math.max(hubBottom, spokesBottom);

    const refInfo = new Map();
    for (const a of referenced) refInfo.set(a.accountId, { acct: a, badges: new Set(), links: [] });

    // On-premises box on the left
    let onprem = null;
    if (hasOnprem) {
      const bits = [];
      if (dxgws.length) bits.push(dxgws.length + " DX gateway" + (dxgws.length === 1 ? "" : "s"));
      if (vpns.length) bits.push(vpns.length + " VPN connection" + (vpns.length === 1 ? "" : "s"));
      if (cgws.length) bits.push(cgws.length + " customer gateway" + (cgws.length === 1 ? "" : "s"));
      onprem = { kind: "external", extKind: "onprem", id: "ext:onprem", x: leftX, y: topY + 20, w: C.EXT_W, h: C.EXT_H, loaded: true, title: "On-premises", subtitle: bits.join(" · "), children: [], data: { vpns, cgws, dxgws } };
      nodes.push(onprem); index(onprem, onprem.x, onprem.y, null);
    }

    const edges = [];
    const ownerAccount = (id) => {
      if (!id) return null;
      if (id.startsWith("acct:")) return id.slice(5);
      if (model.vpcs.has(id)) return model.vpcs.get(id).accountId;
      for (const a of all) {
        if ((a.tgws || []).some((t) => t.id === id) || (a.dxgws || []).some((d) => d.id === id)) return a.accountId;
      }
      for (const d of dxgws) if (d.id === id) return d.ownerAccount;
      return null;
    };

    const refLinks = [];
    const crossLinks = [];
    for (const e of model.edges) {
      const rt = e.raw && (e.raw.resourceType || e.raw.ResourceType);
      let kind = e.kind;
      if (e.kind === "tgw" && rt === "peering") kind = "tgwpeer";
      if (e.kind === "tgw" && rt === "vpn") kind = "vpn";
      if (e.kind === "tgw" && rt === "direct-connect-gateway") kind = "dx";
      const fa = ownerAccount(e.from), ta = ownerAccount(e.to);
      if (kind === "vpn" || kind === "dx") continue;
      const fromRef = fa && refInfo.has(fa);
      const toRef = ta && refInfo.has(ta);
      if (fromRef || toRef) {
        const refAcct = fromRef ? fa : ta;
        const other = fromRef ? ta : fa;
        refLinks.push({ acct: refAcct, kind, other, raw: e.raw, id: e.id });
        const info = refInfo.get(refAcct);
        info.badges.add(kind === "tgw" ? "TGW attachment" : kind === "tgwpeer" ? "TGW peering" : kind === "peering" ? "VPC peering" : kind.toUpperCase());
        continue;
      }
      if (fa && ta && fa === ta) continue;
      crossLinks.push({ kind, from: e.from, to: e.to, label: e.label, raw: e.raw, id: e.id, fa, ta });
    }

    // Referenced group container cleanly below loaded accounts (ONE trunk to container edge — ZERO per-tile lines!)
    let group = null;
    if (referenced.length) {
      const n = referenced.length;
      const gx = hubX;
      const gy = loadedBottom + 88;
      const cols = Math.min(5, Math.max(1, Math.ceil(Math.sqrt(n * 1.5))));
      const tileW = 244, tileH = 66, gutter = 16, rowGap = 16, padL = 16, padR = 16;
      const rows = Math.ceil(n / cols);
      const gw = padL + cols * tileW + (cols - 1) * gutter + padR;
      const attCollapsed = opts.attachedCollapsed === null ? referenced.length > 8 : opts.attachedCollapsed;
      const gh = attCollapsed ? 64 : 54 + rows * tileH + (rows - 1) * rowGap + 16;
      group = {
        kind: "attached-group", id: "group:attached", x: gx, y: gy,
        w: attCollapsed ? 320 : gw, h: gh, collapsed: attCollapsed, loaded: false,
        title: "Attached accounts (" + n + ")", subtitle: "Referenced, not loaded", children: [],
        data: { accounts: referenced.map((a) => a.accountId) },
      };
      if (!attCollapsed) {
        referenced.forEach((a, i) => {
          const c = i % cols, r = Math.floor(i / cols);
          const info = refInfo.get(a.accountId);
          group.children.push({
            kind: "acctile", id: "acct:" + a.accountId, accountId: a.accountId,
            x: padL + c * (tileW + gutter), y: 54 + r * (tileH + rowGap),
            w: tileW, h: tileH,
            title: root.MapperAccounts.label(a), subtitle: "Referenced, not loaded",
            badges: Array.from(info.badges).sort(), col: c, row: r, data: a, children: [],
          });
        });
      }
      nodes.push(group); index(group, gx, gy, null);
    }

    const R = (id) => abs.get(id);
    const topLevelOf = (id) => {
      let cur = id;
      while (parentOf.has(cur)) cur = parentOf.get(cur);
      return cur;
    };
    function pushEdge(kind, pts, label, raw, extra) {
      const clean = [];
      for (const p of pts) {
        const q = { x: Math.round(p.x), y: Math.round(p.y) };
        const last = clean[clean.length - 1];
        if (last && last.x === q.x && last.y === q.y) continue;
        clean.push(q);
      }
      const simp = [];
      for (let i = 0; i < clean.length; i++) {
        if (i > 0 && i < clean.length - 1) {
          const a = clean[i - 1], b = clean[i], c = clean[i + 1];
          if ((a.x === b.x && b.x === c.x) || (a.y === b.y && b.y === c.y)) continue;
        }
        simp.push(clean[i]);
      }
      if (simp.length < 2) return null;
      const edge = Object.assign({ kind, points: simp, x1: simp[0].x, y1: simp[0].y, x2: simp[simp.length - 1].x, y2: simp[simp.length - 1].y, label: label || "", showLabel: Boolean(label) }, raw ? { raw } : {}, extra || {});
      edges.push(edge);
      return edge;
    }

    // On-prem -> hub left edge (clean dashed DX & VPN with labels in the left channel)
    if (onprem) {
      const hubTarget = hubNodes[0] || spokeNodes[0];
      const kinds = [];
      if (dxgws.length) kinds.push("dx");
      if (vpns.length) kinds.push("vpn");
      if (!kinds.length && cgws.length) kinds.push("vpn");
      if (hubTarget) {
        const hr = R(hubTarget.id);
        kinds.forEach((k, i) => {
          const yy = hr.y + 44 + i * 26;
          const oy = Math.round(onprem.y + onprem.h / 2 + (i - (kinds.length - 1) / 2) * 18);
          const mx = Math.round((onprem.x + onprem.w + hr.x) / 2 + (i - (kinds.length - 1) / 2) * 14);
          const lbl = k === "dx" ? "Direct Connect" : ("IPsec tunnel" + (vpns.length > 1 ? " ×" + vpns.length : ""));
          const edge = pushEdge(k, [{ x: onprem.x + onprem.w, y: oy }, { x: mx, y: oy }, { x: mx, y: yy }, { x: hr.x, y: yy }], lbl, { kind: k }, { from: "ext:onprem", to: hubTarget.id, tip: lbl + " to " + hubTarget.title });
          if (edge) edge.labelAt = { x: mx, y: i === 0 ? Math.min(oy, yy) - 14 : Math.max(oy, yy) + 15 };
        });
      }
    }

    // Cross links between loaded accounts: aggregate by (kind, account pair)
    const agg = new Map();
    for (const l of crossLinks) {
      const aTop = l.fa ? "acct:" + l.fa : topLevelOf(l.from);
      const bTop = l.ta ? "acct:" + l.ta : topLevelOf(l.to);
      if (!abs.has(aTop) || !abs.has(bTop) || aTop === bTop) continue;
      const key = l.kind + "|" + [aTop, bTop].sort().join("|");
      if (!agg.has(key)) agg.set(key, { kind: l.kind, a: aTop, b: bTop, count: 0, raws: [], labels: new Set() });
      const g = agg.get(key);
      g.count++; g.raws.push(l.raw); g.labels.add(l.label);
    }
    const aggList = Array.from(agg.values()).sort((p, q) => byId(p.kind + p.a + p.b, q.kind + q.a + q.b));
    const kindName = { tgw: "TGW attachment", tgwpeer: "TGW peering", peering: "VPC peering", gwlb: "GWLB endpoint", ram: "RAM share" };
    const hs = aggList.filter((g) => (hubIds.has(g.a.slice(5)) !== hubIds.has(g.b.slice(5))));
    const ss = aggList.filter((g) => !hs.includes(g));

    hs.forEach((g, slot) => {
      const A = R(g.a), B = R(g.b);
      const aHub = hubIds.has(g.a.slice(5));
      const H = aHub ? A : B, S = aHub ? B : A;
      const label = g.kind === "gwlb"
        ? (g.count > 1 ? g.count + " GWLB endpoints" : "1 GWLB endpoint")
        : ((kindName[g.kind] || g.kind) + (g.count > 1 ? " ×" + g.count : ""));
      const extra = { from: g.a, to: g.b, count: g.count, tip: label + ": " + H.node.title + " ↔ " + S.node.title, raws: g.raws };
      const cx = hubRight + 32 + slot * 18;
      const hy = H.y + 38 + slot * 22;
      const syy = S.y + 38 + slot * 22;
      const edge = pushEdge(g.kind, [{ x: H.x + H.w, y: hy }, { x: cx, y: hy }, { x: cx, y: syy }, { x: S.x, y: syy }], label, g.raws[0], extra);
      if (edge) edge.labelAt = { x: Math.round((cx + S.x) / 2), y: syy - 13 };
    });

    ss.forEach((g, slot) => {
      const A = R(g.a), B = R(g.b);
      const label = (kindName[g.kind] || g.kind) + (g.count > 1 ? " ×" + g.count : "");
      const extra = { from: g.a, to: g.b, count: g.count, tip: label + ": " + A.node.title + " ↔ " + B.node.title, raws: g.raws };
      const ox = Math.max(spokesRight, hubRight) + 32 + slot * 18;
      const ay = A.y + A.h - 30 - slot * 16;
      const byy = B.y + B.h - 30 - slot * 16;
      const edge = pushEdge(g.kind, [{ x: A.x + A.w, y: ay }, { x: ox, y: ay }, { x: ox, y: byy }, { x: B.x + B.w, y: byy }], label, g.raws[0], extra);
      if (edge) edge.labelAt = { x: ox + 48, y: Math.round((ay + byy) / 2) };
    });

    // Same-account cross-VPC GWLB endpoints -> GWLB VPC: ONE aggregated connector per (srcVPC -> dstVPC).
    // Adjacent VPCs use a short connector across the gap between them. Other VPCs use a corridor
    // on the right, inside their shared region (or shared account when the regions differ).
    const sameAcctGwlb = detail ? collectSameAccountGwlb(model) : new Map();
    const lanes = new Map();
    const ports = new Map();
    const next = (map, key) => { const n = map.get(key) || 0; map.set(key, n + 1); return n; };
    for (const g of sameAcctGwlb.values()) {
      const A = R(g.from), B = R(g.to), Acct = R("acct:" + g.acctId);
      if (!A || !B || !Acct) continue;
      const lbl = g.count + " GWLB endpoint" + (g.count === 1 ? "" : "s");
      const lw = Math.max(44, lbl.length * 6.6 + 14);
      const sameRegion = parentOf.get(g.from) === parentOf.get(g.to);
      const containerId = sameRegion ? parentOf.get(g.from) : "acct:" + g.acctId;
      const box = R(containerId);
      if (!box) continue;
      let pts, labelAt;
      const regionNodes = sameRegion ? (box.node.children || []).filter((n) => n.kind === "vpc") : [];
      const ia = regionNodes.findIndex((n) => n.id === g.from), ib = regionNodes.findIndex((n) => n.id === g.to);
      if (sameRegion && ia >= 0 && ib >= 0 && Math.abs(ia - ib) === 1) {
        const upper = ia < ib ? A : B;
        const slot = next(lanes, "gap:" + upper.node.id);
        const commonW = Math.min(A.w, B.w);
        const x = Math.round(A.x + Math.min(commonW - lw - 30, 80 + slot * (lw + 60)));
        pts = [{ x, y: ia < ib ? A.y + A.h : A.y }, { x, y: ia < ib ? B.y : B.y + B.h }];
        labelAt = { x: Math.round(x + lw / 2 + 10), y: Math.round((pts[0].y + pts[1].y) / 2) };
      } else {
        const slot = next(lanes, containerId);
        const right = Math.max(...(box.node.children || []).map((n) => box.x + n.x + n.w));
        const chanX = Math.round(Math.min(box.x + box.w - lw - 24, right + 18 + slot * 18));
        const portY = (id, n) => {
          const k = next(ports, id);
          return Math.round(n.y + Math.min(n.h - 16, 22 + k * 24));
        };
        const ay = portY(g.from, A), by = portY(g.to, B);
        pts = [{ x: A.x + A.w, y: ay }, { x: chanX, y: ay }, { x: chanX, y: by }, { x: B.x + B.w, y: by }];
        labelAt = { x: Math.round(box.x + box.w - lw / 2 - 10), y: Math.round((ay + by) / 2) };
      }
      const edge = pushEdge("gwlb", pts, lbl, null, {
        from: g.from, to: g.to, fixedLabel: true, count: g.count,
        tip: lbl + " (" + g.svcName + ")",
      });
      if (edge) edge.labelAt = labelAt;
    }

    // Referenced accounts: ONE clean trunk from Hub -> Group top edge, plus ONE dashed line for TGW peering / VPC peering!
    if (group) {
      const hubSrc = hubNodes[0];
      const gr = R(group.id);
      const refTgw = new Set(refLinks.filter((l) => l.kind === "tgw").map((l) => l.acct));
      const refTgwPeer = new Set(refLinks.filter((l) => l.kind === "tgwpeer").map((l) => l.acct));
      const refVpcPeer = refLinks.filter((l) => l.kind === "peering");

      if (hubSrc && refTgw.size) {
        const H = R(hubSrc.id);
        const trunkX = Math.round(H.x + H.w / 2);
        const lbl = "TGW attachment" + (refTgw.size === 1 ? "" : "s") + " (" + refTgw.size + ")";
        const edge = pushEdge("tgw", [{ x: trunkX, y: H.y + H.h }, { x: trunkX, y: gr.y }], lbl, null, { from: hubSrc.id, to: group.id, bus: true, tip: lbl + " to referenced accounts" });
        if (edge) edge.labelAt = { x: trunkX + 78, y: Math.round((H.y + H.h + gr.y) / 2) };
      }
      if (hubSrc && refTgwPeer.size) {
        const H = R(hubSrc.id);
        const peerX = Math.round(H.x + H.w / 2 - 44);
        const lbl = "TGW peering" + (refTgwPeer.size > 1 ? " (" + refTgwPeer.size + ")" : "");
        const edge = pushEdge("tgwpeer", [{ x: peerX, y: H.y + H.h }, { x: peerX, y: gr.y }], lbl, null, { from: hubSrc.id, to: group.id, tip: lbl + " to referenced accounts" });
        if (edge) edge.labelAt = { x: peerX - 64, y: Math.round((H.y + H.h + gr.y) / 2) };
      }
      if (refVpcPeer.length) {
        const srcAcctId = refVpcPeer[0].other;
        const srcTop = srcAcctId && abs.has("acct:" + srcAcctId) ? "acct:" + srcAcctId : (hubSrc && hubSrc.id);
        if (srcTop) {
          const S = R(srcTop);
          const ox = Math.max(spokesRight, gr.x + gr.w) + 42 + ss.length * 18;
          const sy2 = S.y + S.h - 24;
          const gy2 = gr.y + 28;
          const lbl = "VPC peering" + (refVpcPeer.length > 1 ? " (" + refVpcPeer.length + ")" : "");
          const edge = pushEdge("peering", [{ x: S.x + S.w, y: sy2 }, { x: ox, y: sy2 }, { x: ox, y: gy2 }, { x: gr.x + gr.w, y: gy2 }], lbl, refVpcPeer[0].raw, { from: srcTop, to: group.id, tip: lbl });
          if (edge) edge.labelAt = { x: ox + 46, y: Math.round((sy2 + gy2) / 2) };
        }
      }
    }

    if (detail && root.MapperDetail) {
      root.MapperDetail.linkLbTargets(model, nodes, edges, abs, null);
    }

    if (root.MapperHighLevel && root.MapperHighLevel.deoverlapLabels) {
      root.MapperHighLevel.deoverlapLabels(edges, abs);
    }

    let maxX = 0, maxY = 0;
    for (const n of nodes) { maxX = Math.max(maxX, n.x + n.w); maxY = Math.max(maxY, n.y + n.h); }
    for (const e of edges) for (const p of e.points) { maxX = Math.max(maxX, p.x); maxY = Math.max(maxY, p.y); }
    return { width: Math.max(960, maxX + C.PAD + 30), height: Math.max(440, maxY + C.PAD), nodes, edges, topology: true, viewMode: detail ? "all-assets" : "high-level" };
  }

  root.MapperTopology = { computeTopologyLayout };
})(window);
