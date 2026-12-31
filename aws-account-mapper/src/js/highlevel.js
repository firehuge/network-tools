// High Level Enterprise Diagram (v0.3.1-beta): Lucidchart-style side-by-side account columns
// with Transit Gateway centered below the hub, clean channel-based orthogonal routing (zero lines
// through boxes), per-VPC IGW icons, single trunk to referenced accounts, and editable yellow
// sticky-note talking points saved in localStorage.
(function (root) {
  const byId = (a, b) => String(a).localeCompare(String(b), "en", { numeric: true });
  const NOTES_KEY = "aws-account-mapper-notes-v1";

  function loadSavedNotes() {
    try { return JSON.parse(root.localStorage.getItem(NOTES_KEY) || "{}") || {}; }
    catch (e) { return {}; }
  }
  function saveNote(key, text) {
    const all = loadSavedNotes();
    const t = String(text || "").trim();
    if (t) all[key] = t; else delete all[key];
    try { root.localStorage.setItem(NOTES_KEY, JSON.stringify(all)); } catch (e) {}
    return all;
  }
  function getSavedNote(key) { return loadSavedNotes()[key] || ""; }
  function clearSavedNote(key) { return saveNote(key, ""); }

  // Auto-generate a plain-English talking-point summary for a loaded account.
  function generateAccountNote(model, acct, isHub) {
    const vpcs = acct.vpcs || [];
    const insts = vpcs.flatMap((v) => v.instances || []);
    const nvas = insts.filter((i) => model.nvas && model.nvas.has(i.id));
    const lbs = vpcs.flatMap((v) => v.gwlbs || []);
    const gwlbs = lbs.filter((l) => l.type === "gateway");
    const albs = lbs.filter((l) => l.type === "application");
    const nlbs = lbs.filter((l) => l.type === "network");
    const gwlbes = vpcs.flatMap((v) => (v.vpces || []).filter((e) => e.type === "GatewayLoadBalancer"));
    const ifEps = vpcs.flatMap((v) => (v.vpces || []).filter((e) => e.type === "Interface"));
    const igws = vpcs.flatMap((v) => v.igws || []);
    const nats = vpcs.flatMap((v) => v.nats || []);
    const tgws = Array.from((model.tgws || new Map()).values()).filter((t) => (t.ownerId || t.accountId) === acct.accountId);
    const tgwAtts = Array.from((model.tgwAttachments || new Map()).values()).filter((a) => a.resourceOwnerId === acct.accountId && a.resourceType === "vpc");
    const parts = [];

    if (isHub) {
      if (gwlbs.length && nvas.length) {
        const vendors = Array.from(new Set(nvas.map((i) => model.nvas.get(i.id).vendor).filter(Boolean)));
        parts.push("Transport & inspection hub providing centralized inspection with " + nvas.length + " firewall" + (nvas.length === 1 ? "" : "s") + (vendors.length ? " (" + vendors.join("/") + ")" : "") + " behind " + gwlbs.length + " GWLB.");
      } else if (tgws.length) {
        parts.push("Central transit hub owning " + tgws.length + " Transit Gateway" + (tgws.length === 1 ? "" : "s") + " across " + vpcs.length + " VPC" + (vpcs.length === 1 ? "" : "s") + ".");
      } else {
        parts.push("Hub account with " + vpcs.length + " VPC" + (vpcs.length === 1 ? "" : "s") + ".");
      }
      if (igws.length || nats.length) parts.push("Provides internet egress (" + igws.length + " IGW, " + nats.length + " NAT).");
      if (ifEps.length >= 4) parts.push("Hosts " + ifEps.length + " shared interface endpoints.");
      if (gwlbes.length || tgwAtts.length) parts.push("Traffic routes via " + [gwlbes.length ? gwlbes.length + " GWLB endpoint" + (gwlbes.length === 1 ? "" : "s") : "", tgwAtts.length ? tgwAtts.length + " TGW attachment" + (tgwAtts.length === 1 ? "" : "s") : ""].filter(Boolean).join(" and ") + ".");
    } else {
      const pubAlb = albs.some((l) => l.scheme === "internet-facing");
      if (pubAlb) parts.push("Spoke workload account with internet-facing ALB" + (albs.length > 1 ? "s (" + albs.length + ")" : "") + ".");
      else if (ifEps.length >= 4 && !insts.length) parts.push("Shared services account (likely) hosting " + ifEps.length + " interface VPC endpoints.");
      else if (nvas.length) parts.push("Spoke account with " + nvas.length + " firewall appliance" + (nvas.length === 1 ? "" : "s") + " and " + Math.max(0, insts.length - nvas.length) + " workload EC2" + (insts.length - nvas.length === 1 ? "" : "s") + ".");
      else parts.push("Spoke account with " + vpcs.length + " VPC" + (vpcs.length === 1 ? "" : "s") + (insts.length ? " and " + insts.length + " EC2 instance" + (insts.length === 1 ? "" : "s") : "") + ".");
      if (gwlbes.length) parts.push("Uses " + gwlbes.length + " GWLB endpoint" + (gwlbes.length === 1 ? "" : "s") + " (likely sending traffic to hub inspection).");
      if (tgwAtts.length) parts.push("Connected to Transit Gateway via " + tgwAtts.length + " attachment" + (tgwAtts.length === 1 ? "" : "s") + ".");
      if (nlbs.length) parts.push(nlbs.length + " NLB" + (nlbs.length === 1 ? "" : "s") + " deployed.");
    }
    return parts.join(" ");
  }

  function wrapLines(text, maxChars) {
    const out = [];
    for (const para of String(text || "").split(/\r?\n/)) {
      const words = para.split(/\s+/).filter(Boolean);
      let cur = "";
      for (const w of words) {
        if (!cur) cur = w;
        else if (cur.length + 1 + w.length <= maxChars) cur += " " + w;
        else { out.push(cur); cur = w; }
      }
      if (cur) out.push(cur);
    }
    return out.length ? out : [""];
  }

  function rectIntersects(a, b, pad) {
    const p = pad || 0;
    return a.x < b.x + b.w + p && a.x + a.w + p > b.x && a.y < b.y + b.h + p && a.y + a.h + p > b.y;
  }

  function estimateLabelBox(label, pt) {
    const w = Math.max(44, String(label || "").length * 6.8 + 16);
    const h = 20;
    return { x: Math.round(pt.x - w / 2), y: Math.round(pt.y - h / 2), w: Math.round(w), h };
  }

  // Nudge edge label positions so no label overlaps any visible shape or another edge label.
  function deoverlapLabels(edges, abs) {
    const obstacles = [];
    for (const r of abs.values()) {
      const k = r.node && r.node.kind;
      if (["vpc", "tgw", "peertgw", "dxgw", "tgwatt", "igwbadge", "external", "acctile", "resource", "peer", "note", "stickynote"].includes(k)) {
        obstacles.push({ x: r.x, y: r.y, w: r.w, h: r.h });
      }
      if (k === "account" || k === "attached-group") {
        obstacles.push({ x: r.x, y: r.y, w: r.w, h: 48 });
      } else if (k === "region") {
        obstacles.push({ x: r.x, y: r.y, w: r.w, h: 28 });
      }
    }
    const placed = [];
    for (const e of edges) {
      if (!e.showLabel || !e.label || !e.labelAt) continue;
      if (e.fixedLabel) { placed.push(estimateLabelBox(e.label, e.labelAt)); continue; }
      let pt = { x: Math.round(e.labelAt.x), y: Math.round(e.labelAt.y) };
      const offsets = [
        [0, 0], [0, -18], [0, 18], [0, -36], [0, 36],
        [28, 0], [-28, 0], [28, -18], [-28, -18], [56, 0], [-56, 0],
      ];
      for (const [dx, dy] of offsets) {
        const cand = { x: pt.x + dx, y: pt.y + dy };
        const box = estimateLabelBox(e.label, cand);
        const hitsObs = obstacles.some((o) => rectIntersects(box, o, 2));
        const hitsLbl = placed.some((o) => rectIntersects(box, o, 3));
        if (!hitsObs && !hitsLbl) { pt = cand; break; }
      }
      e.labelAt = pt;
      placed.push(estimateLabelBox(e.label, pt));
    }
  }

  function computeHighLevel(model, rawOpts) {
    const o = rawOpts || {};
    const opts = {
      collapsedAccounts: o.collapsedAccounts || new Set(),
      filterAccount: o.filterAccount || "",
      filterRegion: o.filterRegion || "",
      filterRole: o.filterRole || "",
      filter: String(o.filter || "").trim().toLowerCase(),
      // null/undefined = automatic (collapse when more than 8 referenced accounts); true/false = user choice.
      attachedCollapsed: (o.attachedCollapsed === undefined || o.attachedCollapsed === null) ? null : Boolean(o.attachedCollapsed),
      showNotes: o.showNotes !== false,
    };

    const all = Array.from(model.accounts.values());
    const loadedIds = new Set(all.filter((a) => a.loaded).map((a) => a.accountId));
    let loaded = all.filter((a) => a.loaded).sort((a, b) => byId(a.accountId, b.accountId));
    if (opts.filterAccount) loaded = loaded.filter((a) => a.accountId === opts.filterAccount);
    let referenced = all.filter((a) => !a.loaded).sort((a, b) => byId(a.accountId, b.accountId));

    // ---- Deduplicated Transit Gateways assigned to their owner ----
    const tgwById = new Map();
    for (const a of all) for (const t of a.tgws || []) {
      const owner = t.ownerId || t.accountId;
      const prev = tgwById.get(t.id);
      if (!prev || a.accountId === owner) tgwById.set(t.id, Object.assign({}, t, { ownerId: owner }));
    }
    const attachments = Array.from(model.tgwAttachments.values());

    let hubIds = new Set(loaded.filter((a) => Array.from(tgwById.values()).some((t) => t.ownerId === a.accountId)).map((a) => a.accountId));
    if (!hubIds.size && loaded.length) {
      const score = (a) => attachments.filter((at) => at.resourceOwnerId === a.accountId).length * 10 + a.vpcs.length;
      hubIds = new Set([loaded.slice().sort((x, y) => score(y) - score(x) || byId(x.accountId, y.accountId))[0].accountId]);
    }
    if (opts.filterRole === "hub") { loaded = loaded.filter((a) => hubIds.has(a.accountId)); referenced = []; }
    else if (opts.filterRole === "spoke") { loaded = loaded.filter((a) => !hubIds.has(a.accountId)); referenced = []; }
    else if (opts.filterRole === "referenced") { loaded = []; }

    const hubs = loaded.filter((a) => hubIds.has(a.accountId));
    const spokes = loaded.filter((a) => !hubIds.has(a.accountId));

    // Order loaded accounts side-by-side with the primary Hub centered in Row 0!
    // e.g. [Spoke1, Hub, Spoke2, Spoke3] or [Hub, Spoke1]
    const orderedLoaded = [];
    if (hubs.length && spokes.length >= 2) {
      orderedLoaded.push(spokes[0], ...hubs, ...spokes.slice(1));
    } else {
      orderedLoaded.push(...hubs, ...spokes);
    }

    const nodes = [];
    const abs = new Map();
    function index(node, ax, ay) {
      abs.set(node.id, { x: ax, y: ay, w: node.w, h: node.h, node });
      for (const ch of node.children || []) index(ch, ax + ch.x, ay + ch.y);
    }
    const edges = [];
    const pushEdge = (kind, points, label, raw, extra) => {
      const clean = [];
      for (const p of points) {
        const q = { x: Math.round(p.x), y: Math.round(p.y) };
        const last = clean[clean.length - 1];
        if (!last || Math.abs(last.x - q.x) > 0.5 || Math.abs(last.y - q.y) > 0.5) clean.push(q);
      }
      const pts = [];
      for (let i = 0; i < clean.length; i++) {
        if (i > 0 && i < clean.length - 1) {
          const a = clean[i - 1], b = clean[i], c = clean[i + 1];
          if ((a.x === b.x && b.x === c.x) || (a.y === b.y && b.y === c.y)) continue;
        }
        pts.push(clean[i]);
      }
      if (pts.length < 2) return null;
      const edge = Object.assign({
        kind, points: pts,
        x1: pts[0].x, y1: pts[0].y, x2: pts[pts.length - 1].x, y2: pts[pts.length - 1].y,
        label: label || "", showLabel: Boolean(label), raw,
      }, extra || {});
      edges.push(edge);
      return edge;
    };

    const vpns = Array.from((model.vpns || new Map()).values());
    const cgws = Array.from((model.cgws || new Map()).values());
    const dxgws = all.flatMap((a) => a.dxgws || []);
    const hasOnprem = vpns.length > 0 || dxgws.length > 0 || cgws.length > 0;
    const tgws = Array.from(tgwById.values()).filter((t) => (!opts.filterRegion || t.region === opts.filterRegion) && (!opts.filterAccount || t.ownerId === opts.filterAccount)).sort((a, b) => byId(a.id, b.id));

    const PAD = 32;
    let VPC_W = 286; const VPC_GAP = 22;
    let VPC_H = 78;
    let ACCT_INNER_W = VPC_W + 32;
    let ACCT_W = ACCT_INNER_W + 28; // 346px minimum
    const ACCT_GAP_X = 44;
    let TGW_W = 152; const TGW_H = 102;
    const DXGW_W = 148, DXGW_H = 92;
    const ATT = 24;
    const IGW_SZ = 24;
    const ONPREM_W = 210, ONPREM_H = 78;
    const LEFT_CHANNEL_W = 156;

    function regionsOf(acct) {
      const regs = new Set();
      for (const v of acct.vpcs) regs.add(v.region);
      let list = Array.from(regs).filter(Boolean).sort(byId);
      if (opts.filterRegion) list = list.filter((r) => r === opts.filterRegion);
      if (!list.length) list = [opts.filterRegion || Array.from(acct.regions || [])[0] || ""];
      return list;
    }

    function vpcBadges(v) {
      const b = [];
      const nvas = (v.instances || []).filter((i) => model.nvas && model.nvas.has(i.id)).length;
      const ec2s = (v.instances || []).length;
      if (nvas) b.push(nvas + " FW");
      if (ec2s - nvas > 0) b.push((ec2s - nvas) + " EC2");
      const lbs = v.gwlbs || [];
      const gwlbs = lbs.filter((l) => l.type === "gateway").length;
      const albs = lbs.filter((l) => l.type === "application").length;
      const nlbs = lbs.filter((l) => l.type === "network").length;
      if (gwlbs) b.push(gwlbs + " GWLB");
      if (albs) b.push(albs + " ALB");
      if (nlbs) b.push(nlbs + " NLB");
      const gwlbes = (v.vpces || []).filter((e) => e.type === "GatewayLoadBalancer").length;
      const ifEps = (v.vpces || []).filter((e) => e.type === "Interface").length;
      if (gwlbes) b.push(gwlbes + " GWLBe");
      if (ifEps) b.push(ifEps + " VPCE");
      if ((v.nats || []).length) b.push(v.nats.length + " NAT");
      if ((v.firewalls || []).length) b.push(v.firewalls.length + " NFW");
      return b;
    }

    function splitSummary(badges, availPx) {
      const full = badges.join(" · ");
      if (!full) return [];
      if (full.length * SUM_CH <= availPx) return [full];
      const lines = [];
      let cur = "";
      for (const b of badges) {
        const cand = cur ? cur + " · " + b : b;
        if (cur && cand.length * SUM_CH > availPx) { lines.push(cur); cur = b; }
        else cur = cand;
      }
      if (cur) lines.push(cur);
      return lines;
    }

    function buildAccountCard(acct) {
      const isHub = hubIds.has(acct.accountId);
      const part = acct.partition === "aws-us-gov" ? "GovCloud" : "Commercial";
      const base = {
        kind: "account", id: "acct:" + acct.accountId, accountId: acct.accountId, loaded: true,
        collapsed: opts.collapsedAccounts.has(acct.accountId), partition: acct.partition,
        role: isHub ? "hub" : "spoke",
        title: root.MapperAccounts.label(acct), subtitle: part, data: acct, children: [],
        headerH: acctHeaderH, titleWrap,
        unnamed: !root.MapperAccounts.nameOf(acct),
        matched: !opts.filter || root.MapperAccounts.searchText(acct).includes(opts.filter),
      };
      if (base.collapsed) return Object.assign(base, { w: ACCT_W, h: 68 });
      let y = acctHeaderH;
      for (const reg of regionsOf(acct)) {
        const rn = { kind: "region", id: "acct:" + acct.accountId + ":region:" + reg, x: 14, y, w: ACCT_INNER_W, h: 0, title: "Region: " + (reg || "unknown"), children: [] };
        let vy = 40;
        const vpcs = acct.vpcs.filter((v) => v.region === reg).sort((a, b) => byId(a.name, b.name) || byId(a.id, b.id));
        for (const v of vpcs) {
          const hasIgw = Boolean(v.igws && v.igws.length);
          const badges = vpcBadges(v);
          rn.children.push({
            kind: "vpc", id: v.id, x: 16, y: vy, w: VPC_W, h: VPC_H, collapsed: true,
            title: v.name,
            subtitle: v.cidr + " · " + v.subnets.length + " subnet" + (v.subnets.length === 1 ? "" : "s"),
            summaryLine: badges.join(" · "),
            summaryLines: splitSummary(badges, VPC_W - 34 - 12 - ((v.igws && v.igws.length) ? 30 : 0)),
            hasIgw, igw: hasIgw ? v.igws[0] : null,
            data: v, children: [], accountId: v.accountId,
          });
          vy += VPC_H + VPC_GAP;
        }
        rn.h = (vpcs.length ? vy - VPC_GAP : 40) + 18;
        base.children.push(rn);
        y += rn.h + 14;
      }
      return Object.assign(base, { w: ACCT_W, h: y + 6 });
    }

    // Pre-check peering edges so we reserve a clean Top Peering Corridor above Row 0 accounts.
    const peeringEdges = model.edges.filter((e) => e.kind === "peering");
    const topPeeringBandH = peeringEdges.length ? 30 + peeringEdges.length * 20 : 0;
    const accountsTopY = PAD + topPeeringBandH;
    const leftX = PAD;
    const colsStartX = hasOnprem ? leftX + ONPREM_W + LEFT_CHANNEL_W : leftX;

    // Size account cards so titles ("Name (123456789012)") and VPC summary lines are never cut off.
    // Account titles may wrap onto a second line (the 12-digit ID always stays whole).
    const titleOf = (a) => root.MapperAccounts.label(a);
    const TITLE_CH = 7.6, SUM_CH = 6.4;
    let acctHeaderH = 56;
    let titleWrap = false;
    const loadedForSizing = orderedLoaded;
    let needTitleW = 0, needVpcW = 286, summaryWrap = false;
    for (const a of loadedForSizing) {
      const t = titleOf(a);
      needTitleW = Math.max(needTitleW, 42 + Math.ceil(t.length * TITLE_CH) + 40);
      for (const v of a.vpcs || []) {
        const sum = vpcBadges(v).join(" · ");
        const igwPad = (v.igws && v.igws.length) ? 30 : 0;
        needVpcW = Math.max(needVpcW, 34 + Math.ceil(sum.length * SUM_CH) + 12 + igwPad);
        const sub = (v.cidr || "") + " · " + v.subnets.length + " subnet" + (v.subnets.length === 1 ? "" : "s");
        needVpcW = Math.max(needVpcW, 34 + Math.ceil(sub.length * 6.6) + 12 + igwPad);
        needVpcW = Math.max(needVpcW, 34 + Math.ceil(String(v.name || "").length * 7.4) + 40);
      }
    }
    // Keep cards reasonable: if a title is very long, wrap it to two lines instead of widening forever.
    const MAX_ACCT_W = 470;
    if (needTitleW > MAX_ACCT_W) {
      titleWrap = true;
      acctHeaderH = 72;
      let longestName = 0;
      for (const a of loadedForSizing) {
        const t = titleOf(a);
        const nm = t.replace(/\s*\(\d{12}\)$/, "");
        longestName = Math.max(longestName, nm.length);
      }
      needTitleW = Math.max(42 + Math.ceil(longestName * TITLE_CH) + 40, 42 + Math.ceil(14 * TITLE_CH) + 40);
    }
    VPC_W = Math.min(Math.max(286, needVpcW), 440);
    for (const a of loadedForSizing) for (const v of a.vpcs || []) {
      const igwPad = (v.igws && v.igws.length) ? 30 : 0;
      if (splitSummary(vpcBadges(v), VPC_W - 34 - 12 - igwPad).length > 1) { VPC_H = 94; }
    }
    ACCT_INNER_W = VPC_W + 32;
    ACCT_W = Math.max(ACCT_INNER_W + 28, Math.min(needTitleW, MAX_ACCT_W));
    if (ACCT_W > ACCT_INNER_W + 28) { ACCT_INNER_W = ACCT_W - 28; VPC_W = ACCT_INNER_W - 32; }

    // Arrange loaded accounts side-by-side in rows (max 4 columns per row so 5..25+ accounts scale cleanly).
    const MAX_COLS = 4;
    const acctCards = orderedLoaded.map(buildAccountCard);
    const row0Cards = acctCards.slice(0, MAX_COLS);
    const extraCards = acctCards.slice(MAX_COLS);

    let cxPos = colsStartX;
    let row0Bottom = accountsTopY;
    let row0Right = colsStartX;
    for (const card of row0Cards) {
      card.x = cxPos;
      card.y = accountsTopY;
      nodes.push(card);
      index(card, card.x, card.y);
      row0Bottom = Math.max(row0Bottom, card.y + card.h);
      row0Right = Math.max(row0Right, card.x + card.w);
      cxPos += card.w + ACCT_GAP_X;
    }

    // Equalize Row 0 visual baseline for TGW bus: Transit Bus sits cleanly below the tallest Row 0 card.
    const tgwBusLanesH = Math.max(54, 24 + Math.max(row0Cards.length, 2) * 16);
    const transitBandY = (row0Cards.length ? row0Bottom : accountsTopY) + tgwBusLanesH + 20;

    // Place Transit Gateway(s) centered below the primary Hub account (or center of Row 0)!
    const primaryHubCard = row0Cards.find((c) => c.role === "hub") || row0Cards[0];
    const hubCenterX = primaryHubCard ? Math.round(primaryHubCard.x + primaryHubCard.w / 2) : (colsStartX + 200);
    let totalTgwW = tgws.length * TGW_W + Math.max(0, tgws.length - 1) * 44;
    let tgwStartX = Math.max(colsStartX + (dxgws.length ? DXGW_W + 76 : 10), Math.round(hubCenterX - totalTgwW / 2));

    let transitBandBottom = transitBandY;
    if (dxgws.length) {
      const dxX = Math.max(colsStartX, tgwStartX - DXGW_W - 76);
      dxgws.forEach((d, idx) => {
        const dy = transitBandY + idx * (DXGW_H + 16);
        const dn = { kind: "dxgw", id: d.id, x: dxX, y: dy, w: DXGW_W, h: DXGW_H, title: d.name, subtitle: "ASN " + (d.asn || ""), data: d, ownerId: d.ownerAccount };
        nodes.push(dn); index(dn, dn.x, dn.y);
        transitBandBottom = Math.max(transitBandBottom, dy + DXGW_H);
      });
    }
    for (const t of tgws) {
      const ot = "Owner: " + root.MapperAccounts.label(model.accounts.get(t.ownerId) || t.ownerId, model);
      // Owner labels wider than the node are drawn on two lines (see renderer), so only grow moderately.
      TGW_W = Math.max(TGW_W, Math.min(Math.ceil(ot.length * 5.6) + 16, 200), Math.ceil(String(t.name || "").length * 6.2) + 16);
    }
    totalTgwW = tgws.length * TGW_W + Math.max(0, tgws.length - 1) * 44;
    tgwStartX = Math.max(colsStartX + (dxgws.length ? DXGW_W + 76 : 10), Math.round(hubCenterX - totalTgwW / 2));
    let tgwExtraH = 0;
    for (const t of tgws) {
      const ot = "Owner: " + root.MapperAccounts.label(model.accounts.get(t.ownerId) || t.ownerId, model);
      const maxCh = Math.max(12, Math.floor((TGW_W - 4) / 6.3));
      if (ot.length > maxCh) tgwExtraH = Math.max(tgwExtraH, 13 * Math.min(3, Math.ceil(ot.length / maxCh) + 1));
    }
    tgws.forEach((t, idx) => {
      const tx = tgwStartX + idx * (TGW_W + 44);
      const ownerAcct = model.accounts.get(t.ownerId);
      const tn = {
        kind: "tgw", id: t.id, x: tx, y: transitBandY, w: TGW_W, h: TGW_H + tgwExtraH, iconStyle: true,
        title: t.name, subtitle: t.id,
        ownerText: "Owner: " + root.MapperAccounts.label(ownerAcct || t.ownerId, model),
        data: t, ownerId: t.ownerId,
      };
      nodes.push(tn); index(tn, tn.x, tn.y);
      transitBandBottom = Math.max(transitBandBottom, transitBandY + TGW_H + tgwExtraH);
    });
    if (!tgws.length && !dxgws.length) transitBandBottom = row0Bottom;

    // ---------- TGW peering: a peering connects TGW to TGW, so draw the peer gateway itself ----------
    const drawnTgwIds = new Set(tgws.map((t) => t.id));
    const peerInfos = []; // { localTgw, peerTgwId, ownerId, region, att }
    const directPeers = []; // { a, b, att }
    const peerSeen = new Set();
    for (const at of attachments.filter((a) => a.resourceType === "peering").sort((a, b) => byId(a.id, b.id))) {
      const req = { id: at.requesterTgwId || "", owner: at.requesterOwnerId || "", region: at.requesterRegion || "" };
      const acc = { id: at.accepterTgwId || "", owner: at.accepterOwnerId || "", region: at.accepterRegion || "" };
      let local = null, peer = null;
      if (req.id && drawnTgwIds.has(req.id)) { local = req; peer = acc.id ? acc : null; }
      else if (acc.id && drawnTgwIds.has(acc.id)) { local = acc; peer = req.id ? req : null; }
      else if (drawnTgwIds.has(at.tgwId)) {
        local = { id: at.tgwId, owner: at.tgwOwnerId, region: at.region };
        peer = { id: at.resourceId || "", owner: at.resourceOwnerId || "", region: "" };
      }
      if (!local) continue;
      if (!peer || !peer.id) peer = { id: at.resourceId && at.resourceId !== local.id ? at.resourceId : "", owner: at.resourceOwnerId || "", region: "" };
      if (peer.id && peer.id !== local.id && drawnTgwIds.has(peer.id)) {
        const key = [local.id, peer.id].sort().join("|");
        if (!peerSeen.has(key)) { peerSeen.add(key); directPeers.push({ a: local.id, b: peer.id, att: at }); }
        continue;
      }
      const key = local.id + "|" + (peer.id || at.id);
      if (peerSeen.has(key)) continue;
      peerSeen.add(key);
      peerInfos.push({ localTgw: local.id, peerTgwId: peer.id || "", ownerId: peer.owner || at.resourceOwnerId || "", region: peer.region || "", localRegion: local.region || at.region || "", att: at });
    }
    let PEER_W = 236; const PEER_H = 104, PEER_GAP = 18;
    for (const pi of peerInfos) {
      const ownerAcct0 = pi.ownerId ? model.accounts.get(pi.ownerId) : null;
      const ot = "Owner: " + (pi.ownerId ? root.MapperAccounts.label(ownerAcct0 || pi.ownerId, model) : "unknown") + (pi.region ? " · " + pi.region : "");
      PEER_W = Math.max(PEER_W, Math.ceil(ot.length * 5.6) + 20, Math.ceil((pi.peerTgwId || "").length * 6.6) + 20);
    }
    const peerColumnW = peerInfos.length ? PEER_W + 120 : 0;
    const peerNodeIds = [];
    if (peerInfos.length) {
      const rightTgw = tgws.map((t) => t.id).filter((id) => abs.has(id)).map((id) => abs.get(id)).sort((a, b) => (b.x + b.w) - (a.x + a.w))[0];
      const px = Math.round(rightTgw.x + rightTgw.w + 210);
      const stackH = peerInfos.length * PEER_H + (peerInfos.length - 1) * PEER_GAP;
      let py = Math.round(rightTgw.y + rightTgw.h / 2 - stackH / 2);
      peerInfos.forEach((pi, idx) => {
        const ownerAcct = pi.ownerId ? model.accounts.get(pi.ownerId) : null;
        const pn = {
          kind: "peertgw", id: "peertgw:" + (pi.peerTgwId || pi.att.id), x: px, y: py, w: PEER_W, h: PEER_H,
          title: "Peer TGW", peerTgwId: pi.peerTgwId, localTgw: pi.localTgw,
          ownerText: "Owner: " + (pi.ownerId ? root.MapperAccounts.label(ownerAcct || pi.ownerId, model) : "unknown"),
          regionText: pi.region || "",
          data: Object.assign({}, pi.att, { peerTgwId: pi.peerTgwId, peerOwnerId: pi.ownerId, peerRegion: pi.region }),
        };
        nodes.push(pn); index(pn, pn.x, pn.y);
        peerNodeIds.push(pn.id);
        transitBandBottom = Math.max(transitBandBottom, py + PEER_H);
        py += PEER_H + PEER_GAP;
      });
    }

    // On-premises box on the far left, vertically aligned with the Transit Band!
    if (hasOnprem) {
      const bits = [];
      if (dxgws.length) bits.push(dxgws.length + " DX gateway" + (dxgws.length === 1 ? "" : "s"));
      if (vpns.length) bits.push(vpns.length + " VPN connection" + (vpns.length === 1 ? "" : "s"));
      const onpY = Math.max(accountsTopY, Math.round(transitBandY + ((transitBandBottom - transitBandY) - ONPREM_H) / 2));
      const onprem = {
        kind: "external", extKind: "onprem", id: "ext:onprem",
        x: leftX, y: onpY, w: ONPREM_W, h: ONPREM_H,
        title: "On-premises", subtitle: bits.join(" · ") || (cgws.length + " customer gateway(s)"),
        children: [], data: { vpns, cgws, dxgws },
      };
      nodes.push(onprem); index(onprem, onprem.x, onprem.y);
    }

    // Extra rows of loaded accounts (for 5..25+ accounts), placed cleanly BELOW the Transit Band!
    let contentBottom = transitBandBottom;
    if (extraCards.length) {
      let ey = transitBandBottom + 64;
      for (let i = 0; i < extraCards.length; i += MAX_COLS) {
        const chunk = extraCards.slice(i, i + MAX_COLS);
        let ex = colsStartX, rowH = 0;
        for (const card of chunk) {
          card.x = ex; card.y = ey;
          nodes.push(card); index(card, card.x, card.y);
          rowH = Math.max(rowH, card.h);
          row0Right = Math.max(row0Right, card.x + card.w);
          ex += card.w + ACCT_GAP_X;
        }
        ey += rowH + 56;
      }
      contentBottom = ey - 56;
    }

    // Yellow sticky-note talking-point callouts below each Row 0 account (and extra rows if present)
    if (opts.showNotes && row0Cards.length) {
      const noteY = contentBottom + 28;
      let maxNoteBottom = noteY;
      for (const card of row0Cards) {
        const saved = getSavedNote(card.accountId);
        const text = saved || generateAccountNote(model, card.data, card.role === "hub");
        const noteTitle = card.role === "hub" ? "Hub talking points" : "Account talking points";
        // Compact: size the note to its text (never wider than the account card, never narrower than the title).
        const maxChars = Math.max(24, Math.floor((card.w - 28) / 5.9));
        const lines = wrapLines(text, maxChars);
        const longest = Math.max(noteTitle.length * 1.05 + 9, ...lines.map((l) => l.length));
        const nw = Math.min(card.w, Math.max(190, Math.ceil(longest * 5.9) + 30));
        const nh = Math.max(52, 32 + lines.length * 16 + 10);
        const note = {
          kind: "stickynote", id: "stickynote:" + card.accountId, accountId: card.accountId,
          x: card.x, y: noteY, w: nw, h: nh,
          title: card.role === "hub" ? "Hub talking points" : "Account talking points",
          text, lines, custom: Boolean(saved), data: card.data,
        };
        nodes.push(note); index(note, note.x, note.y);
        maxNoteBottom = Math.max(maxNoteBottom, noteY + nh);
      }
      contentBottom = maxNoteBottom;
    }

    // Referenced accounts ("Attached accounts (N)") in their own column on the far right
    const refInfo = new Map();
    for (const a of referenced) refInfo.set(a.accountId, { acct: a, badges: new Set() });
    let group = null;
    if (referenced.length) {
      const refChannelW = 190;
      const peerRightEdge = peerNodeIds.length ? Math.max(...peerNodeIds.map((id) => abs.get(id).x + abs.get(id).w)) : 0;
      const gx = Math.max(row0Cards.length ? row0Right : colsStartX, peerRightEdge) + refChannelW;
      const collapsed = opts.attachedCollapsed === null ? referenced.length > 8 : opts.attachedCollapsed;
      // Loaded-accounts height: from the top of the account row to the bottom of the loaded content (notes included).
      const loadedH = Math.max(120, contentBottom - accountsTopY);
      const gap = 8;
      const headH = 46;
      let cols = referenced.length > 12 ? 4 : referenced.length > 4 ? 3 : referenced.length > 2 ? 2 : 1;
      let tileW = 176, tileH = 42;
      const namedRef = referenced.some((a) => root.MapperAccounts.nameOf(a));
      if (namedRef) tileW = 230;
      const rowsFor = (c) => Math.ceil(referenced.length / c);
      const heightFor = (c, th) => headH + rowsFor(c) * (th + gap) - gap + 14;
      if (!collapsed) {
        while (cols < 6 && heightFor(cols, tileH) > loadedH) cols++;
        while (tileH > 34 && heightFor(cols, tileH) > loadedH) tileH -= 2;
      }
      const rows = rowsFor(cols);
      group = {
        kind: "attached-group", id: "attached-group", x: gx, y: accountsTopY, collapsed,
        w: collapsed ? 300 : cols * tileW + (cols - 1) * gap + 24,
        h: collapsed ? 76 : heightFor(cols, tileH),
        title: "Attached accounts (" + referenced.length + ")", subtitle: collapsed ? "Referenced, not loaded · expand to list" : "Referenced, not loaded", children: [],
        data: { accounts: referenced.map((a) => a.accountId), labels: referenced.map((a) => root.MapperAccounts.label(a)) },
      };
      if (collapsed && group.h < loadedH) {
        // Vertically centre the summary node against the loaded accounts so the right side is not top-heavy.
        const anchorBottom = Math.max(row0Bottom, transitBandBottom);
        group.y = Math.max(accountsTopY, Math.round(accountsTopY + (anchorBottom - accountsTopY - group.h) / 2));
      }
      if (!collapsed) referenced.forEach((a, i) => {
        // Title is ALWAYS friendly name + (ID) if known, else 12-digit account ID — NEVER literal "referenced".
        group.children.push({
          kind: "acctile", id: "acct:" + a.accountId, accountId: a.accountId, compact: true,
          x: 12 + (i % cols) * (tileW + gap), y: headH + Math.floor(i / cols) * (tileH + gap),
          w: tileW, h: tileH,
          title: root.MapperAccounts.label(a), subtitle: "Referenced, not loaded",
          badges: [], data: a,
          matched: !opts.filter || root.MapperAccounts.searchText(a).includes(opts.filter),
        });
      });
      nodes.push(group); index(group, group.x, group.y);
    }

    // ---------- Overlays: Per-VPC IGW badges on top-right edge ----------
    const R = (id) => abs.get(id);
    const cx = (r) => r.x + r.w / 2, cy = (r) => r.y + r.h / 2;
    const overlays = [];
    function addOverlay(n) {
      overlays.push(n);
      abs.set(n.id, { x: n.x, y: n.y, w: n.w, h: n.h, node: n });
      return n;
    }

    for (const r of Array.from(abs.values())) {
      if (r.node && r.node.kind === "vpc" && r.node.hasIgw) {
        addOverlay({
          kind: "igwbadge", id: "igwbadge:" + r.node.id,
          x: r.x + r.w - IGW_SZ - 8, y: r.y - Math.round(IGW_SZ / 2),
          w: IGW_SZ, h: IGW_SZ,
          title: "IGW: " + ((r.node.igw && r.node.igw.name) || "Internet Gateway"),
          data: r.node.igw || { vpcId: r.node.id, accountId: r.node.accountId },
        });
      }
    }

    // ---------- TGW attachments: aggregate per (loaded account -> TGW) so lines drop cleanly from account bottom! ----------
    const tgwNodeFor = (tgwId) => (abs.has(tgwId) ? tgwId : null);
    const acctAttsByPair = new Map(); // "acctId|tgwId" -> [attachments]
    const refAttByTgw = new Map(); // tgwId -> Set(accountId)
    const refPeerByTgw = new Map(); // tgwId -> Set(accountId)

    for (const at of attachments.slice().sort((a, b) => byId(a.id, b.id))) {
      const tgwId = tgwNodeFor(at.tgwId);
      const type = at.resourceType || "vpc";
      if (type === "vpn" || type === "direct-connect-gateway" || type === "peering") continue;
      if (refInfo.has(at.resourceOwnerId) && (!at.resourceId || !abs.has(at.resourceId))) {
        refInfo.get(at.resourceOwnerId).badges.add(type === "connect" ? "TGW Connect" : "TGW attachment");
        if (tgwId) {
          if (!refAttByTgw.has(tgwId)) refAttByTgw.set(tgwId, new Set());
          refAttByTgw.get(tgwId).add(at.resourceOwnerId);
        }
        continue;
      }
      if (!tgwId) continue;
      const targetAcct = model.vpcs.has(at.resourceId) ? model.vpcs.get(at.resourceId).accountId : at.resourceOwnerId;
      if (!abs.has("acct:" + targetAcct)) continue;
      const key = targetAcct + "|" + tgwId;
      if (!acctAttsByPair.has(key)) acctAttsByPair.set(key, []);
      acctAttsByPair.get(key).push(at);
    }

    // Draw clean orthogonal lines from each attached loaded account's bottom edge -> Transit Bus -> TGW top edge!
    const pairs = Array.from(acctAttsByPair.entries()).sort((a, b) => {
      const ra = R("acct:" + a[0].split("|")[0]), rb = R("acct:" + b[0].split("|")[0]);
      return (ra ? ra.x : 0) - (rb ? rb.x : 0);
    });
    const peerRects = peerNodeIds.map((id) => R(id));
    const hitsPeer = (pts) => {
      for (let i = 0; i < pts.length - 1; i++) {
        const p1 = pts[i], p2 = pts[i + 1];
        for (const b of peerRects) {
          if (Math.abs(p1.y - p2.y) < 0.5) {
            if (p1.y > b.y - 2 && p1.y < b.y + b.h + 2 && Math.max(p1.x, p2.x) > b.x - 2 && Math.min(p1.x, p2.x) < b.x + b.w + 2) return true;
          } else if (Math.abs(p1.x - p2.x) < 0.5) {
            if (p1.x > b.x - 2 && p1.x < b.x + b.w + 2 && Math.max(p1.y, p2.y) > b.y - 2 && Math.min(p1.y, p2.y) < b.y + b.h + 2) return true;
          }
        }
      }
      return false;
    };
    const tgwTopSlots = new Map();
    let busLaneIdx = 0;
    // Lines that would run through a peer TGW get the leftmost slots on the TGW top edge.
    const pairInfo = pairs.map(([key, list]) => {
      const [acctId, tgwId] = key.split("|");
      const A = R("acct:" + acctId), T = R(tgwId);
      const risky = Boolean(A && T && peerRects.length && A.x > T.x);
      return { key, list, acctId, tgwId, risky };
    });
    pairInfo.sort((a, b) => (a.risky === b.risky ? 0 : a.risky ? -1 : 1));
    for (const { key, list, acctId, tgwId, risky } of pairInfo) {
      const A = R("acct:" + acctId);
      const T = R(tgwId);
      if (!A || !T) continue;
      const isRow0 = A.y === accountsTopY;
      const slot = tgwTopSlots.get(tgwId) || 0;
      tgwTopSlots.set(tgwId, slot + 1);
      const n = pairs.length;
      const spread = Math.min(T.w - 36, Math.max(24, (n - 1) * 22));
      let tx = Math.round(cx(T) - spread / 2 + (n > 1 ? (slot * spread) / Math.max(1, n - 1) : spread / 2));
      if (risky && peerRects.length) tx = Math.round(T.x + 22 + slot * 16);
      const ax = Math.round(cx(A));
      const lbl = list.length > 1 ? "TGW attachments (" + list.length + ")" : "TGW attachment";
      if (isRow0) {
        addOverlay({ kind: "tgwatt", id: "att:" + list[0].id, x: ax - Math.round(ATT / 2), y: A.y + A.h - Math.round(ATT / 2), w: ATT, h: ATT, attType: list[0].resourceType || "vpc", title: "", data: list[0] });
        const busY = row0Bottom + 26 + busLaneIdx * 16;
        busLaneIdx++;
        let pts = Math.abs(ax - tx) <= 6
          ? [{ x: ax, y: A.y + A.h + Math.round(ATT / 2) }, { x: ax, y: T.y }]
          : [{ x: ax, y: A.y + A.h + Math.round(ATT / 2) }, { x: ax, y: busY }, { x: tx, y: busY }, { x: tx, y: T.y }];
        let labelAt = Math.abs(ax - tx) <= 6
          ? { x: ax + 72, y: Math.round(A.y + A.h + 24) }
          : { x: Math.round((ax + tx) / 2), y: busY - 12 };
        if (risky && hitsPeer(pts)) {
          // Drop on the account's outer side, run below the peer TGW stack, and rise into the TGW bottom.
          const outerX = Math.round(A.x + A.w + 22);
          const belowY = Math.round(Math.max(transitBandBottom, ...peerRects.map((b) => b.y + b.h)) + 16);
          const bx = Math.round(cx(T) + 34);
          pts = [
            { x: ax, y: A.y + A.h + Math.round(ATT / 2) }, { x: ax, y: A.y + A.h + 26 }, { x: outerX, y: A.y + A.h + 26 },
            { x: outerX, y: belowY }, { x: bx, y: belowY }, { x: bx, y: T.y + T.h },
          ];
          labelAt = { x: Math.round((outerX + bx) / 2), y: belowY - 12 };
        }
        const edge = pushEdge("tgw", pts, lbl, list[0], { from: "acct:" + acctId, to: tgwId, tip: lbl + ": " + list.map((x) => x.name || x.id).join(", ") });
        if (edge) edge.labelAt = labelAt;
      } else {
        addOverlay({ kind: "tgwatt", id: "att:" + list[0].id, x: ax - Math.round(ATT / 2), y: A.y - Math.round(ATT / 2), w: ATT, h: ATT, attType: list[0].resourceType || "vpc", title: "", data: list[0] });
        const busY = transitBandBottom + 24 + (busLaneIdx % 4) * 14;
        busLaneIdx++;
        const edge = pushEdge("tgw", [
          { x: ax, y: A.y - Math.round(ATT / 2) },
          { x: ax, y: busY },
          { x: tx, y: busY },
          { x: tx, y: T.y + T.h },
        ], lbl, list[0], { from: "acct:" + acctId, to: tgwId, tip: lbl });
        if (edge) edge.labelAt = { x: Math.round((ax + tx) / 2), y: busY - 12 };
      }
    }

    // ---------- TGW peering lines (dashed) to the peer TGW node(s) ----------
    for (const dp of directPeers) {
      const A = R(dp.a), B = R(dp.b);
      if (!A || !B) continue;
      const Left = A.x < B.x ? A : B, Right = A.x < B.x ? B : A;
      const yMid = Math.round(cy(Left));
      const edge = pushEdge("tgwpeer", [{ x: Left.x + Left.w, y: yMid }, { x: Right.x, y: yMid }], "TGW peering", dp.att, { from: dp.a, to: dp.b });
      if (edge) edge.labelAt = { x: Math.round((Left.x + Left.w + Right.x) / 2), y: yMid - 14 };
    }
    peerInfos.forEach((pi, idx) => {
      const T = R(pi.localTgw);
      const pid = "peertgw:" + (pi.peerTgwId || pi.att.id);
      const P = R(pid);
      if (!T || !P) return;
      const rightmost = !tgws.some((o) => o.id !== pi.localTgw && abs.has(o.id) && R(o.id).x > T.x);
      let pts;
      if (rightmost) {
        const ty = Math.round(cy(T) + (peerInfos.length > 1 ? 0 : 0));
        pts = Math.abs(ty - cy(P)) < 2
          ? [{ x: T.x + T.w, y: ty }, { x: P.x, y: ty }]
          : [{ x: T.x + T.w, y: ty }, { x: Math.round((T.x + T.w + P.x) / 2), y: ty }, { x: Math.round((T.x + T.w + P.x) / 2), y: Math.round(cy(P)) }, { x: P.x, y: Math.round(cy(P)) }];
      } else {
        const belowY = transitBandBottom + 14 + idx * 12;
        pts = [{ x: Math.round(cx(T)), y: T.y + T.h }, { x: Math.round(cx(T)), y: belowY }, { x: Math.round(cx(P)), y: belowY }, { x: Math.round(cx(P)), y: P.y + P.h }];
      }
      const edge = pushEdge("tgwpeer", pts, "TGW peering", pi.att, { from: pi.localTgw, to: pid, tip: "TGW peering " + pi.att.id + " to " + (pi.peerTgwId || "peer TGW") });
      if (edge) edge.labelAt = { x: Math.round(P.x - 50), y: Math.round(cy(P)) - 15 };
    });
    // Peering with referenced accounts still shows on the referenced tile badge.
    for (const pi of peerInfos) if (refInfo.has(pi.ownerId)) refInfo.get(pi.ownerId).badges.add("TGW peering");

    // ---------- Trunk from TGW -> Referenced accounts container ----------
    if (group) {
      const G = R(group.id);
      const peerRight = peerNodeIds.length ? Math.max(...peerNodeIds.map((id) => R(id).x + R(id).w)) : 0;
      const leftBound = Math.max(row0Cards.length ? row0Right : colsStartX, peerRight);
      const refChanX = Math.round((leftBound + G.x) / 2);
      let refIdx = 0;
      for (const [tgwId, acctSet] of Array.from(refAttByTgw.entries()).sort((a, b) => byId(a[0], b[0]))) {
        const T = R(tgwId);
        const count = acctSet.size;
        const lbl = "TGW attachment" + (count === 1 ? "" : "s") + " (" + count + ")";
        const entryY = Math.round(Math.min(G.y + G.h - 24, Math.max(G.y + 24, group.collapsed ? cy(G) : G.y + 62)));
        const turnX = refChanX - refIdx * 18;
        refIdx++;
        let trunkPts;
        if (peerNodeIds.length) {
          // Leave from the TGW bottom, pass below the peer TGW stack, then up the channel to the container.
          const belowY = Math.round(transitBandBottom + 16 + refIdx * 0);
          const sx = Math.round(cx(T) + 30);
          trunkPts = [{ x: sx, y: T.y + T.h }, { x: sx, y: belowY }, { x: turnX, y: belowY }, { x: turnX, y: entryY }, { x: G.x, y: entryY }];
        } else {
          const isRightmostTgw = !tgws.some((other) => other.id !== tgwId && abs.has(other.id) && R(other.id).x > T.x);
          trunkPts = isRightmostTgw
            ? [{ x: T.x + T.w, y: cy(T) }, { x: turnX, y: cy(T) }, { x: turnX, y: entryY }, { x: G.x, y: entryY }]
            : [{ x: cx(T), y: T.y + T.h }, { x: cx(T), y: transitBandBottom + 16 }, { x: turnX, y: transitBandBottom + 16 }, { x: turnX, y: entryY }, { x: G.x, y: entryY }];
        }
        const edge = pushEdge("tgw", trunkPts, lbl, null, { from: tgwId, to: group.id, bus: true, tip: lbl + " to referenced accounts" });
        if (edge) edge.labelAt = peerNodeIds.length
          ? { x: Math.round(G.x - 78), y: entryY - 16 }
          : { x: Math.round((T.x + T.w + turnX) / 2), y: cy(T) - 14 };
      }
    }

    // ---------- On-premises -> DXGW / TGW in the Left Channel (ZERO wrapping, ZERO crossings!) ----------
    if (hasOnprem && abs.has("ext:onprem")) {
      const O = R("ext:onprem");
      const tgwNodes = tgws.map((t) => t.id).filter((id) => abs.has(id));
      const dxNodes = dxgws.map((d) => d.id).filter((id) => abs.has(id));
      const midX = Math.round((O.x + O.w + colsStartX) / 2);

      if (dxgws.length) {
        const targetId = dxNodes[0] || tgwNodes[0];
        if (targetId) {
          const T = R(targetId);
          const oy = Math.round(cy(O) - (vpns.length ? 12 : 0));
          const ty = Math.round(cy(T) - 6);
          const edge = pushEdge("dx", [
            { x: O.x + O.w, y: oy },
            { x: midX - 10, y: oy },
            { x: midX - 10, y: ty },
            { x: T.x, y: ty },
          ], "Direct Connect", dxgws[0], { from: "ext:onprem", to: targetId });
          if (edge) edge.labelAt = { x: midX, y: Math.min(oy, ty) - 14 };
        }
      }
      if (vpns.length) {
        const targetId = tgwNodes[0] || (primaryHubCard && primaryHubCard.id);
        if (targetId) {
          const T = R(targetId);
          const oy = Math.round(cy(O) + (dxgws.length ? 14 : 0));
          const lbl = "IPsec tunnel" + (vpns.length > 1 ? " ×" + vpns.length : "");
          if (dxNodes.length && targetId !== dxNodes[0]) {
            const D = R(dxNodes[0]);
            const passY = Math.max(D.y + D.h + 14, T.y + T.h - 16);
            const edge = pushEdge("vpn", [
              { x: O.x + O.w, y: oy },
              { x: midX + 12, y: oy },
              { x: midX + 12, y: passY },
              { x: T.x - 22, y: passY },
              { x: T.x - 22, y: cy(T) + 12 },
              { x: T.x, y: cy(T) + 12 },
            ], lbl, vpns[0], { from: "ext:onprem", to: targetId });
            if (edge) edge.labelAt = { x: midX, y: passY + 14 };
          } else {
            const ty = Math.round(cy(T) + 8);
            const edge = pushEdge("vpn", [
              { x: O.x + O.w, y: oy },
              { x: midX + 10, y: oy },
              { x: midX + 10, y: ty },
              { x: T.x, y: ty },
            ], lbl, vpns[0], { from: "ext:onprem", to: targetId });
            if (edge) edge.labelAt = { x: midX, y: Math.max(oy, ty) + 15 };
          }
        }
      }
      // DXGW -> TGW short horizontal dashed line
      for (const d of dxNodes) {
        for (const t of tgwNodes) {
          const D = R(d), T = R(t);
          if (D.x + D.w < T.x) {
            pushEdge("dx", [{ x: D.x + D.w, y: cy(D) }, { x: T.x, y: cy(D) }], "", d, { from: d, to: t, noArrow: true });
          }
        }
      }
    }

    // ---------- VPC Peering routed cleanly in the Top Peering Corridor (NEVER through accounts!) ----------
    const drawnPeering = new Set();
    let peerLane = 0;
    for (const e of peeringEdges) {
      const resolveAcct = (id) => {
        const acct = id.startsWith("acct:") ? id.slice(5) : (model.vpcs.has(id) ? model.vpcs.get(id).accountId : null);
        if (acct && refInfo.has(acct) && group) {
          refInfo.get(acct).badges.add("VPC peering");
          return group.id;
        }
        if (acct && abs.has("acct:" + acct)) return "acct:" + acct;
        return null;
      };
      const a = resolveAcct(e.from), b = resolveAcct(e.to);
      if (!a || !b || a === b) continue;
      const pkey = [a, b].sort().join("|");
      if (drawnPeering.has(pkey)) continue;
      drawnPeering.add(pkey);

      const A = R(a), B = R(b);
      const laneY = PAD + 10 + peerLane * 20;
      const ax = Math.round(cx(A) + (peerLane % 3 - 1) * 18);
      const bx = Math.round(cx(B) + (peerLane % 3 - 1) * 18);
      peerLane++;
      const edge = pushEdge("peering", [
        { x: ax, y: A.y },
        { x: ax, y: laneY },
        { x: bx, y: laneY },
        { x: bx, y: B.y },
      ], "VPC peering", e.raw, { from: a, to: b });
      if (edge) edge.labelAt = { x: Math.round((ax + bx) / 2), y: laneY - 11 };
    }

    // Populate merged badges on referenced tiles
    if (group && !group.collapsed) {
      for (const t of group.children) {
        t.badges = Array.from((refInfo.get(t.accountId) || { badges: [] }).badges);
      }
    }

    for (const n of overlays) nodes.push(n);

    deoverlapLabels(edges, abs);

    let maxX = 0, maxY = 0;
    for (const n of nodes) { maxX = Math.max(maxX, n.x + n.w); maxY = Math.max(maxY, n.y + n.h); }
    for (const e of edges) {
      for (const p of e.points) { maxX = Math.max(maxX, p.x); maxY = Math.max(maxY, p.y); }
      if (e.showLabel && e.label && e.labelAt) {
        const lb = estimateLabelBox(e.label, e.labelAt);
        maxX = Math.max(maxX, lb.x + lb.w);
        maxY = Math.max(maxY, lb.y + lb.h);
      }
    }
    return { width: Math.max(960, maxX + PAD), height: Math.max(460, maxY + PAD), nodes, edges, topology: true, viewMode: "high-level" };
  }

  root.MapperNotes = { loadSavedNotes, saveNote, getSavedNote, clearSavedNote, generateAccountNote };
  root.MapperHighLevel = { computeHighLevel, deoverlapLabels };
})(window);
