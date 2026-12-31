// Static route-table & TGW route-table path tracer (longest-prefix match)
(function (root) {
  function ipToInt(ip) {
    const parts = String(ip || "").trim().split(".");
    if (parts.length !== 4) return null;
    let n = 0;
    for (const p of parts) {
      const v = Number(p);
      if (!Number.isInteger(v) || v < 0 || v > 255) return null;
      n = ((n << 8) | v) >>> 0;
    }
    return n;
  }

  function parseCidr(cidr) {
    const s = String(cidr || "").trim();
    const parts = s.split("/");
    const ip = ipToInt(parts[0]);
    if (ip === null) return null;
    const prefix = parts.length === 2 ? Number(parts[1]) : 32;
    if (!Number.isInteger(prefix) || prefix < 0 || prefix > 32) return null;
    const mask = prefix === 0 ? 0 : (0xffffffff << (32 - prefix)) >>> 0;
    return { ip: (ip & mask) >>> 0, mask, prefix, raw: s };
  }

  function cidrMatches(destIpInt, routeCidrStr) {
    const c = parseCidr(routeCidrStr);
    if (!c) return null;
    if (((destIpInt & c.mask) >>> 0) === c.ip) return c.prefix;
    return null;
  }

  function findBestRoute(routes, destIpInt) {
    let best = null;
    let bestPrefix = -1;
    for (const r of routes || []) {
      if (!r.DestinationCidrBlock) continue;
      const pfx = cidrMatches(destIpInt, r.DestinationCidrBlock);
      if (pfx !== null && pfx > bestPrefix) {
        bestPrefix = pfx;
        best = r;
      }
    }
    return best;
  }

  function pickVpcRouteTable(vpc, subnetId) {
    if (subnetId) {
      const exp = vpc.routeTables.find((rt) => rt.subnetIds.includes(subnetId));
      if (exp) return exp;
    }
    return vpc.routeTables.find((rt) => rt.isMain) || vpc.routeTables[0] || null;
  }

  function tracePath(model, sourceVpcId, sourceSubnetId, destCidrOrIp) {
    const hops = [];
    const notes = [
      "Static route trace only: Security Groups, Network ACLs, and stateful firewall policies (AWS Network Firewall / GWLB appliances) are not evaluated.",
    ];
    const srcVpc = model.vpcs.get(sourceVpcId);
    if (!srcVpc) return { ok: false, hops, notes, error: "Source VPC not found." };

    const destParsed = parseCidr(destCidrOrIp);
    if (!destParsed) return { ok: false, hops, notes, error: "Enter a valid IPv4 address or CIDR (e.g. 10.30.10.5 or 172.16.0.0/12)." };
    const destIp = destParsed.ip;

    const visited = new Set();
    let curVpc = srcVpc;
    let curSubId = sourceSubnetId || (srcVpc.subnets[0] && srcVpc.subnets[0].id) || null;

    hops.push({
      title: "Start: " + curVpc.name + " (" + curVpc.id + ")",
      detail: "Account " + curVpc.accountId + " · " + curVpc.region + (curSubId ? " · Subnet " + curSubId : "") + " -> Destination " + destCidrOrIp,
    });

    for (let step = 0; step < 12; step++) {
      const stateKey = "vpc:" + curVpc.id + ":" + (curSubId || "");
      if (visited.has(stateKey)) {
        hops.push({ title: "Routing loop detected", detail: "Stopped after revisiting " + curVpc.id });
        break;
      }
      visited.add(stateKey);

      const rt = pickVpcRouteTable(curVpc, curSubId);
      if (!rt) {
        hops.push({ title: "No route table found", detail: "VPC " + curVpc.id + " has no collected route table." });
        break;
      }

      const best = findBestRoute(rt.routes, destIp);
      if (!best) {
        hops.push({ title: "No matching route (drop)", detail: "Route table " + rt.id + " has no route matching " + destCidrOrIp });
        break;
      }

      if (best.State === "blackhole") {
        hops.push({ title: "Blackhole route", detail: "Route table " + rt.id + " matched " + best.DestinationCidrBlock + " with state=blackhole." });
        break;
      }

      if (best.GatewayId === "local") {
        hops.push({ title: "Delivered locally in " + curVpc.name, detail: "Matched " + best.DestinationCidrBlock + " -> local (" + rt.id + ")." });
        return { ok: true, hops, notes, reached: true };
      }

      if (best.GatewayId && best.GatewayId.startsWith("igw-")) {
        hops.push({ title: "Internet Gateway " + best.GatewayId, detail: "Route table " + rt.id + " matched " + best.DestinationCidrBlock + " -> egress to Internet via " + best.GatewayId + "." });
        return { ok: true, hops, notes, reached: true };
      }

      if (best.NatGatewayId) {
        const nat = model.nats.get(best.NatGatewayId);
        hops.push({ title: "NAT Gateway " + best.NatGatewayId, detail: "Route table " + rt.id + " matched " + best.DestinationCidrBlock + " -> NAT in subnet " + ((nat && nat.subnetId) || "unknown") + "." });
        if (nat && nat.subnetId && nat.subnetId !== curSubId) {
          curSubId = nat.subnetId;
          continue;
        }
        return { ok: true, hops, notes, reached: true };
      }

      if (best.VpcPeeringConnectionId) {
        const pcx = model.peerings.get(best.VpcPeeringConnectionId);
        hops.push({ title: "VPC Peering " + best.VpcPeeringConnectionId, detail: "Route table " + rt.id + " matched " + best.DestinationCidrBlock + " -> peering connection." });
        if (!pcx) {
          notes.push("Peering connection " + best.VpcPeeringConnectionId + " details were not collected.");
          break;
        }
        const peerVpcId = pcx.requester.VpcId === curVpc.id ? pcx.accepter.VpcId : pcx.requester.VpcId;
        const peerAcct = pcx.requester.VpcId === curVpc.id ? pcx.accepter.OwnerId : pcx.requester.OwnerId;
        if (model.vpcs.has(peerVpcId)) {
          curVpc = model.vpcs.get(peerVpcId);
          curSubId = null;
          hops.push({ title: "Entered peered VPC " + curVpc.name + " (" + curVpc.id + ")", detail: "Account " + curVpc.accountId + " (" + curVpc.cidr + ")." });
          continue;
        } else {
          hops.push({ title: "Reached unloaded peer VPC " + (peerVpcId || "unknown"), detail: "Account " + peerAcct + " is referenced but not loaded. Cannot verify return routes." });
          return { ok: true, hops, notes, reached: false };
        }
      }

      if (best.GatewayId && best.GatewayId.startsWith("vpce-")) {
        const ep = model.vpces.get(best.GatewayId);
        hops.push({
          title: "VPC Endpoint " + best.GatewayId + (ep ? " (" + ep.type + ")" : ""),
          detail: "Route table " + rt.id + " matched " + best.DestinationCidrBlock + " -> " + ((ep && ep.serviceName) || best.GatewayId) + ".",
        });
        if (ep && ep.type === "GatewayLoadBalancer") {
          const svc = model.vpceServices.get(ep.serviceName);
          if (svc) {
            let provVpcId = null;
            for (const arn of svc.gwlbArns || []) {
              if (model.gwlbs.has(arn)) { provVpcId = model.gwlbs.get(arn).vpcId; break; }
            }
            if (provVpcId && model.vpcs.has(provVpcId)) {
              const provVpc = model.vpcs.get(provVpcId);
              hops.push({
                title: "Inspected via GWLB in " + provVpc.name + " (" + provVpc.id + ")",
                detail: "Service " + svc.serviceName + " (Account " + svc.accountId + "). Traffic passes through inspection appliances and returns to source VPC/TGW.",
              });
              // Continue from inspection VPC's firewall subnet if we are inside it
              if (provVpc.id === curVpc.id) {
                const fwSub = provVpc.subnets.find((s) => s.id !== curSubId);
                if (fwSub) { curSubId = fwSub.id; continue; }
              }
            }
          }
          notes.push("GWLB inspection appliance policy is not evaluated; verify appliance routing and firewall rules.");
        }
        return { ok: true, hops, notes, reached: true };
      }

      if (best.NetworkInterfaceId || best.InstanceId) {
        const nva = (best.NetworkInterfaceId && model.eniToNva && model.eniToNva.get(best.NetworkInterfaceId)) || (best.InstanceId && model.nvas && model.nvas.get(best.InstanceId));
        if (nva) {
          const partners = (nva.haPartnerIds || []).map((pid) => {
            const p = model.nvas.get(pid);
            return p ? (p.instanceId + " (" + p.name + ", " + p.az + ")") : pid;
          });
          hops.push({
            title: "Inspected by " + nva.vendor + " (" + nva.confidence + "), " + nva.instanceId,
            detail: "Route table " + rt.id + " matched " + best.DestinationCidrBlock + " -> " + (best.NetworkInterfaceId || best.InstanceId) + " · Role: " + nva.haRole + (partners.length ? " · HA partner: " + partners.join(", ") : ""),
          });
          notes.push("Cannot inspect internal routing tables or security policies inside the virtual appliance (" + nva.instanceId + "); verify forwarding and firewall policy on the appliance itself.");
          return { ok: true, hops, notes, reached: true };
        }
        hops.push({
          title: "ENI / Instance next hop: " + (best.NetworkInterfaceId || best.InstanceId),
          detail: "Route table " + rt.id + " matched " + best.DestinationCidrBlock + " -> " + (best.NetworkInterfaceId || best.InstanceId) + ".",
        });
        notes.push("Cannot inspect internal routing inside the target EC2 instance/ENI.");
        return { ok: true, hops, notes, reached: true };
      }

      if (best.GatewayId && best.GatewayId.startsWith("vgw-")) {
        hops.push({ title: "Virtual Private Gateway " + best.GatewayId, detail: "Route table " + rt.id + " matched " + best.DestinationCidrBlock + " -> exits AWS toward on-prem VPN/Direct Connect." });
        return { ok: true, hops, notes, reached: true };
      }

      if (best.TransitGatewayId) {
        const tgwId = best.TransitGatewayId;
        const tgw = model.tgws.get(tgwId);
        hops.push({
          title: "Transit Gateway " + (tgw ? tgw.name + " (" + tgwId + ")" : tgwId),
          detail: "VPC route table " + rt.id + " matched " + best.DestinationCidrBlock + " -> " + tgwId + ".",
        });

        // Find this VPC's TGW attachment and its associated TGW route table
        let att = null;
        for (const a of model.tgwAttachments.values()) {
          if (a.tgwId === tgwId && a.resourceId === curVpc.id) { att = a; break; }
        }
        if (!att || !att.routeTableId) {
          notes.push("Could not find TGW route table association for VPC " + curVpc.id + " on " + tgwId + " (load the TGW owner account bundle to trace inside the TGW).");
          break;
        }
        const tgwRt = model.tgwRouteTables.get(att.routeTableId);
        if (!tgwRt) {
          notes.push("TGW route table " + att.routeTableId + " routes were not collected.");
          break;
        }
        const tgwBest = findBestRoute(tgwRt.routes, destIp);
        if (!tgwBest) {
          hops.push({ title: "No TGW route match (drop)", detail: "TGW route table " + tgwRt.id + " has no route matching " + destCidrOrIp + "." });
          break;
        }
        if (tgwBest.State === "blackhole") {
          hops.push({ title: "TGW Blackhole route", detail: "TGW route table " + tgwRt.id + " matched " + tgwBest.DestinationCidrBlock + " (blackhole)." });
          break;
        }
        const nextAtt = (tgwBest.TransitGatewayAttachments || [])[0];
        if (!nextAtt) {
          hops.push({ title: "TGW route has no target attachment", detail: "Matched " + tgwBest.DestinationCidrBlock + " in " + tgwRt.id });
          break;
        }
        hops.push({
          title: "TGW Route Table " + tgwRt.name + " (" + tgwRt.id + ")",
          detail: "Matched " + tgwBest.DestinationCidrBlock + " (" + tgwBest.Type + ") -> " + nextAtt.ResourceType + " " + nextAtt.ResourceId + " (" + nextAtt.TransitGatewayAttachmentId + ").",
        });

        if (nextAtt.ResourceType === "vpc") {
          if (model.vpcs.has(nextAtt.ResourceId)) {
            curVpc = model.vpcs.get(nextAtt.ResourceId);
            // If entering an inspection/egress VPC, pick a TGW-attachment subnet if named so
            const tgwSub = curVpc.subnets.find((s) => /tgw/i.test(s.name));
            curSubId = tgwSub ? tgwSub.id : null;
            continue;
          } else {
            const fullAtt = model.tgwAttachments.get(nextAtt.TransitGatewayAttachmentId);
            hops.push({
              title: "Reached unloaded VPC " + nextAtt.ResourceId,
              detail: "Owned by account " + ((fullAtt && fullAtt.resourceOwnerId) || "unknown") + " (referenced, not loaded).",
            });
            return { ok: true, hops, notes, reached: false };
          }
        } else if (nextAtt.ResourceType === "direct-connect-gateway") {
          hops.push({ title: "Direct Connect Gateway " + nextAtt.ResourceId, detail: "Exits AWS toward on-premises via Direct Connect." });
          return { ok: true, hops, notes, reached: true };
        } else if (nextAtt.ResourceType === "vpn") {
          hops.push({ title: "Site-to-Site VPN " + nextAtt.ResourceId, detail: "Exits AWS toward on-premises via IPsec VPN." });
          return { ok: true, hops, notes, reached: true };
        }
        break;
      }

      hops.push({ title: "Unhandled route target", detail: JSON.stringify(best) });
      break;
    }

    return { ok: true, hops, notes, reached: false };
  }

  root.MapperPaths = { parseCidr, tracePath };
})(window);
