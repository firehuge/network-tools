// Evidence-based Network Virtual Appliance (NVA) & HA pattern detector
// Never claims certainty from a Name tag alone: requires AMI/Marketplace product code + networking evidence, or strong networking evidence.
(function (root) {
  const VENDOR_PATTERNS = [
    { vendor: "Palo Alto VM-Series", re: /\b(pa-vm|vm-series|palo\s*alto|pan-os)\b/i },
    { vendor: "Fortinet FortiGate", re: /\b(fortigate|fortios|fgt-vm)\b/i },
    { vendor: "Check Point CloudGuard", re: /\b(cloudguard|check\s*point|gaia)\b/i },
    { vendor: "Cisco FTDv / ASAv / C8000v", re: /\b(ftdv|asav|catalyst\s*8000v|c8000v|csr1000v|cisco\s*firepower)\b/i },
    { vendor: "Juniper vSRX", re: /\b(vsrx|junos|juniper\s*srx)\b/i },
    { vendor: "Aviatrix Gateway", re: /\b(aviatrix)\b/i },
    { vendor: "Versa VOS", re: /\b(versa\s*flexvnf|versa\s*vos)\b/i },
    { vendor: "VyOS Router", re: /\b(vyos)\b/i },
    { vendor: "pfSense / Netgate", re: /\b(pfsense|netgate)\b/i },
    { vendor: "OPNsense", re: /\b(opnsense)\b/i },
    { vendor: "F5 BIG-IP", re: /\b(big-ip|bigip|f5\s*networks)\b/i },
  ];

  // Well-known AWS Marketplace product codes (publicly listed)
  const KNOWN_PRODUCT_CODES = {
    "6njl1pau431dv1qxipg63mvah": "Palo Alto VM-Series",
    "hd44w1chf26uv4p52cdynb2o": "Palo Alto VM-Series",
    "e9vpvyj3561375257234": "Fortinet FortiGate",
  };

  function detectVendorFromAmiOrProduct(inst, image) {
    for (const pc of inst.productCodes || []) {
      const id = pc.ProductCodeId || pc;
      if (KNOWN_PRODUCT_CODES[id]) return { vendor: KNOWN_PRODUCT_CODES[id], via: "Marketplace product code " + id };
    }
    if (image) {
      for (const pc of image.ProductCodes || []) {
        const id = pc.ProductCodeId || pc;
        if (KNOWN_PRODUCT_CODES[id]) return { vendor: KNOWN_PRODUCT_CODES[id], via: "AMI Marketplace product code " + id };
      }
      const hay = (image.Name || "") + " " + (image.Description || "");
      for (const vp of VENDOR_PATTERNS) {
        if (vp.re.test(hay)) return { vendor: vp.vendor, via: "AMI metadata (" + (image.Name || image.ImageId) + ")" };
      }
    }
    return null;
  }

  function analyzeNvas(model) {
    const nvas = new Map(); // instanceId -> nvaRecord
    const eniToNva = new Map(); // eniId -> nvaRecord
    const haPatterns = [];

    // Build sets of route-targeted instance IDs / ENI IDs and GWLB target IDs/IPs
    const routeTargetEnis = new Map(); // eniId -> [routeInfo]
    const routeTargetInsts = new Map(); // instId -> [routeInfo]
    for (const rt of model.routeTables.values()) {
      for (const r of rt.routes || []) {
        if (r.State === "blackhole") continue;
        if (r.NetworkInterfaceId) {
          if (!routeTargetEnis.has(r.NetworkInterfaceId)) routeTargetEnis.set(r.NetworkInterfaceId, []);
          routeTargetEnis.get(r.NetworkInterfaceId).push({ rtId: rt.id, vpcId: rt.vpcId, dest: r.DestinationCidrBlock });
        }
        if (r.InstanceId) {
          if (!routeTargetInsts.has(r.InstanceId)) routeTargetInsts.set(r.InstanceId, []);
          routeTargetInsts.get(r.InstanceId).push({ rtId: rt.id, vpcId: rt.vpcId, dest: r.DestinationCidrBlock });
        }
      }
    }

    // Build GWLB target map (by private IP or instance ID)
    const gwlbTargetMap = new Map(); // ipOrInstId -> [{ gwlbArn, gwlbName, tgArn, state }]
    for (const tg of model.targetGroups.values()) {
      const isGwlb = tg.protocol === "GENEVE" || (tg.lbArns || []).some((a) => model.gwlbs.has(a) && model.gwlbs.get(a).type === "gateway");
      if (!isGwlb) continue;
      const healthList = model.targetHealth.get(tg.arn) || [];
      for (const th of healthList) {
        const tid = th.Target && th.Target.Id;
        if (!tid) continue;
        if (!gwlbTargetMap.has(tid)) gwlbTargetMap.set(tid, []);
        gwlbTargetMap.get(tid).push({ tgArn: tg.arn, tgName: tg.name, lbArns: tg.lbArns || [], health: (th.TargetHealth && th.TargetHealth.State) || "unknown" });
      }
    }

    for (const inst of model.instances.values()) {
      const img = inst.imageId ? model.images.get(inst.imageId) : null;
      const vendorHit = detectVendorFromAmiOrProduct(inst, img);
      const evidence = [];
      let netSignals = 0;

      if (vendorHit) evidence.push("Vendor match: " + vendorHit.vendor + " via " + vendorHit.via);

      const srcDstOff = inst.sourceDestCheck === false || (inst.enis || []).some((e) => e.SourceDestCheck === false);
      if (srcDstOff) {
        evidence.push("Source/Destination check disabled (forwarding enabled)");
        netSignals++;
      }

      const distinctSubnets = new Set((inst.enis || []).map((e) => e.SubnetId).filter(Boolean));
      if (distinctSubnets.size >= 2) {
        evidence.push("Multi-homed across " + distinctSubnets.size + " subnets (" + (inst.enis || []).length + " ENIs)");
        netSignals++;
      }

      const targetedRoutes = [];
      if (routeTargetInsts.has(inst.id)) targetedRoutes.push(...routeTargetInsts.get(inst.id));
      for (const eni of inst.enis || []) {
        if (routeTargetEnis.has(eni.NetworkInterfaceId)) targetedRoutes.push(...routeTargetEnis.get(eni.NetworkInterfaceId));
      }
      if (targetedRoutes.length > 0) {
        evidence.push("Route table next-hop target (" + targetedRoutes.map((x) => x.dest + " in " + x.rtId).join(", ") + ")");
        netSignals += 2;
      }

      const gwlbHits = [];
      if (gwlbTargetMap.has(inst.id)) gwlbHits.push(...gwlbTargetMap.get(inst.id));
      if (inst.privateIp && gwlbTargetMap.has(inst.privateIp)) gwlbHits.push(...gwlbTargetMap.get(inst.privateIp));
      for (const eni of inst.enis || []) {
        if (eni.PrivateIpAddress && gwlbTargetMap.has(eni.PrivateIpAddress)) gwlbHits.push(...gwlbTargetMap.get(eni.PrivateIpAddress));
      }
      if (gwlbHits.length > 0) {
        evidence.push("Registered GWLB target (" + gwlbHits.map((g) => g.tgName + ":" + g.health).join(", ") + ")");
        netSignals += 2;
      }

      // Require real networking evidence (never classify by Name tag alone!)
      let confidence = null;
      if (vendorHit && netSignals >= 1) confidence = "likely";
      else if (netSignals >= 3) confidence = "likely";
      else if (netSignals >= 2) confidence = "possible";

      if (confidence) {
        const rec = {
          instanceId: inst.id,
          name: inst.name,
          vendor: vendorHit ? vendorHit.vendor : "Virtual Firewall / Router",
          confidence,
          vpcId: inst.vpcId,
          subnetId: inst.subnetId,
          az: inst.az,
          accountId: inst.accountId,
          region: inst.region,
          privateIp: inst.privateIp,
          enis: inst.enis || [],
          targetedRoutes,
          gwlbHits,
          evidence,
          haRole: gwlbHits.length > 0 ? "Active/Active (GWLB target)" : (targetedRoutes.length > 0 ? "Active (current route target)" : "Standby / Unreferenced"),
          haPartnerIds: [],
          haPattern: "",
          raw: inst.raw,
        };
        nvas.set(inst.id, rec);
        for (const eni of inst.enis || []) {
          if (eni.NetworkInterfaceId) eniToNva.set(eni.NetworkInterfaceId, rec);
        }
        if (model.vpcs.has(inst.vpcId)) {
          model.vpcs.get(inst.vpcId).nvas.push(rec);
        }
      }
    }

    // Recognize HA patterns per VPC
    for (const vpc of model.vpcs.values()) {
      const list = vpc.nvas || [];
      if (list.length === 0) continue;

      const gwlbNvas = list.filter((n) => n.gwlbHits.length > 0);
      if (gwlbNvas.length >= 2) {
        const azs = new Set(gwlbNvas.map((n) => n.az).filter(Boolean));
        const pat = "GWLB Active/Active scale-out (" + gwlbNvas.length + " appliances across " + azs.size + " AZs)";
        for (const n of gwlbNvas) {
          n.haPattern = pat;
          n.haPartnerIds = gwlbNvas.filter((x) => x.instanceId !== n.instanceId).map((x) => x.instanceId);
        }
        haPatterns.push({ vpcId: vpc.id, accountId: vpc.accountId, pattern: pat, appliances: gwlbNvas.map((x) => x.instanceId) });
      }

      const routeNvas = list.filter((n) => n.gwlbHits.length === 0);
      const activeRouteNvas = routeNvas.filter((n) => n.targetedRoutes.length > 0);
      const standbyRouteNvas = routeNvas.filter((n) => n.targetedRoutes.length === 0);

      if (activeRouteNvas.length === 1 && standbyRouteNvas.length >= 1) {
        const act = activeRouteNvas[0];
        const matchingStandby = standbyRouteNvas.filter((s) => s.vendor === act.vendor);
        if (matchingStandby.length >= 1) {
          const pat = "Active/Passive HA (route-table failover): " + act.name + " active in " + act.az + ", " + matchingStandby.map((s) => s.name + " (" + s.az + ")").join(", ") + " standby";
          act.haRole = "Active (current routes)";
          act.haPattern = pat;
          act.haPartnerIds = matchingStandby.map((s) => s.instanceId);
          for (const st of matchingStandby) {
            st.haRole = "Standby (no current routes)";
            st.haPattern = pat;
            st.haPartnerIds = [act.instanceId];
          }
          haPatterns.push({ vpcId: vpc.id, accountId: vpc.accountId, pattern: pat, appliances: [act.instanceId, ...matchingStandby.map((s) => s.instanceId)] });
        }
      } else if (activeRouteNvas.length >= 2) {
        const pat = "Per-AZ NVA routing (" + activeRouteNvas.length + " appliances receiving routes)";
        for (const a of activeRouteNvas) {
          a.haRole = "Active (per-AZ)";
          a.haPattern = pat;
          a.haPartnerIds = activeRouteNvas.filter((x) => x.instanceId !== a.instanceId).map((x) => x.instanceId);
        }
        haPatterns.push({ vpcId: vpc.id, accountId: vpc.accountId, pattern: pat, appliances: activeRouteNvas.map((x) => x.instanceId) });
      }
    }

    // Check TGW Inspection VPC Appliance Mode
    for (const att of model.tgwAttachments.values()) {
      if (att.applianceMode === "enable") {
        haPatterns.push({
          vpcId: att.resourceId,
          accountId: att.resourceOwnerId,
          pattern: "TGW Inspection VPC with Appliance Mode ON (" + att.id + ")",
          appliances: [],
        });
      }
    }

    model.nvas = nvas;
    model.eniToNva = eniToNva;
    model.haPatterns = haPatterns;
  }

  root.MapperNva = { analyzeNvas };
})(window);
