// Bundle loader, normalizer, raw AWS CLI JSON detector, and cross-account linker
(function (root) {
  function tagName(tags, fallback) {
    if (Array.isArray(tags)) {
      const t = tags.find((x) => x && x.Key === "Name" && x.Value);
      if (t) return String(t.Value);
    }
    return fallback || "";
  }

  function detectRawCliPayload(obj) {
    if (!obj || typeof obj !== "object") return null;
    const map = [
      ["Vpcs", "ec2", "describe-vpcs"],
      ["Subnets", "ec2", "describe-subnets"],
      ["RouteTables", "ec2", "describe-route-tables"],
      ["InternetGateways", "ec2", "describe-internet-gateways"],
      ["EgressOnlyInternetGateways", "ec2", "describe-egress-only-internet-gateways"],
      ["NatGateways", "ec2", "describe-nat-gateways"],
      ["VpcPeeringConnections", "ec2", "describe-vpc-peering-connections"],
      ["VpcEndpoints", "ec2", "describe-vpc-endpoints"],
      ["ServiceConfigurations", "ec2", "describe-vpc-endpoint-service-configurations"],
      ["TransitGateways", "ec2", "describe-transit-gateways"],
      ["TransitGatewayAttachments", "ec2", "describe-transit-gateway-attachments"],
      ["TransitGatewayRouteTables", "ec2", "describe-transit-gateway-route-tables"],
      ["VpnGateways", "ec2", "describe-vpn-gateways"],
      ["CustomerGateways", "ec2", "describe-customer-gateways"],
      ["VpnConnections", "ec2", "describe-vpn-connections"],
      ["LoadBalancers", "elbv2", "describe-load-balancers"],
      ["TargetGroups", "elbv2", "describe-target-groups"],
      ["connections", "directconnect", "describe-connections"],
      ["virtualInterfaces", "directconnect", "describe-virtual-interfaces"],
      ["directConnectGateways", "directconnect", "describe-direct-connect-gateways"],
      ["directConnectGatewayAssociations", "directconnect", "describe-direct-connect-gateway-associations"],
      ["resourceShares", "ram", "get-resource-shares"],
      ["resourceShareAssociations", "ram", "get-resource-share-associations"],
      ["SecurityGroups", "ec2", "describe-security-groups"],
    ];
    for (const [key, svc, op] of map) {
      if (Array.isArray(obj[key])) return { svc, op, key };
    }
    return null;
  }

  function wrapRawCliJson(obj, fileName) {
    obj = normalizePsJson(obj);
    if (obj && typeof obj === "object" && !Array.isArray(obj)) {
      coerceAwsLists(obj);
      addLowercaseLists(obj);
    }
    const det = detectRawCliPayload(obj);
    if (!det) return null;
    const arr = obj[det.key] || [];
    let acct = "000000000000";
    let reg = "unknown-region";
    for (const item of arr) {
      if (item && item.OwnerId) { acct = String(item.OwnerId); break; }
      if (item && item.ownerAccount) { acct = String(item.ownerAccount); break; }
      if (item && item.TransitGatewayOwnerId) { acct = String(item.TransitGatewayOwnerId); break; }
    }
    for (const item of arr) {
      if (item && item.AvailabilityZone) { reg = String(item.AvailabilityZone).replace(/[a-z]$/, ""); break; }
      if (item && item.region) { reg = String(item.region); break; }
    }
    const partition = reg.startsWith("us-gov-") ? "aws-us-gov" : "aws";
    const regional = {};
    regional[reg] = {};
    regional[reg][det.svc] = {};
    regional[reg][det.svc][det.op] = obj;
    return {
      schema: "aws-account-mapper-bundle/v1",
      toolVersion: "raw-cli-import",
      accountId: acct,
      accountAlias: fileName ? fileName.replace(/\.json$/i, "") : "raw-cli",
      partition,
      collectedAt: new Date().toISOString(),
      regions: [reg],
      global: {},
      regional,
      manifest: [{ scope: reg, service: det.svc, operation: det.op, status: "ok", error: "" }],
    };
  }

  // Undo Windows PowerShell 5.1 JSON quirks: {"value":[...],"Count":n} wrappers and single-item arrays unrolled to a scalar.
  function normalizePsJson(v) {
    if (Array.isArray(v)) return v.map(normalizePsJson);
    if (v && typeof v === "object") {
      const k = Object.keys(v);
      if (k.length === 2 && Object.prototype.hasOwnProperty.call(v, "value") && Object.prototype.hasOwnProperty.call(v, "Count") && typeof v.Count === "number") {
        if (Array.isArray(v.value)) return v.value.map(normalizePsJson);
        if (v.value == null && v.Count === 0) return [];
        if (v.Count === 1) return [normalizePsJson(v.value)];
      }
      const o = {};
      for (const key of k) {
        if (key === "__proto__") continue;
        o[key] = normalizePsJson(v[key]);
      }
      return o;
    }
    return v;
  }
  const AWS_LIST_FIELDS = new Set("AccountAliases Accounts Addresses Associations Attachments AvailabilityZones BaseEndpointDnsNames CidrBlockAssociationSet CustomerGateways DnsEntries EgressOnlyInternetGateways Entries Firewalls GatewayLoadBalancerArns Groups Images Instances InternetGateways IpPermissions IpPermissionsEgress IpRanges Ipv6CidrBlockAssociationSet Ipv6Ranges LoadBalancerArns LoadBalancers NatGatewayAddresses NatGateways NetworkAcls NetworkInterfaceIds NetworkInterfaces PrefixListIds PrefixLists PrivateDnsNames ProductCodes RouteTableIds RouteTables Routes SecurityGroups ServiceConfigurations ServiceDetails ServiceNames SubnetIds SubnetMappings Subnets Tags TargetGroups TargetHealthDescriptions TransitGatewayAttachments TransitGatewayCidrBlocks TransitGatewayPeeringAttachments TransitGatewayRouteTables TransitGatewayVpcAttachments TransitGateways UserIdGroupPairs VpcEndpointConnections LoadBalancerDescriptions ListenerDescriptions VpcAttachments VpcEndpoints VpcPeeringConnections Vpcs VpnConnections VpnGateways VirtualNetworkInterfaces Reservations ResolverEndpoints ResolverRules ResolverRuleAssociations RegionalAvailability".split(" "));
  function coerceAwsLists(v) {
    if (Array.isArray(v)) { v.forEach(coerceAwsLists); return v; }
    if (v && typeof v === "object") {
      for (const key of Object.keys(v)) {
        const x = v[key];
        if (AWS_LIST_FIELDS.has(key) && x != null && !Array.isArray(x)) v[key] = [x];
        coerceAwsLists(v[key]);
      }
    }
    return v;
  }
  function normalizeBundle(b) {
    const n = normalizePsJson(b || {});
    for (const f of ["regions", "manifest"]) {
      if (n[f] == null) n[f] = [];
      else if (!Array.isArray(n[f])) n[f] = [n[f]];
    }
    for (const section of ["global", "regional"]) {
      if (n[section] && typeof n[section] === "object") {
        // Walk service payloads only, so region names and service names are never treated as fields.
        const services = section === "global" ? [n.global] : Object.values(n.regional);
        for (const svcMap of services) {
          if (!svcMap || typeof svcMap !== "object") continue;
          for (const ops of Object.values(svcMap)) {
            if (!ops || typeof ops !== "object") continue;
            for (const [op, payload] of Object.entries(ops)) {
              if (payload && typeof payload === "object") {
                if (op === "search-transit-gateway-routes" && !Array.isArray(payload)) {
                  for (const routes of Object.values(payload)) {
                    if (routes) coerceAwsLists(routes);
                  }
                } else {
                  coerceAwsLists(payload);
                  addLowercaseLists(payload);
                }
              }
            }
          }
        }
      }
    }
    return n;
  }
  function addLowercaseLists(payload) {
    if (!payload || typeof payload !== "object") return;
    for (const key of ["connections", "virtualInterfaces", "directConnectGateways", "directConnectGatewayAssociations", "directConnectGatewayAttachments", "resourceShares", "resourceShareAssociations"]) {
      if (payload[key] != null && !Array.isArray(payload[key])) payload[key] = [payload[key]];
    }
    if (payload.ServiceType != null && typeof payload.ServiceType === "object" && !Array.isArray(payload.ServiceType)) payload.ServiceType = [payload.ServiceType];
  }
  function mergeBundles(existingBundles, incomingBundle) {
    incomingBundle = normalizeBundle(incomingBundle);
    existingBundles = (existingBundles || []).map(normalizeBundle);
    const out = existingBundles.slice();
    const idx = out.findIndex((b) => b.accountId === incomingBundle.accountId);
    if (idx < 0) {
      out.push(incomingBundle);
      return out;
    }
    // Merge regional data into existing account bundle (great for loading multiple raw CLI files)
    const base = structuredClone(out[idx]);
    if (!base.accountAlias && incomingBundle.accountAlias) base.accountAlias = incomingBundle.accountAlias;
    if (incomingBundle.friendlyName) base.friendlyName = incomingBundle.friendlyName;
    if (incomingBundle.partition) base.partition = incomingBundle.partition;
    const regSet = new Set([...(base.regions || []), ...(incomingBundle.regions || [])]);
    base.regions = Array.from(regSet);
    base.global = base.global || {};
    for (const [svc, ops] of Object.entries(incomingBundle.global || {})) {
      base.global[svc] = Object.assign({}, base.global[svc] || {}, ops);
    }
    base.regional = base.regional || {};
    for (const [reg, svcs] of Object.entries(incomingBundle.regional || {})) {
      base.regional[reg] = base.regional[reg] || {};
      for (const [svc, ops] of Object.entries(svcs || {})) {
        base.regional[reg][svc] = Object.assign({}, base.regional[reg][svc] || {}, ops);
      }
    }
    base.manifest = [...(base.manifest || []), ...(incomingBundle.manifest || [])];
    out[idx] = base;
    return out;
  }

  function buildModel(bundles) {
    const accounts = new Map();
    const vpcs = new Map();
    const subnets = new Map();
    const routeTables = new Map();
    const igws = new Map();
    const nats = new Map();
    const vpces = new Map();
    const vpceServices = new Map(); // by ServiceName
    const tgws = new Map();
    const tgwAttachments = new Map();
    const tgwRouteTables = new Map();
    const peerings = new Map();
    const vgws = new Map();
    const cgws = new Map();
    const vpns = new Map();
    const gwlbs = new Map();
    const classicLbs = new Map();
    const listeners = new Map(); // lbArn -> listeners[]
    const lbAttributes = new Map();
    const endpointConnections = [];
    const targetGroups = new Map();
    const targetHealth = new Map();
    const instances = new Map();
    const images = new Map();
    const securityGroups = new Map();
    const enis = new Map();
    const nacls = new Map();
    const dxConnections = new Map();
    const dxVifs = new Map();
    const dxGateways = new Map();
    const dxAssocs = [];
    const firewalls = new Map();
    const prefixLists = new Map();
    const egressIgws = new Map();
    const ramShares = [];
    const ramAssocs = [];
    const manifest = [];
    const edges = [];

    function ensureAccount(accountId, info) {
      const id = String(accountId || "unknown");
      if (!accounts.has(id)) {
        accounts.set(id, {
          accountId: id,
          alias: (info && info.alias) || "",
          partition: (info && info.partition) || "aws-us-gov",
          loaded: Boolean(info && info.loaded),
          collectedAt: (info && info.collectedAt) || "",
          regions: new Set(),
          vpcs: [],
          tgws: [],
          dxgws: [],
          vpns: [],
        });
      } else if (info && info.loaded) {
        const a = accounts.get(id);
        a.loaded = true;
        if (info.alias) a.alias = info.alias;
        if (info.partition) a.partition = info.partition;
        if (info.collectedAt) a.collectedAt = info.collectedAt;
      }
      return accounts.get(id);
    }

    for (const rawBundle of bundles) {
      const b = normalizeBundle(rawBundle);
      const acct = ensureAccount(b.accountId, {
        alias: b.accountAlias || "",
        partition: b.partition || "aws-us-gov",
        loaded: true,
        collectedAt: b.collectedAt || "",
      });
      for (const m of b.manifest || []) {
        manifest.push(Object.assign({ accountId: b.accountId }, m));
      }

      for (const [reg, svcs] of Object.entries(b.regional || {})) {
        acct.regions.add(reg);
        const ec2 = (svcs && svcs.ec2) || {};
        const elbv2 = (svcs && svcs.elbv2) || {};
        const dx = (svcs && svcs.directconnect) || {};
        const nfw = (svcs && svcs["network-firewall"]) || {};
        const ram = (svcs && svcs.ram) || {};

        for (const v of (ec2["describe-vpcs"] && ec2["describe-vpcs"].Vpcs) || []) {
          const rec = {
            id: v.VpcId,
            name: tagName(v.Tags, v.VpcId),
            cidr: v.CidrBlock || "",
            state: v.State || "",
            accountId: b.accountId,
            region: reg,
            subnets: [],
            routeTables: [],
            igws: [],
            nats: [],
            vpces: [],
            gwlbs: [],
            firewalls: [],
            vgws: [],
            instances: [],
            nvas: [],
            securityGroups: [],
            nacls: [],
            raw: v,
          };
          vpcs.set(rec.id, rec);
          acct.vpcs.push(rec);
        }

        for (const s of (ec2["describe-subnets"] && ec2["describe-subnets"].Subnets) || []) {
          const rec = {
            id: s.SubnetId,
            name: tagName(s.Tags, s.SubnetId),
            vpcId: s.VpcId,
            cidr: s.CidrBlock || "",
            az: s.AvailabilityZone || "",
            accountId: b.accountId,
            region: reg,
            tier: "private", // refined from route tables below
            routeTableId: null,
            raw: s,
          };
          subnets.set(rec.id, rec);
          if (vpcs.has(rec.vpcId)) vpcs.get(rec.vpcId).subnets.push(rec);
        }

        for (const rt of (ec2["describe-route-tables"] && ec2["describe-route-tables"].RouteTables) || []) {
          const rec = {
            id: rt.RouteTableId,
            name: tagName(rt.Tags, rt.RouteTableId),
            vpcId: rt.VpcId,
            accountId: b.accountId,
            region: reg,
            isMain: (rt.Associations || []).some((a) => a.Main),
            subnetIds: (rt.Associations || []).filter((a) => a.SubnetId).map((a) => a.SubnetId),
            routes: rt.Routes || [],
            raw: rt,
          };
          routeTables.set(rec.id, rec);
          if (vpcs.has(rec.vpcId)) vpcs.get(rec.vpcId).routeTables.push(rec);
        }

        for (const [op, key] of [["describe-managed-prefix-lists", "PrefixLists"], ["describe-prefix-lists", "PrefixLists"]]) {
          for (const pl of (ec2[op] && ec2[op][key]) || []) {
            if (pl && pl.PrefixListId && (pl.PrefixListName || !prefixLists.has(pl.PrefixListId))) {
              prefixLists.set(pl.PrefixListId, { id: pl.PrefixListId, name: pl.PrefixListName || tagName(pl.Tags, ""), accountId: b.accountId, region: reg });
            }
          }
        }
        for (const eg of (ec2["describe-egress-only-internet-gateways"] && ec2["describe-egress-only-internet-gateways"].EgressOnlyInternetGateways) || []) {
          egressIgws.set(eg.EgressOnlyInternetGatewayId, { id: eg.EgressOnlyInternetGatewayId, name: tagName(eg.Tags, eg.EgressOnlyInternetGatewayId), accountId: b.accountId, region: reg });
        }

        for (const igw of (ec2["describe-internet-gateways"] && ec2["describe-internet-gateways"].InternetGateways) || []) {
          const rec = {
            id: igw.InternetGatewayId,
            name: tagName(igw.Tags, igw.InternetGatewayId),
            vpcIds: (igw.Attachments || []).map((a) => a.VpcId).filter(Boolean),
            accountId: b.accountId,
            region: reg,
            raw: igw,
          };
          igws.set(rec.id, rec);
          for (const vid of rec.vpcIds) {
            if (vpcs.has(vid)) vpcs.get(vid).igws.push(rec);
          }
        }

        for (const nat of (ec2["describe-nat-gateways"] && ec2["describe-nat-gateways"].NatGateways) || []) {
          const rec = {
            id: nat.NatGatewayId,
            name: tagName(nat.Tags, nat.NatGatewayId),
            vpcId: nat.VpcId,
            subnetId: nat.SubnetId,
            state: nat.State || "",
            publicIp: ((nat.NatGatewayAddresses || [])[0] || {}).PublicIp || "",
            accountId: b.accountId,
            region: reg,
            raw: nat,
          };
          nats.set(rec.id, rec);
          if (vpcs.has(rec.vpcId)) vpcs.get(rec.vpcId).nats.push(rec);
        }

        for (const sc of (ec2["describe-vpc-endpoint-service-configurations"] && ec2["describe-vpc-endpoint-service-configurations"].ServiceConfigurations) || []) {
          vpceServices.set(sc.ServiceName, {
            serviceId: sc.ServiceId,
            serviceName: sc.ServiceName,
            name: tagName(sc.Tags, sc.ServiceId),
            accountId: b.accountId,
            region: reg,
            serviceTypes: (sc.ServiceType || []).map((x) => x.ServiceType),
            gwlbArns: sc.GatewayLoadBalancerArns || [],
            raw: sc,
          });
        }

        for (const ep of (ec2["describe-vpc-endpoints"] && ec2["describe-vpc-endpoints"].VpcEndpoints) || []) {
          const rec = {
            id: ep.VpcEndpointId,
            name: tagName(ep.Tags, ep.VpcEndpointId),
            type: ep.VpcEndpointType || "Interface",
            vpcId: ep.VpcId,
            serviceName: ep.ServiceName || "",
            state: ep.State || "",
            subnetIds: ep.SubnetIds || [],
            accountId: b.accountId,
            region: reg,
            raw: ep,
          };
          vpces.set(rec.id, rec);
          if (vpcs.has(rec.vpcId)) vpcs.get(rec.vpcId).vpces.push(rec);
        }

        for (const img of (ec2["describe-images"] && ec2["describe-images"].Images) || []) {
          images.set(img.ImageId, img);
        }
        const instData = ec2["describe-instances"] || {};
        const instList = instData.Instances || (instData.Reservations || []).flatMap((res) => (res && res.Instances) || []);
        for (const inst of instList) {
          const rec = {
            id: inst.InstanceId,
            name: tagName(inst.Tags, inst.InstanceId),
            imageId: inst.ImageId || "",
            instanceType: inst.InstanceType || "",
            vpcId: inst.VpcId || "",
            subnetId: inst.SubnetId || "",
            sourceDestCheck: inst.SourceDestCheck,
            productCodes: inst.ProductCodes || [],
            state: typeof inst.State === "object" && inst.State ? inst.State.Name : (inst.State || ""),
            privateIp: inst.PrivateIpAddress || "",
            publicIp: inst.PublicIpAddress || "",
            az: (inst.Placement && inst.Placement.AvailabilityZone) || "",
            enis: inst.NetworkInterfaces || [],
            secondaryIps: (inst.NetworkInterfaces || []).flatMap((ni) => (ni.PrivateIpAddresses || []).filter((p) => p && !p.Primary).map((p) => p.PrivateIpAddress)).filter(Boolean),
            accountId: b.accountId,
            region: reg,
            raw: inst,
          };
          instances.set(rec.id, rec);
          if (vpcs.has(rec.vpcId)) vpcs.get(rec.vpcId).instances.push(rec);
        }
        for (const sg of (ec2["describe-security-groups"] && ec2["describe-security-groups"].SecurityGroups) || []) {
          const rec = {
            id: sg.GroupId,
            name: sg.GroupName || sg.GroupId,
            description: sg.Description || "",
            vpcId: sg.VpcId || "",
            accountId: b.accountId,
            region: reg,
            ingress: sg.IpPermissions || [],
            egress: sg.IpPermissionsEgress || [],
            raw: sg,
          };
          securityGroups.set(rec.id, rec);
          if (vpcs.has(rec.vpcId)) vpcs.get(rec.vpcId).securityGroups.push(rec);
        }
        for (const eni of (ec2["describe-network-interfaces"] && ec2["describe-network-interfaces"].NetworkInterfaces) || []) {
          enis.set(eni.NetworkInterfaceId, {
            id: eni.NetworkInterfaceId,
            vpcId: eni.VpcId || "",
            subnetId: eni.SubnetId || "",
            privateIp: eni.PrivateIpAddress || "",
            groups: eni.Groups || [],
            accountId: b.accountId,
            region: reg,
            raw: eni,
          });
        }
        for (const acl of (ec2["describe-network-acls"] && ec2["describe-network-acls"].NetworkAcls) || []) {
          const rec = {
            id: acl.NetworkAclId,
            vpcId: acl.VpcId || "",
            isDefault: Boolean(acl.IsDefault),
            associations: acl.Associations || [],
            entries: acl.Entries || [],
            accountId: b.accountId,
            region: reg,
            raw: acl,
          };
          nacls.set(rec.id, rec);
          if (vpcs.has(rec.vpcId)) vpcs.get(rec.vpcId).nacls.push(rec);
        }
        for (const va of (ec2["describe-transit-gateway-vpc-attachments"] && ec2["describe-transit-gateway-vpc-attachments"].TransitGatewayVpcAttachments) || []) {
          const ex = tgwAttachments.get(va.TransitGatewayAttachmentId);
          if (ex) {
            ex.applianceMode = (va.Options && va.Options.ApplianceModeSupport) || "disable";
          } else {
            tgwAttachments.set(va.TransitGatewayAttachmentId, {
              id: va.TransitGatewayAttachmentId,
              name: tagName(va.Tags, va.TransitGatewayAttachmentId),
              tgwId: va.TransitGatewayId,
              tgwOwnerId: b.accountId,
              resourceOwnerId: va.VpcOwnerId || b.accountId,
              resourceType: "vpc",
              resourceId: va.VpcId || "",
              state: va.State || "",
              routeTableId: null,
              applianceMode: (va.Options && va.Options.ApplianceModeSupport) || "disable",
              region: reg,
              raw: va,
            });
          }
        }
        for (const tg of (elbv2["describe-target-groups"] && elbv2["describe-target-groups"].TargetGroups) || []) {
          targetGroups.set(tg.TargetGroupArn, {
            arn: tg.TargetGroupArn,
            name: tg.TargetGroupName || "",
            protocol: tg.Protocol || "",
            port: tg.Port,
            vpcId: tg.VpcId || "",
            lbArns: tg.LoadBalancerArns || [],
            raw: tg,
          });
        }
        const thMap = elbv2["describe-target-health"] || {};
        for (const [tgArn, thObj] of Object.entries(thMap)) {
          targetHealth.set(tgArn, (thObj && thObj.TargetHealthDescriptions) || []);
        }

        for (const lb of (elbv2["describe-load-balancers"] && elbv2["describe-load-balancers"].LoadBalancers) || []) {
          const rec = {
            arn: lb.LoadBalancerArn,
            name: lb.LoadBalancerName,
            type: lb.Type || "",
            vpcId: lb.VpcId,
            state: (lb.State && lb.State.Code) || "",
            scheme: lb.Scheme || "",
            dnsName: lb.DNSName || "",
            subnetIds: (lb.AvailabilityZones || []).map((z) => z.SubnetId).filter(Boolean),
            azs: (lb.AvailabilityZones || []).map((z) => z.ZoneName).filter(Boolean),
            securityGroups: lb.SecurityGroups || [],
            accountId: b.accountId,
            region: reg,
            raw: lb,
          };
          gwlbs.set(rec.arn, rec);
          if (vpcs.has(rec.vpcId)) vpcs.get(rec.vpcId).gwlbs.push(rec);
        }
        for (const [lbArn, lObj] of Object.entries(elbv2["describe-listeners"] || {})) {
          listeners.set(lbArn, (lObj && lObj.Listeners) || []);
        }
        for (const [lbArn, aObj] of Object.entries(elbv2["describe-load-balancer-attributes"] || {})) {
          lbAttributes.set(lbArn, (aObj && aObj.Attributes) || []);
        }
        const elbClassic = (svcs && svcs.elb) || {};
        for (const clb of (elbClassic["describe-load-balancers"] && elbClassic["describe-load-balancers"].LoadBalancerDescriptions) || []) {
          const rec = {
            arn: "classic:" + reg + ":" + clb.LoadBalancerName,
            name: clb.LoadBalancerName,
            type: "classic",
            vpcId: clb.VPCId || "",
            state: "active",
            scheme: clb.Scheme || "",
            dnsName: clb.DNSName || "",
            subnetIds: clb.Subnets || [],
            azs: clb.AvailabilityZones || [],
            instanceIds: (clb.Instances || []).map((x) => x.InstanceId),
            listeners: (clb.ListenerDescriptions || []).map((d) => d.Listener || d),
            securityGroups: clb.SecurityGroups || [],
            accountId: b.accountId,
            region: reg,
            classic: true,
            raw: clb,
          };
          classicLbs.set(rec.arn, rec);
          if (vpcs.has(rec.vpcId)) vpcs.get(rec.vpcId).gwlbs.push(rec);
        }
        for (const c of (ec2["describe-vpc-endpoint-connections"] && ec2["describe-vpc-endpoint-connections"].VpcEndpointConnections) || []) {
          endpointConnections.push({
            serviceId: c.ServiceId || "",
            endpointId: c.VpcEndpointId || "",
            owner: c.VpcEndpointOwner || "",
            state: c.VpcEndpointState || "",
            accountId: b.accountId,
            region: reg,
          });
        }

        for (const fwWrap of (nfw["describe-firewall"] && nfw["describe-firewall"].Firewalls) || []) {
          const fw = fwWrap.Firewall || fwWrap;
          if (!fw || !fw.FirewallArn) continue;
          const rec = {
            arn: fw.FirewallArn,
            name: fw.FirewallName || fw.FirewallArn,
            vpcId: fw.VpcId || "",
            status: (fwWrap.FirewallStatus && fwWrap.FirewallStatus.Status) || "",
            accountId: b.accountId,
            region: reg,
            raw: fwWrap,
          };
          firewalls.set(rec.arn, rec);
          if (vpcs.has(rec.vpcId)) vpcs.get(rec.vpcId).firewalls.push(rec);
        }

        for (const tgw of (ec2["describe-transit-gateways"] && ec2["describe-transit-gateways"].TransitGateways) || []) {
          const rec = {
            id: tgw.TransitGatewayId,
            name: tagName(tgw.Tags, tgw.TransitGatewayId),
            ownerId: tgw.OwnerId || b.accountId,
            accountId: tgw.OwnerId || b.accountId,
            region: reg,
            state: tgw.State || "",
            description: tgw.Description || "",
            raw: tgw,
          };
          tgws.set(rec.id, rec);
          acct.tgws.push(rec);
        }

        for (const att of (ec2["describe-transit-gateway-attachments"] && ec2["describe-transit-gateway-attachments"].TransitGatewayAttachments) || []) {
          const key = att.TransitGatewayAttachmentId;
          const existing = tgwAttachments.get(key);
          const merged = {
            id: key,
            name: tagName(att.Tags, key),
            tgwId: att.TransitGatewayId,
            tgwOwnerId: att.TransitGatewayOwnerId || (existing && existing.tgwOwnerId) || b.accountId,
            resourceOwnerId: att.ResourceOwnerId || (existing && existing.resourceOwnerId) || b.accountId,
            resourceType: att.ResourceType || "",
            resourceId: att.ResourceId || "",
            state: att.State || "",
            routeTableId: (att.Association && att.Association.TransitGatewayRouteTableId) || (existing && existing.routeTableId) || null,
            region: reg,
            raw: att,
          };
          tgwAttachments.set(key, merged);
        }
        // TGW peering attachments carry both gateways' IDs, owner accounts and regions.
        for (const pa of (ec2["describe-transit-gateway-peering-attachments"] && ec2["describe-transit-gateway-peering-attachments"].TransitGatewayPeeringAttachments) || []) {
          const pid = pa.TransitGatewayPeeringAttachmentId;
          if (!pid) continue;
          const req = pa.RequesterTgwInfo || {}, acc = pa.AccepterTgwInfo || {};
          const info = {
            requesterTgwId: req.TransitGatewayId || "", requesterOwnerId: req.OwnerId || "", requesterRegion: req.Region || "",
            accepterTgwId: acc.TransitGatewayId || "", accepterOwnerId: acc.OwnerId || "", accepterRegion: acc.Region || "",
          };
          const ex = tgwAttachments.get(pid);
          if (ex) {
            Object.assign(ex, info);
            if (!ex.resourceType) ex.resourceType = "peering";
          } else {
            tgwAttachments.set(pid, Object.assign({
              id: pid, name: tagName(pa.Tags, pid), tgwId: info.requesterTgwId || info.accepterTgwId,
              tgwOwnerId: info.requesterOwnerId || b.accountId, resourceOwnerId: info.accepterOwnerId || b.accountId,
              resourceType: "peering", resourceId: info.accepterTgwId || "", state: pa.State || "", routeTableId: null, region: reg, raw: pa,
            }, info));
          }
        }

        const tgwRouteSearch = ec2["search-transit-gateway-routes"] || {};
        for (const rtb of (ec2["describe-transit-gateway-route-tables"] && ec2["describe-transit-gateway-route-tables"].TransitGatewayRouteTables) || []) {
          const id = rtb.TransitGatewayRouteTableId;
          const searched = tgwRouteSearch[id] || {};
          tgwRouteTables.set(id, {
            id,
            name: tagName(rtb.Tags, id),
            tgwId: rtb.TransitGatewayId,
            accountId: b.accountId,
            region: reg,
            routes: searched.Routes || [],
            raw: rtb,
          });
        }

        for (const pcx of (ec2["describe-vpc-peering-connections"] && ec2["describe-vpc-peering-connections"].VpcPeeringConnections) || []) {
          peerings.set(pcx.VpcPeeringConnectionId, {
            id: pcx.VpcPeeringConnectionId,
            name: tagName(pcx.Tags, pcx.VpcPeeringConnectionId),
            status: (pcx.Status && pcx.Status.Code) || "",
            requester: pcx.RequesterVpcInfo || {},
            accepter: pcx.AccepterVpcInfo || {},
            region: reg,
            raw: pcx,
          });
        }

        for (const vgw of (ec2["describe-vpn-gateways"] && ec2["describe-vpn-gateways"].VpnGateways) || []) {
          const rec = {
            id: vgw.VpnGatewayId,
            name: tagName(vgw.Tags, vgw.VpnGatewayId),
            vpcIds: (vgw.VpcAttachments || []).map((a) => a.VpcId).filter(Boolean),
            accountId: b.accountId,
            region: reg,
            raw: vgw,
          };
          vgws.set(rec.id, rec);
          for (const vid of rec.vpcIds) {
            if (vpcs.has(vid)) vpcs.get(vid).vgws.push(rec);
          }
        }

        for (const cgw of (ec2["describe-customer-gateways"] && ec2["describe-customer-gateways"].CustomerGateways) || []) {
          cgws.set(cgw.CustomerGatewayId, {
            id: cgw.CustomerGatewayId,
            name: tagName(cgw.Tags, cgw.CustomerGatewayId),
            ip: cgw.IpAddress || "",
            asn: cgw.BgpAsn || "",
            accountId: b.accountId,
            region: reg,
            raw: cgw,
          });
        }

        for (const vpn of (ec2["describe-vpn-connections"] && ec2["describe-vpn-connections"].VpnConnections) || []) {
          const rec = {
            id: vpn.VpnConnectionId,
            name: tagName(vpn.Tags, vpn.VpnConnectionId),
            state: vpn.State || "",
            cgwId: vpn.CustomerGatewayId || "",
            tgwId: vpn.TransitGatewayId || "",
            vgwId: vpn.VpnGatewayId || "",
            accountId: b.accountId,
            region: reg,
            raw: vpn,
          };
          vpns.set(rec.id, rec);
          acct.vpns.push(rec);
        }

        for (const c of (dx["describe-connections"] && dx["describe-connections"].connections) || []) {
          dxConnections.set(c.connectionId, Object.assign({ accountId: b.accountId, region: reg }, c));
        }
        for (const vif of (dx["describe-virtual-interfaces"] && dx["describe-virtual-interfaces"].virtualInterfaces) || []) {
          dxVifs.set(vif.virtualInterfaceId, Object.assign({ accountId: b.accountId, region: reg }, vif));
        }
        for (const dxgw of (dx["describe-direct-connect-gateways"] && dx["describe-direct-connect-gateways"].directConnectGateways) || []) {
          const rec = {
            id: dxgw.directConnectGatewayId,
            name: dxgw.directConnectGatewayName || dxgw.directConnectGatewayId,
            asn: dxgw.amazonSideAsn,
            ownerAccount: dxgw.ownerAccount || b.accountId,
            state: dxgw.directConnectGatewayState || "",
            region: reg,
            raw: dxgw,
          };
          dxGateways.set(rec.id, rec);
          acct.dxgws.push(rec);
        }
        for (const da of (dx["describe-direct-connect-gateway-associations"] && dx["describe-direct-connect-gateway-associations"].directConnectGatewayAssociations) || []) {
          dxAssocs.push(Object.assign({ accountId: b.accountId, region: reg }, da));
        }

        for (const rs of (ram["get-resource-shares"] && ram["get-resource-shares"].resourceShares) || []) {
          ramShares.push(Object.assign({ accountId: b.accountId, region: reg }, rs));
        }
        for (const ra of (ram["get-resource-share-associations"] && ram["get-resource-share-associations"].resourceShareAssociations) || []) {
          ramAssocs.push(Object.assign({ accountId: b.accountId, region: reg }, ra));
        }
      }
    }

    // Infer public vs private subnets from associated (or main) route tables
    for (const vpc of vpcs.values()) {
      const mainRt = vpc.routeTables.find((rt) => rt.isMain);
      for (const sub of vpc.subnets) {
        const explicitRt = vpc.routeTables.find((rt) => rt.subnetIds.includes(sub.id));
        const effRt = explicitRt || mainRt || null;
        if (effRt) {
          sub.routeTableId = effRt.id;
          const hasIgw = effRt.routes.some((r) => (r.GatewayId || "").startsWith("igw-") && r.State !== "blackhole");
          const hasGwlbe = effRt.routes.some((r) => (r.GatewayId || "").startsWith("vpce-") && r.State !== "blackhole");
          if (hasIgw) sub.tier = "public";
          else if (hasGwlbe) sub.tier = "inspected";
          else sub.tier = "private";
        }
      }
    }

    // Cross-account discovery & edges
    const edgeSeen = new Set();
    function addEdge(e) {
      const key = [e.kind, e.from, e.to, e.id].join("|");
      if (edgeSeen.has(key)) return;
      edgeSeen.add(key);
      edges.push(e);
    }

    // 1. TGW Attachments
    for (const att of tgwAttachments.values()) {
      ensureAccount(att.tgwOwnerId, { loaded: false, partition: att.region.startsWith("us-gov-") ? "aws-us-gov" : "aws" });
      ensureAccount(att.resourceOwnerId, { loaded: false, partition: att.region.startsWith("us-gov-") ? "aws-us-gov" : "aws" });
      const targetId = att.resourceType === "vpc"
        ? (vpcs.has(att.resourceId) ? att.resourceId : "acct:" + att.resourceOwnerId)
        : (att.resourceType === "direct-connect-gateway" && dxGateways.has(att.resourceId) ? att.resourceId : "acct:" + att.resourceOwnerId);
      const fromId = tgws.has(att.tgwId) ? att.tgwId : "acct:" + att.tgwOwnerId;
      addEdge({
        id: att.id,
        kind: "tgw",
        label: "TGW " + att.resourceType + (att.tgwOwnerId !== att.resourceOwnerId ? " (cross-acct)" : ""),
        from: fromId,
        to: targetId,
        crossAccount: att.tgwOwnerId !== att.resourceOwnerId,
        raw: att,
      });
    }

    // 2. VPC Peering
    for (const pcx of peerings.values()) {
      const reqAcct = pcx.requester.OwnerId || "unknown";
      const accAcct = pcx.accepter.OwnerId || "unknown";
      ensureAccount(reqAcct, { loaded: false, partition: (pcx.requester.Region || pcx.region || "").startsWith("us-gov-") ? "aws-us-gov" : "aws" });
      ensureAccount(accAcct, { loaded: false, partition: (pcx.accepter.Region || pcx.region || "").startsWith("us-gov-") ? "aws-us-gov" : "aws" });
      const fromId = vpcs.has(pcx.requester.VpcId) ? pcx.requester.VpcId : "acct:" + reqAcct;
      const toId = vpcs.has(pcx.accepter.VpcId) ? pcx.accepter.VpcId : "acct:" + accAcct;
      addEdge({
        id: pcx.id,
        kind: "peering",
        label: "Peering " + pcx.id,
        from: fromId,
        to: toId,
        crossAccount: reqAcct !== accAcct,
        raw: pcx,
      });
    }

    // 3. GWLB / Endpoint Service cross-account consumer -> provider links
    for (const ep of vpces.values()) {
      if (ep.serviceName && vpceServices.has(ep.serviceName)) {
        const svc = vpceServices.get(ep.serviceName);
        let providerVpc = null;
        for (const arn of svc.gwlbArns || []) {
          if (gwlbs.has(arn)) { providerVpc = gwlbs.get(arn).vpcId; break; }
        }
        if (providerVpc && providerVpc !== ep.vpcId) {
          addEdge({
            id: ep.id + "->" + svc.serviceId,
            kind: "gwlb",
            label: "GWLB VPCE -> " + svc.name,
            from: ep.vpcId,
            to: providerVpc,
            crossAccount: ep.accountId !== svc.accountId,
            raw: { endpoint: ep.raw, service: svc.raw },
          });
        }
      }
    }

    // 4. Direct Connect Gateway -> TGW / VGW associations
    for (const da of dxAssocs) {
      const gw = da.associatedGateway || {};
      if (gw.id && dxGateways.has(da.directConnectGatewayId)) {
        const toId = tgws.has(gw.id) ? gw.id : (vgws.has(gw.id) ? (vgws.get(gw.id).vpcIds[0] || "acct:" + (gw.ownerAccount || da.accountId)) : "acct:" + (gw.ownerAccount || da.accountId));
        addEdge({
          id: da.directConnectGatewayId + "->" + gw.id,
          kind: "dx",
          label: "DX Gateway -> " + gw.type,
          from: da.directConnectGatewayId,
          to: toId,
          crossAccount: da.directConnectGatewayOwnerAccount !== gw.ownerAccount,
          raw: da,
        });
      }
    }

    // 5. RAM shares principal references (ensures unloaded accounts appear!)
    for (const ra of ramAssocs) {
      if (ra.associationType === "PRINCIPAL" && /^\d{12}$/.test(String(ra.associatedEntity || ""))) {
        ensureAccount(ra.associatedEntity, { loaded: false, partition: (ra.region || "").startsWith("us-gov-") ? "aws-us-gov" : "aws" });
      }
    }

    // Account names: user-supplied friendly name > Organizations account name > IAM account alias.
    // Organizations list-accounts (management or delegated-admin credentials) also names referenced accounts.
    const orgNames = new Map();
    const friendly = new Map();
    for (const rawB of bundles) {
      const b = normalizeBundle(rawB);
      const g = b.global || {};
      const org = g.organizations || {};
      const listed = org["list-accounts"] && org["list-accounts"].Accounts;
      for (const a of (Array.isArray(listed) ? listed : (listed ? [listed] : []))) {
        if (a && a.Id && a.Name) orgNames.set(String(a.Id), String(a.Name));
      }
      const d = org["describe-account"] && org["describe-account"].Account;
      if (d && d.Name) orgNames.set(String(d.Id || b.accountId), String(d.Name));
      if (b.friendlyName && String(b.friendlyName).trim()) friendly.set(String(b.accountId), String(b.friendlyName).trim());
    }
    for (const a of accounts.values()) {
      const orgName = orgNames.get(a.accountId) || "";
      const fn = friendly.get(a.accountId) || "";
      a.orgName = orgName;
      a.friendlyName = fn;
      a.name = fn || orgName || a.alias || "";
      a.nameSource = fn ? "friendly" : orgName ? "organizations" : a.alias ? "alias" : "";
    }

    const modelObj = {
      accounts, targetGroups, targetHealth, instances, images, securityGroups, enis, nacls, nvas: new Map(), eniToNva: new Map(), haPatterns: [],
      vpcs,
      subnets,
      routeTables,
      igws,
      nats,
      vpces,
      vpceServices,
      tgws,
      tgwAttachments,
      tgwRouteTables,
      peerings,
      vgws,
      cgws,
      vpns,
      gwlbs,
      classicLbs,
      listeners,
      lbAttributes,
      endpointConnections,
      dxConnections,
      dxVifs,
      dxGateways,
      dxAssocs,
      firewalls,
      prefixLists,
      egressIgws,
      ramShares,
      ramAssocs,
      manifest,
      edges,
    };
    for (const lb of gwlbs.values()) {
      if (lb.classic) continue;
      lb.listeners = listeners.get(lb.arn) || [];
      lb.attributes = lbAttributes.get(lb.arn) || [];
    }
    for (const inst of instances.values()) {
      const img = images.get(inst.imageId);
      inst.amiName = img ? (img.Name || "") : "";
    }
    if (root.MapperNva && root.MapperNva.analyzeNvas) root.MapperNva.analyzeNvas(modelObj);
    return modelObj;
  }

  root.MapperParser = { normalizeBundle, normalizePsJson, tagName, detectRawCliPayload, wrapRawCliJson, mergeBundles, buildModel };
})(window);
