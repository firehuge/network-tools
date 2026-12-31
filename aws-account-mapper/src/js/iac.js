// Terraform (HCL) and CloudFormation (YAML) exports of collected network resources.
// Read-only: builds text from already-loaded bundles. Never calls AWS and never applies anything.
(function (root) {
  const HEADER_LINES = [
    "AWS Account Mapper export - STARTING POINT ONLY.",
    "This code was generated from read-only collected data. Review every resource and run",
    "'terraform plan' / a CloudFormation change set before doing anything else. Nothing here is applied by the mapper.",
    "Resources are meant to be imported into state (see import blocks / import-mapping files), not recreated.",
    "No secrets are included. VPN pre-shared keys are omitted and marked TODO.",
    "EC2 instances (including firewall appliances) are listed as comments only, not managed resources.",
  ];

  function arr(v) { return Array.isArray(v) ? v : (v == null ? [] : [v]); }
  function tagName(tags) {
    const t = arr(tags).find((x) => x && x.Key === "Name");
    return t ? String(t.Value || "") : "";
  }
  function tagsMap(tags) {
    const o = {};
    for (const t of arr(tags)) if (t && t.Key) o[String(t.Key)] = String(t.Value == null ? "" : t.Value);
    return o;
  }
  function ident(s) {
    let r = String(s || "").replace(/[^A-Za-z0-9_]/g, "_");
    if (!/^[A-Za-z_]/.test(r)) r = "_" + r;
    return r;
  }
  function logical(s) {
    let r = String(s || "").replace(/[^A-Za-z0-9]/g, "");
    if (!/^[A-Za-z]/.test(r)) r = "R" + r;
    return r;
  }

  function extractScopes(bundles, opts) {
    const o = opts || {};
    const scopes = [];
    for (const raw of bundles || []) {
      const b = root.MapperParser ? root.MapperParser.normalizeBundle(raw) : raw;
      if (o.filterAccount && String(b.accountId) !== String(o.filterAccount)) continue;
      for (const [region, svcs] of Object.entries(b.regional || {})) {
        if (o.filterRegion && region !== o.filterRegion) continue;
        const ec2 = (svcs && svcs.ec2) || {};
        const res = (svcs && svcs.route53resolver) || {};
        const g = (op, key) => arr(ec2[op] && ec2[op][key]);
        scopes.push({
          accountId: String(b.accountId || ""),
          alias: b.accountAlias || "",
          partition: b.partition || (region.startsWith("us-gov-") ? "aws-us-gov" : "aws"),
          region,
          vpcs: g("describe-vpcs", "Vpcs"),
          subnets: g("describe-subnets", "Subnets"),
          routeTables: g("describe-route-tables", "RouteTables"),
          igws: g("describe-internet-gateways", "InternetGateways"),
          eigws: g("describe-egress-only-internet-gateways", "EgressOnlyInternetGateways"),
          nats: g("describe-nat-gateways", "NatGateways"),
          eips: g("describe-addresses", "Addresses"),
          peerings: g("describe-vpc-peering-connections", "VpcPeeringConnections"),
          endpoints: g("describe-vpc-endpoints", "VpcEndpoints"),
          tgws: g("describe-transit-gateways", "TransitGateways"),
          tgwAttachments: g("describe-transit-gateway-attachments", "TransitGatewayAttachments"),
          tgwVpcAttachments: g("describe-transit-gateway-vpc-attachments", "TransitGatewayVpcAttachments"),
          tgwRouteTables: g("describe-transit-gateway-route-tables", "TransitGatewayRouteTables"),
          tgwRoutes: (ec2["search-transit-gateway-routes"] && typeof ec2["search-transit-gateway-routes"] === "object") ? ec2["search-transit-gateway-routes"] : {},
          tgwRtbPropagations: ec2["get-transit-gateway-route-table-propagations"] || null,
          vgws: g("describe-vpn-gateways", "VpnGateways"),
          cgws: g("describe-customer-gateways", "CustomerGateways"),
          vpns: g("describe-vpn-connections", "VpnConnections"),
          nacls: g("describe-network-acls", "NetworkAcls"),
          sgs: g("describe-security-groups", "SecurityGroups"),
          prefixLists: g("describe-managed-prefix-lists", "PrefixLists"),
          instances: g("describe-instances", "Instances"),
          loadBalancers: arr(svcs && svcs.elbv2 && svcs.elbv2["describe-load-balancers"] && svcs.elbv2["describe-load-balancers"].LoadBalancers),
          targetGroups: arr(svcs && svcs.elbv2 && svcs.elbv2["describe-target-groups"] && svcs.elbv2["describe-target-groups"].TargetGroups),
          listenersByLb: (svcs && svcs.elbv2 && svcs.elbv2["describe-listeners"] && typeof svcs.elbv2["describe-listeners"] === "object") ? svcs.elbv2["describe-listeners"] : {},
          classicLbs: arr(svcs && svcs.elb && svcs.elb["describe-load-balancers"] && svcs.elb["describe-load-balancers"].LoadBalancerDescriptions),
          resolverEndpoints: arr(res["list-resolver-endpoints"] && res["list-resolver-endpoints"].ResolverEndpoints),
          resolverRules: arr(res["list-resolver-rules"] && res["list-resolver-rules"].ResolverRules),
          resolverAssocs: arr(res["list-resolver-rule-associations"] && res["list-resolver-rule-associations"].ResolverRuleAssociations),
        });
      }
    }
    return scopes;
  }

  function makeRedactor(bundles, enabled, alphanumericIdentifiers) {
    if (!enabled) return (s) => s;
    const map = new Map();
    let seq = 1;
    const mask = (id) => {
      if (!map.has(id)) map.set(id, "ACCT-" + String(seq++).padStart(3, "0"));
      return map.get(id);
    };
    for (const b of bundles || []) if (/^\d{12}$/.test(String(b.accountId))) mask(String(b.accountId));
    // Account IDs present in the source data, including external accounts in ARNs.
    const known = new Set(map.keys());
    const scan = (x) => {
      if (Array.isArray(x)) { for (const v of x) scan(v); return; }
      if (x && typeof x === "object") { for (const k of Object.keys(x)) { scan(k); scan(x[k]); } return; }
      if (typeof x === "string" || typeof x === "number") {
        for (const m of String(x).matchAll(/\b\d{12}\b/g)) known.add(m[0]);
      }
    };
    scan(bundles || []);
    // \b does not match beside underscores, which generated file names and identifiers use.
    return (s) => {
      const text = String(s);
      const maskRun = (m, offset) => {
        if (m.length !== 12) {
          // Digits run together (e.g. CloudFormation logical IDs built from ARNs: "...west1" + account).
          // Replace known account IDs inside the run.
          let out = "", i = 0;
          while (i < m.length) {
            const cand = m.substr(i, 12);
            if (cand.length === 12 && known.has(cand)) {
              const masked = mask(cand);
              out += alphanumericIdentifiers ? masked.replace("-", "") : masked;
              i += 12;
            } else { out += m[i]; i++; }
          }
          return out;
        }
        const before = text[offset - 1] || "";
        const after = text[offset + 12] || "";
        const letterAdjacent = /[A-Za-z]/.test(before + after);
        if (letterAdjacent && !known.has(m)) return m;
        const out = mask(m);
        // CloudFormation logical IDs allow only letters and digits.
        return alphanumericIdentifiers && letterAdjacent ? out.replace("-", "") : out;
      };
      return text.replace(/\d{12,}/g, maskRun);
    };
  }

  function hclStr(s) {
    return '"' + String(s).replace(/\\/g, "\\\\").replace(/"/g, '\\"').replace(/[$][{]/g, "$$" + "{").replace(/%[{]/g, "%%" + "{") + '"';
  }
  function hclVal(v, indent) {
    const pad = "  ".repeat(indent);
    if (v && typeof v === "object" && v.ref) return v.ref;
    if (typeof v === "boolean" || typeof v === "number") return String(v);
    if (Array.isArray(v)) return "[" + v.map((x) => hclVal(x, indent)).join(", ") + "]";
    if (v && typeof v === "object") {
      const ks = Object.keys(v);
      if (!ks.length) return "{}";
      return "{\n" + ks.map((k) => pad + "  " + (/^[A-Za-z_][A-Za-z0-9_]*$/.test(k) ? k : hclStr(k)) + " = " + hclVal(v[k], indent + 1)).join("\n") + "\n" + pad + "}";
    }
    return hclStr(v == null ? "" : v);
  }

  function buildTerraform(bundles, opts) {
    const o = opts || {};
    const redactor = makeRedactor(bundles, o.redact);
    const scopes = extractScopes(bundles, o);
    const files = {};
    const providerAlias = (s) => ident("acct_" + s.accountId + "_" + s.region);
    const addr = new Map();
    const ref = (id, attr) => (id && addr.has(id) ? { ref: addr.get(id) + (attr ? "." + attr : "") } : null);
    const refOrLit = (id, attr) => ref(id, attr) || id;

    let prov = "# " + HEADER_LINES.join("\n# ") + "\n\nterraform {\n  required_version = \">= 1.5.0\"\n  required_providers {\n    aws = {\n      source  = \"hashicorp/aws\"\n      version = \">= 5.0\"\n    }\n  }\n}\n";
    for (const s of scopes) {
      prov += "\n# Account " + s.accountId + (s.alias ? " (" + s.alias + ")" : "") + ", partition " + s.partition + "\n" +
        "provider \"aws\" {\n  alias  = \"" + providerAlias(s) + "\"\n  region = \"" + s.region + "\"\n" +
        "  # Use credentials for account " + s.accountId + " (for example: profile = \"...\"). The partition is derived from the region.\n}\n";
    }
    files["providers.tf"] = prov;
    const imports = [];
    const addImport = (to, id, provider) => { if (id) imports.push({ to, id, provider }); };

    for (const s of scopes) {
      const P = providerAlias(s);
      const dir = "";
      const pfx = ident(s.accountId + "-" + s.region) + "__";
      const provLine = "  provider = aws." + P + "\n";
      const shared = [];
      const instComments = [];
      const vpcFiles = new Map();
      const vpcIds = new Set(s.vpcs.map((v) => v.VpcId));
      const fileFor = (vpcId) => {
        if (vpcId && vpcIds.has(vpcId)) {
          if (!vpcFiles.has(vpcId)) vpcFiles.set(vpcId, []);
          return vpcFiles.get(vpcId);
        }
        return shared;
      };
      const subnetVpc = new Map(s.subnets.map((x) => [x.SubnetId, x.VpcId]));
      const emit = (list, type, nm, attrs, comments) => {
        let t = "";
        for (const c of comments || []) t += "# " + c + "\n";
        t += "resource \"" + type + "\" \"" + nm + "\" {\n" + provLine;
        for (const [k, v] of Object.entries(attrs)) {
          if (v === undefined || v === null) continue;
          if (Array.isArray(v) && v.length && v[0] && v[0].__block) {
            for (const b of v) {
              t += "  " + k + " {\n";
              for (const [bk, bv] of Object.entries(b)) if (bk !== "__block" && bv !== undefined && bv !== null) t += "    " + bk + " = " + hclVal(bv, 2) + "\n";
              t += "  }\n";
            }
            continue;
          }
          t += "  " + k + " = " + hclVal(v, 1) + "\n";
        }
        t += "}\n\n";
        list.push(t);
      };
      const name = (prefix, id) => ident(prefix + "_" + id);

      for (const v of s.vpcs) {
        const nm = name("vpc", v.VpcId);
        addr.set(v.VpcId, "aws_vpc." + nm);
        emit(fileFor(v.VpcId), "aws_vpc", nm, { cidr_block: v.CidrBlock, instance_tenancy: v.InstanceTenancy && v.InstanceTenancy !== "default" ? v.InstanceTenancy : undefined, tags: tagsMap(v.Tags) }, v.IsDefault ? ["Default VPC"] : []);
        addImport("aws_vpc." + nm, v.VpcId, P);
        for (const c of arr(v.CidrBlockAssociationSet)) {
          if (!c.CidrBlock || c.CidrBlock === v.CidrBlock) continue;
          const cn = name("vpc_cidr", c.AssociationId);
          emit(fileFor(v.VpcId), "aws_vpc_ipv4_cidr_block_association", cn, { vpc_id: ref(v.VpcId, "id"), cidr_block: c.CidrBlock });
          addImport("aws_vpc_ipv4_cidr_block_association." + cn, c.AssociationId, P);
        }
        for (const c of arr(v.Ipv6CidrBlockAssociationSet)) {
          if (!c.AssociationId) continue;
          const cn = name("vpc_ipv6", c.AssociationId);
          emit(fileFor(v.VpcId), "aws_vpc_ipv6_cidr_block_association", cn, {
            vpc_id: ref(v.VpcId, "id"),
            ipv6_cidr_block: c.Ipv6CidrBlock || undefined,
            assign_generated_ipv6_cidr_block: c.Ipv6CidrBlock ? undefined : true,
          }, ["Review IPv6 settings before importing."]);
          addImport("aws_vpc_ipv6_cidr_block_association." + cn, c.AssociationId, P);
        }
      }

      for (const sn of s.subnets) {
        const nm = name("subnet", sn.SubnetId);
        addr.set(sn.SubnetId, "aws_subnet." + nm);
        emit(fileFor(sn.VpcId), "aws_subnet", nm, {
          vpc_id: refOrLit(sn.VpcId, "id"),
          cidr_block: sn.CidrBlock || undefined,
          ipv6_cidr_block: sn.Ipv6CidrBlock || undefined,
          availability_zone: sn.AvailabilityZone || undefined,
          map_public_ip_on_launch: !!sn.MapPublicIpOnLaunch,
          tags: tagsMap(sn.Tags),
        });
        addImport("aws_subnet." + nm, sn.SubnetId, P);
      }

      for (const g of s.igws) {
        const vpcId = (arr(g.Attachments)[0] || {}).VpcId;
        const nm = name("igw", g.InternetGatewayId);
        addr.set(g.InternetGatewayId, "aws_internet_gateway." + nm);
        emit(fileFor(vpcId), "aws_internet_gateway", nm, { vpc_id: vpcId ? refOrLit(vpcId, "id") : undefined, tags: tagsMap(g.Tags) }, vpcId ? [] : ["Not attached to a VPC."]);
        addImport("aws_internet_gateway." + nm, g.InternetGatewayId, P);
      }
      for (const g of s.eigws) {
        const vpcId = (arr(g.Attachments)[0] || {}).VpcId;
        const nm = name("eigw", g.EgressOnlyInternetGatewayId);
        addr.set(g.EgressOnlyInternetGatewayId, "aws_egress_only_internet_gateway." + nm);
        emit(fileFor(vpcId), "aws_egress_only_internet_gateway", nm, { vpc_id: refOrLit(vpcId, "id"), tags: tagsMap(g.Tags) });
        addImport("aws_egress_only_internet_gateway." + nm, g.EgressOnlyInternetGatewayId, P);
      }

      const natAlloc = new Set();
      for (const ng of s.nats) for (const a of arr(ng.NatGatewayAddresses)) if (a.AllocationId) natAlloc.add(a.AllocationId);
      for (const e of s.eips) {
        if (!e.AllocationId) continue;
        const nm = name("eip", e.AllocationId);
        addr.set(e.AllocationId, "aws_eip." + nm);
        emit(shared, "aws_eip", nm, { domain: "vpc", tags: tagsMap(e.Tags) }, natAlloc.has(e.AllocationId) ? ["Used by a NAT gateway."] : []);
        addImport("aws_eip." + nm, e.AllocationId, P);
      }
      for (const ng of s.nats) {
        if (ng.State && ng.State !== "available") continue;
        const nm = name("nat", ng.NatGatewayId);
        addr.set(ng.NatGatewayId, "aws_nat_gateway." + nm);
        const alloc = (arr(ng.NatGatewayAddresses)[0] || {}).AllocationId;
        const priv = ng.ConnectivityType === "private";
        emit(fileFor(ng.VpcId), "aws_nat_gateway", nm, {
          subnet_id: refOrLit(ng.SubnetId, "id"),
          connectivity_type: priv ? "private" : undefined,
          allocation_id: !priv && alloc ? refOrLit(alloc, "allocation_id") : undefined,
          tags: tagsMap(ng.Tags),
        }, !priv && !alloc ? ["TODO: allocation_id was not collected for this public NAT gateway."] : []);
        addImport("aws_nat_gateway." + nm, ng.NatGatewayId, P);
      }

      for (const pl of s.prefixLists) {
        if (pl.OwnerId === "AWS") continue;
        const nm = name("pl", pl.PrefixListId);
        addr.set(pl.PrefixListId, "aws_ec2_managed_prefix_list." + nm);
        emit(shared, "aws_ec2_managed_prefix_list", nm, { name: pl.PrefixListName, address_family: pl.AddressFamily || "IPv4", max_entries: pl.MaxEntries || 1, tags: tagsMap(pl.Tags) },
          ["TODO: prefix list entries were not collected; review max_entries and add entry blocks."]);
        addImport("aws_ec2_managed_prefix_list." + nm, pl.PrefixListId, P);
      }

      for (const p of s.peerings) {
        const st = (p.Status && p.Status.Code) || "";
        if (["deleted", "rejected", "failed", "expired"].includes(st)) continue;
        const req = p.RequesterVpcInfo || {}, acc = p.AccepterVpcInfo || {};
        const localIsRequester = String(req.OwnerId) === s.accountId;
        if (!localIsRequester && String(acc.OwnerId) === s.accountId && (bundles || []).some((b) => String(b.accountId) === String(req.OwnerId))) continue; // emitted by requester
        const nm = name("pcx", p.VpcPeeringConnectionId);
        addr.set(p.VpcPeeringConnectionId, "aws_vpc_peering_connection." + nm);
        const crossAcct = req.OwnerId && acc.OwnerId && req.OwnerId !== acc.OwnerId;
        const comments = [];
        if (crossAcct) comments.push("Cross-account peering: peer_owner_id set. The accepter account " + acc.OwnerId + " must accept it.");
        if (!localIsRequester) comments.push("This account is the accepter; the requester side owns the connection.");
        emit(fileFor(localIsRequester ? req.VpcId : acc.VpcId), "aws_vpc_peering_connection", nm, {
          vpc_id: refOrLit(req.VpcId, "id"),
          peer_vpc_id: refOrLit(acc.VpcId, "id"),
          peer_owner_id: crossAcct ? acc.OwnerId : undefined,
          peer_region: req.Region && acc.Region && req.Region !== acc.Region ? acc.Region : undefined,
          auto_accept: crossAcct ? undefined : true,
          tags: tagsMap(p.Tags),
        }, comments);
        addImport("aws_vpc_peering_connection." + nm, p.VpcPeeringConnectionId, P);
      }

      for (const g of s.vgws) {
        const vpcId = (arr(g.VpcAttachments).find((a) => a.State !== "detached") || {}).VpcId;
        const nm = name("vgw", g.VpnGatewayId);
        addr.set(g.VpnGatewayId, "aws_vpn_gateway." + nm);
        emit(fileFor(vpcId), "aws_vpn_gateway", nm, { vpc_id: vpcId ? refOrLit(vpcId, "id") : undefined, amazon_side_asn: g.AmazonSideAsn ? String(g.AmazonSideAsn) : undefined, tags: tagsMap(g.Tags) });
        addImport("aws_vpn_gateway." + nm, g.VpnGatewayId, P);
      }
      for (const c of s.cgws) {
        if (c.State === "deleted") continue;
        const nm = name("cgw", c.CustomerGatewayId);
        addr.set(c.CustomerGatewayId, "aws_customer_gateway." + nm);
        emit(shared, "aws_customer_gateway", nm, { bgp_asn: String(c.BgpAsn || "65000"), ip_address: c.IpAddress, type: c.Type || "ipsec.1", device_name: c.DeviceName || undefined, tags: tagsMap(c.Tags) });
        addImport("aws_customer_gateway." + nm, c.CustomerGatewayId, P);
      }
      for (const v of s.vpns) {
        if (v.State === "deleted") continue;
        const nm = name("vpn", v.VpnConnectionId);
        addr.set(v.VpnConnectionId, "aws_vpn_connection." + nm);
        emit(shared, "aws_vpn_connection", nm, {
          customer_gateway_id: refOrLit(v.CustomerGatewayId, "id"),
          vpn_gateway_id: v.VpnGatewayId ? refOrLit(v.VpnGatewayId, "id") : undefined,
          transit_gateway_id: v.TransitGatewayId ? refOrLit(v.TransitGatewayId, "id") : undefined,
          type: v.Type || "ipsec.1",
          static_routes_only: v.Options && v.Options.StaticRoutesOnly ? true : undefined,
          tags: tagsMap(v.Tags),
        }, ["TODO: tunnel pre-shared keys are intentionally omitted. Set tunnel1_preshared_key / tunnel2_preshared_key only if you manage them outside this export.",
            "Tunnel options are not exported; add lifecycle ignore_changes if the plan shows tunnel drift."]);
        addImport("aws_vpn_connection." + nm, v.VpnConnectionId, P);
      }

      for (const t of s.tgws) {
        if (t.OwnerId && String(t.OwnerId) !== s.accountId) continue;
        if (t.State === "deleted") continue;
        const nm = name("tgw", t.TransitGatewayId);
        addr.set(t.TransitGatewayId, "aws_ec2_transit_gateway." + nm);
        const op = t.Options || {};
        emit(shared, "aws_ec2_transit_gateway", nm, {
          description: t.Description || undefined,
          amazon_side_asn: op.AmazonSideAsn || undefined,
          auto_accept_shared_attachments: op.AutoAcceptSharedAttachments || undefined,
          default_route_table_association: op.DefaultRouteTableAssociation || undefined,
          default_route_table_propagation: op.DefaultRouteTablePropagation || undefined,
          dns_support: op.DnsSupport || undefined,
          vpn_ecmp_support: op.VpnEcmpSupport || undefined,
          tags: tagsMap(t.Tags),
        });
        addImport("aws_ec2_transit_gateway." + nm, t.TransitGatewayId, P);
      }
      const vpcAttSubnets = new Map(s.tgwVpcAttachments.map((a) => [a.TransitGatewayAttachmentId, a]));
      for (const a of s.tgwAttachments) {
        if (a.State === "deleted" || a.State === "rejected" || a.State === "failed") continue;
        if (a.ResourceType !== "vpc") continue;
        const owner = String(a.ResourceOwnerId || s.accountId);
        if (owner !== s.accountId) continue; // the VPC owner account exports its own attachment
        const det = vpcAttSubnets.get(a.TransitGatewayAttachmentId) || {};
        const nm = name("tgw_att", a.TransitGatewayAttachmentId);
        addr.set(a.TransitGatewayAttachmentId, "aws_ec2_transit_gateway_vpc_attachment." + nm);
        const dop = det.Options || {};
        const sharedTgw = a.TransitGatewayOwnerId && String(a.TransitGatewayOwnerId) !== s.accountId;
        emit(fileFor(a.ResourceId), "aws_ec2_transit_gateway_vpc_attachment", nm, {
          transit_gateway_id: refOrLit(a.TransitGatewayId, "id"),
          vpc_id: refOrLit(a.ResourceId, "id"),
          subnet_ids: arr(det.SubnetIds).length ? arr(det.SubnetIds).map((id) => refOrLit(id, "id")) : { ref: "var." + nm + "_subnet_ids" },
          appliance_mode_support: dop.ApplianceModeSupport || undefined,
          dns_support: dop.DnsSupport || undefined,
          transit_gateway_default_route_table_association: false,
          transit_gateway_default_route_table_propagation: false,
          tags: tagsMap(a.Tags),
        }, [sharedTgw ? "TGW is owned by account " + a.TransitGatewayOwnerId + " and shared; the TGW owner manages route table associations." : "",
            "Default route table association/propagation are disabled here; explicit associations/propagations are exported separately.",
            arr(det.SubnetIds).length ? "" : "TODO: attachment subnet IDs were not collected. Set variable " + nm + "_subnet_ids before planning."].filter(Boolean));
        addImport("aws_ec2_transit_gateway_vpc_attachment." + nm, a.TransitGatewayAttachmentId, P);
        if (!arr(det.SubnetIds).length) {
          shared.push("variable \"" + nm + "_subnet_ids\" {\n  type        = list(string)\n  description = \"Subnet IDs for TGW attachment " + a.TransitGatewayAttachmentId + " (not collected; fill in before planning).\"\n}\n\n");
        }
      }
      for (const rt of s.tgwRouteTables) {
        if (rt.State === "deleted") continue;
        const nm = name("tgw_rt", rt.TransitGatewayRouteTableId);
        addr.set(rt.TransitGatewayRouteTableId, "aws_ec2_transit_gateway_route_table." + nm);
        emit(shared, "aws_ec2_transit_gateway_route_table", nm, { transit_gateway_id: refOrLit(rt.TransitGatewayId, "id"), tags: tagsMap(rt.Tags) },
          rt.DefaultAssociationRouteTable || rt.DefaultPropagationRouteTable ? ["Default TGW route table (created with the TGW). Import it; do not create a duplicate."] : []);
        addImport("aws_ec2_transit_gateway_route_table." + nm, rt.TransitGatewayRouteTableId, P);

        const routes = arr(s.tgwRoutes[rt.TransitGatewayRouteTableId] && s.tgwRoutes[rt.TransitGatewayRouteTableId].Routes);
        let ri = 0;
        for (const r of routes) {
          if (r.Type !== "static") continue;
          const att = (arr(r.TransitGatewayAttachments)[0] || {}).TransitGatewayAttachmentId;
          const dest = r.DestinationCidrBlock;
          if (!dest) continue;
          const nm2 = name("tgw_route", rt.TransitGatewayRouteTableId + "_" + (ri++));
          const blackhole = r.State === "blackhole" || !att;
          emit(shared, "aws_ec2_transit_gateway_route", nm2, {
            transit_gateway_route_table_id: ref(rt.TransitGatewayRouteTableId, "id"),
            destination_cidr_block: dest,
            transit_gateway_attachment_id: !blackhole ? refOrLit(att, "id") : undefined,
            blackhole: blackhole ? true : undefined,
          });
          addImport("aws_ec2_transit_gateway_route." + nm2, rt.TransitGatewayRouteTableId + "_" + dest, P);
        }
        for (const a of s.tgwAttachments) {
          if (a.Association && a.Association.TransitGatewayRouteTableId === rt.TransitGatewayRouteTableId && a.State !== "deleted") {
            const nm2 = name("tgw_rt_assoc", rt.TransitGatewayRouteTableId + "_" + a.TransitGatewayAttachmentId);
            emit(shared, "aws_ec2_transit_gateway_route_table_association", nm2, {
              transit_gateway_attachment_id: refOrLit(a.TransitGatewayAttachmentId, "id"),
              transit_gateway_route_table_id: ref(rt.TransitGatewayRouteTableId, "id"),
            }, addr.has(a.TransitGatewayAttachmentId) ? [] : ["Attachment " + a.TransitGatewayAttachmentId + " is exported by its owner account or is not a VPC attachment."]);
            addImport("aws_ec2_transit_gateway_route_table_association." + nm2, rt.TransitGatewayRouteTableId + "_" + a.TransitGatewayAttachmentId, P);
          }
        }
        const props = new Set();
        const explicit = s.tgwRtbPropagations && s.tgwRtbPropagations[rt.TransitGatewayRouteTableId];
        if (explicit) for (const p of arr(explicit.TransitGatewayRouteTablePropagations)) if (p.TransitGatewayAttachmentId) props.add(p.TransitGatewayAttachmentId);
        else for (const r of routes) if (r.Type === "propagated") for (const a of arr(r.TransitGatewayAttachments)) if (a.TransitGatewayAttachmentId) props.add(a.TransitGatewayAttachmentId);
        for (const attId of props) {
          const nm2 = name("tgw_rt_prop", rt.TransitGatewayRouteTableId + "_" + attId);
          emit(shared, "aws_ec2_transit_gateway_route_table_propagation", nm2, {
            transit_gateway_attachment_id: refOrLit(attId, "id"),
            transit_gateway_route_table_id: ref(rt.TransitGatewayRouteTableId, "id"),
          }, explicit ? [] : ["Inferred from propagated routes because propagation lists were not collected."]);
          addImport("aws_ec2_transit_gateway_route_table_propagation." + nm2, rt.TransitGatewayRouteTableId + "_" + attId, P);
        }
      }

      for (const ep of s.endpoints) {
        if (ep.State === "deleted") continue;
        const nm = name("vpce", ep.VpcEndpointId);
        addr.set(ep.VpcEndpointId, "aws_vpc_endpoint." + nm);
        const type = ep.VpcEndpointType || "Gateway";
        emit(fileFor(ep.VpcId), "aws_vpc_endpoint", nm, {
          vpc_id: refOrLit(ep.VpcId, "id"),
          service_name: ep.ServiceName,
          vpc_endpoint_type: type,
          subnet_ids: type !== "Gateway" ? arr(ep.SubnetIds).map((id) => refOrLit(id, "id")) : undefined,
          route_table_ids: type === "Gateway" ? arr(ep.RouteTableIds).map((id) => refOrLit(id, "id")) : undefined,
          security_group_ids: type === "Interface" ? arr(ep.Groups).map((g) => refOrLit(g.GroupId, "id")) : undefined,
          private_dns_enabled: type === "Interface" ? !!ep.PrivateDnsEnabled : undefined,
          tags: tagsMap(ep.Tags),
        });
        addImport("aws_vpc_endpoint." + nm, ep.VpcEndpointId, P);
      }

      for (const rt of s.routeTables) {
        const nm = name("rt", rt.RouteTableId);
        addr.set(rt.RouteTableId, "aws_route_table." + nm);
        const isMain = arr(rt.Associations).some((a) => a.Main);
        emit(fileFor(rt.VpcId), "aws_route_table", nm, { vpc_id: refOrLit(rt.VpcId, "id"), tags: tagsMap(rt.Tags) }, isMain ? ["Main route table for the VPC (created with the VPC). Import it."] : []);
        addImport("aws_route_table." + nm, rt.RouteTableId, P);
        for (const a of arr(rt.Associations)) {
          if (a.Main || !a.SubnetId) continue;
          const nm2 = name("rt_assoc", a.RouteTableAssociationId || (rt.RouteTableId + "_" + a.SubnetId));
          emit(fileFor(rt.VpcId), "aws_route_table_association", nm2, { subnet_id: refOrLit(a.SubnetId, "id"), route_table_id: ref(rt.RouteTableId, "id") });
          addImport("aws_route_table_association." + nm2, a.SubnetId + "/" + rt.RouteTableId, P);
        }
        let ri = 0;
        for (const r of arr(rt.Routes)) {
          if (r.GatewayId === "local") continue;
          const dest = r.DestinationCidrBlock || r.DestinationIpv6CidrBlock || r.DestinationPrefixListId;
          if (!dest) continue;
          const attrs = {
            route_table_id: ref(rt.RouteTableId, "id"),
            destination_cidr_block: r.DestinationCidrBlock || undefined,
            destination_ipv6_cidr_block: r.DestinationIpv6CidrBlock || undefined,
            destination_prefix_list_id: r.DestinationPrefixListId ? refOrLit(r.DestinationPrefixListId) : undefined,
          };
          const gw = r.GatewayId || "";
          if (gw.startsWith("eigw-")) attrs.egress_only_gateway_id = refOrLit(gw, "id");
          else if (gw.startsWith("vpce-")) attrs.vpc_endpoint_id = refOrLit(gw, "id");
          else if (gw) attrs.gateway_id = refOrLit(gw, "id");
          if (r.NatGatewayId) attrs.nat_gateway_id = refOrLit(r.NatGatewayId, "id");
          if (r.TransitGatewayId) attrs.transit_gateway_id = refOrLit(r.TransitGatewayId, "id");
          if (r.VpcPeeringConnectionId) attrs.vpc_peering_connection_id = refOrLit(r.VpcPeeringConnectionId, "id");
          if (r.NetworkInterfaceId) attrs.network_interface_id = r.NetworkInterfaceId;
          if (r.VpcEndpointId && !attrs.vpc_endpoint_id) attrs.vpc_endpoint_id = refOrLit(r.VpcEndpointId, "id");
          const nm2 = name("route", rt.RouteTableId + "_" + (ri++));
          emit(fileFor(rt.VpcId), "aws_route", nm2, attrs, r.State === "blackhole" ? ["Blackhole route (target missing)."] : []);
          const importDest = r.DestinationCidrBlock ? r.DestinationCidrBlock.replace("/", "_") : (r.DestinationIpv6CidrBlock ? r.DestinationIpv6CidrBlock.replace(/[/:]/g, "_") : r.DestinationPrefixListId);
          addImport("aws_route." + nm2, rt.RouteTableId + "_" + importDest, P);
        }
      }

      for (const acl of s.nacls) {
        const nm = name("nacl", acl.NetworkAclId);
        addr.set(acl.NetworkAclId, "aws_network_acl." + nm);
        const entries = arr(acl.Entries).filter((e) => e.RuleNumber !== 32767 && e.RuleNumber !== 32768);
        const mk = (egress) => entries.filter((e) => !!e.Egress === egress).map((e) => ({
          rule_no: e.RuleNumber,
          action: e.RuleAction,
          protocol: String(e.Protocol),
          cidr_block: e.CidrBlock || undefined,
          ipv6_cidr_block: e.Ipv6CidrBlock || undefined,
          from_port: e.PortRange ? e.PortRange.From : 0,
          to_port: e.PortRange ? e.PortRange.To : 0,
          icmp_type: e.IcmpTypeCode ? e.IcmpTypeCode.Type : undefined,
          icmp_code: e.IcmpTypeCode ? e.IcmpTypeCode.Code : undefined,
        }));
        const subnetIds = acl.IsDefault ? [] : arr(acl.Associations).map((a) => a.SubnetId).filter(Boolean).map((id) => refOrLit(id, "id"));
        const blockText = (k, list) => list.map((b) => "  " + k + " {\n" + Object.entries(b).filter(([, bv]) => bv !== undefined).map(([bk, bv]) => "    " + bk + " = " + hclVal(bv, 2)).join("\n") + "\n  }\n").join("");
        const t = (acl.IsDefault ? "# Default network ACL (created with the VPC). Import it.\n" : "") +
          "resource \"aws_network_acl\" \"" + nm + "\" {\n" + provLine +
          "  vpc_id = " + hclVal(refOrLit(acl.VpcId, "id"), 1) + "\n" +
          (subnetIds.length ? "  subnet_ids = " + hclVal(subnetIds, 1) + "\n" : "") +
          blockText("ingress", mk(false)) + blockText("egress", mk(true)) +
          "  tags = " + hclVal(tagsMap(acl.Tags), 1) + "\n}\n\n";
        fileFor(acl.VpcId).push(t);
        addImport("aws_network_acl." + nm, acl.NetworkAclId, P);
      }

      for (const sg of s.sgs) {
        const nm = name("sg", sg.GroupId);
        addr.set(sg.GroupId, "aws_security_group." + nm);
        emit(fileFor(sg.VpcId), "aws_security_group", nm, {
          name: sg.GroupName === "default" ? undefined : sg.GroupName,
          description: sg.Description || undefined,
          vpc_id: sg.VpcId ? refOrLit(sg.VpcId, "id") : undefined,
          tags: tagsMap(sg.Tags),
        }, [sg.GroupName === "default" ? "Default security group (created with the VPC). Import it." : "", "Rules are separate aws_vpc_security_group_*_rule resources."].filter(Boolean));
        addImport("aws_security_group." + nm, sg.GroupId, P);
        let idx = 0;
        for (const [dir, perms] of [["ingress", arr(sg.IpPermissions)], ["egress", arr(sg.IpPermissionsEgress)]]) {
          for (const p of perms) {
            const targets = [];
            for (const r of arr(p.IpRanges)) targets.push({ cidr_ipv4: r.CidrIp, description: r.Description || undefined });
            for (const r of arr(p.Ipv6Ranges)) targets.push({ cidr_ipv6: r.CidrIpv6, description: r.Description || undefined });
            for (const r of arr(p.PrefixListIds)) targets.push({ prefix_list_id: refOrLit(r.PrefixListId), description: r.Description || undefined });
            for (const r of arr(p.UserIdGroupPairs)) targets.push({ referenced_security_group_id: refOrLit(r.GroupId, "id"), description: r.Description || undefined });
            if (!targets.length && String(p.IpProtocol) === "-1") targets.push({});
            for (const t of targets) {
              const nm2 = name("sg_" + dir, sg.GroupId + "_" + (idx++));
              const proto = String(p.IpProtocol);
              emit(fileFor(sg.VpcId), dir === "ingress" ? "aws_vpc_security_group_ingress_rule" : "aws_vpc_security_group_egress_rule", nm2, Object.assign({
                security_group_id: ref(sg.GroupId, "id"),
                ip_protocol: proto,
                from_port: proto === "-1" ? undefined : p.FromPort,
                to_port: proto === "-1" ? undefined : p.ToPort,
              }, t));
            }
          }
        }
      }

      for (const re of s.resolverEndpoints) {
        const nm = name("resolver_ep", re.Id);
        addr.set(re.Id, "aws_route53_resolver_endpoint." + nm);
        emit(shared, "aws_route53_resolver_endpoint", nm, {
          name: re.Name || undefined,
          direction: re.Direction,
          security_group_ids: arr(re.SecurityGroupIds).map((id) => refOrLit(id, "id")),
        }, ["TODO: endpoint IP addresses (subnets) need ip_address blocks; they were not collected."]);
        addImport("aws_route53_resolver_endpoint." + nm, re.Id, P);
      }
      for (const rr of s.resolverRules) {
        if (rr.RuleType === "SYSTEM" || rr.RuleType === "RECURSIVE") continue;
        const nm = name("resolver_rule", rr.Id);
        addr.set(rr.Id, "aws_route53_resolver_rule." + nm);
        emit(shared, "aws_route53_resolver_rule", nm, {
          domain_name: rr.DomainName,
          rule_type: rr.RuleType || "FORWARD",
          resolver_endpoint_id: rr.ResolverEndpointId ? refOrLit(rr.ResolverEndpointId, "id") : undefined,
          target_ip: arr(rr.TargetIps).map((t) => ({ __block: true, ip: t.Ip, port: t.Port || undefined })),
        });
        addImport("aws_route53_resolver_rule." + nm, rr.Id, P);
      }
      for (const ra of s.resolverAssocs) {
        if (!addr.has(ra.ResolverRuleId)) continue;
        const nm = name("resolver_assoc", ra.Id);
        emit(fileFor(ra.VPCId), "aws_route53_resolver_rule_association", nm, { resolver_rule_id: ref(ra.ResolverRuleId, "id"), vpc_id: refOrLit(ra.VPCId, "id") });
        addImport("aws_route53_resolver_rule_association." + nm, ra.Id, P);
      }

      // Load balancers (ALB / NLB / GWLB), target groups and listeners
      const lbAddr = new Map();
      for (const lb of s.loadBalancers) {
        if (!arr(lb.AvailabilityZones).some((z) => z && z.SubnetId)) {
          fileFor(lb.VpcId).push("# Load balancer " + lb.LoadBalancerName + " (" + (lb.Type || "") + ") omitted: the collected data has no subnet mappings.\n\n");
          continue;
        }
        const nm = name("lb", lb.LoadBalancerName || lb.LoadBalancerArn);
        lbAddr.set(lb.LoadBalancerArn, "aws_lb." + nm);
        const subnets = arr(lb.AvailabilityZones).map((z) => z.SubnetId).filter(Boolean);
        emit(fileFor(lb.VpcId), "aws_lb", nm, {
          name: lb.LoadBalancerName,
          load_balancer_type: lb.Type || "application",
          internal: lb.Scheme ? lb.Scheme === "internal" : undefined,
          subnets: subnets.length ? subnets.map((x) => refOrLit(x)) : undefined,
          security_groups: lb.Type !== "gateway" && arr(lb.SecurityGroups).length ? arr(lb.SecurityGroups) : undefined,
          tags: tagsMap(lb.Tags),
        }, ["ARN " + lb.LoadBalancerArn]);
        addImport("aws_lb." + nm, lb.LoadBalancerArn, P);
      }
      const tgAddr = new Map();
      for (const tg of s.targetGroups) {
        const nm = name("tg", tg.TargetGroupName || tg.TargetGroupArn);
        tgAddr.set(tg.TargetGroupArn, "aws_lb_target_group." + nm);
        const geneve = tg.Protocol === "GENEVE";
        emit(fileFor(tg.VpcId), "aws_lb_target_group", nm, {
          name: tg.TargetGroupName,
          port: tg.Port !== undefined && tg.Port !== null ? tg.Port : (geneve ? 6081 : undefined),
          protocol: tg.Protocol || undefined,
          target_type: tg.TargetType || undefined,
          vpc_id: tg.VpcId ? refOrLit(tg.VpcId) : undefined,
          tags: tagsMap(tg.Tags),
        }, ["ARN " + tg.TargetGroupArn, "Registered targets are not exported (they are runtime attachments)."]);
        addImport("aws_lb_target_group." + nm, tg.TargetGroupArn, P);
      }
      for (const [lbArn, lObj] of Object.entries(s.listenersByLb || {})) {
        for (const ls of arr(lObj && lObj.Listeners)) {
          if (!ls || !ls.ListenerArn) continue;
          const nm = name("listener", (ls.Protocol || "") + "_" + (ls.Port || "") + "_" + ls.ListenerArn.split("/").slice(-1)[0]);
          const fwd = arr(ls.DefaultActions).find((a) => a && a.Type === "forward");
          const tgArn = fwd && (fwd.TargetGroupArn || (fwd.ForwardConfig && arr(fwd.ForwardConfig.TargetGroups)[0] && arr(fwd.ForwardConfig.TargetGroups)[0].TargetGroupArn));
          const lb = s.loadBalancers.find((x) => x.LoadBalancerArn === lbArn);
          emit(fileFor(lb && lb.VpcId), "aws_lb_listener", nm, {
            load_balancer_arn: lbAddr.has(lbArn) ? { ref: lbAddr.get(lbArn) + ".arn" } : lbArn,
            port: ls.Port,
            protocol: ls.Protocol || undefined,
            default_action: [{ __block: true, type: (arr(ls.DefaultActions)[0] && arr(ls.DefaultActions)[0].Type) || "forward", target_group_arn: tgArn ? (tgAddr.has(tgArn) ? { ref: tgAddr.get(tgArn) + ".arn" } : tgArn) : undefined }],
          }, ["Listener " + ls.ListenerArn]);
          addImport("aws_lb_listener." + nm, ls.ListenerArn, P);
        }
      }
      for (const clb of s.classicLbs) {
        const nm = name("clb", clb.LoadBalancerName);
        emit(fileFor(clb.VPCId), "aws_elb", nm, {
          name: clb.LoadBalancerName,
          internal: clb.Scheme ? clb.Scheme === "internal" : undefined,
          subnets: arr(clb.Subnets).length ? arr(clb.Subnets).map((x) => refOrLit(x)) : undefined,
          security_groups: arr(clb.SecurityGroups).length ? arr(clb.SecurityGroups) : undefined,
          listener: arr(clb.ListenerDescriptions).map((d) => { const l = d.Listener || d; return { __block: true, instance_port: l.InstancePort, instance_protocol: l.InstanceProtocol, lb_port: l.LoadBalancerPort, lb_protocol: l.Protocol }; }),
          tags: tagsMap(clb.Tags),
        }, ["Classic Load Balancer"]);
        addImport("aws_elb." + nm, clb.LoadBalancerName, P);
      }

      if (s.instances.length) {
        let t = "# EC2 instances in " + s.accountId + " / " + s.region + " (reference only; not managed by this export)\n";
        for (const i of s.instances) {
          t += "# - " + i.InstanceId + " " + (tagName(i.Tags) || "") + " type=" + (i.InstanceType || "") + " vpc=" + (i.VpcId || "") + " subnet=" + (i.SubnetId || "") +
            " source_dest_check=" + String(i.SourceDestCheck) + " image=" + (i.ImageId || "") + "\n";
        }
        instComments.push(t + "\n");
      }

      const banner = "# Account " + s.accountId + (s.alias ? " (" + s.alias + ")" : "") + " / " + s.region + " / " + s.partition + "\n\n";
      files[dir + pfx + "shared.tf"] = banner + shared.join("") + instComments.join("");
      for (const [vpcId, list] of vpcFiles) files[dir + pfx + ident(vpcId) + ".tf"] = banner + "# VPC " + vpcId + "\n\n" + list.join("");
    }

    let imp = "# Import blocks map generated resources to existing AWS resources.\n# Run: terraform plan   (do not apply until reviewed)\n# Security group rules have no import IDs because describe-security-groups does not return rule IDs.\n\n";
    for (const i of imports) imp += "import {\n  to = " + i.to + "\n  id = " + hclStr(i.id) + "\n  provider = aws." + i.provider + "\n}\n\n";
    files["imports.tf"] = imp;
    files["README.md"] = "# " + HEADER_LINES.join("\n") + "\n\nAll .tf files sit in one folder so terraform validate and terraform plan see them together. File names start with <account>-<region>__; shared resources (TGW, VPN, prefix lists, EIPs) are in *__shared.tf and each VPC has its own file.\n\nNot exported: DHCP options (not collected), Direct Connect, Network Firewall, RAM shares, prefix list entries, Resolver endpoint IP addresses.\n";

    const out = {};
    for (const [k, v] of Object.entries(files)) out[redactor(k)] = redactor(v);
    return { files: out };
  }


  // ---------------- CloudFormation (YAML) ----------------
  function yq(v) {
    const s = String(v);
    if (s === "" || /^[\s]|[\s]$/.test(s) || /[:#\[\]{},&*!|>'"%@\x60]/.test(s) || /^(true|false|null|yes|no|on|off|~)$/i.test(s) || /^[-+]?(\d+\.?\d*|\.\d+)([eE][-+]?\d+)?$/.test(s) || /^0\d/.test(s)) {
      return JSON.stringify(s);
    }
    return s;
  }
  function yval(v, indent) {
    const pad = "  ".repeat(indent);
    if (v && typeof v === "object" && v.ref) return v.ref;
    if (v && typeof v === "object" && v.fn) return v.fn;
    if (typeof v === "boolean" || typeof v === "number") return String(v);
    if (Array.isArray(v)) {
      if (!v.length) return "[]";
      return "\n" + v.map((x) => {
        const t = yval(x, indent + 1);
        if (t.startsWith("\n")) {
          const ls = t.slice(1).split("\n");
          return pad + "- " + ls[0].slice((indent + 1) * 2) + "\n" + ls.slice(1).join("\n");
        }
        return pad + "- " + t;
      }).join("\n");
    }
    if (v && typeof v === "object") {
      const ks = Object.keys(v).filter((k) => v[k] !== undefined && v[k] !== null);
      if (!ks.length) return "{}";
      return "\n" + ks.map((k) => pad + k + ": " + yval(v[k], indent + 1)).join("\n");
    }
    return yq(v == null ? "" : v);
  }
  const Ref = (id) => ({ ref: "!Ref " + id });
  const GetAtt = (id, a) => ({ fn: "!GetAtt " + id + "." + a });

  function buildCloudFormation(bundles, opts) {
    const o = opts || {};
    const redactor = makeRedactor(bundles, o.redact, true);
    const scopes = extractScopes(bundles, o);
    const files = {};
    const mapping = [];
    // Global address map: AWS id -> { logical, scope }
    const addr = new Map();
    const scopeKey = (s) => s.accountId + "/" + s.region;
    const used = new Set();
    const L = (prefix, id) => {
      let base = logical(prefix + id);
      let n = base, i = 2;
      while (used.has(n)) n = base + "X" + (i++);
      used.add(n);
      return n;
    };
    // First pass: assign logical IDs
    for (const s of scopes) {
      const put = (id, prefix) => { if (id && !addr.has(id)) addr.set(id, { logical: L(prefix, id), scope: scopeKey(s) }); };
      s.vpcs.forEach((v) => put(v.VpcId, "Vpc"));
      s.subnets.forEach((v) => put(v.SubnetId, "Subnet"));
      s.igws.forEach((v) => put(v.InternetGatewayId, "Igw"));
      s.eigws.forEach((v) => put(v.EgressOnlyInternetGatewayId, "Eigw"));
      s.nats.forEach((v) => put(v.NatGatewayId, "Nat"));
      s.eips.forEach((v) => put(v.AllocationId, "Eip"));
      s.routeTables.forEach((v) => put(v.RouteTableId, "Rtb"));
      s.tgws.filter((t) => !t.OwnerId || String(t.OwnerId) === s.accountId).forEach((v) => put(v.TransitGatewayId, "Tgw"));
      s.tgwAttachments.filter((a) => a.ResourceType === "vpc" && String(a.ResourceOwnerId || s.accountId) === s.accountId).forEach((v) => put(v.TransitGatewayAttachmentId, "TgwAtt"));
      s.tgwRouteTables.forEach((v) => put(v.TransitGatewayRouteTableId, "TgwRtb"));
      s.peerings.forEach((v) => put(v.VpcPeeringConnectionId, "Pcx"));
      s.vgws.forEach((v) => put(v.VpnGatewayId, "Vgw"));
      s.cgws.forEach((v) => put(v.CustomerGatewayId, "Cgw"));
      s.vpns.forEach((v) => put(v.VpnConnectionId, "Vpn"));
      s.nacls.forEach((v) => put(v.NetworkAclId, "Nacl"));
      s.sgs.forEach((v) => put(v.GroupId, "Sg"));
      s.endpoints.forEach((v) => put(v.VpcEndpointId, "Vpce"));
      s.loadBalancers.forEach((v) => put(v.LoadBalancerArn, "Lb"));
      s.targetGroups.forEach((v) => put(v.TargetGroupArn, "Tg"));
      for (const lObj of Object.values(s.listenersByLb || {})) for (const ls of arr(lObj && lObj.Listeners)) if (ls && ls.ListenerArn) put(ls.ListenerArn, "Listener");
      s.classicLbs.forEach((v) => put("classic:" + v.LoadBalancerName, "Clb"));
    }
    const refId = (s, id) => {
      const a = id && addr.get(id);
      return a && a.scope === scopeKey(s) ? Ref(a.logical) : id;
    };
    const tagsY = (tags) => Object.entries(tagsMap(tags)).sort().map(([Key, Value]) => ({ Key, Value }));

    for (const s of scopes) {
      const resources = [];
      const params = [];
      const notes = [];
      const add = (id, type, props, comments, importId) => {
        const a = addr.get(id);
        if (!a) return;
        resources.push({ logical: a.logical, type, props, comments: comments || [], awsId: id });
        if (importId !== null) mapping.push({ account: s.accountId, region: s.region, ResourceType: type, LogicalResourceId: a.logical, ResourceIdentifier: importId || id });
      };
      for (const lb of s.loadBalancers) {
        if (!arr(lb.AvailabilityZones).some((z) => z && z.SubnetId)) { notes.push("Load balancer " + lb.LoadBalancerName + " omitted: no subnet mappings collected."); continue; }
        const subs = arr(lb.AvailabilityZones).map((z) => z.SubnetId).filter(Boolean).map((x) => refId(s, x));
        add(lb.LoadBalancerArn, "AWS::ElasticLoadBalancingV2::LoadBalancer", {
          Name: lb.LoadBalancerName, Type: lb.Type || undefined, Scheme: lb.Scheme || undefined,
          Subnets: subs.length ? subs : undefined,
          SecurityGroups: lb.Type !== "gateway" && arr(lb.SecurityGroups).length ? arr(lb.SecurityGroups).map((x) => refId(s, x)) : undefined,
          Tags: tagsY(lb.Tags),
        }, [], lb.LoadBalancerArn);
      }
      for (const tg of s.targetGroups) {
        const geneve = tg.Protocol === "GENEVE";
        add(tg.TargetGroupArn, "AWS::ElasticLoadBalancingV2::TargetGroup", {
          Name: tg.TargetGroupName, Port: tg.Port !== undefined && tg.Port !== null ? tg.Port : (geneve ? 6081 : undefined), Protocol: tg.Protocol || undefined,
          TargetType: tg.TargetType || undefined, VpcId: tg.VpcId ? refId(s, tg.VpcId) : undefined, Tags: tagsY(tg.Tags),
        }, ["Registered targets are not exported."], tg.TargetGroupArn);
      }
      for (const [lbArn, lObj] of Object.entries(s.listenersByLb || {})) {
        for (const ls of arr(lObj && lObj.Listeners)) {
          if (!ls || !ls.ListenerArn) continue;
          const acts = arr(ls.DefaultActions).map((a) => {
            const tgArn = a.TargetGroupArn || (a.ForwardConfig && arr(a.ForwardConfig.TargetGroups)[0] && arr(a.ForwardConfig.TargetGroups)[0].TargetGroupArn);
            return { Type: a.Type || "forward", TargetGroupArn: tgArn ? refId(s, tgArn) : undefined };
          });
          add(ls.ListenerArn, "AWS::ElasticLoadBalancingV2::Listener", {
            LoadBalancerArn: refId(s, lbArn), Port: ls.Port, Protocol: ls.Protocol || undefined,
            DefaultActions: acts.length ? acts : [{ Type: "forward" }],
          }, [], ls.ListenerArn);
        }
      }
      for (const clb of s.classicLbs) {
        add("classic:" + clb.LoadBalancerName, "AWS::ElasticLoadBalancing::LoadBalancer", {
          LoadBalancerName: clb.LoadBalancerName, Scheme: clb.Scheme || undefined,
          Subnets: arr(clb.Subnets).length ? arr(clb.Subnets).map((x) => refId(s, x)) : undefined,
          SecurityGroups: arr(clb.SecurityGroups).length ? arr(clb.SecurityGroups).map((x) => refId(s, x)) : undefined,
          Listeners: arr(clb.ListenerDescriptions).map((d) => { const l = d.Listener || d; return { Protocol: l.Protocol, LoadBalancerPort: String(l.LoadBalancerPort), InstanceProtocol: l.InstanceProtocol, InstancePort: String(l.InstancePort) }; }),
          Tags: tagsY(clb.Tags),
        }, ["Classic Load Balancer"], clb.LoadBalancerName);
      }
      for (const v of s.vpcs) {
        add(v.VpcId, "AWS::EC2::VPC", { CidrBlock: v.CidrBlock, Tags: tagsY(v.Tags) }, v.IsDefault ? ["Default VPC"] : [], v.VpcId);
      }
      for (const sn of s.subnets) {
        add(sn.SubnetId, "AWS::EC2::Subnet", { VpcId: refId(s, sn.VpcId), CidrBlock: sn.CidrBlock || undefined, AvailabilityZone: sn.AvailabilityZone || undefined, MapPublicIpOnLaunch: !!sn.MapPublicIpOnLaunch, Tags: tagsY(sn.Tags) }, [], sn.SubnetId);
      }
      for (const g of s.igws) {
        const vpcId = (arr(g.Attachments)[0] || {}).VpcId;
        add(g.InternetGatewayId, "AWS::EC2::InternetGateway", { Tags: tagsY(g.Tags) }, [], g.InternetGatewayId);
        if (vpcId && addr.has(g.InternetGatewayId)) {
          const lid = L("IgwAtt", g.InternetGatewayId);
          resources.push({ logical: lid, type: "AWS::EC2::VPCGatewayAttachment", props: { VpcId: refId(s, vpcId), InternetGatewayId: refId(s, g.InternetGatewayId) }, comments: [], awsId: g.InternetGatewayId + "|" + vpcId });
          mapping.push({ account: s.accountId, region: s.region, ResourceType: "AWS::EC2::VPCGatewayAttachment", LogicalResourceId: lid, ResourceIdentifier: { InternetGatewayId: g.InternetGatewayId, VpcId: vpcId } });
        }
      }
      for (const g of s.eigws) {
        const vpcId = (arr(g.Attachments)[0] || {}).VpcId;
        add(g.EgressOnlyInternetGatewayId, "AWS::EC2::EgressOnlyInternetGateway", { VpcId: refId(s, vpcId) }, [], g.EgressOnlyInternetGatewayId);
      }
      for (const ng of s.nats) {
        if (ng.State && ng.State !== "available") continue;
        const alloc = (arr(ng.NatGatewayAddresses)[0] || {}).AllocationId;
        const natComments = [];
        let allocVal = alloc;
        if (ng.ConnectivityType !== "private" && !alloc && addr.has(ng.NatGatewayId)) {
          const pn = addr.get(ng.NatGatewayId).logical + "AllocationId";
          params.push({ name: pn, type: "String", desc: "Elastic IP allocation ID for NAT gateway " + ng.NatGatewayId + " (not collected)." });
          allocVal = { fn: "!Ref " + pn };
          natComments.push("TODO: EIP allocation ID was not collected; supply the parameter.");
        }
        add(ng.NatGatewayId, "AWS::EC2::NatGateway", { SubnetId: refId(s, ng.SubnetId), ConnectivityType: ng.ConnectivityType === "private" ? "private" : undefined, AllocationId: ng.ConnectivityType === "private" ? undefined : allocVal }, natComments, ng.NatGatewayId);
      }
      for (const rt of s.routeTables) {
        const isMain = arr(rt.Associations).some((a) => a.Main);
        add(rt.RouteTableId, "AWS::EC2::RouteTable", { VpcId: refId(s, rt.VpcId), Tags: tagsY(rt.Tags) }, isMain ? ["Main route table (created with the VPC). Import it."] : [], rt.RouteTableId);
        for (const a of arr(rt.Associations)) {
          if (a.Main || !a.SubnetId) continue;
          const lid = L("RtbAssoc", a.RouteTableAssociationId || (rt.RouteTableId + a.SubnetId));
          resources.push({ logical: lid, type: "AWS::EC2::SubnetRouteTableAssociation", props: { SubnetId: refId(s, a.SubnetId), RouteTableId: refId(s, rt.RouteTableId) }, comments: [], awsId: a.RouteTableAssociationId });
          mapping.push({ account: s.accountId, region: s.region, ResourceType: "AWS::EC2::SubnetRouteTableAssociation", LogicalResourceId: lid, ResourceIdentifier: a.RouteTableAssociationId || "" });
        }
        for (const r of arr(rt.Routes)) {
          if (r.GatewayId === "local") continue;
          const dest = r.DestinationCidrBlock || r.DestinationIpv6CidrBlock || r.DestinationPrefixListId;
          if (!dest) continue;
          const props = { RouteTableId: refId(s, rt.RouteTableId) };
          if (r.DestinationCidrBlock) props.DestinationCidrBlock = r.DestinationCidrBlock;
          else if (r.DestinationIpv6CidrBlock) props.DestinationIpv6CidrBlock = r.DestinationIpv6CidrBlock;
          else props.DestinationPrefixListId = r.DestinationPrefixListId;
          const gw = r.GatewayId || "";
          if (gw.startsWith("eigw-")) props.EgressOnlyInternetGatewayId = refId(s, gw);
          else if (gw.startsWith("vpce-")) props.VpcEndpointId = refId(s, gw);
          else if (gw) props.GatewayId = refId(s, gw);
          if (r.NatGatewayId) props.NatGatewayId = refId(s, r.NatGatewayId);
          if (r.TransitGatewayId) props.TransitGatewayId = refId(s, r.TransitGatewayId);
          if (r.VpcPeeringConnectionId) props.VpcPeeringConnectionId = refId(s, r.VpcPeeringConnectionId);
          if (r.NetworkInterfaceId) props.NetworkInterfaceId = r.NetworkInterfaceId;
          const lid = L("Route", rt.RouteTableId + dest);
          resources.push({ logical: lid, type: "AWS::EC2::Route", props, comments: r.State === "blackhole" ? ["Blackhole route (target missing)."] : [], awsId: rt.RouteTableId + "_" + dest });
        }
      }
      for (const t of s.tgws) {
        if (t.OwnerId && String(t.OwnerId) !== s.accountId) continue;
        const op = t.Options || {};
        add(t.TransitGatewayId, "AWS::EC2::TransitGateway", {
          Description: t.Description || undefined, AmazonSideAsn: op.AmazonSideAsn || undefined,
          AutoAcceptSharedAttachments: op.AutoAcceptSharedAttachments, DefaultRouteTableAssociation: op.DefaultRouteTableAssociation,
          DefaultRouteTablePropagation: op.DefaultRouteTablePropagation, DnsSupport: op.DnsSupport, VpnEcmpSupport: op.VpnEcmpSupport,
          Tags: tagsY(t.Tags),
        }, [], t.TransitGatewayId);
      }
      const detById = new Map(s.tgwVpcAttachments.map((a) => [a.TransitGatewayAttachmentId, a]));
      for (const a of s.tgwAttachments) {
        if (a.ResourceType !== "vpc" || ["deleted", "rejected", "failed"].includes(a.State)) continue;
        if (String(a.ResourceOwnerId || s.accountId) !== s.accountId) continue;
        const det = detById.get(a.TransitGatewayAttachmentId) || {};
        let subnetIds = arr(det.SubnetIds).map((id) => refId(s, id));
        const comments = ["CloudFormation cannot set TGW route table association/propagation on the attachment; manage those separately."];
        if (!subnetIds.length && addr.has(a.TransitGatewayAttachmentId)) {
          const pn = addr.get(a.TransitGatewayAttachmentId).logical + "SubnetIds";
          params.push({ name: pn, desc: "Comma-separated subnet IDs for TGW attachment " + a.TransitGatewayAttachmentId + " (not collected)." });
          subnetIds = { fn: "!Ref " + pn };
          comments.push("TODO: attachment subnet IDs were not collected; supply the parameter.");
        }
        if (a.TransitGatewayOwnerId && String(a.TransitGatewayOwnerId) !== s.accountId) comments.push("TGW owned by account " + a.TransitGatewayOwnerId + " (shared).");
        add(a.TransitGatewayAttachmentId, "AWS::EC2::TransitGatewayAttachment", {
          TransitGatewayId: refId(s, a.TransitGatewayId), VpcId: refId(s, a.ResourceId), SubnetIds: subnetIds,
          Tags: tagsY(a.Tags),
        }, comments, a.TransitGatewayAttachmentId);
      }
      for (const rt of s.tgwRouteTables) {
        add(rt.TransitGatewayRouteTableId, "AWS::EC2::TransitGatewayRouteTable", { TransitGatewayId: refId(s, rt.TransitGatewayId), Tags: tagsY(rt.Tags) },
          rt.DefaultAssociationRouteTable || rt.DefaultPropagationRouteTable ? ["Default TGW route table. Import it."] : [], rt.TransitGatewayRouteTableId);
      }
      for (const p of s.peerings) {
        const st = (p.Status && p.Status.Code) || "";
        if (["deleted", "rejected", "failed", "expired"].includes(st)) continue;
        const req = p.RequesterVpcInfo || {}, acc = p.AccepterVpcInfo || {};
        const localReq = String(req.OwnerId) === s.accountId;
        if (!localReq && String(acc.OwnerId) === s.accountId && (bundles || []).some((b) => String(b.accountId) === String(req.OwnerId))) continue;
        const cross = req.OwnerId && acc.OwnerId && req.OwnerId !== acc.OwnerId;
        add(p.VpcPeeringConnectionId, "AWS::EC2::VPCPeeringConnection", {
          VpcId: refId(s, req.VpcId), PeerVpcId: refId(s, acc.VpcId), PeerOwnerId: cross ? String(acc.OwnerId) : undefined,
          PeerRegion: req.Region && acc.Region && req.Region !== acc.Region ? acc.Region : undefined, Tags: tagsY(p.Tags),
        }, cross ? ["Cross-account peering; the accepter must accept it."] : [], p.VpcPeeringConnectionId);
      }
      for (const g of s.vgws) {
        const vpcId = (arr(g.VpcAttachments).find((a) => a.State !== "detached") || {}).VpcId;
        add(g.VpnGatewayId, "AWS::EC2::VPNGateway", { Type: "ipsec.1", AmazonSideAsn: g.AmazonSideAsn || undefined, Tags: tagsY(g.Tags) }, [], g.VpnGatewayId);
        if (vpcId && addr.has(g.VpnGatewayId)) {
          const lid = L("VgwAtt", g.VpnGatewayId);
          resources.push({ logical: lid, type: "AWS::EC2::VPCGatewayAttachment", props: { VpcId: refId(s, vpcId), VpnGatewayId: refId(s, g.VpnGatewayId) }, comments: [], awsId: g.VpnGatewayId });
        }
      }
      for (const c of s.cgws) {
        if (c.State === "deleted") continue;
        add(c.CustomerGatewayId, "AWS::EC2::CustomerGateway", { BgpAsn: Number(c.BgpAsn || 65000), IpAddress: c.IpAddress, Type: c.Type || "ipsec.1", Tags: tagsY(c.Tags) }, [], c.CustomerGatewayId);
      }
      for (const v of s.vpns) {
        if (v.State === "deleted") continue;
        add(v.VpnConnectionId, "AWS::EC2::VPNConnection", {
          CustomerGatewayId: refId(s, v.CustomerGatewayId), VpnGatewayId: v.VpnGatewayId ? refId(s, v.VpnGatewayId) : undefined,
          TransitGatewayId: v.TransitGatewayId ? refId(s, v.TransitGatewayId) : undefined, Type: v.Type || "ipsec.1",
          StaticRoutesOnly: v.Options && v.Options.StaticRoutesOnly ? true : undefined, Tags: tagsY(v.Tags),
        }, ["TODO: tunnel pre-shared keys are intentionally omitted."], v.VpnConnectionId);
      }
      for (const ep of s.endpoints) {
        if (ep.State === "deleted") continue;
        const type = ep.VpcEndpointType || "Gateway";
        add(ep.VpcEndpointId, "AWS::EC2::VPCEndpoint", {
          VpcId: refId(s, ep.VpcId), ServiceName: ep.ServiceName, VpcEndpointType: type,
          SubnetIds: type !== "Gateway" ? arr(ep.SubnetIds).map((id) => refId(s, id)) : undefined,
          RouteTableIds: type === "Gateway" ? arr(ep.RouteTableIds).map((id) => refId(s, id)) : undefined,
          SecurityGroupIds: type === "Interface" ? arr(ep.Groups).map((g) => refId(s, g.GroupId)) : undefined,
          PrivateDnsEnabled: type === "Interface" ? !!ep.PrivateDnsEnabled : undefined,
        }, [], ep.VpcEndpointId);
      }
      for (const acl of s.nacls) {
        add(acl.NetworkAclId, "AWS::EC2::NetworkAcl", { VpcId: refId(s, acl.VpcId), Tags: tagsY(acl.Tags) }, acl.IsDefault ? ["Default network ACL. Import it."] : [], acl.NetworkAclId);
        for (const e of arr(acl.Entries)) {
          if (e.RuleNumber === 32767 || e.RuleNumber === 32768) continue;
          const lid = L("NaclEntry", acl.NetworkAclId + (e.Egress ? "E" : "I") + e.RuleNumber);
          const props = { NetworkAclId: refId(s, acl.NetworkAclId), RuleNumber: e.RuleNumber, Protocol: Number(e.Protocol), RuleAction: e.RuleAction, Egress: !!e.Egress };
          if (e.CidrBlock) props.CidrBlock = e.CidrBlock;
          if (e.Ipv6CidrBlock) props.Ipv6CidrBlock = e.Ipv6CidrBlock;
          if (e.PortRange) props.PortRange = { From: e.PortRange.From, To: e.PortRange.To };
          if (e.IcmpTypeCode) props.Icmp = { Type: e.IcmpTypeCode.Type, Code: e.IcmpTypeCode.Code };
          resources.push({ logical: lid, type: "AWS::EC2::NetworkAclEntry", props, comments: [], awsId: acl.NetworkAclId });
        }
        if (!acl.IsDefault) for (const a of arr(acl.Associations)) {
          if (!a.SubnetId) continue;
          const lid = L("NaclAssoc", a.NetworkAclAssociationId || (acl.NetworkAclId + a.SubnetId));
          resources.push({ logical: lid, type: "AWS::EC2::SubnetNetworkAclAssociation", props: { SubnetId: refId(s, a.SubnetId), NetworkAclId: refId(s, acl.NetworkAclId) }, comments: [], awsId: a.NetworkAclAssociationId });
        }
      }
      for (const sg of s.sgs) {
        const rule = (p, egress) => {
          const out = [];
          const proto = String(p.IpProtocol);
          const base = { IpProtocol: proto };
          if (proto !== "-1") { base.FromPort = p.FromPort; base.ToPort = p.ToPort; }
          for (const r of arr(p.IpRanges)) out.push(Object.assign({}, base, { CidrIp: r.CidrIp, Description: r.Description || undefined }));
          for (const r of arr(p.Ipv6Ranges)) out.push(Object.assign({}, base, { CidrIpv6: r.CidrIpv6, Description: r.Description || undefined }));
          for (const r of arr(p.PrefixListIds)) out.push(Object.assign({}, base, egress ? { DestinationPrefixListId: r.PrefixListId } : { SourcePrefixListId: r.PrefixListId }));
          for (const r of arr(p.UserIdGroupPairs)) {
            const o2 = Object.assign({}, base, { Description: r.Description || undefined });
            if (r.GroupId && (!r.UserId || String(r.UserId) === s.accountId) && addr.has(r.GroupId)) o2[egress ? "DestinationSecurityGroupId" : "SourceSecurityGroupId"] = refId(s, r.GroupId);
            else if (r.GroupId) { o2[egress ? "DestinationSecurityGroupId" : "SourceSecurityGroupId"] = r.GroupId; if (r.UserId) o2.SourceSecurityGroupOwnerId = String(r.UserId); }
            out.push(o2);
          }
          return out;
        };
        const props = { GroupDescription: sg.Description || sg.GroupName, VpcId: refId(s, sg.VpcId), Tags: tagsY(sg.Tags) };
        if (sg.GroupName !== "default") props.GroupName = sg.GroupName;
        const inR = arr(sg.IpPermissions).flatMap((p) => rule(p, false));
        const egR = arr(sg.IpPermissionsEgress).flatMap((p) => rule(p, true));
        if (inR.length) props.SecurityGroupIngress = inR;
        if (egR.length) props.SecurityGroupEgress = egR;
        add(sg.GroupId, "AWS::EC2::SecurityGroup", props, sg.GroupName === "default" ? ["Default security group. Import it."] : [], sg.GroupId);
      }

      let y = "AWSTemplateFormatVersion: '2010-09-09'\n" + HEADER_LINES.map((l) => "# " + l).join("\n") + "\n" +
        "Description: " + yq("AWS Account Mapper export for account " + s.accountId + (s.alias ? " (" + s.alias + ")" : "") + " in " + s.region + " (" + s.partition + "). Starting point only.") + "\n";
      if (params.length) {
        y += "Parameters:\n";
        for (const p of params) y += "  " + p.name + ":\n    Type: " + (p.type || "CommaDelimitedList") + "\n    Description: " + yq(p.desc) + "\n";
      }
      y += "Resources:\n";
      for (const r of resources) {
        for (const c of r.comments) y += "  # " + c + "\n";
        y += "  " + r.logical + ":\n    Type: " + r.type + "\n    Properties:" + yval(r.props, 3) + "\n";
      }
      if (s.instances.length) {
        y += "# EC2 instances (reference only; not managed by this export)\n";
        for (const i of s.instances) y += "# - " + i.InstanceId + " " + (tagName(i.Tags) || "") + " type=" + (i.InstanceType || "") + " vpc=" + (i.VpcId || "") + " subnet=" + (i.SubnetId || "") + "\n";
      }
      files[ident(s.accountId + "-" + s.region) + ".yaml"] = y;
    }
    files["import-mapping.json"] = JSON.stringify(mapping, null, 2) + "\n";
    files["README.md"] = "# " + HEADER_LINES.join("\n") + "\n\nOne CloudFormation template per account/region. import-mapping.json lists the resource identifiers for a CloudFormation resource import (ResourcesToImport).\n\nNot exported: TGW routes/associations/propagations, Direct Connect, Network Firewall, RAM shares, Resolver.\n";
    const out = {};
    for (const [k, v] of Object.entries(files)) out[redactor(k)] = redactor(v);
    return { files: out };
  }

  root.MapperIac = { extractScopes, buildTerraform, buildCloudFormation, makeRedactor, HEADER_LINES, ident, logical, arr, tagsMap, tagName };
})(window);
