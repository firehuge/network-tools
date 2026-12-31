// Draw.io custom data (Edit Data) for every exported shape (v0.3.1-beta).
(function (root) {
  function xmlEsc(s) {
    return String(s === undefined || s === null ? "" : s)
      .replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;").replace(/'/g, "&apos;");
  }
  const attrName = (k) => String(k).replace(/[^A-Za-z0-9_]/g, "_");

  function acct(model, id) {
    if (!id) return "";
    return root.MapperAccounts ? root.MapperAccounts.label(String(id), model) : String(id);
  }
  function join(v) { return (Array.isArray(v) ? v : v == null ? [] : [v]).filter((x) => x !== undefined && x !== null && x !== "").join(", "); }

  function describe(node, model) {
    const d = node.data || {};
    const p = {};
    let short = null;
    const put = (k, v) => { if (v !== undefined && v !== null && v !== "" && !(Array.isArray(v) && !v.length)) p[k] = Array.isArray(v) ? join(v) : String(v); };
    switch (node.kind) {
      case "account": case "acctile": {
        const a = d.accountId ? d : (model && model.accounts.get(node.accountId)) || {};
        put("Type", "AWS Account");
        put("AccountId", a.accountId || node.accountId);
        put("AccountName", root.MapperAccounts ? root.MapperAccounts.nameOf(a.accountId ? a : node.accountId, model) : a.name);
        put("Alias", a.alias); put("OrganizationsName", a.orgName);
        put("Partition", a.partition); put("Loaded", a.loaded === false ? "referenced, not loaded" : "loaded");
        put("Regions", a.regions ? Array.from(a.regions) : "");
        put("VPCs", (a.vpcs || []).map((v) => v.id));
        break;
      }
      case "region": put("Type", "Region"); put("Region", String(node.title || "").replace(/^Region:\s*/, "")); break;
      case "vpc": {
        put("Type", "VPC"); put("VpcId", d.id || node.id); put("Name", d.name || node.title); put("CIDR", d.cidr);
        put("SecondaryCIDRs", d.secondaryCidrs); put("Account", acct(model, d.accountId)); put("Region", d.region); put("State", d.state);
        put("Subnets", (d.subnets || []).map((s) => s.id + " " + (s.cidr || "")));
        put("RouteTables", d.routeTables ? (d.routeTables.map ? d.routeTables.map((r) => r.id || r) : "") : "");
        put("InternetGateways", (d.igws || []).map((g) => g.id)); put("NATGateways", (d.nats || []).map((g) => g.id));
        short = (d.name || node.title) + (d.cidr ? " (" + d.cidr + ")" : "");
        break;
      }
      case "igwbadge": {
        put("Type", "Internet Gateway"); put("InternetGatewayId", d.id); put("Name", d.name || node.title);
        put("VpcId", d.vpcId); put("Account", acct(model, d.accountId));
        break;
      }
      case "stickynote": {
        put("Type", "Talking Points"); put("AccountId", node.accountId);
        break;
      }
      case "az": put("Type", "Availability Zone"); put("AvailabilityZone", node.title); break;
      case "subnet": {
        put("Type", "Subnet"); put("SubnetId", d.id || node.id); put("Name", d.name); put("CIDR", d.cidr); put("AvailabilityZone", d.az);
        put("Tier", d.tier || node.tier); put("RouteTableId", d.routeTableId); put("VpcId", d.vpcId); put("Account", acct(model, d.accountId));
        short = (d.name || node.title) + (d.cidr ? "\n" + d.cidr : "") + (d.tier ? " · " + d.tier : "");
        break;
      }
      case "tgw": {
        put("Type", "Transit Gateway"); put("TransitGatewayId", d.id || node.peerTarget); put("Name", d.name || node.title);
        put("OwnerAccount", acct(model, d.ownerId)); put("Region", d.region); put("AmazonSideAsn", d.asn || (d.raw && d.raw.Options && d.raw.Options.AmazonSideAsn));
        short = "TGW: " + (d.name || node.title);
        break;
      }
      case "dxgw": put("Type", "Direct Connect Gateway"); put("DirectConnectGatewayId", d.id); put("Name", d.name); put("OwnerAccount", acct(model, d.ownerAccount)); put("ASN", d.asn); break;
      case "tgwatt": {
        put("Type", "Transit Gateway Attachment"); put("AttachmentId", d.id || d.TransitGatewayAttachmentId); put("AttachmentType", node.attType || d.resourceType);
        put("TransitGatewayId", d.tgwId); put("ResourceId", d.resourceId); put("ResourceOwner", acct(model, d.resourceOwnerId));
        put("AssociatedRouteTable", d.routeTableId); put("State", d.state);
        break;
      }
      case "resource": {
        const rk = node.resKind;
        if (rk === "vpce-group") {
          put("Type", "Interface VPC Endpoints");
          put("Count", d.count); put("SubnetId", d.subnetId); put("VpcId", d.vpcId); put("Account", acct(model, d.accountId));
          put("Endpoints", (d.endpoints || []).map((e) => e.id + " (" + (e.serviceName || e.name) + ")"));
          short = node.title + (node.lines && node.lines[0] ? "\n" + node.lines[0] : "");
        } else if (rk === "instance" || rk === "nva") {
          put("Type", rk === "nva" ? "EC2 Instance (firewall / NVA)" : "EC2 Instance");
          put("InstanceId", d.id); put("Name", d.name); put("InstanceType", d.instanceType); put("State", d.state);
          put("PrivateIp", d.privateIp); put("SecondaryPrivateIps", d.secondaryIps); put("PublicIp", d.publicIp);
          put("ENIs", (d.enis || []).map((e) => e.NetworkInterfaceId)); put("ImageId", d.imageId); put("AMIName", d.amiName);
          put("SubnetId", d.subnetId); put("VpcId", d.vpcId); put("AvailabilityZone", d.az); put("Account", acct(model, d.accountId));
          if (node.nva) { put("FirewallVendor", node.nva.vendor); put("HARole", node.nva.haRole); }
          short = (d.name && d.name !== d.id ? d.name : d.id) + (node.badge ? " [FW]" : "") + "\n" + (d.instanceType || "") + " · " + (d.state || "") + (d.privateIp ? "\n" + d.privateIp : "");
        } else if (rk === "lb") {
          put("Type", node.resLabel || "Load Balancer"); put("Name", d.name); put("LoadBalancerArn", d.arn); put("LBType", d.type); put("Scheme", d.scheme);
          put("DNSName", d.dnsName); put("State", d.state);
          put("Listeners", (d.listeners || []).map((l) => (l.Protocol || "") + ":" + (l.Port || "")));
          put("Subnets", d.subnetIds); put("SecurityGroups", d.securityGroups); put("VpcId", d.vpcId); put("Account", acct(model, d.accountId));
          const k = { gateway: "GWLB", application: "ALB", network: "NLB", classic: "CLB" }[d.type] || "LB";
          const ls = (d.listeners || []).map((l) => (l.Protocol || "") + (l.Port ? ":" + l.Port : "")).filter(Boolean);
          short = k + ": " + d.name + (d.scheme ? "\n" + d.scheme : "") + (ls.length ? " · " + ls.join(", ") : "");
        } else {
          put("Type", node.resLabel || rk); put("ResourceId", d.id || d.arn || node.id); put("Name", d.name);
          put("VpcId", d.vpcId); put("SubnetId", d.subnetId); put("ServiceName", d.serviceName); put("EndpointType", d.type);
          put("PublicIp", d.publicIp); put("State", d.state || d.status); put("Account", acct(model, d.accountId));
          if (rk === "tgwatt") { put("TransitGatewayId", d.tgwId); put("AssociatedRouteTable", d.routeTableId); put("AttachmentType", d.resourceType); }
          short = node.title + (rk === "gwlbe" && node.lines && node.lines[0] ? "\n" + node.lines[0] : "");
        }
        break;
      }
      case "peer": {
        put("Type", node.resLabel || "Peer"); put("ResourceId", d.id || node.other); put("Name", d.name || node.title); put("CIDR", d.cidr);
        put("Account", acct(model, d.accountId));
        break;
      }
      case "attached-group": {
        const ids = (d.accounts || []);
        const labels = d.labels || ids;
        put("Type", "Attached accounts (referenced, not loaded)");
        put("Count", ids.length);
        put("Shown", node.collapsed ? "collapsed summary (expand in the app to list)" : "expanded");
        ids.forEach((id, i) => put("Account_" + String(i + 1).padStart(2, "0"), labels[i] || id));
        break;
      }
      case "peertgw": {
        put("Type", "Transit Gateway peering (peer Transit Gateway)");
        put("PeerTransitGatewayId", node.peerTgwId); put("PeerOwnerAccount", acct(model, d.peerOwnerId)); put("PeerRegion", node.regionText);
        put("LocalTransitGatewayId", node.localTgw); put("PeeringAttachmentId", d.id); put("State", d.state);
        put("RequesterTransitGateway", d.requesterTgwId); put("RequesterOwner", d.requesterOwnerId); put("RequesterRegion", d.requesterRegion);
        put("AccepterTransitGateway", d.accepterTgwId); put("AccepterOwner", d.accepterOwnerId); put("AccepterRegion", d.accepterRegion);
        break;
      }
      case "note": {
        if (d.routeTables) {
          put("Type", "VPC Route Tables");
          put("VpcId", d.vpcId);
          put("RouteTables", d.routeTables);
          (d.routeTables || []).forEach((id, i) => {
            const rt = model && model.routeTables.get(id);
            if (rt) put("RouteTable_" + (i + 1), (rt.name || id) + " (" + id + "): " + (rt.subnetIds || []).join(", "));
          });
          put("Routes", (node.lines || []).filter((ln) => ln.route).map((ln) => ln.text.trim()));
        }
        break;
      }
      case "external": put("Type", node.extKind === "internet" ? "Internet" : "On-premises"); break;
      default: break;
    }
    return { props: p, short };
  }

  function objectOpen(id, label, props) {
    const attrs = Object.entries(props || {}).map(([k, v]) => " " + attrName(k) + '="' + xmlEsc(v) + '"').join("");
    return '<object id="' + id + '" label="' + xmlEsc(label) + '"' + attrs + ">";
  }

  root.MapperDrawioData = { describe, objectOpen, xmlEsc, acct };
})(window);
