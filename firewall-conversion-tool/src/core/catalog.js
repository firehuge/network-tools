// Helpers over the static model catalog (catalog/models.json).

// "ethernet1/1-1/8" (count 8) -> ethernet1/1 .. ethernet1/8 ; "internal1-internal7" -> internal1..internal7 ; "wan1" -> wan1
export function expandPortSpec(spec) {
  const name = spec.name; const count = spec.count || 1;
  let m = name.match(/^([a-z]+)(\d+)\/(\d+)-\2\/(\d+)$/i);
  if (m) { const out = []; for (let i = Number(m[3]); i <= Number(m[4]); i++) out.push(`${m[1]}${m[2]}/${i}`); return out; }
  m = name.match(/^([a-z]+)(\d+)-\1(\d+)$/i);
  if (m) { const out = []; for (let i = Number(m[2]); i <= Number(m[3]); i++) out.push(`${m[1]}${i}`); return out; }
  if (count === 1) return [name];
  return Array.from({ length: count }, (_, i) => `${name}${i + 1}`);
}

export function modelPorts(model) {
  if (!model || !model.ports) return null;
  return model.ports.flatMap(expandPortSpec);
}

// Data ports for a virtual / cloud target: vNIC 1 is management, data starts at vNIC 2.
export function virtualPorts(vendorKey, nics = 8) {
  if (vendorKey === "paloalto") return Array.from({ length: nics }, (_, i) => `ethernet1/${i + 1}`);
  if (vendorKey === "fortinet") return Array.from({ length: nics }, (_, i) => `port${i + 1}`);
  if (vendorKey === "cisco-asa") return Array.from({ length: nics }, (_, i) => `GigabitEthernet0/${i}`); // ASAv: vNIC 1 = Management0/0
  if (vendorKey === "mikrotik") return Array.from({ length: nics }, (_, i) => `ether${i + 2}`);
  if (vendorKey === "vyos") return Array.from({ length: nics }, (_, i) => `eth${i + 1}`);
  if (vendorKey === "pfsense") return Array.from({ length: nics }, (_, i) => `vtnet${i}`);
  if (vendorKey === "ubiquiti-edgeos") return Array.from({ length: nics }, (_, i) => `eth${i}`);
  if (vendorKey === "ubiquiti-unifi") return Array.from({ length: nics }, (_, i) => `port${i + 1}`);
  return Array.from({ length: nics }, (_, i) => `if${i + 1}`);
}

// Cloud targets. "Cloud" = the same vendor's virtual firewall (VM-Series, FortiGate-VM, ASAv, CHR, ...) deployed from its
// marketplace image in a public cloud: the same config conversion as a virtual target, plus the cloud model's interface layout
// and cloud notes. Cloud-native firewall services are a different product and are not a target. Doc-inferred.
export const CLOUD_DEFINITION = "Cloud target = the same vendor's virtual firewall deployed in a public cloud (for example on-prem Palo Alto to VM-Series / PA-VM in AWS, or FortiGate to FortiGate-VM in Azure). It is the same config conversion as a virtual target, with the cloud model's interface layout (management / data NIC order) and cloud notes: cloud route tables replace local routes, and VIPs / NAT addresses become the NIC's secondary private IPs with public IPs mapped to them.";
export const CLOUD_NOT_SUPPORTED = "Not supported: converting to a cloud-native firewall service (AWS Network Firewall, Azure Firewall, GCP Cloud NGFW, OCI Network Firewall).";
const CLOUD_PROVIDER = {
  aws: ["AWS", "one ENI per subnet; disable the source/destination check on data ENIs", "VPC route tables (or a Gateway Load Balancer) send traffic to the firewall ENI", "secondary private IPs on the ENI, with Elastic IPs for public addresses"],
  azure: ["Azure", "one NIC per subnet, the first NIC is primary; enable IP forwarding on data NICs", "user-defined routes (UDRs) send subnet traffic to the firewall NIC or to an internal load balancer in front of it", "secondary IP configurations on the NIC, with public IPs (or load-balancer frontends) mapped to them"],
  gcp: ["GCP", "each NIC sits in a different VPC network and the NIC count is fixed at creation; enable IP forwarding when the instance is created", "VPC routes with the instance or an internal load balancer as next hop", "alias IP ranges or forwarding rules, with external IPs for public addresses"],
  oci: ["OCI", "one VNIC per subnet; enable \"skip source/destination check\" on data VNICs", "VCN route rules with the firewall's private IP as target", "secondary private IPs on the VNIC, with reserved public IPs mapped to them"],
  "ibm-cloud": ["IBM Cloud", "one network interface per subnet; allow IP spoofing on data interfaces", "VPC custom routes with the firewall as next hop", "secondary addresses with floating IPs for public addresses"],
};
// Notes shown in the UI and added to the guide and the report when the form factor is "cloud". `vendor` is a catalog vendor entry.
export function cloudNotes(vendor, provider, ir) {
  const p = CLOUD_PROVIDER[provider] || [provider, "one NIC per subnet", "the cloud's route tables steer traffic to the firewall", "secondary private IPs with public IPs mapped to them"];
  const v = (vendor && vendor.virtual) || {}; const model = v.model || "the vendor's virtual firewall";
  const nic = v.interfaces ? `management ${v.interfaces.mgmt}; data ${v.interfaces.data}` : "vNIC 1 is management, data starts at vNIC 2";
  const ctxs = (ir && ir.contexts) || [];
  const routes = ctxs.reduce((n, c) => n + (c.routes || []).length, 0);
  const dnat = ctxs.reduce((n, c) => n + (c.natPolicies || []).filter((x) => x.dnat || x.kind === "static" || x.kind === "vip" || x.type === "static").length, 0);
  const vlans = ctxs.reduce((n, c) => n + (c.interfaces || []).filter((i) => i.kind === "vlan").length, 0);
  return [
    `Cloud target: ${model} in ${p[0]}. ${CLOUD_DEFINITION.replace(/^Cloud target = /, "This is ")}`,
    `Interfaces (${p[0]}): ${nic}. ${p[1][0].toUpperCase()}${p[1].slice(1)}. VLAN subinterfaces, aggregates and L2 features (proxy / gratuitous ARP) do not carry over: map each zone to its own NIC and subnet${vlans ? ` (${vlans} VLAN interface(s) in this config)` : ""}.`,
    `Routing (${p[0]}): ${p[2]}. Keep the firewall's default route pointing at the cloud subnet gateway; ${routes ? `review the ${routes} static route(s) in this config` : "review static routes"}: networks reached through the cloud fabric need cloud route entries, not just firewall routes.`,
    `VIPs and NAT (${p[0]}): each public or VIP address needs ${p[3]}${dnat ? ` (${dnat} destination / static NAT rule(s) in this config)` : ""}. Destination NAT on the firewall then translates the NIC's private address, not the public one.`,
    `HA (${p[0]}): on-prem HA links and floating MACs do not apply; use the vendor's ${p[0]} HA design (load balancer or API-driven IP / route moves).`,
    CLOUD_NOT_SUPPORTED,
  ];
}
