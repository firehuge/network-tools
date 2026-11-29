/* Examples gallery: one-click presets for every supported pair and common scenarios.
 * Models are built at click time from compact catalog data (src/gallery-data.js).
 * Documentation addresses only. */
(function (root, factory) {
  const ITM = (typeof module === "object" && module.exports) ? require("./core.js") : root.ITM;
  const DATA = (typeof module === "object" && module.exports) ? require("./gallery-data.js") : root.ITM_GALLERY_DATA;
  const G = factory(ITM, DATA);
  if (typeof module === "object" && module.exports) module.exports = G; else root.ITM_GALLERY = G;
})(typeof self !== "undefined" ? self : this, function (ITM, DATA) {
  "use strict";

  const ABBR = {
    fortigate: "FG", panos: "PA", panorama: "PANO", scm: "SCM", ftd: "FTD", iosxe: "XE",
    routeros: "ROS", vyos: "VY", pfsense: "PF", junos: "SRX", asa: "ASA", "asa-policy": "ASAp",
    checkpoint: "CP", sophos: "SF", sonicwall: "SW", forcepoint: "FP", barracuda: "BC",
    unifi: "UF", "unifi-policy": "UFp", edgerouter: "ER", "edgerouter-policy": "ERp", bigip: "F5",
    aws: "AWS", azure: "AZ", gcp: "GCP", oci: "OCI", ibm: "IBM", zscaler: "ZIA", prisma: "PR",
  };

  function catalog() { return DATA; }

  function byId(id) { return DATA.find((p) => p.id === id); }

  function onpremSide(end, k, stem) {
    const vendor = end.vendor;
    const d = Object.assign({}, (ITM.VENDOR_DEFAULTS && ITM.VENDOR_DEFAULTS[vendor]) || {});
    const side = Object.assign({
      vendor, label: "", caps: (ITM.DEFAULT_CAPS && ITM.DEFAULT_CAPS[vendor]) || "",
      underlayIp: `198.51.100.${k + 1}/30`,
      tunnelIp: `169.254.10.${k + 1}/30`,
      localNets: [`10.${k + 1}.0.0/24`],
      testLoopback: null,
    }, d);
    if (vendor === "fortigate") side.tunnelIf = stem;
    if (end.policyBased) side.policyBased = true;
    return side;
  }

  function cloudSideFor(provider) {
    const side = ITM.cloudSide(provider);
    if (provider !== "zscaler" && !(side.localNets && side.localNets.length)) side.localNets = ["10.100.0.0/16"];
    return side;
  }

  function modelOf(p) {
    const stem = p.stem;
    const sides = p.ends.map((end, k) => end.kind === "cloud" ? cloudSideFor(end.vendor) : onpremSide(end, k, stem));
    for (const [k, end] of p.ends.entries()) {
      const peer = p.ends[1 - k];
      if (peer.policyBased && (end.vendor === "panos" || end.vendor === "panorama" || end.vendor === "scm")) {
        sides[k].proxyIds = [{ name: "P1", local: sides[k].localNets[0], remote: sides[1 - k].localNets[0] }];
      }
      if (peer.policyBased && end.vendor === "ftd") sides[k].policyBased = true;
    }
    const bgp = { asA: 65001, asB: 65002, advertise: true };
    if (p.ends[1].kind === "cloud" && ITM.cloudAsn) bgp.asB = ITM.cloudAsn(p.ends[1].vendor);
    const m = {
      version: 1, name: stem, profile: p.profile || "best-practice",
      ikeVersion: p.ikeVersion || "ikev2", cis: p.cis || "off",
      natT: false, dpd: true, existingTunnel: false, natExempt: false,
      itmPrefix: false, siteNaming: false, mgmtNets: ["172.16.1.0/24"],
      routing: { type: p.routing, bgp }, sides,
    };
    return ITM.importModel(JSON.stringify(m));
  }

  function sortKey(p) { return p.aLabel.toLowerCase() + "\0" + p.bLabel.toLowerCase() + "\0" + (p.sort || p.id); }

  function sorted(list) { return (list || DATA).slice().sort((a, b) => sortKey(a).localeCompare(sortKey(b))); }

  function firstDevices(list) {
    return [...new Set((list || DATA).map((p) => p.aLabel))].sort((a, b) => a.localeCompare(b));
  }
  function secondDevices(list, first) {
    const src = (list || DATA).filter((p) => !first || p.aLabel === first);
    return [...new Set(src.map((p) => p.bLabel))].sort((a, b) => a.localeCompare(b));
  }

  function filter(list, { q, first, second } = {}) {
    const query = String(q || "").trim().toLowerCase();
    return sorted((list || DATA).filter((p) => {
      if (first && p.aLabel !== first) return false;
      if (second && p.bLabel !== second) return false;
      if (!query) return true;
      const hay = [p.id, p.aLabel, p.bLabel, p.scenario, p.status, p.routing, p.ikeVersion, p.cis, p.profile, ...(p.tags || []), ...(p.limitations || [])].join(" ").toLowerCase();
      return hay.includes(query);
    }));
  }

  return { catalog, byId, modelOf, sorted, firstDevices, secondDevices, filter, ABBR };
});
