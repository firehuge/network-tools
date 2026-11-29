// How each converted section was verified, per source->target pair. Every report item carries one label:
//   lab-tested    the output for this section was loaded on a lab device of the target vendor and accepted
//                 (validate / commit check / CLI parse), with the details in docs/TESTING.md
//   doc-inferred  built from the vendor's public documentation and synthetic tests only
//   unsupported   the target has no equivalent (the item's confidence is "unsupported")
// Update this table only together with a lab run recorded in docs/TESTING.md.

const LAB = {
  // Targets: PAN-OS = Panorama template / device group (and PA-440 candidate) `validate full`, reverted, no commit;
  // FortiOS = FortiGate 61E, FortiOS 7.4.9 CLI script load + read-back + delete; MikroTik = CHR RouterOS 7.24;
  // VyOS = VyOS rolling 2026.11; pfSense = pfSense CE 2.9.2 (entries saved disabled via the GUI, never applied;
  // interfaces not loaded). Test objects only, all removed afterwards.
  "fortigate->panos": ["system", "interfaces", "zones", "routes", "dynamicRouting", "addresses", "addressGroups", "services", "serviceGroups", "schedules", "securityPolicies", "natPolicies", "vpn", "logging", "users"],
  "panos->fortigate": ["zones", "addresses", "addressGroups", "services", "serviceGroups", "schedules", "securityPolicies", "natPolicies", "vpn"],
  "asa->panos": ["system", "interfaces", "zones", "routes", "dynamicRouting", "addresses", "addressGroups", "services", "serviceGroups", "schedules", "securityPolicies", "natPolicies", "vpn", "logging"],
  "panos->panos": ["system", "interfaces", "zones", "routes", "dynamicRouting", "addresses", "addressGroups", "services", "serviceGroups", "schedules", "securityPolicies", "natPolicies", "vpn", "logging"],
  "asa->fortigate": ["zones", "addresses", "addressGroups", "services", "serviceGroups", "schedules", "securityPolicies", "natPolicies", "vpn"],
  "ftd->fortigate": ["zones", "addresses", "addressGroups", "services", "serviceGroups", "securityPolicies", "natPolicies", "vpn"],
  "ftd->panos": ["system", "interfaces", "zones", "routes", "addresses", "addressGroups", "services", "serviceGroups", "securityPolicies", "natPolicies", "vpn", "logging"],
  "srx->fortigate": ["zones", "addresses", "addressGroups", "services", "serviceGroups", "schedules", "securityPolicies", "natPolicies", "vpn"],
  "checkpoint->fortigate": ["zones", "addresses", "addressGroups", "services", "serviceGroups", "schedules", "securityPolicies", "natPolicies", "vpn"],
  "checkpoint->panos": ["system", "interfaces", "zones", "routes", "dynamicRouting", "addresses", "addressGroups", "services", "serviceGroups", "schedules", "securityPolicies", "natPolicies", "vpn", "logging"],
  "sophos->fortigate": ["zones", "addresses", "addressGroups", "services", "serviceGroups", "schedules", "securityPolicies", "natPolicies", "vpn"],
  "barracuda->fortigate": ["zones", "addresses", "addressGroups", "services", "serviceGroups", "securityPolicies", "natPolicies", "vpn"],
  "barracuda->panos": ["system", "interfaces", "zones", "routes", "addresses", "addressGroups", "services", "serviceGroups", "securityPolicies", "natPolicies", "vpn"],
  "forcepoint->fortigate": ["zones", "addresses", "addressGroups", "services", "serviceGroups", "securityPolicies", "natPolicies", "vpn"],
  "forcepoint->panos": ["system", "interfaces", "zones", "routes", "addresses", "addressGroups", "services", "serviceGroups", "securityPolicies", "natPolicies", "vpn"],
  "sonicwall->fortigate": ["zones", "addresses", "addressGroups", "services", "serviceGroups", "schedules", "securityPolicies", "natPolicies", "vpn"],
  "sonicwall->panos": ["system", "interfaces", "zones", "routes", "addresses", "addressGroups", "services", "serviceGroups", "schedules", "securityPolicies", "natPolicies", "vpn", "logging"],
  "sophos->panos": ["system", "interfaces", "zones", "routes", "addresses", "addressGroups", "services", "serviceGroups", "schedules", "securityPolicies", "natPolicies", "vpn", "logging"],
  "srx->panos": ["system", "interfaces", "zones", "routes", "dynamicRouting", "addresses", "addressGroups", "services", "serviceGroups", "schedules", "securityPolicies", "natPolicies", "vpn", "logging"],
  "mikrotik->fortigate": ["zones", "addresses", "addressGroups", "services", "securityPolicies", "natPolicies", "vpn"],
  "vyos->fortigate": ["zones", "addresses", "addressGroups", "services", "serviceGroups", "securityPolicies", "natPolicies", "vpn"],
  "pfsense->fortigate": ["zones", "addresses", "addressGroups", "services", "serviceGroups", "securityPolicies", "natPolicies", "vpn"],
  "fortigate->fortigate": ["zones", "addresses", "addressGroups", "services", "serviceGroups", "schedules", "securityPolicies", "natPolicies", "vpn"],
  "mikrotik->panos": ["system", "interfaces", "zones", "routes", "addresses", "addressGroups", "services", "serviceGroups", "securityPolicies", "natPolicies", "vpn", "logging"],
  "vyos->panos": ["system", "interfaces", "zones", "routes", "addresses", "addressGroups", "services", "serviceGroups", "securityPolicies", "natPolicies", "vpn", "logging"],
  "pfsense->panos": ["system", "interfaces", "zones", "routes", "addresses", "addressGroups", "services", "serviceGroups", "securityPolicies", "natPolicies", "vpn", "logging"],
  ...Object.fromEntries(["mikrotik", "vyos", "pfsense", "panos", "fortigate", "asa"].map((s) => [`${s}->mikrotik`, ["addresses", "addressGroups", "services", "serviceGroups", "securityPolicies", "natPolicies", "routes"]])),
  ...Object.fromEntries(["mikrotik", "vyos", "pfsense", "panos", "fortigate", "asa"].map((s) => [`${s}->vyos`, ["addresses", "addressGroups", "services", "serviceGroups", "securityPolicies", "natPolicies", "routes"]])),
  ...Object.fromEntries(["pfsense", "panos", "mikrotik", "fortigate", "asa", "vyos"].map((s) => [`${s}->pfsense`, ["addresses", "addressGroups", "services", "serviceGroups", "securityPolicies", "natPolicies", "routes"]])),
};
export const LAB_SECTIONS = LAB;

export function basisFor(pair, section, confidence) {
  if (confidence === "unsupported") return "unsupported";
  return (LAB[pair] || []).includes(section) ? "lab-tested" : "doc-inferred";
}
export function setLabSections(pair, sections) { LAB[pair] = [...new Set([...(LAB[pair] || []), ...sections])]; }
