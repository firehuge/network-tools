// Cisco Firepower Threat Defense (FMC- or FDM-managed) as a source: the LINA `show running-config` from the FTD CLI.
// LINA is the ASA engine, so this reuses the ASA parser with the FTD flavor: the access policy is the global "advanced"
// ACL CSM_FW_ACL_ with rule-id remarks naming each FMC/FDM rule. Snort-only conditions (applications, URLs, users,
// intrusion/file policies) and FMC security zones are not in the LINA config; L7 rules are emitted disabled for review.
import * as asa from "./asa.js";

export const id = "ftd";
export const label = "Cisco FTD (LINA show running-config, 6.x/7.x)";
export function detect(text) {
  return /^NGFW Version \d/m.test(text.slice(0, 4000)) || /^access-list CSM_FW_ACL_ /m.test(text);
}
// FMC names generated service groups "|acSvcg-<rule-id>"; the leading "|" is not a valid object name character on targets
export function parse(text) { return asa.parse(text.replace(/(^|\s)\|(ac[A-Za-z]+-\d+)/gm, "$1$2"), { flavor: "ftd" }); }
