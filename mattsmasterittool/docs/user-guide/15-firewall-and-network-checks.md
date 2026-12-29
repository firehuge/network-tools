# Firewall and network checks

This part is a reference of the firewall and network checks, one section per vendor or area, such as Palo Alto, FortiGate, Cisco, AWS and DNS. It is built from the module registry when the PDF is built. Each check shows its testing tier from the testing matrix when the matrix lists it, so you can see whether it was tested on a live device, against a public API, or in a sandbox.

## How to read a check

Each row names the check and its module ID. **What it flags** is the summary from the module. **How to run it** says whether the check has a menu page, a direct page that is not in the menu, or is API only. **Testing tier** uses the same labels as Appendix B.

Many of these checks have no page in the menu. You run them through the API with a token that has the `compliance:read` scope. See Part VII for tokens, and see the network and firewall engineer chapter for a worked live DNS example and a worked sandbox example.

1. Find the check in the section for its vendor or area.
2. If the row names a menu page, open that page. The pages linked from **Network & Servers > Firewall rules** (`/fwrules`) include **Rule hygiene** (`/network/rule-hygiene`), **Network intelligence** (`/network/intel`), **Remediation plans** (`/network/remediation-plan`), **Policy diff** (`/network/policy-diff`), **Segmentation matrix** (`/network/segmentation-matrix`), **Route and translation audit** (`/network/nat-route-audit`), **Tunnel and remote access audit** (`/network/vpn-audit`) and **Routing and control plane audit** (`/network/routing-audit`).
3. If the row says the page is not in the menu, open the path directly in the browser while signed in.
4. If the row says API only, or if you want the JSON result, send a POST to the audit path in the row. Include the JSON fields the row lists. A JSON body can be empty when the check supplies its own sample or queries a public API.
5. Read `results`. Each item has a `risk_level` and a list of `findings`. The summary counts at the top tell you how many items need work.

[Screenshot: a firewall check Markdown report with the findings table]

## Checks by vendor

The sections below are generated from the registered firewall and network modules.

<!-- GENERATED: Part IV firewall and network checks -->
