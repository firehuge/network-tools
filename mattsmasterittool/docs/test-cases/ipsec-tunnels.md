# IPsec tunnels (0.30.0)

Live drill on the TEST server after deploying 0.30.0. Lab labels are generic; no addresses, secrets or customer data.

## Setup
- MMIT 0.30.0 deployed with named pre-deploy backups (DB + app), service running as the non-root mmit user, all automatic schedules off.
- A temporary platform-admin user for the drill (removed at the end). Two CMDB lab devices with saved read-only API connections: the lab Palo Alto firewall and the lab FortiGate.

## Steps and results
| # | Step | Result |
|---|---|---|
| 1 | Create a **Managed <-> Managed** tunnel: Side A lab Palo Alto, Side B lab FortiGate, route-based, IKEv2, AES-256-GCM / SHA-256 / DH 14, tunnel /30 from the link-local range, generated 32-character PSK | Tunnel created; both peer IPs auto-filled from the CMDB; PSK stored encrypted (ciphertext does not contain the key) |
| 2 | Open the tunnel page | Side A (Palo Alto PAN-OS, 30 lines) and Side B (FortiGate, 44 lines) configs shown with copy buttons; PSK masked; admin Reveal returns the key (audited) |
| 3 | Download both configs | Both download with the PSK placeholder; PAN-OS uses IKE gateway / crypto profiles / tunnel interface / static route, FortiGate uses phase1-interface / phase2-interface / tunnel interface / static route |
| 4 | Render the Generic / Other (vendor-neutral) sheet | Complete vendor-neutral parameter sheet with checklist, no guessed syntax, no key |
| 5 | Create a **Managed <-> External partner** tunnel (Side A lab Palo Alto, example partner org and contact, documentation-range peer IP, policy-based, status Waiting on Partner) | Created; partner fields stored on the tunnel |
| 6 | Download the Partner Handoff Sheet (Markdown) and open the printable view | Markdown (about 1.7 KB) and HTML with Phase 1 / Phase 2, peers, selectors, DPD, tunnel IPs and contacts; **PSK omitted** with the out-of-band reminder; including it needs an explicit admin choice |
| 7 | Create Change Request from the managed tunnel | Draft Normal change with both sides' summary and configs, PSK placeholder, both devices linked |
| 8 | Topology map | One IPsec link between the two managed firewalls and one link from Side A to the partner node (graph JSON has the partner node) |
| 9 | Check tunnel status (both tunnels) | Read-only API reads answered by both firewalls; result Unknown with detail "no tunnel to <peer> configured on the device" (the drill does not configure the tunnel on the devices); no device config changed; 0 tracebacks |
| 10 | Audit log | No PSK in any IPsec audit entry |

## Cleanup
Both test tunnels, the drafted change (and its approvals / items) and the temporary user were deleted; their map links disappeared. 0 tunnels left in the TEST database.

## Automated tests
- tests/test_ipsec_manager.py: all 8 generator options (7 vendors + Generic / Other) route- and policy-based, PSK masking and encryption, handoff sheet, Change Request, topology links, status parsers, click-only check.
- tests/e2e_ipsec.py (tenant isolation, PSK masked by default, admin-only reveal), tests/e2e_topo.py, tests/e2e_nav.py and the page crawl: all pass.

## What the drill taught us
- Lab device management addresses are not tunnel endpoints, so a status check against a tunnel that exists only in MMIT correctly reports Unknown rather than Down.
- Cisco FTD has no read-only VPN status call through FDM; MMIT says so instead of guessing.
