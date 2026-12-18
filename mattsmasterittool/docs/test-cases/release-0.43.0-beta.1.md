# MMIT 0.43.0-beta.1 (Public Beta) — release testing matrix

Verified against the scrubbed public tree for `0.43.0-beta.1` (build date `2026-12-17`).

| Area | Verification | Result |
|---|---|---|
| Service Catalog framework, ITIL 4 / ISO 20000-1 approval chain & `/api/v1` parity | `tests/test_b81_catalog_framework.py` (unit) | PASS |
| Network fulfillment handlers (PAN-OS/Panorama, FortiGate/FortiManager, pfSense, Junos, Cisco/Meraki/Mist, F5 VIP) & controller guardrail | `tests/test_b81_network_fulfillment.py` (unit, mocked vendor APIs) | PASS |
| Server, Account/Access, Certificate (Internal CA + WinRM HTTPS PQC CA) & DNS fulfillment handlers | `tests/test_b81_server_catalog.py` (unit, mocked adapters) + live AWS Route 53 isolated TXT create/verify/delete drill | PASS |
| Targeted Write API (tickets/changes/assets/findings) & outbound webhooks (OWASP + DNS-rebinding pinning) | `tests/test_b15_targeted_write_api.py` (unit) | PASS |
| HMAC-verified inbound webhook receiver (`POST /api/v1/events/inbound`) | `tests/test_b15_inbound_webhook.py` (unit) | PASS |
| API token-use audit report (UI, CSV, paged API) | `tests/test_b54_token_audit.py` (unit) | PASS |
| Auditor Compliance ZIP/PDF export | `tests/test_b74_auditor_export.py` (unit) | PASS |
| Three-click ISSO Home & navigation cleanup | `tests/test_isso_home_nav.py` (unit) | PASS |
| API security & paging gate | `tests/test_api_gate.py` (unit) | PASS |
| Navigation & stripped-tree guard | `tests/test_nav_guard.py` (unit) | PASS |
| Public scrub, secret scan & tree hygiene | `tests/test_public_scrub.py`, `scripts/public_guard.py --all`, `public_tree_check.py --nav-guard`, `gitleaks git --log-opts="--all"` | PASS (0 findings) |
| Device sources (Cisco Catalyst Center, Cisco Meraki, Cisco SD-WAN, Juniper Mist) | Read-only connectors (sandbox-tested) | PASS (sandbox) |
| FIPS mode | Tested on Rocky 9 FIPS; Rocky 10 untested | PASS (Rocky 9 FIPS) |

Held from this release, not tested here: WebAuthn / passkeys, the Cisco IOS XE (Catalyst 8000V) connector, and the pfSense IPsec real-status check.
