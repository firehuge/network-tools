# Testing

Every report item is labelled **lab-tested**, **doc-inferred** or **unsupported**. The labels come from `src/core/verification.js`; the matrix below is generated from it with `node tools/matrix.mjs` (v0.14.0).

## Automated tests

- `npm test`: builds the single HTML file, then runs unit, golden, accounting, round-trip and bundle tests (synthetic fixtures only).
- `npm run golden:update`: accept intentional output changes; review the diff.
- Browser smoke test of the built page (upload, interface mapping, conversion, outputs, no network requests): `npm i --no-save playwright-core && node tools/ui-smoke.mjs [shot.png]` (needs Chrome; set `CHROME=` to point at it).

## Lab devices (target syntax checks)

Converted output from synthetic fixtures was loaded on these devices, using prefixed test objects only, read back and removed. Nothing was committed to production.

| Target | Device and version | Method |
|---|---|---|
| FortiOS | FortiGate 61E, FortiOS 7.4.9 | CLI script load, read-back of every object, delete |
| PAN-OS | PA-440 and Panorama-managed PA-VM | candidate load (Panorama template / device group), `validate full`, revert; no commit |
| MikroTik | CHR, RouterOS 7.24 | script load into unreferenced chains / tables, read-back, remove |
| VyOS | VyOS rolling 2026.11 | set commands in unattached chains, disabled NAT, a separate VRF; read-back, delete |
| pfSense | pfSense CE 2.9.2 | entries saved disabled through the web GUI, read back from config.xml, deleted, never applied |
| Cisco FTD | FTDv 7.4.2 (FDM, evaluation licence) | FDM REST object create / read / delete only (no deploy); FTD target not released |

Not available in the lab: Cisco ASA, Juniper SRX, Check Point, Sophos, SonicWall, Forcepoint, Barracuda, Ubiquiti EdgeOS / UniFi. Their parsers, and the ASA, EdgeOS and UniFi targets, are doc-inferred and covered by synthetic golden and round-trip tests.

## Matrix (sources are rows, targets are columns)

**lab (N)** = lab-tested for N report sections (the rest of the pair is doc-inferred); **inferred** = doc-inferred only.

| Source \ Target | PAN-OS / Panorama | FortiOS | Cisco ASA | MikroTik | VyOS | pfSense | EdgeOS | UniFi |
|---|---|---|---|---|---|---|---|---|
| ASA | **lab** (14) | **lab** (9) | inferred | **lab** (7) | **lab** (7) | **lab** (7) | inferred | inferred |
| Barracuda | **lab** (11) | **lab** (8) | inferred | inferred | inferred | inferred | inferred | inferred |
| Check Point | **lab** (14) | **lab** (9) | inferred | inferred | inferred | inferred | inferred | inferred |
| EdgeOS | inferred | inferred | inferred | inferred | inferred | inferred | inferred | inferred |
| Forcepoint | **lab** (11) | **lab** (8) | inferred | inferred | inferred | inferred | inferred | inferred |
| FortiGate | **lab** (15) | **lab** (9) | inferred | **lab** (7) | **lab** (7) | **lab** (7) | inferred | inferred |
| FTD | **lab** (12) | **lab** (8) | inferred | inferred | inferred | inferred | inferred | inferred |
| Junos SRX | **lab** (14) | **lab** (9) | inferred | inferred | inferred | inferred | inferred | inferred |
| MikroTik | **lab** (12) | **lab** (7) | inferred | **lab** (7) | **lab** (7) | **lab** (7) | inferred | inferred |
| PAN-OS | **lab** (14) | **lab** (9) | inferred | **lab** (7) | **lab** (7) | **lab** (7) | inferred | inferred |
| pfSense | **lab** (12) | **lab** (8) | inferred | **lab** (7) | **lab** (7) | **lab** (7) | inferred | inferred |
| SonicWall | **lab** (13) | **lab** (9) | inferred | inferred | inferred | inferred | inferred | inferred |
| Sophos | **lab** (13) | **lab** (9) | inferred | inferred | inferred | inferred | inferred | inferred |
| UniFi | inferred | inferred | inferred | inferred | inferred | inferred | inferred | inferred |
| VyOS | **lab** (12) | **lab** (8) | inferred | **lab** (7) | **lab** (7) | **lab** (7) | inferred | inferred |

## Doc-inferred by design

- pfSense interfaces (target).
- FortiOS system settings, physical interfaces, routing and logging (target).
- All EdgeOS and UniFi pairs (simulated).
