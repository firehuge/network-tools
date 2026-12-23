# Vendored from Auto-Certificate-Renewal (ACR)

MMIT carries its own copy of ACR's certificate core so it runs with **zero runtime dependency** on an ACR install
(no imports from an installed `acr`/`app` package, no subprocess, no HTTP to an ACR server).

| Item | Value |
|---|---|
| Source repo | private `firehuge/Auto-Certificate-Renewal` |
| Source version | 1.0.2 |
| Source commit | `e494b7618e4cf9e1cb06ef88f3aa21f2e5dfcaab` (origin/main, 2026-12-18) |
| Vendored on | 2026-12-18 (MMIT 0.45.0-beta.1) |

## Files (copied verbatim, relative imports unchanged)

- `acr/certs.py`, `acr/cryptopolicy.py`, `acr/fips_guidance.py`, `acr/levels.py`, `acr/winrmx.py`
- `acr/adapters/`: `base.py`, `cisco_iosxe.py`, `f5.py`, `fortigate.py`, `ftd.py`, `iis.py`, `kubernetes.py` (live-verified `KubernetesSecret` extracted from upstream `inferred.py`), `mikrotik.py`, `panos.py`, `pfsense.py`, `simulated.py`, `sshcli.py`, `sshfiles.py`, `vyos.py`

## Local changes

- `acr/adapters/__init__.py` is MMIT's own registry: ACR's `acrself` (ACR's own web certificate) and the
  untested `inferred` theory adapters are left out. Only live-verified adapters (including `KubernetesSecret`
  promoted in ACR 1.0.2) are registered.
- MMIT glue lives outside `acr/`: `app/certauto/__init__.py` (engine) and `app/p4/certauto.py` (UI/routes).

## Re-sync

```
git -C <acr-clone> archive <commit> app | tar -x -C /tmp/acr && cp the files above into app/certauto/acr/
```
then update this file and run `tests/test_certauto.py` (it checks no external ACR import and the level gates).

- `acr/issuers/`: `__init__.py`, `base.py`, `adcs.py`, `acme_issuer.py`
- `acr/dns/`: `__init__.py`, `route53.py`, `cloudflare.py`, `rfc2136.py`, `acmedns.py`
