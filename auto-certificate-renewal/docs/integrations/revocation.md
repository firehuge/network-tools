# Central revocation checking

ACR asks the CA, from the ACR server, whether each managed certificate has been revoked. This works even when the device that uses the certificate
cannot reach the CA (a firewall in a locked-down zone, for example). **Off by default.**
(The older `acr revocation-check` / `acr revoke` commands in [DISCOVERY-CT-REVOCATION.md](../DISCOVERY-CT-REVOCATION.md) are unchanged.)

## How a certificate is checked

1. Find the endpoints in the certificate: OCSP responder (Authority Information Access) and CRL distribution points. Per-issuer overrides replace them.
   `ldap://` URLs are skipped (only `http`/`https` are fetched; the lab AD CS certificate lists both, so the HTTP one is used).
2. Find the issuer certificate (the chain ACR stores, else the AIA *CA Issuers* URL).
3. **OCSP** (RFC 6960): POST a request with a random **nonce**. The response must be signed by the issuer or by a delegated responder
   certificate that the issuer signed and that carries the OCSP-signing usage; certificate ID (issuer name hash, key hash, serial) must match; `thisUpdate`/`nextUpdate`
   must be current (5 minutes of clock skew allowed). A responder that does not echo the nonce is accepted but noted (many public responders cache). Results: good, revoked (with reason and time), unknown.
4. **CRL** fallback (RFC 5280) when there is no OCSP URL or it gives no usable answer: the CRL signature, issuer name and validity are verified;
   the serial is looked up. CRLs are cached **until `nextUpdate`** (never longer than 12 hours, 32 CRLs max). **Delta CRLs** (AD CS publishes a weekly base and a daily delta) are fetched and combined when the
   base advertises one; if the delta cannot be fetched or verified the result is still *good* but carries the code `ok_base_only` and a note that revocations newer than the base are not visible.
5. If nothing can answer the result is `unknown` or `error` with the reason (`unreachable`, `bad_signature`, `stale`, `issuer_missing`, `no_endpoint`, ...). Short-lived certificates (10 days or less, such as Let's Encrypt's) legitimately have no endpoint and are reported as `unknown / no_endpoint` and do not alert.

**Let's Encrypt** ended OCSP in 2025 and is CRL-only; **DigiCert** and **Sectigo** still run OCSP (ACR falls back to their CRLs too); **AD CS** publishes a CRL (and a delta CRL) over HTTP when a CDP is configured; an OCSP responder is optional.

Fetching is hardened: HTTP(S) only, link-local/multicast/unspecified addresses refused, redirects limited, 64 MB cap, 15 s timeout. No private keys or secrets are sent anywhere (an OCSP request contains only hashes and the serial).

## Settings (Settings > Integrations > Central revocation checking, or the CLI)

* Enable/disable, check interval in hours (default 24; runs from the scheduler), optional **HTTP proxy** for the outbound OCSP/CRL requests (no credentials in the URL), per-issuer responder URL **override** (OCSP and/or CRL), optionally also check the certificate each device **actually serves** (live TLS handshake to the device endpoint).
* **Alerts** (off by default): an email (SMTP must be set up) when a certificate becomes *revoked*, *error*, or *unknown* for a real problem (stale or badly signed answer, missing issuer...); once per status change, not every run. No alert for `unknown/no_endpoint` (no OCSP/CRL URL in the certificate, normal for short-lived certificates). A *good* result with `ok_base_only` (the delta CRL could not be applied) shows as a **warning** on the certificate page and does not alert. Defaults approved on 2026-12-06.
* **Auto-renew** (off by default): when a certificate is revoked ACR issues a replacement and deploys it, once per revoked version, honouring maintenance windows (`revocation.auto_renew.deferred` when a window is closed).

```bash
acr revcheck set --enabled on --interval-hours 12 --proxy http://proxy.example.org:3128 --alert on --alert-to secops@example.org
acr revcheck override my-ad-ca --crl-url http://pki.example.org/Root.crl
acr revcheck run                # all managed certificates now
acr revcheck run --cert web1 --endpoints
acr revcheck status
```

## Where the result shows up

Certificate page (badge: result, method, reason, revocation time, last check), email reports (summary line, per-certificate result, `revocation` filter), the monitoring API
(`revocation_status`, `revocation_reason`, `revoked_at` on `/certs`, `/summary`, `/health`), the CMDB export (`revocation_status`, `revoked_on`, `revocation_reason`),
Prometheus (`acr_cert_revoked{...}`, `acr_cert_revocation_status{status}`), and the audit log (`revocation.status` on every change, `revocation.run`, `revocation.auto_renew*`).

## Test evidence

* Unit tests (`tests/test_revcheck.py`, 31 tests) use a generated test CA and `cryptography.x509.ocsp` responses: good, revoked with reason, unknown, nonce echo/mismatch, wrong signer, delegated responder (valid, unauthorised), stale/future
  responses, CRL good/revoked/bad signature/wrong issuer/expired, CRL cache honouring `nextUpdate`, delta CRL (revoked in delta, not in delta, missing, forged, wrong base), override URLs, proxy, SSRF guard, alerts once per change, auto-renew once per version.
* Live, read-only, 2026-12-06 (no secrets involved, only public certificates and public OCSP/CRL URLs):

| Certificate | Method | Result |
|---|---|---|
| `www.digicert.com` (DigiCert EV RSA CA G2) | OCSP `ocsp.digicert.com` | good (nextUpdate 2026-12-12; responder does not echo the nonce); its CRLs also report good |
| `sectigo.com` (Sectigo OV R36) | OCSP `ocsp.sectigo.com` | good |
| `revoked.badssl.com` (Let's Encrypt YE1, production, no OCSP) | CRL `ye1.c.lencr.org/39.crl` | **revoked, key compromise, 2026-11-17** (this certificate is deliberately revoked) |
| `www.google.com` (Google Trust Services WE2) | CRL `c.pki.goog/we2/...crl` | good |
| `revtest.lab.example.com`, **Let's Encrypt staging** certificate issued through ACR for this test (Route 53 DNS-01, TXT cleaned up) | `acr revcheck run` -> CRL `stg-ye1.c.lencr.org/96.crl` | good (nextUpdate 2026-12-15) |
| `pa440.ad.example.com`, AD CS "ACR Lab Root CA" certificate | CRL `pki.ad.example.com` base + delta | good; both CRLs' signatures verified. Fetched through a lab Windows workstation because this build host cannot reach the lab Windows subnet; the check code ran on the box with those bytes. OCSP not available on this CA. |

  The staging certificate was not revoked afterwards (Let's Encrypt staging CRLs can lag by hours); the revoked path on a live CRL is the production example above.
* Simulated / not done: OCSP revoked and unknown against a real CA (only locally generated responses), AD CS revoked certificate, AD CS OCSP, certificates served by a device (`--endpoints`) against a live device (tested against a local TLS server), proxy against a real proxy.
