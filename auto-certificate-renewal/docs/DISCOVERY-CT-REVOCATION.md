# Network discovery, CT monitoring, revocation

## Network certificate discovery (`acr scan`)
- Scope must be allow-listed: `ACR_SCAN_ALLOW=10.50.0.0/24,10.60.0.0/24` (scanning is off when unset;
  anything outside is refused; max 4096 hosts per scan).
- Read-only: TCP connect + TLS handshake, the peer certificate is read and the connection closed.
  Fixed rate (`--rate`, default 10 probes/s), `--timeout` per probe, optional `--sni name` (repeat) for
  SNI-routed endpoints. Default ports: 443, 8443, 4443, 5986, 636, 993, 995, 465, 3389.
- Results: `discovered_endpoints` (managed = served cert is one ACR issued), metrics
  `acr_discovered_unmanaged_endpoints` and `acr_discovered_expiry_timestamp_seconds`, alert
  `ACRUnmanagedCertificateExpiring`.

## Certificate Transparency (`acr ct-check <domain>`, `acr ct-ack <id> --note`)
- Cert Spotter API first (crt.sh fallback: crt.sh can answer 200 with an empty list under load).
- Every logged, unexpired certificate for the domain and subdomains is stored; ACR-issued ones are matched by
  serial or SHA-256. Unknown, unacknowledged entries raise `ACRUnknownCTCertificate`.
- Let's Encrypt STAGING and private-CA (AD CS) certificates never appear in CT.

## Revocation
- `acr revoke <cert> [--version N] --reason keyCompromise|superseded|... --yes` revokes at the CA
  (ACME: RFC 8555 revokeCert with the account key; AD CS: `Revoke-AcrCert` on the ACR.CertReq JEA endpoint,
  which needs "Issue and Manage Certificates" for that account; others: revoke at the CA, then `--mark-only`).
  The version is marked revoked and audited (`cert.revoked`); bindings still serving it are listed, so the
  next step is `acr renew-now --cert <cert> --yes`.
- `acr revocation-check [--latest]`: OCSP (when the cert has an OCSP URL) and HTTP CRL (signature verified
  against the issuer) for deployed (default) or newest versions; results in `revocation_checks`, metric
  `acr_revocation_status`, alert `ACRRevokedCertificateServed`. ldap:// CDPs are reported as not checkable.
