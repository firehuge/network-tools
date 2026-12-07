# CA providers

ACR always builds the key and CSR itself; a CA only signs. Status uses the same words as
[TESTING-STATUS.md](TESTING-STATUS.md). Only Let's Encrypt (staging + production) and AD CS were run live.

## ACME CAs (issuer kind `acme`)

Set `settings.directory` to a preset or to any RFC 8555 directory URL. Account keys are kept in the vault.
EAB = External Account Binding: put the key id in `settings.eab_kid` and the HMAC in the secret (`eab_hmac`).
ACR refuses to register without EAB for CAs that require it.

| Preset | Directory | EAB | Status | Notes |
|---|---|---|---|---|
| `letsencrypt-staging` | acme-staging-v02.api.letsencrypt.org | no | Live-verified | ARI, profiles (`classic` / `shortlived` / `tlsserver`); 2026-12-07 classic was 64 days, shortlived 160 hours |
| `letsencrypt` | acme-v02.api.letsencrypt.org | no | Live-verified | one production cert issued in the lab |
| `zerossl` | acme.zerossl.com/v2/DV90 | yes | Untested preset | EAB from the ZeroSSL dashboard or API ([docs](https://zerossl.com/documentation/acme/)) |
| `google` / `google-staging` | dv.acme-v02(.test-api).pki.goog | yes | Untested preset | `gcloud publicca external-account-keys create` ([docs](https://cloud.google.com/certificate-manager/docs/public-ca-tutorial)) |
| `buypass` / `buypass-staging` | api.buypass.com / api.test4.buypass.no | no | Untested preset | 180-day certs, rate limits ([docs](https://www.buypass.com/products/tls-ssl-certificates/go-ssl)) |
| `sslcom-rsa` / `sslcom-ecc` | acme.ssl.com/sslcom-dv-{rsa,ecc} | yes | Untested preset | EAB from the SSL.com account ([docs](https://www.ssl.com/guide/ssl-tls-certificate-issuance-and-revocation-with-acme/)) |
| `digicert` | acme.digicert.com/v2/acme/directory/ | yes | Untested preset | CertCentral ACME URL + EAB ([docs](https://docs.digicert.com/en/certcentral/certificate-tools/certificate-lifecycle-automation-guides/third-party-acme-integration/request-and-manage-certificates-with-acme.html)) |
| Sectigo ACME | URL from SCM / Sectigo account | yes | Untested (custom URL) | e.g. `https://acme.sectigo.com/v2/OV` ([docs](https://www.sectigo.com/resource-library/sectigo-acme)) |
| Entrust ACME | URL from Entrust Certificate Services | yes | Untested (custom URL) | Entrust has no other API here ([docs](https://www.entrust.com/knowledgebase/ssl/how-to-use-acme-with-entrust-certificate-services)) |
| step-ca | `https://<ca>/acme/<provisioner>/directory` | optional | Untested (custom URL) | set `settings.private: true` and `ca_bundle` ([docs](https://smallstep.com/docs/step-ca/acme-basics/)) |
| EJBCA / Keyfactor ACME | `https://<host>/ejbca/acme/<alias>/directory` | optional | Untested (custom URL) | set `settings.private: true` ([docs](https://docs.keyfactor.com/ejbca/latest/acme)) |

The challenge is always DNS-01 through the configured DNS provider (Route 53 today), so wildcards and devices without
public HTTP work the same with every ACME CA.

## API-based CAs (inferred, untested)

Written from vendor API docs (citations in `app/issuers/inferred.py`). The request shapes are checked by mocked tests in
`tests/test_inferred_issuers.py`. None were run against the real service.

| Kind | CA | Auth (stored in vault) | Flow |
|---|---|---|---|
| `vault-pki` | HashiCorp Vault / OpenBao PKI | token | `POST /v1/<mount>/sign/<role>` with the CSR |
| `aws-pca` | AWS Private CA | IAM keys (or instance role) | IssueCertificate → waiter → GetCertificate |
| `ejbca` | Keyfactor EJBCA | client certificate (mTLS) | REST `certificate/pkcs10enroll` |
| `keyfactor` | Keyfactor Command | user/password | `POST /KeyfactorAPI/Enrollment/CSR`; non-issued disposition → pending |
| `digicert` | DigiCert CertCentral | API key | order → poll → download `pem_all`; OV/EV stay pending until validated |
| `sectigo` | Sectigo Certificate Manager | login/password + customerUri | `ssl/v1/enroll` → `ssl/v1/collect/<id>/x509CO` |
| `venafi-tpp` | Venafi TPP / CyberArk Certificate Manager Self-Hosted | OAuth bearer token | `Certificates/Request` → `Certificates/Retrieve` |
| Entrust | Entrust Certificate Services | — | use its ACME endpoint (above) |

**Pending orders.** When a CA has not issued yet, ACR saves the order id (issuer secret) and the request key (encrypted,
`certificates.pending_key_enc`). The next run collects the certificate and checks that its public key matches the key
before storing it. This also fixes AD CS manager-approval requests, which previously would have been collected against a
new key.

## Choosing

- Public, browser-trusted, free: Let's Encrypt (default). Use ZeroSSL, Google or Buypass as a second CA if LE is down or rate-limited.
- Internal devices: AD CS (live-verified), step-ca, Vault PKI or AWS Private CA.
- OV/EV or a contract CA: DigiCert or Sectigo. Prefer their ACME endpoint when DV is enough.
