# Let's Encrypt with DNS-01

Prove you own the name with a DNS account in **Settings › DNS & cloud accounts**. AWS Route 53 and
Cloudflare are built-in and live-verified. Other hosts can use acme-dns or copy-paste records. Start
with the **staging** directory (`letsencrypt-staging`) and switch an issuer to `letsencrypt` only after
staging works. Production limits: 50 certificates per registered domain per week, and 5 duplicate
certificates per week. ACR removes every `_acme-challenge` record after each order, whether it succeeds
or fails.

## Route 53

1. Make a public hosted zone for the names (for example `lab.example.com`; zone id set by `ACR_ROUTE53_ZONE_ID`).
2. Create an IAM user (or role) used only for ACR, with this policy and nothing else:

```json
{"Version": "2012-10-17", "Statement": [
  {"Effect": "Allow", "Action": ["route53:ChangeResourceRecordSets", "route53:ListResourceRecordSets"],
   "Resource": "arn:aws:route53:::hostedzone/ZONE_ID",
   "Condition": {"ForAllValues:StringLike": {"route53:ChangeResourceRecordSetsNormalizedRecordNames": ["_acme-challenge.*"]}}},
  {"Effect": "Allow", "Action": "route53:GetChange", "Resource": "arn:aws:route53:::change/*"}]}
```

   > **Common mistake: the zone ID is missing from the policy ARN.** Replace `ZONE_ID` in
   > `arn:aws:route53:::hostedzone/ZONE_ID` with your real hosted zone ID, for example `arn:aws:route53:::hostedzone/Z0123456789EXAMPLE`.
   > Use the bare ID: the ARN already contains `hostedzone/`, so do not paste `/hostedzone/Z...` after it.
   > **Symptom:** `AccessDenied` ("no identity-based policy allows the route53:ChangeResourceRecordSets / ListResourceRecordSets action")
   > while `GetChange` still works. ACME orders then fail before the TXT record is created.
   > **Verify** with ACR's credentials (they must succeed without AccessDenied):
   > ```sh
   > aws route53 list-resource-record-sets --hosted-zone-id Z0123456789EXAMPLE --max-items 1
   > acr check-issuer <issuer-name>
   > ```
   > Find the ID with `aws route53 list-hosted-zones-by-name --dns-name example.com` (as an admin; ACR's own policy does not need that call). It prints `/hostedzone/Z...`: keep only the `Z...` part.

   The condition keeps ACR to `_acme-challenge` TXT records. Drop it only if you also use `acr dns-a`
   to manage A records.
3. Put the access key in the ACR vault, or in `.env` with mode 0600. Never put it in git.
4. Start with the **staging** directory (`letsencrypt-staging`). Switch an issuer to `letsencrypt` only after
   staging works. Production limits: 50 certificates per registered domain per week, and 5 duplicate
   certificates per week.
5. ACR removes every `_acme-challenge` record after each order, whether it succeeds or fails.

```sh
acr add-issuer le-staging acme --settings '{"directory":"letsencrypt-staging","email":"you@example.org","dns":"route53"}'
acr add-cert pa440-le le-staging pa440.lab.example.org --key ec256
acr issue pa440-le
```


## Cloudflare

1. In the Cloudflare dashboard go to **My Profile › API Tokens › Create Token**, then **Create Custom Token**.
2. Choose **Start with a Zone policy** so the token is limited to one domain.
3. Permissions: **DNS: Edit** and **Zone: Read**. Zone Resources: **Include › Specific zone ›** your domain.
   Leave every other permission off.
4. For a test, set an expiry of 30 or 90 days rather than **No expiration**. Optionally restrict the token
   to the ACR server's public IP.
5. Create the token, paste it into ACR under **Settings › DNS & cloud accounts › Cloudflare**, set the zone
   name, and click **Test**. Cloudflare shows the token once; ACR never shows it again.
6. Point a Let's Encrypt issuer at that DNS account (`dns_account` is the account name in Settings). The
   token stays in the DNS account and is not copied into the issuer.

```sh
acr add-issuer le-staging acme --settings '{"directory":"letsencrypt-staging","email":"you@example.org","dns_account":"cloudflare"}'
acr add-cert vpn-le le-staging vpn.example.com --key ec256
acr issue vpn-le
```

ARI (RFC 9773) is used automatically. ACR renews inside the CA's suggested window.

## ACME profiles (`classic`, `tlsserver`, `shortlived`)

Let's Encrypt advertises `classic`, `tlsserver` and `shortlived` in both staging and production
(confirmed live 2026-12-07). Set the profile on the certificate (`acr add-cert ... --profile shortlived`
or the Profile field in the web form).

- `classic` is the default if you leave the profile empty. Production certificates lasted 90 days in
  the 2026-12-07 run; staging `classic` lasted 64 days.
- `shortlived` lasts 160 hours (about 6.7 days). The issued certificate has no Subject CN; the name is
  in the SAN only. ACR still puts the CN in the CSR; Let's Encrypt drops it. Use this only if you trust
  automatic renewal (ACR uses ARI / two-thirds of the lifetime, so renewal is around day 4–5).
- Let's Encrypt will not issue ECDSA P-521 or post-quantum (ML-DSA) keys. The highest everyday
  options are ECDSA P-384 and RSA-4096.

