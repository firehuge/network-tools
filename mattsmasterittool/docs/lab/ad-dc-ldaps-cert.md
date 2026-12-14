# Giving a domain controller a proper LDAPS certificate (lab procedure)

MMIT needs certificate-validated LDAPS to a domain controller (signed binds are required by default on current Windows Server, and
MMIT never relaxes that or skips validation). The DC only offers LDAPS when it holds a certificate that:

* is in the DC's local-machine Personal store (or the NTDS service store) with its private key,
* has the DC's full DNS name (FQDN) as subject CN or in the subject alternative name,
* has the Server Authentication EKU,
* chains to a CA the MMIT host trusts.

## Steps

1. On the DC, as a local administrator who is also allowed to enroll on a suitable template, create a request:
   `certreq -new -machine ldaps.inf ldaps.req` (inf: Subject CN=<DC FQDN>, MachineKeySet=TRUE, KeyLength 2048, EKU 1.3.6.1.5.5.7.3.1,
   SAN dns=<DC FQDN>).
2. Submit it to the enterprise CA with a template that allows Server Authentication and that the DC (or the admin) may enroll
   (the built-in Domain Controller Authentication or Kerberos Authentication templates, or a lab template):
   `certreq -submit -config "<CA host>\<CA name>" -attrib "CertificateTemplate:<template>" ldaps.req ldaps.cer`
3. Install it: `certreq -accept -machine ldaps.cer`. The DC picks it up within about a minute.
4. Verify from the MMIT host: `openssl s_client -connect <DC FQDN>:636 -CAfile <root.pem> -verify_return_error`, and with ldap3 StartTLS.
5. Put the CA root (public part only) on the MMIT host and set the LDAPS CA file setting (ldap_ca_file; ca_file in the AD
   management directory settings). Certificate validation stays on.

## Lab note

The lab enterprise CA originally published a single template with a restricted enrollment list, so a DC request was denied by the policy
module. The built-in *Domain Controller Authentication* template was then published on the CA (owner-approved, no other CA change); the
DC enrolled its machine certificate with that template from a SYSTEM-context task (the template's enroll right belongs to the DC computer
account), and LDAPS on 636 validated against the lab root with the DC name. Keycloak needs the root CA in its truststore
(KC_TRUSTSTORE_PATHS, restart) and the MMIT host needs the DC FQDN to resolve (hosts entry or DNS), because the certificate carries the
FQDN only.
