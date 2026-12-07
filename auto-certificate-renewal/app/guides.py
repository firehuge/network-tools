"""Plain-language, bring-your-own-account setup guides shown (collapsed) inside the device wizard, the device page and
the Settings forms. Generic names only (acr-api, ACR-Cert-Manager, example.com). Each guide says whether it was
lab-verified or built from the vendor's public documentation.
"""
from __future__ import annotations

LAB = "Lab-verified"
DOCS = "Built from public vendor docs; not lab-verified"


def G(title, verified, steps, code=(), docs=(), note=""):
    return {"title": title, "verified": verified, "steps": list(steps), "code": list(code), "docs": list(docs), "note": note}


# ------------------------------------------------------------------------------------------------ devices
DEVICE_GUIDES = {
    "panos": G("Create a least-privilege XML API account on a Palo Alto firewall or Panorama", LAB, [
        "Device > Admin Roles > Add. Name it acr-cert, role type Device. XML API tab: enable only Configuration, Operational Requests, Commit and Import (disable Report, Log, User-ID, Export, IoT). Web UI and REST API tabs: disable everything. Command Line: None. (Panorama: Panorama > Admin Roles, type Panorama, same XML API boxes.)",
        "Device > Administrators > Add. Name: acr-cert. Administrator Type: Role Based, profile acr-cert. A long random password (local authentication). Commit.",
        "Optional: Device > Setup > Interfaces > Management > Permitted IP Addresses: add the ACR server (this limits every management service, so include your admin hosts too).",
        "In ACR, type acr-cert in the Admin name field (ACR commits only that admin's changes), then click Retrieve API token and enter acr-cert's password once. ACR asks the firewall for an API key (type=keygen) and stores only the key, encrypted. Or run the command below yourself and paste the key.",
        "The XML API cannot limit configuration changes to one part of the config, so treat the key as privileged."],
        code=[("Generate the key yourself (POST keeps the password out of URLs and logs)", "curl -sk -X POST https://FIREWALL/api/ --data-urlencode type=keygen --data-urlencode user=acr-cert --data-urlencode \"password@/path/to/0600-password-file\"")],
        docs=[("ACR vendor API setup (lab-tested steps)", "/help/vendor-setup"),
              ("PAN-OS: get your API key", "https://docs.paloaltonetworks.com/pan-os/11-1/pan-os-panorama-api/get-started-with-the-pan-os-xml-api/get-your-api-key")],
        note="Lab-tested on PA-440 11.1 (normal) and PA-VM 11.1 in FIPS-CC mode with this role. The keygen request (POST, password in the body) was also verified on a PA-VM 12.1.9 in FIPS-CC mode on 2026-12-06."),
    "fortigate": G("Create a REST API admin and token on a FortiGate", LAB, [
        "System > Admin Profiles > Create New acr-cert: VPN Read/Write; Firewall > Custom > Other Read/Write (only for the ssl-ssh-profile binding); System > Custom > Configuration Read/Write (only for the admin GUI binding; also lets ACR read HA and FIPS-CC state); User & Device Read/Write (only for the user-peer binding); everything else None.",
        "System > Administrators > Create New > REST API Admin: username acr-cert, profile acr-cert, VDOM root (or the VDOM that owns the certificates), PKI group off, CORS off, Trusted Hosts = the ACR server /32.",
        "Save. The FortiGate shows the API key once: paste it into ACR's API key field. ACR stores it encrypted.",
        "Lost the key? Run the CLI command below (or use Retrieve API token in ACR, which runs it over SSH). A new key replaces the old one, so anything else using the old key stops working."],
        code=[("Generate a new key from the CLI", "execute api-user generate-key acr-cert")],
        docs=[("ACR vendor API setup (lab-tested steps)", "/help/vendor-setup"),
              ("FortiOS REST API admin", "https://docs.fortinet.com/document/fortigate/7.4.0/administration-guide/399023/rest-api-administrator")],
        note="Profile and REST API admin lab-tested on a FortiGate 61E (FortiOS 7.4.9, FIPS-CC). Retrieve API token over SSH is built from Fortinet docs and not lab-tested."),
    "f5": G("Create an iControl REST account on F5 BIG-IP", LAB, [
        "System > Users > User List > Create: a local user (for example acr-cert) with the Administrator role and Terminal Access bash (util/bash), so ACR can install crypto objects and stage the management (httpd) certificate.",
        "Restrict the user's allowed addresses to the ACR server if you can.",
        "Store the username and password in ACR. ACR asks BIG-IP for a short-lived token at each run (tokens expire after 20 minutes, so ACR does not store them). The same login is used for the SSH fallback of the httpd binding.",
        "Click Retrieve API token in ACR to check that the login works."],
        docs=[("ACR vendor API setup (lab-tested steps)", "/help/vendor-setup"),
              ("iControl REST authentication", "https://clouddocs.f5.com/products/extensions/f5-appsvcs-extension/latest/userguide/authentication.html")],
        note="Lab-tested on BIG-IP 17.5."),
    "ftd": G("FDM-managed Cisco FTD account", LAB, [
        "FDM accepts the admin account, or a local user with the Administrator role (Device > System Settings > Users, FTD 7.x).",
        "ACR uses the FDM REST API's OAuth password grant and refreshes the token itself. Store the username and password; Retrieve API token only tests the login.",
        "FTDs managed by FMC are not covered by this adapter."],
        docs=[("FDM REST API authentication", "https://www.cisco.com/c/en/us/td/docs/security/firepower/ftd-api/guide/ftd-rest-api.html")]),
    "cisco-iosxe": G("SSH account on Cisco IOS XE", LAB, [
        "Create a local user for ACR with privilege 15 (certificate import needs config mode), or a parser view that allows crypto pki commands.",
        "Allow SSH from the ACR server only (an access-class on the vty lines).",
        "IOS XE takes RSA certificates only (ECDSA PKCS#12 import fails); ACR greys out ECDSA for these devices."],
        code=[("Example", "username acr-api privilege 15 algorithm-type scrypt secret <password>\nline vty 0 4\n access-class ACR-ONLY in\n transport input ssh")],
        docs=[("IOS XE PKI configuration", "https://www.cisco.com/c/en/us/support/docs/security-vpn/public-key-infrastructure-pki/")]),
    "cisco-asa": G("SSH account on Cisco ASA", DOCS, ["Create a local user with privilege 15 and allow SSH from the ACR server only (ssh <acr-ip> 255.255.255.255 <interface>)."]),
    "pfsense": G("pfSense account", LAB, [
        "System > User Manager > Add. Username: acr-api. Add the privileges 'WebCfg - Diagnostics: Command' and 'WebCfg - System: Certificate Manager' (web GUI transport), or 'User - System: Shell account access' for SSH.",
        "pfSense has no API token; ACR logs in with the username and password."],
        docs=[("pfSense user privileges", "https://docs.netgate.com/pfsense/en/latest/usermanager/privileges.html")]),
    "vyos": G("SSH account on VyOS", LAB, ["set system login user acr-api authentication plaintext-password '<password>' (or public-keys), commit, save. ACR needs configuration mode."]),
    "mikrotik": G("RouterOS account", LAB, [
        "/user group add name=acr-cert policy=ssh,ftp,read,write,sensitive",
        "/user add name=acr-api group=acr-cert password=<password> address=<acr-server-ip>/32",
        "ACR uploads the files with SFTP and imports them over SSH."]),
    "iis": G("Windows / IIS account for WinRM", LAB, [
        "Create a domain or local account (for example svc-acr). Prefer a JEA endpoint so the account can only import certificates and change IIS bindings (docs/JEA.md).",
        "Enable WinRM over HTTPS (port 5986) and allow it from the ACR server only."]),
    "cisco-aci": G("APIC account", LAB, ["Admin > AAA > Users: create a local user with a security domain and the admin role for the fabric's key rings (or a custom role with 'admin' privilege on aaa/pki objects)."]),
    "ssh": G("Linux / SSH account", LAB, [
        "Create a user (for example acr) with an SSH key. Give it write access to the certificate folder and a sudo rule for the reload command only.",
        "Example sudo rule: acr ALL=(root) NOPASSWD: /usr/bin/systemctl reload nginx"]),
    "generic-api": G("API account for this device", DOCS, [
        "Create a dedicated account or API client for ACR with rights to import certificates and change the TLS binding only.",
        "Limit it to the ACR server's IP address where the device allows that.",
        "Paste the credentials into the API fields. Secrets are stored encrypted and never shown again."]),
}

# ------------------------------------------------------------------------------------------------ DNS
R53_POLICY = """{
  "Version": "2012-10-17",
  "Statement": [
    {"Sid": "AcmeTxtInThisZone", "Effect": "Allow",
     "Action": ["route53:ChangeResourceRecordSets", "route53:ListResourceRecordSets"],
     "Resource": "arn:aws:route53:::hostedzone/Z0123456789EXAMPLE"},
    {"Sid": "WaitForChange", "Effect": "Allow", "Action": "route53:GetChange", "Resource": "arn:aws:route53:::change/*"},
    {"Sid": "FindZone", "Effect": "Allow", "Action": "route53:ListHostedZonesByName", "Resource": "*"}
  ]
}"""
R53_TIGHT = """"Condition": {
  "ForAllValues:StringEquals": {"route53:ChangeResourceRecordSetsRecordTypes": ["TXT"]},
  "ForAllValues:StringLike": {"route53:ChangeResourceRecordSetsNormalizedRecordNames": ["_acme-challenge.*"]}
}"""

DNS_GUIDES = {
    "route53": G("AWS Route 53: a key that can only touch one hosted zone", LAB, [
        "Find the zone ID: Route 53 > Hosted zones > click your domain > Hosted zone ID (starts with Z).",
        "IAM > Policies > Create policy > JSON. Paste the policy below and replace Z0123456789EXAMPLE with your zone ID. Name it acr-dns01-<domain>.",
        "Optional, stricter: add the Condition below to the first statement so the key can only write TXT records named _acme-challenge.*. (Leave it out if you want the readiness check's Fix it button to add CAA records.)",
        "IAM > Users > Create user acr-dns01 (no console access) and attach the policy. Then Security credentials > Create access key > 'Application running outside AWS'. Copy the access key ID and secret into ACR; the secret is shown only once by AWS and never again by ACR.",
        "Running ACR in AWS? Skip the user: put the policy on a role and fill in 'Role to assume' instead of keys.",
        "Region: Route 53 is global. The region only matters for the sign-in (STS) call; us-east-1 is fine."],
        code=[("Least-privilege IAM policy (one hosted zone)", R53_POLICY), ("Optional condition: TXT records named _acme-challenge.* only (from AWS docs)", R53_TIGHT)],
        docs=[("Route 53 IAM permissions", "https://docs.aws.amazon.com/Route53/latest/DeveloperGuide/r53-api-permissions-ref.html"),
              ("Fine-grained record conditions", "https://docs.aws.amazon.com/Route53/latest/DeveloperGuide/specifying-rrset-conditions.html")],
        note="The basic policy is lab-verified (Let's Encrypt staging and production DNS-01). The optional condition is from AWS docs."),
    "cloudflare": G("Cloudflare: a token limited to one zone's DNS", "Live-verified: production Let's Encrypt DNS-01 against a real Cloudflare zone (2026-12-06), on a PAN-OS 12.1 FIPS-CC firewall with ECDSA P-256. Also covered by mocked API tests", [
        "Cloudflare dashboard > My Profile > API Tokens > Create Token > Create Custom Token.",
        "Choose Start with a Zone policy. That scopes the token to one domain, which is all ACR needs.",
        "Permissions: DNS: Edit and Zone: Read. Zone Resources: Include > Specific zone > your domain. Leave every other permission off.",
        "For a test token, set an expiry of 30 or 90 days rather than No expiration. Optional: Client IP Address Filtering = the ACR server's public IP.",
        "Create the token and paste it into ACR (zone name, then Test). Cloudflare shows the token once; ACR never shows it again."],
        docs=[("Create an API token", "https://developers.cloudflare.com/fundamentals/api/get-started/create-token/")],
        note="LIVE: ACR removes every _acme-challenge TXT record after each order, whether it succeeds or fails."),
    "azure": G("Azure DNS: a service principal limited to one zone", DOCS, [
        "Create an app registration / service principal for ACR (az ad sp create-for-rbac --name acr-dns01).",
        "Assign the built-in role 'DNS Zone Contributor' scoped to the one DNS zone resource (not the subscription).",
        "You need: tenant ID, client ID, client secret, subscription ID, resource group and zone name.",
        "ACR has no Azure DNS provider yet: use CNAME delegation to acme-dns, or the manual records path, until it does."],
        code=[("Scope the role to one zone", "az role assignment create --assignee <client-id> --role 'DNS Zone Contributor' --scope /subscriptions/<sub>/resourceGroups/<rg>/providers/Microsoft.Network/dnszones/example.com")],
        docs=[("Azure DNS RBAC", "https://learn.microsoft.com/azure/dns/dns-protect-zones-recordsets")]),
    "gcp": G("Google Cloud DNS: a service account for one zone", DOCS, [
        "Create a service account acr-dns01. Grant a custom role with dns.changes.create, dns.changes.get, dns.resourceRecordSets.create/delete/list/update and dns.managedZones.list (or roles/dns.admin if you accept broader rights) on the project that holds the zone.",
        "Create a JSON key, or use workload identity if ACR runs in GCP.",
        "ACR has no Cloud DNS provider yet: use CNAME delegation or the manual records path."],
        docs=[("Cloud DNS access control", "https://cloud.google.com/dns/docs/access-control")]),
    "digitalocean": G("DigitalOcean DNS", DOCS, ["API > Tokens > Generate New Token with custom scopes: domain read, create, update and delete.",
                                                "ACR has no DigitalOcean provider yet: use CNAME delegation or manual records."],
                        docs=[("DigitalOcean API tokens", "https://docs.digitalocean.com/reference/api/create-personal-access-token/")]),
    "godaddy": G("GoDaddy DNS", DOCS, ["Create a production API key and secret at developer.godaddy.com.",
                                      "GoDaddy limits the DNS API to larger accounts; if the API refuses, use CNAME delegation (one CNAME added by hand, once).",
                                      "ACR has no GoDaddy provider yet."], docs=[("GoDaddy API", "https://developer.godaddy.com/")]),
    "namecheap": G("Namecheap DNS", DOCS, ["Enable API access (Profile > Tools > API Access; Namecheap has account requirements) and whitelist the ACR server's public IP.",
                                          "Careful: Namecheap's setHosts call replaces every record in the zone. Prefer CNAME delegation for Namecheap domains.",
                                          "ACR has no Namecheap provider yet."], docs=[("Namecheap API", "https://www.namecheap.com/support/api/intro/")]),
    "akamai": G("Akamai Edge DNS", DOCS, ["Identity & Access Management > API clients: create a client with 'DNS - Zone Record Management' read-write for the zone's contract.",
                                         "You get client token, client secret, access token and host (EdgeGrid).", "ACR has no Akamai provider yet."],
                   docs=[("Edge DNS API", "https://techdocs.akamai.com/edge-dns/reference/edge-dns-api")]),
    "ns1": G("IBM NS1 Connect", DOCS, ["Create an API key with DNS > Manage zones, limited to the zone if your account supports per-zone keys.",
                                      "ACR has no NS1 provider yet."], docs=[("NS1 API keys", "https://www.ibm.com/docs/en/ns1-connect")]),
    "oracle": G("Oracle Cloud Infrastructure DNS", DOCS, ["Create a group acr-dns and a policy:",
                                                         "Allow group acr-dns to manage dns-records in compartment <compartment> where target.dns-zone.name = 'example.com'",
                                                         "Add an API signing key for a user in that group.", "ACR has no OCI provider yet."],
                   docs=[("OCI DNS policies", "https://docs.oracle.com/iaas/Content/Identity/Reference/dnspolicyreference.htm")]),
    "he": G("Hurricane Electric (dns.he.net)", DOCS, ["Create the TXT record _acme-challenge.<name> once in dns.he.net, tick 'Enable entry for dynamic DNS' and generate a key for it.",
                                                     "HE has no full API; ACR has no HE provider yet. CNAME delegation is the simplest path."],
               docs=[("dns.he.net dynamic DNS", "https://dns.he.net/docs.html")]),
    "rfc2136": G("RFC 2136 dynamic update (BIND, PowerDNS, Knot)", DOCS, [
        "Create a TSIG key: tsig-keygen -a hmac-sha256 acr-dns01",
        "Allow it to update only _acme-challenge names (BIND update-policy below). Reload the server.",
        "Fill in the server, zone, key name and secret in ACR."],
        code=[("BIND named.conf", 'zone "example.com" {\n  update-policy {\n    grant acr-dns01 subdomain _acme-challenge.example.com. TXT;\n  };\n};')],
        docs=[("BIND update-policy", "https://bind9.readthedocs.io/en/latest/reference.html#namedconf-statement-update-policy")],
        note="UNTESTED: ACR's RFC 2136 provider has not been run against a lab server."),
    "acme-dns": G("acme-dns / CNAME delegation (works with any DNS host)", DOCS, [
        "Run acme-dns (or use one your team trusts) and register: curl -X POST https://acme-dns.example.com/register. Keep username, password, subdomain and fulldomain.",
        "In your real DNS (any provider, by hand, once) add: _acme-challenge.<your name>  CNAME  <fulldomain>.",
        "Fill in the acme-dns details in ACR. ACR then only ever updates acme-dns; your real zone is never touched again."],
        docs=[("acme-dns", "https://github.com/joohoi/acme-dns")],
        note="UNTESTED: ACR's acme-dns provider has not been run against a server."),
    "manual": G("Manual: copy-paste records", DOCS, ["ACR shows the exact records (name, type, value). Add them at your DNS host and click Check again."]),
    "challtestsrv": G("Pebble test DNS (lab only)", LAB, ["Only for automated tests with the Pebble ACME test server."]),
}

# ------------------------------------------------------------------------------------------------ certificate sources
CA_GUIDES = {
    "acme": G("Let's Encrypt and other ACME CAs", LAB, [
        "Contact email: a team mailbox. Let's Encrypt writes about account problems; it no longer sends expiry reminders.",
        "Start with STAGING. Staging certificates are not trusted by browsers but have much higher limits; switch to PRODUCTION when a staging certificate installs cleanly.",
        "Production rate limits (per registered domain): 50 certificates per week, and 5 duplicate certificates (the exact same names) per week. Failed validations are limited too. ACR renews in good time, so normal use stays far below these.",
        "Pick a DNS account: Let's Encrypt checks a temporary _acme-challenge TXT record. Run the domain readiness check first (Settings > Domains).",
        "Other ACME CAs (ZeroSSL, Google Trust Services, DigiCert ACME) need External Account Binding: paste the EAB key ID and HMAC key from the CA's portal. These presets are not lab-tested."],
        docs=[("Let's Encrypt rate limits", "https://letsencrypt.org/docs/rate-limits/"), ("Staging environment", "https://letsencrypt.org/docs/staging-environment/")]),
    "adcs": G("Microsoft AD CS (your company CA)", LAB, [
        "Template: duplicate 'Web Server', give it a name without spaces (for example ACRWebServer), Request Handling: allow private key export is NOT needed (ACR sends a CSR). Subject Name: Supply in the request.",
        "Security tab: give the ACR service account Read and Enroll on the template only. Publish the template on the CA (Certificate Templates > New > Certificate Template to Issue).",
        "Service account: a normal domain user (for example CORP\\svc-acr). No admin rights. Allow it to log on over WinRM to the CA server, preferably through a JEA endpoint (docs/JEA.md).",
        "WinRM over HTTPS on the CA server (port 5986). Pin its certificate: paste the SHA-256 fingerprint so ACR refuses an impostor.",
        "CA config is <server>\\<CA name>; run certutil on the CA to see it."],
        docs=[("ACR AD CS guide", "/help/adcs")]),
    "localca": G("Lab test CA", LAB, ["Built in, for demos and labs. Browsers do not trust it. Nothing to set up."]),
}
for _k in ("vault-pki", "aws-pca", "ejbca", "keyfactor", "digicert", "sectigo", "venafi-tpp"):
    CA_GUIDES[_k] = G("Connecting this CA", DOCS, [
        "Create a dedicated API client or role for ACR that can only request certificates from one profile, template or role.",
        "Paste the details; secrets are stored encrypted and shown only as 'saved'.",
        "This connector is built from the vendor's public API docs and has only been tested against mocks."])


def guide(kind: str, family: str):
    return {"device": DEVICE_GUIDES, "dns": DNS_GUIDES, "ca": CA_GUIDES}[family].get(kind)
