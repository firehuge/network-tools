"""Settings > Certificate sources (issuers) and DNS & cloud accounts, editable in the GUI (admin only).

Secrets are write-only: sealed in the vault like device credentials, never rendered back, audited by field name only.
Environment variables (.env) keep working as the fallback; `origin()` says where each value comes from.
"""
from __future__ import annotations

import json
import os
from dataclasses import dataclass, field

from . import audit
from .util import now_iso


@dataclass(frozen=True)
class F:
    key: str
    label: str
    help: str
    type: str = "text"            # text | select | number | secret | textarea | checkbox
    required: bool = False
    default: str = ""
    options: tuple = ()           # (value, label)
    env: str = ""                 # environment variable used when the field is empty
    placeholder: str = ""
    advanced: bool = False


ACME_DIRS = (("letsencrypt-staging", "Let's Encrypt STAGING (practice, not trusted by browsers)"),
             ("letsencrypt", "Let's Encrypt PRODUCTION (trusted everywhere)"),
             ("zerossl", "ZeroSSL (needs EAB, untested)"), ("google", "Google Trust Services (needs EAB, untested)"),
             ("buypass", "Buypass (untested)"), ("digicert", "DigiCert ACME (needs EAB, untested)"))


@dataclass(frozen=True)
class Kind:
    kind: str
    title: str
    blurb: str
    docs: str                     # /help/<name>
    tested: bool
    fields: tuple = field(default_factory=tuple)
    status: str = ""              # shown on the card: "lab-tested", "simulated", "untested"
    guide: str = ""               # key in guides.DNS_GUIDES / CA_GUIDES (defaults to kind)


ISSUER_KINDS: dict[str, Kind] = {k.kind: k for k in [
    Kind("acme", "Let's Encrypt (or another ACME CA)", "Free public certificates trusted by every browser. ACR proves you own the name by adding a temporary DNS record, so it also needs a DNS account.", "letsencrypt", True, (
        F("directory", "Which service", "Start with STAGING to practice. Switch to PRODUCTION when it works (production has rate limits).", "select", True, "letsencrypt-staging", ACME_DIRS),
        F("email", "Contact email", "Let's Encrypt emails this address about problems with your account. Use a team mailbox.", env="ACR_ACME_EMAIL", placeholder="pki-team@example.com"),
        F("dns_account", "DNS account", "The DNS account (for example Route 53) where ACR adds the temporary proof record. Leave empty to use the AWS settings from the environment.", "select"),
        F("profile", "Default profile", "Optional. 'classic' (90 days), 'tlsserver', or 'shortlived' (6 days). Leave empty for the CA's default. A certificate can still pick its own.", placeholder="classic"),
        F("eab_kid", "EAB key ID", "Only for CAs that need External Account Binding (ZeroSSL, Google, DigiCert). Not needed for Let's Encrypt.", advanced=True),
        F("eab_hmac", "EAB HMAC key", "The secret part of External Account Binding.", "secret", advanced=True),
        F("ca_bundle", "Private CA bundle file", "Only for a private ACME server: path to its CA file on the ACR server.", env="ACR_ACME_CA_BUNDLE", advanced=True),
    )),
    Kind("adcs", "Microsoft AD CS (your company CA)", "Your Windows certificate server. Certificates are trusted by company computers. ACR connects over WinRM HTTPS and the private key never leaves ACR.", "adcs", True, (
        F("transport", "How ACR connects", "WinRM is recommended and tested. Web enrollment (certsrv) is older and untested.", "select", True, "winrm", (("winrm", "WinRM HTTPS (recommended)"), ("web", "Web enrollment pages (certsrv)"))),
        F("host", "CA server name or IP", "The Windows server that runs the CA (or can reach it).", required=True, placeholder="ca01.corp.example.com"),
        F("port", "WinRM port", "Normally 5986 (WinRM over HTTPS).", "number", default="5986"),
        F("ca_config", "CA config", "The CA's name as Windows shows it: <server>\\<CA name>. Run 'certutil' on the CA to see it.", required=True, placeholder="ca01.corp.example.com\\Example Issuing CA"),
        F("template", "Certificate template", "The template name (not the display name) that allows Server Authentication.", default="WebServer", placeholder="WebServer"),
        F("winrm_cert_sha256", "WinRM certificate pin (SHA-256)", "The fingerprint of the CA server's WinRM HTTPS certificate. ACR refuses to connect if it changes. See the AD CS guide for the one-line command.", placeholder="64 hex characters"),
        F("jea_configuration", "JEA endpoint (optional)", "Name of a locked-down PowerShell endpoint, if your team set one up (docs/JEA.md).", advanced=True),
        F("url", "Web enrollment URL", "Only for the web transport, e.g. https://ca01.corp.example.com/certsrv", advanced=True),
        F("username", "Account", "A service account allowed to enroll on the template, e.g. CORP\\svc-acr. No admin rights needed.", "secret", True),
        F("password", "Password", "The service account's password.", "secret", True),
    )),
    Kind("localca", "Lab test CA (built in)", "A practice CA inside ACR for labs and demos. Browsers will not trust it.", "adapters", True, (
        F("days", "Certificate lifetime (days)", "How long each certificate lasts.", "number", default="30"),
        F("ca_name", "CA name", "Shown as the issuer on certificates.", default="ACR Lab CA"),
    )),
    Kind("vault-pki", "HashiCorp Vault PKI", "A private CA in HashiCorp Vault. (Built from the vendor docs; not lab-tested.)", "adapters", False, (
        F("url", "Vault address", "For example https://vault.example.com:8200", required=True),
        F("mount", "PKI mount", "Where the PKI engine is mounted.", default="pki"),
        F("role", "Role", "The PKI role that may issue these names.", required=True),
        F("namespace", "Namespace", "Vault Enterprise namespace, if used.", advanced=True),
        F("token", "Vault token", "A token limited to pki/sign/<role>.", "secret", True),
    )),
    Kind("aws-pca", "AWS Private CA", "A private CA in AWS. (Built from the vendor docs; not lab-tested.)", "adapters", False, (
        F("ca_arn", "CA ARN", "The Private CA's ARN.", required=True, placeholder="arn:aws:acm-pca:us-east-1:111122223333:certificate-authority/..."),
        F("region", "Region", "AWS region of the CA.", default="us-east-1"),
        F("days", "Lifetime (days)", "Certificate lifetime.", "number", default="365"),
        F("aws_access_key_id", "Access key ID", "Leave empty to use the server's AWS role or environment.", "secret"),
        F("aws_secret_access_key", "Secret access key", "Leave empty to use the server's AWS role or environment.", "secret"),
    )),
    Kind("ejbca", "Keyfactor EJBCA", "EJBCA REST API. (Not lab-tested.)", "adapters", False, (
        F("url", "EJBCA URL", "Base URL of the REST API.", required=True), F("ca_name", "CA name", "", required=True),
        F("certificate_profile", "Certificate profile", "", default="SERVER"), F("end_entity_profile", "End entity profile", "", default="EMPTY"),
        F("enrollment_code", "Enrollment code", "", "secret"),
    )),
    Kind("keyfactor", "Keyfactor Command", "Keyfactor Command enrollment API. (Not lab-tested.)", "adapters", False, (
        F("url", "Command URL", "", required=True), F("ca", "CA", "Logical CA name in Command.", required=True), F("template", "Template", "", required=True),
        F("username", "Username", "", "secret", True), F("password", "Password", "", "secret", True),
    )),
    Kind("digicert", "DigiCert CertCentral", "DigiCert ordering API (OV/EV wait for validation). (Not lab-tested.)", "adapters", False, (
        F("url", "API URL", "", default="https://www.digicert.com"), F("organization_id", "Organization ID", "", required=True),
        F("product", "Product", "", default="ssl_basic"), F("api_key", "API key", "", "secret", True),
    )),
    Kind("sectigo", "Sectigo Certificate Manager", "Sectigo SCM REST API. (Not lab-tested.)", "adapters", False, (
        F("url", "SCM URL", "", required=True), F("customer_uri", "Customer URI", "", required=True), F("org_id", "Organization ID", "", required=True),
        F("cert_type", "Certificate type ID", "", required=True), F("login", "Login", "", "secret", True), F("password", "Password", "", "secret", True),
    )),
    Kind("venafi-tpp", "Venafi TPP", "Venafi Trust Protection Platform. (Not lab-tested.)", "adapters", False, (
        F("url", "TPP URL", "", required=True), F("policy_dn", "Policy folder (DN)", "", required=True), F("access_token", "Access token", "", "secret", True),
    )),
]}
# Shown read-only (configured from the CLI; these need files on the CA host or are tests only).
CLI_ONLY = {"opensslca": "OpenSSL CA (configured with acr add-issuer; needs files on the CA host)"}

DNS_KINDS: dict[str, Kind] = {k.kind: k for k in [
    Kind("route53", "AWS Route 53", "ACR adds and removes a temporary _acme-challenge TXT record in one hosted zone so Let's Encrypt can check you own the name.", "letsencrypt", True, (
        F("zone_id", "Hosted zone ID", "Route 53 > Hosted zones > your zone > Hosted zone ID (starts with Z).", required=True, env="ACR_ROUTE53_ZONE_ID", placeholder="Z0EXAMPLEEXAMPLEEX"),
        F("region", "Region", "Region for the AWS sign-in calls. Route 53 itself is global.", default="us-east-1", env="AWS_DEFAULT_REGION"),
        F("role_arn", "Role to assume (optional)", "Use an IAM role instead of keys, e.g. when ACR runs in AWS. Leave empty to use the keys below.", placeholder="arn:aws:iam::111122223333:role/acr-dns"),
        F("aws_access_key_id", "Access key ID", "An IAM user limited to this zone (policy in the Let's Encrypt guide). Leave empty to use the environment or the server's role.", "secret", env="AWS_ACCESS_KEY_ID"),
        F("aws_secret_access_key", "Secret access key", "The secret that goes with the access key.", "secret", env="AWS_SECRET_ACCESS_KEY"),
        F("ttl", "Record TTL (seconds)", "How long resolvers cache the proof record.", "number", default="60", advanced=True),
    )),
    Kind("cloudflare", "Cloudflare", "A scoped API token edits the _acme-challenge TXT record in one zone.", "letsencrypt", False, (
        F("zone", "Zone (domain)", "The domain as Cloudflare shows it, for example example.com.", required=True, placeholder="example.com"),
        F("zone_id", "Zone ID (optional)", "Overview page > API > Zone ID. Leave empty and ACR looks it up from the zone name.", advanced=True),
        F("api_token", "API token", "A token with Zone > DNS > Edit for this zone only (see the guide).", "secret", True),
        F("ttl", "Record TTL (seconds)", "", "number", default="60", advanced=True),
    ), status="simulated"),
    Kind("rfc2136", "RFC 2136 / TSIG (BIND, PowerDNS, Knot)", "Standard DNS dynamic updates signed with a TSIG key.", "letsencrypt", False, (
        F("server", "DNS server", "The primary server that accepts updates (name or IP).", required=True),
        F("port", "Port", "", "number", default="53"),
        F("zone", "Zone", "", required=True, placeholder="example.com"),
        F("tsig_key_name", "TSIG key name", "", placeholder="acr-dns01"),
        F("tsig_algorithm", "TSIG algorithm", "", "select", False, "hmac-sha256", (("hmac-sha256", "HMAC-SHA256"), ("hmac-sha512", "HMAC-SHA512"))),
        F("tsig_secret", "TSIG secret", "The base64 secret from tsig-keygen.", "secret"),
    ), status="untested"),
    Kind("acme-dns", "acme-dns (CNAME delegation, any DNS host)", "You add one CNAME by hand once; ACR then only updates acme-dns.", "letsencrypt", False, (
        F("url", "acme-dns server URL", "", required=True, placeholder="https://acme-dns.example.com"),
        F("subdomain", "Subdomain", "From /register.", required=True),
        F("fulldomain", "Full domain", "From /register. Your _acme-challenge CNAME points here.", required=True),
        F("username", "Username", "From /register.", required=True),
        F("password", "Password", "From /register.", "secret", True),
    ), status="untested"),
    Kind("challtestsrv", "Pebble test DNS (lab only)", "Only for automated tests with the Pebble test CA.", "letsencrypt", True, (
        F("url", "challtestsrv URL", "", default="http://127.0.0.1:8055"),
    )),
]}


# Providers with a guide but no ACR adapter yet: the guide plus the CNAME-delegation (acme-dns) or manual-records path.
GUIDE_ONLY_DNS = {"azure": "Azure DNS", "gcp": "Google Cloud DNS", "digitalocean": "DigitalOcean", "godaddy": "GoDaddy",
                  "namecheap": "Namecheap", "akamai": "Akamai Edge DNS", "ns1": "IBM NS1 Connect", "oracle": "Oracle Cloud DNS",
                  "he": "Hurricane Electric", "manual": "Any other DNS host (manual records)"}


def _secret_keys(k: Kind):
    return [f.key for f in k.fields if f.type == "secret"]


def origin(f: F, settings: dict, secret: dict) -> str:
    """'GUI', 'environment (NAME)', 'default' or 'not set'."""
    if (secret if f.type == "secret" else settings).get(f.key) not in (None, ""):
        return "GUI"
    if f.env and os.environ.get(f.env):
        return f"environment ({f.env})"
    if f.default:
        return "default"
    return "not set"


def parse_form(k: Kind, form: dict, cur_settings: dict, cur_secret: dict) -> tuple[dict, dict, list[str], list[str]]:
    """(settings, secret, changed_secret_fields, errors). Unknown settings keys (set from the CLI) are kept; secret state
    (ACME account key, pending requests, CA keys) is kept; an empty secret field keeps the stored value."""
    s, sec, changed, errors = dict(cur_settings), dict(cur_secret), [], []
    for f in k.fields:
        if f.type == "secret":
            v = (form.get(f.key) or "").strip()
            if form.get(f"clear_{f.key}") == "1":
                sec.pop(f.key, None)
                changed.append(f.key)
            elif v:
                sec[f.key] = v
                changed.append(f.key)
            if f.required and not sec.get(f.key):
                errors.append(f"{f.label} is required.")
            continue
        v = (form.get(f.key) or "").strip()
        if f.type == "number" and v:
            if not v.isdigit():
                errors.append(f"{f.label} must be a number.")
                continue
            v = int(v)
        if v in ("", None):
            s.pop(f.key, None)
            if f.required and not (f.env and os.environ.get(f.env)) and not f.default:
                errors.append(f"{f.label} is required.")
        else:
            s[f.key] = v
    return s, sec, changed, errors


class Sources:
    """Mixin for Service."""

    # ---- issuers
    def issuer_rows(self):
        out = []
        for r in self.db.q("SELECT * FROM issuers ORDER BY name"):
            s = json.loads(r["settings"] or "{}")
            sec = self.vault.open_json(r["secret_enc"]) if r["secret_enc"] else {}
            k = ISSUER_KINDS.get(r["kind"])
            n = self.db.q("SELECT COUNT(*) n FROM certificates WHERE issuer_id=?", (r["id"],), one=True)["n"]
            out.append({**r, "settings_d": s, "kind_info": k, "editable": bool(k), "certs": n, "enabled": r.get("enabled", 1) != 0,
                        "fields": [{"f": f, "value": "" if f.type == "secret" else s.get(f.key, ""), "saved": bool(sec.get(f.key)),
                                    "origin": origin(f, s, sec)} for f in (k.fields if k else ())]})
        return out

    def save_issuer(self, kind: str, name: str, form: dict, issuer_id=None, actor="cli") -> int:
        k = ISSUER_KINDS.get(kind)
        if not k:
            raise ValueError(f"{kind} issuers are configured from the CLI")
        name = (name or "").strip()
        if not name or len(name) > 60 or not all(ch.isalnum() or ch in "-_." for ch in name):
            raise ValueError("Name: letters, numbers, - _ . only (up to 60).")
        row = self.db.q("SELECT * FROM issuers WHERE id=?", (issuer_id,), one=True) if issuer_id else None
        if row and row["kind"] != kind:
            raise ValueError("The type of an existing source cannot change. Add a new one instead.")
        cur_s = json.loads(row["settings"]) if row else {}
        cur_sec = self.vault.open_json(row["secret_enc"]) if row and row["secret_enc"] else {}
        s, sec, changed, errors = parse_form(k, form, cur_s, cur_sec)
        if kind == "acme" and s.get("dns_account"):
            if not self.db.q("SELECT 1 FROM dns_accounts WHERE name=?", (s["dns_account"],), one=True):
                errors.append("Pick an existing DNS account.")
        if errors:
            raise ValueError(" ".join(errors))
        public = {kk: v for kk, v in s.items() if kk not in _secret_keys(k)}
        enc = self.vault.seal_json(sec) if sec else None
        if row:
            if self.db.q("SELECT 1 FROM issuers WHERE name=? AND id<>?", (name, row["id"]), one=True):
                raise ValueError(f"A source named {name} already exists.")
            self.db.ex("UPDATE issuers SET name=?, settings=?, secret_enc=? WHERE id=?", (name, json.dumps(public), enc, row["id"]))
            iid = row["id"]
            audit.record(self.db, actor, "issuer.update", name, {"kind": kind, "settings": public, "secret_fields_changed": sorted(changed)})
        else:
            if self.db.q("SELECT 1 FROM issuers WHERE name=?", (name,), one=True):
                raise ValueError(f"A source named {name} already exists.")
            iid = self.db.ex("INSERT INTO issuers(name,kind,settings,secret_enc,created) VALUES(?,?,?,?,?)",
                             (name, kind, json.dumps(public), enc, now_iso()))
            audit.record(self.db, actor, "issuer.add", name, {"kind": kind, "settings": public, "secret_fields_set": sorted(changed), "via": "gui"})
        return iid

    def set_issuer_enabled(self, issuer_id, enabled: bool, actor="cli"):
        r = self.db.q("SELECT name FROM issuers WHERE id=?", (issuer_id,), one=True)
        if not r:
            raise ValueError("no such issuer")
        self.db.ex("UPDATE issuers SET enabled=? WHERE id=?", (1 if enabled else 0, issuer_id))
        audit.record(self.db, actor, "issuer.enable" if enabled else "issuer.disable", r["name"], {})

    # ---- DNS accounts
    def dns_rows(self):
        out = []
        for r in self.db.q("SELECT * FROM dns_accounts ORDER BY name"):
            s = json.loads(r["settings"] or "{}")
            sec = self.vault.open_json(r["secret_enc"]) if r["secret_enc"] else {}
            k = DNS_KINDS[r["kind"]]
            used = [i["name"] for i in self.db.q("SELECT name, settings FROM issuers") if json.loads(i["settings"] or "{}").get("dns_account") == r["name"]]
            out.append({**r, "kind_info": k, "used_by": used, "enabled": r["enabled"] != 0,
                        "fields": [{"f": f, "value": "" if f.type == "secret" else s.get(f.key, ""), "saved": bool(sec.get(f.key)),
                                    "origin": origin(f, s, sec)} for f in k.fields]})
        return out

    def env_dns(self) -> list[dict]:
        """What the environment fallback provides (shown so admins know where values come from)."""
        k = DNS_KINDS["route53"]
        return [{"f": f, "origin": origin(f, {}, {})} for f in k.fields]

    def save_dns(self, kind: str, name: str, form: dict, account_id=None, actor="cli") -> int:
        k = DNS_KINDS.get(kind)
        if not k:
            raise ValueError("unknown DNS provider")
        name = (name or "").strip()
        if not name or len(name) > 60 or not all(ch.isalnum() or ch in "-_." for ch in name):
            raise ValueError("Name: letters, numbers, - _ . only (up to 60).")
        row = self.db.q("SELECT * FROM dns_accounts WHERE id=?", (account_id,), one=True) if account_id else None
        cur_s = json.loads(row["settings"]) if row else {}
        cur_sec = self.vault.open_json(row["secret_enc"]) if row and row["secret_enc"] else {}
        s, sec, changed, errors = parse_form(k, form, cur_s, cur_sec)
        if bool(sec.get("aws_access_key_id")) != bool(sec.get("aws_secret_access_key")):
            errors.append("Give both the access key ID and the secret access key (or neither).")
        if errors:
            raise ValueError(" ".join(errors))
        public = {kk: v for kk, v in s.items() if kk not in _secret_keys(k)}
        enc = self.vault.seal_json(sec) if sec else None
        if row:
            old = row["name"]
            if self.db.q("SELECT 1 FROM dns_accounts WHERE name=? AND id<>?", (name, row["id"]), one=True):
                raise ValueError(f"A DNS account named {name} already exists.")
            self.db.ex("UPDATE dns_accounts SET name=?, settings=?, secret_enc=? WHERE id=?", (name, json.dumps(public), enc, row["id"]))
            if old != name:  # keep issuers pointing at it
                for i in self.db.q("SELECT id, settings FROM issuers"):
                    st = json.loads(i["settings"] or "{}")
                    if st.get("dns_account") == old:
                        st["dns_account"] = name
                        self.db.ex("UPDATE issuers SET settings=? WHERE id=?", (json.dumps(st), i["id"]))
            audit.record(self.db, actor, "dns_account.update", name, {"kind": kind, "settings": public, "secret_fields_changed": sorted(changed)})
            return row["id"]
        if self.db.q("SELECT 1 FROM dns_accounts WHERE name=?", (name,), one=True):
            raise ValueError(f"A DNS account named {name} already exists.")
        aid = self.db.ex("INSERT INTO dns_accounts(name,kind,settings,secret_enc,enabled,created) VALUES(?,?,?,?,1,?)",
                         (name, kind, json.dumps(public), enc, now_iso()))
        audit.record(self.db, actor, "dns_account.add", name, {"kind": kind, "settings": public, "secret_fields_set": sorted(changed)})
        return aid

    def set_dns_enabled(self, account_id, enabled: bool, actor="cli"):
        r = self.db.q("SELECT name FROM dns_accounts WHERE id=?", (account_id,), one=True)
        if not r:
            raise ValueError("no such DNS account")
        self.db.ex("UPDATE dns_accounts SET enabled=? WHERE id=?", (1 if enabled else 0, account_id))
        audit.record(self.db, actor, "dns_account.enable" if enabled else "dns_account.disable", r["name"], {})

    def dns_provider(self, account_id):
        from . import dns as dnsprov
        r = self.db.q("SELECT * FROM dns_accounts WHERE id=?", (account_id,), one=True)
        sec = self.vault.open_json(r["secret_enc"]) if r["secret_enc"] else {}
        return dnsprov.build(r["kind"], json.loads(r["settings"] or "{}"), sec, self.cfg)

    def resolve_dns_account(self, settings: dict, secret: dict) -> tuple[dict, dict]:
        """For an ACME issuer with settings.dns_account: the account's provider, settings and secret (not persisted)."""
        name = settings.get("dns_account")
        if not name:
            return settings, secret
        r = self.db.q("SELECT * FROM dns_accounts WHERE name=?", (name,), one=True)
        if not r:
            raise ValueError(f"DNS account {name} not found")
        if not r["enabled"]:
            raise ValueError(f"DNS account {name} is turned off")
        sec = self.vault.open_json(r["secret_enc"]) if r["secret_enc"] else {}
        return ({**settings, "dns": r["kind"], "dns_settings": json.loads(r["settings"] or "{}")}, {**secret, "dns_secret": sec})


def friendly_test(kind: str, ok: bool, detail: str) -> str:
    d = (detail or "").lower()
    if ok:
        return "It works. ACR reached the service and the login was accepted."
    if "disabled" in d or "turned off" in d:
        return "This source is turned off. Turn it on first."
    if any(w in d for w in ("timed out", "timeout")):
        return "No answer in time. Check the address, port and that a firewall lets ACR through."
    if any(w in d for w in ("accessdenied", "access denied", "not authorized", "invalidclienttokenid", "signaturedoesnotmatch", "unauthorized", "401", "403", "logon failure", "credentials")):
        return "The service answered but refused the login. Check the account, keys or token and their permissions."
    if any(w in d for w in ("nosuchhostedzone", "zone id", "hosted zone")):
        return "The hosted zone was not found. Check the zone ID (it starts with Z)."
    if any(w in d for w in ("pin", "fingerprint", "sha256")):
        return "The server's certificate does not match the saved pin. Check the WinRM certificate fingerprint."
    if any(w in d for w in ("refused", "unreachable", "name or service", "getaddrinfo", "no route")):
        return "Could not reach the server. Check the name or IP address and port."
    if "interface is alive" not in d and kind == "adcs":
        return "ACR connected but the CA did not answer the ping. Check the CA config name (server\\CA name)."
    return "The test did not pass. The technical detail below may help."
