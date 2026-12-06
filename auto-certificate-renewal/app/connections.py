"""How ACR reaches each device type: API, SSH and/or WinRM, which are required or optional, how the API logs in,
whether a token can be retrieved from a username + password, and a bring-your-own-account guide per manufacturer.

Credentials stay in the device's sealed creds blob with the key names the adapters already read (api_key, username,
password, private_key, ...). SSH fields for API-first devices use ssh_* keys so they never collide with API logins.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field

REQUIRED, OPTIONAL, EITHER, UNUSED = "required", "optional", "one of", "not used"


@dataclass(frozen=True)
class Method:
    status: str                     # required | optional | one of | not used
    use: str                        # plain words: what ACR does over this method
    port: int = 0
    creds: tuple = ()               # cred keys this method uses (write-only secrets / usernames)
    auth: tuple = ()                # API auth types offered: api_key | password | oauth_client | token


@dataclass(frozen=True)
class Token:
    how: str                        # plain words
    stores: bool                    # True: the token is stored as the device's API key; False: test-only (short-lived)
    tested: str                     # "lab-verified ..." or "from public docs, not lab-tested"
    warning: str = ""


@dataclass(frozen=True)
class Spec:
    api: Method = Method(UNUSED, "")
    ssh: Method = Method(UNUSED, "")
    winrm: Method = Method(UNUSED, "")
    token: Token | None = None
    no_token: str = ""              # why there is no Retrieve token button
    guide: str = ""                 # key in DEVICE_GUIDES


SSH_CREDS = ("username", "password", "private_key")
AUX_SSH = ("ssh_username", "ssh_password", "ssh_private_key")

SPECS: dict[str, Spec] = {
    "panos": Spec(
        api=Method(REQUIRED, "Imports certificates, binds them and commits over the XML API.", 443, ("api_key", "username", "password"), ("api_key", "password")),
        ssh=Method(UNUSED, "ACR does not use SSH on PAN-OS."),
        token=Token("PAN-OS type=keygen: ACR sends the username and password once and stores the API key it gets back.", True,
                    "lab-verified (PA-VM 12.1.9 FIPS-CC, 2026-12-06)"),
        guide="panos"),
    "fortigate": Spec(
        api=Method(REQUIRED, "Imports and binds certificates over the REST API with a REST API admin token.", 443, ("api_key",), ("api_key",)),
        ssh=Method(OPTIONAL, "Only for Retrieve API token (execute api-user generate-key). ACR does not use SSH for certificates on FortiGate.", 22, AUX_SSH),
        token=Token("Over SSH, ACR runs 'execute api-user generate-key <REST API admin>' and stores the new key.", True,
                    "from Fortinet docs, not lab-tested",
                    "Generating a new key replaces the old one: anything else using the old key stops working."),
        guide="fortigate"),
    "f5": Spec(
        api=Method(REQUIRED, "Uploads, installs and binds certificates over iControl REST.", 443, ("username", "password"), ("password",)),
        ssh=Method(OPTIONAL, "Fallback for the management (httpd) certificate binding only; uses the same username and password.", 22, ()),
        token=Token("POST /mgmt/shared/authn/login. BIG-IP tokens expire after 20 minutes, so ACR only uses this to test the login "
                    "and keeps logging in with the stored username and password.", False, "lab-verified login flow (BIG-IP 17.5)"),
        guide="f5"),
    "ftd": Spec(
        api=Method(REQUIRED, "Uploads and binds certificates, then deploys, over the FDM REST API.", 443, ("username", "password"), ("password",)),
        token=Token("FDM OAuth password grant (/api/fdm/latest/fdm/token). Tokens last about 30 minutes, so this tests the login only.",
                    False, "lab-verified login flow (FTDv 7.4 FDM)"),
        guide="ftd"),
    "cisco-iosxe": Spec(ssh=Method(REQUIRED, "Imports the PKCS#12 and sets the trustpoint over SSH.", 22, ("username", "password", "enable_password")),
                        no_token="IOS XE uses an SSH login; there is no API token.", guide="cisco-iosxe"),
    "cisco-asa": Spec(ssh=Method(REQUIRED, "Imports the certificate over SSH.", 22, ("username", "password", "enable_password")),
                      no_token="ASA uses an SSH login; there is no API token.", guide="cisco-asa"),
    "pfsense": Spec(
        api=Method(EITHER, "Logs in to the web GUI (HTTPS) and runs pfSense's own certificate functions.", 443, ("username", "password"), ("password",)),
        ssh=Method(EITHER, "Same, over SSH (needs an account with shell access).", 22, ("username", "password")),
        no_token="pfSense CE has no built-in REST API token.", guide="pfsense"),
    "vyos": Spec(ssh=Method(REQUIRED, "Sets the PKI tree and the HTTPS certificate over SSH.", 22, SSH_CREDS),
                 no_token="ACR uses SSH on VyOS; no token needed.", guide="vyos"),
    "mikrotik": Spec(ssh=Method(REQUIRED, "Uploads (SFTP) and imports certificates over SSH.", 22, SSH_CREDS),
                     no_token="ACR uses SSH on RouterOS; no token needed.", guide="mikrotik"),
    "iis": Spec(winrm=Method(REQUIRED, "Imports into the Windows certificate store and binds IIS over WinRM HTTPS.", 5986, ("username", "password")),
                no_token="Windows uses an account login over WinRM.", guide="iis"),
    "cisco-aci": Spec(api=Method(REQUIRED, "Uploads key rings over the APIC REST API.", 443, ("username", "password"), ("password",)),
                      no_token="APIC tokens are short-lived; ACR logs in each time with the stored account.", guide="cisco-aci"),
    "strata-cloud-manager": Spec(api=Method(REQUIRED, "Strata Cloud Manager API with OAuth client credentials.", 443, ("client_id", "client_secret", "tsg_id"), ("oauth_client",)),
                                 no_token="OAuth client credentials: ACR fetches a fresh token each time.", guide="generic-api"),
    "kubernetes": Spec(api=Method(REQUIRED, "Writes TLS secrets with a service-account token.", 6443, ("token", "ca_pem"), ("token",)),
                       no_token="Use a service-account token (kubectl create token).", guide="generic-api"),
}
SSH_KINDS = {"ssh-files", "nginx", "apache", "unifi", "haproxy", "tomcat", "junos-srx", "esxi"}


def spec(kind: str, creds: list[str] | tuple = ()) -> Spec:
    if kind in SPECS:
        return SPECS[kind]
    if kind in SSH_KINDS:
        return Spec(ssh=Method(REQUIRED, "Copies files and runs the reload command over SSH.", 22, tuple(c for c in creds if c != "keystore_password") or SSH_CREDS),
                    no_token="SSH login; no token needed.", guide="ssh")
    if kind == "simulated":
        return Spec(api=Method(OPTIONAL, "Test double: nothing to connect to."))
    if kind == "acr-self":
        return Spec(api=Method(OPTIONAL, "Built in: ACR changes its own web certificate on this server; nothing to connect to."))
    return Spec(api=Method(REQUIRED, "Vendor API (built from public docs).", 443, tuple(creds) or ("username", "password"), ("password",)),
                no_token="Not available for this device type yet. Use the manual guide.", guide="generic-api")


def methods(kind: str, creds=()) -> list[tuple[str, Method]]:
    s = spec(kind, creds)
    return [(n, m) for n, m in (("api", s.api), ("ssh", s.ssh), ("winrm", s.winrm)) if m.status != UNUSED]


# ------------------------------------------------------------------------------------------- token retrieval
class TokenError(Exception):
    pass


def retrieve_token(kind: str, host: str, port: int | None, username: str, password: str, settings: dict | None = None,
                   ssh: dict | None = None, transport=None, timeout=20) -> dict:
    """Returns {"api_key": ..., "stored": bool, "message": ...}. Raises TokenError with a plain message."""
    import httpx
    from .cryptopolicy import client_context
    s = settings or {}
    verify = client_context(bool(s.get("verify_tls")))
    ckw = dict(verify=verify, timeout=timeout, **({"transport": transport} if transport else {}))

    def post(url, **kw):  # one short-lived client per call (httpx.post() has no transport argument)
        with httpx.Client(**ckw) as c:
            return c.post(url, **kw)
    if kind == "panos":
        try:
            r = post(f"https://{host}:{port or 443}/api/", data={"type": "keygen", "user": username, "password": password})
        except httpx.HTTPError as e:
            raise TokenError(f"Could not reach {host} ({type(e).__name__}). Check the address and that this ACR server can reach the device on port {port or 443}.")
        m = re.search(r"<key>([^<]+)</key>", r.text)
        if r.status_code == 200 and m:
            return {"api_key": m.group(1), "stored": True, "message": "Got an API key from the firewall."}
        msg = re.search(r"<msg>(?:<line>)?([^<]+)", r.text)
        raise TokenError("The firewall refused the login" + (f": {msg.group(1).strip()}" if msg else f" (HTTP {r.status_code})") +
                         ". Check the username, password and that the admin role allows the XML API.")
    if kind == "f5":
        try:
            r = post(f"https://{host}:{port or 443}/mgmt/shared/authn/login",
                     json={"username": username, "password": password, "loginProviderName": "tmos"})
        except httpx.HTTPError as e:
            raise TokenError(f"Could not reach {host} ({type(e).__name__}). Check the address and that this ACR server can reach the device on port {port or 443}.")
        if r.status_code == 200 and (r.json().get("token") or {}).get("token"):
            return {"api_key": None, "stored": False, "message": "Login works: BIG-IP issued a token. It expires in 20 minutes, so ACR keeps "
                                                                  "the username and password instead of the token."}
        raise TokenError(f"BIG-IP refused the login (HTTP {r.status_code}). Check the account and that it has a role on the partition.")
    if kind == "ftd":
        try:
            r = post(f"https://{host}:{port or 443}/api/fdm/latest/fdm/token",
                     json={"grant_type": "password", "username": username, "password": password})
        except httpx.HTTPError as e:
            raise TokenError(f"Could not reach {host} ({type(e).__name__}). Check the address and that this ACR server can reach the device on port {port or 443}.")
        if r.status_code == 200 and r.json().get("access_token"):
            return {"api_key": None, "stored": False, "message": "Login works: FDM issued a token. It lasts about 30 minutes, so ACR keeps "
                                                                  "the username and password instead."}
        raise TokenError(f"FDM refused the login (HTTP {r.status_code}). Check the account.")
    if kind == "fortigate":
        api_user = (s.get("api_user") or "").strip()
        if not api_user or not re.fullmatch(r"[A-Za-z0-9_.-]{1,35}", api_user):
            raise TokenError("Type the name of the REST API admin (System > Administrators) first.")
        from .adapters.sshcli import SSH
        try:
            with SSH(host, int((ssh or {}).get("port") or 22), username, password, None, s.get("host_key_sha256", ""), timeout=timeout,
                     log=lambda m: None) as c:
                code, out, err = c.run(f"execute api-user generate-key {api_user}", timeout=30)
        except Exception as e:
            raise TokenError(f"SSH to {host} failed: {type(e).__name__}. Check the admin username and password.")
        m = re.search(r"New API key:\s*(\S+)", out)
        if not m:
            raise TokenError("The FortiGate did not return a key: " + (out or err).strip()[:200])
        return {"api_key": m.group(1), "stored": True, "message": f"Generated a new API key for {api_user}."}
    raise TokenError(spec(kind).no_token or "This device type cannot hand out a token from a username and password.")


def allowed_creds(kind: str, cap_creds=()) -> set[str]:
    """Every cred key a device of this kind may store: the adapter's own plus the connection methods' (e.g. ssh_*)."""
    keys = set(cap_creds)
    for _, m in methods(kind, cap_creds):
        keys |= set(m.creds)
    return keys


def as_json(kind: str, cap_creds=()) -> dict:
    """Wizard/device-page view of a kind's connection methods (no secrets)."""
    s = spec(kind, cap_creds)
    titles = {"api": "API", "ssh": "SSH", "winrm": "WinRM (Windows remote management)"}
    return {"methods": [{"id": n, "title": titles[n], "status": m.status, "use": m.use, "port": m.port, "creds": list(m.creds), "auth": list(m.auth)}
                        for n, m in methods(kind, cap_creds)],
            "token": ({"how": s.token.how, "stores": s.token.stores, "tested": s.token.tested, "warning": s.token.warning} if s.token else None),
            "no_token": s.no_token, "guide": s.guide}
