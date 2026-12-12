"""Cisco Firepower Threat Defense managed locally by FDM (Firepower Device Manager) — read-only REST.

Token auth (POST /fdm/token, grant_type=password); every session revokes its token on exit. Only GETs are issued.
The settings export is a flattened, stable text ("section[i].key = value") so backup diff/drift and the FTD-* compliance
regexes work like other vendors. Volatile/identity fields (links, version etags, ids) are dropped."""
import contextlib, httpx

API = "/api/fdm/latest"
SECTIONS = (
    ("hostname", "/devicesettings/default/devicehostnames"),
    ("ntp", "/devicesettings/default/ntp"),
    ("timezone", "/devicesettings/default/timezonesettings"),
    ("logsettings", "/devicesettings/default/logsettings"),
    ("httpaccess", "/devicesettings/default/httpaccesslists"),
    ("sshaccess", "/devicesettings/default/sshaccesslists"),
    ("snmp", "/devicesettings/default/snmpservers"),
    ("aaa", "/devicesettings/default/aaasettings"),
    ("mgmtdns", "/devices/default/mgmtdnssettings"),
    ("managementip", "/devicesettings/default/managementips"),
    ("interfaces", "/devices/default/interfaces"),
    ("accesspolicy", "/policy/accesspolicies"),
    ("objectnat", "/policy/objectnatpolicies"),
    ("manualnat", "/policy/manualnatpolicies"),
    ("networks", "/object/networks"),
    ("networkgroups", "/object/networkgroups"),
    ("tcpports", "/object/tcpports"),
    ("udpports", "/object/udpports"),
    ("portgroups", "/object/portgroups"),
)
DROP = {"links", "version", "id", "paging", "hitCount"}   # hitCount changes with traffic: would be false drift on every backup


class FdmError(RuntimeError): pass


@contextlib.contextmanager
def session(host, port, user, pw, verify=False, transport=None):
    base = f"https://{host}:{port or 443}{API}"
    kw = {"transport": transport} if transport else {}
    with httpx.Client(verify=verify, timeout=30, **kw) as c:
        r = c.post(base + "/fdm/token", json={"grant_type": "password", "username": user, "password": pw})
        if r.status_code in (400, 401, 403): raise FdmError(f"FDM login refused (HTTP {r.status_code}) — check the username/password and that the device is managed locally by FDM (not FMC/CDO)")
        r.raise_for_status(); tok = r.json().get("access_token")
        if not tok: raise FdmError("FDM did not return an access token")
        c.headers["Authorization"] = f"Bearer {tok}"

        def get(path, **params):
            rr = c.get(base + path, params=params or None)
            if rr.status_code == 404: return None
            rr.raise_for_status(); return rr.json()
        try: yield get
        finally:
            try: c.post(base + "/fdm/token", json={"grant_type": "revoke_token", "access_token": tok, "token_to_revoke": tok})
            except Exception: pass


def identity(get):
    s = get("/operational/systeminfo/default") or {}
    hn = ((get("/devicesettings/default/devicehostnames") or {}).get("items") or [{}])[0].get("hostname")
    return dict(hostname=hn, model=s.get("platformModel"), serial=s.get("serialNumber"), version=f"FTD {s.get('softwareVersion') or ''}".strip())


def _flat(prefix, v, out):
    if isinstance(v, dict):
        for k in sorted(v):
            if k not in DROP: _flat(f"{prefix}.{k}", v[k], out)
    elif isinstance(v, list):
        if not v: out.append(f"{prefix} = []")
        for i, x in enumerate(v): _flat(f"{prefix}[{i}]", x, out)
    else:
        out.append(f"{prefix} = {'null' if v is None else str(v).lower() if isinstance(v, bool) else v}")


def _items(get, path):
    j = get(path, limit=1000)
    return (j or {}).get("items") or []


def export(get):
    """-> text: '# MMIT_SOURCE mode=full_api' + FTD identity + flattened settings, access rules and NAT rules."""
    idn = identity(get)
    out = ["# MMIT_SOURCE mode=full_api", "# MMIT_FTD_FDM export (read-only REST)", f"# version {idn['version']} model {idn['model']}"]
    for name, path in SECTIONS:
        items = _items(get, path)
        out.append(f"## {name} ({len(items)})")
        for i, it in enumerate(items): _flat(f"{name}[{i}]", it, out)
        if name == "accesspolicy":
            for i, pol in enumerate(items):
                rules = _items(get, f"/policy/accesspolicies/{pol['id']}/accessrules")
                out.append(f"## accessrules policy[{i}] ({len(rules)})")
                for j, r in enumerate(rules): _flat(f"accesspolicy[{i}].rule[{j}]", r, out)
        if name in ("objectnat", "manualnat"):
            for i, pol in enumerate(items):
                rules = _items(get, f"/policy/{'objectnatpolicies' if name == 'objectnat' else 'manualnatpolicies'}/{pol['id']}/{'objectnatrules' if name == 'objectnat' else 'manualnatrules'}")
                out.append(f"## {name}rules policy[{i}] ({len(rules)})")
                for j, r in enumerate(rules): _flat(f"{name}[{i}].rule[{j}]", r, out)
    return "\n".join(out) + "\n"
