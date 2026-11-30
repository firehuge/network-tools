"""Certificate Transparency monitoring for watched domains via Cert Spotter (fallback crt.sh), read-only.

Every certificate logged for the domain (and subdomains) is stored in ct_entries; `known` = ACR issued it
(serial match). Unknown, unacknowledged entries are the signal: someone obtained a certificate for your
names outside ACR (another team, a forgotten system, or mis-issuance). Acknowledge expected ones with
`acr ct-ack <id> --note ...`. Note: Let's Encrypt STAGING certificates are not in production CT logs.
"""
import json
import time
from datetime import datetime, timezone

import httpx

CRTSH = "https://crt.sh/"


CERTSPOTTER = "https://api.certspotter.com/v1/issuances"


def _crtsh(domain, c):
    rows = []
    for q in (f"%.{domain}", domain):
        for attempt in range(3):
            r = c.get(CRTSH, params={"q": q, "output": "json", "exclude": "expired"})
            if r.status_code == 200:
                rows += r.json() if r.text.strip() else []
                break
            if r.status_code < 500 or attempt == 2:
                r.raise_for_status()
            time.sleep(5 * (attempt + 1))
    return rows


def _certspotter(domain, c):
    """Fallback when crt.sh is overloaded (it often returns 502). Unauthenticated: small hourly quota."""
    r = c.get(CERTSPOTTER, params=[("domain", domain), ("include_subdomains", "true"), ("expand", "dns_names"), ("expand", "issuer")])
    r.raise_for_status()
    out = []
    for e in r.json():
        names = e.get("dns_names") or []
        out.append({"id": -int(e["id"]), "serial_number": "", "sha256": e.get("cert_sha256", ""),
                    "issuer_name": (e.get("issuer") or {}).get("friendly_name") or (e.get("issuer") or {}).get("name", ""),
                    "common_name": names[0] if names else "", "name_value": "\n".join(names),
                    "not_before": e.get("not_before"), "not_after": e.get("not_after")})
    return out


def fetch(domain: str, client=None, timeout=60.0):
    c = client or httpx.Client(timeout=timeout, headers={"User-Agent": "ACR-ct-monitor/1"})
    # Cert Spotter first: crt.sh is often overloaded and can answer 200 with an empty list (a false all-clear;
    # seen live 2026-11-30 while Cert Spotter already had the day's certificate).
    try:
        return _certspotter(domain, c), "certspotter"
    except Exception:
        return _crtsh(domain, c), "crt.sh"


def check(db, domain: str, rows=None) -> dict:
    source = "given"
    if rows is None:
        rows, source = fetch(domain)
    serials = {r["serial"].lower().lstrip("0") for r in db.q("SELECT serial FROM cert_versions")}
    shas = {r["sha256"].lower() for r in db.q("SELECT sha256 FROM cert_versions")}
    now = datetime.now(timezone.utc).isoformat(timespec="seconds")
    new = 0
    for e in rows:
        sid = int(e["id"])
        if db.q("SELECT id FROM ct_entries WHERE crtsh_id=?", (sid,), one=True):
            continue
        serial = (e.get("serial_number") or "").lower()
        names = sorted(set((e.get("name_value") or "").split("\n")) - {""})
        known = 1 if (serial and serial.lstrip("0") in serials) or (e.get("sha256", "").lower() in shas and e.get("sha256")) else 0
        db.ex("""INSERT INTO ct_entries(domain,crtsh_id,serial,issuer,common_name,names,not_before,not_after,known,first_seen)
                 VALUES(?,?,?,?,?,?,?,?,?,?)""", (domain, sid, serial, e.get("issuer_name", ""), e.get("common_name", ""),
                                                  json.dumps(names), e.get("not_before"), e.get("not_after"), known, now))
        new += 1
    unk = db.q("SELECT * FROM ct_entries WHERE domain=? AND known=0 AND acknowledged=0 ORDER BY not_before DESC", (domain,))
    return {"domain": domain, "source": source, "logged": len(rows), "new": new, "unknown_unacknowledged": len(unk),
            "unknown": [{"id": u["id"], "cn": u["common_name"], "issuer": u["issuer"][:80], "not_before": u["not_before"], "not_after": u["not_after"]} for u in unk[:25]]}


def ack(db, entry_id: int, note: str):
    db.ex("UPDATE ct_entries SET acknowledged=1, note=? WHERE id=?", (note, entry_id))
