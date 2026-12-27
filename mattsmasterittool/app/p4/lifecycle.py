"""Vendor lifecycle (EOL) lookup for CMDB assets.

Matches hardware (vendor+model) and OS/firmware version separately. Normalized milestones:
  eosale, eosoftware, eosupport, eol — each keeps vendor_term, source_url, checked_at.

Preview → user Accept (never auto-overwrite). Sources:
  - endoflife.date API (MIT) for OS products (panos, fortios, cisco-ios-xe, …)
  - Curated/importable hardware table for Palo Alto + Fortinet (official published EOL pages)
  - Cisco EoX API adapter: OFF by default; requires operator-supplied credentials (never minted here); stub-tested

Tenant-isolated via asset org_id. Scheduled refresh flags date changes without applying them.
"""
from __future__ import annotations
import json, os, re, logging
from pathlib import Path
from fastapi import APIRouter, Request, Form, HTTPException, Depends
from fastapi.responses import HTMLResponse, StreamingResponse, PlainTextResponse
from ..db import q, ex, now, conn, DATA_DIR
from ..main import user, require, render, audit
from ..main_p2 import go

log = logging.getLogger("mmit.lifecycle")
router = APIRouter()
ROLES = ("Network", "ISSO", "Admin", "Server", "Finance")
HW_PATH = Path(__file__).resolve().parent / "data" / "lifecycle_hw.json"
EOL_API = "https://endoflife.date/api"
# Map CMDB vendor/OS hints → endoflife.date product slug
EOL_OS_PRODUCTS = {
    "panos": ("palo", "pan-os", "panos"),
    "fortios": ("forti", "fortigate", "fortios"),
    "cisco-ios-xe": ("ios-xe", "ios xe", "cisco ios xe"),
    "ios": ("cisco ios",),  # classic IOS — careful with Apple; only if vendor is cisco
    "rocky-linux": ("rocky linux", "rocky"),
    "almalinux": ("almalinux", "alma linux"),
    "rhel": ("red hat enterprise linux", "rhel", "redhat"),
    "ubuntu": ("ubuntu",),
    "debian": ("debian",),
    "fedora": ("fedora",),
    "oracle-linux": ("oracle linux",),
    "sles": ("suse linux enterprise", "sles"),
    "windows-server": ("windows server",),
    "esxi": ("vmware esxi", "esxi"),
    "proxmox-ve": ("proxmox",),
    "kubernetes": ("kubernetes", "k8s"),
    "docker-engine": ("docker engine", "docker-engine"),
    "postgresql": ("postgresql", "postgres"),
    "mysql": ("mysql",),
    "mariadb": ("mariadb",),
    "redis": ("redis",),
    "nginx": ("nginx",),
    "apache": ("apache http", "httpd"),
    "openssl": ("openssl",),
    "nodejs": ("node.js", "nodejs"),
    "python": ("python",),
    "openjdk": ("openjdk", "java"),
}
_MAJOR_ONLY_EOL_PRODUCTS = frozenset({
    "rocky-linux", "almalinux", "rhel", "debian", "fedora", "oracle-linux", "proxmox-ve",
    "postgresql", "nodejs", "openjdk",
})
FIELDS = ("eosale", "eosoftware", "eosupport", "eol")
FIELD_LABEL = {
    "eosale": "End of Sale",
    "eosoftware": "End of Software Updates",
    "eosupport": "End of Support",
    "eol": "Overall EOL",
}

SCHEMA = """
CREATE TABLE IF NOT EXISTS lifecycle_previews(
  id INTEGER PRIMARY KEY, asset_id INTEGER NOT NULL, org_id INTEGER, who TEXT, ts TEXT,
  payload TEXT NOT NULL, status TEXT DEFAULT 'pending');
CREATE TABLE IF NOT EXISTS asset_lifecycle(
  id INTEGER PRIMARY KEY, asset_id INTEGER NOT NULL, org_id INTEGER,
  scope TEXT NOT NULL, field TEXT NOT NULL,
  date TEXT, vendor_term TEXT, source_url TEXT, checked_at TEXT,
  accepted_ts TEXT, accepted_by TEXT, source TEXT,
  UNIQUE(asset_id, scope, field));
CREATE TABLE IF NOT EXISTS lifecycle_flags(
  id INTEGER PRIMARY KEY, asset_id INTEGER, org_id INTEGER, scope TEXT, field TEXT,
  old_date TEXT, new_date TEXT, source_url TEXT, ts TEXT, seen INTEGER DEFAULT 0);
CREATE TABLE IF NOT EXISTS lifecycle_settings(
  k TEXT PRIMARY KEY, v TEXT);
CREATE INDEX IF NOT EXISTS ix_alc_asset ON asset_lifecycle(asset_id);
CREATE INDEX IF NOT EXISTS ix_lprev_asset ON lifecycle_previews(asset_id);
"""

VIRTUAL_TYPES = {
    "vm", "virtual machine", "virtual server", "virtual appliance",
    "container", "lxc", "kubernetes", "k8s", "pod",
    "cloud", "cloud instance", "instance", "ec2", "azure vm", "gcp vm",
}
VIRTUAL_TYPE_HOST = {"hypervisor"}  # the host is physical; guests are virtual

def detect_virtual(a) -> bool:
    if not a:
        return False
    if a.get("is_virtual") in (1, "1", True):
        return True
    if a.get("is_virtual") in (0, "0", False) and a.get("is_virtual") is not None and str(a.get("is_virtual")) != "":
        # explicit 0 wins once the column has been set
        if a.get("is_virtual") == 0 or a.get("is_virtual") == "0":
            return False
    typ = (a.get("type") or "").strip().lower()
    if typ in VIRTUAL_TYPES:
        return True
    hay = " ".join(str(a.get(k) or "") for k in ("type", "model", "vendor", "name", "os_version")).lower()
    if any(s in hay for s in ("container", " lxc", "kubernetes")):
        return True
    # FortiGate-VM / FG-VM64 / -VM guest SKUs (not the hypervisor appliance itself)
    nm = _norm_model(a.get("model"))
    if "VM64" in nm or nm.endswith("VM") or nm.startswith("FGVM") or "FORTIGATEVM" in nm:
        return True
    for k in ("cloud_id", "cloud_account", "instance_id", "hypervisor"):
        if a.get(k):
            # a hypervisor field with a value often means this asset is a guest of that hypervisor
            if k == "hypervisor" and typ in VIRTUAL_TYPE_HOST:
                return False
            if k == "hypervisor" or typ in VIRTUAL_TYPES or "vm" in typ or "cloud" in typ:
                return True
    return False

def overall_eol(a) -> str | None:
    """Earliest applicable date: hardware (unless virtual) and OS."""
    dates = []
    if not detect_virtual(a):
        if a.get("hw_eol_date"):
            dates.append(str(a["hw_eol_date"])[:10])
    if a.get("os_eol_date"):
        dates.append(str(a["os_eol_date"])[:10])
    dates = [d for d in dates if d]
    if dates:
        return min(dates)
    return (str(a["eol_date"])[:10] if a.get("eol_date") else None)

def migrate():
    with conn() as c:
        c.executescript(SCHEMA)
        cols = {r[1] for r in c.execute("PRAGMA table_info(assets)")}
        adds = {
            "hw_eol_date": "TEXT",
            "os_eol_date": "TEXT",
            "hw_eol_source": "TEXT",
            "hw_eol_tier": "TEXT",
            "hw_eol_checked_at": "TEXT",
            "os_eol_source": "TEXT",
            "os_eol_tier": "TEXT",
            "os_eol_checked_at": "TEXT",
            "is_virtual": "INTEGER",
            "eol_date_migrated": "TEXT",
        }
        for col, typ in adds.items():
            if col not in cols:
                c.execute(f"ALTER TABLE assets ADD COLUMN {col} {typ}")
        rows = c.execute(
            "SELECT id, type, vendor, model, name, os_version, eol_date, hw_eol_date, os_eol_date, is_virtual, eol_date_migrated FROM assets"
        ).fetchall()
        today = now()[:10]
        n = 0
        for r in rows:
            a = dict(r) if not hasattr(r, "keys") else {k: r[k] for k in r.keys()}
            # auto-detect virtual only when is_virtual is still NULL
            virt = a.get("is_virtual")
            if virt is None:
                is_v = 1 if detect_virtual({**a, "is_virtual": None, "type": a.get("type"), "model": a.get("model")}) else 0
                # detect_virtual treats NULL is_virtual as auto
                a2 = dict(a); a2.pop("is_virtual", None)
                is_v = 1 if detect_virtual(a2) else 0
                c.execute("UPDATE assets SET is_virtual=? WHERE id=?", (is_v, a["id"]))
                a["is_virtual"] = is_v
            if a.get("eol_date_migrated"):
                continue
            if not (a.get("eol_date") or "").strip():
                continue
            if (a.get("hw_eol_date") or "").strip() or (a.get("os_eol_date") or "").strip():
                # already has split dates; still keep original eol_date
                c.execute("UPDATE assets SET eol_date_migrated='kept' WHERE id=?", (a["id"],))
                continue
            is_v = int(a.get("is_virtual") or 0) == 1
            # Prefer accepted lifecycle rows when they exist
            acc = list(c.execute(
                "SELECT scope, field, date, source, source_url, checked_at FROM asset_lifecycle WHERE asset_id=? AND date IS NOT NULL AND date!=''",
                (a["id"],),
            ))
            hw = next((x for x in acc if x[0] == "hardware" and x[1] == "eol"), None)
            sw = next((x for x in acc if x[0] == "software" and x[1] == "eol"), None)
            src = "migrated from assets.eol_date"
            if hw or sw:
                if hw:
                    c.execute(
                        "UPDATE assets SET hw_eol_date=?, hw_eol_source=?, hw_eol_tier=?, hw_eol_checked_at=? WHERE id=?",
                        (hw[2], hw[3] or src, "accepted-lifecycle", hw[5] or today, a["id"]),
                    )
                if sw:
                    c.execute(
                        "UPDATE assets SET os_eol_date=?, os_eol_source=?, os_eol_tier=?, os_eol_checked_at=? WHERE id=?",
                        (sw[2], sw[3] or src, "accepted-lifecycle", sw[5] or today, a["id"]),
                    )
                flag = "from-accepted"
            elif is_v:
                c.execute(
                    "UPDATE assets SET os_eol_date=?, os_eol_source=?, os_eol_tier=?, os_eol_checked_at=?, eol_date_migrated=? WHERE id=?",
                    (a["eol_date"], src, "migrated-ambiguous", today, "ambiguous-os", a["id"]),
                )
                flag = "ambiguous-os"
                n += 1
            else:
                c.execute(
                    "UPDATE assets SET hw_eol_date=?, hw_eol_source=?, hw_eol_tier=?, hw_eol_checked_at=?, eol_date_migrated=? WHERE id=?",
                    (a["eol_date"], src, "migrated-ambiguous", today, "ambiguous-hw", a["id"]),
                )
                flag = "ambiguous-hw"
                n += 1
            if flag == "from-accepted":
                c.execute("UPDATE assets SET eol_date_migrated=? WHERE id=?", (flag, a["id"]))
            # recompute overall into eol_date without dropping the original split
            row = c.execute("SELECT * FROM assets WHERE id=?", (a["id"],)).fetchone()
            ad = {k: row[k] for k in row.keys()}
            ov = overall_eol(ad)
            if ov:
                c.execute("UPDATE assets SET eol_date=? WHERE id=?", (ov, a["id"]))
        if n:
            c.execute(
                "INSERT INTO settings(k,v) VALUES('eol_date_migrated_count', ?) ON CONFLICT(k) DO UPDATE SET v=?",
                (str(n), str(n)),
            )

def _setting(k, default=None):
    try:
        r = q("SELECT v FROM lifecycle_settings WHERE k=?", (k,), one=True)
        return r["v"] if r else default
    except Exception:
        return default

def _set(k, v):
    ex("INSERT INTO lifecycle_settings(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v", (k, v))

def _asset(u, aid, write=False):
    from . import tenancy as ten
    a = q("SELECT * FROM assets WHERE id=?", (aid,), one=True)
    if not a: raise HTTPException(404, "Asset not found")
    if not u.get("is_platform_admin"):
        if write: ten.owned_write(u, a.get("org_id"))
        else: ten.require_org_access(u, a.get("org_id"), write=False)
    return a

def _norm_model(m):
    return re.sub(r"[^A-Z0-9]+", "", (m or "").upper())

_FG_PREFIXES = ("FORTIGATE", "FORTIWIFI", "FORTIOS", "FGT", "FWF", "FG")

def _fortigate_sku(m):
    """Normalize FortiGate-61E / FG-61E / FGT61E / 61E to the SKU token 61E."""
    nm = _norm_model(m)
    for pfx in _FG_PREFIXES:
        if nm.startswith(pfx) and len(nm) > len(pfx):
            rest = nm[len(pfx):]
            if rest[:1].isdigit() or rest[:1] in "ABCDEFGHJKLMNPQRSTUVWXYZ":
                nm = rest
            break
    return nm

def _load_hw():
    if not HW_PATH.exists(): return {"entries": [], "fortinet": {"entries": []}}
    return json.loads(HW_PATH.read_text())

# Fortinet serials look like FGT61ETK18001184 (SKU 61E + 2-letter factory + digits).
_FG_SERIAL_RE = re.compile(
    r"^(?:FORTIGATE|FORTIWIFI|FGT|FWF|FG)(\d{2,4}[A-Z])(?:[A-Z]{2}\d+)$"
)

def _hw_match_tokens(model, serial=None, name=None):
    """Normalized tokens and FortiGate SKUs from model, serial, and name."""
    norms, skus = set(), set()
    for raw in (model, serial, name):
        if not (raw or "").strip():
            continue
        norms.add(_norm_model(raw))
        sku = _fortigate_sku(raw)
        if sku:
            skus.add(sku)
        m = _FG_SERIAL_RE.match(_norm_model(raw))
        if m:
            skus.add(m.group(1))
            norms.add("FGT" + m.group(1))
            norms.add("FORTIGATE" + m.group(1))
    return norms, skus

def lookup_hardware(vendor, model, serial=None, name=None):
    """→ list of milestone dicts from curated multi-vendor hardware tables.

    Serial is used when the model is a family name (e.g. model=FortiGate,
    serial=FGT61ETK18001184). Tokens from serial/name are only applied inside
    a vendor section already selected by vendor or model, so a leftover
    Fortinet serial cannot remap a Palo Alto asset.
    """
    out, v, nm = [], (vendor or "").lower(), _norm_model(model)
    serial_nm = _norm_model(serial)
    if not nm and not serial_nm: return out
    data = _load_hw()
    cand_norm, cand_sku = _hw_match_tokens(model, serial, name)

    def match_entries(entries, source_name, source_url, checked_at, source_tag):
        hits = []
        for e in entries or []:
            models = {_norm_model(x) for x in (e.get("models") or [])}
            skus = {_fortigate_sku(x) for x in (e.get("models") or []) if _fortigate_sku(x)}
            hit = bool(cand_norm & models) or bool(cand_sku & skus)
            if not hit:
                if not any(nm == m or (nm and len(m) >= 4 and (nm.endswith(m) or m.endswith(nm))) for m in models):
                    continue
            src_url = e.get("source_url_override") or source_url or ""
            tier = e.get("source_tier") or ""
            if not (e.get("milestones") or {}):
                hits.append({
                    "scope": "hardware", "field": "eol", "date": None,
                    "vendor_term": "no published hardware EOL",
                    "source_url": src_url, "checked_at": checked_at or now()[:10],
                    "source": "curated:" + (source_tag or source_name or "hardware"),
                    "source_tier": tier or "official-unpublished",
                    "notes": e.get("notes") or "", "match": model,
                    "guidance": e.get("notes") or "No official date published; dates were not invented.",
                })
                break
            for field, meta in (e.get("milestones") or {}).items():
                if field not in FIELDS: continue
                hits.append({
                    "scope": "hardware", "field": field, "date": meta.get("date"),
                    "vendor_term": meta.get("vendor_term") or FIELD_LABEL[field],
                    "source_url": src_url, "checked_at": checked_at or now()[:10],
                    "source": "curated:" + (source_tag or source_name or "hardware"),
                    "source_tier": tier,
                    "notes": e.get("notes") or "", "match": model,
                })
            if hits: break
        return hits

    sections = [
        (("palo", "pan-os", "panos"), lambda: (nm.startswith("PA") or nm.startswith("PANPA")),
         data.get("entries"), data.get("source"), data.get("source_url"), data.get("checked_at"), "paloalto"),
        (("forti",), lambda: ("FGT" in nm or "FORTIGATE" in nm or nm.startswith("FG") or nm.startswith("FWF") or "FGT" in serial_nm or serial_nm.startswith("FG") or serial_nm.startswith("FWF")),
         (data.get("fortinet") or {}).get("entries"), (data.get("fortinet") or {}).get("source"),
         (data.get("fortinet") or {}).get("source_url"), (data.get("fortinet") or {}).get("checked_at"), "fortinet"),
        (("cisco", "catalyst", "isr"), lambda: nm.startswith("ISR") or nm.startswith("C9") or nm.startswith("WS"),
         (data.get("cisco") or {}).get("entries"), (data.get("cisco") or {}).get("source"),
         (data.get("cisco") or {}).get("source_url"), (data.get("cisco") or {}).get("checked_at"), "cisco"),
        (("meraki",), lambda: nm.startswith("MX") or nm.startswith("MR") or nm.startswith("MS"),
         (data.get("meraki") or {}).get("entries"), (data.get("meraki") or {}).get("source"),
         (data.get("meraki") or {}).get("source_url"), (data.get("meraki") or {}).get("checked_at"), "meraki"),
        (("sonic",), lambda: "NSA" in nm or "TZ" in nm or "NSa" in model,
         (data.get("sonicwall") or {}).get("entries"), (data.get("sonicwall") or {}).get("source"),
         (data.get("sonicwall") or {}).get("source_url"), (data.get("sonicwall") or {}).get("checked_at"), "sonicwall"),
        (("ubiquiti", "unifi", "ui.com"), lambda: nm.startswith("USW") or nm.startswith("UDM") or nm.startswith("UAP"),
         (data.get("ubiquiti") or {}).get("entries"), (data.get("ubiquiti") or {}).get("source"),
         (data.get("ubiquiti") or {}).get("source_url"), (data.get("ubiquiti") or {}).get("checked_at"), "ubiquiti"),
        (("dell", "poweredge"), lambda: "R7" in nm or "R6" in nm or "R5" in nm or "R4" in nm or "T6" in nm or "T4" in nm or "T1" in nm or "POWEREDGE" in nm,
         (data.get("dell") or {}).get("entries"), (data.get("dell") or {}).get("source"),
         (data.get("dell") or {}).get("source_url"), (data.get("dell") or {}).get("checked_at"), "dell"),
        (("hpe", "hewlett", "proliant"), lambda: nm.startswith("DL") or nm.startswith("ML") or "PROLIANT" in nm,
         (data.get("hpe") or {}).get("entries"), (data.get("hpe") or {}).get("source"),
         (data.get("hpe") or {}).get("source_url"), (data.get("hpe") or {}).get("checked_at"), "hpe"),
        (("aruba",), lambda: nm.startswith("AP") or "ARUBA" in nm or nm.startswith("3810") or nm.startswith("2930") or nm.startswith("2920") or nm.startswith("2915"),
         (data.get("aruba") or {}).get("entries"), (data.get("aruba") or {}).get("source"),
         (data.get("aruba") or {}).get("source_url"), (data.get("aruba") or {}).get("checked_at"), "aruba"),
        (("juniper", "junos"), lambda: nm.startswith("MX") or nm.startswith("SRX") or nm.startswith("EX") or nm.startswith("QFX"),
         (data.get("juniper") or {}).get("entries"), (data.get("juniper") or {}).get("source"),
         (data.get("juniper") or {}).get("source_url"), (data.get("juniper") or {}).get("checked_at"), "juniper"),
    ]
    for keys, extra, entries, src, url, checked, tag in sections:
        if any(k in v for k in keys) or extra():
            out.extend(match_entries(entries, src, url, checked, tag))
            if out: break
    return out

def _guess_eol_product(vendor, os_version):
    v = (vendor or "").lower(); ov = (os_version or "").lower()
    hay = v + " " + ov
    if any(k in hay for k in ("palo", "pan-os", "panos")) or re.search(r"\b\d+\.\d+", ov) and "palo" in v:
        return "panos"
    if any(k in hay for k in ("forti", "fortigate", "fortios")):
        return "fortios"
    if "cisco" in v and ("xe" in ov or "ios-xe" in ov or "ios xe" in ov):
        return "cisco-ios-xe"
    if "cisco" in v and "ios" in ov and "xe" not in ov:
        return "ios"
    if "windows server" in hay or ("microsoft" in v and re.search(r"\b20(1[269]|2[25])\b", ov)):
        return "windows-server"
    for slug in (
        "rocky-linux", "almalinux", "oracle-linux", "rhel", "ubuntu", "debian", "fedora", "sles", "esxi", "proxmox-ve",
        "kubernetes", "docker-engine", "postgresql", "mysql", "mariadb", "redis", "nginx", "apache", "openssl", "nodejs", "python", "openjdk",
    ):
        if any(k in hay for k in EOL_OS_PRODUCTS[slug]):
            return slug
    return None

def _parse_os_cycle(os_version, product=None):
    """Extract endoflife.date release cycle for firewalls, Linux distros, hypervisors, and Windows Server."""
    s = os_version or ""
    if product == "windows-server":
        m = re.search(r"\b(20\d{2}(?:\s*r2)?)\b", s, re.I)
        return re.sub(r"\s+", "-", m.group(1).lower()) if m else None
    if product in _MAJOR_ONLY_EOL_PRODUCTS:
        m = re.search(r"\b(\d{1,2})(?:\.\d+)?\b", s)
        return m.group(1) if m else None
    m = re.search(r"(\d+)\.(\d+)", s)
    if m:
        return f"{m.group(1)}.{m.group(2)}"
    m1 = re.search(r"\b(\d{1,2})\b", s)
    return m1.group(1) if m1 else None

def lookup_os_endoflife(vendor, os_version, http_get=None):
    """Query endoflife.date (MIT). http_get injectable for tests. → milestone list."""
    product = _guess_eol_product(vendor, os_version)
    cycle = _parse_os_cycle(os_version, product=product)
    if not product or not cycle: return []
    get = http_get or _http_get
    try:
        raw = get(f"{EOL_API}/{product}.json")
        rows = json.loads(raw)
    except Exception as e:
        log.info("endoflife.date %s failed: %s", product, type(e).__name__)
        return [{"scope": "software", "field": "eol", "date": None, "vendor_term": "lookup failed",
                 "source_url": f"https://endoflife.date/{product}", "checked_at": now()[:10],
                 "source": "endoflife.date", "error": str(e)[:120], "match": os_version}]
    if not isinstance(rows, list):
        # v1 envelope
        rows = (rows or {}).get("result", {}).get("releases") or rows.get("releases") or []
    hit = None
    for r in rows:
        name = str(r.get("cycle") or r.get("name") or "")
        if name == cycle or name.startswith(cycle + "."):
            hit = r; break
    if not hit:
        return [{"scope": "software", "field": "eol", "date": None, "vendor_term": f"no cycle {cycle} on endoflife.date",
                 "source_url": f"https://endoflife.date/{product}", "checked_at": now()[:10],
                 "source": "endoflife.date", "match": os_version}]
    src = f"https://endoflife.date/{product}"
    checked = now()[:10]
    out = []
    # Map EOL fields from API (support ≈ end of software updates / standard support; eol ≈ overall)
    def add(field, date, term):
        if not date or date is True or date is False: return
        d = str(date)[:10]
        if not re.match(r"\d{4}-\d{2}-\d{2}", d): return
        out.append({"scope": "software", "field": field, "date": d, "vendor_term": term,
                    "source_url": src, "checked_at": checked, "source": "endoflife.date", "match": f"{product} {cycle}"})
    # legacy API shape
    if "eol" in hit: add("eol", hit.get("eol"), "eol (endoflife.date)")
    if "support" in hit: add("eosoftware", hit.get("support"), "support (endoflife.date)"); add("eosupport", hit.get("support"), "support (endoflife.date)")
    if "eoas" in hit: add("eosale", hit.get("eoas"), "eoas / end of active support")
    # v1 shape
    if hit.get("eolFrom"): add("eol", hit.get("eolFrom"), hit.get("labels", {}).get("eol") if isinstance(hit.get("labels"), dict) else "End-of-life Date")
    if hit.get("eoasFrom"): add("eosale", hit.get("eoasFrom"), "End of active support")
    if hit.get("eoesFrom"): add("eosupport", hit.get("eoesFrom"), "End of extended support")
    return out

def _http_get(url, timeout=20):
    import httpx
    r = httpx.get(url, timeout=timeout, follow_redirects=True, headers={"Accept": "application/json", "User-Agent": "MMIT-lifecycle/1.0"})
    r.raise_for_status()
    return r.text

# ---------- Cisco EoX (stub; off by default; never creates credentials) ----------
def cisco_eox_enabled():
    return _setting("cisco_eox_enabled", "0") == "1"

def cisco_eox_configured():
    """True only if operator has stored client_id/secret references — we never mint them."""
    return bool(_setting("cisco_eox_client_id")) and bool(_setting("cisco_eox_client_secret_ref"))

def lookup_cisco_eox(vendor, model, os_version, http_post=None, http_get=None):
    """Stub/real adapter. Raises/returns empty when disabled or unconfigured. Never invents tokens."""
    if "cisco" not in (vendor or "").lower():
        return []
    if not cisco_eox_enabled():
        return [{"scope": "hardware", "field": "eol", "date": None, "vendor_term": "Cisco EoX adapter off",
                 "source_url": "https://developer.cisco.com/docs/support-apis/eox/", "checked_at": now()[:10],
                 "source": "cisco-eox:disabled", "match": model or os_version,
                 "guidance": "Enable under Settings → Lifecycle only after saving your own Cisco API credentials (MMIT will not create them)."}]
    if not cisco_eox_configured():
        return [{"scope": "hardware", "field": "eol", "date": None, "vendor_term": "Cisco EoX not configured",
                 "source_url": "https://developer.cisco.com/docs/support-apis/eox/", "checked_at": now()[:10],
                 "source": "cisco-eox:unconfigured", "match": model or os_version,
                 "guidance": "Provide client_id + vault secret ref for your Cisco API app; MMIT never mints or echoes tokens."}]
    # Real call path intentionally not exercised without credentials; stub returns structured placeholder for tests.
    return [{"scope": "hardware", "field": "eol", "date": None, "vendor_term": "Cisco EoX stub (credentials present but live call gated in tests)",
             "source_url": "https://developer.cisco.com/docs/support-apis/eox/", "checked_at": now()[:10],
             "source": "cisco-eox:stub", "match": model or os_version}]


# ---------- Juniper Junos offline branch EoL catalog (from app.p4.junos_netconf) ----------
_JUNOS_MODEL_FAMILIES = ("VSRX", "SRX", "EX", "QFX", "MX", "PTX", "ACX")


def parse_junos_version(version):
    """Extract canonical Junos major.minor branch (e.g. '22.4R3-S2.11' -> '22.4')."""
    from . import junos_netconf as _jn
    return _jn.parse_branch(version)


def _is_junos_asset(vendor, model=None, os_version=None):
    v = (vendor or "").lower()
    ov = (os_version or "").lower()
    if "juniper" in v or "junos" in v or "junos" in ov:
        return True
    from . import junos_netconf as _jn
    pm = _jn.parse_model(model or "").upper()
    if pm and any(pm.startswith(fam) for fam in _JUNOS_MODEL_FAMILIES):
        return True
    return False


def _latest_junos_snapshot(asset_id):
    if not asset_id:
        return None
    try:
        return q("SELECT * FROM junos_eol_snapshots WHERE asset_id=? ORDER BY id DESC LIMIT 1", (int(asset_id),), one=True)
    except Exception:
        return None


def resolve_junos_lifecycle(asset, today=None):
    """Resolve offline Junos branch EoE/EoS dates & status for a Juniper/Junos asset.

    Uses inventory vendor/model/os_version and/or stored Junos NETCONF software snapshots
    (junos_eol_snapshots) with app.p4.junos_netconf.classify_eol (branches 21.2-26.2).
    Returns None for non-Junos assets.
    """
    if not asset:
        return None
    from . import junos_netconf as _jn
    aid = asset.get("id")
    snap = _latest_junos_snapshot(aid)
    vendor = asset.get("vendor") or ""
    model = asset.get("model") or (snap.get("model") if snap else "") or ""
    os_ver = asset.get("os_version") or ""
    if not snap and not _is_junos_asset(vendor, model, os_ver):
        return None
    used_snapshot = False
    info = _jn.classify_eol(os_ver, model=model, today=today) if os_ver else _jn.classify_eol("", model=model, today=today)
    if snap and (not os_ver or info.get("status") == "unknown"):
        snap_ver = snap.get("version") or ""
        snap_model = snap.get("model") or model
        snap_info = _jn.classify_eol(snap_ver, model=snap_model, today=today)
        if not snap_info.get("end_of_engineering") and snap.get("end_of_engineering"):
            snap_info["end_of_engineering"] = snap["end_of_engineering"]
        if not snap_info.get("end_of_support") and snap.get("end_of_support"):
            snap_info["end_of_support"] = snap["end_of_support"]
        if snap_info.get("status") == "unknown" and snap.get("status") in ("supported", "approaching_eol", "eol"):
            snap_info["status"] = snap["status"]
        info = snap_info
        used_snapshot = True
    checked = (snap.get("ts") or "")[:10] if (used_snapshot and snap and snap.get("ts")) else now()[:10]
    return {
        "version": info.get("version") or "",
        "branch": info.get("branch") or "",
        "model": info.get("model") or "",
        "release_type": info.get("release_type") or "",
        "end_of_engineering": info.get("end_of_engineering") or "",
        "end_of_support": info.get("end_of_support") or "",
        "status": info.get("status") or "unknown",
        "source": "junos-netconf-snapshot" if used_snapshot else "junos-eol-catalog",
        "source_url": "https://support.juniper.net/support/eol/software/junos/",
        "source_tier": "curated-vendor",
        "checked_at": checked,
    }


def lookup_junos_eol(vendor, os_version, model=None, asset_id=None, today=None):
    """Offline Junos branch EoL lookup for preview/acceptance -> milestone list."""
    info = resolve_junos_lifecycle(
        {"id": asset_id, "vendor": vendor, "model": model, "os_version": os_version},
        today=today,
    )
    if not info:
        return []
    br = info["branch"]
    rt = info["release_type"]
    label = f"Junos {br} {rt}".strip() if br else "Junos"
    out = []
    if info["end_of_engineering"]:
        out.append({
            "scope": "software", "field": "eosoftware", "date": info["end_of_engineering"],
            "vendor_term": f"End of Engineering ({label})", "source_url": info["source_url"],
            "checked_at": info["checked_at"], "source": info["source"],
            "source_tier": info["source_tier"], "match": label,
        })
    if info["end_of_support"]:
        out.append({
            "scope": "software", "field": "eosupport", "date": info["end_of_support"],
            "vendor_term": f"End of Support ({label})", "source_url": info["source_url"],
            "checked_at": info["checked_at"], "source": info["source"],
            "source_tier": info["source_tier"], "match": label,
        })
        out.append({
            "scope": "software", "field": "eol", "date": info["end_of_support"],
            "vendor_term": f"End of Support ({label})", "source_url": info["source_url"],
            "checked_at": info["checked_at"], "source": info["source"],
            "source_tier": info["source_tier"], "match": label,
        })
    if not out:
        term = f"Junos branch {br} older than catalog" if info["status"] == "eol" else f"Junos branch {br or 'unknown'} not in offline catalog"
        out.append({
            "scope": "software", "field": "eol", "date": None,
            "vendor_term": term, "source_url": info["source_url"],
            "checked_at": info["checked_at"], "source": info["source"],
            "source_tier": info["source_tier"], "match": info["version"] or label,
        })
    return out


def _canonical_life_status(st):
    return {"past_eol": "eol", "nearing": "approaching_eol", "supported": "supported"}.get(st, "unknown")


def _normalize_status_filter(status_filter):
    if not status_filter:
        return None
    return {"eol": "past_eol", "approaching_eol": "nearing"}.get(status_filter, status_filter)


def build_preview(asset, http_get=None):
    """Assemble hardware + software milestone candidates for preview."""
    hw = lookup_hardware(asset.get("vendor"), asset.get("model"), serial=asset.get("serial"), name=asset.get("name"))
    sw = lookup_junos_eol(asset.get("vendor"), asset.get("os_version"), model=asset.get("model"), asset_id=asset.get("id")) or lookup_os_endoflife(asset.get("vendor"), asset.get("os_version"), http_get=http_get)
    cisco = lookup_cisco_eox(asset.get("vendor"), asset.get("model"), asset.get("os_version"))
    # Prefer curated hardware over empty cisco stub noise when curated hit exists
    if hw and cisco and all(c.get("date") is None for c in cisco):
        cisco = []
    rows = hw + sw + cisco
    current = {f"{r['scope']}:{r['field']}": r for r in q(
        "SELECT scope, field, date, vendor_term, source_url, checked_at, source FROM asset_lifecycle WHERE asset_id=?",
        (asset["id"],))}
    for r in rows:
        key = f"{r['scope']}:{r['field']}"
        cur = current.get(key)
        r["current_date"] = cur["date"] if cur else None
        r["would_overwrite"] = bool(cur and cur.get("date") and r.get("date") and cur["date"] != r["date"])
    return {
        "asset_id": asset["id"], "vendor": asset.get("vendor"), "model": asset.get("model"),
        "os_version": asset.get("os_version"), "rows": rows, "ts": now(),
        "current_eol_date": asset.get("eol_date"),
    }

def save_preview(asset, payload, who):
    pid = ex("INSERT INTO lifecycle_previews(asset_id,org_id,who,ts,payload,status) VALUES(?,?,?,?,?,?)",
             (asset["id"], asset.get("org_id"), who, now(), json.dumps(payload), "pending"))
    return pid

def accept_preview(u, preview_id, selected, update_eol_date=False):
    """Apply only selected milestone keys (scope:field). Never silent overwrite of unselected."""
    prev = q("SELECT * FROM lifecycle_previews WHERE id=?", (preview_id,), one=True)
    if not prev or prev["status"] != "pending": raise HTTPException(404, "Preview not found or already applied")
    a = _asset(u, prev["asset_id"], write=True)
    payload = json.loads(prev["payload"])
    wanted = set(selected or [])
    applied = []
    for r in payload.get("rows") or []:
        key = f"{r['scope']}:{r['field']}"
        if key not in wanted: continue
        if not r.get("date"): continue
        ex("""INSERT INTO asset_lifecycle(asset_id,org_id,scope,field,date,vendor_term,source_url,checked_at,accepted_ts,accepted_by,source)
              VALUES(?,?,?,?,?,?,?,?,?,?,?)
              ON CONFLICT(asset_id,scope,field) DO UPDATE SET date=excluded.date, vendor_term=excluded.vendor_term,
              source_url=excluded.source_url, checked_at=excluded.checked_at, accepted_ts=excluded.accepted_ts,
              accepted_by=excluded.accepted_by, source=excluded.source""",
           (a["id"], a.get("org_id"), r["scope"], r["field"], r["date"], r.get("vendor_term"), r.get("source_url"),
            r.get("checked_at"), now(), u["username"], r.get("source")))
        applied.append(key)
    if update_eol_date:
        today = now()[:10]
        virt = detect_virtual(a)
        for r in payload.get("rows") or []:
            if f"{r['scope']}:{r['field']}" not in wanted or r["field"] != "eol" or not r.get("date"):
                continue
            tier = r.get("source_tier") or "accepted-lifecycle"
            if r["scope"] == "hardware" and not virt:
                ex("""UPDATE assets SET hw_eol_date=?, hw_eol_source=?, hw_eol_tier=?, hw_eol_checked_at=? WHERE id=?""",
                   (r["date"], r.get("source") or r.get("source_url") or "", tier, r.get("checked_at") or today, a["id"]))
                applied.append("assets.hw_eol_date")
            if r["scope"] == "software":
                ex("""UPDATE assets SET os_eol_date=?, os_eol_source=?, os_eol_tier=?, os_eol_checked_at=? WHERE id=?""",
                   (r["date"], r.get("source") or r.get("source_url") or "", tier, r.get("checked_at") or today, a["id"]))
                applied.append("assets.os_eol_date")
        a2 = q("SELECT * FROM assets WHERE id=?", (a["id"],), one=True) or a
        ov = overall_eol(a2)
        if ov:
            ex("UPDATE assets SET eol_date=? WHERE id=?", (ov, a["id"]))
            applied.append("assets.eol_date")
    ex("UPDATE lifecycle_previews SET status='accepted' WHERE id=?", (preview_id,))
    audit(u, f"lifecycle accept preview #{preview_id} asset #{a['id']}: {', '.join(applied) or 'none'}")
    return applied

def refresh_flags(http_get=None):
    """Re-lookup accepted records; flag date changes without applying. Returns #flags created."""
    from . import tenancy as ten
    n = 0
    aids = [r["asset_id"] for r in ten.q_raw("SELECT DISTINCT asset_id FROM asset_lifecycle")]
    for aid in aids:
        rows = ten.q_raw("SELECT * FROM assets WHERE id=?", (aid,))
        if not rows: continue
        a = rows[0]
        preview = build_preview(a, http_get=http_get)
        for r in preview.get("rows") or []:
            if not r.get("date"): continue
            cur = ten.q_raw("SELECT date FROM asset_lifecycle WHERE asset_id=? AND scope=? AND field=?",
                            (aid, r["scope"], r["field"]))
            if not cur or not cur[0]["date"] or cur[0]["date"] == r["date"]: continue
            ex("INSERT INTO lifecycle_flags(asset_id,org_id,scope,field,old_date,new_date,source_url,ts,seen) VALUES(?,?,?,?,?,?,?,?,0)",
               (aid, a.get("org_id"), r["scope"], r["field"], cur[0]["date"], r["date"], r.get("source_url"), now()))
            n += 1
    return n

def tick():
    if _setting("refresh_enabled", "0") != "1": return
    try: refresh_flags()
    except Exception: log.exception("lifecycle refresh")


# ---------- EOL dashboard (fleet view) ----------
NEAR_DAYS = 180  # align with eol_color yellow window

def _parse_day(s):
    if not s: return None
    try:
        import datetime as _dt
        return _dt.date.fromisoformat(str(s)[:10])
    except Exception:
        return None

def _life_dates_for(aid, eol_date=None, asset=None, today=None, junos=None):
    """Earliest accepted date per milestone field for an asset (+ Junos offline catalog / snapshot + assets.eol_date fallback)."""
    rows = q("SELECT field, date FROM asset_lifecycle WHERE asset_id=? AND date IS NOT NULL AND date!=''", (aid,))
    out = {}
    for r in rows:
        f = r["field"]
        if f not in FIELDS: continue
        d = _parse_day(r["date"])
        if not d: continue
        if f not in out or d < out[f]:
            out[f] = d
    j = junos if junos is not None else (resolve_junos_lifecycle(asset, today=today) if asset is not None else None)
    if j:
        for field, key in (("eosoftware", "end_of_engineering"), ("eosupport", "end_of_support"), ("eol", "end_of_support")):
            if field not in out and j.get(key):
                d = _parse_day(j[key])
                if d:
                    out[field] = d
    if eol_date and "eol" not in out:
        d = _parse_day(eol_date)
        if d: out["eol"] = d
    return out

def classify_lifecycle(dates, today=None):
    """Return status key: past_eol | nearing | supported | unknown."""
    import datetime as _dt
    today = today or _dt.date.today()
    if not dates:
        return "unknown"
    # Past: EOL or end-of-support already passed
    for f in ("eol", "eosupport"):
        d = dates.get(f)
        if d and d < today:
            return "past_eol"
    # Nearing: any milestone within NEAR_DAYS (including already past eosale)
    near_cut = today + _dt.timedelta(days=NEAR_DAYS)
    for f in ("eosale", "eosupport", "eol", "eosoftware"):
        d = dates.get(f)
        if d and d <= near_cut:
            return "nearing"
    return "supported"

def eol_dashboard_rows(status_filter=None, today=None):
    """Tenant-scoped via q(). Returns list of dicts with status + milestone dates (including Junos EoL catalog/snapshots)."""
    import datetime as _dt
    today = today or _dt.date.today()
    norm_filter = _normalize_status_filter(status_filter)
    assets = q("SELECT id,name,type,vendor,model,os_version,serial,ip,site,owner_group,eol_date,hw_eol_date,os_eol_date,hw_eol_source,os_eol_source,hw_eol_tier,os_eol_tier,hw_eol_checked_at,os_eol_checked_at,is_virtual,eol_date_migrated,cost,status,org_id FROM assets WHERE COALESCE(demo,0)=0 ORDER BY name")
    out = []
    for a in assets:
        junos = resolve_junos_lifecycle(a, today=today)
        dates = _life_dates_for(a["id"], overall_eol(a) or a.get("eol_date"), asset=a, today=today, junos=junos)
        st = classify_lifecycle(dates, today=today)
        if junos:
            if st == "unknown" and junos.get("status") == "eol":
                st = "past_eol"
            elif junos.get("status") == "eol" and dates.get("eol") == today:
                st = "past_eol"
        if norm_filter and st != norm_filter:
            continue
        row = dict(a)
        row["life_status"] = st
        row["lifecycle_status"] = _canonical_life_status(st)
        row["is_virtual"] = detect_virtual(a)
        if junos and junos.get("end_of_support") and not row.get("os_eol_date"):
            row["os_eol_date"] = junos["end_of_support"]
            row["os_eol_source"] = junos["source"]
            row["os_eol_tier"] = junos["source_tier"]
            row["os_eol_checked_at"] = junos["checked_at"]
        row["overall_eol"] = overall_eol(row) or row.get("eol_date") or (junos.get("end_of_support") if junos else "") or ""
        row["junos_eol"] = junos
        row["junos_branch"] = (junos.get("branch") if junos else "") or ""
        row["junos_status"] = (junos.get("status") if junos else "") or ""
        hw = None if row["is_virtual"] else (a.get("hw_eol_date") or "")
        row["hw_eol_display"] = "N/A (virtual)" if row["is_virtual"] else (hw or "")
        hd = _parse_day(hw) if hw else None
        row["hardware_eol"] = bool(hd and hd <= today)
        row["hardware_eol_soon"] = bool(hd and not row["hardware_eol"] and hd <= today + _dt.timedelta(days=NEAR_DAYS))
        for f in FIELDS:
            row[f] = dates[f].isoformat() if f in dates else ""
        out.append(row)
    return out

def asset_page_lifecycle(aid, a=None):
    """Context for the CMDB asset detail/edit page: accepted milestones, pending previews."""
    if a is None:
        a = q("SELECT * FROM assets WHERE id=?", (aid,), one=True)
    if not a:
        return None
    rows = q("SELECT * FROM asset_lifecycle WHERE asset_id=? ORDER BY CASE scope WHEN 'hardware' THEN 0 WHEN 'software' THEN 1 ELSE 2 END, field", (aid,))
    previews = q("SELECT id, ts, who, status, payload FROM lifecycle_previews WHERE asset_id=? ORDER BY id DESC LIMIT 10", (aid,))
    pending = []
    for p in previews:
        rec = dict(p)
        try:
            rec["payload"] = json.loads(p["payload"] or "{}")
        except Exception:
            rec["payload"] = {"rows": []}
        if p["status"] == "pending":
            pending.append(rec)
    hw_eol = next((r for r in rows if r["scope"] == "hardware" and r["field"] == "eol" and r["date"]), None)
    sw_eol = next((r for r in rows if r["scope"] == "software" and r["field"] == "eol" and r["date"]), None)
    mapped = hw_eol or sw_eol
    accepted = {}
    for r in rows:
        accepted.setdefault(r["scope"], {})[r["field"]] = r
    junos = resolve_junos_lifecycle(a)
    os_eol_val = a.get("os_eol_date") or (sw_eol or {}).get("date") or (junos.get("end_of_support") if junos else None) or None
    os_meta = {
        "source": a.get("os_eol_source") or (junos.get("source") if junos and junos.get("end_of_support") else None),
        "tier": a.get("os_eol_tier") or (junos.get("source_tier") if junos and junos.get("end_of_support") else None),
        "checked_at": a.get("os_eol_checked_at") or (junos.get("checked_at") if junos and junos.get("end_of_support") else None),
    }
    hw_eol_val = None if detect_virtual(a) else (a.get("hw_eol_date") or (hw_eol or {}).get("date"))
    eff_overall = overall_eol(a) or min([d for d in (hw_eol_val, os_eol_val) if d], default=None)
    return {
        "rows": rows,
        "accepted": accepted,
        "pending": pending,
        "previews": previews,
        "labels": FIELD_LABEL,
        "fields": FIELDS,
        "eol_maps_to": mapped,
        "eol_map_label": "Overall EOL = earliest of Hardware EOL (if not virtual) and OS EOL",
        "is_virtual": detect_virtual(a),
        "hw_eol": hw_eol_val,
        "os_eol": os_eol_val,
        "overall_eol": eff_overall,
        "hw_meta": {"source": a.get("hw_eol_source"), "tier": a.get("hw_eol_tier"), "checked_at": a.get("hw_eol_checked_at")},
        "os_meta": os_meta,
        "eol_date_migrated": a.get("eol_date_migrated"),
        "junos_eol": junos,
    }

# ---------- routes ----------
@router.get("/assets/{aid:int}/lifecycle", response_class=HTMLResponse)
def lifecycle_page(request: Request, aid: int, u=Depends(user), msg: str = ""):
    require(u, *ROLES)
    a = _asset(u, aid, write=False)
    rows = q("SELECT * FROM asset_lifecycle WHERE asset_id=? ORDER BY scope, field", (aid,))
    flags = q("SELECT * FROM lifecycle_flags WHERE asset_id=? AND seen=0 ORDER BY id DESC LIMIT 20", (aid,))
    previews = q("SELECT id, ts, who, status FROM lifecycle_previews WHERE asset_id=? ORDER BY id DESC LIMIT 10", (aid,))
    return render(request, "lifecycle.html", u, a=a, rows=rows, flags=flags, previews=previews, junos_eol=resolve_junos_lifecycle(a),
                  labels=FIELD_LABEL, fields=FIELDS, msg=msg,
                  can_write=_can_write(u, a), cisco_on=cisco_eox_enabled(), cisco_cfg=cisco_eox_configured())

def _can_write(u, a):
    from . import tenancy as ten
    if u.get("is_platform_admin"): return True
    try: ten.owned_write(u, a.get("org_id")); return True
    except HTTPException: return False

@router.post("/assets/{aid:int}/lifecycle/lookup")
async def lifecycle_lookup(request: Request, aid: int, u=Depends(user)):
    require(u, *ROLES)
    a = _asset(u, aid, write=True)
    payload = build_preview(a)
    pid = save_preview(a, payload, u["username"])
    audit(u, f"lifecycle lookup asset #{aid} preview #{pid} rows={len(payload.get('rows') or [])}")
    ret = ""
    try:
        form = await request.form()
        ret = str(form.get("return") or "")
    except Exception:
        ret = ""
    msg = "Preview ready — review and accept selected dates (nothing written to CMDB yet)"
    if ret == "asset":
        return go(f"/assets/{aid}?lifecycle_preview={pid}", msg)
    return go(f"/assets/{aid}/lifecycle/preview/{pid}", msg)

@router.get("/assets/{aid:int}/lifecycle/preview/{pid:int}", response_class=HTMLResponse)
def lifecycle_preview(request: Request, aid: int, pid: int, u=Depends(user), msg: str = ""):
    require(u, *ROLES)
    a = _asset(u, aid, write=False)
    prev = q("SELECT * FROM lifecycle_previews WHERE id=? AND asset_id=?", (pid, aid), one=True)
    if not prev: raise HTTPException(404)
    payload = json.loads(prev["payload"])
    return render(request, "lifecycle_preview.html", u, a=a, prev=prev, payload=payload,
                  labels=FIELD_LABEL, can_write=_can_write(u, a), msg=msg)

@router.post("/assets/{aid:int}/lifecycle/preview/{pid:int}/accept")
async def lifecycle_accept(request: Request, aid: int, pid: int, u=Depends(user)):
    require(u, *ROLES)
    a = _asset(u, aid, write=True)
    form = await request.form()
    selected = list(form.getlist("sel")) if hasattr(form, "getlist") else [v for k, v in form.multi_items() if k == "sel"]
    update_eol = str(form.get("update_eol_date") or "") in ("1", "on", "true")
    applied = accept_preview(u, pid, selected, update_eol_date=update_eol)
    msg = f"Accepted {len(applied)} field(s): {', '.join(applied) or 'none'}"
    if str(form.get("return") or "") == "asset":
        return go(f"/assets/{aid}", msg)
    return go(f"/assets/{aid}/lifecycle", msg)

@router.post("/assets/{aid:int}/lifecycle/flags/{fid:int}/ack")
def lifecycle_flag_ack(aid: int, fid: int, u=Depends(user)):
    require(u, *ROLES)
    a = _asset(u, aid, write=True)
    ex("UPDATE lifecycle_flags SET seen=1 WHERE id=? AND asset_id=?", (fid, aid))
    return go(f"/assets/{aid}/lifecycle", "Flag acknowledged (CMDB dates unchanged)")

# Settings (platform admin): cisco enable + refresh
@router.get("/settings/lifecycle", response_class=HTMLResponse)
def lifecycle_settings(request: Request, u=Depends(user), msg: str = ""):
    if not u.get("is_platform_admin"): raise HTTPException(403, "Global administrator only")
    return render(request, "lifecycle_settings.html", u, msg=msg,
                  cisco_on=cisco_eox_enabled(), cisco_cfg=cisco_eox_configured(),
                  refresh_on=_setting("refresh_enabled", "0") == "1",
                  has_id=bool(_setting("cisco_eox_client_id")),
                  has_secret=bool(_setting("cisco_eox_client_secret_ref")))

@router.post("/settings/lifecycle")
def lifecycle_settings_save(u=Depends(user), cisco_eox_enabled: str = Form("0"), refresh_enabled: str = Form("0"),
                            cisco_eox_client_id: str = Form(""), cisco_eox_client_secret_ref: str = Form("")):
    if not u.get("is_platform_admin"): raise HTTPException(403, "Global administrator only")
    _set("cisco_eox_enabled", "1" if cisco_eox_enabled in ("1", "on") else "0")
    _set("refresh_enabled", "1" if refresh_enabled in ("1", "on") else "0")
    # Only store operator-supplied refs; never invent credentials. Blank leaves existing.
    if cisco_eox_client_id.strip():
        _set("cisco_eox_client_id", cisco_eox_client_id.strip()[:120])
    if cisco_eox_client_secret_ref.strip():
        # Store vault cred id / name reference only — not a raw secret
        _set("cisco_eox_client_secret_ref", cisco_eox_client_secret_ref.strip()[:120])
    audit(u, "lifecycle settings updated")
    return go("/settings/lifecycle", "Saved (Cisco EoX stays off until enabled; credentials are never minted by MMIT)")

# ---------- bulk lookup (preview → accept-selected; never auto-overwrite) ----------
@router.post("/assets/lifecycle/bulk-lookup")
async def lifecycle_bulk_lookup(request: Request, u=Depends(user)):
    require(u, *ROLES)
    form = await request.form()
    ids = []
    for v in (form.getlist("ids") if hasattr(form, "getlist") else [x for k, x in form.multi_items() if k == "ids"]):
        if str(v).isdigit(): ids.append(int(v))
    if not ids:
        return go("/assets", "Select at least one asset for lifecycle lookup")
    previews = []
    org_id = None
    anchor_aid = 0
    for aid in ids[:100]:
        try:
            a = _asset(u, aid, write=True)
        except HTTPException:
            continue
        if org_id is None:
            org_id = a.get("org_id"); anchor_aid = a["id"]
        payload = build_preview(a)
        pid = save_preview(a, payload, u["username"])
        previews.append({"asset_id": aid, "name": a.get("name"), "preview_id": pid,
                         "vendor": a.get("vendor"), "model": a.get("model"),
                         "rows": payload.get("rows") or []})
    # Stash under first asset's org so tenant scope can read the bulk parent (never org-orphan).
    bid = ex("INSERT INTO lifecycle_previews(asset_id,org_id,who,ts,payload,status) VALUES(?,?,?,?,?,?)",
             (anchor_aid or 0, org_id, u["username"], now(), json.dumps({"bulk": True, "items": previews}), "pending"))
    audit(u, f"lifecycle bulk lookup {len(previews)} assets → bulk preview #{bid}")
    return go(f"/assets/lifecycle/bulk/{bid}", f"Bulk preview ready for {len(previews)} asset(s) — nothing written yet")

@router.get("/assets/lifecycle/bulk/{bid:int}", response_class=HTMLResponse)
def lifecycle_bulk_preview(request: Request, bid: int, u=Depends(user), msg: str = ""):
    require(u, *ROLES)
    prev = q("SELECT * FROM lifecycle_previews WHERE id=?", (bid,), one=True)
    if not prev: raise HTTPException(404)
    payload = json.loads(prev["payload"])
    if not payload.get("bulk"): raise HTTPException(404, "Not a bulk preview")
    # tenant filter: drop items user cannot see
    items = []
    for it in payload.get("items") or []:
        try:
            _asset(u, it["asset_id"], write=False); items.append(it)
        except HTTPException:
            continue
    return render(request, "lifecycle_bulk.html", u, prev=prev, items=items, labels=FIELD_LABEL, msg=msg,
                  can_write=u.get("is_platform_admin") or True)

@router.post("/assets/lifecycle/bulk/{bid:int}/accept")
async def lifecycle_bulk_accept(request: Request, bid: int, u=Depends(user)):
    require(u, *ROLES)
    prev = q("SELECT * FROM lifecycle_previews WHERE id=?", (bid,), one=True)
    if not prev or prev["status"] != "pending": raise HTTPException(404)
    payload = json.loads(prev["payload"])
    if not payload.get("bulk"): raise HTTPException(404)
    form = await request.form()
    # sel keys: "{preview_id}|{scope}:{field}" or asset-level "preview:{pid}" meaning all dated rows
    selected = list(form.getlist("sel")) if hasattr(form, "getlist") else [v for k, v in form.multi_items() if k == "sel"]
    update_eol = str(form.get("update_eol_date") or "") in ("1", "on", "true")
    by_pid = {}
    for s in selected:
        if "|" in s:
            pid_s, key = s.split("|", 1)
            if pid_s.isdigit():
                by_pid.setdefault(int(pid_s), []).append(key)
    applied_n = 0
    for it in payload.get("items") or []:
        pid = it.get("preview_id")
        if pid not in by_pid: continue
        try:
            applied = accept_preview(u, pid, by_pid[pid], update_eol_date=update_eol)
            applied_n += len(applied)
        except HTTPException:
            continue
    ex("UPDATE lifecycle_previews SET status='accepted' WHERE id=?", (bid,))
    audit(u, f"lifecycle bulk accept #{bid}: {applied_n} fields")
    return go("/assets", f"Accepted {applied_n} lifecycle field(s) across selected assets (only checked rows)")


@router.get("/assets/lifecycle/eol", response_class=HTMLResponse)
def eol_dashboard(request: Request, u=Depends(user), status: str = "", msg: str = ""):
    """CMDB EOL dashboard: supported / nearing / past end of life. Tenant-scoped."""
    require(u, *ROLES)
    filt = status if status in ("supported", "nearing", "past_eol") else ""
    all_rows = eol_dashboard_rows()
    cnt = {k: sum(1 for r in all_rows if r["life_status"] == k) for k in ("supported", "nearing", "past_eol", "unknown")}
    cnt["hardware_eol"] = sum(1 for r in all_rows if r.get("hardware_eol"))
    rows = [r for r in all_rows if r["life_status"] == filt] if filt else [r for r in all_rows if r["life_status"] != "unknown"]
    if status == "unknown":
        rows = [r for r in all_rows if r["life_status"] == "unknown"]
        filt = "unknown"
    if status == "hardware_eol":
        rows = [r for r in all_rows if r.get("hardware_eol")]
        filt = "hardware_eol"
    has_dated = any(r["life_status"] != "unknown" for r in all_rows)
    return render(request, "eol_dashboard.html", u, rows=rows, cnt=cnt, filter_status=filt or "",
                  has_dated=has_dated, labels=FIELD_LABEL, msg=msg, near_days=NEAR_DAYS)

@router.get("/assets/lifecycle/eol.csv")
def eol_dashboard_csv(u=Depends(user), status: str = ""):
    """Tenant-scoped CSV of lifecycle status (same classification as the dashboard)."""
    require(u, *ROLES)
    import csv, io
    filt = status if status in ("supported", "nearing", "past_eol", "unknown") else ""
    rows = eol_dashboard_rows(filt or None) if filt else eol_dashboard_rows()
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["asset_id", "name", "type", "vendor", "model", "os_version", "serial", "ip", "site",
                "owner_group", "org_id", "life_status", "is_virtual", "hw_eol_date", "hw_eol_tier", "os_eol_date", "os_eol_tier", "overall_eol", "hardware_eol", "eosale", "eosoftware", "eosupport", "eol", "assets_eol_date", "cost"])
    for r in rows:
        w.writerow([r["id"], r["name"], r.get("type"), r.get("vendor"), r.get("model"), r.get("os_version"),
                    r.get("serial"), r.get("ip"), r.get("site"), r.get("owner_group"), r.get("org_id"),
                    r["life_status"], int(bool(r.get("is_virtual"))), r.get("hw_eol_display") or r.get("hw_eol_date"),
                    r.get("hw_eol_tier"), r.get("os_eol_date"), r.get("os_eol_tier"), r.get("overall_eol") or r.get("eol_date"),
                    "yes" if r.get("hardware_eol") else "",
                    r.get("eosale"), r.get("eosoftware"), r.get("eosupport"), r.get("eol"),
                    r.get("eol_date"), r.get("cost")])
    audit(u, f"eol dashboard csv export n={len(rows)} filter={filt or 'all'}")
    return StreamingResponse(iter([buf.getvalue()]), media_type="text/csv",
                             headers={"Content-Disposition": "attachment; filename=mmit_eol_dashboard.csv"})


JINJA = {}


# ---------- /api/v1/lifecycle (read-only, additive) ----------
COLS_LIFECYCLE = [
    ("id", "Asset number", "int"),
    ("name", "Asset name"),
    ("vendor", "Vendor"),
    ("model", "Model"),
    ("os_version", "OS / firmware version"),
    ("type", "Asset type"),
    ("site", "Site"),
    ("org_id", "Customer", "int"),
    ("life_status", "Dashboard status (supported, nearing, past_eol, unknown)"),
    ("lifecycle_status", "Normalized status (supported, approaching_eol, eol, unknown)"),
    ("eosale", "End of Sale date"),
    ("eosoftware", "End of Software / Engineering date"),
    ("eosupport", "End of Support date"),
    ("eol", "Overall end-of-life date"),
    ("hw_eol_date", "Hardware end-of-life date"),
    ("os_eol_date", "OS / firmware end-of-life date"),
    ("overall_eol", "Effective overall end-of-life date"),
    ("junos_branch", "Resolved Junos branch when applicable"),
    ("junos_status", "Resolved Junos status (supported, approaching_eol, eol, unknown)"),
]


@router.get("/api/v1/lifecycle")
def api_lifecycle(request: Request):
    from . import apiq, tenancy as ten
    tok = ten.api_auth(request, "inventory:read")
    allowed = {int(i) for i in (tok.get("allowed") or [])}
    status_param = request.query_params.get("status", "")
    rows = []
    if allowed:
        all_rows = eol_dashboard_rows(status_filter=status_param or None)
        for r in all_rows:
            oid = r.get("org_id")
            if oid is None or int(oid) not in allowed:
                continue
            rows.append({k: r.get(k) for k, *_ in COLS_LIFECYCLE})
    return apiq.listing_py(request, tok, "Asset lifecycle", rows, COLS_LIFECYCLE, tuple(c[0] for c in COLS_LIFECYCLE))


# ── Pillar 150: Asset Lifecycle & End-of-Support (EOS/EOL) Governance ─────────

def audit_asset_lifecycle_eos(*, top_n: int = 25) -> dict:
    """Audit asset_lifecycle, lifecycle_flags, and lifecycle_previews for past-due EOL/EOS dates, unseen lifecycle drift flags, and pending previews."""
    from datetime import datetime, timezone
    now = datetime.now(timezone.utc)
    now_iso = now.isoformat()
    today_ymd = now.strftime("%Y-%m-%d")
    try:
        lc = [dict(r) for r in q("SELECT id, asset_id, scope, field, date, vendor_term FROM asset_lifecycle LIMIT 1000")]
    except Exception:
        lc = []
    try:
        flags = [dict(r) for r in q("SELECT id, asset_id, field, old_date, new_date, seen FROM lifecycle_flags LIMIT 500")]
    except Exception:
        flags = []
    try:
        previews = [dict(r) for r in q("SELECT id, asset_id, status FROM lifecycle_previews LIMIT 500")]
    except Exception:
        previews = []
    past_due = [x for x in lc if (x.get("date") or "") and (x.get("date") or "")[:10] < today_ymd]
    unseen_flags = [f for f in flags if int(f.get("seen") or 0) == 0]
    pending_prev = [pr for pr in previews if (pr.get("status") or "").lower() == "pending"]
    findings = []
    for x in past_due[:top_n]:
        findings.append({
            "severity": "high",
            "category": "asset_lifecycle_past_eos_eol",
            "lifecycle_id": x.get("id"),
            "detail": f"Asset #{x.get('asset_id')} ({x.get('scope')}/{x.get('field')}) passed {x.get('vendor_term') or 'EOL/EOS'} date {x.get('date')}.",
        })
    for f_row in unseen_flags[:top_n]:
        findings.append({
            "severity": "medium",
            "category": "asset_lifecycle_unseen_date_shift",
            "flag_id": f_row.get("id"),
            "detail": f"Unseen lifecycle date change on asset #{f_row.get('asset_id')} ({f_row.get('field')}: {f_row.get('old_date')} -> {f_row.get('new_date')}).",
        })
    for pr in pending_prev[:top_n]:
        findings.append({
            "severity": "low",
            "category": "asset_lifecycle_preview_pending",
            "preview_id": pr.get("id"),
            "detail": f"Lifecycle preview #{pr.get('id')} for asset #{pr.get('asset_id')} is pending review.",
        })
    score = 100
    score -= min(50, len(past_due) * 20)
    score -= min(30, len(unseen_flags) * 15)
    score -= min(20, len(pending_prev) * 10)
    score = max(0, score)
    grade = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))
    return {
        "schema": "mmit.compliance.asset_lifecycle_eos.v1",
        "generated_at": now_iso,
        "score": score,
        "grade": grade,
        "summary": {
            "total_lifecycle_records": len(lc),
            "past_due_eos_eol": len(past_due),
            "unseen_lifecycle_flags": len(unseen_flags),
            "pending_previews": len(pending_prev),
        },
        "findings": findings[:top_n],
        "findings_count": len(findings),
    }


@router.get("/api/v1/compliance/asset-lifecycle-eos-audit")
def api_asset_lifecycle_eos_audit(request: Request, top_n: int = 25, format: str = "json", include_kernel_lts: bool = False):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_asset_lifecycle_eos(top_n=max(1, min(int(top_n), 200)))
    if include_kernel_lts:
        data["kernel_lts"] = audit_kernel_lts_compliance()
    if (format or "").lower() == "md":
        sm = data["summary"]
        lines = [
            f"# Asset Lifecycle & End-of-Support (EOS/EOL) Governance ({data['grade']} / {data['score']})",
            f"- Records: {sm['total_lifecycle_records']} (past-due {sm['past_due_eos_eol']}) | Unseen Flags: {sm['unseen_lifecycle_flags']} | Pending Previews: {sm['pending_previews']}",
        ]
        for f in data["findings"]:
            lines.append(f"- [{f['severity'].upper()}] {f['detail']}")
        return PlainTextResponse("\n".join(lines) + "\n", media_type="text/markdown")
    return JSONResponse(data)

KERNEL_ORG_RELEASES_URL = "https://www.kernel.org/releases.json"
_KERNEL_ORG_MAX_BYTES = 512 * 1024


def fetch_kernel_org_releases(http_get=None, *, timeout: int = 12) -> dict:
    """Fetch official Linux kernel.org releases.json (zero-key, SSRF-locked, bounded 512 KiB)."""
    if http_get is not None:
        raw = http_get(KERNEL_ORG_RELEASES_URL)
        data = raw if isinstance(raw, dict) else json.loads(raw)
    else:
        import httpx
        r = httpx.get(
            KERNEL_ORG_RELEASES_URL,
            timeout=timeout,
            headers={"Accept": "application/json", "User-Agent": "MMIT-Lifecycle/1.0"},
            follow_redirects=False,
        )
        r.raise_for_status()
        body = r.content[: _KERNEL_ORG_MAX_BYTES + 1]
        if len(body) > _KERNEL_ORG_MAX_BYTES:
            raise ValueError("kernel.org releases.json exceeds 512 KiB cap")
        data = json.loads(body.decode("utf-8"))
    rels = data.get("releases") or []
    active_lts = []
    latest_stable = (data.get("latest_stable") or {}).get("version") or ""
    for item in rels:
        ver = str(item.get("version") or "")
        moniker = str(item.get("moniker") or "").lower()
        eol = bool(item.get("iseol"))
        if moniker == "longterm":
            active_lts.append({
                "version": ver,
                "branch": ".".join(ver.split(".")[:2]) if "." in ver else ver,
                "released": (item.get("released") or {}).get("isodate") or "",
                "iseol": eol,
            })
    active_set = {x["branch"] for x in active_lts if not x["iseol"]}
    if "." in latest_stable:
        active_set.add(".".join(latest_stable.split(".")[:2]))
    return {
        "source_url": KERNEL_ORG_RELEASES_URL,
        "latest_stable": latest_stable,
        "total_releases": len(rels),
        "longterm": active_lts,
        "active_branches": sorted(active_set),
        "checked_at": now()[:19],
    }


def audit_kernel_lts_compliance(kernels: list[dict] | None = None, *, http_get=None) -> dict:
    """Evaluate running Linux server kernels against live kernel.org LTS/stable branches."""
    feed = fetch_kernel_org_releases(http_get=http_get)
    active = set(feed["active_branches"])
    lts_map = {x["branch"]: x for x in feed["longterm"]}
    if kernels is None:
        rows = q(
            "SELECT id, name, os_version FROM assets WHERE "
            "LOWER(COALESCE(os_version,'')) LIKE '%linux%' OR "
            "LOWER(COALESCE(os_version,'')) LIKE '%ubuntu%' OR "
            "LOWER(COALESCE(os_version,'')) LIKE '%rocky%' OR "
            "LOWER(COALESCE(os_version,'')) LIKE '%rhel%' OR "
            "LOWER(COALESCE(os_version,'')) LIKE '%debian%' OR "
            "LOWER(COALESCE(os_version,'')) LIKE '%fedora%'"
        )
        kernels = [{"asset_id": r["id"], "name": r["name"], "kernel": r.get("os_version") or ""} for r in rows]
    findings = []
    for k in kernels:
        kv = str(k.get("kernel") or "")
        m = re.search(r"\b(\d+\.\d+)(?:\.\d+)?", kv)
        if not m:
            continue
        br = m.group(1)
        if br in active:
            continue
        info = lts_map.get(br)
        sev = "high" if (info and info.get("iseol")) or tuple(int(x) for x in br.split(".")) < (5, 10) else "medium"
        findings.append({
            "severity": sev,
            "asset_id": k.get("asset_id"),
            "name": k.get("name") or "unknown",
            "kernel_branch": br,
            "detail": (
                f"Host {k.get('name') or 'unknown'} kernel branch {br} is outside active "
                f"kernel.org LTS/stable branches ({', '.join(feed['active_branches'])})."
            ),
        })
    score = max(0, 100 - sum(15 if f["severity"] == "high" else 8 for f in findings))
    grade = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))
    return {
        "schema": "mmit.server.kernel_lts_lifecycle.v1",
        "generated_at": now()[:19],
        "score": score,
        "grade": grade,
        "feed": feed,
        "evaluated_hosts": len(kernels),
        "findings_count": len(findings),
        "findings": findings,
    }
