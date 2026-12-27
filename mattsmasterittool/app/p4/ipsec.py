import json
"""IPsec tunnel management (0.30.0).

Two modes on one table:
  managed   Managed <-> Managed: Side A and Side B are both CMDB network devices; MMIT renders matching configs for both.
  partner   Managed <-> External partner: Side A is a CMDB device; the partner's details (org, contact, device, peer IP, subnets)
            live on the tunnel record; MMIT renders Side A's config and a Partner Handoff Sheet (PSK omitted unless explicitly included).
Configs are copy-only (never pushed). PSKs are Fernet-encrypted at rest, set/viewed only by platform admins, masked by default,
and never written to audit logs, worksheets, Change Requests or handoff sheets (unless an admin explicitly includes it in a handoff download).
"Check tunnel status" is click-only and read-only (saved read connection; no device config change; no background polling).
Tenant-isolated via org_id. Tunnels appear on /topology as 'ipsec' links (managed pair, or Side A -> partner node)."""
import csv, io, json, re, html
from fastapi import APIRouter, Request, Depends, HTTPException
from fastapi.responses import HTMLResponse, Response, PlainTextResponse, JSONResponse
from ..db import q, ex, now
from ..main import user, require, render, audit
from ..main_p2 import go
from .. import cloud
from . import tenancy as ten
from . import ipsecgen as G

SCHEMA = """
CREATE TABLE IF NOT EXISTS ipsec_tunnels(
  id INTEGER PRIMARY KEY, org_id INTEGER, asset_id INTEGER, name TEXT NOT NULL, customer_name TEXT, status TEXT DEFAULT 'Planning',
  vendor TEXT, ike_version TEXT DEFAULT 'IKEv2', local_ip TEXT, local_id TEXT, peer_ip TEXT, peer_id TEXT, psk_enc TEXT,
  phase1_enc TEXT DEFAULT 'aes-256-gcm', phase1_dh TEXT DEFAULT '14', phase1_lifetime TEXT DEFAULT '28800',
  phase2_enc TEXT DEFAULT 'aes-256-gcm', phase2_pfs TEXT DEFAULT '14', phase2_lifetime TEXT DEFAULT '3600',
  local_ts TEXT, remote_ts TEXT, notes TEXT, created TEXT, updated TEXT, who TEXT
);
CREATE INDEX IF NOT EXISTS idx_ipsec_org ON ipsec_tunnels(org_id);
CREATE INDEX IF NOT EXISTS idx_ipsec_asset ON ipsec_tunnels(asset_id);
"""
# 0.30.0 columns (added by migrate(); existing rows become 'partner' mode, which is what a one-device tunnel was)
NEW_COLS = [("mode", "TEXT DEFAULT 'partner'"), ("b_asset_id", "INTEGER"), ("b_vendor", "TEXT"), ("routing", "TEXT DEFAULT 'route'"),
            ("phase1_auth", "TEXT DEFAULT 'sha256'"), ("phase2_auth", "TEXT DEFAULT 'sha256'"), ("dpd", "INTEGER DEFAULT 1"), ("dpd_interval", "TEXT DEFAULT '10'"),
            ("a_iface", "TEXT"), ("b_iface", "TEXT"), ("a_tunnel_if", "TEXT"), ("b_tunnel_if", "TEXT"), ("a_tunnel_ip", "TEXT"), ("b_tunnel_ip", "TEXT"),
            ("partner_contact_name", "TEXT"), ("partner_contact_email", "TEXT"), ("partner_contact_phone", "TEXT"), ("partner_device", "TEXT"),
            ("ticket_ref", "TEXT"), ("change_id", "INTEGER"), ("last_status", "TEXT"), ("last_status_detail", "TEXT"), ("last_checked", "TEXT"), ("auth_method", "TEXT DEFAULT 'psk'"), ("ca_profile", "TEXT"), ("a_cert_name", "TEXT"), ("b_cert_name", "TEXT"), ("a_cert_dn", "TEXT"), ("b_cert_dn", "TEXT")]

STATUSES = ("Active", "Decommissioned", "Down", "Planning", "Waiting on Partner")   # alphabetical
LEGACY_STATUS = {"Draft": "Planning", "Pending customer": "Waiting on Partner", "Ready": "Planning", "Disabled": "Decommissioned"}
MODES = {"managed": "Managed <-> Managed", "partner": "Managed <-> External partner"}
IKE = ("IKEv1", "IKEv2")
VENDORS = tuple(G.VENDOR_ORDER)
NET_TYPES = ("firewall", "router", "vpn", "network", "load balancer", "switch")
router = APIRouter()

WORKSHEET_FIELDS = [
    ("Tunnel name", "name"), ("Partner / customer", "customer_name"), ("Status", "status"), ("IKE version", "ike_version"),
    ("Local / MMIT gateway IP", "local_ip"), ("Local IKE ID", "local_id"), ("Peer / partner gateway IP", "peer_ip"), ("Peer IKE ID", "peer_id"),
    ("Phase-1 encryption", "phase1_enc"), ("Phase-1 integrity / PRF", "phase1_auth"), ("Phase-1 DH group", "phase1_dh"), ("Phase-1 lifetime (sec)", "phase1_lifetime"),
    ("Phase-2 encryption", "phase2_enc"), ("Phase-2 integrity", "phase2_auth"), ("Phase-2 PFS group", "phase2_pfs"), ("Phase-2 lifetime (sec)", "phase2_lifetime"),
    ("Local traffic selectors (CIDRs)", "local_ts"), ("Remote traffic selectors (CIDRs)", "remote_ts"), ("Notes", "notes"),
    ("Pre-shared key (customer fills; leave blank in return)", "_psk_blank"),
]


def migrate():
    try: ten._ensure_col("ipsec_tunnels", "org_id", "INTEGER")
    except Exception: pass
    for c, d in NEW_COLS:
        try: ten._ensure_col("ipsec_tunnels", c, d)
        except Exception: pass
    try:
        for old, new in LEGACY_STATUS.items(): ex("UPDATE ipsec_tunnels SET status=? WHERE status=?", (new, old))
        ex("UPDATE ipsec_tunnels SET mode='managed' WHERE b_asset_id IS NOT NULL AND COALESCE(mode,'')!='managed'")
    except Exception: pass


def _orgs_for(u):
    if u.get("is_platform_admin"): return ten.q_raw("SELECT id, name FROM orgs ORDER BY name")
    sc = ten.scope_for_user(u["username"])
    if not isinstance(sc, dict): return []
    allowed = sc.get("allowed") or set()
    return [o for o in ten.q_raw("SELECT id, name FROM orgs ORDER BY name") if o["id"] in allowed]


def _assets_for(u, org_id=None, keep=()):
    """CMDB network devices (firewalls / routers / VPN gear) for the Side A / Side B pickers, alphabetical; the tunnel's own devices always stay listed."""
    rows = q("SELECT id, name, vendor, model, type, ip, org_id, os_version FROM assets WHERE COALESCE(demo,0)=0 OR id IN (SELECT value FROM json_each(?)) ORDER BY lower(name)", (json.dumps([int(k) for k in keep if k]),))
    if org_id: rows = [r for r in rows if r.get("org_id") in (org_id, None) or r["id"] in keep]
    out = []
    for r in rows:
        if r["id"] in keep or any(x in (r.get("type") or "").lower() for x in NET_TYPES) or G.guess_vendor(r):
            r["ip_only"] = (r.get("ip") or "").partition(":")[0].strip(); r["gen_vendor"] = G.guess_vendor(r) or "other"; out.append(r)
    return out


def _get(tid): return q("SELECT * FROM ipsec_tunnels WHERE id=?", (tid,), one=True)


def _require_tun(u, tid, write=False):
    t = _get(tid)
    ten.object_or_404(t)
    if not u.get("is_platform_admin"): ten.require_org_access(u, t.get("org_id"), write=write)
    return t


def _safe(s): return re.sub(r"[^A-Za-z0-9_.-]+", "_", (s or "tunnel").strip())[:48] or "tunnel"


def _psk_set(raw):
    raw = (raw or "").strip()
    return cloud.enc({"psk": raw}) if raw else None


def _psk_get(enc):
    if not enc: return ""
    try: return (cloud.dec(enc) or {}).get("psk") or ""
    except Exception: return ""


def _asset(aid): return q("SELECT id, name, vendor, model, type, ip, org_id FROM assets WHERE id=?", (aid,), one=True) if aid else None


def sides(t):
    """(side_a, side_b) dicts for the generators. Side B is the second managed device or the external partner."""
    a, b = _asset(t.get("asset_id")), _asset(t.get("b_asset_id")) if t.get("mode") == "managed" else None
    sa = dict(label=(a or {}).get("name") or "Side A", vendor=t.get("vendor") or "other", ip=t.get("local_ip") or "", iface=t.get("a_iface") or "",
              tunnel_if=t.get("a_tunnel_if") or "", tunnel_ip=t.get("a_tunnel_ip") or "", nets=G.nets(t.get("local_ts")), local_id=t.get("local_id") or "",
              local_cert=t.get("a_cert_name") or "", cert_dn=t.get("a_cert_dn") or "", ca_profile=t.get("ca_profile") or "")
    blabel = (b or {}).get("name") if b else (t.get("customer_name") or "External partner")
    sb = dict(label=blabel or "Side B", vendor=t.get("b_vendor") or "other", ip=t.get("peer_ip") or "", iface=t.get("b_iface") or "",
              tunnel_if=t.get("b_tunnel_if") or "", tunnel_ip=t.get("b_tunnel_ip") or "", nets=G.nets(t.get("remote_ts")), local_id=t.get("peer_id") or "",
              local_cert=t.get("b_cert_name") or "", cert_dn=t.get("b_cert_dn") or "", ca_profile=t.get("ca_profile") or "")
    return sa, sb


def configs(t, psk=None):
    """{'a': (vendor, text), 'b': (vendor, text) or None}. Side B: managed device, or a partner reference config when a partner platform is chosen."""
    sa, sb = sides(t)
    out = {"a": (sa["vendor"], G.render(sa["vendor"], t, sa, sb, psk)), "b": None}
    if t.get("mode") == "managed" or t.get("b_vendor"):
        out["b"] = (sb["vendor"], G.render(sb["vendor"], t, sb, sa, psk))
    return out


def _org_name(oid):
    if not oid: return ""
    r = ten.q_raw("SELECT name FROM orgs WHERE id=?", (oid,))
    return (r[0]["name"] if r else "") or ""


def handoff_rows(t):
    c = G.crypto(t); sa, sb = sides(t)
    return [
        ("Tunnel", [("Tunnel name", t.get("name")), ("Tunnel type", G.MODE_LABEL[c["mode"]]), ("IKE version", f"IKEv{c['ikev']}"),
                    ("Status", t.get("status")), ("Ticket / reference", t.get("ticket_ref") or "-")]),
        ("Peers", [("Our gateway IP", sa["ip"] or "-"), ("Our IKE ID", sa["local_id"] or sa["ip"] or "-"),
                   ("Partner gateway IP", sb["ip"] or "-"), ("Partner IKE ID", sb["local_id"] or sb["ip"] or "-"),
                   ("Partner device / platform", t.get("partner_device") or (G.VENDORS.get(t.get("b_vendor")) if t.get("b_vendor") else "-"))]),
        ("Phase 1 (IKE)", [("Encryption", c["p1_enc"].upper()), ("Integrity / PRF", c["p1_integ"].upper()), ("DH group", c["p1_dh"]), ("Lifetime (s)", c["p1_life"]),
                           ("Authentication", "Pre-shared key")]),
        ("Phase 2 (IPsec)", [("Protocol", "ESP, tunnel mode"), ("Encryption", c["p2_enc"].upper()),
                             ("Integrity", "none (GCM)" if G.is_gcm(c["p2_enc"]) else c["p2_integ"].upper()), ("PFS DH group", c["p2_pfs"]), ("Lifetime (s)", c["p2_life"])]),
        ("Traffic", [("Our networks", ", ".join(sa["nets"]) or "-"), ("Partner networks", ", ".join(sb["nets"]) or "-"),
                     ("Traffic selectors", "0.0.0.0/0 <-> 0.0.0.0/0 (route-based)" if c["mode"] == "route" else "; ".join(f"{x} <-> {y}" for x in sa["nets"] for y in sb["nets"]) or "-"),
                     ("Our tunnel interface IP", sa["tunnel_ip"] or "-"), ("Partner tunnel interface IP", sb["tunnel_ip"] or "-"),
                     ("DPD", f"enabled, {c['dpd_int']} s" if c["dpd"] else "disabled"), ("NAT-T", "enabled")]),
        ("Contacts", [("Partner organization", t.get("customer_name") or "-"), ("Partner contact", t.get("partner_contact_name") or "-"),
                      ("Partner email", t.get("partner_contact_email") or "-"), ("Partner phone", t.get("partner_contact_phone") or "-"),
                      ("Our organization", _org_name(t.get("org_id")) or "-")]),
    ]


PSK_REMINDER = "The pre-shared key is NOT in this sheet. Share it out-of-band (phone call or a separate secure channel), never in the same email or ticket as this sheet."


def handoff_md(t, psk=None):
    L = [f"# IPsec Partner Handoff Sheet - {t.get('name')}", "", f"Generated by MMIT on {now()[:16]}. Agreed parameters for both sides; please configure your side to match.", ""]
    for title, rows in handoff_rows(t):
        L += [f"## {title}", "", "| Field | Value |", "|---|---|"] + [f"| {k} | {str(v).replace('|', '/')} |" for k, v in rows] + [""]
    L += ["## Pre-shared key", ""]
    L += [f"PSK (included on request; handle as a secret): {psk}", ""] if psk else [f"**{PSK_REMINDER}**", ""]
    if t.get("notes"): L += ["## Notes", "", t["notes"], ""]
    return "\n".join(L)


def handoff_html(t, psk=None):
    e = html.escape
    parts = [f"<!doctype html><html lang='en'><head><meta charset='utf-8'><title>IPsec handoff - {e(t.get('name') or '')}</title>",
             __import__("app.security", fromlist=["x"]).style_tag() + "body{font-family:system-ui,Arial,sans-serif;margin:2em;color:#111;background:#fff}table{border-collapse:collapse;width:100%;margin-bottom:1em}"
             "td,th{border:1px solid #999;padding:4px 8px;text-align:left}th{background:#eee;width:35%}.warn{border:2px solid #b00;padding:8px;font-weight:bold}"
             "@media print{.noprint{display:none}}</style></head><body>",
             f"<p class='noprint'><button onclick='window.print()'>Print</button></p><h1>IPsec Partner Handoff Sheet - {e(t.get('name') or '')}</h1>",
             f"<p>Generated by MMIT on {e(now()[:16])}. Agreed parameters for both sides; please configure your side to match.</p>"]
    for title, rows in handoff_rows(t):
        parts.append(f"<h2>{e(title)}</h2><table>" + "".join(f"<tr><th>{e(str(k))}</th><td>{e(str(v))}</td></tr>" for k, v in rows) + "</table>")
    parts.append("<h2>Pre-shared key</h2>" + (f"<p>PSK (included on request; handle as a secret): <code>{e(psk)}</code></p>" if psk else f"<p class='warn'>{e(PSK_REMINDER)}</p>"))
    if t.get("notes"): parts.append(f"<h2>Notes</h2><p>{e(t['notes'])}</p>")
    return "".join(parts) + "</body></html>"


def _worksheet_csv(t):
    buf = io.StringIO(); w = csv.writer(buf)
    w.writerow(["Field", "MMIT value", "Customer value (fill in)"])
    for label, key in WORKSHEET_FIELDS:
        w.writerow([label, "(never exported — set in MMIT admin only)", ""] if key == "_psk_blank" else [label, t.get(key) or "", ""])
    w.writerow([]); w.writerow(["Instructions", "Return this sheet with peer IP, IDs, selectors. Share the PSK out-of-band. MMIT generates config for copy-paste only — nothing is pushed to the firewall.", ""])
    return buf.getvalue()


def _guard(t, body):
    plain = _psk_get(t.get("psk_enc"))
    if plain and plain in body: raise HTTPException(500, "PSK leak prevented")
    return body


def _relink():
    try:
        from . import topo; topo.rebuild()
    except Exception: pass


DEFAULTS = {"id": 0, "mode": "managed", "status": "Planning", "ike_version": "IKEv2", "vendor": "paloalto", "b_vendor": "fortigate", "routing": "route",
            "phase1_enc": "aes-256-gcm", "phase1_auth": "sha256", "phase1_dh": "14", "phase1_lifetime": "28800",
            "phase2_enc": "aes-256-gcm", "phase2_auth": "sha256", "phase2_pfs": "14", "phase2_lifetime": "3600", "dpd": 1, "dpd_interval": "10",
            "a_tunnel_ip": "169.254.10.1/30", "b_tunnel_ip": "169.254.10.2/30"}


def _ctx(u, **kw):
    base = dict(statuses=STATUSES, modes=MODES, vendors=VENDORS, vlabel=G.VENDORS, ike=IKE, encs=G.ENCS, integs=G.INTEGS, dhs=G.DHS,
                gmodes=G.MODE_LABEL, orgs=_orgs_for(u), filter_org=0, rows=[], msg="", tun=None, show_psk=False, form_mode=False)
    base.update(kw); return base


@router.get("/ipsec", response_class=HTMLResponse)
def ipsec_list(request: Request, msg: str = "", org: int = 0, down: int = 0, u=Depends(user)):
    migrate()
    rows = q("""SELECT t.*, a.name asset_name, b.name b_asset_name FROM ipsec_tunnels t LEFT JOIN assets a ON a.id=t.asset_id
                LEFT JOIN assets b ON b.id=t.b_asset_id ORDER BY lower(t.name)""")
    if org and u.get("is_platform_admin"): rows = [r for r in rows if r.get("org_id") == org]
    for r in rows: r["down_now"] = is_down(r); r["tunnel_state"] = tunnel_state(r)
    n_down = sum(1 for r in rows if r["down_now"])
    total = len(rows)
    if down: rows = [r for r in rows if r["down_now"]]
    rows.sort(key=lambda r: (not r["down_now"], (r.get("name") or "").lower()))  # down tunnels first, then by name
    return render(request, "ipsec.html", u, **_ctx(u, rows=rows, msg=msg, filter_org=org or 0, down_only=bool(down), n_down=n_down, n_total=total))


def is_down(r):
    """A tunnel is down now when its last read-only check said Down, or someone marked it Down."""
    return (r.get("last_status") or "") == "Down" or (r.get("status") or "") == "Down"


def tunnel_state(r):
    """Plain status for the list: Down, Up, Unknown, or Not checked yet."""
    if is_down(r): return "Down"
    if r.get("last_status") in ("Up", "Unknown"): return r["last_status"]
    return "Not checked yet"


def _name_in(name, text):
    n = (name or "").strip().lower()
    return bool(n) and re.search(r"(?<![\w.-])" + re.escape(n) + r"(?![\w.-])", text) is not None

def _pan_alias_names(asset_id, names):
    """Explicit PAN-OS mapping: gateway-style names that the trap receiver paired with one of these tunnel names
    (snmp_trap_pan_alias: name -> canon). -> {other name in the group: tunnel name}."""
    out = {}
    try:
        rows = q("SELECT name, canon FROM snmp_trap_pan_alias WHERE asset_id=?", (asset_id,))
    except Exception:
        return out
    parent = {r["name"]: r["canon"] for r in rows}
    def root(n):
        seen = set()
        while n in parent and n not in seen: seen.add(n); n = parent[n]
        return n
    groups = {}
    for n in list(parent) + list(parent.values()):
        groups.setdefault(root(n).lower(), set()).update({n.lower(), root(n).lower()})
    want = {(n or "").strip().lower(): n for n in names if (n or "").strip()}
    for members in groups.values():
        hits = [want[m] for m in members if m in want]
        if len(set(hits)) != 1: continue
        for m in members:
            if m not in want: out[m] = hits[0]
    return out

def trap_tunnel_matches(u, traps):
    """Map trap id -> (tunnel id, tunnel name) for tunnel traps that name exactly one tunnel the viewer may see.
    A link needs an exact tunnel-name match in the trap, or an explicitly mapped PAN-OS gateway name. Never falls back
    to another tunnel on the same firewall or to an IP-address match."""
    out = {}
    cand = [r for r in traps if r.get("family") == "ipsec"]
    if not cand: return out
    try:
        migrate()
        tuns = q("SELECT id, name, org_id, asset_id, b_asset_id, peer_ip, local_ip FROM ipsec_tunnels")
    except Exception: return out
    if not u.get("is_platform_admin"):
        allowed = {o["id"] for o in _orgs_for(u)}
        tuns = [t for t in tuns if t.get("org_id") in allowed]
    for r in cand:
        aid = r.get("asset_id")
        if not aid: continue
        text = " ".join(str(r.get(k) or "") for k in ("summary", "varbinds")).lower()
        named = [t for t in tuns if _name_in(t.get("name"), text)]
        if not named:
            aliases = _pan_alias_names(aid, [t.get("name") for t in tuns])
            mapped = {tun.lower() for alias, tun in aliases.items() if _name_in(alias, text)}
            named = [t for t in tuns if (t.get("name") or "").strip().lower() in mapped]
        ids = {t["id"] for t in named}
        if len(ids) == 1: out[r["id"]] = (named[0]["id"], named[0]["name"])
    return out


@router.get("/ipsec/new", response_class=HTMLResponse)
def ipsec_new(request: Request, mode: str = "managed", u=Depends(user)):
    migrate()
    t = dict(DEFAULTS, mode=mode if mode in MODES else "managed")
    if t["mode"] == "partner": t.update(b_vendor="", status="Planning")
    return render(request, "ipsec.html", u, **_ctx(u, tun=t, assets=_assets_for(u), form_mode=True, cfg=None, basic_split=True,
                  presets=PRESETS, default_preset=default_preset()))


@router.get("/ipsec/{tid}", response_class=HTMLResponse)
def ipsec_detail(request: Request, tid: int, msg: str = "", u=Depends(user)):
    migrate()
    t = _require_tun(u, tid, write=False)
    if t.get("change_id") and not q("SELECT id FROM changes WHERE id=?", (t["change_id"],), one=True): t["change_id"] = None
    cfg = configs(t)   # always the <PSK> placeholder on the page; admins download with the key on purpose
    detail = []
    try: detail = json.loads(t.get("last_status_detail") or "[]")
    except ValueError: pass
    return render(request, "ipsec.html", u, **_ctx(u, msg=msg, tun=t, assets=_assets_for(u, t.get("org_id"), keep=(t.get("asset_id"), t.get("b_asset_id"))),
                  show_psk=bool(u.get("is_platform_admin")), cfg=cfg, status_detail=detail, form_mode=True))


# Tunnel builder presets. "standard" is the long-standing default crypto. "fips" (FIPS-strict) uses only
# approved algorithms: IKEv2, AES-256-GCM, SHA-384 and DH group 20. SHA-1 is never offered or accepted (G.INTEGS).
PRESETS = {
    "standard": {"label": "Standard", "summary": "IKEv2, AES-256-GCM, SHA-256, DH group 14", "crypto": {}},
    "fips": {"label": "FIPS-strict", "summary": "IKEv2, AES-256-GCM, SHA-384, DH group 20",
             "crypto": {"ike_version": "IKEv2", "phase1_enc": "aes-256-gcm", "phase1_auth": "sha384", "phase1_dh": "20",
                        "phase2_enc": "aes-256-gcm", "phase2_auth": "sha384", "phase2_pfs": "20"}},
}
_STD_CRYPTO = {"ike_version": "IKEv2", "phase1_enc": "aes-256-gcm", "phase1_auth": "sha256", "phase1_dh": "14",
               "phase2_enc": "aes-256-gcm", "phase2_auth": "sha256", "phase2_pfs": "14"}


def default_preset():
    try:
        from .. import fips
        return "fips" if fips.strict_enabled() else "standard"
    except Exception:
        return "standard"


def apply_preset(f, fields):
    """Apply the chosen preset to crypto fields the user left at the standard defaults; anything changed under Advanced wins.
    SHA-1 is refused whatever the preset."""
    p = (f.get("preset") or "").strip()
    for k in ("phase1_auth", "phase2_auth"):
        if (f.get(k) or "").strip().lower().replace("-", "").replace("_", "") in ("sha1", "md5"):
            fields[k] = "sha384" if p == "fips" else "sha256"
    if p not in PRESETS: return fields
    for k, v in PRESETS[p]["crypto"].items():
        posted = (f.get(k) or "").strip()
        if not posted or posted == _STD_CRYPTO[k]: fields[k] = v
    return fields


def _norm_fields(f):
    g = lambda k: (f.get(k) or "").strip()
    st = g("status"); st = LEGACY_STATUS.get(st, st)
    mode = g("mode") if g("mode") in MODES else ("managed" if g("b_asset_id") else "partner")
    vend = g("vendor"); bv = g("b_vendor")
    return dict(
        name=g("name"), customer_name=g("customer_name"), status=st if st in STATUSES else "Planning", mode=mode,
        vendor=vend if vend in VENDORS else "other", b_vendor=bv if bv in VENDORS else ("other" if mode == "managed" else ""),
        ike_version=g("ike_version") if g("ike_version") in IKE else "IKEv2", routing=g("routing") if g("routing") in G.MODES else "route",
        local_ip=g("local_ip"), local_id=g("local_id"), peer_ip=g("peer_ip"), peer_id=g("peer_id"),
        phase1_enc=G.norm_enc(g("phase1_enc")), phase1_auth=G.norm_integ(g("phase1_auth")), phase1_dh=G.norm_dh(g("phase1_dh")),
        phase1_lifetime=str(G.norm_life(g("phase1_lifetime"), 28800)), phase2_enc=G.norm_enc(g("phase2_enc")), phase2_auth=G.norm_integ(g("phase2_auth")),
        phase2_pfs=G.norm_dh(g("phase2_pfs")), phase2_lifetime=str(G.norm_life(g("phase2_lifetime"), 3600)),
        dpd=0 if g("dpd") in ("0", "off", "no") else 1, dpd_interval=str(max(2, min(300, int(re.sub(r"\D", "", g("dpd_interval")) or 10)))),
        local_ts=", ".join(G.nets(g("local_ts"))), remote_ts=", ".join(G.nets(g("remote_ts"))),
        a_iface=g("a_iface"), b_iface=g("b_iface"), a_tunnel_if=g("a_tunnel_if"), b_tunnel_if=g("b_tunnel_if"), a_tunnel_ip=g("a_tunnel_ip"), b_tunnel_ip=g("b_tunnel_ip"),
        partner_contact_name=g("partner_contact_name"), partner_contact_email=g("partner_contact_email"), partner_contact_phone=g("partner_contact_phone"),
        partner_device=g("partner_device"), ticket_ref=g("ticket_ref"), notes=g("notes"),
        auth_method="certificate" if g("auth_method").lower() in ("cert", "certificate", "rsa-sig", "pki") else "psk",
        ca_profile=g("ca_profile"), a_cert_name=g("a_cert_name"), b_cert_name=g("b_cert_name"),
        a_cert_dn=g("a_cert_dn"), b_cert_dn=g("b_cert_dn"))


def _check_asset(u, aid, oid):
    if not aid: return None
    a = q("SELECT id, org_id, ip FROM assets WHERE id=?", (aid,), one=True)
    ten.object_or_404(a)
    if oid is not None and a.get("org_id") not in (None, oid) and not u.get("is_platform_admin"): raise HTTPException(400, "Device must belong to the same customer")
    if not u.get("is_platform_admin"): ten.require_org_access(u, a.get("org_id"), write=True)
    return a


@router.post("/ipsec/save")
async def ipsec_save(request: Request, u=Depends(user)):
    migrate()
    f = dict(await request.form())
    tid = int(f.get("id") or 0)
    fields = _norm_fields(f)
    apply_preset(f, fields)
    if not fields["name"] and f.get("basic_split") and not tid:
        peer = fields["customer_name"]
        if fields["mode"] == "managed" and str(f.get("b_asset_id") or "").isdigit():
            bb = q("SELECT name FROM assets WHERE id=?", (int(f["b_asset_id"]),), one=True); peer = (bb or {}).get("name") or peer
        peer = peer or fields["peer_ip"]
        fields["name"] = ("Tunnel to " + peer) if peer else ""
    if not fields["name"]: return go("/ipsec/new", "Tunnel name required")
    org_raw = f.get("org_id") or ""
    if tid:
        t = _require_tun(u, tid, write=True); oid = t.get("org_id")
        if u.get("is_platform_admin") and org_raw != "": oid = int(org_raw) if org_raw else None
    else:
        if u.get("is_platform_admin"): oid = int(org_raw) if org_raw else None
        else:
            oid = ten.require_create_org(u, org_raw)
            if oid is None: raise HTTPException(400, "org_id is required")
    aid = int(f["asset_id"]) if str(f.get("asset_id") or "").isdigit() else None
    bid = int(f["b_asset_id"]) if str(f.get("b_asset_id") or "").isdigit() and fields["mode"] == "managed" else None
    a = _check_asset(u, aid, oid); b = _check_asset(u, bid, oid)
    if fields["mode"] == "managed" and aid and bid and aid == bid: return go(f"/ipsec/{tid}" if tid else "/ipsec/new?mode=managed", "Side A and Side B must be different devices")
    # auto-fill peer IPs from the CMDB when left blank (editable on the form)
    if a and not fields["local_ip"]: fields["local_ip"] = (a.get("ip") or "").partition(":")[0].strip()
    if b and not fields["peer_ip"]: fields["peer_ip"] = (b.get("ip") or "").partition(":")[0].strip()
    fields.update(asset_id=aid, b_asset_id=bid, org_id=oid, updated=now(), who=u["username"])
    new_psk = _psk_set(f.get("psk")) if (u.get("is_platform_admin") and (f.get("psk") or "").strip()) else None   # only platform admins set PSKs; never logged
    base_vals = [fields["name"], fields["customer_name"], fields["status"], fields["mode"], fields["vendor"], fields["b_vendor"], fields["ike_version"], fields["routing"], fields["local_ip"], fields["local_id"], fields["peer_ip"], fields["peer_id"], fields["phase1_enc"], fields["phase1_auth"], fields["phase1_dh"], fields["phase1_lifetime"], fields["phase2_enc"], fields["phase2_auth"], fields["phase2_pfs"], fields["phase2_lifetime"], fields["dpd"], fields["dpd_interval"], fields["local_ts"], fields["remote_ts"], fields["a_iface"], fields["b_iface"], fields["a_tunnel_if"], fields["b_tunnel_if"], fields["a_tunnel_ip"], fields["b_tunnel_ip"], fields["partner_contact_name"], fields["partner_contact_email"], fields["partner_contact_phone"], fields["partner_device"], fields["ticket_ref"], fields["notes"], fields["auth_method"], fields["ca_profile"], fields["a_cert_name"], fields["b_cert_name"], fields["a_cert_dn"], fields["b_cert_dn"], fields["asset_id"], fields["b_asset_id"], fields["org_id"], fields["updated"], fields["who"]]
    if tid:
        if new_psk is not None:
            ex("UPDATE ipsec_tunnels SET name=?, customer_name=?, status=?, mode=?, vendor=?, b_vendor=?, ike_version=?, routing=?, local_ip=?, local_id=?, peer_ip=?, peer_id=?, phase1_enc=?, phase1_auth=?, phase1_dh=?, phase1_lifetime=?, phase2_enc=?, phase2_auth=?, phase2_pfs=?, phase2_lifetime=?, dpd=?, dpd_interval=?, local_ts=?, remote_ts=?, a_iface=?, b_iface=?, a_tunnel_if=?, b_tunnel_if=?, a_tunnel_ip=?, b_tunnel_ip=?, partner_contact_name=?, partner_contact_email=?, partner_contact_phone=?, partner_device=?, ticket_ref=?, notes=?, auth_method=?, ca_profile=?, a_cert_name=?, b_cert_name=?, a_cert_dn=?, b_cert_dn=?, asset_id=?, b_asset_id=?, org_id=?, updated=?, who=?, psk_enc=? WHERE id=?", tuple(base_vals + [new_psk, tid]))
        else:
            ex("UPDATE ipsec_tunnels SET name=?, customer_name=?, status=?, mode=?, vendor=?, b_vendor=?, ike_version=?, routing=?, local_ip=?, local_id=?, peer_ip=?, peer_id=?, phase1_enc=?, phase1_auth=?, phase1_dh=?, phase1_lifetime=?, phase2_enc=?, phase2_auth=?, phase2_pfs=?, phase2_lifetime=?, dpd=?, dpd_interval=?, local_ts=?, remote_ts=?, a_iface=?, b_iface=?, a_tunnel_if=?, b_tunnel_if=?, a_tunnel_ip=?, b_tunnel_ip=?, partner_contact_name=?, partner_contact_email=?, partner_contact_phone=?, partner_device=?, ticket_ref=?, notes=?, auth_method=?, ca_profile=?, a_cert_name=?, b_cert_name=?, a_cert_dn=?, b_cert_dn=?, asset_id=?, b_asset_id=?, org_id=?, updated=?, who=? WHERE id=?", tuple(base_vals + [tid]))
        audit(u, f"ipsec tunnel #{tid} updated mode={fields['mode']} (psk_changed={bool(new_psk)})"); _relink()
        return go(f"/ipsec/{tid}", "Tunnel saved")
    tid = ex("INSERT INTO ipsec_tunnels(name, customer_name, status, mode, vendor, b_vendor, ike_version, routing, local_ip, local_id, peer_ip, peer_id, phase1_enc, phase1_auth, phase1_dh, phase1_lifetime, phase2_enc, phase2_auth, phase2_pfs, phase2_lifetime, dpd, dpd_interval, local_ts, remote_ts, a_iface, b_iface, a_tunnel_if, b_tunnel_if, a_tunnel_ip, b_tunnel_ip, partner_contact_name, partner_contact_email, partner_contact_phone, partner_device, ticket_ref, notes, auth_method, ca_profile, a_cert_name, b_cert_name, a_cert_dn, b_cert_dn, asset_id, b_asset_id, org_id, updated, who, psk_enc, created) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)", tuple(base_vals + [new_psk, now()]))
    audit(u, f"ipsec tunnel #{tid} created mode={fields['mode']} org={oid} (psk_set={bool(new_psk)})"); _relink()
    return go(f"/ipsec/{tid}", "Tunnel created")


@router.post("/ipsec/{tid}/delete")
def ipsec_delete(tid: int, u=Depends(user)):
    t = _require_tun(u, tid, write=True)
    ex("DELETE FROM ipsec_tunnels WHERE id=?", (tid,))
    audit(u, f"ipsec tunnel #{tid} deleted"); _relink()
    return go("/ipsec", f"Deleted tunnel {t['name']}")


@router.get("/ipsec/{tid}/worksheet.csv")
def ipsec_worksheet(tid: int, u=Depends(user)):
    t = _require_tun(u, tid, write=False)
    data = _guard(t, _worksheet_csv(t))
    assert "psk_enc" not in data.lower()
    audit(u, f"ipsec tunnel #{tid} worksheet exported")
    return Response(data, media_type="text/csv; charset=utf-8",
                    headers={"Content-Disposition": f'attachment; filename="ipsec-worksheet-{_safe(t["name"])}.csv"', "Cache-Control": "no-store"})


def _want_psk(u, t, include_psk):
    """The real PSK only for a platform admin who explicitly asked for it (include_psk=1); otherwise None (placeholder / omitted)."""
    if str(include_psk) == "1" and u.get("is_platform_admin"): return _psk_get(t.get("psk_enc")) or None
    return None


@router.get("/ipsec/{tid}/cli/{vendor}", response_class=PlainTextResponse)
def ipsec_cli(tid: int, vendor: str, include_psk: str = "", u=Depends(user)):
    """Legacy raw view: Side A rendered for the given vendor."""
    t = _require_tun(u, tid, write=False)
    if vendor not in G.VENDORS: raise HTTPException(404, "Unknown vendor")
    sa, sb = sides(t); psk = _want_psk(u, t, include_psk)
    body = G.render(vendor, t, sa, sb, psk)
    audit(u, f"ipsec tunnel #{tid} CLI viewed vendor={vendor} (copy-only, psk_included={bool(psk)})")
    return PlainTextResponse(body if psk else _guard(t, body), headers={"Cache-Control": "no-store"})


@router.get("/ipsec/{tid}/config/{side}.txt", response_class=PlainTextResponse)
def ipsec_config(tid: int, side: str, include_psk: str = "", u=Depends(user)):
    t = _require_tun(u, tid, write=False)
    psk = _want_psk(u, t, include_psk)
    cfg = configs(t, psk).get(side if side in ("a", "b") else "x")
    if not cfg: raise HTTPException(404, "No config for that side")
    audit(u, f"ipsec tunnel #{tid} side {side} config downloaded vendor={cfg[0]} (psk_included={bool(psk)})")
    body = cfg[1] if psk else _guard(t, cfg[1])
    return PlainTextResponse(body, headers={"Content-Disposition": f'attachment; filename="ipsec-{_safe(t["name"])}-side-{side}-{cfg[0]}.txt"', "Cache-Control": "no-store"})


@router.get("/ipsec/{tid}/psk")
def ipsec_psk(tid: int, u=Depends(user)):
    """Admin-only reveal (the page keeps the PSK masked by default)."""
    t = _require_tun(u, tid, write=False)
    if not u.get("is_platform_admin"): raise HTTPException(403, "Only platform admins can view PSKs")
    audit(u, f"ipsec tunnel #{tid} PSK revealed")
    return JSONResponse({"psk": _psk_get(t.get("psk_enc"))}, headers={"Cache-Control": "no-store"})


@router.get("/ipsec/{tid}/handoff.md", response_class=PlainTextResponse)
def ipsec_handoff_md(tid: int, include_psk: str = "", confirm: str = "", u=Depends(user)):
    t = _require_tun(u, tid, write=False)
    psk = _want_psk(u, t, include_psk) if confirm == "1" else None
    body = handoff_md(t, psk)
    audit(u, f"ipsec tunnel #{tid} partner handoff sheet (md) exported (psk_included={bool(psk)})")
    return PlainTextResponse(body if psk else _guard(t, body), media_type="text/markdown; charset=utf-8",
                             headers={"Content-Disposition": f'attachment; filename="ipsec-handoff-{_safe(t["name"])}.md"', "Cache-Control": "no-store"})


@router.get("/ipsec/{tid}/handoff", response_class=HTMLResponse)
def ipsec_handoff_html(tid: int, include_psk: str = "", confirm: str = "", u=Depends(user)):
    t = _require_tun(u, tid, write=False)
    psk = _want_psk(u, t, include_psk) if confirm == "1" else None
    body = handoff_html(t, psk)
    audit(u, f"ipsec tunnel #{tid} partner handoff sheet (html) viewed (psk_included={bool(psk)})")
    return HTMLResponse(body if psk else _guard(t, body), headers={"Cache-Control": "no-store"})


def change_text(t):
    sa, sb = sides(t); c = G.crypto(t); cfg = configs(t)
    who = "Side B" if t.get("mode") == "managed" else "External partner"
    L = [f"IPsec tunnel #{t['id']} '{t['name']}' ({MODES.get(t.get('mode'), t.get('mode'))}) - from MMIT IPsec tunnels.", "",
         f"Side A: {sa['label']} ({G.VENDORS.get(sa['vendor'], sa['vendor'])}) gateway {sa['ip'] or '?'}; networks {', '.join(sa['nets']) or '-'}; tunnel IP {sa['tunnel_ip'] or '-'}",
         f"{who}: {sb['label']} ({G.VENDORS.get(sb['vendor'], sb['vendor']) if t.get('b_vendor') else (t.get('partner_device') or 'partner platform')}) gateway {sb['ip'] or '?'}; networks {', '.join(sb['nets']) or '-'}; tunnel IP {sb['tunnel_ip'] or '-'}",
         f"Crypto: IKEv{c['ikev']}, {G.MODE_LABEL[c['mode']]}; P1 {c['p1_enc']}/{c['p1_integ']}/DH{c['p1_dh']}/{c['p1_life']}s; P2 {c['p2_enc']}/{'GCM' if G.is_gcm(c['p2_enc']) else c['p2_integ']}/PFS{c['p2_pfs']}/{c['p2_life']}s; DPD {'on' if c['dpd'] else 'off'}",
         "PSK: shown as <PSK>; take it from MMIT (platform admin) and share it out-of-band - never paste it into this change.", ""]
    for k, lbl in (("a", "Side A"), ("b", who)):
        if cfg.get(k): L += [f"--- {lbl} config ({G.VENDORS.get(cfg[k][0], cfg[k][0])}) ---", cfg[k][1]]
    L.append("Verification: IKE and IPsec SAs up on both sides (MMIT IPsec page > Check tunnel status), traffic passes between the protected networks, monitoring unchanged.")
    return "\n".join(L)


@router.post("/ipsec/{tid}/change")
def ipsec_change(tid: int, u=Depends(user)):
    t = _require_tun(u, tid, write=True)
    desc = _guard(t, change_text(t))
    from ..main import _add_approvals
    s = G.stem(t)
    cid = ex("INSERT INTO changes(title,description,change_type,risk,requester,status,backout,org_id) VALUES(?,?,?,?,?,?,?,?)",
             (f"IPsec tunnel {t['name']} ({MODES.get(t.get('mode'), '')})", desc, "Normal", "Medium", u["username"], "Draft",
              f"Remove the {s}* objects added by this change (IKE gateway / crypto profiles / tunnel interface / routes / policies) on each side, "
              "or restore the pre-change config backup (Config backups -> device -> latest backup).", t.get("org_id")))
    for aid in (t.get("asset_id"), t.get("b_asset_id") if t.get("mode") == "managed" else None):
        a = _asset(aid)
        if a: ex("INSERT OR IGNORE INTO change_items(change_id,kind,ref_id,label) VALUES(?,?,?,?)", (cid, "asset", aid, a["name"]))
    _add_approvals(cid, "Network")
    ex("UPDATE ipsec_tunnels SET change_id=? WHERE id=?", (cid, tid))
    audit(u, f"ipsec tunnel #{tid} -> change #{cid} drafted")
    return go(f"/changes/{cid}", f"Change #{cid} drafted from IPsec tunnel {t['name']}")


# ---------------------------------------------------------------- read-only status check (click-only)
def _names(t):
    s = G.stem(t)
    return {s, f"{s}-TUN", f"{s}-GW", s[:15], (t.get("a_tunnel_if") or ""), (t.get("b_tunnel_if") or "")} - {""}


def check_side(asset, peer_ip, names):
    """Read-only status from one managed device through its saved read connection. -> (status, detail). Never changes config."""
    from . import topo, topoparse as P
    if not asset: return "Unknown", "no device"
    pl = topo.plan(asset)
    if not pl[0]: return "Unknown", f"not checked: {pl[1]}"
    method, v, cn = pl
    try:
        if v == "paloalto":
            import httpx
            with httpx.Client(verify=cn["verify"], timeout=12, headers={"X-PAN-KEY": cn["cr"]["api_key"]}) as c:
                r = c.get(f"https://{cn['host']}:{cn['port'] or 443}/api/", params={"type": "op", "cmd": "<show><vpn><flow></flow></vpn></show>"}); r.raise_for_status()
            return G.parse_pan_flow(r.text, peer_ip, names)
        if v == "fortinet":
            import httpx
            with httpx.Client(verify=cn["verify"], timeout=12, headers={"Authorization": f"Bearer {cn['cr']['api_key']}"}) as c:
                r = c.get(f"https://{cn['host']}:{cn['port'] or 443}/api/v2/monitor/vpn/ipsec"); r.raise_for_status()
            return G.parse_forti_ipsec(r.json(), peer_ip, names)
        if v == "ftd": return "Unknown", "FDM REST has no read-only VPN status call; see FDM Monitoring > Site-to-Site VPN or 'show crypto ikev2 sa'"
        cmds = {"vyos": [P.VYOS_W + "show vpn ipsec sa"], "mikrotik": ["/ip ipsec active-peers print detail without-paging", "/ip ipsec peer print terse"],
                "pfsense": [G.PFSENSE_SWANCTL], "cisco": ["show crypto ikev2 sa", "show crypto isakmp sa"], "juniper": list(G.JUNOS_CMDS)}.get(v)
        if not cmds: return "Unknown", f"status check not supported for {v}"
        out, _ = topo.ssh_run(cn, cmds)
        if v == "juniper": return G.parse_junos_sa(out.get(cmds[0]), out.get(cmds[1]), out.get(cmds[2]), peer_ip)
        if v == "vyos": return G.parse_vyos_sa(out.get(cmds[0]), peer_ip)
        if v == "mikrotik": return G.parse_ros_peers(out.get(cmds[0]), out.get(cmds[1]), peer_ip)
        if v == "pfsense":
            txt = out.get(cmds[0]) or ""
            t2 = ""
            if G.swanctl_denied(txt):   # read-only account: retry with non-interactive sudo (only 'swanctl --list-sas'), never prompts
                o2, _ = topo.ssh_run(cn, [G.PFSENSE_SWANCTL_SUDO])
                t2 = o2.get(G.PFSENSE_SWANCTL_SUDO) or ""
            return G.pfsense_status(txt, t2, peer_ip)
        return G.parse_ios_sa("\n".join(out.get(c) or "" for c in cmds), peer_ip)
    except Exception as e:
        return "Unknown", f"check failed: {type(e).__name__}"[:200]


@router.post("/ipsec/{tid}/check")
def ipsec_check(tid: int, u=Depends(user)):
    t = _require_tun(u, tid, write=True)
    names = _names(t); res = []
    a = q("SELECT * FROM assets WHERE id=?", (t["asset_id"],), one=True) if t.get("asset_id") else None
    if a: res.append({"side": "A", "device": a["name"], **dict(zip(("status", "detail"), check_side(a, (t.get("peer_ip") or "").strip(), names)))})
    if t.get("mode") == "managed" and t.get("b_asset_id"):
        b = q("SELECT * FROM assets WHERE id=?", (t["b_asset_id"],), one=True)
        if b: res.append({"side": "B", "device": b["name"], **dict(zip(("status", "detail"), check_side(b, (t.get("local_ip") or "").strip(), names)))})
    st = G.overall([(r["status"], r["detail"]) for r in res]) if res else "Unknown"
    ex("UPDATE ipsec_tunnels SET last_status=?, last_status_detail=?, last_checked=? WHERE id=?", (st, json.dumps(res), now(), tid))
    audit(u, f"ipsec tunnel #{tid} status checked (read-only): {st}")
    return go(f"/ipsec/{tid}", f"Tunnel status: {st} (read-only check; no device config changed)")


# ── Pillar 124: IPsec VPN Tunnel Encryption & Crypto Hygiene Auditor ──────────

def audit_ipsec_tunnel_hygiene(*, top_n: int = 25) -> dict:
    """Audit ipsec_tunnels for legacy IKEv1, weak ciphers (3DES/DES/AES-128-CBC), weak DH groups (<14), and down/error active tunnels."""
    from datetime import datetime, timezone
    now_iso = datetime.now(timezone.utc).isoformat()
    try:
        rows = [dict(r) for r in q("SELECT id, name, status, ike_version, phase1_enc, phase1_dh, phase2_enc FROM ipsec_tunnels LIMIT 500")]
    except Exception:
        rows = []
    ikev1 = [r for r in rows if "1" in (r.get("ike_version") or "") and "2" not in (r.get("ike_version") or "")]
    weak_enc = [r for r in rows if any(w in ((r.get("phase1_enc") or "") + " " + (r.get("phase2_enc") or "")).lower() for w in ("des", "rc4", "null", "md5"))]
    weak_dh = []
    for r in rows:
        try:
            if int(str(r.get("phase1_dh") or "14").strip()) < 14:
                weak_dh.append(r)
        except Exception:
            pass
    down = [r for r in rows if (r.get("status") or "").lower() in ("down", "error", "failed")]
    findings = []
    for r in ikev1[:top_n]:
        findings.append({
            "severity": "high",
            "category": "ipsec_legacy_ikev1",
            "tunnel_id": r.get("id"),
            "detail": f"IPsec tunnel '{r.get('name')}' uses legacy IKEv1 ({r.get('ike_version')}).",
        })
    for r in weak_enc[:top_n]:
        findings.append({
            "severity": "critical",
            "category": "ipsec_weak_cipher",
            "tunnel_id": r.get("id"),
            "detail": f"IPsec tunnel '{r.get('name')}' uses weak encryption ({r.get('phase1_enc')} / {r.get('phase2_enc')}).",
        })
    for r in weak_dh[:top_n]:
        findings.append({
            "severity": "high",
            "category": "ipsec_weak_dh_group",
            "tunnel_id": r.get("id"),
            "detail": f"IPsec tunnel '{r.get('name')}' uses weak Phase-1 DH group '{r.get('phase1_dh')}' (<14).",
        })
    for r in down[:top_n]:
        findings.append({
            "severity": "medium",
            "category": "ipsec_tunnel_down",
            "tunnel_id": r.get("id"),
            "detail": f"IPsec tunnel '{r.get('name')}' status is '{r.get('status')}'.",
        })
    score = 100
    score -= min(40, len(weak_enc) * 25)
    score -= min(25, len(ikev1) * 15)
    score -= min(20, len(weak_dh) * 15)
    score -= min(15, len(down) * 10)
    score = max(0, score)
    grade = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))
    return {
        "schema": "mmit.compliance.ipsec_tunnel_hygiene.v1",
        "generated_at": now_iso,
        "score": score,
        "grade": grade,
        "summary": {
            "total_tunnels": len(rows),
            "legacy_ikev1_tunnels": len(ikev1),
            "weak_cipher_tunnels": len(weak_enc),
            "weak_dh_tunnels": len(weak_dh),
            "down_tunnels": len(down),
        },
        "findings": findings[:top_n],
        "findings_count": len(findings),
    }


@router.get("/api/v1/compliance/ipsec-tunnel-hygiene-audit")
def api_ipsec_tunnel_hygiene_audit(request: Request, top_n: int = 25, format: str = "json"):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_ipsec_tunnel_hygiene(top_n=max(1, min(int(top_n), 200)))
    if (format or "").lower() == "md":
        sm = data["summary"]
        lines = [
            f"# IPsec VPN Tunnel Encryption & Crypto Hygiene ({data['grade']} / {data['score']})",
            f"- Tunnels: {sm['total_tunnels']} | Weak Cipher: {sm['weak_cipher_tunnels']} | IKEv1: {sm['legacy_ikev1_tunnels']} | Weak DH: {sm['weak_dh_tunnels']} | Down: {sm['down_tunnels']}",
        ]
        for f in data["findings"]:
            lines.append(f"- [{f['severity'].upper()}] {f['detail']}")
        return PlainTextResponse("\n".join(lines) + "\n", media_type="text/markdown")
    return JSONResponse(data)
