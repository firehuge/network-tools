"""E-01 Capture pipeline v2 and SAM.gov opportunity feed (BETA; the feed is off by default).

Extends New Business & Proposals (proposals.py; bd_opps stays the opportunity record):
* bd_opps gains capture fields (source / SAM noticeId, NAICS, PSC, set-aside, agency path, contract type, vehicle, incumbent, response due,
  place of performance, value range, capture manager, Pwin model). (source, source_id) is unique.
* Saved searches (bd_saved_searches) drive ONE scheduled daily batch pull from SAM.gov Get Opportunities v2 (default 05:00 local):
  one request per enabled search, by priority, until the daily request budget is spent. A personal SAM.gov key allows 10 requests a
  day, so the budget is hard-capped at 10 (bd_feed_budget, claimed atomically BEFORE each request; a refused claim means no request).
  Searches left over are logged "deferred, budget spent" and run first the next day (their postedFrom stays at their last good run).
* Every pull is cached: the raw response is an artifact (DATA_DIR/samgov, SHA-256 recorded), every notice is normalized into
  sam_opportunities (the read-only cache E-02 market intel reads) and matched notices become bd_feed_items (UNIQUE(source, source_id)).
  A failed request (401, 429, network, bad JSON) writes no notice or feed rows, records the error and an audit entry.
* Offline / air-gapped: the same parser takes a SAM.gov JSON or CSV export on /proposals/feed/import. Nothing needs the network.
* Capture process: gates G0 Qualify, G1 Pursue, G2 Bid/No-bid, G3 Bid validation, G4 Submit approval are e-signed through the approvals
  ledger; Executive signs G2 and G4 (ISSO until the Executive group exists) and the capture manager can't sign their own G2. Capture plan,
  contract vehicles, weighted Pwin factors (override needs a reason), forecast CSV/XLSX import with a column mapper, and the weighted
  pipeline (est. value x Pwin) by fiscal quarter.
The SAM.gov key is read from the environment (SAMGOV_API_KEY) or a key file (KEY=value) whose PATH is a setting; the key itself is never
stored in the database, logged, written to an artifact or shown. No AI anywhere."""
import csv, datetime as dt, hashlib, io, json, logging, os, re, threading, urllib.error, urllib.parse, urllib.request
from fastapi import APIRouter, Request, Depends, HTTPException, Form, UploadFile, File
from fastapi.responses import HTMLResponse, RedirectResponse
from ..db import q, ex, now, conn, DATA_DIR
from ..main import user, render, audit
from ..main_p2 import go, setting, setset
from . import entroles as R

log = logging.getLogger("mmit.capture")
router = APIRouter()
SAM_URL = "https://api.sam.gov/opportunities/v2/search"
HARD_DAILY_CAP = 10          # personal SAM.gov key: 10 requests a day. Never exceeded, whatever the setting says.
CONTRACT_TYPES = ["", "BPA", "CPAF", "CPFF", "FFP", "IDIQ", "LH", "T&M"]
VEHICLE_KINDS = ["BPA", "GSA MAS", "GWAC", "IDIQ", "State contract"]
VEHICLE_ROLES = ["none", "prime", "sub"]
GATES = [("G0", "Qualify", "BD", 0), ("G1", "Pursue", "BD", 1), ("G2", "Bid/No-bid", "Executive", 2), ("G3", "Bid validation", "BD", 3), ("G4", "Submit approval", "Executive", 4)]
GATE_DECISIONS = ["Go", "No-go", "Hold"]
PWIN_FACTORS = [("Customer access", 3), ("Incumbent status", 2), ("Past performance relevance", 2), ("Price position", 2), ("Solution fit", 3), ("Teaming strength", 1)]
NOTICE_TYPES = {"p": "Presolicitation", "o": "Solicitation", "k": "Combined Synopsis/Solicitation", "r": "Sources Sought", "s": "Special Notice",
                "g": "Sale of Surplus Property", "a": "Award Notice", "u": "Justification (J&A)", "i": "Intent to Bundle"}
TABS = [("/proposals/capture", "Opportunities"), ("/proposals/feed", "Opportunity feed"), ("/proposals/searches", "Saved searches"),
        ("/proposals/vehicles", "Contract vehicles"), ("/proposals/forecasts/import", "Import forecasts")]

SCHEMA = """
CREATE TABLE IF NOT EXISTS bd_saved_searches(id INTEGER PRIMARY KEY, name TEXT NOT NULL, params TEXT DEFAULT '{}', owner TEXT, enabled INTEGER DEFAULT 1,
  priority INTEGER DEFAULT 5, last_run TEXT, last_count INTEGER, last_good TEXT, last_status TEXT, created TEXT);
CREATE TABLE IF NOT EXISTS bd_feed_items(id INTEGER PRIMARY KEY, source TEXT NOT NULL, source_id TEXT NOT NULL, fetched_ts TEXT, sha256 TEXT, raw_ref TEXT,
  matched_search_id INTEGER, status TEXT DEFAULT 'new', opp_id INTEGER, run_id INTEGER, decided_by TEXT, decided_ts TEXT, UNIQUE(source, source_id));
CREATE TABLE IF NOT EXISTS sam_opportunities(notice_id TEXT PRIMARY KEY, title TEXT, solicitation_no TEXT, notice_type TEXT, base_type TEXT, posted_date TEXT,
  response_due TEXT, archive_date TEXT, agency_path TEXT, department TEXT, sub_tier TEXT, office TEXT, naics TEXT, psc TEXT, set_aside_code TEXT, set_aside_desc TEXT,
  place_of_performance TEXT, pop_state TEXT, pop_country TEXT, award_amount REAL, award_date TEXT, award_number TEXT, awardee_name TEXT, awardee_uei TEXT,
  ui_link TEXT, active TEXT, raw TEXT, raw_sha256 TEXT, first_seen TEXT, last_seen TEXT, run_id INTEGER, origin TEXT);
CREATE INDEX IF NOT EXISTS ix_sam_opp_naics ON sam_opportunities(naics);
CREATE INDEX IF NOT EXISTS ix_sam_opp_posted ON sam_opportunities(posted_date);
CREATE TABLE IF NOT EXISTS bd_feed_runs(id INTEGER PRIMARY KEY, ts TEXT, trigger TEXT, search_id INTEGER, status TEXT, http_status INTEGER, items INTEGER DEFAULT 0,
  new_items INTEGER DEFAULT 0, artifact TEXT, sha256 TEXT, posted_from TEXT, posted_to TEXT, error TEXT, who TEXT);
CREATE TABLE IF NOT EXISTS bd_feed_budget(day TEXT NOT NULL, source TEXT NOT NULL, used INTEGER NOT NULL DEFAULT 0, PRIMARY KEY(day, source));
CREATE TABLE IF NOT EXISTS bd_gate_defs(code TEXT PRIMARY KEY, name TEXT, signer_role TEXT, sort INTEGER);
CREATE TABLE IF NOT EXISTS bd_gates(id INTEGER PRIMARY KEY, opp_id INTEGER NOT NULL, gate TEXT NOT NULL, decision TEXT, score INTEGER, comment TEXT, signer TEXT, esign_id INTEGER, ts TEXT);
CREATE TABLE IF NOT EXISTS bd_capture_plan(opp_id INTEGER PRIMARY KEY, customer_priorities TEXT, win_themes TEXT, discriminators TEXT, competitors TEXT DEFAULT '[]',
  teaming TEXT DEFAULT '[]', ptw_low REAL, ptw_high REAL, risks TEXT, actions TEXT DEFAULT '[]', updated_by TEXT, ts TEXT);
CREATE TABLE IF NOT EXISTS bd_vehicles(id INTEGER PRIMARY KEY, name TEXT NOT NULL, kind TEXT, role TEXT DEFAULT 'none', contract_no TEXT, ceiling REAL, ordering_end TEXT,
  scope_naics TEXT DEFAULT '[]', notes TEXT, created TEXT, created_by TEXT);
CREATE TABLE IF NOT EXISTS bd_pwin_factors(name TEXT PRIMARY KEY, weight REAL DEFAULT 1, active INTEGER DEFAULT 1);
"""
OPP_COLS = [("source", "TEXT DEFAULT 'manual'"), ("source_id", "TEXT"), ("notice_type", "TEXT"), ("agency_path", "TEXT"), ("naics", "TEXT"), ("psc", "TEXT"),
            ("set_aside_code", "TEXT"), ("contract_type", "TEXT"), ("vehicle_id", "INTEGER"), ("incumbent_uei", "TEXT"), ("incumbent_name", "TEXT"),
            ("response_due", "TEXT"), ("place_of_performance", "TEXT"), ("est_value_low", "REAL"), ("est_value_high", "REAL"), ("capture_mgr", "TEXT"),
            ("pwin_model", "TEXT"), ("pwin_calc", "INTEGER"), ("archived", "INTEGER DEFAULT 0")]
INTERNAL = ("bd_saved_searches", "bd_feed_items", "sam_opportunities", "bd_feed_runs", "bd_feed_budget", "bd_gate_defs", "bd_gates", "bd_capture_plan", "bd_vehicles", "bd_pwin_factors")

try:   # enterprise base registries: provider-internal tables (customer-side accounts never see them)
    from . import tenancy as _ten
    for _t in INTERNAL: _ten.EXTRA_TABLE_RULES[_t] = "in_scope(-1)"
except Exception: pass


def _gate_snapshot(kind, ref):
    oid, _, code = str(ref).partition(":")
    oid = int(oid) if oid.isdigit() else 0
    o = dict(q("SELECT id, number, name, stage, est_value, capture_mgr, owner, pwin_calc, p_win FROM bd_opps WHERE id=?", (oid,), one=True) or {})
    o["gate"] = code; o["history"] = [dict(x) for x in q("SELECT gate, decision, signer FROM bd_gates WHERE opp_id=? ORDER BY id", (oid,))]
    return o


def _gate_requester(obj):
    # the capture manager can't sign their own G2 (bid / no-bid)
    return (obj.get("capture_mgr") or obj.get("owner")) if obj.get("gate") == "G2" else None


try:
    from . import approvals as _ap
    _ap.SNAPSHOT_HOOKS["bdgate"] = _gate_snapshot; _ap.REQUESTER_HOOKS["bdgate"] = _gate_requester
    _ap.MEANING["bdgate"] = "I approve this capture gate decision on behalf of the business"
except Exception: pass


def migrate():
    with conn() as c:
        c.executescript(SCHEMA)
        have = {r[1] for r in c.execute("PRAGMA table_info(bd_opps)").fetchall()}
        for col, decl in OPP_COLS:
            if have and col not in have: c.execute(f"ALTER TABLE bd_opps ADD COLUMN {col} {decl}")
        if have: c.execute("CREATE UNIQUE INDEX IF NOT EXISTS ux_bd_opps_source ON bd_opps(source, source_id) WHERE source_id IS NOT NULL")
        for code, name, role, sort in GATES: c.execute("INSERT OR IGNORE INTO bd_gate_defs(code, name, signer_role, sort) VALUES(?,?,?,?)", (code, name, role, sort))
        for n, w in PWIN_FACTORS: c.execute("INSERT OR IGNORE INTO bd_pwin_factors(name, weight) VALUES(?,?)", (n, w))
        c.execute("CREATE TRIGGER IF NOT EXISTS bd_gates_no_upd BEFORE UPDATE ON bd_gates BEGIN SELECT RAISE(ABORT, 'bd_gates is append-only'); END")
        c.execute("CREATE TRIGGER IF NOT EXISTS bd_gates_no_del BEFORE DELETE ON bd_gates BEGIN SELECT RAISE(ABORT, 'bd_gates is append-only'); END")
        for k, v in (("samgov_enabled", "off"), ("samgov_hour", "5"), ("samgov_daily_limit", str(HARD_DAILY_CAP)), ("samgov_base_url", SAM_URL), ("samgov_first_days", "30")):
            c.execute("INSERT OR IGNORE INTO settings(k, v) VALUES(?,?)", (k, v))


# ---------------- access ----------------
def _gate(u, admin_only=False):
    if R.is_admin(u): return
    if admin_only: raise HTTPException(403, "SAM.gov feed settings need a global administrator.")
    if not R.has_role(u, "BD", "Executive", "Proposal"):
        raise HTTPException(403, "Capture and the SAM.gov feed are internal-only (BD / Executive staff, Finance or PM until the BD group exists, and global administrators).")


def _num(s, d=None):
    s = str(s if s is not None else "").replace("$", "").replace(",", "").strip()
    if not s: return d
    try: return float(s)
    except ValueError: raise HTTPException(400, "Amounts must be numbers")


def _date(s):
    """ISO or US (MM/DD/YYYY) date or datetime -> YYYY-MM-DD, or None. Raises ValueError on anything else."""
    s = (s or "").strip()
    if not s: return None
    m = re.match(r"^(\d{4})-(\d{2})-(\d{2})", s)
    if m: return dt.date(int(m.group(1)), int(m.group(2)), int(m.group(3))).isoformat()
    m = re.match(r"^(\d{1,2})/(\d{1,2})/(\d{4})", s)
    if m: return dt.date(int(m.group(3)), int(m.group(1)), int(m.group(2))).isoformat()
    raise ValueError(f"bad date {s[:20]!r}")


def act(oid, who, kind, note):
    ex("INSERT INTO bd_activity(opp_id, ts, who, kind, note) VALUES(?,?,?,?,?)", (oid, now(), who, kind, note[:1000]))


# ---------------- SAM.gov key, budget ----------------
def key_file():
    return setting("samgov_key_file", os.path.join(DATA_DIR, "secrets", "samgov.env"))


def api_key():
    """-> key or None. Environment first, then the key file (SAMGOV_API_KEY=... or a bare key on the first line). Never logged."""
    k = (os.environ.get("SAMGOV_API_KEY") or "").strip()
    if k: return k
    try:
        with open(key_file(), encoding="utf-8") as f:
            for ln in f.read().splitlines():
                ln = ln.strip()
                if not ln or ln.startswith("#"): continue
                if "=" in ln:
                    n, v = ln.split("=", 1)
                    if n.strip().replace("export ", "") == "SAMGOV_API_KEY": return v.strip().strip('"').strip("'") or None
                else: return ln
    except OSError: return None
    return None


def daily_limit():
    try: n = int(setting("samgov_daily_limit", str(HARD_DAILY_CAP)))
    except ValueError: n = HARD_DAILY_CAP
    return max(0, min(n, HARD_DAILY_CAP))


def today_local(): return dt.date.today().isoformat()


def budget_used(day=None):
    r = q("SELECT used FROM bd_feed_budget WHERE day=? AND source='sam'", (day or today_local(),), one=True)
    return int((r or {}).get("used") or 0)


def budget_left(day=None): return max(0, daily_limit() - budget_used(day))


def budget_take(day=None):
    """Atomically claim one SAM.gov request for the day. False = budget spent: the caller must not make the request."""
    day = day or today_local(); lim = daily_limit()
    with conn() as c:
        c.execute("INSERT OR IGNORE INTO bd_feed_budget(day, source, used) VALUES(?, 'sam', 0)", (day,))
        return c.execute("UPDATE bd_feed_budget SET used=used+1 WHERE day=? AND source='sam' AND used<?", (day, lim)).rowcount == 1


# ---------------- parsing (live JSON, JSON export, CSV export: one normalizer) ----------------
CSV_ALIASES = {"noticeid": "noticeId", "title": "title", "sol#": "solicitationNumber", "solicitationnumber": "solicitationNumber",
               "department/ind.agency": "department", "department": "department", "sub-tier": "subTier", "subtier": "subTier", "office": "office",
               "posteddate": "postedDate", "type": "type", "basetype": "baseType", "archivedate": "archiveDate", "setasidecode": "typeOfSetAside",
               "setaside": "typeOfSetAsideDescription", "responsedeadline": "responseDeadLine", "naicscode": "naicsCode", "classificationcode": "classificationCode",
               "popcity": "popCity", "popstate": "popState", "popcountry": "popCountry", "active": "active", "awardnumber": "awardNumber", "awarddate": "awardDate",
               "award$": "awardAmount", "awardee": "awardee", "link": "uiLink", "uilink": "uiLink", "fullparentpathname": "fullParentPathName"}


def _s(v): return ("" if v is None else str(v)).strip()


def _sub(d, k):
    v = d.get(k) if isinstance(d, dict) else None
    return v if isinstance(v, dict) else {}


def normalize(rec):
    """One SAM.gov opportunity (API JSON object or CSV export row) -> normalized dict. Raises ValueError when it has no noticeId."""
    r = {CSV_ALIASES.get(re.sub(r"\s+", "", str(k)).lower(), k): v for k, v in (rec or {}).items()}
    nid = _s(r.get("noticeId"))
    if not nid: raise ValueError("notice without noticeId")
    path = _s(r.get("fullParentPathName"))
    parts = [p.strip() for p in path.split(".") if p.strip()] if path else [x for x in (_s(r.get("department")), _s(r.get("subTier")), _s(r.get("office"))) if x]
    pop = _sub(r, "placeOfPerformance")
    city = _s(_sub(pop, "city").get("name") or r.get("popCity")); st = _s(_sub(pop, "state").get("code") or r.get("popState"))
    ctry = _s(_sub(pop, "country").get("code") or r.get("popCountry"))
    aw = _sub(r, "award"); awd = _sub(aw, "awardee")
    amt = aw.get("amount") if aw else r.get("awardAmount")
    try: amt = float(str(amt).replace("$", "").replace(",", "")) if _s(amt) else None
    except ValueError: amt = None
    def d(v):
        try: return _date(_s(v))
        except ValueError: return None
    return {"notice_id": nid[:80], "title": _s(r.get("title"))[:500], "solicitation_no": _s(r.get("solicitationNumber"))[:120], "notice_type": _s(r.get("type"))[:80],
            "base_type": _s(r.get("baseType"))[:80], "posted_date": d(r.get("postedDate")), "response_due": d(r.get("responseDeadLine")), "archive_date": d(r.get("archiveDate")),
            "agency_path": " > ".join(parts)[:500], "department": parts[0] if parts else "", "sub_tier": parts[1] if len(parts) > 1 else "",
            "office": parts[-1] if len(parts) > 2 else "", "naics": _s(r.get("naicsCode"))[:12], "psc": _s(r.get("classificationCode"))[:12],
            "set_aside_code": _s(r.get("typeOfSetAside"))[:40], "set_aside_desc": _s(r.get("typeOfSetAsideDescription"))[:200],
            "place_of_performance": ", ".join(x for x in (city, st, ctry) if x)[:200], "pop_state": st[:10], "pop_country": ctry[:10], "award_amount": amt,
            "award_date": d(aw.get("date") if aw else r.get("awardDate")), "award_number": _s(aw.get("number") if aw else r.get("awardNumber"))[:80],
            "awardee_name": _s(awd.get("name") if awd else r.get("awardee"))[:200], "awardee_uei": _s(awd.get("ueiSAM"))[:20],
            "ui_link": _s(r.get("uiLink"))[:300], "active": _s(r.get("active"))[:10]}


def parse_payload(raw):
    """bytes/str of a live response or an export -> (normalized notices, bad rows [(n, why)]). JSON: {opportunitiesData: [...]} or a list. Else CSV."""
    if isinstance(raw, bytes): raw = raw.decode("utf-8-sig", errors="replace")
    txt = raw.strip(); bad = []
    if txt.startswith("{") or txt.startswith("["):
        d = json.loads(txt)
        recs = d.get("opportunitiesData") if isinstance(d, dict) else d
        if recs is None and isinstance(d, dict) and "totalRecords" in d: recs = []
        if not isinstance(recs, list): raise ValueError("JSON has no opportunitiesData list")
    else:
        recs = list(csv.DictReader(io.StringIO(txt)))
    out = []
    for i, rec in enumerate(recs, 1):
        try: out.append(normalize(rec if isinstance(rec, dict) else {}))
        except ValueError as e: bad.append((i, str(e)))
    return out, bad


def _norm_list(v):
    if isinstance(v, str): v = re.split(r"[,\s]+", v)
    return [str(x).strip() for x in (v or []) if str(x).strip()]


def search_params(row):
    try: p = json.loads(row.get("params") or "{}")
    except ValueError: p = {}
    return {"naics": _norm_list(p.get("naics")), "psc": _norm_list(p.get("psc")), "set_aside": _norm_list(p.get("set_aside")),
            "agency": str(p.get("agency") or "").strip(), "keywords": str(p.get("keywords") or "").strip(), "notice_types": _norm_list(p.get("notice_types"))}


def matches(n, p):
    """Client-side filter: every criterion the search sets must hold (one API call can only carry one NAICS / PSC / set-aside value)."""
    if p["naics"] and n["naics"] not in p["naics"]: return False
    if p["psc"] and n["psc"] not in p["psc"]: return False
    if p["set_aside"] and n["set_aside_code"] not in p["set_aside"]: return False
    if p["agency"] and p["agency"].lower() not in (n["agency_path"] or "").lower(): return False
    if p["keywords"] and not all(w.lower() in (n["title"] or "").lower() for w in p["keywords"].split()): return False
    if p["notice_types"]:
        want = {NOTICE_TYPES.get(t, t).lower() for t in p["notice_types"]}
        if (n["notice_type"] or "").lower() not in want and (n["base_type"] or "").lower() not in want: return False
    return True


def build_url(p, posted_from, posted_to, base=None, key="KEY"):
    """posted dates are YYYY-MM-DD; SAM.gov wants MM/dd/yyyy. Single-valued filters go to the API; the rest are applied client-side."""
    f = lambda s: dt.date.fromisoformat(s).strftime("%m/%d/%Y")
    qs = {"api_key": key, "postedFrom": f(posted_from), "postedTo": f(posted_to), "limit": "1000", "offset": "0"}
    if len(p["naics"]) == 1: qs["ncode"] = p["naics"][0]
    if len(p["psc"]) == 1: qs["ccode"] = p["psc"][0]
    if len(p["set_aside"]) == 1: qs["typeOfSetAside"] = p["set_aside"][0]
    if len(p["notice_types"]) == 1 and p["notice_types"][0] in NOTICE_TYPES: qs["ptype"] = p["notice_types"][0]
    if p["keywords"]: qs["title"] = p["keywords"]
    return (base or setting("samgov_base_url", SAM_URL)) + "?" + urllib.parse.urlencode(qs)


def redact(s, key=None):
    s = re.sub(r"(api_key=)[^&\s'\"]+", r"\1[REDACTED]", str(s or ""))
    return s.replace(key, "[REDACTED]") if key else s


class _HttpsOnlyRedirect(urllib.request.HTTPRedirectHandler):
    """Follow redirects only while they stay on https."""
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if urllib.parse.urlparse(newurl).scheme.lower() != "https":
            raise urllib.error.URLError("redirect to a non-https URL refused")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _http_get(url, timeout=60):
    """-> (status, body bytes). HTTP errors come back as (code, body); network errors raise OSError.
    Only https URLs are opened (the SAM.gov API and redirects); any other scheme is refused with ValueError."""
    if urllib.parse.urlparse(url).scheme.lower() != "https":
        raise ValueError("SAM.gov URL must use https")
    req = urllib.request.Request(url, headers={"Accept": "application/json", "User-Agent": "MMIT capture feed"})
    try:
        with urllib.request.build_opener(urllib.request.HTTPSHandler(), _HttpsOnlyRedirect()).open(req, timeout=timeout) as r: return r.status, r.read(50 * 1024 * 1024)
    except urllib.error.HTTPError as e:
        try: body = e.read(65536)
        except Exception: body = b""
        return e.code, body


def _artifact(raw, tag):
    d = os.path.join(DATA_DIR, "samgov"); os.makedirs(d, exist_ok=True)
    sha = hashlib.sha256(raw).hexdigest(); name = f"{dt.datetime.now().strftime('%Y%m%d-%H%M%S')}-{tag}-{sha[:12]}.json"
    with open(os.path.join(d, name), "wb") as f: f.write(raw)
    return name, sha


def store(notices, search_id, run_id, origin, sha, artifact, feed=True):
    """One transaction: cache every notice in sam_opportunities; with feed=True also create feed items. -> new feed items."""
    new = 0; ts = now()
    with conn() as c:
        for n in notices:
            c.execute("""INSERT INTO sam_opportunities(notice_id, title, solicitation_no, notice_type, base_type, posted_date, response_due, archive_date, agency_path,
                department, sub_tier, office, naics, psc, set_aside_code, set_aside_desc, place_of_performance, pop_state, pop_country, award_amount, award_date,
                award_number, awardee_name, awardee_uei, ui_link, active, raw, raw_sha256, first_seen, last_seen, run_id, origin)
                VALUES(:notice_id,:title,:solicitation_no,:notice_type,:base_type,:posted_date,:response_due,:archive_date,:agency_path,:department,:sub_tier,:office,
                :naics,:psc,:set_aside_code,:set_aside_desc,:place_of_performance,:pop_state,:pop_country,:award_amount,:award_date,:award_number,:awardee_name,
                :awardee_uei,:ui_link,:active,:raw,:sha,:ts,:ts,:run,:origin)
                ON CONFLICT(notice_id) DO UPDATE SET title=excluded.title, solicitation_no=excluded.solicitation_no, notice_type=excluded.notice_type,
                base_type=excluded.base_type, response_due=excluded.response_due, archive_date=excluded.archive_date, agency_path=excluded.agency_path,
                naics=excluded.naics, psc=excluded.psc, set_aside_code=excluded.set_aside_code, set_aside_desc=excluded.set_aside_desc,
                place_of_performance=excluded.place_of_performance, award_amount=excluded.award_amount, awardee_name=excluded.awardee_name,
                awardee_uei=excluded.awardee_uei, active=excluded.active, raw=excluded.raw, raw_sha256=excluded.raw_sha256, last_seen=excluded.last_seen,
                run_id=excluded.run_id""", {**n, "raw": artifact, "sha": sha, "ts": ts, "run": run_id, "origin": origin})
            if feed:
                new += c.execute("INSERT OR IGNORE INTO bd_feed_items(source, source_id, fetched_ts, sha256, raw_ref, matched_search_id, status, run_id) VALUES('sam',?,?,?,?,?,'new',?)",
                                 (n["notice_id"], ts, sha, artifact, search_id, run_id)).rowcount
    return new


_RUN_INSERT = ("INSERT INTO bd_feed_runs(ts, trigger, search_id, status, who, http_status, items, new_items, artifact, sha256, posted_from, posted_to, error)"
               " VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)")
_RUN_OPTIONAL = ("http_status", "items", "new_items", "artifact", "sha256", "posted_from", "posted_to", "error")


def _run_row(trigger, sid, status, who, **kw):
    """Insert one bd_feed_runs row with one static parameterized INSERT through ex() (same tenancy path as before).
    Omitted optional columns keep their schema defaults (items / new_items default 0, others NULL)."""
    if any(k not in _RUN_OPTIONAL for k in kw): raise ValueError("unknown bd_feed_runs column")
    vals = (now(), trigger, sid, status, who, kw.get("http_status"), kw.get("items", 0), kw.get("new_items", 0),
            kw.get("artifact"), kw.get("sha256"), kw.get("posted_from"), kw.get("posted_to"), kw.get("error"))
    return ex(_RUN_INSERT, vals)


def run_search(s, trigger="schedule", who="system", today=None):
    """One saved search = at most ONE SAM.gov request (claimed from the budget first). -> run summary dict."""
    today = today or dt.date.today(); p = search_params(s)
    try: first = int(setting("samgov_first_days", "30"))
    except ValueError: first = 30
    pf = s.get("last_good") or (today - dt.timedelta(days=max(1, min(first, 364)))).isoformat()
    if pf > today.isoformat(): pf = today.isoformat()
    if (today - dt.date.fromisoformat(pf)).days > 364: pf = (today - dt.timedelta(days=364)).isoformat()
    key = api_key()
    if not key:
        rid = _run_row(trigger, s["id"], "error", who, error="No SAM.gov key configured (key file or SAMGOV_API_KEY); no request made", posted_from=pf, posted_to=today.isoformat())
        return {"id": rid, "status": "error", "error": "no key"}
    if not budget_take(today.isoformat()):
        rid = _run_row(trigger, s["id"], "deferred", who, error="deferred, budget spent", posted_from=pf, posted_to=today.isoformat())
        ex("UPDATE bd_saved_searches SET last_status='deferred, budget spent' WHERE id=?", (s["id"],))
        return {"id": rid, "status": "deferred"}
    url = build_url(p, pf, today.isoformat(), key=key); code = None
    try:
        code, body = _http_get(url)
        if code != 200:
            raise RuntimeError({401: "SAM.gov refused the API key (401)", 403: "SAM.gov refused the API key (403)", 429: "SAM.gov rate limit reached (429)"}.get(code, f"SAM.gov returned HTTP {code}"))
        notices, bad = parse_payload(body)
    except Exception as e:
        msg = redact(e, key)[:500]
        rid = _run_row(trigger, s["id"], "error", who, http_status=code, error=msg, posted_from=pf, posted_to=today.isoformat())
        ex("UPDATE bd_saved_searches SET last_run=?, last_status=? WHERE id=?", (now(), "error: " + msg[:120], s["id"]))
        audit({"username": who}, f"SAM.gov pull failed for saved search #{s['id']} {s['name']}: {msg}", outcome="failure")
        return {"id": rid, "status": "error", "http_status": code, "error": msg}
    name, sha = _artifact(body, f"search{s['id']}")
    rid = _run_row(trigger, s["id"], "ok", who, http_status=code, artifact=name, sha256=sha, posted_from=pf, posted_to=today.isoformat(), items=len(notices))
    hit = [n for n in notices if matches(n, p)]; ids = {n["notice_id"] for n in hit}
    store([n for n in notices if n["notice_id"] not in ids], None, rid, "live", sha, name, feed=False)   # cache only: E-02 reads every notice
    new = store(hit, s["id"], rid, "live", sha, name)
    with conn() as c: c.execute("UPDATE bd_feed_runs SET new_items=? WHERE id=?", (new, rid))
    ex("UPDATE bd_saved_searches SET last_run=?, last_count=?, last_good=?, last_status='ok' WHERE id=?", (now(), len(hit), today.isoformat(), s["id"]))
    audit({"username": who}, f"SAM.gov pull ok for saved search #{s['id']} {s['name']}: {len(notices)} notices, {len(hit)} matched, {new} new (artifact sha256 {sha[:12]})")
    return {"id": rid, "status": "ok", "items": len(notices), "matched": len(hit), "new": new, "bad": len(bad)}


_lock = threading.Lock()


def run_daily(trigger="schedule", who="system", today=None):
    """The ONE daily batch: enabled searches by priority (searches deferred yesterday first) until the budget is spent."""
    if not _lock.acquire(blocking=False): return []
    try:
        rows = q("SELECT * FROM bd_saved_searches WHERE enabled=1 ORDER BY CASE WHEN last_status='deferred, budget spent' THEN 0 ELSE 1 END, priority DESC, id")
        return [run_search(s, trigger, who, today) for s in rows]
    finally: _lock.release()


def tick(now_dt=None):
    """Scheduler: once a day at/after samgov_hour (local), only when the feed is enabled. The day is claimed before the run, so a crash
    or a second worker never re-runs it (and never spends the budget twice)."""
    if setting("samgov_enabled", "off") != "on": return 0
    n = now_dt or dt.datetime.now()
    try: hour = int(setting("samgov_hour", "5"))
    except ValueError: hour = 5
    day = n.date().isoformat()
    if n.hour < hour or setting("samgov_last_daily") == day: return 0
    with conn() as c:
        c.execute("INSERT OR IGNORE INTO settings(k, v) VALUES('samgov_last_daily', '')")
        if c.execute("UPDATE settings SET v=? WHERE k='samgov_last_daily' AND COALESCE(v,'')!=?", (day, day)).rowcount != 1: return 0
    return len(run_daily("schedule", "system", n.date()))


def import_export(raw, who):
    """Offline import of a SAM.gov JSON / CSV export through the same parser. -> (notices, new feed items, bad rows)."""
    notices, bad = parse_payload(raw)
    name, sha = _artifact(raw if isinstance(raw, bytes) else raw.encode(), "import")
    rid = _run_row("import", None, "ok", who, artifact=name, sha256=sha, items=len(notices))
    searches = [(s, search_params(s)) for s in q("SELECT * FROM bd_saved_searches WHERE enabled=1 ORDER BY priority DESC, id")]
    by = {}
    for n in notices: by.setdefault(next((s["id"] for s, p in searches if matches(n, p)), None), []).append(n)
    new = sum(store(ns, sid, rid, "import", sha, name) for sid, ns in by.items())
    with conn() as c: c.execute("UPDATE bd_feed_runs SET new_items=? WHERE id=?", (new, rid))
    return notices, new, bad


# ---------------- opportunities: watch, pwin, gates ----------------
def _next_number(c):
    n = (c.execute("SELECT COUNT(*) FROM bd_opps").fetchone()[0] or 0) + 1
    while c.execute("SELECT 1 FROM bd_opps WHERE number=?", (f"OPP-{n:04d}",)).fetchone(): n += 1
    return f"OPP-{n:04d}"


def watch(fid, who):
    """Feed item -> bd_opps at Target / Watch with the SAM fields mapped (idempotent on (source, source_id)). -> opp id."""
    it = q("SELECT * FROM bd_feed_items WHERE id=?", (fid,), one=True)
    if not it: raise HTTPException(404, "Feed item not found")
    n = q("SELECT * FROM sam_opportunities WHERE notice_id=?", (it["source_id"],), one=True) or {}
    with conn() as c:
        row = c.execute("SELECT id FROM bd_opps WHERE source=? AND source_id=?", (it["source"], it["source_id"])).fetchone()
        if row: oid = row[0]
        else:
            num = _next_number(c)
            oid = c.execute("""INSERT INTO bd_opps(org_id, number, name, customer_name, opp_type, stage, solicitation_no, est_value, owner, due_ts, created, created_by,
                source, source_id, notice_type, agency_path, naics, psc, set_aside_code, response_due, place_of_performance, incumbent_name, incumbent_uei, capture_mgr)
                VALUES(NULL,?,?,?,?,'Target / Watch',?,?,?,?,?,?,'sam',?,?,?,?,?,?,?,?,?,?,?)""",
                (num, (n.get("title") or it["source_id"])[:200], (n.get("department") or "")[:200], "RFP" if "solicitation" in (n.get("notice_type") or "").lower() else "RFI",
                 n.get("solicitation_no"), n.get("award_amount") or 0, who, n.get("response_due"), now(), who, it["source_id"], n.get("notice_type"), n.get("agency_path"),
                 n.get("naics"), n.get("psc"), n.get("set_aside_code"), n.get("response_due"), n.get("place_of_performance"), n.get("awardee_name") or None,
                 n.get("awardee_uei") or None, who)).lastrowid
            c.execute("INSERT INTO bd_activity(opp_id, ts, who, kind, note) VALUES(?,?,?,?,?)", (oid, now(), who, "created", f"{num} watched from the SAM.gov feed (notice {it['source_id']})"))
        c.execute("UPDATE bd_feed_items SET status='watched', opp_id=?, decided_by=?, decided_ts=? WHERE id=?", (oid, who, now(), fid))
    return oid


def pwin_calc(model):
    """Weighted average of the 0-100 factor scores over the active factors (an unscored factor counts as 0)."""
    fs = q("SELECT name, weight FROM bd_pwin_factors WHERE active=1 ORDER BY name")
    tw = sum(float(f["weight"] or 0) for f in fs)
    if not tw: return 0
    return int(round(sum(float(f["weight"] or 0) * max(0.0, min(100.0, float((model or {}).get(f["name"]) or 0))) for f in fs) / tw))


def pwin_of(o):
    from .proposals import P_WIN
    if o.get("p_win") is not None: return o["p_win"]
    if o.get("pwin_calc") is not None: return o["pwin_calc"]
    return P_WIN.get(o.get("stage"), 0)


def gate_defs(): return q("SELECT * FROM bd_gate_defs ORDER BY sort, code")


def gate_status(oid):
    last = {}
    for g in q("SELECT * FROM bd_gates WHERE opp_id=? ORDER BY id", (oid,)): last[g["gate"]] = g
    return last


def sign_gate(u, oid, code, decision, password, comment="", score=None):
    """-> (gate row id, None) or (None, error). Executive-signed gates need can_sign(Executive); others BD. Re-auth + SoD via approvals.sign."""
    from . import approvals
    d = q("SELECT * FROM bd_gate_defs WHERE code=?", (code,), one=True)
    if not d: return None, "Unknown gate"
    if decision not in GATE_DECISIONS: return None, "Decision must be Go, No-go or Hold"
    role = d["signer_role"] or "BD"
    ok = R.can_sign(u, role) if role in ("Executive", "FSO", "Contracts") else R.has_role(u, role)
    if not ok: return None, f"Gate {code} is signed by {R.label(role)}"
    if decision != "Go" and not (comment or "").strip(): return None, "A comment is required for No-go or Hold"
    rec, err = approvals.sign(u, password, "bdgate", f"{oid}:{code}", decision, comment, force=True)
    if err: return None, err
    gid = ex("INSERT INTO bd_gates(opp_id, gate, decision, score, comment, signer, esign_id, ts) VALUES(?,?,?,?,?,?,?,?)",
             (oid, code, decision, score, (comment or "")[:1000], u["username"], rec["id"], now()))
    act(oid, u["username"], "gate", f"{code} {d['name']}: {decision} (e-sign #{rec['id']})")
    audit(u, f"opportunity #{oid} gate {code} {decision} e-signed")
    return gid, None


def override_pwin(u, oid, p_win, reason):
    """-> error or None. Setting or clearing an override needs a reason (audited)."""
    if not (reason or "").strip(): return "An override needs a reason"
    v = None
    if str(p_win).strip():
        try: v = max(0, min(100, int(float(p_win))))
        except ValueError: return "Pwin must be a number 0-100"
    ex("UPDATE bd_opps SET p_win=? WHERE id=?", (v, oid))
    what = "cleared" if v is None else f"{v}%"
    act(oid, u["username"], "pwin", f"Pwin override {what}: {reason.strip()[:300]}")
    audit(u, f"opportunity #{oid} Pwin override {what} (reason: {reason.strip()[:200]})")
    return None


# ---------------- forecasts ----------------
FC_FIELDS = [("title", "Title"), ("agency", "Agency"), ("naics", "NAICS"), ("response_due", "Anticipated award / response date"),
             ("est_value", "Estimated value"), ("set_aside", "Set-aside"), ("ref", "Forecast ID")]
FC_GUESS = {"title": ("title", "requirement", "project title", "description"), "agency": ("agency", "organization", "department", "office"),
            "naics": ("naics", "naics code"), "response_due": ("anticipated award date", "award date", "response date", "solicitation date", "due"),
            "est_value": ("estimated value", "value", "dollar range", "amount"), "set_aside": ("set aside", "set-aside", "small business"),
            "ref": ("forecast id", "id", "listing id", "apfs number")}


def _rows_from(raw, filename):
    if (filename or "").lower().endswith(".xlsx"):
        from openpyxl import load_workbook
        ws = load_workbook(io.BytesIO(raw), read_only=True, data_only=True).active
        it = ws.iter_rows(values_only=True); hdr = [str(h or "").strip() for h in next(it, [])]
        return hdr, [{hdr[i]: ("" if v is None else str(v)) for i, v in enumerate(r) if i < len(hdr)} for r in it if any(v not in (None, "") for v in r)]
    rd = csv.DictReader(io.StringIO(raw.decode("utf-8-sig", errors="replace") if isinstance(raw, bytes) else raw))
    return [h.strip() for h in (rd.fieldnames or [])], list(rd)


def guess_map(headers):
    low = {h.lower(): h for h in headers}; out = {}
    for f, cands in FC_GUESS.items():
        out[f] = next((low[c] for c in cands if c in low), next((h for h in headers if any(c in h.lower() for c in cands)), ""))
    return out


def import_forecasts(raw, filename, mapping, who):
    """-> (created opp ids, bad [(row, why)]). A row needs a title; dates and values must parse. Idempotent on the forecast id (or a row hash)."""
    hdr, rows = _rows_from(raw, filename); m = {**guess_map(hdr), **{k: v for k, v in (mapping or {}).items() if v}}
    made, bad = [], []
    for i, r in enumerate(rows, 2):
        g = lambda f: _s(r.get(m.get(f) or "", ""))
        try:
            title = g("title")
            if not title: raise ValueError("missing title")
            due = _date(g("response_due")); raw_v = g("est_value")
            if raw_v and not re.search(r"\d", raw_v): raise ValueError(f"bad value {raw_v[:20]!r}")
            val = float(re.sub(r"[^\d.]", "", raw_v.split("-")[-1]) or 0) if raw_v else 0.0
        except ValueError as e:
            bad.append((i, str(e))); continue
        sid = g("ref") or hashlib.sha256(json.dumps(r, sort_keys=True).encode()).hexdigest()[:20]
        with conn() as c:
            if c.execute("SELECT 1 FROM bd_opps WHERE source='forecast' AND source_id=?", (sid,)).fetchone(): continue
            num = _next_number(c)
            oid = c.execute("""INSERT INTO bd_opps(org_id, number, name, customer_name, opp_type, stage, est_value, owner, due_ts, created, created_by, source, source_id,
                agency_path, naics, set_aside_code, response_due, capture_mgr) VALUES(NULL,?,?,?,'RFP','Target / Watch',?,?,?,?,?,'forecast',?,?,?,?,?,?)""",
                (num, title[:200], g("agency")[:200], val, who, due, now(), who, sid, g("agency")[:500], g("naics")[:12], g("set_aside")[:40], due, who)).lastrowid
            c.execute("INSERT INTO bd_activity(opp_id, ts, who, kind, note) VALUES(?,?,?,?,?)", (oid, now(), who, "created", f"{num} imported from an agency forecast ({filename or 'file'} row {i})"))
        made.append(oid)
    return made, bad


# ---------------- pipeline ----------------
def pipeline(filters=None):
    from .finproc import fy_of, quarter_of
    f = filters or {}; out = []
    for o in q("SELECT * FROM bd_opps WHERE COALESCE(archived,0)=0 AND stage NOT IN ('Won','Lost','No-Bid') ORDER BY COALESCE(response_due, due_ts, '9999'), id"):
        if f.get("naics") and (o.get("naics") or "") != f["naics"]: continue
        if f.get("agency") and f["agency"].lower() not in (o.get("agency_path") or o.get("customer_name") or "").lower(): continue
        if f.get("set_aside") and (o.get("set_aside_code") or "") != f["set_aside"]: continue
        due = (o.get("response_due") or o.get("due_ts") or "")[:10]
        if f.get("due_before") and (not due or due > f["due_before"]): continue
        gs = gate_status(o["id"]); o["gate"] = max(gs) if gs else ""
        if f.get("gate") and o["gate"] != f["gate"]: continue
        o["pw"] = pwin_of(o); o["weighted"] = round((o.get("est_value") or 0) * o["pw"] / 100, 2)
        o["fyq"] = f"FY{fy_of(due)} Q{quarter_of(due)}" if due else "No date"
        out.append(o)
    by = {}
    for o in out:
        b = by.setdefault(o["fyq"], {"n": 0, "value": 0.0, "weighted": 0.0}); b["n"] += 1; b["value"] += o.get("est_value") or 0; b["weighted"] += o["weighted"]
    return out, dict(sorted(by.items(), key=lambda kv: (kv[0] == "No date", kv[0])))


# ---------------- pages ----------------
def _tabs(active): return [(h, l, h == active) for h, l in TABS]
def _page(request, u, title, active, sections, msg="", cards=None, subtitle=""):
    return render(request, "ent_page.html", u, title=title, tabs=_tabs(active) if active else [], sections=sections, msg=msg, cards=cards or [], subtitle=subtitle, beta=True)
def _money(v): return "$" + f"{(v or 0):,.0f}"
def _opp_or_404(oid):
    o = q("SELECT * FROM bd_opps WHERE id=?", (oid,), one=True)
    if not o: raise HTTPException(404, "Opportunity not found")
    return o


@router.get("/proposals/capture", response_class=HTMLResponse)
def capture_home(request: Request, naics: str = "", agency: str = "", set_aside: str = "", due_before: str = "", gate: str = "", msg: str = "", u=Depends(user)):
    _gate(u)
    ops, by = pipeline({"naics": naics.strip(), "agency": agency.strip(), "set_aside": set_aside.strip(), "due_before": due_before.strip(), "gate": gate.strip()})
    cards = [{"label": "Open opportunities", "value": len(ops)}, {"label": "Weighted pipeline", "value": _money(sum(o["weighted"] for o in ops)), "tone": "green"},
             {"label": "New SAM.gov items", "value": q("SELECT COUNT(*) n FROM bd_feed_items WHERE status='new'", one=True)["n"]},
             {"label": "SAM.gov requests left today", "value": f"{budget_left()} of {daily_limit()}"}]
    filt = {"action": "/proposals/capture/filter", "button": "Filter", "secondary": True, "fields": [
        {"name": "naics", "label": "NAICS", "value": naics, "size": 8}, {"name": "agency", "label": "Agency", "value": agency, "size": 16},
        {"name": "set_aside", "label": "Set-aside", "value": set_aside, "size": 8}, {"name": "due_before", "label": "Due by", "type": "date", "value": due_before},
        {"name": "gate", "label": "Last gate", "type": "select", "options": [""] + [g["code"] for g in gate_defs()], "value": gate}]}
    rows = [[{"href": f"/proposals/{o['id']}/capture", "text": o["number"]}, o["name"], o.get("agency_path") or o.get("customer_name") or "", o.get("naics") or "",
             o.get("set_aside_code") or "", (o.get("response_due") or o.get("due_ts") or "")[:10], o["gate"] or "-", f"{o['pw']}%", _money(o.get("est_value")), _money(o["weighted"]), o["fyq"]] for o in ops]
    return _page(request, u, "Opportunities", "/proposals/capture", [
        {"h": "Weighted pipeline by fiscal quarter", "note": "Weighted value = estimated value x Pwin (override, else the factor model, else the stage default).",
         "table": {"cols": ["Quarter", "Opportunities", "Estimated value", "Weighted"], "rows": [[k, v["n"], _money(v["value"]), _money(v["weighted"])] for k, v in by.items()]}},
        {"h": "Opportunities", "forms": [filt], "table": {"cols": ["#", "Name", "Agency", "NAICS", "Set-aside", "Response due", "Last gate", "Pwin", "Value", "Weighted", "Quarter"], "rows": rows,
         "empty": {"title": "No opportunities yet.", "why": "Add one by hand, import a forecast, or turn on the opportunity feed.", "actions": [("/proposals/forecasts/import", "Import forecasts"), ("/proposals/feed", "Open feed settings")]} if not any((naics, agency, set_aside, due_before, gate)) else {"title": "No results for these filters.", "kind": "filtered", "actions": [("/proposals/capture", "Clear filters")]}}}], msg, cards,
        "Capture v2: gated decisions, Pwin model and the SAM.gov feed. The classic board stays at /proposals.")


@router.post("/proposals/capture/filter")
def capture_filter(u=Depends(user), naics: str = Form(""), agency: str = Form(""), set_aside: str = Form(""), due_before: str = Form(""), gate: str = Form("")):
    _gate(u)
    qs = urllib.parse.urlencode({k: v for k, v in (("naics", naics), ("agency", agency), ("set_aside", set_aside), ("due_before", due_before), ("gate", gate)) if v})
    return RedirectResponse("/proposals/capture" + ("?" + qs if qs else ""), status_code=303)


@router.get("/proposals/feed", response_class=HTMLResponse)
def feed(request: Request, status: str = "new", msg: str = "", u=Depends(user)):
    _gate(u)
    st = status if status in ("new", "watched", "dismissed") else "new"
    names = {s["id"]: s["name"] for s in q("SELECT id, name FROM bd_saved_searches")}
    items = q("SELECT f.*, o.title, o.agency_path, o.naics, o.psc, o.set_aside_code, o.response_due, o.notice_type FROM bd_feed_items f LEFT JOIN sam_opportunities o "
              "ON o.notice_id=f.source_id WHERE f.status=? ORDER BY f.matched_search_id IS NULL, f.matched_search_id, COALESCE(o.response_due,'9999'), f.id LIMIT 500", (st,))
    rows = [[names.get(i["matched_search_id"], "Unmatched (import)"), i.get("title") or i["source_id"], i.get("agency_path") or "", i.get("naics") or "", i.get("psc") or "",
             i.get("set_aside_code") or "", (i.get("response_due") or "")[:10], i.get("notice_type") or "",
             {"text": f"opportunity #{i['opp_id']}", "href": f"/proposals/{i['opp_id']}/capture"} if i.get("opp_id") else i["id"]] for i in items]
    forms = []
    if st == "new" and items:
        forms.append({"action": "/proposals/feed/decide", "title": "Decide on an item", "button": "Apply", "fields": [
            {"name": "item_id", "label": "Item", "type": "select", "options": [str(i["id"]) for i in items], "value": str(items[0]["id"])},
            {"name": "action", "label": "Action", "type": "select", "options": ["watch", "dismiss"], "value": "watch"}]})
    imp = {"action": "/proposals/feed/import", "multipart": True, "title": "Offline import (SAM.gov JSON or CSV export)", "button": "Import", "secondary": True,
           "fields": [{"name": "file", "label": "File", "type": "file"}]}
    secs = [{"h": f"{st.title()} items", "note": "Watch creates an opportunity at Target / Watch with NAICS, PSC, set-aside, response date and agency mapped.",
             "table": {"cols": ["Saved search", "Title", "Agency", "NAICS", "PSC", "Set-aside", "Response due", "Type", "Item"], "rows": rows, "empty": "No items."}, "forms": forms},
            {"h": "Import", "forms": [imp]}]
    if R.is_admin(u): secs.append({"h": "Run the daily pull now", "note": f"Uses the same request budget ({budget_left()} of {daily_limit()} left today).",
                                    "forms": [{"action": "/proposals/feed/run", "button": "Run now", "secondary": True, "fields": []}]})
    return _page(request, u, "SAM.gov feed", "/proposals/feed", secs, msg,
                 [{"label": v.title(), "value": q("SELECT COUNT(*) n FROM bd_feed_items WHERE status=?", (v,), one=True)["n"]} for v in ("new", "watched", "dismissed")])


@router.post("/proposals/feed/decide")
def feed_decide(u=Depends(user), item_id: int = Form(...), action: str = Form(...)):
    _gate(u)
    if action == "watch":
        oid = watch(item_id, u["username"]); audit(u, f"SAM.gov feed item #{item_id} watched -> opportunity #{oid}")
        return go(f"/proposals/{oid}/capture", "Watching: opportunity created at Target / Watch")
    if action == "dismiss":
        ex("UPDATE bd_feed_items SET status='dismissed', decided_by=?, decided_ts=? WHERE id=? AND status='new'", (u["username"], now(), item_id)); audit(u, f"SAM.gov feed item #{item_id} dismissed")
        return go("/proposals/feed", "Dismissed")
    raise HTTPException(400, "watch or dismiss")


@router.post("/proposals/feed/import")
async def feed_import(u=Depends(user), file: UploadFile = File(...)):
    _gate(u)
    from ..security import read_upload_limited
    raw = await read_upload_limited(file, max_bytes=50 * 1024 * 1024, allow_ext={".json", ".csv"})
    try: notices, new, bad = import_export(raw, u["username"])
    except ValueError as e: return go("/proposals/feed", f"Import refused: {str(e)[:200]}")
    audit(u, f"SAM.gov export imported: {len(notices)} notices, {new} new feed items, {len(bad)} bad rows")
    return go("/proposals/feed", f"Imported {len(notices)} notices: {new} new feed items" + (f"; {len(bad)} rows skipped (no noticeId)" if bad else ""))


@router.post("/proposals/feed/run")
def feed_run(u=Depends(user)):
    _gate(u, admin_only=True)
    res = run_daily("manual", u["username"])
    c = lambda s: sum(1 for r in res if r["status"] == s)
    return go("/proposals/feed", f"Daily pull: {c('ok')} searches ok, {c('deferred')} deferred (budget spent), {c('error')} errors")


@router.get("/proposals/searches", response_class=HTMLResponse)
def searches(request: Request, msg: str = "", u=Depends(user)):
    _gate(u)
    rows = []
    for s in q("SELECT * FROM bd_saved_searches ORDER BY priority DESC, id"):
        p = search_params(s)
        rows.append([s["id"], s["name"], ", ".join(p["naics"]), ", ".join(p["psc"]), ", ".join(p["set_aside"]), p["agency"], p["keywords"], ", ".join(p["notice_types"]),
                     s["priority"], "on" if s["enabled"] else "off", (s.get("last_run") or "")[:16], s.get("last_count") if s.get("last_count") is not None else "", s.get("last_status") or ""])
    new = {"action": "/proposals/searches", "title": "Add or update (id blank = new)", "button": "Save", "fields": [
        {"name": "sid", "label": "Id", "size": 4}, {"name": "name", "label": "Name", "required": True}, {"name": "naics", "label": "NAICS", "size": 14},
        {"name": "psc", "label": "PSC", "size": 10}, {"name": "set_aside", "label": "Set-aside codes", "size": 10}, {"name": "agency", "label": "Agency contains", "size": 14},
        {"name": "keywords", "label": "Title keywords", "size": 14}, {"name": "notice_types", "label": "Notice types (p,o,k,r,s)", "size": 8},
        {"name": "priority", "label": "Priority (high first)", "type": "number", "value": 5, "size": 3}, {"name": "enabled", "label": "Enabled", "type": "checkbox", "value": True}]}
    runs = [[r["id"], r["ts"], r["trigger"], r.get("search_id") or "", r["status"], r.get("http_status") or "", r.get("items") or 0, r.get("new_items") or 0, (r.get("sha256") or "")[:12], r.get("error") or ""]
            for r in q("SELECT * FROM bd_feed_runs ORDER BY id DESC LIMIT 30")]
    secs = [{"h": "Saved searches", "note": "Each enabled search is ONE SAM.gov request in the daily batch. One API call carries one NAICS / PSC / set-aside value; with more, MMIT filters the response.",
             "table": {"cols": ["Id", "Name", "NAICS", "PSC", "Set-aside", "Agency", "Keywords", "Types", "Priority", "On", "Last run", "Last matched", "Last status"], "rows": rows}, "forms": [new]},
            {"h": "Recent pulls", "table": {"cols": ["Run", "Time", "Trigger", "Search", "Status", "HTTP", "Notices", "New items", "Artifact SHA-256", "Error"], "rows": runs}}]
    if R.is_admin(u):
        secs.append({"h": "Feed settings (global administrator)", "note": f"Key: {'found' if api_key() else 'not found'} (never shown). The budget can be lowered but never set above {HARD_DAILY_CAP} a day.",
                     "forms": [{"action": "/proposals/searches/settings", "button": "Save settings", "fields": [
                         {"name": "enabled", "label": "Daily pull on", "type": "checkbox", "value": setting("samgov_enabled", "off") == "on"},
                         {"name": "hour", "label": "Hour (local)", "type": "number", "value": setting("samgov_hour", "5"), "size": 3},
                         {"name": "limit", "label": "Daily request budget", "type": "number", "value": daily_limit(), "size": 3},
                         {"name": "key_file", "label": "Key file path", "value": key_file(), "size": 40},
                         {"name": "base_url", "label": "API URL", "value": setting("samgov_base_url", SAM_URL), "size": 40}]}]})
    return _page(request, u, "Saved searches", "/proposals/searches", secs, msg, [{"label": "SAM.gov requests left today", "value": f"{budget_left()} of {daily_limit()}"},
                                                                                  {"label": "Daily pull", "value": setting("samgov_enabled", "off")}])


@router.post("/proposals/searches")
def search_save(u=Depends(user), sid: str = Form(""), name: str = Form(...), naics: str = Form(""), psc: str = Form(""), set_aside: str = Form(""), agency: str = Form(""),
                keywords: str = Form(""), notice_types: str = Form(""), priority: str = Form("5"), enabled: str = Form("")):
    _gate(u)
    if not name.strip(): return go("/proposals/searches", "A name is required")
    p = json.dumps({"naics": _norm_list(naics), "psc": _norm_list(psc), "set_aside": _norm_list(set_aside), "agency": agency.strip()[:120], "keywords": keywords.strip()[:200],
                    "notice_types": _norm_list(notice_types)})
    try: pr = max(0, min(99, int(priority or 5)))
    except ValueError: pr = 5
    if sid.strip().isdigit():
        ex("UPDATE bd_saved_searches SET name=?, params=?, priority=?, enabled=? WHERE id=?", (name.strip()[:120], p, pr, 1 if enabled else 0, int(sid))); audit(u, f"saved search #{sid} updated")
    else:
        sid = ex("INSERT INTO bd_saved_searches(name, params, owner, enabled, priority, created) VALUES(?,?,?,?,?,?)", (name.strip()[:120], p, u["username"], 1 if enabled else 0, pr, now()))
        audit(u, f"saved search #{sid} created")
    return go("/proposals/searches", "Saved search stored")


@router.post("/proposals/searches/settings")
def search_settings(u=Depends(user), enabled: str = Form(""), hour: str = Form("5"), limit: str = Form("10"), key_file: str = Form(""), base_url: str = Form("")):
    _gate(u, admin_only=True)
    try: h = max(0, min(23, int(hour))); lim = max(0, min(HARD_DAILY_CAP, int(limit)))
    except ValueError: return go("/proposals/searches", "Hour and budget must be numbers")
    if base_url.strip() and not re.match(r"^https?://\S+$", base_url.strip()): return go("/proposals/searches", "API URL must be http(s)")
    setset("samgov_enabled", "on" if enabled else "off"); setset("samgov_hour", str(h)); setset("samgov_daily_limit", str(lim))
    if key_file.strip(): setset("samgov_key_file", key_file.strip()[:300])
    if base_url.strip(): setset("samgov_base_url", base_url.strip()[:300])
    audit(u, f"SAM.gov feed settings: enabled={'on' if enabled else 'off'} hour={h} budget={lim}")
    return go("/proposals/searches", "Feed settings saved")


@router.get("/proposals/vehicles", response_class=HTMLResponse)
def vehicles(request: Request, msg: str = "", u=Depends(user)):
    _gate(u)
    rows = [[v["id"], v["name"], v.get("kind") or "", v.get("role") or "", v.get("contract_no") or "", _money(v.get("ceiling")), v.get("ordering_end") or "",
             ", ".join(json.loads(v.get("scope_naics") or "[]")), q("SELECT COUNT(*) n FROM bd_opps WHERE vehicle_id=?", (v["id"],), one=True)["n"]]
            for v in q("SELECT * FROM bd_vehicles ORDER BY lower(name)")]
    return _page(request, u, "Contract vehicles", "/proposals/vehicles", [{"h": "Vehicle register", "note": "Tag an opportunity as a task order under a vehicle on its capture page.",
        "table": {"cols": ["Id", "Name", "Kind", "Our role", "Contract no.", "Ceiling", "Ordering ends", "Scope NAICS", "Opportunities"], "rows": rows},
        "forms": [{"action": "/proposals/vehicles", "title": "Add a vehicle", "button": "Add", "fields": [
            {"name": "name", "label": "Name", "required": True}, {"name": "kind", "label": "Kind", "type": "select", "options": VEHICLE_KINDS, "value": "IDIQ"},
            {"name": "role", "label": "Our role", "type": "select", "options": VEHICLE_ROLES, "value": "prime"}, {"name": "contract_no", "label": "Contract no.", "size": 14},
            {"name": "ceiling", "label": "Ceiling", "size": 10}, {"name": "ordering_end", "label": "Ordering ends", "type": "date"},
            {"name": "scope_naics", "label": "Scope NAICS", "size": 14}, {"name": "notes", "label": "Notes", "size": 20}]}]}], msg)


@router.post("/proposals/vehicles")
def vehicle_add(u=Depends(user), name: str = Form(...), kind: str = Form("IDIQ"), role: str = Form("none"), contract_no: str = Form(""), ceiling: str = Form(""),
                ordering_end: str = Form(""), scope_naics: str = Form(""), notes: str = Form("")):
    _gate(u)
    if not name.strip(): return go("/proposals/vehicles", "A name is required")
    try: oe = _date(ordering_end)
    except ValueError: return go("/proposals/vehicles", "Dates must be YYYY-MM-DD")
    vid = ex("INSERT INTO bd_vehicles(name, kind, role, contract_no, ceiling, ordering_end, scope_naics, notes, created, created_by) VALUES(?,?,?,?,?,?,?,?,?,?)",
             (name.strip()[:200], kind if kind in VEHICLE_KINDS else "IDIQ", role if role in VEHICLE_ROLES else "none", contract_no[:80], _num(ceiling), oe,
              json.dumps(_norm_list(scope_naics)), notes[:1000], now(), u["username"]))
    audit(u, f"contract vehicle #{vid} {name.strip()[:60]} added"); return go("/proposals/vehicles", "Vehicle added")


@router.get("/proposals/forecasts/import", response_class=HTMLResponse)
def forecast_form(request: Request, msg: str = "", u=Depends(user)):
    _gate(u)
    fields = [{"name": "file", "label": "CSV or XLSX", "type": "file"}] + [{"name": f"map_{k}", "label": f"{lbl} column", "size": 14} for k, lbl in FC_FIELDS]
    return _page(request, u, "Forecast import", "/proposals/forecasts/import", [{"h": "Import an agency forecast", "note":
        "Export the forecast from the agency site as CSV or XLSX (no scraping). Leave a column box empty to let MMIT guess it from the header. Each good row becomes an opportunity at Target / Watch; bad rows are listed.",
        "forms": [{"action": "/proposals/forecasts/import", "multipart": True, "button": "Import", "fields": fields}]}], msg)


@router.post("/proposals/forecasts/import")
async def forecast_import(request: Request, u=Depends(user)):
    _gate(u)
    from ..security import read_upload_limited
    form = await request.form(); f = form.get("file")
    if not f or not getattr(f, "filename", ""): return go("/proposals/forecasts/import", "Choose a file")
    raw = await read_upload_limited(f, max_bytes=20 * 1024 * 1024, allow_ext={".csv", ".xlsx"})
    made, bad = import_forecasts(raw, f.filename, {k: str(form.get(f"map_{k}") or "").strip() for k, _ in FC_FIELDS}, u["username"])
    audit(u, f"forecast import {f.filename}: {len(made)} opportunities, {len(bad)} bad rows")
    return go("/proposals/capture", f"Forecast import: {len(made)} opportunities at Target / Watch" + ("; bad rows: " + "; ".join(f"row {n}: {w}" for n, w in bad[:10]) if bad else ""))


@router.get("/proposals/{oid:int}/capture", response_class=HTMLResponse)
def opp_capture(request: Request, oid: int, msg: str = "", u=Depends(user)):
    _gate(u); o = _opp_or_404(oid)
    plan = q("SELECT * FROM bd_capture_plan WHERE opp_id=?", (oid,), one=True) or {}
    try: model = json.loads(o.get("pwin_model") or "{}")
    except ValueError: model = {}
    gs = gate_status(oid); defs = gate_defs(); facs = q("SELECT * FROM bd_pwin_factors WHERE active=1 ORDER BY name")
    veh = (q("SELECT name FROM bd_vehicles WHERE id=?", (o.get("vehicle_id"),), one=True) or {}).get("name", "") if o.get("vehicle_id") else ""
    overview = [["Number", o["number"]], ["Source", f"{o.get('source') or 'manual'} {o.get('source_id') or ''}".strip()], ["Agency", o.get("agency_path") or o.get("customer_name") or ""],
                ["NAICS / PSC", f"{o.get('naics') or '-'} / {o.get('psc') or '-'}"], ["Set-aside", o.get("set_aside_code") or ""], ["Response due", o.get("response_due") or o.get("due_ts") or ""],
                ["Contract type", o.get("contract_type") or ""], ["Vehicle", veh], ["Incumbent", f"{o.get('incumbent_name') or ''} {o.get('incumbent_uei') or ''}".strip()],
                ["Value range", f"{_money(o.get('est_value_low'))} - {_money(o.get('est_value_high'))}"], ["Capture manager", o.get("capture_mgr") or o.get("owner") or ""],
                ["Pwin", f"{pwin_of(o)}% (model {o.get('pwin_calc') if o.get('pwin_calc') is not None else '-'}, override {o.get('p_win') if o.get('p_win') is not None else '-'})"]]
    J = lambda k: "\n".join(json.loads(plan.get(k) or "[]"))
    secs = [{"h": "Overview", "table": {"cols": ["Field", "Value"], "rows": overview}, "forms": [{"action": f"/proposals/{oid}/capture/fields", "title": "Capture fields", "button": "Save", "fields": [
        {"name": "contract_type", "label": "Contract type", "type": "select", "options": CONTRACT_TYPES, "value": o.get("contract_type") or ""},
        {"name": "vehicle_id", "label": "Vehicle", "type": "select", "options": [""] + [str(v["id"]) for v in q("SELECT id FROM bd_vehicles ORDER BY id")], "value": str(o.get("vehicle_id") or "")},
        {"name": "capture_mgr", "label": "Capture manager", "value": o.get("capture_mgr") or o.get("owner") or "", "size": 12},
        {"name": "est_value_low", "label": "Value low", "value": o.get("est_value_low") or "", "size": 10}, {"name": "est_value_high", "label": "Value high", "value": o.get("est_value_high") or "", "size": 10},
        {"name": "incumbent_name", "label": "Incumbent", "value": o.get("incumbent_name") or "", "size": 14}, {"name": "incumbent_uei", "label": "Incumbent UEI", "value": o.get("incumbent_uei") or "", "size": 12}]}]},
        {"h": "Gates", "note": "Each gate decision is e-signed (password re-entry) into the approvals ledger. Executive signs G2 and G4; the capture manager can't sign their own G2.",
         "table": {"cols": ["Gate", "Name", "Signer", "Last decision", "Signed by", "When"], "rows": [[d["code"], d["name"], R.label(d["signer_role"]), (gs.get(d["code"]) or {}).get("decision", "-"),
                                                                                               (gs.get(d["code"]) or {}).get("signer", ""), (gs.get(d["code"]) or {}).get("ts", "")] for d in defs]},
         "forms": [{"action": f"/proposals/{oid}/gates", "title": "Sign a gate", "button": "E-sign", "fields": [
             {"name": "gate", "label": "Gate", "type": "select", "options": [d["code"] for d in defs], "value": defs[0]["code"] if defs else ""},
             {"name": "decision", "label": "Decision", "type": "select", "options": GATE_DECISIONS, "value": "Go"}, {"name": "comment", "label": "Comment", "size": 24},
             {"name": "password", "label": "Your password", "type": "password", "required": True}]}]},
        {"h": "Pwin model", "note": "Score each factor 0-100. Pwin = weighted average. An override needs a reason and is audited.",
         "table": {"cols": ["Factor", "Weight", "Score"], "rows": [[f["name"], f["weight"], model.get(f["name"], "")] for f in facs]},
         "forms": [{"action": f"/proposals/{oid}/pwin", "title": "Scores", "button": "Save scores", "fields": [{"name": f"f_{f['name']}", "label": f["name"], "type": "number", "value": model.get(f["name"], ""), "size": 4} for f in facs]},
                   {"action": f"/proposals/{oid}/pwin/override", "title": "Override", "button": "Override", "secondary": True, "fields": [
                       {"name": "p_win", "label": "Pwin % (blank clears)", "type": "number", "size": 4}, {"name": "reason", "label": "Reason", "size": 30}]}]},
        {"h": "Capture plan", "forms": [{"action": f"/proposals/{oid}/plan", "button": "Save plan", "fields": [
            {"name": k, "label": lbl, "type": "textarea", "rows": 2, "value": plan.get(k) or ""} for k, lbl in (("customer_priorities", "Customer priorities"), ("win_themes", "Win themes"),
                                                                                                       ("discriminators", "Discriminators"), ("risks", "Risks"))] + [
            {"name": "competitors", "label": "Competitors (one per line)", "type": "textarea", "rows": 2, "value": J("competitors")},
            {"name": "teaming", "label": "Teaming partners (one per line)", "type": "textarea", "rows": 2, "value": J("teaming")},
            {"name": "ptw_low", "label": "Price-to-win low", "value": plan.get("ptw_low") or "", "size": 10}, {"name": "ptw_high", "label": "Price-to-win high", "value": plan.get("ptw_high") or "", "size": 10},
            {"name": "actions", "label": "Actions (one per line)", "type": "textarea", "rows": 2, "value": J("actions")}]}]},
        {"h": "Activity", "table": {"cols": ["When", "Who", "Kind", "Note"], "rows": [[a["ts"], a["who"], a["kind"], a["note"]] for a in q("SELECT * FROM bd_activity WHERE opp_id=? ORDER BY id DESC LIMIT 50", (oid,))]}}]
    try:
        from . import intel as _intel
        _inc = _intel.incumbent_panel_for_opp(o)
        if _inc:
            secs.insert(1, _inc)
    except Exception:
        pass
    return render(request, "ent_page.html", u, title=f"{o['number']} {o['name']}", tabs=[("/proposals/capture", "Opportunities", False), (f"/proposals/{oid}", "Classic view", False),
                  (f"/proposals/{oid}/capture", "Capture", True)], sections=secs, msg=msg, cards=[], subtitle="Requirements and Pricing tabs arrive with those modules.", beta=True)


@router.post("/proposals/{oid:int}/capture/fields")
def opp_fields(oid: int, u=Depends(user), contract_type: str = Form(""), vehicle_id: str = Form(""), capture_mgr: str = Form(""), est_value_low: str = Form(""),
               est_value_high: str = Form(""), incumbent_name: str = Form(""), incumbent_uei: str = Form("")):
    _gate(u); _opp_or_404(oid)
    vid = int(vehicle_id) if vehicle_id.strip().isdigit() and q("SELECT 1 FROM bd_vehicles WHERE id=?", (int(vehicle_id),), one=True) else None
    ex("UPDATE bd_opps SET contract_type=?, vehicle_id=?, capture_mgr=?, est_value_low=?, est_value_high=?, incumbent_name=?, incumbent_uei=? WHERE id=?",
       (contract_type if contract_type in CONTRACT_TYPES else "", vid, capture_mgr.strip()[:80] or None, _num(est_value_low), _num(est_value_high), incumbent_name[:200] or None, incumbent_uei[:20] or None, oid))
    act(oid, u["username"], "edit", "capture fields updated"); audit(u, f"opportunity #{oid} capture fields updated")
    return go(f"/proposals/{oid}/capture", "Saved")


@router.post("/proposals/{oid:int}/gates")
def opp_gate(oid: int, u=Depends(user), gate: str = Form(...), decision: str = Form(...), comment: str = Form(""), password: str = Form("")):
    _gate(u); _opp_or_404(oid)
    gid, err = sign_gate(u, oid, gate, decision, password, comment)
    return go(f"/proposals/{oid}/capture", err or f"Gate {gate} {decision} e-signed")


@router.post("/proposals/{oid:int}/pwin")
async def opp_pwin(request: Request, oid: int, u=Depends(user)):
    _gate(u); _opp_or_404(oid)
    form = await request.form(); model = {}
    for f in q("SELECT name FROM bd_pwin_factors WHERE active=1"):
        v = str(form.get(f"f_{f['name']}") or "").strip()
        if v:
            try: model[f["name"]] = max(0, min(100, int(float(v))))
            except ValueError: return go(f"/proposals/{oid}/capture", "Scores must be numbers 0-100")
    calc = pwin_calc(model)
    ex("UPDATE bd_opps SET pwin_model=?, pwin_calc=? WHERE id=?", (json.dumps(model, sort_keys=True), calc, oid))
    act(oid, u["username"], "pwin", f"Pwin model scored: {calc}%"); audit(u, f"opportunity #{oid} Pwin model {calc}%")
    return go(f"/proposals/{oid}/capture", f"Pwin model: {calc}%")


@router.post("/proposals/{oid:int}/pwin/override")
def opp_pwin_override(oid: int, u=Depends(user), p_win: str = Form(""), reason: str = Form("")):
    _gate(u); _opp_or_404(oid)
    err = override_pwin(u, oid, p_win, reason)
    return go(f"/proposals/{oid}/capture", err or "Pwin override saved")


@router.post("/proposals/{oid:int}/plan")
def opp_plan(oid: int, u=Depends(user), customer_priorities: str = Form(""), win_themes: str = Form(""), discriminators: str = Form(""), risks: str = Form(""),
             competitors: str = Form(""), teaming: str = Form(""), ptw_low: str = Form(""), ptw_high: str = Form(""), actions: str = Form("")):
    _gate(u); _opp_or_404(oid)
    L = lambda s: json.dumps([x.strip()[:200] for x in s.splitlines() if x.strip()][:50])
    ex("""INSERT INTO bd_capture_plan(opp_id, customer_priorities, win_themes, discriminators, competitors, teaming, ptw_low, ptw_high, risks, actions, updated_by, ts)
          VALUES(?,?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(opp_id) DO UPDATE SET customer_priorities=excluded.customer_priorities, win_themes=excluded.win_themes,
          discriminators=excluded.discriminators, competitors=excluded.competitors, teaming=excluded.teaming, ptw_low=excluded.ptw_low, ptw_high=excluded.ptw_high,
          risks=excluded.risks, actions=excluded.actions, updated_by=excluded.updated_by, ts=excluded.ts""",
       (oid, customer_priorities[:4000], win_themes[:4000], discriminators[:4000], L(competitors), L(teaming), _num(ptw_low), _num(ptw_high), risks[:4000], L(actions), u["username"], now()))
    act(oid, u["username"], "plan", "capture plan updated"); audit(u, f"opportunity #{oid} capture plan updated")
    return go(f"/proposals/{oid}/capture", "Capture plan saved")


# ── Pillar 171: BD Capture Gate E-Signature & SAM Feed Hygiene ───────────────
def audit_bd_capture_gate_feed() -> dict:
    from ..db import q as _q
    from datetime import datetime, timezone

    today = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    findings = []

    try:
        gates = _q("SELECT id, opp_id, gate, decision, signer, esign_id FROM bd_gates")
    except Exception:
        gates = []
    try:
        runs = _q("SELECT id, status, sha256, ts FROM bd_feed_runs ORDER BY id DESC LIMIT 50")
    except Exception:
        runs = []
    try:
        vehicles = _q("SELECT id, name, contract_no, ordering_end FROM bd_vehicles")
    except Exception:
        vehicles = []

    unsigned_gates = [
        g for g in gates
        if str(g.get("decision") or "").strip().lower() in ("go", "approved", "approve", "bid")
        and (not g.get("esign_id") or not str(g.get("signer") or "").strip())
    ]
    failed_runs = [r for r in runs if str(r.get("status") or "").strip().lower() in ("failed", "error")]
    unhashed_runs = [r for r in runs if not str(r.get("sha256") or "").strip()]
    expired_vehicles = [
        v for v in vehicles
        if str(v.get("ordering_end") or "").strip() and str(v.get("ordering_end"))[:10] < today
    ]

    if unsigned_gates:
        findings.append({
            "id": "BDC-001", "severity": "critical",
            "title": f"{len(unsigned_gates)} Go/Bid capture gate decisions lack cryptographic e-signature or signer",
            "detail": f"Gate IDs: {', '.join(str(g.get('id')) for g in unsigned_gates[:5])}",
            "recommendation": "Require e-signature (esign_id) and executive signer attribution on all Bid/No-Bid gates.",
        })
    if expired_vehicles:
        findings.append({
            "id": "BDC-002", "severity": "high",
            "title": f"{len(expired_vehicles)} GWAC/IDIQ contract vehicles are past their ordering_end date",
            "detail": f"Vehicles: {', '.join(str(v.get('name') or v.get('id')) for v in expired_vehicles[:5])}",
            "recommendation": "Retire or extend expired contract vehicles before routing task-order pursuits.",
        })
    if failed_runs:
        findings.append({
            "id": "BDC-003", "severity": "high",
            "title": f"{len(failed_runs)} recent SAM.gov/BD opportunity feed runs failed",
            "detail": f"Run IDs: {', '.join(str(r.get('id')) for r in failed_runs[:5])}",
            "recommendation": "Inspect feed error logs and restore scheduled opportunity ingestion.",
        })
    if unhashed_runs:
        findings.append({
            "id": "BDC-004", "severity": "medium",
            "title": f"{len(unhashed_runs)} BD feed runs lack SHA-256 ingestion digests",
            "detail": f"Run IDs: {', '.join(str(r.get('id')) for r in unhashed_runs[:5])}",
            "recommendation": "Hash every raw solicitation feed payload for auditability.",
        })

    pen = sum({"critical": 25, "high": 15, "medium": 8, "low": 4}.get(f["severity"], 0) for f in findings)
    score = max(0, 100 - pen)
    grade = "A" if score >= 90 else "B" if score >= 80 else "C" if score >= 70 else "D" if score >= 60 else "F"
    return {
        "pillar": "bd_capture_gate_feed",
        "title": "BD Capture Gate E-Signature & SAM Feed Hygiene",
        "framework": "Shipley Gate Governance / FAR Part 15 / SOX ITGC",
        "score": score, "grade": grade,
        "summary": {
            "gates_total": len(gates),
            "unsigned_go_gates": len(unsigned_gates),
            "expired_vehicles": len(expired_vehicles),
            "failed_feed_runs": len(failed_runs),
            "unhashed_feed_runs": len(unhashed_runs),
        },
        "findings": findings,
        "finding_count": len(findings),
    }


def _render_bd_capture_gate_feed_md(res: dict) -> str:
    lines = [
        f"# {res['title']}",
        f"- **Score:** {res['score']}/100 (Grade {res['grade']})",
        f"- **Framework:** {res['framework']}",
        "", "## Summary",
    ]
    for k, v in res.get("summary", {}).items():
        lines.append(f"- **{k}:** {v}")
    lines.append("")
    lines.append("## Findings")
    if not res["findings"]:
        lines.append("- None. Capture gates, vehicles, and SAM feed runs are clean.")
    for f in res["findings"]:
        lines.append(f"- **[{f['severity'].upper()}] {f['id']}** — {f['title']}: {f['detail']} *(Action: {f['recommendation']})*")
    return "\n".join(lines) + "\n"


@router.get("/api/v1/compliance/bd-capture-gate-feed-audit")
def api_bd_capture_gate_feed_audit(request: Request, format: str = "json"):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    res = audit_bd_capture_gate_feed()
    if format.lower() in ("md", "markdown"):
        return PlainTextResponse(_render_bd_capture_gate_feed_md(res), media_type="text/markdown")
    return JSONResponse(res)
