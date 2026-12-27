"""B-74 Phase 1: one status rule, one finding-to-control map, one owner per finding, and one plain-English control card.

Every compliance view (device checks, the device checklist, the evidence pages, and the future auditor cover sheet) reads
its status from control_status() and its wording from control_card(). No page computes its own status.

Status precedence (Admin ruling, B-74 spec):
  1. Exception  - an approved exception with an expiry date that has not passed
  2. Needs review - an approved exception with no expiry date ("Exception needs a review date"): it is not active, but it
     does not turn the control into a failure either, so the ISSO can add a review date
  3. Fail       - any failing result
  4. Needs review - stale evidence, or no result at all
  5. Pass
  6. N/A        - only when every result is not applicable

Exception sources (read only, no new permissions, no data migration):
  - a finding the ISSO accepted as a risk (isso_status 'Risk Accepted'), mapped to the control through finding_controls;
    its review date (milestone) is the expiry date
  - an approved profile deviation on the device whose setting key is "control:<control id>"
An approved exception with no expiry date (missing, empty or blank) never counts as active, but it is not ignored either:
the control reads Needs review with the note "Exception needs a review date" (Admin ruling, B-74). New exceptions must
have an expiry date; the forms default it to one year (365 days) from today.
"""
from __future__ import annotations
import json
import datetime as dt, json, re
from ..db import q, ex, conn, now

# ---------------- status rule ----------------
STATES = ("exception", "fail", "review", "pass", "na")          # precedence order, highest first
LABEL = {"exception": "Exception", "fail": "Fail", "review": "Needs review", "pass": "Pass", "na": "N/A"}
PILL = {"exception": "blue", "fail": "red", "review": "yellow", "pass": "green", "na": "grey"}

_RAW = {
    # device checklist (CKL)
    "open": "fail", "notafinding": "pass", "not_applicable": "na", "not_reviewed": "review",
    # legacy device checks
    "fail": "fail", "pass": "pass", "n/a": "na", "na": "na", "not reviewed": "review",
    # evidence verdicts (B-64): error is never scored as pass
    "review": "review", "attest": "review", "error": "review",
    # already normalised
    "exception": "exception",
}

def normalize(raw) -> str:
    """Map any source status (checklist, device checks, evidence verdict) to one of STATES. Unknown or blank reads Needs review."""
    if raw is None: return "review"
    k = str(raw).strip().lower()
    return _RAW.get(k) or _RAW.get(k.replace("_", " ")) or _RAW.get(k.replace(" ", "_")) or "review"

def _date(v):
    if not v: return None
    if isinstance(v, dt.datetime): return v.date()
    if isinstance(v, dt.date): return v
    try: return dt.date.fromisoformat(str(v).strip()[:10])
    except ValueError: return None

UNDATED_NOTE = "Exception needs a review date"

def is_active_exception(e, today=None) -> bool:
    """Approved and not yet expired. The expiry day itself still counts. No expiry date means not active."""
    if not e or not e.get("approved"): return False
    exp = _date(e.get("expires"))
    return bool(exp) and exp >= (today or dt.date.today())

def is_undated_exception(e) -> bool:
    """Approved but with no expiry date at all (None, empty or whitespace). Not active; the control reads Needs review.
    An unreadable date (for example 'not a date') is not 'undated' and is simply ignored."""
    if not e or not e.get("approved"): return False
    v = e.get("expires")
    return v is None or str(v).strip() == ""

def status_note(exceptions=(), today=None) -> str:
    """Extra words for the status: 'Exception needs a review date' when an approved undated exception decides it, else ''."""
    excs = list(exceptions or ())
    if any(is_active_exception(e, today) for e in excs): return ""
    return UNDATED_NOTE if any(is_undated_exception(e) for e in excs) else ""

def control_status(results, exceptions=(), stale=False, today=None) -> str:
    """The one status rule. results: raw statuses from any source for one control (on one device or many)."""
    excs = list(exceptions or ())
    if any(is_active_exception(e, today) for e in excs): return "exception"
    if any(is_undated_exception(e) for e in excs): return "review"
    st = [normalize(r) for r in (results or [])]
    if "fail" in st: return "fail"
    if stale or not st or "review" in st: return "review"
    if "pass" in st: return "pass"
    return "na"

def label(state) -> str: return LABEL.get(state, LABEL["review"])

ROLLUP = ("fail", "review", "exception", "pass", "na")   # across devices: any failing device fails the control
def rollup_state(states) -> str:
    """One control across many devices, each already decided by control_status(): Fail if any device fails, then Needs review,
    then Exception (every remaining device is covered), then Pass, then N/A. Empty reads Needs review. Used by the Controls report
    and the auditor cover sheet so no page invents its own roll-up."""
    st = {s if s in STATES else "review" for s in (states or ())}
    for s in ROLLUP:
        if s in st: return s
    return "review"

def counts(states) -> dict:
    c = {s: 0 for s in STATES}
    for s in states: c[s if s in c else "review"] += 1
    return c

# ---------------- schema: owner column + finding-to-control map ----------------
OWNER_COLS = {"owner": "TEXT", "owner_by": "TEXT", "owner_ts": "TEXT"}
SCHEMA = """
CREATE TABLE IF NOT EXISTS finding_controls(finding_id INTEGER NOT NULL, standard TEXT NOT NULL, control_id TEXT NOT NULL, source TEXT DEFAULT 'auto',
  who TEXT, ts TEXT, PRIMARY KEY(finding_id, standard, control_id));
CREATE INDEX IF NOT EXISTS ix_fc_ctrl ON finding_controls(standard, control_id);
"""

def migrate():
    with conn() as c:
        c.executescript(SCHEMA)
        cols = [r[1] for r in c.execute("PRAGMA table_info(findings)")]
        for k, t in OWNER_COLS.items():
            if cols and k not in cols: c.execute(f"ALTER TABLE findings ADD COLUMN {k} {t}")
        if cols: c.execute("CREATE INDEX IF NOT EXISTS ix_find_owner ON findings(owner)")

# ---------------- mapping ----------------
_VID = re.compile(r"\bV-\d{4,7}\b")
_SV = re.compile(r"\bSV-\d{4,7}r\d+_rule\b")
_CVE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.I)

def auto_controls(f) -> list[tuple[str, str]]:
    """Controls a finding maps to without anyone typing them: STIG IDs, SCAP rules, CVEs (also NIST SI-2 flaw remediation)."""
    out = []
    src = (f.get("source") or "").lower(); ref = (f.get("ref") or "").strip(); kind = (f.get("kind") or "vuln").lower()
    text = " ".join(str(f.get(k) or "") for k in ("ref", "title"))
    for v in _VID.findall(text): out.append(("STIG", v))
    for v in _SV.findall(text): out.append(("STIG rule", v))
    if src == "oscap" and ref and not _VID.search(ref): out.append(("SCAP", ref))
    cves = sorted({c.upper() for c in _CVE.findall(" ".join(str(f.get(k) or "") for k in ("cve", "ref", "title")))})
    for c in cves: out.append(("CVE", c))
    if cves or kind == "vuln": out.append(("NIST 800-53", "SI-2"))
    if not out and ref: out.append((f.get("source") or "Scanner", ref))
    seen, res = set(), []
    for t in out:
        if t not in seen: seen.add(t); res.append(t)
    return res

def map_finding(fid, standard, control_id, source="manual", who=None) -> bool:
    standard, control_id = (standard or "").strip(), (control_id or "").strip()
    if not standard or not control_id: raise ValueError("standard and control are required")
    before = q("SELECT 1 FROM finding_controls WHERE finding_id=? AND standard=? AND control_id=?", (fid, standard, control_id), one=True)
    ex("INSERT OR IGNORE INTO finding_controls(finding_id,standard,control_id,source,who,ts) VALUES(?,?,?,?,?,?)", (fid, standard, control_id, source, who, now()))
    return not before

def sync_auto(fids=None) -> int:
    """Fill finding_controls for findings that have no automatic rows yet (safe to run again)."""
    if fids is not None and not fids: return 0
    n = 0
    rows_f = (
        q("SELECT id, source, ref, title, cve, kind FROM findings")
        if fids is None else
        q("SELECT id, source, ref, title, cve, kind FROM findings WHERE id IN (SELECT CAST(value AS INTEGER) FROM json_each(?))", (json.dumps([int(x) for x in fids]),))
    )
    for f in rows_f:
        for s, c in auto_controls(f):
            n += map_finding(f["id"], s, c, source="auto")
    return n

def controls_for(fid) -> list[dict]:
    rows = q("SELECT standard, control_id, source FROM finding_controls WHERE finding_id=? ORDER BY standard, control_id", (fid,))
    if not rows:
        sync_auto([fid]); rows = q("SELECT standard, control_id, source FROM finding_controls WHERE finding_id=? ORDER BY standard, control_id", (fid,))
    return rows

def findings_for_control(standard, control_id) -> list[int]:
    return [r["finding_id"] for r in q("SELECT finding_id FROM finding_controls WHERE standard=? AND control_id=? ORDER BY finding_id", (standard, control_id))]

# ---------------- dedup: same problem on 40 devices = 1 row ----------------
SEV_RANK = {"critical": 0, "cat i": 0, "high": 1, "medium": 2, "cat ii": 2, "unknown": 3, "low": 4, "cat iii": 4, "info": 5}

def _norm_title(t): return re.sub(r"\s+", " ", re.sub(r"[^a-z0-9 ]", " ", (t or "").lower())).strip()[:120]

def group_key(f) -> str:
    """One key per problem across devices and sources: STIG ID, then CVE, then the scanner reference, then the title."""
    ctl = auto_controls(f)
    for want in ("STIG", "CVE", "SCAP"):
        hit = sorted(c for s, c in ctl if s == want)
        if hit: return f"{want}:{','.join(hit)}"
    if (f.get("ref") or "").strip(): return f"{(f.get('source') or '').lower()}:{f['ref'].strip()}"
    return "title:" + _norm_title(f.get("title"))

def owner_of(f) -> str:
    """The finding's own owner, else the device's owner group, else blank."""
    return (f.get("owner") or "").strip() or (("group:" + f["owner_group"]) if f.get("owner_group") else "")

def owner_label(o) -> str:
    if not o: return "Nobody yet"
    return o[6:] + " team" if o.startswith("group:") else o

def grouped(rows) -> list[dict]:
    """Collapse per-device findings into one row per problem: device count, worst severity, owners, finding ids (for bulk actions)."""
    out = {}
    for f in rows:
        k = group_key(f)
        g = out.setdefault(k, dict(key=k, title=f.get("title") or "", severity=f.get("severity") or "Unknown", devices=set(), ids=[], owners=set(),
                                   statuses=set(), first_seen=f.get("first_seen") or f.get("ts") or ""))
        g["devices"].add(f.get("asset_id")); g["ids"].append(f["id"]); g["owners"].add(owner_of(f)); g["statuses"].add(f.get("status") or "Open")
        if SEV_RANK.get((f.get("severity") or "unknown").lower(), 3) < SEV_RANK.get(g["severity"].lower(), 3): g["severity"] = f.get("severity")
        fs = f.get("first_seen") or f.get("ts") or ""
        if fs and (not g["first_seen"] or fs < g["first_seen"]): g["first_seen"] = fs
    res = []
    for g in out.values():
        g["device_count"] = len(g["devices"]); g["devices"] = sorted(d for d in g["devices"] if d is not None)
        g["owners"] = sorted(g["owners"]); g["owner_labels"] = [owner_label(o) for o in g["owners"]]; g["statuses"] = sorted(g["statuses"])
        res.append(g)
    res.sort(key=lambda g: (SEV_RANK.get(g["severity"].lower(), 3), -g["device_count"], g["title"].lower()))
    return res

# ---------------- owner ----------------
OWNER_TEAMS = ("Help Desk", "ISSO", "Network", "Server")   # teams offered in the Assign menu (alphabetical)
def valid_owner(o) -> str:
    """Blank (clear), 'group:<team>' for a known team, or an existing active username. Raises ValueError otherwise."""
    from ..db import GROUPS
    o = (o or "").strip()
    if not o: return ""
    if o.startswith("group:"):
        if o[6:] not in GROUPS: raise ValueError("unknown team")
        return o
    if not q("SELECT 1 FROM users WHERE username=?", (o,), one=True): raise ValueError("unknown user")
    return o

def set_owner(fid, owner, who) -> None:
    ex("UPDATE findings SET owner=?, owner_by=?, owner_ts=? WHERE id=?", (owner or None, who, now(), fid))

# ---------------- exceptions ----------------
def exceptions_for(asset_id, today=None) -> dict:
    """Exceptions for one device, keyed by control id (any standard). Every row carries approved/expires/active."""
    out = {}
    def add(ctrl, e):
        e["active"] = is_active_exception(e, today); e["undated"] = is_undated_exception(e)
        e["note"] = UNDATED_NOTE if e["undated"] else ""
        out.setdefault(str(ctrl), []).append(e)
    try:
        for r in q("""SELECT fc.control_id, f.milestone, f.isso_by, f.disp_just FROM findings f JOIN finding_controls fc ON fc.finding_id=f.id
                      WHERE f.asset_id=? AND f.isso_status='Risk Accepted' AND f.status='Accepted Risk'""", (asset_id,)):
            add(r["control_id"], dict(kind="Accepted risk", approved=True, expires=r["milestone"], by=r["isso_by"], why=r["disp_just"]))
    except Exception: pass
    try:
        for r in q("SELECT setting_key, expires, decided_by, justification, state FROM profile_deviation WHERE scope_kind='asset' AND scope_id=? AND setting_key LIKE 'control:%'", (asset_id,)):
            add(r["setting_key"][8:], dict(kind="Approved deviation", approved=r["state"] == "approved", expires=r["expires"], by=r["decided_by"], why=r["justification"]))
    except Exception: pass
    return out

def exceptions_matching(exc, *ids) -> list:
    res = []
    for i in ids:
        if i is None: continue
        if isinstance(i, (list, tuple)): res += exceptions_matching(exc, *i); continue
        res += exc.get(str(i), [])
    return res

def ids_of(raw) -> list:
    if not raw: return []
    if isinstance(raw, (list, tuple)): return [str(x) for x in raw]
    try: v = json.loads(raw); return [str(x) for x in v] if isinstance(v, list) else [str(v)]
    except (ValueError, TypeError): return [x.strip() for x in str(raw).split(",") if x.strip()]

# ---------------- plain-English control card + ISSO answer ----------------
def _plain(s, n=220):
    s = re.sub(r"\s+", " ", (s or "")).strip()
    if len(s) <= n: return s
    cut = s[:n]; dot = cut.rfind(". ")
    return (cut[:dot + 1] if dot > 60 else cut.rstrip() + "...")

def _n(k, word): return f"{k} {word}" + ("" if k == 1 else "s")

def control_card(control_id, title, state, *, what="", proof_href="", devices=0, failing=0, review=0, exception=None, owner="", na_reason="", checked="", note=""):
    """The single plain-English summary of one control: what it checks, its one-word status, a proof link and a ready ISSO answer.
    The screens and the auditor cover sheet both use this; never rewrite the wording elsewhere."""
    state = state if state in STATES else "review"
    what_ = _plain(what) or _plain(title) or "This control"
    devs = _n(devices, "device") if devices else "the devices in scope"
    proof = f" Proof: {proof_href}" if proof_href else ""
    when = f" on {checked[:10]}" if checked else ""
    if state == "pass":
        ans = f"Met. MMIT checked {devs}{when} and every one passed.{proof}"
    elif state == "fail":
        ans = (f"Not met. {failing or 'Some'} of {devs} fail this check. The fix is assigned to {owner_label(owner)} and tracked to closure in the plan of action."
               f"{proof}")
    elif state == "review" and (note == UNDATED_NOTE or is_undated_exception(exception)):
        e = exception or {}
        ans = (f"Needs review. {UNDATED_NOTE}: this control has an approved exception ({(e.get('kind') or 'exception').lower()}) with no expiry date. "
               f"It does not count as an active exception and is not scored as a failure. The ISSO should add a review date to the exception.{proof}")
    elif state == "review":
        ans = (f"Not yet confirmed. {(_n(review, 'device') + ' have') if review else 'The devices have'} no current result (the evidence is missing or too old). "
               f"A fresh check is due before this can be called met.{proof}")
    elif state == "exception":
        e = exception or {}
        exp = _date(e.get("expires")); by = e.get("by") or "the ISSO"
        ans = (f"Covered by an approved exception ({(e.get('kind') or 'exception').lower()}), approved by {by}"
               f"{', expires ' + exp.isoformat() if exp else ''}. Reason: {_plain(e.get('why') or 'see the exception record', 160)}{proof}")
    else:
        ans = f"Not applicable. {_plain(na_reason) or 'This control does not apply to the devices in scope.'}{proof}"
    why = UNDATED_NOTE if state == "review" and (note == UNDATED_NOTE or is_undated_exception(exception)) else ""
    return dict(control=control_id, title=title or "", what=what_, state=state, status=LABEL[state], pill=PILL[state],
                proof=proof_href, note=why, isso_answer=f"{control_id}: {ans}" if control_id else ans)

def card_text(card) -> str:
    """Plain text block for the PDF cover sheet: same words as the screen."""
    st = card['status'] + (f" - {card['note']}" if card.get('note') else "")
    return f"{card['control']} - {card['title']}\nWhat it checks: {card['what']}\nStatus: {st}\nAuditor answer: {card['isso_answer']}"

# ---------------- new exceptions: expiry required, default one year ----------------
def default_expiry(today=None) -> str:
    """Default expiry for a new exception: one year (365 days) from today, as YYYY-MM-DD."""
    return ((today or dt.date.today()) + dt.timedelta(days=365)).isoformat()
