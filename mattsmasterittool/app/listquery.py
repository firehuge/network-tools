r"""One query grammar for every list, report and export (B-13). Pure: no I/O, no FastAPI. Parses URL parameters against whitelisted columns, builds
parameterised SQL (to_sql) or filters Python rows with the same result (apply_py), and renders filter crumbs and canonical URLs.

Parameters: q (keywords: words ANDed, "quoted phrase", -word excludes), f_<col> (filter), sort (col or -col, up to 3, legacy sort+dir accepted),
per (20, 50, 100, 200), page, cols (visible columns), view (saved view id, handled by the caller).
Filter values by column type: abc contains; =abc equals; !=abc not equal; =a|b in list (\| is a literal pipe); ^abc starts; $abc ends;
>n >=n <n <=n and n..m for int, num, money, date, datetime; :null :notnull; :today :-7d :+30d :-3m :-1y relative dates; :me the current user.
Plain values on int, num, money, bool, date and datetime columns mean equals. Bad syntax never errors: the filter is dropped and listed in Query.ignored.
Text comparisons are case-insensitive for ASCII only, the same as SQLite, so SQL and Python agree."""
from __future__ import annotations
import calendar, re
from dataclasses import dataclass, field
from datetime import date, timedelta
from typing import Iterable, Mapping, Sequence
from urllib.parse import urlencode

PER = (20, 50, 100, 200)
TYPES = ("text", "int", "num", "money", "date", "datetime", "bool", "enum")
NUMERIC = ("int", "num", "money")
DATES = ("date", "datetime")
MAX_VALUE = 500          # a longer filter value is ignored
MAX_Q = 200
_IDENT = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_LOWER = {i: i + 32 for i in range(65, 91)}
_NUM_RX = re.compile(r"^[+-]?(\d+\.?\d*|\.\d+)$")
_DATE_RX = re.compile(r"^\d{4}-\d\d-\d\d$")
_CTRL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")   # control characters are dropped from every parameter
_TRUE = ("1", "true", "yes", "y", "t"); _FALSE = ("0", "false", "no", "n", "f")

@dataclass(frozen=True)
class Col:
    key: str; label: str; type: str = "text"; sortable: bool = True; filterable: bool = True; searchable: bool = True
    values: tuple = (); width: int = 0; align: str = ""; link: str = ""; hidden: bool = False   # hidden: sortable key that the page does not show
    def __post_init__(self):
        if not _IDENT.match(self.key): raise ValueError(f"bad column key {self.key!r}")
        if self.type not in TYPES: raise ValueError(f"bad column type {self.type!r}")

@dataclass(frozen=True)
class Term: text: str; neg: bool = False

@dataclass(frozen=True)
class Filter: col: str; op: str; vals: tuple; ctype: str; raw: str

@dataclass
class Query:
    q: list = field(default_factory=list); filters: list = field(default_factory=list); sort: list = field(default_factory=list)
    per: int = 20; page: int = 1; cols: list = field(default_factory=list); ignored: list = field(default_factory=list); raw: dict = field(default_factory=dict)

def cols_of(cols):
    """Accept Col objects or (key, label[, type[, enum values]]) tuples."""
    return [c if isinstance(c, Col) else Col(c[0], c[1], c[2] if len(c) > 2 else "text", values=tuple(c[3]) if len(c) > 3 else ()) for c in cols]

def _lc(s): return str(s).translate(_LOWER)

def _num(v):
    if isinstance(v, bool): return None
    if isinstance(v, (int, float)): return float(v)
    if isinstance(v, str) and _NUM_RX.match(v.strip()): return float(v.strip())
    return None

def _dpart(v):
    s = "" if v is None else str(v)[:10]
    return s if _DATE_RX.match(s) else None

def _isnull(v): return v is None or str(v) == ""

def _boolval(v):
    s = "" if v is None else _lc(str(v)).strip()
    return 1 if s in _TRUE else 0

def _add_months(d, n):
    m = d.month - 1 + n; y = d.year + m // 12; m = m % 12 + 1
    return date(y, m, min(d.day, calendar.monthrange(y, m)[1]))

def _rel(tok, today):
    """:today, :-7d, :+30d, :-3m, :-1y -> ISO date, else None."""
    if tok == ":today": return today.isoformat()
    m = re.fullmatch(r":([+-]\d+)([dmy])", tok)
    if not m or abs(int(m[1])) > 100000: return None
    n, u = int(m[1]), m[2]
    try: return (today + timedelta(days=n) if u == "d" else _add_months(today, n if u == "m" else n * 12)).isoformat()
    except (OverflowError, ValueError): return None

def _dval(tok, today):
    tok = tok.strip()
    if tok.startswith(":"): return _rel(tok, today)
    return tok[:10] if _DATE_RX.match(tok[:10]) and (len(tok) == 10 or tok[10:11] in (" ", "T")) else None

def _nval(tok):
    tok = tok.strip().replace(",", "") if re.fullmatch(r"[+-]?[\d,]+\.?\d*", tok.strip()) else tok.strip()
    return float(tok) if _NUM_RX.match(tok) else None

def _split_pipes(s): return [p.replace("\\|", "|") for p in re.split(r"(?<!\\)\|", s)]

def _parse_filter(c: Col, raw: str, me: str, today: date):
    """-> Filter or None (ignored)."""
    v = raw.strip()
    if not v or len(v) > MAX_VALUE: return None
    if v == ":null": return Filter(c.key, "null", (), c.type, raw)
    if v == ":notnull": return Filter(c.key, "notnull", (), c.type, raw)
    t = c.type
    if t in NUMERIC or t in DATES:
        conv = _nval if t in NUMERIC else (lambda s: _dval(s, today))
        m = re.match(r"^(>=|<=|>|<|!=|=)?(.*)$", v, re.S); op, rest = m[1], m[2].strip()
        if ".." in rest and op in (None, "="):
            a, b = rest.split("..", 1)
            x, y = conv(a), conv(b)
            return Filter(c.key, "range", (x, y), t, raw) if x is not None and y is not None and x <= y else None
        x = conv(rest)
        if x is None: return None
        return Filter(c.key, {None: "eq", "=": "eq", "!=": "ne", ">": "gt", ">=": "ge", "<": "lt", "<=": "le"}[op], (x,), t, raw)
    if t == "bool":
        m = re.match(r"^(!=|=)?(.*)$", v); s = _lc(m[2]).strip()
        if s not in _TRUE + _FALSE: return None
        return Filter(c.key, "ne" if m[1] == "!=" else "eq", (1 if s in _TRUE else 0,), t, raw)
    sub = lambda s: me if s == ":me" else s
    if v.startswith("!="):
        rest = v[2:]
        if not rest: return None
        vals = tuple(_lc(sub(p)) for p in _split_pipes(rest)); return Filter(c.key, "nin" if len(vals) > 1 else "ne", vals, t, raw)
    if v.startswith("="):
        rest = v[1:]
        if not rest: return None
        vals = tuple(_lc(sub(p)) for p in _split_pipes(rest)); return Filter(c.key, "in" if len(vals) > 1 else "eq", vals, t, raw)
    if v.startswith("^") and len(v) > 1: return Filter(c.key, "starts", (_lc(sub(v[1:])),), t, raw)
    if v.startswith("$") and len(v) > 1: return Filter(c.key, "ends", (_lc(sub(v[1:])),), t, raw)
    return Filter(c.key, "contains", (_lc(sub(v)),), t, raw)

def _parse_terms(s):
    out = []
    for m in re.finditer(r'(-?)"([^"]+)"|(\S+)', s):
        if m[2] is not None: out.append(Term(m[2].strip(), m[1] == "-"))
        else:
            w = m[3]
            if w.startswith("-") and len(w) > 1: out.append(Term(w[1:], True))
            else: out.append(Term(w, False))
    return [t for t in out if t.text]

def parse(params: Mapping[str, str], cols: Sequence, *, default_sort: str, default_dir: str = "desc", me: str = "", today: date | None = None) -> Query:
    cs = cols_of(cols); by = {c.key: c for c in cs}; today = today or date.today(); qy = Query(); p = {k: _CTRL.sub("", v) for k, v in dict(params).items() if isinstance(v, str)}
    qs = (p.get("q") or "").strip()[:MAX_Q]
    if qs: qy.q = _parse_terms(qs); qy.raw["q"] = qs
    for c in cs:
        raw = p.get("f_" + c.key)
        if raw is None or not raw.strip(): continue
        f = _parse_filter(c, raw, me, today) if c.filterable else None
        if f: qy.filters.append(f); qy.raw["f_" + c.key] = raw.strip()
        else: qy.ignored.append(f"{c.label} {raw.strip()[:60]}")
    keys = []
    if p.get("sort"):
        for part in p["sort"].split(",")[:6]:
            part = part.strip(); d = "desc" if part.startswith("-") else "asc"; k = part.lstrip("-")
            if k in by and by[k].sortable and all(k != x[0] for x in keys): keys.append((k, d))
        if p.get("dir") in ("asc", "desc") and len(keys) == 1 and not p["sort"].startswith("-"): keys[0] = (keys[0][0], p["dir"])
        keys = keys[:3]
    if keys: qy.raw["sort"] = ",".join(("-" if d == "desc" else "") + k for k, d in keys)
    else:
        keys = [(default_sort, default_dir)] if default_sort in by else []
    qy.sort = keys
    try: per = int(p.get("per", 20))
    except ValueError: per = 20
    qy.per = per if per in PER else 20
    if qy.per != 20: qy.raw["per"] = str(qy.per)
    try: pg = int(p.get("page", 1))
    except ValueError: pg = 1
    qy.page = max(1, min(pg, 1000000))
    if qy.page > 1: qy.raw["page"] = str(qy.page)
    want = [k for k in (p.get("cols") or "").split(",") if k in by]
    seen = []
    for k in want:
        if k not in seen: seen.append(k)
    qy.cols = seen
    if seen: qy.raw["cols"] = ",".join(seen)
    return qy

# ---------- SQL ----------
def _t(k): return f'CAST("{k}" AS TEXT)'
def _n(k): return (f"(CASE WHEN typeof(\"{k}\") IN ('integer','real') THEN \"{k}\" WHEN typeof(\"{k}\")='text' AND TRIM(\"{k}\")<>'' AND TRIM(\"{k}\") NOT GLOB '*[^0-9.+-]*' "
                   f"AND TRIM(\"{k}\") GLOB '*[0-9]*' AND TRIM(\"{k}\") GLOB '[0-9+-.]*' AND TRIM(\"{k}\") NOT GLOB '*[0-9.][+-]*' THEN CAST(TRIM(\"{k}\") AS REAL) END)")
def _d(k): return f"(CASE WHEN substr({_t(k)},1,10) GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]' THEN substr({_t(k)},1,10) END)"
def _esc(s): return s.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
_CMP = {"eq": "=", "ne": "!=", "gt": ">", "ge": ">=", "lt": "<", "le": "<="}

def _filter_sql(f: Filter):
    k = f.col
    if f.op == "null": return f"(COALESCE({_t(k)},'')='')", []
    if f.op == "notnull": return f"(COALESCE({_t(k)},'')<>'')", []
    if f.ctype in NUMERIC:
        x = _n(k)
        if f.op == "range": return f"({x} BETWEEN ? AND ?)", list(f.vals)
        if f.op == "ne": return f"({x} IS NULL OR {x}!=?)", list(f.vals)
        return f"({x} {_CMP[f.op]} ?)", list(f.vals)
    if f.ctype in DATES:
        x = _d(k)
        if f.op == "range": return f"({x} BETWEEN ? AND ?)", list(f.vals)
        if f.op == "ne": return f"({x} IS NULL OR {x}!=?)", list(f.vals)
        return f"({x} {_CMP[f.op]} ?)", list(f.vals)
    if f.ctype == "bool":
        x = f"(CASE WHEN LOWER(TRIM({_t(k)})) IN ('1','true','yes','y','t') THEN 1 ELSE 0 END)"
        return f"({x} {'!=' if f.op == 'ne' else '='} ?)", list(f.vals)
    lo = f"LOWER(COALESCE({_t(k)},''))"
    if f.op == "contains": return f"({lo} LIKE ? ESCAPE '\\')", ["%" + _esc(f.vals[0]) + "%"]
    if f.op == "starts": return f"({lo} LIKE ? ESCAPE '\\')", [_esc(f.vals[0]) + "%"]
    if f.op == "ends": return f"({lo} LIKE ? ESCAPE '\\')", ["%" + _esc(f.vals[0])]
    if f.op == "eq": return f"({lo}=?)", [f.vals[0]]
    if f.op == "ne": return f"({lo}!=?)", [f.vals[0]]
    ph = ",".join("?" * len(f.vals))
    return (f"({lo} IN ({ph}))" if f.op == "in" else f"({lo} NOT IN ({ph}))"), list(f.vals)

def _q_sql(terms, cs):
    out, a = [], []
    cands = [c for c in cs if c.searchable]
    for t in terms:
        if not cands: break
        one = "(" + " OR ".join(f"LOWER(COALESCE({_t(c.key)},'')) LIKE ? ESCAPE '\\'" for c in cands) + ")"
        out.append(("NOT " if t.neg else "") + one); a += ["%" + _esc(_lc(t.text)) + "%"] * len(cands)
    return out, a

def _sort_expr(c: Col):
    if c.type in NUMERIC: x = _n(c.key); return x, f"({x} IS NULL)"
    if c.type in DATES: x = _d(c.key); return x, f"({x} IS NULL)"
    if c.type == "bool": x = f"(CASE WHEN LOWER(TRIM({_t(c.key)})) IN ('1','true','yes','y','t') THEN 1 ELSE 0 END)"; return x, "(1=2)"
    x = f"LOWER(COALESCE({_t(c.key)},''))"; return x, f"({x}='')"

def to_sql(qy: Query, base_sql: str, args: Sequence, cols: Sequence, *, count: bool = False, paged: bool = True):
    cs = cols_of(cols); by = {c.key: c for c in cs}; where, a = [], list(args)
    for f in qy.filters: s, p = _filter_sql(f); where.append(s); a += p
    s, p = _q_sql(qy.q, cs); where += s; a += p
    w = (" WHERE " + " AND ".join(where)) if where else ""
    if count: return "".join(("SELECT COUNT(*) n FROM (", base_sql, ") x", w)), a
    order = []
    for k, d in qy.sort:
        x, nul = _sort_expr(by[k]); order.append(f"{nul}, {x} {'DESC' if d == 'desc' else 'ASC'}")
    tie = '"id"' if "id" in by else (f'"{cs[0].key}"' if cs else "1")
    order.append(f"{tie} ASC")
    sql = "".join(("SELECT * FROM (", base_sql, ") x", w, " ORDER BY ", ", ".join(order)))
    if paged: sql += " LIMIT ? OFFSET ?"; a += [qy.per, (qy.page - 1) * qy.per]
    return sql, a

# ---------- Python (derived rows; same result as SQL) ----------
def _filter_py(f: Filter, v):
    if f.op == "null": return _isnull(v)
    if f.op == "notnull": return not _isnull(v)
    if f.ctype in NUMERIC or f.ctype in DATES:
        x = _num(v) if f.ctype in NUMERIC else _dpart(v)
        if f.op == "ne": return x is None or x != f.vals[0]
        if x is None: return False
        if f.op == "range": return f.vals[0] <= x <= f.vals[1]
        a = f.vals[0]; return {"eq": x == a, "gt": x > a, "ge": x >= a, "lt": x < a, "le": x <= a}[f.op]
    if f.ctype == "bool":
        b = _boolval(v); return (b != f.vals[0]) if f.op == "ne" else (b == f.vals[0])
    s = _lc("" if v is None else str(v))
    return {"contains": lambda: f.vals[0] in s, "starts": lambda: s.startswith(f.vals[0]), "ends": lambda: s.endswith(f.vals[0]), "eq": lambda: s == f.vals[0],
            "ne": lambda: s != f.vals[0], "in": lambda: s in f.vals, "nin": lambda: s not in f.vals}[f.op]()

def _sort_val(c: Col, v):
    if c.type in NUMERIC: x = _num(v); return (x is None, x)
    if c.type in DATES: x = _dpart(v); return (x is None, x)
    if c.type == "bool": return (False, _boolval(v))
    return (_isnull(v), _lc("" if v is None else str(v)))

def apply_py(qy: Query, rows: Iterable[Mapping], cols: Sequence) -> list:
    cs = cols_of(cols); by = {c.key: c for c in cs}; out = []
    cands = [c for c in cs if c.searchable]
    for r in rows:
        if any(not _filter_py(f, r.get(f.col)) for f in qy.filters): continue
        ok = True
        for t in qy.q:
            hit = any(_lc(t.text) in _lc("" if r.get(c.key) is None else str(r.get(c.key))) for c in cands)
            if hit == t.neg: ok = False; break
        if ok: out.append(r)
    tie = "id" if "id" in by else (cs[0].key if cs else None)
    if tie and qy.sort: out.sort(key=lambda r: _sort_val(by[tie], r.get(tie)))
    for k, d in reversed(qy.sort):
        c = by[k]; nn = [r for r in out if not _sort_val(c, r.get(k))[0]]; nul = [r for r in out if _sort_val(c, r.get(k))[0]]
        nn.sort(key=lambda r: _sort_val(c, r.get(k))[1], reverse=(d == "desc")); out = nn + nul
    return out

# ---------- URLs and crumbs ----------
_ORDER = ("q", "sort", "per", "cols", "page")
def url(qy: Query, **changes) -> str:
    """Canonical query string: q, f_<col> in column order of the filters, sort, per, cols, page. changes: key=value sets, key=None drops."""
    d = dict(qy.raw)
    for k, v in changes.items():
        if v is None or v == "": d.pop(k, None)
        else: d[k] = str(v)
    keys = [k for k in _ORDER[:1] if k in d] + sorted(k for k in d if k.startswith("f_")) + [k for k in _ORDER[1:] if k in d]
    return urlencode([(k, d[k]) for k in keys])

_OPLABEL = {"contains": "contains", "eq": "=", "ne": "≠", "in": "is one of", "nin": "is none of", "starts": "starts with", "ends": "ends with", "gt": ">", "ge": "≥", "lt": "<", "le": "≤",
            "range": "between", "null": "is empty", "notnull": "is not empty"}
def crumbs(qy: Query, cols: Sequence, current_url: str = "") -> list:
    by = {c.key: c for c in cols_of(cols)}; base = current_url.split("?")[0]; out = []
    for t in qy.q: out.append({"label": ("Excluding: " if t.neg else "Keyword: ") + t.text, "url": base + "?" + url(qy, q=" ".join(('-' if x.neg else '') + (f'"{x.text}"' if ' ' in x.text else x.text) for x in qy.q if x is not t))})
    for f in qy.filters:
        val = "" if f.op in ("null", "notnull") else f.raw.lstrip("=!<>^$").strip() if f.op not in ("range",) else f.raw
        out.append({"label": f"{by[f.col].label} {_OPLABEL[f.op]} {val}".strip(), "url": base + "?" + url(qy, **{"f_" + f.col: None, "page": None})})
    for s in qy.ignored: out.append({"label": "Ignored: " + s, "url": ""})
    return out
