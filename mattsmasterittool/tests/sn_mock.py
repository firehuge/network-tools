"""Faithful local mock of the ServiceNow REST Table API (/api/now/table/<table>) for MMIT unit and E2E tests.

Built from ServiceNow's public Table API documentation; nothing here talks to a real instance. Behaviour copied from the real API:
* Basic auth or OAuth bearer tokens from POST /oauth_token.do (grant_type=client_credentials). Bad / missing credentials -> 401 with
  {"error": {"message": "User Not Authenticated", "detail": "Required to provide Auth information"}, "status": "failure"}.
* A read-only user gets 403 "ACL Exception ... Failed due to security constraints" on insert / update / delete.
* Records: string field values, 32-hex sys_id, number (INC0010001, CHG0030001), sys_created_on / sys_updated_on (UTC), defaults
  per table (incident state 1 New; change_request state -5 New, approval "not requested"; cmdb_ci* sys_class_name).
* Journal fields (work_notes, comments) are write-only through the Table API: written values are kept in a journal and read back "".
* Data policy: resolving or closing an incident (state 6 / 7) without close_code and close_notes -> 403 Data Policy Exception.
* sys_choice: no rows by default (the resolution code is not checked). set_close_code_choices([...]) loads a release-specific list
  of incident close_code choices; resolving with a close_code that is not one of them -> 403 "mandatory: Resolution code" (Brazil).
* GET list: sysparm_query (field=value, !=, STARTSWITH, LIKE, IN, ISEMPTY, ISNOTEMPTY, ^ = AND, ORDERBY / ORDERBYDESC),
  sysparm_fields, sysparm_limit (default 10000), sysparm_offset; headers X-Total-Count and Link rel="next".
* GET / PATCH / PUT / DELETE /<sys_id> of a missing record -> 404 "No Record found". Unknown table -> 400 "Invalid table".
* Fault injection for resilience tests: fail_next(status, n, retry_after) queues 429 / 5xx answers; delay_next(seconds) stalls replies.
Run standalone: python tests/sn_mock.py [port]  (user mmit / mock-pass)."""
import base64, datetime as dt, json, re, secrets, sys, threading, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit, parse_qs

TABLES = {"incident", "change_request", "sys_user", "sys_choice", "cmdb_ci", "cmdb_ci_netgear", "cmdb_ci_server", "cmdb_ci_ip_firewall", "cmdb_ci_linux_server", "cmdb_ci_win_server"}
PREFIX = {"incident": ("INC", 10001), "change_request": ("CHG", 30001)}
JOURNAL = ("work_notes", "comments")
ERR = lambda m, d=None: {"error": {"message": m, "detail": d}, "status": "failure"}


def _utc(): return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d %H:%M:%S")


def match(rec, query):
    """Evaluate a sysparm_query against one record (string compare, like the real encoded query for these operators)."""
    for term in [t for t in (query or "").split("^") if t]:
        if term.startswith(("ORDERBY", "NQ")) or term == "EQ": continue
        m = re.match(r"^([A-Za-z0-9_.]+?)(ISNOTEMPTY|ISEMPTY)$", term)
        if m:
            v = str(rec.get(m.group(1)) or "")
            if (m.group(2) == "ISEMPTY") != (v == ""): return False
            continue
        m = re.match(r"^([A-Za-z0-9_.]+?)(!=|STARTSWITH|ENDSWITH|NOT LIKE|LIKE|NOT IN|IN|>=|<=|=|>|<)(.*)$", term)
        if not m: return False
        f, op, val = m.groups(); v = str(rec.get(f) if rec.get(f) is not None else "")
        ok = {"=": v == val, "!=": v != val, "STARTSWITH": v.startswith(val), "ENDSWITH": v.endswith(val), "LIKE": val.lower() in v.lower(),
              "NOT LIKE": val.lower() not in v.lower(), "IN": v in val.split(","), "NOT IN": v not in val.split(","),
              ">": v > val, "<": v < val, ">=": v >= val, "<=": v <= val}[op]
        if not ok: return False
    return True


class SNMock:
    def __init__(self, users=None, readonly_users=(), oauth_clients=None, token_ttl=1800):
        self.users = dict(users or {"mmit": "mock-pass"})
        self.readonly = set(readonly_users)
        self.oauth_clients = dict(oauth_clients or {"mmit-client": "mock-client-secret"})
        self.token_ttl = token_ttl
        self.tokens = {}
        self.db = {t: {} for t in TABLES}
        self.journal = {}
        self.seq = {t: n for t, (_, n) in PREFIX.items()}
        self.faults = []
        self.delay = 0.0
        self.log = []          # (method, path, status, auth kind) — never credentials
        self.lock = threading.Lock()
        self.httpd = None
        self.close_codes = None      # None: any resolution code accepted

    def set_close_code_choices(self, choices):
        """choices: [(value, label)] like a Brazil instance, or None to stop checking. Replaces the sys_choice rows."""
        self.close_codes = None if choices is None else [v for v, _ in choices]
        self.db["sys_choice"] = {}
        for i, (v, lab) in enumerate(choices or []):
            sid = secrets.token_hex(16)
            self.db["sys_choice"][sid] = {"sys_id": sid, "name": "incident", "element": "close_code", "language": "en", "inactive": "false",
                                          "sequence": str(i), "value": v, "label": lab}

    # -------------------------------------------------------------- control
    def fail_next(self, status=429, n=1, retry_after=None):
        with self.lock: self.faults.extend([(status, retry_after)] * n)

    def delay_next(self, seconds): self.delay = float(seconds)

    def approve(self, sys_id, approval="approved"):
        r = self.db["change_request"][sys_id]; r["approval"] = approval; r["state"] = "-2" if approval == "approved" else r["state"]; r["sys_updated_on"] = _utc()

    def set_state(self, table, sys_id, state):
        self.db[table][sys_id]["state"] = str(state); self.db[table][sys_id]["sys_updated_on"] = _utc()

    def records(self, table): return list(self.db[table].values())

    def start(self, port=0):
        mock = self
        class H(Handler): pass
        H.mock = mock
        self.httpd = ThreadingHTTPServer(("127.0.0.1", port), H)
        self.httpd.daemon_threads = True
        threading.Thread(target=self.httpd.serve_forever, daemon=True, name="sn-mock").start()
        return f"http://127.0.0.1:{self.httpd.server_address[1]}"

    def stop(self):
        if self.httpd: self.httpd.shutdown(); self.httpd.server_close()

    # -------------------------------------------------------------- semantics
    def new_record(self, table, data):
        now = _utc(); sid = secrets.token_hex(16)
        r = {"sys_id": sid, "sys_created_on": now, "sys_updated_on": now, "sys_created_by": "mmit", "sys_mod_count": "0"}
        if table == "incident":
            r.update(state="1", impact="3", urgency="3", priority="5", active="true", close_code="", close_notes="", resolved_at="",
                     short_description="", description="", correlation_id="", correlation_display="", assignment_group="", caller_id="")
        elif table == "change_request":
            r.update(state="-5", approval="not requested", type="normal", risk="3", impact="3", active="true", short_description="",
                     description="", correlation_id="", start_date="", end_date="", backout_plan="", implementation_plan="", test_plan="")
        elif table.startswith("cmdb_ci"):
            r.update(sys_class_name=table, name="", serial_number="", ip_address="", model_number="", short_description="", correlation_id="")
        if table in PREFIX:
            p, _ = PREFIX[table]; r["number"] = f"{p}{self.seq[table]:07d}"; self.seq[table] += 1
        return r

    def apply(self, table, rec, data, creating=False):
        data = {k: ("" if v is None else str(v) if not isinstance(v, bool) else str(v).lower()) for k, v in (data or {}).items()}
        notes = [(j, data.pop(j)) for j in JOURNAL if j in data]
        for k in ("sys_id", "number", "sys_created_on", "sys_created_by"): data.pop(k, None)
        if table == "incident" and data.get("state") in ("6", "7"):
            merged = {**rec, **data}
            if not merged.get("close_code") or not merged.get("close_notes"):
                return 403, ERR("Operation Failed", "Data Policy Exception: \n\tThe following fields are mandatory: Resolution code, Resolution notes")
            if self.close_codes is not None and merged.get("close_code") not in self.close_codes:
                return 403, ERR("Operation Failed", "Data Policy Exception: \n\tThe following fields are mandatory: Resolution code")
            if data["state"] == "6": data.setdefault("resolved_at", _utc())
            if data["state"] == "7": data["active"] = "false"
        for j, v in notes:
            if v: self.journal.setdefault(rec["sys_id"], []).append((j, v))
        rec.update(data)
        rec["sys_updated_on"] = _utc()
        if not creating: rec["sys_mod_count"] = str(int(rec.get("sys_mod_count") or 0) + 1)
        return None, None

    @staticmethod
    def view(rec, fields):
        out = {k: v for k, v in rec.items()}
        for j in JOURNAL: out[j] = ""
        if fields: out = {k: out.get(k, "") for k in fields.split(",") if k}
        return out


class Handler(BaseHTTPRequestHandler):
    mock = None
    protocol_version = "HTTP/1.1"

    def log_message(self, *a): pass

    def _send(self, status, body=None, headers=None):
        raw = b"" if body is None else json.dumps(body).encode()
        self.send_response(status)
        if body is not None: self.send_header("Content-Type", "application/json;charset=UTF-8")
        for k, v in (headers or {}).items(): self.send_header(k, str(v))
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        try:
            if raw: self.wfile.write(raw)
        except (BrokenPipeError, ConnectionResetError):
            pass                                          # the client gave up (timeout tests)

    def _body(self):
        n = int(self.headers.get("Content-Length") or 0)
        return self.rfile.read(n) if n else b""

    def _auth(self):
        h = self.headers.get("Authorization") or ""
        m = self.mock
        if h.startswith("Basic "):
            try: u, p = base64.b64decode(h[6:]).decode().split(":", 1)
            except Exception: return None, "basic"
            return (u if m.users.get(u) == p else None), "basic"
        if h.startswith("Bearer "):
            t = m.tokens.get(h[7:])
            return (t[0] if t and t[1] > time.time() else None), "bearer"
        return None, "none"

    def _handle(self, method):
        m = self.mock; sp = urlsplit(self.path); path = sp.path; qs = {k: v[-1] for k, v in parse_qs(sp.query).items()}
        body = self._body()
        if m.delay:
            d, m.delay = m.delay, 0.0; time.sleep(d)
        with m.lock: fault = m.faults.pop(0) if m.faults else None
        if fault:
            st, ra = fault
            m.log.append((method, path, st, "fault"))
            return self._send(st, ERR("Too many requests" if st == 429 else "Internal server error", None), {"Retry-After": ra} if ra is not None else None)
        if path == "/oauth_token.do" and method == "POST":
            f = {k: v[-1] for k, v in parse_qs(body.decode()).items()}
            if f.get("grant_type") != "client_credentials" or m.oauth_clients.get(f.get("client_id")) != f.get("client_secret"):
                m.log.append((method, path, 401, "oauth")); return self._send(401, {"error_description": "access_denied", "error": "server_error"})
            tok = secrets.token_hex(24); m.tokens[tok] = ("oauth:" + f["client_id"], time.time() + m.token_ttl)
            m.log.append((method, path, 200, "oauth"))
            return self._send(200, {"access_token": tok, "scope": "useraccount", "token_type": "Bearer", "expires_in": m.token_ttl})
        who, kind = self._auth()
        mt = re.match(r"^/api/now/table/([A-Za-z0-9_]+)(?:/([A-Za-z0-9]+))?/?$", path)
        if not who:
            m.log.append((method, path, 401, kind)); return self._send(401, ERR("User Not Authenticated", "Required to provide Auth information"))
        if not mt:
            m.log.append((method, path, 400, kind)); return self._send(400, ERR("Requested URI does not represent any resource", None))
        table, sid = mt.groups()
        if table not in m.db:
            m.log.append((method, path, 400, kind)); return self._send(400, ERR(f"Invalid table {table}", None))
        st, out, hdr = self._table(method, table, sid, qs, body, who)
        m.log.append((method, path, st, kind))
        return self._send(st, out, hdr)

    def _table(self, method, table, sid, qs, body, who):
        m = self.mock; T = m.db[table]; fields = qs.get("sysparm_fields", "")
        if method != "GET" and who in m.readonly:
            verb = {"POST": "Insert", "DELETE": "Delete"}.get(method, "Update")
            return 403, ERR("Operation Failed", f"ACL Exception {verb} Failed due to security constraints"), None
        if method in ("POST", "PATCH", "PUT"):
            try: data = json.loads(body or b"{}")
            except ValueError: return 400, ERR("Exception while reading request", "The payload is not valid JSON."), None
            if not isinstance(data, dict): return 400, ERR("Exception while reading request", "Expected a JSON object"), None
        with m.lock:
            if method == "GET" and not sid:
                rows = [r for r in T.values() if match(r, qs.get("sysparm_query", ""))]
                for term in reversed([t for t in qs.get("sysparm_query", "").split("^") if t.startswith("ORDERBY")]):
                    desc = term.startswith("ORDERBYDESC"); f = term[len("ORDERBYDESC"):] if desc else term[len("ORDERBY"):]
                    rows.sort(key=lambda r: str(r.get(f) or ""), reverse=desc)
                total = len(rows)
                try: lim = int(qs.get("sysparm_limit", "10000")); off = int(qs.get("sysparm_offset", "0"))
                except ValueError: return 400, ERR("Invalid sysparm_limit / sysparm_offset", None), None
                page = rows[off:off + lim]
                hdr = {"X-Total-Count": total}
                if off + lim < total:
                    hdr["Link"] = f'<{self.path.split("?")[0]}?sysparm_offset={off + lim}&sysparm_limit={lim}>;rel="next"'
                return 200, {"result": [m.view(r, fields) for r in page]}, hdr
            if method == "POST" and not sid:
                rec = m.new_record(table, data)
                st, err = m.apply(table, rec, data, creating=True)
                if st: return st, err, None
                T[rec["sys_id"]] = rec
                return 201, {"result": m.view(rec, fields)}, {"Location": f"/api/now/table/{table}/{rec['sys_id']}"}
            if not sid: return 405, ERR("Method not Supported", None), None
            rec = T.get(sid)
            if rec is None: return 404, ERR("No Record found", "Record doesn't exist or ACL restricts the record retrieval"), None
            if method == "GET": return 200, {"result": m.view(rec, fields)}, None
            if method in ("PATCH", "PUT"):
                trial = dict(rec)
                st, err = m.apply(table, trial, data)
                if st: return st, err, None
                rec.clear(); rec.update(trial)
                return 200, {"result": m.view(rec, fields)}, None
            if method == "DELETE":
                del T[sid]; return 204, None, None
        return 405, ERR("Method not Supported", None), None

    def do_GET(self): self._handle("GET")
    def do_POST(self): self._handle("POST")
    def do_PATCH(self): self._handle("PATCH")
    def do_PUT(self): self._handle("PUT")
    def do_DELETE(self): self._handle("DELETE")


if __name__ == "__main__":
    mk = SNMock(); url = mk.start(int(sys.argv[1]) if len(sys.argv) > 1 else 0)
    print("ServiceNow mock listening on", url, "(basic user mmit / mock-pass)", flush=True)
    try:
        while True: time.sleep(3600)
    except KeyboardInterrupt:
        mk.stop()
