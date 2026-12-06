"""List exports (CSV and Excel .xlsx) for devices, certificates, targets (bindings), the expiring report and the audit log.

Every dataset is an explicit column whitelist built from already-rendered list rows, so device credentials, issuer
secrets, vault blobs, private keys and raw settings JSON can never reach a file. Free text that could carry a secret
(audit detail, error messages) goes through reports.redact. Cells that a spreadsheet would run as a formula
(= + - @, tab, CR) are prefixed with an apostrophe in both formats (CSV / Excel formula injection).
"""
from __future__ import annotations

import csv
import io
import json
import re
from dataclasses import dataclass
from datetime import datetime, timezone

from .reports import redact


@dataclass(frozen=True)
class Col:
    key: str
    label: str
    kind: str = "text"      # text | date | int
    width: int = 0          # Excel width hint (characters); 0 = from the data


# Column keys that must never be exported, whatever a dataset says (defence in depth against a future edit).
FORBIDDEN = re.compile(r"(secret|password|passwd|token|api_key|apikey|key_pem|private|creds|cred_|secret_enc|settings|passphrase|hmac)", re.I)

DATASETS: dict[str, tuple[str, list[Col]]] = {
    "devices": ("Devices", [
        Col("name", "Device"), Col("customer", "Customer"), Col("device_type", "Device type"), Col("manufacturer", "Manufacturer"),
        Col("label", "Adapter"), Col("host", "Address"), Col("port", "Port", "int"), Col("crypto_mode", "Crypto mode"),
        Col("crypto_mode_source", "Crypto mode source"), Col("version", "Software version"), Col("status", "Status"),
        Col("next_expiry_days", "Next expiry (days)", "int"), Col("managed", "Managed certificates", "int"),
        Col("found", "Found on device", "int")]),
    "certs": ("Certificates", [
        Col("name", "Certificate"), Col("customer", "Customer"), Col("common_name", "Common name"), Col("sans", "All names", width=40),
        Col("scope", "Name scope"), Col("issuer", "Issuer"), Col("key_type", "Strength"), Col("status", "Status"), Col("not_after", "Expires (UTC)", "date"),
        Col("renew_at", "Next renewal (UTC)", "date"), Col("first_issued", "First issued (UTC)", "date"), Col("versions", "Versions", "int"),
        Col("installed_on", "Installed on", width=40)]),
    "targets": ("Bindings", [
        Col("target", "Binding #", "int"), Col("device", "Device"), Col("device_kind", "Device kind"), Col("binding", "Where"),
        Col("binding_name", "Where (name)"), Col("deployed_object", "Object on device"), Col("cert", "Certificate"), Col("cn", "Common name"),
        Col("issuer", "Issuer"), Col("issuer_type", "Issuer type"), Col("exposure", "Exposure"), Col("groups", "Groups"),
        Col("expires", "Expires (UTC)", "date"), Col("renew_at", "Renews (UTC)", "date"), Col("next_deploy", "Next install (UTC)", "date"),
        Col("last_status", "Last run status"), Col("last_run", "Last run (UTC)", "date"), Col("warnings", "Warnings", width=40)]),
    "expiring": ("Expiring", [
        Col("status", "Status"), Col("days", "Days left", "int"), Col("not_after", "Expires (UTC)", "date"), Col("name", "Certificate"),
        Col("cn", "Names"), Col("scope", "Name scope"), Col("device", "Device"), Col("customer", "Customer"), Col("device_type", "Device type"),
        Col("manufacturer", "Manufacturer"), Col("crypto_mode", "Crypto mode"), Col("issuer", "Issuer"), Col("source", "Source"),
        Col("reason", "What to do", width=50)]),
    "audit": ("Audit log", [
        Col("id", "#", "int"), Col("ts", "When (UTC)", "date"), Col("actor", "Who"), Col("action", "Action"), Col("subject", "Subject"),
        Col("detail", "Detail", width=60)]),
}
for _n, (_t, _cols) in DATASETS.items():
    for _c in _cols:
        assert not FORBIDDEN.search(_c.key), f"{_n}.{_c.key} looks like a secret column"

SCOPE_WORDS = {"external": "Public", "internal": "Internal"}
STATUS_WORDS = {"healthy": "Healthy", "expiring": "Expiring soon", "expired": "Expired", "attention": "Needs attention"}


def pick(name: str, cols_param: str | None) -> list[Col]:
    """Columns to export: the dataset's columns, narrowed and ordered by ?cols=a,b,c when given (unknown keys ignored)."""
    allc = DATASETS[name][1]
    if not cols_param:
        return allc
    want = [k.strip() for k in cols_param.split(",") if k.strip()]
    by = {c.key: c for c in allc}
    out = [by[k] for k in dict.fromkeys(want) if k in by]
    return out or allc


def _text(v) -> str:
    if v is None:
        return ""
    if isinstance(v, (list, tuple, set)):
        return ", ".join(_text(x) for x in v)
    if isinstance(v, bool):
        return "yes" if v else "no"
    return str(v)


def guard(s: str) -> str:
    """CSV / Excel formula-injection guard."""
    return "'" + s if s and s[0] in "=+-@\t\r" else s


def _date(v):
    if not v:
        return None
    try:
        d = datetime.fromisoformat(str(v).replace("Z", "+00:00"))
    except ValueError:
        return None
    if d.tzinfo:
        d = d.astimezone(timezone.utc).replace(tzinfo=None)  # Excel has no time zones; headers say UTC
    return d


def to_csv(cols: list[Col], rows: list[dict]) -> str:
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow([c.label for c in cols])
    for r in rows:
        out = []
        for c in cols:
            v = r.get(c.key)
            if c.kind == "date":
                d = _date(v)
                out.append(d.strftime("%Y-%m-%d %H:%M") if d else guard(_text(v)))
            elif c.kind == "int" and isinstance(v, (int, float)) and not isinstance(v, bool):
                out.append(str(v))
            else:
                out.append(guard(_text(v)))
        w.writerow(out)
    return buf.getvalue()


def to_xlsx(cols: list[Col], rows: list[dict], title: str) -> bytes:
    from openpyxl import Workbook
    from openpyxl.styles import Alignment, Font, PatternFill
    from openpyxl.utils import get_column_letter

    wb = Workbook()
    ws = wb.active
    ws.title = re.sub(r"[\[\]:*?/\\]", "", title)[:31] or "Export"
    ws.append([c.label for c in cols])
    for cell in ws[1]:
        cell.font = Font(bold=True, color="FFFFFF")
        cell.fill = PatternFill("solid", fgColor="1F3157")
        cell.alignment = Alignment(vertical="center")
    widths = [len(c.label) for c in cols]
    for r in rows:
        line = []
        for i, c in enumerate(cols):
            v = r.get(c.key)
            if c.kind == "date":
                d = _date(v)
                val = d if d else guard(_text(v)) or None
                n = 16
            elif c.kind == "int" and isinstance(v, (int, float)) and not isinstance(v, bool):
                val, n = v, len(str(v))
            else:
                val = guard(_text(v)) or None
                n = len(val or "")
            widths[i] = max(widths[i], n)
            line.append(val)
        ws.append(line)
    for i, c in enumerate(cols, start=1):
        if c.kind == "date":
            for (cell,) in ws.iter_rows(min_row=2, min_col=i, max_col=i):
                if isinstance(cell.value, datetime):
                    cell.number_format = "yyyy-mm-dd hh:mm"
        for (cell,) in ws.iter_rows(min_row=2, min_col=i, max_col=i):
            if isinstance(cell.value, str):
                cell.data_type = "s"  # never a formula, even if a guard is ever bypassed
        ws.column_dimensions[get_column_letter(i)].width = min(max(c.width or 0, widths[i - 1] + 2, 8), 60)
    ws.freeze_panes = "A2"
    ws.auto_filter.ref = f"A1:{get_column_letter(len(cols))}{max(1, len(rows) + 1)}"
    ws.sheet_view.zoomScale = 100
    bio = io.BytesIO()
    wb.save(bio)
    return bio.getvalue()


# ------------------------------------------------------------------- row builders (whitelists, from list rows)

def device_rows(devs: list[dict]) -> list[dict]:
    return [{"name": d["name"], "customer": d["customer"], "device_type": d["device_type"], "manufacturer": d["manufacturer"],
             "label": d.get("label"), "host": d["host"], "port": d.get("port"), "crypto_mode": d.get("mode_label"),
             "crypto_mode_source": d.get("mode_source"), "version": d.get("version"), "status": STATUS_WORDS.get(d.get("status"), d.get("status")),
             "next_expiry_days": d.get("next_days"), "managed": d.get("managed"), "found": d.get("found")} for d in devs]


def cert_rows(rows: list[dict]) -> list[dict]:
    out = []
    for c in rows:
        v = c.get("v") or {}
        out.append({"name": c["name"], "customer": c.get("customer"), "common_name": c.get("common_name"),
                    "sans": c.get("sans_list") or [], "scope": SCOPE_WORDS.get(c.get("scope"), ""), "issuer": c.get("issuer_label"), "key_type": c.get("key_type"),
                    "status": STATUS_WORDS.get(c.get("status"), c.get("status")), "not_after": v.get("not_after"),
                    "renew_at": v.get("renew_at"), "first_issued": c.get("first_issued"), "versions": c.get("versions"),
                    "installed_on": [f"{t['device_name']} ({t.get('last_status') or 'not yet'})" for t in c.get("targets") or []]})
    return out


def target_rows(rows: list[dict]) -> list[dict]:
    keys = [c.key for c in DATASETS["targets"][1]]
    out = []
    for r in rows:
        x = {k: r.get(k) for k in keys}
        x["warnings"] = [redact(str(w)) for w in r.get("warnings") or []]
        out.append(x)
    return out


def expiring_rows(items: list[dict], mode_labels: dict) -> list[dict]:
    keys = [c.key for c in DATASETS["expiring"][1]]
    out = []
    for i in items:
        x = {k: i.get(k) for k in keys}
        x["status"] = STATUS_WORDS.get(i.get("status"), i.get("status"))
        x["crypto_mode"] = mode_labels.get(i.get("mode"), i.get("mode") or "")
        x["scope"] = SCOPE_WORDS.get(i.get("scope"), "")
        x["reason"] = redact(str(i.get("reason") or ""))
        out.append(x)
    return out


def audit_rows(rows: list[dict]) -> list[dict]:
    out = []
    for r in rows:
        try:
            det = json.loads(r["detail"]) if r.get("detail") else {}
            det = json.dumps(det, sort_keys=True) if det else ""
        except (TypeError, ValueError):
            det = str(r.get("detail") or "")
        out.append({"id": r["id"], "ts": r["ts"], "actor": r["actor"], "action": r["action"], "subject": r["subject"], "detail": redact(det)})
    return out
