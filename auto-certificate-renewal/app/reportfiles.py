"""CSV and Excel (.xlsx) files for emailed certificate reports.

Follows the export code in the 1.0 GUI (`app/exporter.py`: explicit column whitelist, formula-injection guard on every
text cell in both formats, Excel text cells forced to string type). Columns here are the same `Col(key, label, kind, width)`
shape, so after the GUI branch merges this module can call `exporter.to_csv / to_xlsx` instead and keep the same API.
"""
from __future__ import annotations

import csv
import io
import re
from dataclasses import dataclass
from datetime import datetime, timezone


@dataclass(frozen=True)
class Col:
    key: str
    label: str
    kind: str = "text"      # text | date | int
    width: int = 0


FORBIDDEN = re.compile(r"(secret|password|passwd|token|api_key|apikey|key_pem|private|creds|cred_|secret_enc|settings|passphrase|hmac)", re.I)

REPORT_COLS = [
    Col("status", "Status"), Col("days_remaining", "Days left", "int"), Col("not_after", "Expires (UTC)", "date"), Col("name", "Certificate"),
    Col("common_name", "Common name"), Col("sans", "All names", width=40), Col("device", "Installed on", width=30), Col("customer", "Customer"),
    Col("device_type", "Device type"), Col("manufacturer", "Manufacturer"), Col("issuer", "Issuer"), Col("key_type", "Key type"),
    Col("fips", "FIPS device"), Col("serial", "Serial"), Col("fingerprint_sha256", "SHA-256 fingerprint", width=40),
    Col("renew_at", "Next renewal (UTC)", "date"), Col("last_deploy_status", "Last deploy"), Col("last_deploy_time", "Last deploy (UTC)", "date"),
    Col("last_verify_result", "Last verify")]
for _c in REPORT_COLS:
    assert not FORBIDDEN.search(_c.key), f"{_c.key} looks like a secret column"


def _text(v) -> str:
    if v is None:
        return ""
    if isinstance(v, (list, tuple, set)):
        return ", ".join(_text(x) for x in v)
    if isinstance(v, bool):
        return "yes" if v else "no"
    return str(v)


def guard(s: str) -> str:
    """CSV / Excel formula-injection guard (= + - @ tab CR)."""
    return "'" + s if s and s[0] in "=+-@\t\r" else s


def _date(v):
    if not v:
        return None
    try:
        d = datetime.fromisoformat(str(v).replace("Z", "+00:00"))
    except ValueError:
        return None
    return d.astimezone(timezone.utc).replace(tzinfo=None) if d.tzinfo else d


def to_csv(cols: list[Col], rows: list[dict]) -> str:
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow([c.label for c in cols])
    for r in rows:
        line = []
        for c in cols:
            v = r.get(c.key)
            if c.kind == "date":
                d = _date(v)
                line.append(d.strftime("%Y-%m-%d %H:%M") if d else guard(_text(v)))
            elif c.kind == "int" and isinstance(v, (int, float)) and not isinstance(v, bool):
                line.append(str(v))
            else:
                line.append(guard(_text(v)))
        w.writerow(line)
    return buf.getvalue()


def to_xlsx(cols: list[Col], rows: list[dict], title: str = "Certificates") -> bytes:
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
                val, n = (d if d else guard(_text(v)) or None), 16
            elif c.kind == "int" and isinstance(v, (int, float)) and not isinstance(v, bool):
                val, n = v, len(str(v))
            else:
                val = guard(_text(v)) or None
                n = len(val or "")
            widths[i] = max(widths[i], n)
            line.append(val)
        ws.append(line)
    for i, c in enumerate(cols, start=1):
        for (cell,) in ws.iter_rows(min_row=2, min_col=i, max_col=i):
            if isinstance(cell.value, datetime):
                cell.number_format = "yyyy-mm-dd hh:mm"
            elif isinstance(cell.value, str):
                cell.data_type = "s"  # never a formula, even if the guard is ever bypassed
        ws.column_dimensions[get_column_letter(i)].width = min(max(c.width or 0, widths[i - 1] + 2, 8), 60)
    ws.freeze_panes = "A2"
    ws.auto_filter.ref = f"A1:{get_column_letter(len(cols))}{max(1, len(rows) + 1)}"
    bio = io.BytesIO()
    wb.save(bio)
    return bio.getvalue()
