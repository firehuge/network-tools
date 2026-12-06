"""CSV / Excel exports for every list: filters, columns, formula-injection guard, real dates, no secrets."""
import csv
import io
import re
from datetime import datetime

import pytest
from fastapi.testclient import TestClient
from openpyxl import load_workbook

from app import exporter as ex
from app.web import create_app

SECRET = "Pa55-w0rd-NEVER-EXPORT"
APIKEY = "LUFRPT1-api-key-NEVER-EXPORT"


@pytest.fixture
def env(cfg, tmp_path):
    app = create_app(cfg, start_scheduler=False)
    c = TestClient(app)
    pw = (tmp_path / "initial_admin_password").read_text().strip()
    c.post("/login", data={"username": "admin", "password": pw}, follow_redirects=False)
    svc = app.state.svc
    svc.add_issuer("lab", "localca", {"days": 30})
    a = svc.add_device("=cmd|calc", "simulated", "192.0.2.10", creds={"password": SECRET, "api_key": APIKEY})
    b = svc.add_device("contoso-web", "simulated", "198.51.100.20")
    svc.db.ex("UPDATE devices SET customer='Acme Corp' WHERE id=?", (a,))
    svc.db.ex("UPDATE devices SET customer='Contoso' WHERE id=?", (b,))
    cid = svc.add_cert("vpn", "lab", "vpn.acme.example")
    tid = svc.add_target("vpn", "=cmd|calc", {"type": "service", "name": "https"}, dry_run=False)
    svc.issue(cid); svc.deploy(tid)
    svc.add_issuer("corp", "localca", {"days": 30})
    return app, c, svc, a, b


def _all_text(resp, fmt):
    if fmt == "csv":
        return resp.text
    wb = load_workbook(io.BytesIO(resp.content))
    return "\n".join(str(v) for ws in wb for row in ws.iter_rows(values_only=True) for v in row if v is not None)


@pytest.mark.parametrize("name", list(ex.DATASETS))
@pytest.mark.parametrize("fmt", ["csv", "xlsx"])
def test_every_list_exports_without_secrets(env, name, fmt):
    app, c, svc, a, b = env
    r = c.get(f"/export/{name}.{fmt}" + ("?within=" if name == "expiring" else ""))
    assert r.status_code == 200, r.text
    assert f"acr-{name}-" in r.headers["content-disposition"] and r.headers["cache-control"] == "no-store"
    text = _all_text(r, fmt)
    assert SECRET not in text and APIKEY not in text and "BEGIN" not in text
    assert ex.DATASETS[name][1][0].label in text  # header row


def test_xlsx_header_frozen_autofilter_widths_and_real_dates(env):
    app, c, svc, a, b = env
    wb = load_workbook(io.BytesIO(c.get("/export/certs.xlsx").content))
    ws = wb.active
    assert ws.freeze_panes == "A2" and ws.auto_filter.ref and ws.auto_filter.ref.startswith("A1:")
    hdr = [x.value for x in ws[1]]
    assert hdr[0] == "Certificate" and ws["A1"].font.bold
    exp = ws.cell(row=2, column=hdr.index("Expires (UTC)") + 1)
    assert isinstance(exp.value, datetime) and "yyyy" in exp.number_format
    assert all(ws.column_dimensions[k].width >= 8 for k in "ABC")


def test_formula_injection_guard_csv_and_xlsx(env):
    app, c, svc, a, b = env
    rows = list(csv.reader(io.StringIO(c.get("/export/devices.csv").text)))
    names = [r[0] for r in rows[1:]]
    assert "'=cmd|calc" in names and "=cmd|calc" not in names
    ws = load_workbook(io.BytesIO(c.get("/export/devices.xlsx").content)).active
    cells = [r[0] for r in ws.iter_rows(min_row=2, values_only=True)]
    assert "'=cmd|calc" in cells
    assert all(ws.cell(row=i, column=1).data_type == "s" for i in range(2, ws.max_row + 1))
    for v in ("=1+1", "+1", "-1", "@SUM(A1)", "\tx", "\rx"):
        assert ex.guard(v).startswith("'")
    assert ex.guard("plain") == "plain" and ex.guard("") == ""


def test_filters_and_columns_are_respected(env):
    app, c, svc, a, b = env
    rows = list(csv.DictReader(io.StringIO(c.get("/export/devices.csv?customer=Contoso").text)))
    assert [r["Device"] for r in rows] == ["contoso-web"]
    r = c.get("/export/devices.csv?cols=customer,name,nonsense")
    assert r.text.splitlines()[0] == "Customer,Device"
    aud = list(csv.DictReader(io.StringIO(c.get("/export/audit.csv?action=device.add").text)))
    assert aud and {x["Action"] for x in aud} == {"device.add"}
    # the export itself is audited without secrets
    last = svc.db.q("SELECT * FROM audit WHERE action='list.export' ORDER BY id DESC LIMIT 1", one=True)
    assert last and "audit.csv" in last["subject"] and SECRET not in (last["detail"] or "")
    assert c.get("/export/nope.csv").status_code == 404 and c.get("/export/devices.pdf").status_code == 404


def test_audit_detail_is_redacted(env):
    app, c, svc, a, b = env
    from app import audit
    audit.record(svc.db, "admin", "test.secret", "x", {"password": "pw-synthetic-NEVER", "note": "ok"})
    text = c.get("/export/audit.csv?action=test.secret").text
    assert "pw-synthetic-NEVER" not in text


def test_no_secret_like_columns_in_any_dataset():
    for name, (_, cols) in ex.DATASETS.items():
        for col in cols:
            assert not ex.FORBIDDEN.search(col.key), (name, col.key)


def test_pages_have_smart_tables_and_download_buttons(env):
    app, c, svc, a, b = env
    for path, name in (("/devices", "devices"), ("/certs", "certs"), ("/bindings", "targets"), ("/reports/expiring?within=", "expiring"), ("/audit", "audit")):
        html = c.get(path).text
        assert f'data-table="{name}"' in html and f"/export/{name}.csv" in html and f"/export/{name}.xlsx" in html, path
        assert 'class="clean' in html and "smart" in html
    assert 'data-table="device-certs"' in c.get(f"/devices/{a}").text
    assert 'data-table="cert-targets"' in c.get("/certs/1").text
