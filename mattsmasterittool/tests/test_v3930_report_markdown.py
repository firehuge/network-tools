"""Server audit reports render as Markdown on an empty database and preserve existing JSON fields."""
import atexit, os, pathlib, shutil, sys, tempfile

D = tempfile.mkdtemp(prefix="mmit-report-markdown-")
atexit.register(shutil.rmtree, D, ignore_errors=True)
os.environ["ITOPS_DB"] = os.path.join(D, "t.db")
os.environ["DATA_DIR"] = D
for k in ("ITOPS_POLLER", "ITOPS_SCANNER", "ITOPS_RUNNER", "ITOPS_P4"):
    os.environ[k] = "0"
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))

from fastapi import FastAPI
from fastapi.testclient import TestClient
from app.main import app


def main():
    with TestClient(app):
        from app.p4 import grc

        pairs = [
            ("audit_pki_tls_lifecycle", "_pki_tls_audit_markdown"),
            ("audit_identity_zero_trust", "_identity_zero_trust_markdown"),
            ("build_server_readiness_bundle", "_server_readiness_bundle_markdown"),
            ("audit_change_control_cm3", "_change_control_cm3_markdown"),
            ("audit_incident_ir_sla", "_incident_ir_sla_markdown"),
            ("audit_log_retention_au11", "_audit_log_retention_au11_markdown"),
            ("audit_dr_readiness_cp4", "_dr_readiness_cp4_markdown"),
            ("audit_access_review_policy_ac2", "_access_review_policy_ac2_markdown"),
            ("audit_enterprise_server_posture", "_enterprise_server_posture_markdown"),
            ("audit_dcim_physical_power", "_dcim_physical_power_markdown"),
            ("audit_monitoring_availability", "_monitoring_availability_markdown"),
            ("audit_privacy_training_ato", "_privacy_training_ato_markdown"),
            ("audit_api_token_webhook", "_api_token_webhook_markdown"),
            ("audit_vuln_scan_hostkey", "_vuln_scan_hostkey_markdown"),
            ("audit_siem_syslog_forwarding", "_siem_syslog_forwarding_markdown"),
        ]
        assert {m for _, m in pairs} == {n for n in vars(grc) if n.endswith("_markdown") and callable(getattr(grc, n))}
        for producer, renderer in pairs:
            report = getattr(grc, producer)()
            out = getattr(grc, renderer)(report)
            assert isinstance(out, str) and out.startswith("#"), renderer
            summary = report["summary"]
            if producer in (
                "audit_dcim_physical_power", "audit_monitoring_availability", "audit_privacy_training_ato",
                "audit_api_token_webhook", "audit_vuln_scan_hostkey", "audit_siem_syslog_forwarding",
            ):
                count = len(report["findings"])
                assert summary["findings_count"] == count
                assert f"**Findings:** {count} total" in out, renderer
                legacy = dict(report, summary=dict(summary))
                del legacy["summary"]["findings_count"]
                legacy["summary"]["findings_total"] = count
                assert getattr(grc, renderer)(legacy) == out, renderer

        api = FastAPI()
        api.include_router(grc.router)
        grc.user = lambda request: {"username": "operator1", "is_platform_admin": True}
        original_require = grc.require
        grc.require = lambda *args, **kwargs: None
        try:
            client = TestClient(api)
            url = "/api/v1/compliance/monitoring-availability-audit"
            js = client.get(url)
            assert js.status_code == 200, js.text
            s = js.json()["summary"]
            assert s["findings_count"] == s["findings_total"] == len(js.json()["findings"])
            md = client.get(url + "?format=md")
            assert md.status_code == 200, md.text
            assert f"**Findings:** {s['findings_count']} total" in md.text
        finally:
            grc.require = original_require
    print("PASS all 15 server audit reports render as Markdown")


if __name__ == "__main__":
    main()
