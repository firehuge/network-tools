#!/bin/bash
# Run every e2e suite + page crawl against an isolated temp DATA_DIR and this script's own uvicorn.
# NEVER points ITOPS_DB / E2E_DB at /opt/mmit/data (or any MMIT_LIVE_DATA_DIR).
# Suites may PASS (rc=0), SKIP (rc=0 + "SKIP …"), or FAIL (rc!=0). Summary at end.
set -u
R="$(cd "$(dirname "$0")/.." && pwd)"; cd "$R"
T=${MMIT_TEST_DIR:-}
OWNED_TMP=0
if [ -z "$T" ]; then
  T=$(mktemp -d /tmp/mmit-e2e-XXXXXX); OWNED_TMP=1
fi
case "$(realpath -m "$T")" in
  /opt/mmit/data|/opt/mmit/data/*)
    echo "MMIT isolation: MMIT_TEST_DIR=$T resolves under /opt/mmit/data — refuse to run" >&2
    exit 2
    ;;
esac
mkdir -p "$T/ntp" "$T/cfgfx" "$T/pdufx" "$T/s3stub" "$T/cloudstub"
export MMIT_TEST_DIR=$T MMIT_E2E=1 MMIT_REQUIRE_ISOLATED=1
# every test client is 127.0.0.1: lift the per-address / per-account sign-in lockout (e2e_signin_security.py sets its own values through the settings page)
export MMIT_LOCK_THRESHOLD_ADDRESS=100000 MMIT_LOCK_THRESHOLD_ACCOUNT=1000 MMIT_AUTH_LOG=
export MMIT_PWFILE=$T/initial_admin_password.txt
export E2E_NTP_DIR=$T/ntp E2E_CFG_DIR=$T/cfgfx
export ITOPS_CFG_FIXTURE_DIR=${ITOPS_CFG_FIXTURE_DIR:-$T/cfgfx}
# Isolated harness must not inherit ITOPS_P4=0 / ITOPS_SCANNER=0 from a parent shell
export ITOPS_P4=1 ITOPS_SCANNER=1 ITOPS_RUNNER=1 ITOPS_P4_SECONDS=${ITOPS_P4_SECONDS:-5}
export ITOPS_POLLER=${ITOPS_POLLER:-0}
export ITOPS_DB=$T/itops.db E2E_DB=$T/itops.db
export ITOPS_CLOUD_STUB_DIR=${ITOPS_CLOUD_STUB_DIR:-$T/cloudstub}
export ITOPS_CLOUD_STUB=1
# e2e_servicenow: the server under test may call the in-process ServiceNow mock on http://127.0.0.1 (https stays required otherwise)
export MMIT_SN_ALLOW_LOOPBACK=1
export MMIT_MERAKI_ALLOW_LOOPBACK=1  # e2e_meraki: the http://127.0.0.1 Dashboard API mock (loopback only, tests only)
export MMIT_WEBHOOK_ALLOW_TEST_HTTP=1  # e2e_tenancy: local http://127.0.0.1 webhook receiver (loopback only, tests only)
export ITOPS_CFG_S3_STUB=${ITOPS_CFG_S3_STUB:-$T/s3stub}
export ITOPS_SSVC_STUB_DIR=${ITOPS_SSVC_STUB_DIR:-$T/ssvcstub}
# Full public NIST OSCAL content (tests/fetch_test_content.sh) when cached; else the small bundled fixtures
# (then e2e_grc / e2e_conmon skip with the reason, because PE bulk + inheritance need the real MODERATE baseline).
_TC=${MMIT_TEST_CONTENT:-$HOME/mmit-test-content}
if [ -z "${E2E_CONTENT:-}" ] && [ -s "$_TC/nist/NIST_SP-800-53_rev5_catalog.json" ]; then export E2E_CONTENT=$_TC/nist; fi
export E2E_CONTENT=${E2E_CONTENT:-$R/tests/fixtures/nist}
echo "content: $E2E_CONTENT"
export PYTHONPATH=.${MMIT_EXTRA_PYTHONPATH:+:$MMIT_EXTRA_PYTHONPATH}  # e.g. a playwright venv site-packages for *_browser suites
# Ensure every e2e process auto-patches httpx for CSRF (suites that never import isolation).
SITE_CSRF="$T/site-csrf"
mkdir -p "$SITE_CSRF"
cp -f "$R/tests/mmit_sitecustomize.py" "$SITE_CSRF/sitecustomize.py"
export PYTHONPATH="$SITE_CSRF:$PYTHONPATH"
export MMIT_LIVE_DATA_DIR=${MMIT_LIVE_DATA_DIR:-/opt/mmit/data}

# Free collector ports so we never collide with a live MMIT, other runs, or each other.
# Bind 0.0.0.0 (matching syslogd/flows) and keep all 5 picked ports distinct.
eval "$(.venv/bin/python - <<'PY'
import socket
used = set()
def pick(udp=False, tcp=False):
    for _ in range(200):
        socks = []
        try:
            s0 = socket.socket(socket.AF_INET, socket.SOCK_DGRAM if udp else socket.SOCK_STREAM)
            s0.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            s0.bind(("0.0.0.0", 0)); p = s0.getsockname()[1]; socks.append(s0)
            if p in used: continue
            if udp and tcp:
                s1 = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                s1.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                s1.bind(("0.0.0.0", p)); socks.append(s1)
            used.add(p); return p
        except OSError:
            pass
        finally:
            for s in socks:
                try: s.close()
                except Exception: pass
    raise RuntimeError("could not allocate free collector port")
sp, tp, nf, sf, up = pick(True, True), pick(False, True), pick(True, False), pick(True, False), pick(False, True)
print(f"export ITOPS_SYSLOG_PORT={sp}")
print(f"export ITOPS_SYSLOG_TLS_PORT={tp}")
print(f"export ITOPS_NETFLOW_PORT={nf}")
print(f"export ITOPS_SFLOW_PORT={sf}")
print(f"export E2E_SYSLOG=127.0.0.1:{sp}")
print(f"export E2E_SYSLOG_TLS=127.0.0.1:{tp}")
print(f"export E2E_NETFLOW=127.0.0.1:{nf}")
print(f"export E2E_SFLOW=127.0.0.1:{sf}")
print(f"export E2E_UPDATE_STUB_PORT={up}")
PY
)"
export MMIT_UPDATE_API=http://127.0.0.1:$E2E_UPDATE_STUB_PORT
# SNMP sim only when something actually answers (do not default to a dead 1161)
if [ -z "${E2E_SNMP_SIM:-}" ]; then
  if .venv/bin/python -c "import socket;s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);s.settimeout(0.3);s.sendto(b'\\x30\\x00',('127.0.0.1',1161));s.recvfrom(64)" 2>/dev/null; then
    export E2E_SNMP_SIM=127.0.0.1:1161
  else
    unset E2E_SNMP_SIM || true
  fi
fi
echo "collectors: syslog=$E2E_SYSLOG tls=$E2E_SYSLOG_TLS netflow=$E2E_NETFLOW sflow=$E2E_SFLOW snmp_sim=${E2E_SNMP_SIM:-none}"

.venv/bin/python -c "from tests.isolation import require_isolated; require_isolated(); print('isolation armed', '$T')"

# One test run at a time on this host: pytest + browser E2E running side by side starved each other (and both want :${MMIT_TEST_PORT:-8811}).
if [ "${MMIT_RUNNER_LOCK_HELD:-}" != 1 ]; then exec 9>/tmp/mmit-test-runner.lock; fi
if [ "${MMIT_RUNNER_LOCK_HELD:-}" != 1 ] && ! flock -n 9; then echo "MMIT tests: another run_all / test_all.sh holds /tmp/mmit-test-runner.lock; refusing to run in parallel" >&2; exit 3; fi
# Throwaway TLS fixture for fake devices (e2e_netpatch_browser's fake FortiGate): a per-run test CA + 127.0.0.1 leaf cert.
# Only the isolated test server trusts it (SSL_CERT_FILE = certifi bundle + this CA); product TLS verification stays ON.
mkdir -p "$T/tls"
if openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj "/CN=MMIT E2E Test CA" -keyout "$T/tls/ca.key" -out "$T/tls/ca.pem" \
     -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign" >/dev/null 2>&1 \
   && openssl req -newkey rsa:2048 -nodes -subj "/CN=127.0.0.1" -keyout "$T/tls/leaf.key" -out "$T/tls/leaf.csr" >/dev/null 2>&1 \
   && printf "subjectAltName=IP:127.0.0.1,DNS:localhost\nbasicConstraints=CA:FALSE\nextendedKeyUsage=serverAuth\n" > "$T/tls/leaf.ext" \
   && openssl x509 -req -in "$T/tls/leaf.csr" -CA "$T/tls/ca.pem" -CAkey "$T/tls/ca.key" -CAcreateserial -days 2 -extfile "$T/tls/leaf.ext" -out "$T/tls/leaf.pem" >/dev/null 2>&1; then
  { cat "$(.venv/bin/python -c 'import certifi;print(certifi.where())' 2>/dev/null || echo /etc/ssl/certs/ca-certificates.crt)" 2>/dev/null; cat "$T/tls/ca.pem"; } > "$T/tls/ca-bundle.pem"
  export SSL_CERT_FILE="$T/tls/ca-bundle.pem" E2E_TLS_CERT="$T/tls/leaf.pem" E2E_TLS_KEY="$T/tls/leaf.key"
  echo "tls fixture: per-run test CA under $T/tls (trusted only by the isolated test server)"
else
  echo "tls fixture: openssl failed; suites needing a TLS fake device will SKIP"
fi
server_alive() { [ "$(curl -s -o /dev/null -m 10 -w '%{http_code}' http://127.0.0.1:${MMIT_TEST_PORT:-8811}/login)" = 200 ]; }
server_dead_report() {
  echo "TEST SERVER DIED ($1): http://127.0.0.1:${MMIT_TEST_PORT:-8811}/login stopped answering. Remaining suites NOT RUN (no cascade of connection-refused failures)."
  echo "  last lines of $T/server.log:"; tail -n 25 "$T/server.log" 2>/dev/null | sed 's/^/    | /' | cut -c1-240
}
bash tests/dev_server.sh
for i in $(seq 1 90); do
  [ -s "$MMIT_PWFILE" ] && [ "$(curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:${MMIT_TEST_PORT:-8811}/login)" = 200 ] && break
  sleep 1
done
if [ ! -s "$MMIT_PWFILE" ]; then
  echo "MMIT isolation: test server failed to write password file under $T" >&2
  pkill -f "uvicorn app.main:app --port ${MMIT_TEST_PORT:-8811}" 2>/dev/null || true
  exit 2
fi
# Isolated defaults: approvals off; clear MSP alert sinks so suites that refuse sinks stay green
.venv/bin/python - <<PY
import sqlite3, os
c=sqlite3.connect(os.environ["E2E_DB"])
c.execute("INSERT INTO settings(k,v) VALUES('approvals_enforce','off') ON CONFLICT(k) DO UPDATE SET v='off'")
for k in ("webhook_url","splunk_hec_url","smtp_host","alert_emails","sms_hook_url","oncall_webhook_url"):
    c.execute("INSERT INTO settings(k,v) VALUES(?, '') ON CONFLICT(k) DO UPDATE SET v=''", (k,))
try: c.execute("UPDATE webhooks SET active=0")
except Exception: pass
c.commit()
PY

SUITES="e2e_isolation_guard e2e_nav e2e_nav_gate e2e_monlist e2e_cfgstore e2e_netcfg_auth e2e_cfgcopy e2e_projects_tenancy e2e_cloud_tenancy e2e_finance_tenancy e2e_setup_assign e2e_poam e2e_netcfg_edit e2e_vendors e2e_fwretrieve e2e_oncall_tenancy e2e_test e2e_p3 e2e_lib e2e_snmp e2e_tc e2e_forms e2e_remed e2e_cis e2e_netcfg e2e_fwrules e2e_syslog e2e_kb e2e_oncall e2e_pam e2e_backups e2e_status e2e_topo e2e_dcim e2e_ntp e2e_grc e2e_conmon e2e_approvals e2e_tenancy e2e_tenancy_foundation e2e_sso e2e_vulnscan e2e_selfbackup e2e_licenses e2e_flows e2e_siemx e2e_dcimx e2e_ipamx e2e_sbom e2e_mobile e2e_lists e2e_stigview e2e_mir e2e_stigview_rules e2e_lifecycle e2e_stig_carry e2e_stig_official_import e2e_linux_scap e2e_linux_evidence e2e_linux_remediation e2e_linux_fips e2e_linux_scap_followups e2e_device_remed_loop e2e_guided_ux e2e_tenancy_kb e2e_tenancy_status_backups e2e_siteinfo e2e_ipsec e2e_pfsense_ipsec e2e_certs_tenancy e2e_eol_dashboard e2e_setup_checklist e2e_customer_report e2e_update_check e2e_cve_posture e2e_security e2e_csrf_smoke e2e_upload_limits e2e_login_form_body e2e_browser_forms e2e_mfa_enforce e2e_snmpv3 e2e_hw_os_eol e2e_custdir e2e_vuln_scan_opt_in e2e_contacts_global e2e_cis_attest e2e_ux_polish e2e_itil_change e2e_authz_matrix e2e_ux_polish2 e2e_norole_portal e2e_tenant_operator_flow e2e_alert_scope e2e_harden e2e_bod2604 e2e_remedpolicy e2e_logretention e2e_auditlog e2e_bod2602 e2e_cisextras e2e_timezone e2e_evidencepkg e2e_apiread e2e_tbm e2e_assetprop e2e_certauto e2e_netpatch_browser e2e_update_progress_browser e2e_ui_redesign_browser e2e_agent_wizard_browser e2e_monitoring_noc_browser e2e_monitoring_batch2_browser e2e_ticketing_itil_browser e2e_itsm_phase2_browser e2e_enterprise_qol_browser e2e_finance_procurement_browser e2e_projects_proposals_browser e2e_people_hr_browser e2e_compliance_pack_browser e2e_isso_one_minute e2e_signin_security e2e_forgot_reset e2e_csp_browser e2e_reminders e2e_servicenow e2e_repsched e2e_ocr"
SUITES="$SUITES e2e_api_quality"
SUITES="$SUITES e2e_meraki"
fail=0; pass_n=0; skip_n=0; fail_n=0
# B-70 nav guard first: unit level, no login, seconds. A page with no menu home, a menu that grew or a visible internal id (B-20, E-01) fails here before the slow suites run.
mkdir -p "$T/unit/test_nav_guard"; nav_out=$(PYTHONPATH=. MMIT_TEST_DIR=$T/unit/test_nav_guard ITOPS_DB=$T/unit/test_nav_guard/unit.db E2E_DB=$T/unit/test_nav_guard/unit.db timeout 300 .venv/bin/python tests/test_nav_guard.py 2>&1); nav_rc=$?
if [ "$nav_rc" = 0 ]; then pass_n=$((pass_n+1)); echo "nav_guard: PASS | $(echo "$nav_out" | grep -c '^XFAIL G') expected-fail gate(s) (ratchet: B-70) | $(echo "$nav_out" | tail -1 | cut -c1-60)"
else fail=1; fail_n=$((fail_n+1)); echo "nav_guard: FAIL rc=$nav_rc"; echo "$nav_out" | grep -E '^FAIL|Traceback|Error' | head -8 | sed 's/^/    | /' | cut -c1-300; fi
server_dead=0; notrun_n=0
for s in ${@:-$SUITES}; do
  if [ "$server_dead" = 1 ]; then notrun_n=$((notrun_n+1)); continue; fi
  if ! server_alive; then server_dead=1; fail=1; fail_n=$((fail_n+1)); server_dead_report "before $s"; notrun_n=$((notrun_n+1)); continue; fi
  if ! .venv/bin/python -c "from tests.isolation import require_isolated; require_isolated()"; then
    echo "$s: FAIL BLOCKED by live-data guard"; fail=1; fail_n=$((fail_n+1)); continue
  fi
  # Re-clear sinks before suites that refuse them (e2e_test may re-set webhook_url)
  case "$s" in
    e2e_licenses|e2e_sbom|e2e_vendors|e2e_oncall_tenancy|e2e_alert_scope)
      .venv/bin/python -c "import sqlite3,os;c=sqlite3.connect(os.environ['E2E_DB']);
[c.execute(\"INSERT INTO settings(k,v) VALUES(?, '') ON CONFLICT(k) DO UPDATE SET v=''\",(k,)) for k in ('webhook_url','splunk_hec_url','smtp_host','alert_emails','sms_hook_url','oncall_webhook_url')];
c.commit()" ;;
  esac
  out=$(.venv/bin/python tests/$s.py http://127.0.0.1:${MMIT_TEST_PORT:-8811} 2>&1); rc=$?
  skip_line=$(echo "$out" | grep -E '^SKIP ' | tail -1 || true)
  # Whole-suite skip: skip() exits 0 after printing SKIP and typically has few/no PASS lines, or explicitly skipped before work.
  # Optional mid-suite NOTE/SKIP (e.g. Postgres) with an ALL/PHASE3 finale still counts as PASS.
  finale=$(echo "$out" | tail -1)
  if [ -n "$skip_line" ] && [ "$rc" = 0 ] && ! echo "$finale" | grep -qE 'ALL |PHASE3 |OK$|PASS$'; then
    skip_n=$((skip_n+1))
    echo "$s: SKIP $(echo "$skip_line" | sed 's/^SKIP //' | cut -c1-100)"
  elif [ "$rc" = 0 ]; then
    pass_n=$((pass_n+1))
    echo "$s: PASS $(echo "$out" | grep -c PASS) asserts | $(echo "$finale" | cut -c1-100)"
  else
    fail=1; fail_n=$((fail_n+1))
    echo "$s: FAIL rc=$rc $(echo "$out" | grep -c PASS) pass | $(echo "$finale" | cut -c1-120)"
    echo "$out" | grep -v '^PASS' | tail -6 | sed 's/^/    | /' | cut -c1-240
    server_alive || { server_dead=1; server_dead_report "during $s: that FAIL is the server dying, not necessarily the suite"; }
  fi
done
# Unit tests (tests/test_*.py): each gets its own throwaway DB under the isolated dir.
if [ "${MMIT_SKIP_UNIT:-}" != 1 ] && { [ -z "${1:-}" ] || [ "${MMIT_UNIT:-}" = 1 ]; }; then
  for f in tests/test_*.py; do
    b=$(basename "$f" .py)
    [ "$b" = test_nav_guard ] && continue   # already ran above as the nav_guard preflight
    # Own data folder per unit test: DATA_DIR is the DB's folder, so a unit DB directly under $T seeded its own
    # initial_admin_password.txt (and keys) over the test server's, and the closing crawl could no longer sign in.
    # Server-only switches (MMIT_E2E, the lifted sign-in lockout) stay with the server; a unit test that wants one sets it itself.
    U="$T/unit/$b"; mkdir -p "$U"
    out=$(env -u MMIT_E2E -u MMIT_WEBHOOK_ALLOW_TEST_HTTP -u MMIT_LOCK_THRESHOLD_ADDRESS -u MMIT_LOCK_THRESHOLD_ACCOUNT -u MMIT_PWFILE PYTHONPATH=. MMIT_TEST_DIR=$U ITOPS_DB=$U/unit.db E2E_DB=$U/unit.db timeout 600 .venv/bin/python "$f" 2>&1); rc=$?
    if [ "$rc" = 0 ]; then pass_n=$((pass_n+1)); echo "$b: PASS (unit) | $(echo "$out" | tail -1 | cut -c1-90)"
    else fail=1; fail_n=$((fail_n+1)); echo "$b: FAIL (unit) rc=$rc"; echo "$out" | tail -6 | sed 's/^/    | /' | cut -c1-240; fi
  done
fi
if [ "$server_dead" = 1 ]; then echo "crawl: NOT RUN (test server died)"
else .venv/bin/python tests/crawl.py http://127.0.0.1:${MMIT_TEST_PORT:-8811} "$MMIT_PWFILE" 2>&1 | tee "$T/crawl.out" | tail -3; fi
pkill -f "uvicorn app.main:app --port ${MMIT_TEST_PORT:-8811}" 2>/dev/null || true
echo "SUMMARY pass=$pass_n fail=$fail_n skip=$skip_n not_run=$notrun_n (fail means unexplained/product; skip is env/fixture with reason)"
[ "$OWNED_TMP" = 1 ] && echo "isolated DATA_DIR was $T (left in place for inspection; rm -rf to clean)"
exit $fail
