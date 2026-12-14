#!/bin/bash
# Start the test server on :8811 with fixture-backed collectors.
set -u
T=${MMIT_TEST_DIR:-/tmp/p3}; R="$(cd "$(dirname "$0")/.." && pwd)"
export MMIT_E2E=${MMIT_E2E:-1}
export MMIT_LOCK_THRESHOLD_ADDRESS=${MMIT_LOCK_THRESHOLD_ADDRESS:-100000} MMIT_LOCK_THRESHOLD_ACCOUNT=${MMIT_LOCK_THRESHOLD_ACCOUNT:-1000} MMIT_AUTH_LOG=${MMIT_AUTH_LOG-}
export MMIT_REQUIRE_ISOLATED=${MMIT_REQUIRE_ISOLATED:-1}
export MMIT_LIVE_DATA_DIR=${MMIT_LIVE_DATA_DIR:-/opt/mmit/data}
case "$(realpath -m "$T")" in
  /opt/mmit/data|/opt/mmit/data/*)
    echo "MMIT isolation: refusing to start test server with MMIT_TEST_DIR=$T under live /opt/mmit/data" >&2
    exit 2
    ;;
esac
mkdir -p "$T/ntp" "$T/cfgfx" "$T/pdufx" "$T/s3stub" "$T/cloudstub" "$T/fwrfx"
export MMIT_TEST_DIR=$T ITOPS_DB=$T/itops.db E2E_DB=$T/itops.db
export ITOPS_CLOUD_STUB_DIR=${ITOPS_CLOUD_STUB_DIR:-$T/cloudstub}
export ITOPS_CLOUD_STUB=1
export ITOPS_CFG_S3_STUB=${ITOPS_CFG_S3_STUB:-$T/s3stub}
export ITOPS_SSVC_STUB_DIR=${ITOPS_SSVC_STUB_DIR:-$T/ssvcstub}
# Collector ports: prefer values from run_all (free ports); fall back to high defaults
export ITOPS_SYSLOG_PORT=${ITOPS_SYSLOG_PORT:-5514}
export ITOPS_SYSLOG_TLS_PORT=${ITOPS_SYSLOG_TLS_PORT:-6514}
export ITOPS_NETFLOW_PORT=${ITOPS_NETFLOW_PORT:-2055}
export ITOPS_SFLOW_PORT=${ITOPS_SFLOW_PORT:-6343}
cd "$R"
.venv/bin/python -c "from tests.isolation import require_isolated; require_isolated()"
pkill -f "uvicorn app.main:app --port ${MMIT_TEST_PORT:-8811}" 2>/dev/null || true; sleep 1
cd "$R" && \
  MMIT_E2E=1 MMIT_REQUIRE_ISOLATED=1 MMIT_TEST_DIR=$T ITOPS_DB=$T/itops.db \
  MMIT_ENROLL_FAIL_MAX=${MMIT_ENROLL_FAIL_MAX:-1000} ITOPS_POLLER=${ITOPS_POLLER:-0} ITOPS_P4=1 ITOPS_SCANNER=1 ITOPS_RUNNER=1 ITOPS_RUNNER_SECONDS=5 ITOPS_SCANNER_SECONDS=3 ITOPS_P4_SECONDS=3 \
  ITOPS_CFG_FIXTURE_DIR=$T/cfgfx ITOPS_FWR_FIXTURE_DIR=$T/fwrfx \
  ITOPS_SYSLOG_PORT=$ITOPS_SYSLOG_PORT ITOPS_SYSLOG_TLS_PORT=$ITOPS_SYSLOG_TLS_PORT \
  ITOPS_NETFLOW_PORT=$ITOPS_NETFLOW_PORT ITOPS_SFLOW_PORT=$ITOPS_SFLOW_PORT \
  ITOPS_FLOW_FLUSH=1 ITOPS_PDU_FIXTURE_DIR=$T/pdufx \
  ITOPS_DNS_FIXTURE=$T/dns.json ITOPS_BACKUP_FIXTURE_DIR=$R/tests/fixtures/backups \
  ITOPS_TOPO_FIXTURE_DIR=$R/tests/fixtures/topo ITOPS_NTP_DIR=$T/ntp \
  ITOPS_CFG_S3_STUB=$ITOPS_CFG_S3_STUB ITOPS_CLOUD_STUB=$ITOPS_CLOUD_STUB \
  ITOPS_NTP_HELPER=/nonexistent ITOPS_CHRONYC=${ITOPS_CHRONYC:-$R/tests/fixtures/ntp/chronyc} \
  nohup .venv/bin/uvicorn app.main:app --port ${MMIT_TEST_PORT:-8811} > $T/server.log 2>&1 &
sleep 4; tail -1 $T/server.log
