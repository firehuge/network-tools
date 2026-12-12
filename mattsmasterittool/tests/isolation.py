"""E2E live-data guard. Import and call require_isolated() before touching any DB."""
import os, sys
# Allow `python tests/foo.py` with repo root on path
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from app.isolation import require_e2e_isolated, is_live_path, check_db_path, live_data_dirs  # noqa: E402

def require_isolated():
    """Fail hard unless MMIT_E2E=1 and paths are isolated from live installs."""
    os.environ.setdefault("MMIT_E2E", "1")  # importing this module means we are in a test helper path
    # Force the e2e flag so require_e2e_isolated actually runs
    os.environ["MMIT_E2E"] = "1"
    if not (os.environ.get("ITOPS_DB") or os.environ.get("E2E_DB")):
        raise SystemExit(
            "MMIT isolation: set E2E_DB and ITOPS_DB to an isolated database "
            "(not under /opt/mmit/data). Refusing to run."
        )
    if not os.environ.get("MMIT_TEST_DIR"):
        db = os.environ.get("ITOPS_DB") or os.environ.get("E2E_DB")
        os.environ["MMIT_TEST_DIR"] = os.path.dirname(os.path.abspath(db))
    require_e2e_isolated()

if __name__ == "__main__":
    require_isolated()
    print("PASS isolation ok", os.environ.get("E2E_DB"), os.environ.get("MMIT_TEST_DIR"))

# Auto-mint CSRF for e2e httpx clients (also loaded via sitecustomize in run_all).
try:
    from tests import mmit_sitecustomize  # noqa: F401 — runs _patch on import
except Exception:
    try:
        import mmit_sitecustomize  # noqa: F401
    except Exception:
        pass
