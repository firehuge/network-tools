"""Refuse test/e2e processes that would read or write the live MMIT data directory.

Production installs under /opt/mmit/data are fine. Automated tests must set an
explicit isolated DATA_DIR / ITOPS_DB (typically under /tmp) and export MMIT_E2E=1.
"""
from __future__ import annotations
import os, sys

# Default live install roots. Extra paths via MMIT_LIVE_DATA_DIRS (os.pathsep-separated).
_DEFAULT_LIVE = ("/opt/mmit/data",)


def live_data_dirs() -> list[str]:
    extra = os.environ.get("MMIT_LIVE_DATA_DIRS", "")
    out = list(_DEFAULT_LIVE)
    if extra:
        out.extend(p for p in extra.split(os.pathsep) if p.strip())
    # Also honor an explicit single override
    one = os.environ.get("MMIT_LIVE_DATA_DIR", "").strip()
    if one:
        out.append(one)
    # Dedupe by realpath when possible
    seen, uniq = set(), []
    for p in out:
        try:
            rp = os.path.realpath(p)
        except OSError:
            rp = os.path.abspath(p)
        if rp not in seen:
            seen.add(rp); uniq.append(rp)
    return uniq


def _realpath(p: str) -> str:
    return os.path.realpath(os.path.abspath(p))


def is_live_path(path: str) -> bool:
    """True if path is the live data dir, or a file/subdir inside it."""
    if not path:
        return False
    try:
        rp = _realpath(path)
    except OSError:
        rp = os.path.abspath(path)
    for live in live_data_dirs():
        if rp == live or rp.startswith(live + os.sep):
            return True
    return False


def check_data_dir(data_dir: str, *, label: str = "DATA_DIR") -> None:
    """Raise SystemExit with a clear message if data_dir points at live storage."""
    if not data_dir:
        raise SystemExit(f"MMIT isolation: {label} is empty — refuse to run")
    if is_live_path(data_dir):
        raise SystemExit(
            f"MMIT isolation: {label}={data_dir!r} resolves under a live install "
            f"({', '.join(live_data_dirs())}). Refusing to run. "
            f"Use an isolated temp DATA_DIR (e.g. mktemp -d) and set ITOPS_DB / E2E_DB there."
        )


def check_db_path(db_path: str, *, label: str = "ITOPS_DB") -> None:
    if not db_path:
        raise SystemExit(f"MMIT isolation: {label} is empty — refuse to run")
    check_data_dir(os.path.dirname(os.path.abspath(db_path)), label=label)


def require_e2e_isolated() -> None:
    """Call from e2e / run_all / test uvicorn. Requires explicit isolated paths."""
    if os.environ.get("MMIT_E2E", "") != "1" and os.environ.get("MMIT_REQUIRE_ISOLATED", "") != "1":
        # Production / normal server start: no-op
        return
    db = os.environ.get("ITOPS_DB") or os.environ.get("E2E_DB")
    test_dir = os.environ.get("MMIT_TEST_DIR") or os.environ.get("MMIT_DATA_DIR")
    if not db:
        raise SystemExit(
            "MMIT isolation: MMIT_E2E=1 requires explicit ITOPS_DB (or E2E_DB) pointing at an isolated database"
        )
    if not test_dir:
        # Derive from DB parent; still must not be live
        test_dir = os.path.dirname(os.path.abspath(db))
    check_db_path(db, label="ITOPS_DB/E2E_DB")
    check_data_dir(test_dir, label="MMIT_TEST_DIR/DATA_DIR")
    # If both set, they must agree on the same data root (or test_dir contain the db)
    db_dir = os.path.dirname(os.path.abspath(db))
    if _realpath(db_dir) != _realpath(test_dir) and not _realpath(db).startswith(_realpath(test_dir) + os.sep):
        # Allow DB file directly inside test_dir; otherwise warn-hard-fail if test_dir is unrelated live-safe but mismatched
        if not _realpath(db_dir).startswith(_realpath(test_dir) + os.sep) and _realpath(db_dir) != _realpath(test_dir):
            raise SystemExit(
                f"MMIT isolation: ITOPS_DB dir {db_dir!r} is not under MMIT_TEST_DIR {test_dir!r}"
            )


def guard_app_data_dir(data_dir: str) -> None:
    """Used by app.db when MMIT_E2E / MMIT_REQUIRE_ISOLATED is set."""
    if os.environ.get("MMIT_E2E") == "1" or os.environ.get("MMIT_REQUIRE_ISOLATED") == "1":
        check_data_dir(data_dir, label="DATA_DIR")
