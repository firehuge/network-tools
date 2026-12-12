"""Isolated-suite skip helper. Print SKIP <reason> and exit 0 so run_all tallies skip-with-reason."""
import sys

def skip(reason: str) -> None:
    print(f"SKIP {reason}")
    sys.exit(0)
