#!/usr/bin/env python3
"""Set the release channel in a tree's app/meta.py (used by the public export / release build).

Private source keeps RELEASE_CHANNEL = "Private build". The public export rewrites that line to
"Public Beta" in the staged public tree:
    python3 scripts/set_release_channel.py <staged-public-tree> "Public Beta"
Checks the result and exits non-zero if app/meta.py has no single RELEASE_CHANNEL line.
"""
import re, sys
from pathlib import Path

CHANNELS = ("Private build", "Public Beta")
LINE = re.compile(r'^RELEASE_CHANNEL = "[^"]*"(?:   # .*)?$', re.M)

def main(argv):
    if len(argv) != 3 or argv[2] not in CHANNELS:
        print(__doc__); return 2
    p = Path(argv[1]) / "app" / "meta.py"
    s = p.read_text()
    if len(LINE.findall(s)) != 1:
        print(f"{p}: expected exactly one RELEASE_CHANNEL line", file=sys.stderr); return 1
    p.write_text(LINE.sub(f'RELEASE_CHANNEL = "{argv[2]}"', s, count=1))
    print(p, ': RELEASE_CHANNEL =', repr(argv[2]))
    return 0

if __name__ == "__main__":
    sys.exit(main(sys.argv))
