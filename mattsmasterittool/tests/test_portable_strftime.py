"""Windows has no strftime %-d / %-m / %-H (glibc-only flag): such a template renders on Linux and 500s on the Windows install.
Fail if any app source or template uses one."""
import os, re, sys
ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
BAD = re.compile(r"%-[dmHIjyMSUWGgVueklpBbYaAhcxXzZ]")
def test_no_glibc_only_strftime_flags():
    hits = []
    for base, _, files in os.walk(os.path.join(ROOT, "app")):
        for f in files:
            if f.endswith((".py", ".html", ".js", ".txt")):
                p = os.path.join(base, f)
                for n, line in enumerate(open(p, encoding="utf-8", errors="replace"), 1):
                    if "strftime" in line and BAD.search(line): hits.append("%s:%d" % (os.path.relpath(p, ROOT), n))
    assert not hits, hits

if __name__ == "__main__":
    test_no_glibc_only_strftime_flags(); print("PORTABLE STRFTIME OK")
