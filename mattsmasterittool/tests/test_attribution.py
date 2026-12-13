"""Attribution stays intact: NOTICE carries the original-project credit and the 4(d) keep-this-notice line, README has the
Name & logo use section, /about links the original project, and both release builders ship LICENSE + NOTICE."""
import pathlib
R = pathlib.Path(__file__).resolve().parent.parent
n = (R / "NOTICE").read_text()
assert "Copyright 2026 firehuge" in n and "Original project: MMIT (Matt's Master IT Tool) — https://github.com/firehuge/network-tools" in n and "4(d)" in n
readme = (R / "README.md").read_text()
assert "## Name & logo use" in readme and "section 6" in readme
assert 'id="original-project"' in (R / "app/templates/about.html").read_text() and "https://github.com/firehuge/network-tools" in (R / "app/templates/about.html").read_text()
for s in ("scripts/release.sh", "scripts/build_beta_release.sh"):
    t = (R / s).read_text(); assert " LICENSE " in t and " NOTICE " in t, s
print("ALL ATTRIBUTION PASS")
