#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Splice style.css + core.js + render.js + decom.js + app.js + decom-ui.js (+ embedded synthetic demo config) into pan-flowmapper.html."""
from pathlib import Path
import json, os, re

from datetime import datetime
from zoneinfo import ZoneInfo

def package_version():
    return json.loads((ROOT / "package.json").read_text())["version"]

def build_date():
    return datetime.now(ZoneInfo("America/Chicago")).strftime("%Y-%m-%d")

_META = re.compile(r"<!-- tool-meta -->.*?<!-- /tool-meta -->", re.S)

def stamp_tool_meta(html, name, url, version=None, date=None):
    """Refresh the footer block and replace @@TOOL_VERSION@@ / @@BUILD_DATE@@ anywhere."""
    version = version or package_version()
    date = date or build_date()
    block = (
        "<!-- tool-meta -->\n"
        f'<footer class="tool-meta" id="tool-meta">'
        f"<span>{name} v{version} · built {date}</span>"
        ' <span aria-hidden="true">·</span> '
        f'<a href="{url}">Get the latest version</a>'
        ' <span aria-hidden="true">·</span> '
        "<span>Provided AS IS, without warranty. Use at your own risk.</span>"
        ' <span aria-hidden="true">·</span> '
        '<a href="https://github.com/firehuge/network-tools/blob/main/LEGAL.md">Legal</a>'
        "</footer>\n"
        "<!-- /tool-meta -->"
    )
    if _META.search(html):
        html = _META.sub(block, html, count=1)
    elif "@@TOOL_VERSION@@" in html:
        html = html.replace("@@TOOL_VERSION@@", version).replace("@@BUILD_DATE@@", date)
    else:
        raise SystemExit("missing <!-- tool-meta --> markers or @@TOOL_VERSION@@ placeholder")
    if "@@TOOL_VERSION@@" in html or "@@BUILD_DATE@@" in html:
        html = html.replace("@@TOOL_VERSION@@", version).replace("@@BUILD_DATE@@", date)
    if url not in html or "Get the latest version" not in html:
        raise SystemExit("latest-version link missing after stamp")
    return html


SENTINEL_DATE = "0000-00-00"
_FOOTER_DATE = re.compile(r" · built (\d{4}-\d{2}-\d{2})</span>")


def _explicit_build_date():
    """BUILD_DATE=YYYY-MM-DD or SOURCE_DATE_EPOCH (reproducible builds) override everything."""
    if os.environ.get("BUILD_DATE"):
        return os.environ["BUILD_DATE"]
    if os.environ.get("SOURCE_DATE_EPOCH"):
        return datetime.fromtimestamp(int(os.environ["SOURCE_DATE_EPOCH"]), ZoneInfo("America/Chicago")).strftime("%Y-%m-%d")
    return None


def stamp_stable(html, out_path, *args, **kw):
    """stamp_tool_meta with a deterministic build date.

    An explicit BUILD_DATE / SOURCE_DATE_EPOCH wins. Otherwise, if the new output equals the existing file except for its
    build date, the existing date is kept, so rebuilding unchanged sources is byte-identical and CI "up to date" checks
    never fail by date alone. Any real change gets today's date. This does not depend on git history, so the private repo
    and the public network-tools copy stamp the same date.
    """
    d = _explicit_build_date()
    if d:
        return stamp_tool_meta(html, *args, date=d, **kw)
    if SENTINEL_DATE not in html:
        probe = stamp_tool_meta(html, *args, date=SENTINEL_DATE, **kw)
        try:
            old = Path(out_path).read_text()
        except FileNotFoundError:
            old = ""
        m = _FOOTER_DATE.search(old)
        if m and probe.replace(SENTINEL_DATE, m.group(1)) == old:
            return old
    return stamp_tool_meta(html, *args, date=build_date(), **kw)


ROOT = Path(__file__).resolve().parent.parent
B = ROOT / "build"
html = (B / "template.html").read_text()
css = (B / "style.css").read_text()
core = (B / "core.js").read_text()
render = (B / "render.js").read_text()
decom = (B / "decom.js").read_text()
decom_ui = (B / "decom-ui.js").read_text()
app = (B / "app.js").read_text()
demo = (ROOT / "samples" / "fw-multi-vsys.xml").read_text()
if '"@@DEMO_XML@@"' not in app:
    raise SystemExit("app.js is missing the @@DEMO_XML@@ placeholder")
app = app.replace('"@@DEMO_XML@@"', json.dumps(demo).replace("</", "<\\/"), 1)
js = core + "\n" + render + "\n" + decom + "\n" + app + "\n" + decom_ui
if re.search(r"\b(fetch|XMLHttpRequest|WebSocket|EventSource|sendBeacon)\s*\(", js):
    raise SystemExit("network API found in JS; the tool must stay offline")
if "</script" in js.lower():
    raise SystemExit("literal </script in JS")
html = html.replace("<style>\n</style>", "<style>\n" + css + "\n</style>", 1)
html = html.replace("<script>\n</script>", "<script>\n" + js + "\n</script>", 1)
ver = package_version()
engine = re.findall(r'version:\s*"([0-9][^"]*)"', core)
engine_ver = engine[-1] if engine else None
if engine_ver != ver:
    raise SystemExit(f"package.json version {ver} does not match FM.version {engine_ver} in build/core.js")
html = stamp_stable(html, ROOT / "pan-flowmapper.html", "PAN-OS FlowMapper", "https://github.com/firehuge/network-tools/tree/main/flowmapper", ver)
(ROOT / "pan-flowmapper.html").write_text(html)
print("assembled", ROOT / "pan-flowmapper.html", "bytes", len(html), "v"+ver)
