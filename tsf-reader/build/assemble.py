#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Splice style.css + unpack-worker.js + app.js into pan-tsf-triage.html."""
from pathlib import Path
import json

from datetime import datetime
from zoneinfo import ZoneInfo
import re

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


ROOT = Path(__file__).resolve().parent.parent
BUILD = ROOT / "build"
html = (ROOT / "pan-tsf-triage.html").read_text()
css = (BUILD / "style.css").read_text()
js = (BUILD / "app.js").read_text()
worker = (BUILD / "unpack-worker.js").read_text()
if '"@@WORKER_JS@@"' not in js:
    raise SystemExit("app.js is missing the @@WORKER_JS@@ placeholder")
js = js.replace('"@@WORKER_JS@@"', json.dumps(worker), 1)
si, se = html.find("<style>"), html.find("</style>")
if si < 0 or se < 0:
    raise SystemExit("style tags missing")
html = html[:si+7] + "\n" + css + "\n" + html[se:]
sci, sce = html.find("<script>"), html.rfind("</script>")
if sci < 0 or sce < 0:
    raise SystemExit("script tags missing")
html = html[:sci+8] + "\n" + js + "\n" + html[sce:]
if "showsens" not in html:
    raise SystemExit("expected #showsens in assembled HTML")
if "btn-cancel" not in html:
    raise SystemExit("expected #btn-cancel in assembled HTML")
html = stamp_tool_meta(html, "PAN Tech-Support Triage", "https://github.com/firehuge/network-tools/tree/main/tsf-reader")
(ROOT / "pan-tsf-triage.html").write_text(html)
print("assembled", ROOT / "pan-tsf-triage.html", "bytes", len(html))
