#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Stamp package.json version and today's build date into gp-log-viewer.html."""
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
html_path = ROOT / "gp-log-viewer.html"
html = stamp_tool_meta(
    html_path.read_text(),
    "GlobalProtect Log Viewer",
    "https://github.com/firehuge/network-tools/tree/main/gp-log-viewer",
)
html_path.write_text(html)
print("stamped", html_path, "v" + package_version())
