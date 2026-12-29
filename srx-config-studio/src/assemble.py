#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Build the single offline HTML file from src/ and samples/sample-srx300.conf."""
import json
from pathlib import Path

src = Path(__file__).resolve().parent
root = src.parent
NL = chr(10)
CLOSE = "<" + "/script>"

def read(path):
    return path.read_text(encoding="utf-8")

pkg = json.loads(read(root / "package.json"))
html = read(src / "ui.html")
html = html.replace("<!--ENGINE-->", "<script>" + NL + read(src / "engine.js") + NL + CLOSE)
sample = json.dumps(read(root / "samples" / "sample-srx300.conf")).replace("</", "<" + chr(92) + "/")
html = html.replace("/*SAMPLE*/", "const SAMPLE_CONFIG = " + sample + ";")
idx = html.rindex(CLOSE)
parts = [read(src / f) for f in ["ui_views.js", "ui_pages.js", "ui_pages2.js", "ui_validate.js", "ui_xlsx.js", "ui_edit.js", "ui_main.js"]]
html = html[:idx] + NL + NL.join(parts) + NL + html[idx:]
html = html.replace("@@TOOL_VERSION@@", pkg["version"]).replace("@@BUILD_DATE@@", pkg["buildDate"])
(root / "srx-config-studio.html").write_text(html, encoding="utf-8")
print("built srx-config-studio.html", pkg["version"], pkg["buildDate"], len(html.encode("utf-8")), "bytes")
