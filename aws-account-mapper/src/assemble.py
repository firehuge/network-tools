#!/usr/bin/env python3
"""Assemble src/ into the single-file offline aws-account-mapper.html."""
import datetime
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SRC = ROOT / "src"
SAMPLES = ROOT / "samples" / "msp-demo"
OUT = ROOT / "aws-account-mapper.html"

JS_ORDER = [
    "zip.js",
    "nva.js",
    "parser.js",
    "routes.js",
    "accounts.js",
    "iconpack.js",
    "paths.js",
    "drillviews.js",
    "layout.js",
    "topology.js",
    "highlevel.js",
    "detailviews.js",
    "topology-diagram.js",
    "drawio-data.js",
    "drawio-topology.js",
    "drawio-pages.js",
    "zipwrite.js",
    "visio.js",
    "iac.js",
    "diagram.js",
    "tables.js",
    "exports.js",
    "app.js",
]

def main():
    tpl = (SRC / "index.template.html").read_text(encoding="utf-8")
    css = (SRC / "styles.css").read_text(encoding="utf-8")

    sample_bundles = []
    for f in sorted(SAMPLES.glob("*.json")):
        sample_bundles.append(json.loads(f.read_text(encoding="utf-8")))
    demo_js = "window.EMBEDDED_MSP_DEMO = " + json.dumps(sample_bundles, separators=(",", ":")).replace("</", r"</") + ";"

    js_parts = [demo_js]
    for name in JS_ORDER:
        js_parts.append((SRC / "js" / name).read_text(encoding="utf-8"))
    js_all = "\n\n".join(js_parts)

    build_date = datetime.date.today().isoformat()
    html = (
        tpl.replace("__BUILD_DATE__", build_date)
        .replace("/*__INLINE_CSS__*/", css)
        .replace("/*__INLINE_JS__*/", js_all)
    )
    OUT.write_text(html, encoding="utf-8")
    print(f"Built {OUT} ({len(html):,} bytes)")

if __name__ == "__main__":
    main()
