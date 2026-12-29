#!/usr/bin/env python3
"""Headless screenshot capture for the MMIT User Guide.

The public target address is read ONLY from the environment variable MMIT_GUIDE_BASE_URL.
If it is unset or empty, the script stops with a clear error (except with --local-only).
No host name is stored in this file, and the address is never printed.

Screenshots go to docs/user-guide/img/ and are git-ignored. The chapters refer to them
with text markers such as "[Screenshot: ...]", and the release build places the images.
Use the public MMIT demo host with demo data, never a lab server.

Capture from the public site is read-only: the browser may load pages and follow links.
Requests that would change data are blocked. Detail pages are found by following links
on list pages, so no record IDs are stored.

The demo signs a browser in automatically, but only when the User-Agent looks like a
normal browser. Headless Chromium says "HeadlessChrome", which the demo treats as a bot,
so this script sends a plain desktop browser User-Agent.

With --with-local, the script also starts a temporary local MMIT instance seeded with the
repository's demo data. It uses that instance for the first-admin page, for results that
need a submitted form, and for any page the public site cannot show. See
scripts/user_guide_local.py. Set MMIT_GUIDE_APP_PYTHON to a Python interpreter that has
MMIT's dependencies. --local-only takes every screenshot from the local instance.

Before each screenshot the script checks the visible page text and form values. If the
page shows the maintainer's last name, a known lab address, the target host name or a
secret, the screenshot is not saved and the script reports the file name only.

Playwright is optional. If it is not installed, the script says so and exits.
Install it with: pip install playwright pillow && python -m playwright install chromium

Usage:
  MMIT_GUIDE_BASE_URL=... python scripts/capture_user_guide_screens.py --with-local [--img-dir DIR]
  python scripts/capture_user_guide_screens.py --local-only [--img-dir DIR]
  MMIT_GUIDE_BASE_URL=... python scripts/capture_user_guide_screens.py --dry-run
"""
import argparse
import html
import io
import json
import os
import re
import subprocess
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlencode, urljoin, urlsplit

sys.path.insert(0, str(Path(__file__).resolve().parent))

ROOT = Path(__file__).resolve().parent.parent
IMG_DIR = ROOT / "docs" / "user-guide" / "img"
ENV_NAME = "MMIT_GUIDE_BASE_URL"
BROWSER_UA = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0 Safari/537.36"
MAX_HEIGHT = 1150


@dataclass(frozen=True)
class Shot:
    name: str
    path: str
    need: str | None = None
    # Detail pages: start at path, follow links matching link, then add suffix.
    link: str | None = None
    suffix: str = ""
    # Text or regular expression (on the main content) that shows the page has data.
    content: str | None = None
    reject: str | None = None
    # Start the image at this heading, or end it after this one.
    start: str | None = None
    end: str | None = None
    height: int = MAX_HEIGHT
    local_only: bool = False
    part56: bool = False
    special: str | None = None
    keep_menu: bool = False
    viewport_width: int = 1280


PROP = r"^/proposals/\d+$"

CAPTURES = [
    Shot("installer-help.png", "install/server/install.sh --help", local_only=True, special="installer"),
    Shot("first-admin.png", "/setup/first-admin", "Create platform admin", local_only=True, special="first-admin"),
    Shot("login.png", "/login", "Password", local_only=True, special="login"),
    Shot("home.png", "/", "assets", keep_menu=True, height=900),
    Shot("p2-firewall-rules.png", "/fwrules", "Firewall rules", content=r"Retrieve config", viewport_width=1440),
    Shot("p2-firewall-analysis.png", "/fwrules", "Analysis #", link=r"^/fwrules/\d+$",
         content=r"Recommendations \([1-9]\d*\)"),
    Shot("p2-rule-hygiene.png", "/network/rule-hygiene", "Rule Hygiene Findings",
         content=r"Rule Hygiene Findings \([1-9]\d*\)", start="Rule Hygiene Findings", height=1000),
    Shot("p2-sandbox-aws.png", "/api/v1/network/aws-rds-perimeter-sandbox/audit", "risk_level",
         local_only=True, special="sandbox"),
    Shot("p2-compliance-hub.png", "/compliance/hub", "Compliance", height=1100),
    Shot("p2-proposals.png", "/proposals?view=list", "Proposals & pipeline", content=r"OPP-"),
    Shot("p2-proposal-scorecard.png", "/proposals", "Bid / No-Bid scorecard", link=PROP,
         suffix="?tab=scorecard", content=r"Bid / No-Bid scorecard:\s*\d+%\s*·\s*(Bid|Discuss|No-Bid)"),
    Shot("p2-proposal-shred.png", "/proposals", "Extracted Requirements", link=PROP, suffix="/shred",
         content=r"Extracted Requirements \([1-9]\d*\)", reject=r"No solicitation documents uploaded yet",
         start="Uploaded Documents", height=1000),
    Shot("p2-proposal-pricing.png", "/proposals", "Price Summary", link=PROP, suffix="/price",
         content=r"Grand Total\s*\$\s*(?!0\.00\b)[\d,.]*[1-9]", start="Price Summary", height=920),
    Shot("p2-executive-dashboard.png", "/exec", "Decisions Waiting", content=r"Top Risks", height=1150),
    Shot("p2-board-packs.png", "/exec", "Quarterly Board Pack", content=r"Quarterly Board Pack",
         start="Quarterly Board Pack", height=800, special="board"),
    Shot("p3-crosswalks.png", "/compliance/crosswalks", "Compliance Framework Crosswalks",
         content=r"Enabled|Disabled"),
    Shot("p3-crosswalk-detail.png", "/compliance/crosswalks", "NIST 800-53",
         link=r"^/compliance/crosswalks/[A-Za-z0-9_-]+(\?org=\d+)?$", content=r"Functional Area"),
    Shot("p4-firewall-report.png", "/network/cleartext-pop3-imap-telnet-fw-sec/report.md", "| Target |",
         content=r"Findings", special="markdown"),

    Shot("p5-server-patching.png", "/patching", "Server patching", end="Patch history", height=1500, part56=True, viewport_width=1440),
    Shot("p5-software-inventory.png", "/software", "Software inventory", special="software",
         content=r"[1-9]\d* install rows", part56=True, height=1000),
    Shot("p5-patch-job.png", "/patching", "Patch job", link=r"^/patching/jobs/\d+$",
         content=r"Output", reject=r"Waiting for the agent", part56=True, height=800),
    Shot("p5-aws-cloud-posture.png", "/cloud/aws/posture", "AWS cloud posture", part56=True),
    Shot("p5-azure-cloud-posture.png", "/cloud/azure/posture", "Azure cloud posture", part56=True),
    Shot("p5-multicloud-posture.png", "/compliance/cloud-posture", "Multi-Cloud Posture Evaluator",
         content=r"AWS\s+[1-9]\d*", reject=r"No evaluation run recorded yet", part56=True, start="Rollup by Cloud Provider", height=1150, viewport_width=1600),
    Shot("p5-sbom-vendor-risk.png", "/sbom", "Software & vendor risk", part56=True, height=1100, special="sbom",
         reject=r"No SBOMs uploaded"),
    Shot("p5-lifecycle-preview.png", "/assets/lifecycle/eol", "Accept",
         link=r"^/assets/[1-9]\d*/lifecycle$", content=r"Proposed", part56=True, special="lifecycle"),
    Shot("p5-lifecycle-eol-dashboard.png", "/assets/lifecycle/eol", "CMDB lifecycle / EOL", part56=True, viewport_width=1440),
    Shot("p5-eol-risk-radar.png", "/assets/eol-radar", "Risk Radar", height=680, end="Offline-First EoL Catalog Importer", part56=True),
    Shot("p6-backup-warm-standby.png", "/settings/backup", "backup, restore",
         start="High availability (warm standby)", end="History", height=1000, part56=True),
    Shot("p6-backup-and-restore.png", "/settings/backup", "backup, restore", height=1100, part56=True,
         special="backup"),
    Shot("p6-restore-tests.png", "/backups/restore-tests", "Backup Restore Verification",
         start="Verification Run History", height=900, part56=True),
]

BY_NAME = {s.name: s for s in CAPTURES}

LAB_IP = re.compile(r"\b192\.168\.\d{1,3}\.(?:\d{1,3}|[x*])", re.I)
SECRET = re.compile(
    r"-----BEGIN (?:[A-Z]+ )?PRIVATE KEY-----"
    r"|\bAKIA[0-9A-Z]{16}\b"
    r"|\bgh[pousr]_[A-Za-z0-9]{30,}\b"
    r"|\bmmit_[A-Za-z0-9_-]{32,}\b"
    r"|\bBearer\s+[A-Za-z0-9._~+/-]{20,}"
    r"|\bxox[baprs]-[A-Za-z0-9-]{10,}",
)


def base_url():
    value = os.environ.get(ENV_NAME, "").strip()
    if not value:
        print(f"{ENV_NAME} is not set. Set it to the base address of the site to capture.", file=sys.stderr)
        return None
    parts = urlsplit(value)
    if parts.scheme not in ("http", "https") or not parts.netloc:
        print(f"{ENV_NAME} must be an http or https address.", file=sys.stderr)
        return None
    return value.rstrip("/") + "/"


def page_problem(text, base):
    low = text.lower()
    if ("mc" + "hugh") in low:
        return "page shows a name that must not appear in the guide"
    if LAB_IP.search(text):
        return "page shows a private lab address"
    host = (urlsplit(base).hostname or "").lower() if base else ""
    if host and host in low:
        return "page shows the target host name"
    if SECRET.search(text):
        return "page shows a token or key"
    return None


def visible_problem(page, bases):
    visible = page.inner_text("body")
    fields = page.eval_on_selector_all(
        "input, textarea, select",
        """els => els.map(e => {
            if (e.type === 'hidden') return {text: '', secret: false};
            if (e.tagName === 'SELECT') return {text: e.innerText || '', secret: false};
            const v = e.value || '';
            const shown = !!(e.offsetWidth || e.offsetHeight || e.getClientRects().length);
            return {text: v, secret: shown && e.type === 'password' && v.length > 0};
        })""",
    )
    if any(f["secret"] for f in fields):
        return "page shows a filled password field"
    frames = []
    for frame in page.frames[1:]:
        try:
            frames.append(frame.locator("body").inner_text(timeout=2000))
        except Exception:
            continue
    combined = " ".join([visible, page.content(), *(f["text"] for f in fields), *frames])
    for base in bases:
        if base:
            why = page_problem(combined, base)
            if why:
                return why
    return None


def links(page, pattern, base):
    """Same-site links on the current page whose path matches pattern."""
    hrefs = page.eval_on_selector_all("a[href]", "els => els.map(e => e.getAttribute('href'))")
    origin = urlsplit(base)
    out = []
    for h in hrefs:
        if not h:
            continue
        u = urlsplit(urljoin(page.url, h))
        if (u.scheme, u.netloc) != (origin.scheme, origin.netloc):
            continue
        rel = u.path + ("?" + u.query if u.query else "")
        if re.match(pattern, rel) and rel not in out and not blocked_path(u.path):
            out.append(rel)
    return out


def blocked_path(path):
    return path == "/demo" or path.startswith("/demo/") or path.startswith("/logout")


def request_allowed(method, url, base, local=False):
    u = urlsplit(url)
    if u.scheme in ("data", "blob", "about"):
        return True
    origin = urlsplit(base)
    if (u.scheme, u.netloc) != (origin.scheme, origin.netloc):
        return False
    if blocked_path(u.path):
        return False
    return local or method in ("GET", "HEAD")


def goto(page, base, path):
    if blocked_path(urlsplit(path).path):
        raise ValueError("path is not allowed")
    url = urljoin(base, path.lstrip("/"))
    resp = page.goto(url, wait_until="domcontentloaded", timeout=60000)
    try:
        page.wait_for_load_state("networkidle", timeout=15000)
    except Exception:
        # A page with polling can still be captured once its content has loaded.
        pass
    return resp.status if resp is not None else 0


def main_text(page):
    main = page.locator("main").first
    if main.count():
        return main.inner_text()
    return page.inner_text("body")


def save_text_image(page, text, title, target, bases, width=1000):
    """Render actual command or API output as readable text, labeled with its source."""
    for base in bases:
        why = page_problem(text, base)
        if why:
            return why
    page.set_viewport_size({"width": width, "height": 600})
    page.set_content(
        "<!doctype html><html><head><meta charset='utf-8'><style>"
        "body{margin:0;background:#fff;color:#1f2933;font-family:'DejaVu Sans',sans-serif}"
        "#box{padding:28px 32px}h1{font-size:19px;margin:0 0 16px;font-weight:600}"
        "pre{margin:0;padding:20px;background:#f4f5f7;border:1px solid #d5d9df;border-radius:6px;"
        "font:16px/1.45 'DejaVu Sans Mono',monospace;white-space:pre-wrap;overflow-wrap:break-word;word-break:normal}"
        "</style></head><body><div id='box'><h1>" + html.escape(title) + "</h1><pre>"
        + html.escape(text.rstrip()) + "</pre></div></body></html>"
    )
    page.locator("#box").screenshot(path=str(target))
    return None


def fit_bottom(page, top, bottom):
    """Move a crop boundary up so it does not cut through a table row or heading."""
    cuts = page.evaluate(
        """b => {
          const out=[];
          for (const e of document.querySelectorAll('main tr, main h1, main h2, main h3, main p')) {
            if (!(e.offsetWidth || e.offsetHeight)) continue;
            const r=e.getBoundingClientRect();
            const t=r.top+scrollY, d=r.bottom+scrollY;
            if (t < b && d > b) out.push(t);
          }
          return out;
        }""",
        bottom,
    )
    if cuts:
        cut = int(min(cuts))
        if cut > top + (bottom - top) * 0.7:
            return cut
    return bottom


def crop_image(page, shot, target):
    """Crop to the useful part of the actual page image."""
    from PIL import Image

    if shot.special == "sbom":
        page.locator("main details").evaluate_all(
            "els => els.filter(e => e.querySelector('summary')?.innerText === 'Components').forEach(e => e.open = true)")
    data = page.screenshot(full_page=True, animations="disabled")
    im = Image.open(io.BytesIO(data))
    geo = page.evaluate(
        """([start, end]) => {
          const rect = e => { const r=e.getBoundingClientRect();
            return {top:r.top+scrollY,bottom:r.bottom+scrollY,left:r.left+scrollX,right:r.right+scrollX}; };
          const vis = e => !!(e.offsetWidth || e.offsetHeight || e.getClientRects().length);
          const all = Array.from(document.querySelectorAll('h1,h2,h3,h4')).filter(vis);
          const find = t => t ? all.find(e => e.innerText.trim().toLowerCase().startsWith(t.toLowerCase())) : null;
          const banner=document.querySelector('.demo-banner');
          const main=document.querySelector('main');
          const footer=document.querySelector('footer.site-footer');
          const s=find(start), e=find(end);
          let st=s;
          if (s) { const card=s.closest('.card,section'); if(card && card.getBoundingClientRect().top <= s.getBoundingClientRect().top) st=card; }
          let en=e;
          if (e) { const card=e.closest('.card,section'); if(card) en=card; }
          return {banner:banner&&vis(banner)?rect(banner):null, main:main?rect(main):null,
                  footer:footer&&vis(footer)?rect(footer):null, start:st?rect(st):null, end:en?rect(en):null};
        }""",
        [shot.start, shot.end],
    )
    top = int(round(geo["banner"]["bottom"])) if geo["banner"] else 0
    bottom = im.height
    left, right = 0, im.width
    main = geo["main"]
    viewport = page.viewport_size["width"] if page.viewport_size else im.width
    if main and not shot.keep_menu:
        # Keep the visible browser width; some pages overflow horizontally.
        left = max(0, int(main["left"]) + 1)
        right = min(im.width, viewport)
        if right - left < viewport * 0.6:
            left, right = 0, min(im.width, viewport)
    if geo["footer"] and geo["footer"]["top"] > top + 100:
        bottom = min(bottom, int(geo["footer"]["top"]))
    if geo["start"]:
        top = max(top, int(geo["start"]["top"]) - 12)
    elif main and main["top"] > top and not shot.keep_menu:
        # Drop the search bar on detail pages, keeping the page content.
        top = max(top, int(main["top"]) - 4)
    if geo["end"] and geo["end"]["top"] > top + 100:
        bottom = min(bottom, int(geo["end"]["top"]) - 4)
    if bottom > top + shot.height:
        bottom = fit_bottom(page, top, top + shot.height)
    if shot.special in ("first-admin", "login"):
        card = page.locator("main .card").first
        box = card.bounding_box()
        if box:
            scroll = page.evaluate("scrollY")
            left = max(0, int(box["x"]) - 28)
            right = min(im.width, int(box["x"] + box["width"]) + 28)
            top = max(0, int(box["y"] + scroll) - 28)
            bottom = min(im.height, int(box["y"] + scroll + box["height"]) + 28)
    if bottom <= top:
        top, bottom = 0, min(im.height, shot.height)
    out = im.crop((left, top, right, bottom))
    if shot.special == "sbom":
        # Show the vendor table and the uploaded SBOMs, which are far apart on the page.
        pos = page.evaluate("""() => {
          const hs=Array.from(document.querySelectorAll('main h2'));
          const y=t=>{const h=hs.find(e=>e.innerText.trim()===t); return h?h.getBoundingClientRect().top+scrollY:null;};
          return {vendor:y('Vendor risk'), sbom:y('SBOMs')};
        }""")
        if pos["vendor"] is not None and pos["sbom"] is not None:
            a0 = max(0, int(pos["vendor"]) - 12)
            a1 = a0 + 500
            rows = page.evaluate("""() => {
              const vs=Array.from(document.querySelectorAll("main table tr"))
                .filter(r=>r.querySelector(":scope > td:first-child > b") && r.cells.length>=8);
              if(vs.length>2) return vs[2].getBoundingClientRect().top+scrollY;
              if(vs.length){const last=vs[vs.length-1]; const n=last.nextElementSibling||last; return n.getBoundingClientRect().bottom+scrollY;}
              return null;
            }""")
            if rows:
                a1 = int(rows)
            a1 = min(im.height, a1)
            b0 = max(0, int(pos["sbom"]) - 12)
            limit = int(geo["footer"]["top"]) if geo["footer"] else im.height
            b1 = min(limit, b0 + 600)
            upper = im.crop((left, a0, right, a1)).convert("RGB")
            lower = im.crop((left, b0, right, b1)).convert("RGB")
            out = Image.new("RGB", (upper.width, upper.height + lower.height + 16), (190, 196, 204))
            out.paste(upper, (0, 0))
            out.paste(lower, (0, upper.height + 16))
    out = trim_bottom(out)
    out.save(target)


def trim_bottom(im):
    """Remove large empty areas below the page content."""
    from PIL import ImageChops, Image
    rgb = im.convert("RGB")
    # Use the color at the bottom right as the background.
    bg = rgb.getpixel((max(0, rgb.width - 3), max(0, rgb.height - 3)))
    diff = ImageChops.difference(rgb, Image.new("RGB", rgb.size, bg)).convert("L")
    box = diff.point(lambda v: 255 if v > 12 else 0).getbbox()
    if box and box[3] + 24 < rgb.height - 60:
        return im.crop((0, 0, im.width, box[3] + 24))
    return im


class Runner:
    def __init__(self, context, base, bases, local=None):
        self.context = context
        self.base = base
        self.bases = bases
        self.local = local
        self.page = context.new_page()
        self.prepared = set()

    def evaluate(self, shot):
        page = self.page
        landed = urlsplit(page.url).path
        if landed.startswith("/login") and not (self.local and shot.special == "login"):
            return "the site asked for sign-in"
        text = page.inner_text("body")
        need = shot.need
        if shot.special != "lifecycle" and need and need.lower() not in text.lower():
            return "page did not show the expected heading"
        content = main_text(page)
        if shot.content and not re.search(shot.content, content, re.I):
            return "page does not contain the expected demo data"
        if shot.reject and re.search(shot.reject, content, re.I):
            return "page does not contain the expected demo data"
        if shot.special == "board":
            if not links(page, r"^/exec/board-pack/\d+$", self.base):
                return "no board pack is listed"
        if shot.special == "lifecycle":
            if "/lifecycle/preview/" not in landed:
                return "no lifecycle preview is available"
        return None

    def open_shot(self, shot):
        page = self.page
        if shot.special == "software":
            goto(page, self.base, shot.path)
            names = page.eval_on_selector_all(
                "main table a[href^='/software?']", "els => els.map(e => e.innerText.trim()).filter(Boolean)")
            if not names:
                return "no software is listed"
            chosen = next((n for n in names if "openssl" in n.lower()), names[0])
            status = goto(page, self.base, "/software?" + urlencode({"q": chosen}))
            return f"HTTP {status}" if status >= 400 else self.evaluate(shot)

        if not shot.link:
            status = goto(page, self.base, shot.path)
            return f"HTTP {status}" if status >= 400 else self.evaluate(shot)

        status = goto(page, self.base, shot.path)
        if status >= 400:
            return f"HTTP {status}"
        found = links(page, shot.link, self.base)
        why = "no matching record is listed"
        for link in found[:30]:
            status = goto(page, self.base, link + shot.suffix)
            if status >= 400:
                why = f"HTTP {status}"
                continue
            if shot.special == "lifecycle":
                previews = links(page, "^" + re.escape(urlsplit(link).path) + r"/preview/\d+$", self.base)
                if not previews:
                    why = "no lifecycle preview is available"
                    continue
                status = goto(page, self.base, previews[0])
                if status >= 400:
                    why = f"HTTP {status}"
                    continue
            why = self.evaluate(shot)
            if why is None:
                return None
        return why

    def open_and_save_login(self, shot):
        why = self.open_shot(shot)
        if why:
            print(f"skipped {shot.name}: {why}", flush=True)
            return False
        return self.save_current(shot)

    def save_current(self, shot):
        page = self.page
        why = visible_problem(page, self.bases)
        if why:
            print(f"skipped {shot.name}: {why}")
            return False
        target = IMG_DIR / shot.name
        crop_image(page, shot, target)
        source = "local" if self.local else "demo"
        print(f"wrote {target} ({source})", flush=True)
        return True

    def capture(self, shot):
        try:
            size = {"width": shot.viewport_width, "height": 900}
            if self.page.viewport_size != size:
                self.page.set_viewport_size(size)
            if shot.special == "login":
                if not self.local:
                    return False
                anonymous = new_context(self.context.browser, self.base, local=True)
                try:
                    return Runner(anonymous, self.base, self.bases, local=self.local).open_and_save_login(shot)
                finally:
                    anonymous.close()
            if shot.special == "sandbox":
                return self.capture_sandbox(shot)
            why = self.open_shot(shot)
            if why and self.local:
                prepare_local(self, shot)
                why = self.open_shot(shot)
            if why:
                print(f"skipped {shot.name}: {why}", flush=True)
                return False
            if shot.special == "markdown":
                problem = visible_problem(self.page, self.bases)
                if problem:
                    print(f"skipped {shot.name}: {problem}")
                    return False
                text = self.page.inner_text("body")
                p = self.context.new_page()
                try:
                    why = save_text_image(p, text, "GET " + shot.path, IMG_DIR / shot.name, self.bases, width=1250)
                finally:
                    p.close()
                if why:
                    print(f"skipped {shot.name}: {why}")
                    return False
                print(f"wrote {IMG_DIR / shot.name} ({'local' if self.local else 'demo'})", flush=True)
                return True
            return self.save_current(shot)
        except Exception as exc:  # never echo the address, which may appear in the error text
            debug(exc)
            print(f"skipped {shot.name}: capture error ({type(exc).__name__})", flush=True)
            return False

    def capture_sandbox(self, shot):
        if not self.local:
            return False
        token = self.local.api_token()
        payload = {"region": "us-east-1", "mode": "offline", "db_instances": [
            {"DBInstanceIdentifier": "demo-public-db", "PubliclyAccessible": True,
             "MultiAZ": True, "StorageEncrypted": True},
            {"DBInstanceIdentifier": "demo-private-db", "PubliclyAccessible": False,
             "MultiAZ": False, "StorageEncrypted": True},
        ]}
        resp = self.context.request.post(
            self.local.url(shot.path), data=json.dumps(payload),
            headers={"Authorization": "Bearer " + token, "Content-Type": "application/json"},
            max_redirects=0, timeout=60000,
        )
        if resp.status != 200:
            print(f"skipped {shot.name}: HTTP {resp.status}")
            return False
        data = resp.json()
        if not isinstance(data, dict) or not data.get("results", data.get("findings")):
            print(f"skipped {shot.name}: the API response has no findings")
            return False
        text = json.dumps(data, indent=2)
        p = self.context.new_page()
        try:
            why = save_text_image(p, text, "POST " + shot.path + " — API response", IMG_DIR / shot.name, self.bases)
        finally:
            p.close()
        if why:
            print(f"skipped {shot.name}: {why}")
            return False
        print(f"wrote {IMG_DIR / shot.name} (local)", flush=True)
        return True


def debug(exc):
    if os.environ.get("MMIT_GUIDE_DEBUG") == "1":
        import traceback
        frames = traceback.extract_tb(exc.__traceback__)
        print("  " + " > ".join(f"{Path(f.filename).name}:{f.lineno}" for f in frames), file=sys.stderr)


def first_local(run, path, pattern):
    goto(run.page, run.base, path)
    found = links(run.page, pattern, run.base)
    return found[0] if found else None


def ensure_proposal(run):
    found = first_local(run, "/proposals", PROP)
    if found:
        return found
    run.local.post_form(run.context, "/proposals", "/proposals/new", {
        "name": "DEMO: Network modernization support",
        "customer_name": "Demo Agency Alpha",
        "opp_type": "RFP",
        "est_value": "250000",
    })
    found = first_local(run, "/proposals", PROP)
    if not found:
        raise RuntimeError("could not create a local demo opportunity")
    return found


def prepare_local(run, shot):
    """Create missing results on the throwaway local instance only."""
    loc = run.local
    if loc is None or shot.name in run.prepared:
        return
    run.prepared.add(shot.name)
    n = shot.name
    if n == "p2-proposal-scorecard.png":
        p = ensure_proposal(run)
        criteria = loc.query("SELECT id FROM bd_criteria WHERE active=1 ORDER BY id")
        fields = {f"c_{c['id']}": str(4 if i % 2 == 0 else 3) for i, c in enumerate(criteria)}
        loc.post_form(run.context, p + "?tab=scorecard", p + "/score", fields)
    elif n == "p2-proposal-shred.png":
        p = ensure_proposal(run)
        text = (
            "SECTION C - STATEMENT OF WORK\n"
            "C.3.1 The contractor shall provide a network inventory within 30 days of award.\n"
            "C.3.2 The contractor must encrypt all management connections.\n"
            "C.3.3 The contractor shall deliver a monthly service report.\n"
            "SECTION L - INSTRUCTIONS TO OFFERORS\n"
            "L.4.1 The offeror shall submit a technical volume of no more than 20 pages.\n"
            "L.4.2 The offeror must provide resumes for all key personnel.\n"
            "SECTION M - EVALUATION FACTORS\n"
            "M.2.1 The agency will evaluate the offeror's past performance.\n"
        )
        loc.post_form(run.context, p + "/shred", p + "/shred",
                      {"kind": "RFP", "version": "1.0", "pasted_text": text})
    elif n == "p2-proposal-pricing.png":
        ensure_proposal(run)
    elif n == "p2-firewall-analysis.png":
        csv = (
            "name,from,to,source,destination,service,application,action,enabled,hits,last_hit\n"
            "DEMO-any-admin,outside,inside,any,192.0.2.10,any,any,allow,true,120,\n"
            "DEMO-web,outside,inside,198.51.100.0/24,192.0.2.20,tcp/443,any,allow,true,830,\n"
            "DEMO-unused,inside,outside,192.0.2.0/24,203.0.113.10,tcp/22,any,allow,true,0,\n"
            "DEMO-deny-all,any,any,any,any,any,any,deny,true,10,\n"
        )
        loc.post_form(run.context, "/fwrules", "/fwrules/run", {"fmt": "csv", "text": csv})
    elif n == "p2-board-packs.png":
        goto(run.page, run.base, "/exec")
        if not links(run.page, r"^/exec/board-pack/\d+$", run.base):
            loc.post_form(run.context, "/exec", "/exec/board-pack/create",
                          {"title": "DEMO quarterly board pack"})
    elif n == "p5-multicloud-posture.png":
        org = loc.ensure_org()
        if not loc.query("SELECT id FROM cloud_inv_resources WHERE org_id=? LIMIT 1", (org,)):
            now = time.strftime("%Y-%m-%d %H:%M:%S")
            resources = [
                ("aws", "demo-aws", "us-east-1", "s3_bucket", "demo-private-bucket",
                 {"encrypted": True, "public_access": False, "block_public_access": True}),
                ("aws", "demo-aws", "us-east-1", "s3_bucket", "demo-public-bucket",
                 {"encrypted": True, "public_access": True}),
                ("aws", "demo-aws", "us-east-1", "rds_instance", "demo-db", {"encrypted": False}),
                ("azure", "demo-azure", "eastus", "subscription_admin", "demo-azure-admin", {"mfa_enabled": True}),
                ("azure", "demo-azure", "eastus", "sql_database", "demo-azure-sql", {"encryption_at_rest": False}),
                ("gcp", "demo-gcp", "us-central1", "org_admin", "demo-gcp-admin", {"mfa_enabled": False}),
                ("gcp", "demo-gcp", "us-central1", "cloud_audit_log", "demo-gcp-audit",
                 {"enabled": True, "data_access_enabled": True}),
            ]
            for provider, account, region, kind, rid, tags in resources:
                loc.query(
                    "INSERT INTO cloud_inv_resources(org_id,provider,account_or_project,region,resource_type,"
                    "resource_id,name,state,tags_json,synced_at) VALUES(?,?,?,?,?,?,?,?,?,?)",
                    (org, provider, account, region, kind, rid, rid, "active", json.dumps(tags), now))
        loc.post_form(run.context, "/compliance/cloud-posture", "/compliance/cloud-posture/evaluate", {})
    elif n == "p5-sbom-vendor-risk.png":
        components = [
            {"type": "library", "name": name, "version": version, "purl": f"pkg:pypi/{name}@{version}"}
            for name, version in (("requests", "2.32.3"), ("urllib3", "2.2.3"), ("flask", "3.0.3"))
        ]
        bom = {"bomFormat": "CycloneDX", "specVersion": "1.5", "version": 1,
               "metadata": {"component": {"type": "application", "name": "DEMO inventory service",
                                          "version": "1.0"}},
               "components": components}
        p = run.context.new_page()
        try:
            p.goto(loc.url("/sbom"), wait_until="domcontentloaded")
            form = p.locator('form[action="/sbom/upload"]')
            form.locator("[name=product]").fill("DEMO inventory service")
            form.locator("[name=file]").set_input_files({
                "name": "demo-sbom.json", "mimeType": "application/json",
                "buffer": json.dumps(bom).encode("utf-8"),
            })
            with p.expect_navigation(wait_until="domcontentloaded", timeout=60000):
                form.locator("button").click()
        finally:
            p.close()
    elif n == "p5-lifecycle-preview.png":
        # Prefer the demo Juniper router, whose lifecycle data is bundled with MMIT.
        goto(run.page, run.base, "/assets/lifecycle/eol")
        found = links(run.page, r"^/assets/[1-9]\d*/lifecycle$", run.base)
        rows = loc.query("SELECT id FROM assets WHERE name='DEMO-RTR-WAN'")
        preferred = [f"/assets/{r['id']}/lifecycle" for r in rows]
        target = next((p for p in preferred if p in found), found[0] if found else None)
        if target:
            loc.post_form(run.context, target, target + "/lookup", {})


def capture_installer(context, bases):
    shot = BY_NAME["installer-help.png"]
    r = subprocess.run(["bash", str(ROOT / "install" / "server" / "install.sh"), "--help"],
                       cwd=str(ROOT), capture_output=True, text=True, timeout=30, check=False,
                       env={"PATH": os.environ.get("PATH", ""), "LANG": "C"})
    if r.returncode or not r.stdout.strip():
        print(f"skipped {shot.name}: installer help failed")
        return False
    page = context.new_page()
    try:
        font_lines = r.stdout.splitlines()
        width = min(1800, max(1000, int(max((len(x) for x in font_lines), default=80) * 9.7) + 112))
        why = save_text_image(page, r.stdout, "bash install/server/install.sh --help", IMG_DIR / shot.name, bases, width=width)
    finally:
        page.close()
    if why:
        print(f"skipped {shot.name}: {why}")
        return False
    print(f"wrote {IMG_DIR / shot.name} (installer help)", flush=True)
    return True


def new_context(browser, base, local=False):
    context = browser.new_context(viewport={"width": 1280, "height": 900}, user_agent=BROWSER_UA,
                                  color_scheme="light", service_workers="block")

    def guard(route):
        req = route.request
        if request_allowed(req.method, req.url, base, local=local):
            route.continue_()
        else:
            route.abort()

    context.route("**/*", guard)
    return context


def main(argv=None):
    ap = argparse.ArgumentParser(description="Capture user guide screenshots.")
    ap.add_argument("--dry-run", action="store_true", help="list the planned screenshots without opening a browser")
    ap.add_argument("--part5-6", action="store_true", help="capture only the Part V and Part VI screenshots")
    ap.add_argument("--img-dir", default="", help="directory for screenshots (default: docs/user-guide/img)")
    mode = ap.add_mutually_exclusive_group()
    mode.add_argument("--with-local", action="store_true",
                      help="also start a temporary local MMIT instance for pages the public demo cannot show")
    mode.add_argument("--local-only", action="store_true",
                      help="take all screenshots from a temporary local MMIT instance")
    ap.add_argument("--app-python", default="", help="Python interpreter with MMIT dependencies for the local instance")
    ap.add_argument("--only", action="append", default=[], choices=sorted(BY_NAME), metavar="FILE",
                    help="capture only this screenshot file; may be repeated")
    args = ap.parse_args(argv)
    global IMG_DIR
    if args.img_dir:
        IMG_DIR = Path(args.img_dir)

    base = None
    if not args.local_only:
        base = base_url()
        if base is None:
            return 2
    elif os.environ.get(ENV_NAME, "").strip():
        base = base_url()  # used only to keep that address out of local screenshots

    shots = [s for s in CAPTURES if (not args.part5_6 or s.part56)]
    if args.only:
        shots = [s for s in shots if s.name in args.only]

    if args.dry_run:
        for s in shots:
            src = f"{s.link} found on {s.path}" if s.link else s.path
            where = " (local instance only)" if s.local_only else ""
            print(f"would write {IMG_DIR / s.name} from path {src}{where}")
        return 0

    try:
        from playwright.sync_api import sync_playwright
    except ImportError:
        print("Playwright is not installed; screenshot capture is optional. "
              "Install it with: pip install playwright && python -m playwright install chromium", file=sys.stderr)
        return 3

    import user_guide_local

    IMG_DIR.mkdir(parents=True, exist_ok=True)
    for s in shots:
        (IMG_DIR / s.name).unlink(missing_ok=True)

    done = set()
    try:
        with user_guide_local.termination_cleanup(), sync_playwright() as pw:
            browser = pw.chromium.launch()
            try:
                public = None
                if not args.local_only:
                    public = new_context(browser, base)
                    run = Runner(public, base, [base])
                    # Open the home page first so the demo can start a session.
                    if any(not s.local_only for s in shots):
                        goto(run.page, base, "/")
                    for s in shots:
                        if not s.local_only and run.capture(s):
                            done.add(s.name)

                installer = [s for s in shots if s.special == "installer"]
                remaining = [s for s in shots if s.name not in done and s.special != "installer"]
                use_local = args.with_local or args.local_only
                if installer and use_local:
                    ctx = browser.new_context(color_scheme="light")
                    try:
                        if capture_installer(ctx, [base]):
                            done.add(installer[0].name)
                    finally:
                        ctx.close()

                if remaining and use_local:
                    with user_guide_local.LocalInstance(args.app_python) as loc:
                        ctx = new_context(browser, loc.base, local=True)
                        run = Runner(ctx, loc.base, [base or ""], local=loc)
                        goto(run.page, loc.base, "/setup/first-admin")
                        if "first-admin.png" in [s.name for s in remaining]:
                            s = BY_NAME["first-admin.png"]
                            why = run.open_shot(s)
                            if why:
                                print(f"skipped {s.name}: {why}")
                            elif run.save_current(s):
                                done.add(s.name)
                        remaining = [s for s in remaining if s.name != "first-admin.png"]
                        if remaining:
                            p = run.page
                            p.fill("[name=username]", loc.username)
                            p.fill("[name=name]", "Demo Admin")
                            p.fill("[name=password]", loc.password)
                            p.fill("[name=password2]", loc.password)
                            p.check("[name=mfa_optout]")
                            with p.expect_navigation(wait_until="domcontentloaded", timeout=60000):
                                p.click("button:has-text('Create admin')")
                            if urlsplit(p.url).path.startswith("/setup/"):
                                raise RuntimeError("could not create the local admin")
                            print("local instance: loading demo data", flush=True)
                            loc.seed()
                            for s in remaining:
                                if run.capture(s):
                                    done.add(s.name)
                elif remaining:
                    for s in remaining:
                        if s.local_only:
                            print(f"skipped {s.name}: needs --with-local or --local-only")
            finally:
                browser.close()
    except Exception as exc:  # never echo the address, which may appear in the error text
        debug(exc)
        print(f"Screenshot capture failed ({type(exc).__name__}).", file=sys.stderr)
        return 1
    return 0 if all(s.name in done for s in shots) else 1


if __name__ == "__main__":
    sys.exit(main())
