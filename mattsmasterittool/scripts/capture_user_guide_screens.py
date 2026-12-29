#!/usr/bin/env python3
"""Headless screenshot capture for the MMIT User Guide.

The target address is read ONLY from the environment variable MMIT_GUIDE_BASE_URL.
If it is unset or empty, the script stops with a clear error. No host name is stored
in this file, and the address is never printed.

Screenshots go to docs/user-guide/img/ and are git-ignored. The chapters refer to them
with text markers such as "[Screenshot: ...]", and the release build places the images.
Use the public MMIT demo host with demo data, never a lab server.

The demo signs a browser in automatically, but only when the User-Agent looks like a
normal browser. Headless Chromium says "HeadlessChrome", which the demo treats as a bot,
so this script sends a plain desktop browser User-Agent.

Before each screenshot the script checks the visible page text. If the page shows the
maintainer's last name, a known lab address, or the target host name, the screenshot is
not saved and the script reports the file name only.

Playwright is optional. If it is not installed, the script says so and exits.
Install it with: pip install playwright && python -m playwright install chromium

Usage: MMIT_GUIDE_BASE_URL=... python scripts/capture_user_guide_screens.py [--dry-run] [--part5-6]
"""
import argparse
import os
import re
import sys
from pathlib import Path
from urllib.parse import urljoin, urlsplit

ROOT = Path(__file__).resolve().parent.parent
IMG_DIR = ROOT / "docs" / "user-guide" / "img"
ENV_NAME = "MMIT_GUIDE_BASE_URL"
BROWSER_UA = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0 Safari/537.36"

# (output file name, path on the site)
SHOTS = [
    ("login.png", "/login"),
    ("first-admin.png", "/setup/first-admin"),
    ("home.png", "/"),
]

# Part V and Part VI pages. (file name, path, text the page must contain or None)
PART56_SHOTS = [
    ("p5-server-patching.png", "/patching", "Server patching"),
    ("p5-software-inventory.png", "/software", "Software inventory"),
    ("p5-aws-cloud-posture.png", "/cloud/aws/posture", "AWS cloud posture"),
    ("p5-azure-cloud-posture.png", "/cloud/azure/posture", "Azure cloud posture"),
    ("p5-gcp-cloud-posture.png", "/cloud/gcp/posture", "GCP cloud posture"),
    ("p5-multicloud-posture.png", "/compliance/cloud-posture", "Multi-Cloud Posture Evaluator"),
    ("p5-sbom-vendor-risk.png", "/sbom", "Software & vendor risk"),
    ("p5-lifecycle-eol-dashboard.png", "/assets/lifecycle/eol", "CMDB lifecycle / EOL"),
    ("p5-eol-risk-radar.png", "/assets/eol-radar", "Risk Radar"),
    ("p5-lifecycle-settings.png", "/settings/lifecycle", "Lifecycle settings"),
    ("p6-backup-and-restore.png", "/settings/backup", "backup, restore"),
    ("p6-restore-tests.png", "/backups/restore-tests", "Backup Restore Verification"),
    ("p6-about-updates.png", "/about", "About"),
]

# Built from pieces so the tracked file does not contain the name itself.
# Crop full-page shots that would otherwise include a public URL in a form field or footer list.
# Values are pixels from the top of a 1440-wide capture.
CROP_BOTTOM = {
    "p5-eol-risk-radar.png": 620,
    "p6-about-updates.png": 900,
    "p6-backup-and-restore.png": 1100,
}

LAB_IP = re.compile(r"\b192\.168\.\d{1,3}\.\d{1,3}\b")



def crop_demo_banner(path):
    """Remove the hosted demo banner so the public guide does not show demo mode."""
    from PIL import Image
    im = Image.open(path)
    if im.height < 40 or im.width < 20:
        return
    banner = im.getpixel((10, 4))
    below = im.getpixel((10, 40))
    if banner[2] > banner[0] + 40 and banner[2] > 80 and below != banner:
        # The banner is the blue strip at the top of the hosted demo.
        cut = 0
        for y in range(0, min(80, im.height)):
            px = im.getpixel((10, y))
            if px[2] > px[0] + 40 and px[2] > 80:
                cut = y + 1
            elif cut:
                break
        if 20 <= cut <= 48:
            im.crop((0, cut, im.width, im.height)).save(path)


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
    host = (urlsplit(base).hostname or "").lower()
    if host and host in low:
        return "page shows the target host name"
    return None


def first_link(page, pattern):
    hrefs = page.eval_on_selector_all("a[href]", "els => els.map(e => e.getAttribute('href'))")
    for h in hrefs:
        if h and re.match(pattern, h):
            return h
    return None


def main(argv=None):
    ap = argparse.ArgumentParser(description="Capture user guide screenshots.")
    ap.add_argument("--dry-run", action="store_true", help="list the planned screenshots without opening a browser")
    ap.add_argument("--part5-6", action="store_true", help="capture only the Part V and Part VI screenshots")
    ap.add_argument("--img-dir", default="", help="directory for screenshots (default: docs/user-guide/img)")
    args = ap.parse_args(argv)
    global IMG_DIR
    if args.img_dir:
        IMG_DIR = Path(args.img_dir)

    base = base_url()
    if base is None:
        return 2

    if args.part5_6:
        shots = list(PART56_SHOTS)
    else:
        shots = [(n, p, None) for n, p in SHOTS] + list(PART56_SHOTS)

    if args.dry_run:
        for name, path, _need in shots:
            print(f"would write {(IMG_DIR / name)} from path {path}")
        print(f"would write {(IMG_DIR / 'p5-patch-job.png')} from the first job on /patching")
        print(f"would write {(IMG_DIR / 'p5-lifecycle-preview.png')} from the first asset lifecycle page")
        return 0

    try:
        from playwright.sync_api import sync_playwright
    except ImportError:
        print("Playwright is not installed; screenshot capture is optional. "
              "Install it with: pip install playwright && python -m playwright install chromium", file=sys.stderr)
        return 3

    IMG_DIR.mkdir(parents=True, exist_ok=True)
    problems = 0
    try:
        with sync_playwright() as pw:
            browser = pw.chromium.launch()
            context = browser.new_context(viewport={"width": 1440, "height": 900}, user_agent=BROWSER_UA)
            page = context.new_page()
            # Open the home page first so the demo can start a session.
            page.goto(base, wait_until="networkidle")

            plan = [(n, p, need) for n, p, need in shots]

            def capture(name, path, need):
                nonlocal problems
                page.goto(urljoin(base, path.lstrip("/")), wait_until="networkidle")
                landed = urlsplit(page.url).path
                text = page.inner_text("body")
                if landed.startswith("/login"):
                    print(f"skipped {name}: the site asked for sign-in")
                    problems += 1
                    return
                if need and need.lower() not in text.lower():
                    print(f"skipped {name}: page did not show the expected heading (landed on {landed})")
                    problems += 1
                    return
                why = page_problem(text + " " + page.content(), base)
                if why:
                    print(f"skipped {name}: {why}")
                    problems += 1
                    return
                page.screenshot(path=str(IMG_DIR / name), full_page=True)
                crop_demo_banner(IMG_DIR / name)
                if name in CROP_BOTTOM:
                    from PIL import Image
                    im = Image.open(IMG_DIR / name)
                    im.crop((0, 0, im.width, min(CROP_BOTTOM[name], im.height))).save(IMG_DIR / name)
                print(f"wrote {(IMG_DIR / name)}")

            for name, path, need in plan:
                capture(name, path, need)

            page.goto(urljoin(base, "patching"), wait_until="networkidle")
            job = first_link(page, r"^/patching/jobs/\d+")
            if job:
                capture("p5-patch-job.png", job, "Patch job")
            else:
                print("skipped p5-patch-job.png: no patch job is listed")
            page.goto(urljoin(base, "assets/lifecycle/eol"), wait_until="networkidle")
            asset = first_link(page, r"^/assets/[1-9]\d*/lifecycle$")
            if asset:
                capture("p5-lifecycle-preview.png", asset, "Vendor lifecycle")
            else:
                print("skipped p5-lifecycle-preview.png: no asset is listed")
            browser.close()
    except Exception as exc:  # never echo the address, which may appear in the error text
        print(f"Screenshot capture failed ({type(exc).__name__}).", file=sys.stderr)
        return 1
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
