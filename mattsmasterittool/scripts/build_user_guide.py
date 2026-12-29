#!/usr/bin/env python3
"""Build the MMIT User Guide PDF from the Markdown chapters in docs/user-guide/.

Output: dist/user-guide/MMIT-User-Guide.pdf (dist/ is git-ignored build output).

The PDF opens with a syllabus (table of contents). Every syllabus entry shows its page
number and links to that page. The PDF also has bookmarks (outline) and a running header
and footer with page numbers.

Engine: ReportLab (pure Python, already an MMIT dependency). Fonts are local files only
(DejaVu, or ReportLab's built-in fonts if DejaVu is missing). Nothing is loaded from the
network.

Appendix D, the Module Index, is filled in from the MODULES list in app/p4/__init__.py.
There is no API endpoint index: the full API spec ships separately as
docs/api/openapi-v1.json and as the mmit-openapi-v1-<version>.json release asset.

Usage: python scripts/build_user_guide.py [--out PATH]
"""
import argparse
import ast
import fnmatch
import html
import os
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
GUIDE_DIR = ROOT / "docs" / "user-guide"
DEFAULT_OUT = ROOT / "dist" / "user-guide" / "MMIT-User-Guide.pdf"
IMG_DIR = GUIDE_DIR / "img"
SCREENSHOTS_PLACED = 0

# Chapter markers and the screenshot file captured for each one.
# Every marker in the chapters must have an entry here or in PROSE_SCREENSHOTS.
SCREENSHOT_FILES = {
    "the first-admin page": "first-admin.png",
    "the home page and menu": "home.png",
    "the sign-in page": "login.png",
    "the firewall rules page with the retrieval list and the analyze form": "p2-firewall-rules.png",
    "an analysis page with the rulebase and recommendations": "p2-firewall-analysis.png",
    "the rule hygiene findings table with severity and remediation columns": "p2-rule-hygiene.png",
    "a sandbox aws check result showing risk levels and findings": "p2-sandbox-aws.png",
    "the compliance hub overview with its tabs": "p2-compliance-hub.png",
    "the proposals and pipeline page with the opportunity list": "p2-proposals.png",
    "the bid / no-bid scorecard with the score and recommendation": "p2-proposal-scorecard.png",
    "the rfp shred tab with extracted requirements": "p2-proposal-shred.png",
    "the pricing and boe tab with the price summary": "p2-proposal-pricing.png",
    "the executive dashboard with decisions waiting and top risks": "p2-executive-dashboard.png",
    "the quarterly board pack list with export links": "p2-board-packs.png",
    "the compliance framework crosswalks page with enabled and disabled badges": "p3-crosswalks.png",
    "a crosswalk detail page with requirement ids and nist 800-53 mappings": "p3-crosswalk-detail.png",
    "a firewall check markdown report with the findings table": "p4-firewall-report.png",
    "the server patching page with the summary, patch groups and server list": "p5-server-patching.png",
    "the software inventory page filtered by software name": "p5-software-inventory.png",
    "a patch job page with its status and captured output": "p5-patch-job.png",
    "the aws cloud posture page with posture targets and latest findings": "p5-aws-cloud-posture.png",
    "the azure cloud posture page with its targets": "p5-azure-cloud-posture.png",
    "the multi-cloud posture evaluator with rollups by provider and control domain": "p5-multicloud-posture.png",
    "the multi-cloud posture page with rollups by provider and control domain": "p5-multicloud-posture.png",
    "the software and vendor risk page with uploaded sboms and vendor risk scores": "p5-sbom-vendor-risk.png",
    "a lifecycle preview with proposed dates and the accept button": "p5-lifecycle-preview.png",
    "the cmdb lifecycle / eol dashboard with status counts": "p5-lifecycle-eol-dashboard.png",
    "the end-of-life risk radar summary cards": "p5-eol-risk-radar.png",
    "the backup and restore page with the warm standby settings": "p6-backup-warm-standby.png",
    "the backup and restore page with the backup list and download form": "p6-backup-and-restore.png",
    "the backup restore verification page with run history": "p6-restore-tests.png",
}
PROSE_SCREENSHOTS = {
    "screenshot of the installer help": ("installer-help.png", "Installer help output (install.sh --help)"),
}
SHOT_MARK = re.compile(r"^\[Screenshot:\s*(.+?)\]\s*$", re.I)
MODULE_INDEX_FILE = "26-module-index.md"
MODULE_INDEX_MARKER = "The module list for this build is inserted here."
PART4_FILE = "15-firewall-and-network-checks.md"

# Syllabus order: (part title, [chapter files]).
SYLLABUS = [
    ("", ["00-title-page.md"]),
    ("Part I. Getting Started", [
        "01-what-is-mmit.md", "02-beta-status.md", "03-install-offline.md",
        "04-first-login.md", "05-navigation.md"]),
    ("Part II. Everyday Workflows", [
        "06-network-and-firewall-engineer.md", "07-cloud-engineer.md",
        "08-compliance-and-grc-analyst.md", "09-proposal-and-capture-manager.md",
        "10-executive-scorecard-viewer.md"]),
    ("Part III. Compliance and Governance", [
        "11-compliance-auditors.md", "12-cert-packs.md", "13-crosswalks.md", "14-exports.md"]),
    ("Part IV. Firewall and Network Checks", ["15-firewall-and-network-checks.md"]),
    ("Part V. Server, Cloud and Lifecycle Checks", ["16-server-cloud-and-lifecycle-checks.md"]),
    ("Part VI. Deployment and Operations", [
        "17-database-local-or-external.md", "18-high-availability.md", "19-backups.md",
        "20-upgrades.md", "21-signed-release-verification.md"]),
    ("Part VII. API Guide", ["22-api-guide.md"]),
    ("Appendices", [
        "23-glossary.md", "24-testing-tiers.md", "25-faq.md", MODULE_INDEX_FILE]),
]


def chapter_files():
    return [f for _part, files in SYLLABUS for f in files]


def slugify(text):
    text = re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-")
    return text or "section"


def read_modules():
    """Read MODULES from app/p4/__init__.py without importing the app."""
    src = (ROOT / "app" / "p4" / "__init__.py").read_text(encoding="utf-8")
    for node in ast.parse(src).body:
        if isinstance(node, ast.Assign) and any(getattr(t, "id", None) == "MODULES" for t in node.targets):
            return list(ast.literal_eval(node.value))
    raise SystemExit("MODULES not found in app/p4/__init__.py")


def module_area(name):
    if name.startswith("fw_enterprise_aws_") or "_aws_" in name and name.startswith("fw_"):
        return "AWS checks"
    if name.startswith("fw_enterprise_cf_") or name.startswith("fw_enterprise_cloudflare"):
        return "Cloudflare DNS checks"
    if name.startswith("fw_enterprise_"):
        return "Enterprise service and platform checks"
    if name.startswith("fw_"):
        return "Firewall and network checks"
    return "Application modules"


AREA_ORDER = [
    "Application modules",
    "Firewall and network checks",
    "Enterprise service and platform checks",
    "AWS checks",
    "Cloudflare DNS checks",
]


def module_index_markdown():
    # Public releases omit modules whose files are held back from release archives,
    # and drop any MODULES name whose app/p4 file is absent. Describe the public module list.
    archive_src = (ROOT / "scripts" / "check_release_archives.py").read_text(encoding="utf-8")
    held = []
    for node in ast.parse(archive_src).body:
        if isinstance(node, ast.Assign) and any(getattr(t, "id", None) == "FORBIDDEN_GLOBS" for t in node.targets):
            held = [pattern for kind, pattern in ast.literal_eval(node.value) if kind == "held-back"]
    if not held:
        raise SystemExit("Held-back module list not found in scripts/check_release_archives.py")
    mods = [
        m for m in read_modules()
        if not any(fnmatch.fnmatch(f"app/p4/{m}.py", pattern) for pattern in held)
        and (ROOT / "app" / "p4" / f"{m}.py").is_file()
    ]
    groups = {}
    for m in mods:
        groups.setdefault(module_area(m), []).append(m)
    lines = [f"This release registers **{len(mods)}** modules.", ""]
    for area in AREA_ORDER + sorted(set(groups) - set(AREA_ORDER)):
        names = sorted(groups.get(area, []))
        if not names:
            continue
        lines += [f"## {area} ({len(names)})", ""]
        lines += [f"- `{n}`" for n in names]
        lines.append("")
    return "\n".join(lines)


def version():
    try:
        return (ROOT / "VERSION").read_text(encoding="utf-8").strip()
    except OSError:
        return ""


# ---------------------------------------------------------------- Markdown parsing

HEADING = re.compile(r"^(#{1,4})\s+(.*?)\s*(?:\{#([A-Za-z0-9_-]+)\})?\s*$")
UL = re.compile(r"^\s*[-*]\s+(.*)$")
OL = re.compile(r"^\s*(\d+)[.)]\s+(.*)$")
IMAGE = re.compile(r"^!\[([^\]]*)\]\(([^)\s]+)\)\s*$")
TABLE_SEP = re.compile(r"^\s*\|?\s*:?-{3,}:?\s*(\|\s*:?-{3,}:?\s*)*\|?\s*$")


def parse_markdown(text):
    """Return a list of blocks: (kind, data)."""
    lines = text.splitlines()
    blocks = []
    i = 0
    para = []

    def flush():
        if para:
            blocks.append(("p", " ".join(s.strip() for s in para)))
            para.clear()

    while i < len(lines):
        line = lines[i]
        s = line.strip()
        if s.startswith("```"):
            flush()
            i += 1
            code = []
            while i < len(lines) and not lines[i].strip().startswith("```"):
                code.append(lines[i])
                i += 1
            blocks.append(("code", "\n".join(code)))
            i += 1
            continue
        if not s:
            flush()
            i += 1
            continue
        m = HEADING.match(s)
        if m:
            flush()
            blocks.append(("h", (len(m.group(1)), m.group(2), m.group(3))))
            i += 1
            continue
        m = IMAGE.match(s)
        if m:
            flush()
            blocks.append(("img", (m.group(1), m.group(2))))
            i += 1
            continue
        if s.startswith("|") and i + 1 < len(lines) and TABLE_SEP.match(lines[i + 1]):
            flush()
            rows = []
            while i < len(lines) and lines[i].strip().startswith("|"):
                if not TABLE_SEP.match(lines[i]):
                    cells = [c.strip() for c in lines[i].strip().strip("|").split("|")]
                    rows.append(cells)
                i += 1
            blocks.append(("table", rows))
            continue
        if s.startswith(">"):
            flush()
            quote = []
            while i < len(lines) and lines[i].strip().startswith(">"):
                quote.append(lines[i].strip()[1:].strip())
                i += 1
            blocks.append(("quote", " ".join(quote)))
            continue
        if UL.match(line) or OL.match(line):
            flush()
            ordered = bool(OL.match(line))
            start = OL.match(line).group(1) if ordered else "1"
            items = []
            while i < len(lines):
                mu, mo = UL.match(lines[i]), OL.match(lines[i])
                if ordered and mo:
                    items.append(mo.group(2))
                elif not ordered and mu:
                    items.append(mu.group(1))
                elif items and lines[i].startswith("  ") and lines[i].strip() and not (mu or mo):
                    items[-1] += " " + lines[i].strip()
                else:
                    break
                i += 1
            blocks.append(("ol", (items, start)) if ordered else ("ul", items))
            continue
        if s.startswith("<!--"):
            flush()
            i += 1
            continue
        para.append(line)
        i += 1
    flush()
    return blocks


def collect_anchors(blocks, stem):
    """Heading anchors for one chapter, in order. Returns list of (level, title, anchor)."""
    out = []
    seen = set()
    for kind, data in blocks:
        if kind != "h":
            continue
        level, title, explicit = data
        base = explicit or f"{stem}--{slugify(title)}"
        anchor = base
        n = 2
        while anchor in seen:
            anchor = f"{base}-{n}"
            n += 1
        seen.add(anchor)
        out.append((level, title, anchor))
    return out


def chapter_stem(fname):
    return Path(fname).stem


def load_chapters(guide_dir=GUIDE_DIR):
    chapters = []
    for part, files in SYLLABUS:
        for fname in files:
            path = guide_dir / fname
            text = path.read_text(encoding="utf-8")
            if fname == "16-server-cloud-and-lifecycle-checks.md":  # Part V generated check lists
                import importlib.util
                spec = importlib.util.spec_from_file_location(
                    "gen_user_guide_checks", ROOT / "scripts" / "gen_user_guide_checks.py"
                )
                gen5 = importlib.util.module_from_spec(spec)
                spec.loader.exec_module(gen5)
                text = gen5.expand(text)
            if fname == MODULE_INDEX_FILE:
                text = text.replace(MODULE_INDEX_MARKER, module_index_markdown())
            if fname == PART4_FILE:
                import importlib.util
                spec = importlib.util.spec_from_file_location(
                    "gen_user_guide_part4", ROOT / "scripts" / "gen_user_guide_part4.py"
                )
                gen = importlib.util.module_from_spec(spec)
                spec.loader.exec_module(gen)
                text = text.replace(gen.PART4_MARKER, gen.render_part4())
            blocks = parse_markdown(text)
            chapters.append({
                "file": fname, "part": part, "blocks": blocks,
                "anchors": collect_anchors(blocks, chapter_stem(fname)),
            })
    return chapters


def syllabus_entries(chapters):
    """Entries the syllabus lists: (level, title, anchor). Level 0 part, 1 chapter, 2 section."""
    entries = []
    last_part = None
    for ch in chapters:
        part = ch["part"]
        if part and part != last_part:
            entries.append((0, part, "part--" + slugify(part)))
        last_part = part
        heads = ch["anchors"]
        if not heads:
            continue
        level, title, anchor = heads[0]
        entries.append((1, title, anchor))
        for lv, t, a in heads[1:]:
            if lv == 2:
                entries.append((2, t, a))
    return entries


# ---------------------------------------------------------------- PDF rendering

def build_pdf(out_path):
    from reportlab.lib import colors
    from reportlab.lib.enums import TA_LEFT
    from reportlab.lib.pagesizes import letter
    from reportlab.lib.styles import ParagraphStyle
    from reportlab.lib.units import inch
    from reportlab.pdfbase import pdfmetrics
    from reportlab.pdfbase.ttfonts import TTFont
    from reportlab.platypus import (
        BaseDocTemplate, Frame, PageTemplate, Paragraph, Spacer, Preformatted, Table,
        TableStyle, PageBreak, Image, KeepTogether, ListFlowable, ListItem, NextPageTemplate,
    )
    from reportlab.platypus.tableofcontents import TableOfContents

    font, bold, mono = "Helvetica", "Helvetica-Bold", "Courier"
    fdir = Path("/usr/share/fonts/truetype/dejavu")
    if (fdir / "DejaVuSans.ttf").is_file():
        pdfmetrics.registerFont(TTFont("GuideSans", str(fdir / "DejaVuSans.ttf")))
        pdfmetrics.registerFont(TTFont("GuideSans-Bold", str(fdir / "DejaVuSans-Bold.ttf")))
        pdfmetrics.registerFont(TTFont("GuideMono", str(fdir / "DejaVuSansMono.ttf")))
        from reportlab.pdfbase.pdfmetrics import registerFontFamily
        registerFontFamily("GuideSans", normal="GuideSans", bold="GuideSans-Bold",
                           italic="GuideSans", boldItalic="GuideSans-Bold")
        font, bold, mono = "GuideSans", "GuideSans-Bold", "GuideMono"

    ver = version()
    navy = colors.HexColor("#1f3a5f")
    grey = colors.HexColor("#555555")

    st = {
        "title": ParagraphStyle("title", fontName=bold, fontSize=30, leading=36, textColor=navy, spaceAfter=14),
        "part": ParagraphStyle("part", fontName=bold, fontSize=24, leading=30, textColor=navy, spaceBefore=120, spaceAfter=12),
        "h1": ParagraphStyle("h1", fontName=bold, fontSize=20, leading=25, textColor=navy, spaceBefore=6, spaceAfter=10),
        "h2": ParagraphStyle("h2", fontName=bold, fontSize=14, leading=18, textColor=navy, spaceBefore=12, spaceAfter=6),
        "h3": ParagraphStyle("h3", fontName=bold, fontSize=12, leading=15, spaceBefore=8, spaceAfter=4),
        "h4": ParagraphStyle("h4", fontName=bold, fontSize=11, leading=14, spaceBefore=6, spaceAfter=3),
        "p": ParagraphStyle("p", fontName=font, fontSize=10.5, leading=14.5, spaceAfter=6, alignment=TA_LEFT),
        "quote": ParagraphStyle("quote", fontName=font, fontSize=10.5, leading=14.5, leftIndent=14,
                                borderPadding=4, textColor=grey, spaceAfter=8),
        "li": ParagraphStyle("li", fontName=font, fontSize=10.5, leading=14.5),
        "code": ParagraphStyle("code", fontName=mono, fontSize=9, leading=12, leftIndent=8,
                               backColor=colors.HexColor("#f2f2f2"), borderPadding=4, spaceAfter=8),
        "cell": ParagraphStyle("cell", fontName=font, fontSize=9, leading=12),
        "cellh": ParagraphStyle("cellh", fontName=bold, fontSize=9, leading=12, textColor=colors.white),
        "caption": ParagraphStyle("caption", fontName=font, fontSize=9, leading=12, textColor=grey, spaceAfter=8),
        "tochead": ParagraphStyle("tochead", fontName=bold, fontSize=20, leading=25, textColor=navy, spaceAfter=10),
        "missing": ParagraphStyle("missing", fontName=font, fontSize=9.5, leading=12, textColor=grey,
                                  borderPadding=6, backColor=colors.HexColor("#f6f6f6"), spaceAfter=8),
    }

    code_re = re.compile(r"`([^`]+)`")
    max_code_cols = max(40, int((letter[0] - 2 * 0.85 * inch - 24) / pdfmetrics.stringWidth("0", mono, 9)))

    def wrap_code(text):
        out = []
        for ln in text.split("\n"):
            while len(ln) > max_code_cols:
                cut = ln.rfind(" ", 0, max_code_cols)
                if cut < max_code_cols // 2:
                    cut = max_code_cols
                out.append(ln[:cut])
                ln = "    " + ln[cut:].lstrip()
            out.append(ln)
        return "\n".join(out)

    bold_re = re.compile(r"\*\*(.+?)\*\*")
    italic_re = re.compile(r"(?<![\*\w])\*([^*\n]+?)\*(?![\*])")
    link_re = re.compile(r"\[([^\]]+)\]\(([^)\s]+)\)")

    def inline(text):
        """Markdown inline -> ReportLab paragraph markup."""
        spans = []

        def keep_code(m):
            spans.append(m.group(1))
            return f"\x00{len(spans) - 1}\x00"

        text = code_re.sub(keep_code, text)
        text = html.escape(text, quote=False)

        def link(m):
            label, target = m.group(1), m.group(2)
            if target.startswith("#"):
                return f'<link href="{html.escape(target)}" color="#1a4f8b">{label}</link>'
            # Repo-relative paths are shown as text; the PDF stays self-contained.
            return f"{label} ({target})"

        text = link_re.sub(link, text)
        text = bold_re.sub(r"<b>\1</b>", text)
        text = italic_re.sub(r"<i>\1</i>", text)

        def restore(m):
            return f'<font face="{mono}" size="9.5">{html.escape(spans[int(m.group(1))], quote=False)}</font>'

        return re.sub(r"\x00(\d+)\x00", restore, text)

    class Heading(Paragraph):
        def __init__(self, text, style, toc=None, anchor=None):
            markup = (f'<a name="{anchor}"/>' if anchor else "") + text
            super().__init__(markup, style)
            self._toc = toc
            self._anchor = anchor

    class GuideDoc(BaseDocTemplate):
        def __init__(self, filename, **kw):
            super().__init__(filename, **kw)
            self.current_chapter = ""

        def beforeDocument(self):
            # multiBuild runs several passes; do not carry the last chapter over.
            self.current_chapter = ""

        def afterFlowable(self, flowable):
            if isinstance(flowable, Heading) and flowable._toc:
                level, title, key = flowable._toc
                if level in (0, 1) and key != "syllabus":
                    self.current_chapter = title
                self.canv.bookmarkPage(key)
                # Add on every pass: multiBuild writes earlier passes to throwaway
                # documents, so only the final pass's outline reaches the file.
                self.canv.addOutlineEntry(title, key, level=level, closed=(level >= 1))
                self.notify("TOCEntry", (level, title, self.page, key))

    page_w, page_h = letter
    margin = 0.85 * inch

    def decorate(canvas, doc, title_page=False):
        canvas.saveState()
        if not title_page:
            canvas.setFont(font, 8.5)
            canvas.setFillColor(grey)
            canvas.drawString(margin, page_h - 0.55 * inch, "MMIT User Guide (BETA)")
            right = doc.current_chapter or ""
            if len(right) > 70:
                right = right[:67] + "..."
            canvas.drawRightString(page_w - margin, page_h - 0.55 * inch, right)
            canvas.setStrokeColor(colors.HexColor("#bbbbbb"))
            canvas.line(margin, page_h - 0.62 * inch, page_w - margin, page_h - 0.62 * inch)
        canvas.setFont(font, 8.5)
        canvas.setFillColor(grey)
        label = f"MMIT {ver} BETA" if ver else "MMIT BETA"
        canvas.drawString(margin, 0.5 * inch, label)
        canvas.drawRightString(page_w - margin, 0.5 * inch, f"Page {canvas.getPageNumber()}")
        canvas.restoreState()

    out_path = Path(out_path)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    doc = GuideDoc(str(out_path), pagesize=letter, leftMargin=margin, rightMargin=margin,
                   topMargin=0.85 * inch, bottomMargin=0.8 * inch,
                   title=f"MMIT User Guide {ver} (BETA)".strip(), author="MMIT project",
                   subject="MMIT user guide, public beta")
    frame = Frame(doc.leftMargin, doc.bottomMargin, doc.width, doc.height, id="main")
    doc.addPageTemplates([
        PageTemplate(id="title", frames=[frame], onPageEnd=lambda c, d: decorate(c, d, title_page=True)),
        PageTemplate(id="body", frames=[frame], onPageEnd=decorate),
    ])

    chapters = load_chapters()
    avail = doc.width
    story = []

    def image_flowable(alt, src, base_dir):
        target = (base_dir / src).resolve()
        allowed = False
        for root in (GUIDE_DIR.resolve(), IMG_DIR.resolve()):
            try:
                target.relative_to(root)
                allowed = True
            except ValueError:
                pass
        if not allowed:
            target = None
        if target is not None and not target.is_file():
            alt_target = (IMG_DIR / Path(src).name).resolve()
            if alt_target.is_file():
                target = alt_target
        if target and target.is_file() and target.suffix.lower() in (".png", ".jpg", ".jpeg"):
            global SCREENSHOTS_PLACED
            SCREENSHOTS_PLACED += 1
            img = Image(str(target))
            scale = min(1.0, avail / img.imageWidth, (7.5 * inch) / img.imageHeight)
            img.drawWidth = img.imageWidth * scale
            img.drawHeight = img.imageHeight * scale
            img.hAlign = "CENTER"
            return [img, Paragraph(inline(alt), st["caption"])]
        return [Paragraph(f"Screenshot not captured yet: {inline(alt)}", st["missing"])]

    def render_blocks(ch, is_title):
        stem_dir = GUIDE_DIR
        anchors = iter(ch["anchors"])
        first_heading = True
        for kind, data in ch["blocks"]:
            if kind == "h":
                level, title, anchor = next(anchors)
                if level == 1:
                    style = st["title"] if is_title else st["h1"]
                    toc_level = 0 if is_title else 1
                else:
                    style = st.get(f"h{min(level, 4)}", st["h3"])
                    toc_level = 2 if level == 2 else None
                toc = (toc_level, title, anchor) if toc_level is not None else None
                if level == 1 and not first_heading:
                    pass
                story.append(Heading(inline(title), style, toc=toc, anchor=anchor))
                if level == 1 and is_title and ver:
                    story.append(Paragraph(f"Version {html.escape(ver)}", st["h3"]))
                first_heading = False
            elif kind == "p":
                shot = screenshot_for_paragraph(data)
                if shot is not None:
                    story.extend(image_flowable(shot[0], shot[1], IMG_DIR))
                else:
                    story.append(Paragraph(inline(data), st["p"]))
            elif kind == "quote":
                story.append(Paragraph(inline(data), st["quote"]))
            elif kind == "code":
                story.append(Preformatted(wrap_code(data), st["code"]))
            elif kind in ("ul", "ol"):
                items_src, start = data if kind == "ol" else (data, None)
                items = [ListItem(Paragraph(inline(it), st["li"]), leftIndent=18) for it in items_src]
                story.append(ListFlowable(items, bulletType="1" if kind == "ol" else "bullet",
                                          start=start, leftIndent=18))
                story.append(Spacer(1, 6))
            elif kind == "img":
                story.extend(image_flowable(data[0], data[1], stem_dir))
            elif kind == "table":
                rows = data
                ncols = max(len(r) for r in rows)
                body = []
                for ri, r in enumerate(rows):
                    r = r + [""] * (ncols - len(r))
                    body.append([Paragraph(inline(c), st["cellh"] if ri == 0 else st["cell"]) for c in r])
                t = Table(body, colWidths=[avail / ncols] * ncols, repeatRows=1)
                t.setStyle(TableStyle([
                    ("BACKGROUND", (0, 0), (-1, 0), navy),
                    ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#bbbbbb")),
                    ("VALIGN", (0, 0), (-1, -1), "TOP"),
                    ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f5f7fa")]),
                ]))
                story.append(t)
                story.append(Spacer(1, 8))

    # Title page
    render_blocks(chapters[0], is_title=True)
    story.append(NextPageTemplate("body"))
    story.append(PageBreak())

    # Syllabus
    toc = TableOfContents()
    toc.dotsMinLevel = 0
    toc.levelStyles = [
        ParagraphStyle("toc0", fontName=bold, fontSize=12, leading=17, leftIndent=0, firstLineIndent=0,
                       spaceBefore=8, textColor=navy),
        ParagraphStyle("toc1", fontName=font, fontSize=10.5, leading=15, leftIndent=16, firstLineIndent=0),
        ParagraphStyle("toc2", fontName=font, fontSize=9.5, leading=13, leftIndent=34, firstLineIndent=0,
                       textColor=colors.HexColor("#333333")),
    ]
    story.append(Heading("Syllabus", st["tochead"], toc=(0, "Syllabus", "syllabus"), anchor="syllabus"))
    story.append(Paragraph("Click an entry to jump to its page.", st["p"]))
    story.append(toc)

    last_part = None
    for ch in chapters[1:]:
        story.append(PageBreak())
        part = ch["part"]
        if part and part != last_part:
            key = "part--" + slugify(part)
            story.append(Heading(html.escape(part), st["part"], toc=(0, part, key), anchor=key))
            story.append(PageBreak())
        last_part = part
        render_blocks(ch, is_title=False)

    doc.multiBuild(story)
    return out_path



def screenshot_for_paragraph(text):
    """Return (caption, filename) when a paragraph is a screenshot placeholder."""
    s = " ".join(text.split())
    m = SHOT_MARK.match(s)
    if m:
        caption = m.group(1).strip()
        name = SCREENSHOT_FILES.get(caption.lower())
        if name:
            return caption, name
        return None
    low = s.lower()
    for prefix, (name, caption) in PROSE_SCREENSHOTS.items():
        if low.startswith(prefix):
            return caption, name
    return None


def page_count(path):
    try:
        import pypdfium2 as pdfium
        pdf = pdfium.PdfDocument(str(path))
        n = len(pdf)
        pdf.close()
        return n
    except ImportError:
        data = Path(path).read_bytes()
        return len(re.findall(rb"/Type\s*/Page[^s]", data))


def main(argv=None):
    ap = argparse.ArgumentParser(description="Build the MMIT User Guide PDF.")
    ap.add_argument("--out", default=str(DEFAULT_OUT), help="output PDF path")
    ap.add_argument("--img-dir", default="", help="directory of captured screenshots (default: docs/user-guide/img)")
    args = ap.parse_args(argv)
    global IMG_DIR, SCREENSHOTS_PLACED
    if args.img_dir:
        IMG_DIR = Path(args.img_dir)
    SCREENSHOTS_PLACED = 0

    missing = [f for f in chapter_files() if not (GUIDE_DIR / f).is_file()]
    if missing:
        print("Missing chapter files: " + ", ".join(missing), file=sys.stderr)
        return 2
    try:
        import reportlab  # noqa: F401
    except ImportError:
        print("ReportLab is not installed; cannot build the user guide PDF.", file=sys.stderr)
        return 3
    out = build_pdf(args.out)
    n = page_count(out)
    try:
        shown = out.relative_to(ROOT)
    except ValueError:
        shown = out
    print(f"Wrote {shown}")
    print(f"Pages: {n}")
    print(f"Screenshots: {SCREENSHOTS_PLACED}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
