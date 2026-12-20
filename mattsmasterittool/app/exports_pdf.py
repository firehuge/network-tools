"""PDF template for every report (B-12): header band with page numbers on each page, filters, who and when, marking text, repeated table header, zebra rows,
wrapped cells (over 2000 characters end with a pointer to the CSV), footer with version and report key, and a digest of the data rows on the last page.
reportlab only; DejaVu Sans ships in app/static/fonts (offline). Falls back to Helvetica when the font files are missing. Not a tagged PDF: CSV or XLSX is the accessible alternative."""
from __future__ import annotations
import io, os
from xml.sax.saxutils import escape
from reportlab.lib import colors
from reportlab.lib.pagesizes import landscape, letter
from reportlab.lib.styles import ParagraphStyle
from reportlab.lib.units import inch
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.pdfgen import canvas as _canvas
from reportlab.platypus import BaseDocTemplate, Frame, PageTemplate, Paragraph, Spacer, Table, TableStyle

FONT_DIR = os.path.join(os.path.dirname(__file__), "static", "fonts")
CELL_MAX = 2000
_fonts = None

def fonts():
    global _fonts
    if _fonts: return _fonts
    try:
        pdfmetrics.registerFont(TTFont("DejaVuSans", os.path.join(FONT_DIR, "DejaVuSans.ttf"))); pdfmetrics.registerFont(TTFont("DejaVuSans-Bold", os.path.join(FONT_DIR, "DejaVuSans-Bold.ttf")))
        pdfmetrics.registerFontFamily("DejaVuSans", normal="DejaVuSans", bold="DejaVuSans-Bold"); _fonts = ("DejaVuSans", "DejaVuSans-Bold")
    except Exception: _fonts = ("Helvetica", "Helvetica-Bold")
    return _fonts

def fmt_cell(c, v, cap=None):
    if v is None: return ""
    if isinstance(v, bool): return "true" if v else "false"
    if c.type == "money" and isinstance(v, (int, float)): return f"{v:,.2f}"
    if c.type == "int" and isinstance(v, int): return str(v)
    s = str(v); lim = min(CELL_MAX, cap) if cap else CELL_MAX
    return s if len(s) <= lim else s[:lim] + "... (truncated, see CSV)"

def is_landscape(cols): return len(cols) > 6 or sum((c.width or 0) for c in cols) / 72.0 > 7.5

def weights(cols):
    base = {"int": 1.0, "num": 1.0, "money": 1.2, "bool": 0.8, "date": 1.5, "datetime": 2.0}
    return [(c.width / 72.0 if c.width else base.get(c.type, 3.0)) for c in cols]

class _Numbered(_canvas.Canvas):
    """Two-pass canvas: the header and footer say Page X of Y."""
    meta = {}
    def __init__(self, *a, **k): super().__init__(*a, **k); self._saved = []
    def showPage(self): self._saved.append(dict(self.__dict__)); self._startPage()
    def save(self):
        n = len(self._saved)
        for st in self._saved: self.__dict__.update(st); self._chrome(n); super().showPage()
        super().save()
    def _chrome(self, n):
        m = self.meta; f, fb = fonts(); w, h = self._pagesize
        self.setFont(fb, 9)
        _drew_logo = False
        if m.get("logo_path") and os.path.isfile(m["logo_path"]):
            try:
                self.drawImage(m["logo_path"], 0.5 * inch, h - 0.42 * inch, width=0.9 * inch, height=0.22 * inch, preserveAspectRatio=True, mask="auto")
                _drew_logo = True
            except Exception:
                _drew_logo = False
        if not _drew_logo:
            self.drawString(0.5 * inch, h - 0.38 * inch, "MMIT")
        self.drawCentredString(w / 2, h - 0.38 * inch, m["title"][:90]); self.drawRightString(w - 0.5 * inch, h - 0.38 * inch, f"Page {self._pageNumber} of {n}")
        self.setStrokeColor(colors.grey); self.line(0.5 * inch, h - 0.45 * inch, w - 0.5 * inch, h - 0.45 * inch)
        self.setFont(f, 7)
        if m.get("marking"): self.drawCentredString(w / 2, h - 0.2 * inch, m["marking"][:140]); self.drawCentredString(w / 2, 0.22 * inch, m["marking"][:140])
        self.drawString(0.5 * inch, 0.38 * inch, f"MMIT {m['version']} | {m['key']}"); self.drawRightString(w - 0.5 * inch, 0.38 * inch, f"Page {self._pageNumber} of {n}")
        self.line(0.5 * inch, 0.5 * inch, w - 0.5 * inch, 0.5 * inch)

def build(cols, rows, meta) -> bytes:
    """cols: [Col]; rows: [dict by Col.key]; meta: title, key, version, build, filters (list), user, generated_utc, generated_local, count, truncated, marking, digest."""
    f, fb = fonts(); ps = landscape(letter) if is_landscape(cols) else letter; W = ps[0] - inch
    body = ParagraphStyle("b", fontName=f, fontSize=8, leading=9.5); head = ParagraphStyle("h", parent=body, fontName=fb, fontSize=9, leading=10.5)
    note = ParagraphStyle("n", parent=body, fontSize=8, leading=10); right = ParagraphStyle("r", parent=body, alignment=2)
    _Numbered.meta = meta; buf = io.BytesIO()
    doc = BaseDocTemplate(buf, pagesize=ps, leftMargin=0.5 * inch, rightMargin=0.5 * inch, topMargin=0.6 * inch, bottomMargin=0.65 * inch, title=meta["title"], author="MMIT", subject=meta["key"])
    doc.addPageTemplates([PageTemplate(id="p", frames=[Frame(doc.leftMargin, doc.bottomMargin, doc.width, doc.height, id="f", leftPadding=0, rightPadding=0, topPadding=0, bottomPadding=0)])])
    flow = [Paragraph("<b>Filters:</b> " + (escape("; ".join(meta["filters"][:6])) + (f"; +{len(meta['filters']) - 6} more" if len(meta["filters"]) > 6 else "") if meta["filters"] else "none"), note),
            Paragraph(f"<b>Generated by</b> {escape(meta['user'])} &nbsp; <b>Generated</b> {escape(meta['generated_utc'])} / {escape(meta['generated_local'])} &nbsp; <b>Rows</b> {meta['count']}"
                      + (" &nbsp; <b>truncated:</b> narrow your filters" if meta["truncated"] else "") + f" &nbsp; MMIT {escape(meta['version'])} build {escape(str(meta['build']))}", note), Spacer(1, 6)]
    if cols:
        wt = weights(cols); tot = sum(wt); widths = [W * x / tot for x in wt]
        data = [[Paragraph(escape(c.label), head) for c in cols]]
        caps = [max(30, int((w - 6) / 4.0) * 10) for w in widths]   # about ten wrapped lines per cell, so one row always fits a page
        for r in rows: data.append([Paragraph(escape(fmt_cell(c, r.get(c.key), cp)).replace("\n", "<br/>"), right if c.type in ("int", "num", "money") else body) for c, cp in zip(cols, caps)])
        t = Table(data, colWidths=widths, repeatRows=1)
        t.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#dbe4f0")), ("GRID", (0, 0), (-1, -1), 0.25, colors.grey), ("VALIGN", (0, 0), (-1, -1), "TOP"),
                               ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f5f7fa")]), ("LEFTPADDING", (0, 0), (-1, -1), 3), ("RIGHTPADDING", (0, 0), (-1, -1), 3)]))
        flow.append(t)
    if not rows: flow.append(Paragraph("No rows match.", note))
    flow += [Spacer(1, 8), Paragraph(f"Digest of the data rows (SHA-256 of the CSV of these rows): {escape(meta['digest'])}", note)]
    doc.build(flow, canvasmaker=_Numbered)
    return buf.getvalue()
