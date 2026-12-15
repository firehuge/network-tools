"""OCR engine adapter for evidence ingestion (B-24). No database, no network, optional dependencies, detected at run time.

* Images (PNG, JPEG, GIF, BMP, TIFF, WebP, found by their first bytes, not their file name): the local Tesseract command line.
* PDF: the text layer first (poppler pdftotext, else a small built-in reader for simple PDFs); a page with no usable text is rasterised
  (poppler pdftoppm, else the JPEG scan embedded in the PDF) and read with Tesseract.
* Plain text files are passed through.
Nothing is ever sent anywhere. When Tesseract is missing the result says so (state "no_engine") and the upload is still kept and hashed."""
from __future__ import annotations
import os, re, io, sys, base64, shutil, struct, zlib, tempfile, subprocess

MAX_CHARS = 200_000
LANG_RX = re.compile(r"^[A-Za-z0-9_]{2,12}(\+[A-Za-z0-9_]{2,12}){0,3}$")
IMAGE_MIME = {"png": "image/png", "jpeg": "image/jpeg", "gif": "image/gif", "bmp": "image/bmp", "tiff": "image/tiff", "webp": "image/webp"}
IMAGE_EXT = {"png": ".png", "jpeg": ".jpg", "gif": ".gif", "bmp": ".bmp", "tiff": ".tif", "webp": ".webp"}
TEXT_EXT = (".txt", ".log", ".csv", ".json", ".md", ".cfg", ".conf", ".ini", ".yaml", ".yml", ".xml", ".rtf")
DEFAULTS = {"ocr_enabled": "on", "ocr_tesseract_path": "", "ocr_tessdata_dir": "", "ocr_lang": "eng", "ocr_psm": "3", "ocr_max_pages": "20", "ocr_timeout": "120", "ocr_max_mpix": "40", "ocr_dpi": "200"}

def sniff(data: bytes, name: str = "") -> str:
    """png|jpeg|gif|bmp|tiff|webp|pdf|text|unknown from the content (the file name only breaks the tie for text)."""
    h = data[:16]
    if h.startswith(b"\x89PNG\r\n\x1a\n"): return "png"
    if h.startswith(b"\xff\xd8\xff"): return "jpeg"
    if h.startswith((b"GIF87a", b"GIF89a")): return "gif"
    if h.startswith(b"BM") and len(data) > 26: return "bmp"
    if h.startswith((b"II*\x00", b"MM\x00*")): return "tiff"
    if h[:4] == b"RIFF" and h[8:12] == b"WEBP": return "webp"
    if data[:1024].lstrip().startswith(b"%PDF-") or data[:8].startswith(b"%PDF-"): return "pdf"
    if (name or "").lower().endswith(TEXT_EXT) and b"\x00" not in data[:4096]: return "text"
    return "unknown"

def mime_for(kind: str) -> str: return IMAGE_MIME.get(kind) or {"pdf": "application/pdf", "text": "text/plain"}.get(kind, "application/octet-stream")

def pixels(data: bytes, kind: str):
    """(width, height) from the header for the formats where that is cheap, else None."""
    try:
        if kind == "png": return struct.unpack(">II", data[16:24])
        if kind == "gif": return struct.unpack("<HH", data[6:10])
        if kind == "bmp": w, h = struct.unpack("<ii", data[18:26]); return abs(w), abs(h)
        if kind == "webp" and data[12:16] == b"VP8X": return 1 + int.from_bytes(data[24:27], "little"), 1 + int.from_bytes(data[27:30], "little")
        if kind == "jpeg":
            i = 2
            while i + 9 < len(data):
                if data[i] != 0xFF: i += 1; continue
                m = data[i + 1]
                if m in (0xD8, 0x01) or 0xD0 <= m <= 0xD7: i += 2; continue
                n = struct.unpack(">H", data[i + 2:i + 4])[0]
                if 0xC0 <= m <= 0xCF and m not in (0xC4, 0xC8, 0xCC): h, w = struct.unpack(">HH", data[i + 5:i + 9]); return w, h
                i += 2 + n
    except Exception: return None
    return None

def _cfg(cfg):
    c = dict(DEFAULTS); c.update({k: v for k, v in (cfg or {}).items() if v not in (None, "")}); return c

def _intcfg(c, k, lo, hi):
    try: return max(lo, min(hi, int(c.get(k)))) 
    except (TypeError, ValueError): return int(DEFAULTS[k])

def _exe(path): return bool(path) and os.path.isabs(path) and os.path.isfile(path) and os.access(path, os.X_OK)

def find_tesseract(cfg=None):
    c = _cfg(cfg); p = (c.get("ocr_tesseract_path") or "").strip()
    if p: return p if _exe(p) else None
    return shutil.which("tesseract")

def _run(cmd, timeout, env=None, inp=None):
    e = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "LC_ALL": "C", "OMP_THREAD_LIMIT": "1", "HOME": tempfile.gettempdir()}
    e.update(env or {})
    return subprocess.run(cmd, capture_output=True, timeout=timeout, env=e, input=inp, shell=False)

def _tess_env(c):
    e = {}
    td = (c.get("ocr_tessdata_dir") or "").strip()
    if td: e["TESSDATA_PREFIX"] = td
    elif os.environ.get("TESSDATA_PREFIX"): e["TESSDATA_PREFIX"] = os.environ["TESSDATA_PREFIX"]
    return e

def engine_info(cfg=None) -> dict:
    """What is installed right now: {tesseract, tesseract_version, languages, pdftotext, pdftoppm, ocr_ready, pdf_text_ready, pdf_scan_ready, notes}."""
    c = _cfg(cfg); t = find_tesseract(c); out = {"tesseract": t, "tesseract_version": "", "languages": [], "pdftotext": shutil.which("pdftotext"), "pdftoppm": shutil.which("pdftoppm"), "notes": []}
    if t:
        try:
            r = _run([t, "--version"], 15, _tess_env(c)); out["tesseract_version"] = ((r.stdout or r.stderr).decode("utf-8", "replace").splitlines() or [""])[0].replace("tesseract", "").strip()
            r = _run([t, "--list-langs"], 15, _tess_env(c)); out["languages"] = [x.strip() for x in r.stdout.decode("utf-8", "replace").splitlines()[1:] if x.strip()]
        except Exception as e: out["notes"].append(f"tesseract did not run: {type(e).__name__}"); out["tesseract"] = None
    want = [x for x in (c["ocr_lang"] or "eng").split("+")]
    if out["tesseract"] and out["languages"] and not set(want) <= set(out["languages"]): out["notes"].append("language data missing for: " + ", ".join(sorted(set(want) - set(out["languages"]))))
    out["ocr_ready"] = bool(out["tesseract"] and out["languages"] and set(want) <= set(out["languages"]))
    out["pdf_text_ready"] = True   # built-in reader is the fallback
    out["pdf_scan_ready"] = bool(out["ocr_ready"])
    if not t: out["notes"].append("Tesseract not found. Install the tesseract-ocr package (and tesseract-ocr-eng) or set its full path in the OCR settings; uploads are still stored and hashed.")
    return out

# ---------------- Tesseract ----------------
def _tsv_text(tsv: str):
    """(text, mean confidence, words) from tesseract's TSV output. Lines follow the engine's block/paragraph/line numbers; blocks are separated by a blank line."""
    lines, last, confs, words = [], None, [], 0
    for row in tsv.splitlines()[1:]:
        p = row.split("\t")
        if len(p) < 12 or p[0] != "5": continue
        w = p[11].strip()
        if not w: continue
        try: conf = float(p[10])
        except ValueError: conf = -1
        if conf >= 0: confs.append(conf)
        words += 1; key = tuple(p[1:5])
        if key != last:
            if lines and last and tuple(last[:2]) != tuple(key[:2]): lines.append("")   # new block: blank line
            lines.append(w); last = key
        else: lines[-1] += " " + w
    return "\n".join(lines).strip(), (sum(confs) / len(confs) if confs else None), words

def tesseract_image(data: bytes, kind: str, cfg=None) -> dict:
    c = _cfg(cfg); t = find_tesseract(c)
    if not t: raise EngineMissing("Tesseract not found")
    lang = (c.get("ocr_lang") or "eng").strip()
    if not LANG_RX.match(lang): raise OcrError("invalid OCR language setting")
    psm = str(_intcfg(c, "ocr_psm", 0, 13))
    with tempfile.TemporaryDirectory(prefix="mmit-ocr-") as d:
        fp = os.path.join(d, "in" + IMAGE_EXT.get(kind, ".png")); fd = os.open(fp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as f: f.write(data)
        cmd = [t, fp, "stdout", "-l", lang, "--psm", psm]
        td = (c.get("ocr_tessdata_dir") or "").strip()
        if td: cmd += ["--tessdata-dir", td]
        cmd.append("tsv")
        try: r = _run(cmd, _intcfg(c, "ocr_timeout", 5, 900), _tess_env(c))
        except subprocess.TimeoutExpired: raise OcrError("OCR timed out")
    if r.returncode != 0:
        err = r.stderr.decode("utf-8", "replace").strip().splitlines()
        raise OcrError("tesseract failed: " + err[-1][:160] if err else "tesseract failed")
    text, conf, words = _tsv_text(r.stdout.decode("utf-8", "replace"))
    return {"text": text, "mean_conf": conf, "words": words}

class OcrError(Exception): pass
class EngineMissing(OcrError): pass

# ---------------- PDF ----------------
_STR = re.compile(rb"\((?:\\.|[^\\()])*\)")
def _unesc(b: bytes) -> bytes:
    b = b[1:-1]; out = bytearray(); i = 0
    while i < len(b):
        ch = b[i]
        if ch == 0x5C and i + 1 < len(b):
            n = b[i + 1]; i += 2
            if n in b"nrtbf": out += {ord("n"): b"\n", ord("r"): b"\r", ord("t"): b"\t", ord("b"): b"\b", ord("f"): b"\f"}[n]
            elif 0x30 <= n <= 0x37:
                o = bytes([n])
                while len(o) < 3 and i < len(b) and 0x30 <= b[i] <= 0x37: o += bytes([b[i]]); i += 1
                out.append(int(o, 8) & 0xFF)
            elif n in (0x0A, 0x0D): pass
            else: out.append(n)
        else: out.append(ch); i += 1
    return bytes(out)

def _streams(data: bytes):
    """(dictionary bytes, raw stream bytes) for every stream object, found by scanning (no xref needed)."""
    for m in re.finditer(rb"stream\r?\n", data):
        s = m.end(); e = data.find(b"endstream", s)
        if e < 0: continue
        d0 = data.rfind(b"obj", 0, m.start()); yield data[max(d0, 0):m.start()], data[s:e].rstrip(b"\r\n")

def builtin_pdf_text(data: bytes, max_pages: int = 20) -> str:
    """Text of simple PDFs (Flate or plain content streams, Tj/TJ operators). CID/encrypted PDFs give nothing and fall through to OCR."""
    pages = []
    for d, raw in _streams(data):
        if b"/Image" in d or b"/XObject" in d and b"/Subtype/Image" in d.replace(b" ", b""): continue
        body = raw
        if b"ASCII85Decode" in d:
            try: body = base64.a85decode(raw.strip(), adobe=raw.strip().startswith(b"<~"))
            except Exception:
                try: body = base64.a85decode(raw.strip().removesuffix(b"~>"))
                except Exception: continue
        if b"FlateDecode" in d:
            try: body = zlib.decompressobj().decompress(body, 4_000_000)
            except Exception: continue
        if b"BT" not in body: continue
        out = []
        for tok in re.finditer(rb"\[((?:\\.|[^\]\\])*)\]\s*TJ|(\((?:\\.|[^\\()])*\))\s*(?:Tj|'|\")|(T\*|\bTd\b|\bTD\b|\bET\b)", body):
            if tok.group(1) is not None: out.append(b"".join(_unesc(s) for s in _STR.findall(tok.group(1))))
            elif tok.group(2) is not None: out.append(_unesc(tok.group(2)))
            else: out.append(b"\n")
        t = b"".join(out).decode("latin-1")
        t = re.sub(r"\n{2,}", "\n", t).strip()
        printable = sum(ch.isprintable() or ch in "\n\t" for ch in t)
        if t and printable / len(t) > 0.9: pages.append(t)
        if len(pages) >= max_pages: break
    return "\n\n".join(pages)

def pdf_page_count(data: bytes) -> int:
    n = len(re.findall(rb"/Type\s*/Page(?![a-zA-Z])", data)); return n or 1

def pdf_text_layer(data: bytes, cfg=None) -> tuple[str, str]:
    c = _cfg(cfg); mp = _intcfg(c, "ocr_max_pages", 1, 200); tool = shutil.which("pdftotext")
    if tool:
        with tempfile.TemporaryDirectory(prefix="mmit-ocr-") as d:
            fp = os.path.join(d, "in.pdf")
            with os.fdopen(os.open(fp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as f: f.write(data)
            try:
                r = _run([tool, "-layout", "-enc", "UTF-8", "-l", str(mp), fp, "-"], _intcfg(c, "ocr_timeout", 5, 900))
                if r.returncode == 0:
                    t = r.stdout.decode("utf-8", "replace")
                    if t.strip(): return t, "pdftotext"   # a damaged file gives only form feeds: let the built-in reader try
            except subprocess.TimeoutExpired: pass
    return builtin_pdf_text(data, mp), "builtin"

def pdf_page_images(data: bytes, cfg=None):
    """[(kind, bytes)] page images of a scanned PDF: pdftoppm when present, else the JPEG scans embedded in the file."""
    c = _cfg(cfg); mp = _intcfg(c, "ocr_max_pages", 1, 200); tool = shutil.which("pdftoppm"); out = []
    if tool:
        with tempfile.TemporaryDirectory(prefix="mmit-ocr-") as d:
            fp = os.path.join(d, "in.pdf")
            with os.fdopen(os.open(fp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as f: f.write(data)
            try:
                _run([tool, "-r", str(_intcfg(c, "ocr_dpi", 72, 400)), "-png", "-f", "1", "-l", str(mp), fp, os.path.join(d, "pg")], max(30, _intcfg(c, "ocr_timeout", 5, 900)))
                for fn in sorted(os.listdir(d)):
                    if fn.startswith("pg") and fn.endswith(".png"): out.append(("png", open(os.path.join(d, fn), "rb").read()))
            except subprocess.TimeoutExpired: pass
        if out: return out, "pdftoppm"
    for dct, raw in _streams(data):
        if b"DCTDecode" in dct and raw.startswith(b"\xff\xd8"):
            out.append(("jpeg", raw))
            if len(out) >= mp: break
    return out, "embedded-jpeg"

# ---------------- main entry ----------------
def extract(data: bytes, name: str = "", cfg=None) -> dict:
    """-> {state, kind, text, method, engine, engine_version, pages, mean_conf, reason}. state: done | empty | no_engine | skipped | failed. Never raises."""
    c = _cfg(cfg); kind = sniff(data, name)
    res = {"state": "skipped", "kind": kind, "text": "", "method": None, "engine": None, "engine_version": "", "pages": 0, "mean_conf": None, "reason": ""}
    try:
        if kind == "unknown": res["reason"] = "not an image, PDF or text file"; return res
        if kind == "text":
            t = data.decode("utf-8", "replace"); res.update(state="done" if t.strip() else "empty", text=t, method="text", engine="text", pages=1); return _finish(res)
        info = engine_info(c)
        if kind == "pdf":
            text, how = pdf_text_layer(data, c); npages = pdf_page_count(data); res.update(pages=npages)
            usable = len(re.sub(r"\s", "", text)) >= 20 * min(npages, _intcfg(c, "ocr_max_pages", 1, 200))
            if usable: res.update(state="done", text=text, method="pdf_text", engine=how); return _finish(res)
            if not info["ocr_ready"]:
                res.update(text=text, method="pdf_text" if text.strip() else None, engine=how, state="no_engine", reason="this PDF has no readable text (a scan) and no OCR engine is installed" + ("; " + "; ".join(info["notes"]) if info["notes"] else ""))
                if text.strip(): res["state"] = "done"; res["reason"] = "text layer only; scanned pages need Tesseract"
                return _finish(res)
            imgs, via = pdf_page_images(data, c); parts, confs = [], []
            if text.strip(): parts.append(text.strip())
            for i, (k, b) in enumerate(imgs, 1):
                px = pixels(b, k)
                if px and px[0] * px[1] > _intcfg(c, "ocr_max_mpix", 1, 200) * 1_000_000: continue
                r = tesseract_image(b, k, c)
                if r["text"]: parts.append(f"--- page {i} ---\n{r['text']}")
                if r["mean_conf"] is not None: confs.append(r["mean_conf"])
            res.update(text="\n\n".join(parts), method="ocr" if not text.strip() else "pdf_text+ocr", engine="tesseract", engine_version=info["tesseract_version"], lang=c["ocr_lang"],
                       mean_conf=sum(confs) / len(confs) if confs else None, state="done" if parts else "empty")
            res["reason"] = f"pages rasterised with {via}" if parts else "no text found in the scanned pages"
            return _finish(res)
        px = pixels(data, kind); lim = _intcfg(c, "ocr_max_mpix", 1, 200) * 1_000_000
        if px and px[0] * px[1] > lim: res["reason"] = f"image is {px[0]}x{px[1]} pixels, over the {lim // 1_000_000} MP limit"; res["state"] = "failed"; return res
        if not info["ocr_ready"]: res.update(state="no_engine", reason="; ".join(info["notes"]) or "no OCR engine"); return res
        r = tesseract_image(data, kind, c)
        res.update(state="done" if r["text"].strip() else "empty", text=r["text"], method="ocr", engine="tesseract", engine_version=info["tesseract_version"], lang=c["ocr_lang"], pages=1, mean_conf=r["mean_conf"])
        if res["state"] == "empty": res["reason"] = "no text recognised in the image"
        return _finish(res)
    except EngineMissing as e: res.update(state="no_engine", reason=str(e))
    except OcrError as e: res.update(state="failed", reason=str(e)[:200])
    except Exception as e: res.update(state="failed", reason=f"{type(e).__name__}: {str(e)[:160]}")
    return res

def _finish(res):
    t = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]", "", res["text"] or "").replace("\r\n", "\n").replace("\r", "\n")
    if len(t) > MAX_CHARS: t = t[:MAX_CHARS] + "\n[truncated]"
    res["text"] = t; res["chars"] = len(t); return res
