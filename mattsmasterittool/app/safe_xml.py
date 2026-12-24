"""Zero-dependency XXE-safe XML parsing helper (stdlib ElementTree).

Refuses any XML payload containing ``<!DOCTYPE`` or ``<!ENTITY`` declarations
(case-insensitive, allowing whitespace) and enforces a size cap before parsing
via ``xml.etree.ElementTree.XMLPullParser``.
"""
from __future__ import annotations

import re
import xml.etree.ElementTree as ET

_UNSAFE_XML_RE = re.compile(rb"<!\s*(?:DOCTYPE|ENTITY)\b", re.IGNORECASE)
MAX_XML_BYTES = 32 * 1024 * 1024  # 32 MiB ceiling for large firewall configs


class UnsafeXMLError(ValueError):
    """Raised when an XML payload contains forbidden DTD or ENTITY declarations."""


def safe_fromstring(data: str | bytes, *, max_bytes: int = MAX_XML_BYTES) -> ET.Element:
    raw = data.encode("utf-8", errors="ignore") if isinstance(data, str) else bytes(data or b"")
    if len(raw) > max_bytes:
        raise UnsafeXMLError(f"XML payload exceeds {max_bytes} byte limit")
    if _UNSAFE_XML_RE.search(raw):
        raise UnsafeXMLError("Refused XML containing DOCTYPE or ENTITY declaration (XXE guard)")
    parser = ET.XMLPullParser(events=("start", "end"))
    parser.feed(raw)
    root = None
    for event, elem in parser.read_events():
        if event == "start" and root is None:
            root = elem
    parser.close()
    if root is None:
        raise ET.ParseError("empty XML document")
    return root


def safe_parse(source, *, max_bytes: int = MAX_XML_BYTES) -> ET.ElementTree:
    if hasattr(source, "read"):
        raw = source.read(max_bytes + 1)
    else:
        with open(source, "rb") as fh:
            raw = fh.read(max_bytes + 1)
    return ET.ElementTree(safe_fromstring(raw, max_bytes=max_bytes))
