"""Topology exports and view helpers (pure, stdlib only, no DB/network): link-type catalogue, the filtered view, a tiered layout,
the Visio (.vsdx) package writer and the Lucidchart CSV writer. The same filter rules and tier order are implemented in app/templates/topology.html."""
import re, io, csv, math, zipfile, datetime as dt
from xml.sax.saxutils import escape

# (key, label, protos, colour, dash) - alphabetical by label; the page, the legend and the exports all read this one list
LINK_TYPES = (
    ("mac", "ARP / MAC", ("mac", "arp"), "#94a3b8", "4 3"),
    ("cdp", "CDP", ("cdp",), "#a855f7", ""),
    ("cable", "DCIM cable", ("cable",), "#16a34a", ""),
    ("ipsec", "IPsec tunnel", ("ipsec",), "#ea580c", "8 4"),
    ("lldp", "LLDP", ("lldp",), "#3b82f6", ""),
    ("mndp", "MikroTik MNDP", ("mndp",), "#06b6d4", ""),
    ("subnet", "On LAN subnet", ("subnet",), "#64748b", "2 4"),
    ("route", "Route next hop", ("route",), "#db2777", "6 3"),
    ("l3-subnet", "Shared /30 or /31", ("l3-subnet",), "#0d9488", ""),
)
PROTO_COLOR = {p: t[3] for t in LINK_TYPES for p in t[2]}
PROTO_DASH = {p: t[4] for t in LINK_TYPES for p in t[2]}
PROTO_LABEL = {p: t[1] for t in LINK_TYPES for p in t[2]}
KNOWN_PROTOS = frozenset(PROTO_COLOR)

_FW = re.compile(r"firewall|\bfw\b|waf|utm", re.I)
_NET = re.compile(r"router|switch|load.?balanc|wireless|access.?point|\bap\b|gateway|concentrator|network|sd-?wan|vpn", re.I)
TIER = {"fw": 0, "peer": 0, "net": 1, "subnet": 2, "host": 3}


def node_kind(n):
    """fw | net | subnet | peer | host (servers, hosts, unmanaged neighbours)"""
    t = n.get("type") or ""
    if t == "subnet": return "subnet"
    if t == "ipsec-peer": return "peer"
    if _FW.search(t): return "fw"
    if _NET.search(t): return "net"
    return "host"


def view(g, links=None, hosts=True, hubs=True, iso=False):
    """The visible part of a graph() result. links = iterable of enabled protocols (None = all), hosts / hubs = show servers-hosts / subnet hubs,
    iso = drop nodes left without a visible link."""
    off = set() if links is None else set(KNOWN_PROTOS) - set(links)
    keep = {n["id"]: n for n in g["nodes"] if not ((node_kind(n) == "host" and not hosts) or (node_kind(n) == "subnet" and not hubs))}
    edges = [e for e in g["edges"] if e["proto"] not in off and e["s"] in keep and e["t"] in keep]
    if iso:
        used = {e["s"] for e in edges} | {e["t"] for e in edges}
        keep = {k: v for k, v in keep.items() if k in used}
    return {"nodes": list(keep.values()), "edges": edges}


def slot_w(n):
    L = max(len(n.get("name") or ""), len(n.get("ip") or "") if n.get("type") == "subnet" else 0)
    return max(130 if n.get("type") == "subnet" else 120, 7 * L + 34)


def tier_layout(nodes, edges, maxw=1700, tier_gap=170, line_gap=96):
    """{id: (x, y)} in px: firewalls and partners on top, routers/switches/load balancers, subnet hubs, then servers/hosts. Each row is ordered by
    the mean position of its neighbours above, sized by label width, and wrapped into several lines when it would exceed maxw."""
    rows = [[], [], [], []]
    for n in sorted(nodes, key=lambda n: (str(n.get("site") or ""), str(n.get("name") or "").lower())): rows[TIER[node_kind(n)]].append(n)
    nb = {}
    for e in edges:
        nb.setdefault(e["s"], []).append(e["t"]); nb.setdefault(e["t"], []).append(e["s"])
    pos, y = {}, 0
    for t, row in enumerate(rows):
        if not row: continue
        if t > 0:
            def key(it):
                i, n = it; xs = [pos[m][0] for m in nb.get(n["id"], ()) if m in pos]
                return (sum(xs) / len(xs) if xs else 1e9, i)
            row = [n for _, n in sorted(enumerate(row), key=key)]
        lines, w = [[]], 0
        for n in row:
            s = slot_w(n)
            if lines[-1] and w + s > maxw: lines.append([]); w = 0
            lines[-1].append((n, s)); w += s
        for li, line in enumerate(lines):
            x = -sum(s for _, s in line) / 2
            for n, s in line: pos[n["id"]] = (x + s / 2, y + li * line_gap); x += s
        y += (len(lines) - 1) * line_gap + tier_gap
    return pos


def _label(n):
    ip = n.get("ip") or ""
    return n.get("name") or "" if not ip or ip == n.get("name") else (n.get("name") or "") + "\n" + ip


# ---------------------------------------------------------------- Lucidchart CSV
LUCID_COLS = ["Id", "Name", "Shape Library", "Page ID", "Contained By", "Group", "Line Source", "Line Destination", "Source Arrow", "Destination Arrow", "Status", "Text Area 1"]
LUCID_SHAPE = {"fw": "Decision", "net": "Process", "host": "Process", "subnet": "Terminator", "peer": "Terminator"}


def lucid_csv(vg, title="Topology map"):
    """Lucidchart Process / Network diagram CSV import: one Page row, one row per device and one Line row per link (Line Source / Line Destination = shape Ids)."""
    out = io.StringIO(); w = csv.writer(out, lineterminator="\n"); w.writerow(LUCID_COLS)
    w.writerow([1, "Page", "", "", "", "", "", "", "", "", "", title])
    ids, nxt = {}, 2
    for n in sorted(vg["nodes"], key=lambda n: (TIER[node_kind(n)], str(n.get("name") or "").lower())):
        ids[n["id"]] = nxt; nxt += 1
        w.writerow([ids[n["id"]], LUCID_SHAPE[node_kind(n)], "Flowchart Shapes", 1, "", "", "", "", "", "", "", _label(n)])
    for e in vg["edges"]:
        if e["s"] not in ids or e["t"] not in ids: continue
        txt = " ".join(x for x in (PROTO_LABEL.get(e["proto"], e["proto"]), "%s - %s" % (e.get("sp") or "?", e.get("tp") or "?") if (e.get("sp") or e.get("tp")) else "") if x)
        w.writerow([nxt, "Line", "", 1, "", "", ids[e["s"]], ids[e["t"]], "None", "None", "", txt]); nxt += 1
    return out.getvalue()


# ---------------------------------------------------------------- Visio (.vsdx)
NS_V = "http://schemas.microsoft.com/office/visio/2012/main"
NS_R = "http://schemas.openxmlformats.org/officeDocument/2006/relationships"
HDR = '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
PX = 96.0   # layout pixels per inch
STYLE = {   # kind or type -> (fill, line, geometry)
    "fw": ("#fee2e2", "#dc2626", "rect"), "router": ("#dbeafe", "#2563eb", "ellipse"), "switch": ("#ccfbf1", "#0d9488", "rect"),
    "lb": ("#ede9fe", "#7c3aed", "hex"), "net": ("#e0f2fe", "#0284c7", "rect"), "subnet": ("#e2e8f0", "#64748b", "rect"),
    "peer": ("#ffedd5", "#ea580c", "diamond"), "host": ("#dcfce7", "#16a34a", "rect"),
}


def _style(n):
    k = node_kind(n); t = (n.get("type") or "").lower()
    if k == "net": k = "router" if "router" in t else "switch" if "switch" in t else "lb" if "balanc" in t else "net"
    return STYLE[k]


def _hex(c): return c if re.fullmatch(r"#[0-9a-fA-F]{6}", c or "") else "#000000"


def _geom(kind, w, h):
    def row(t, i, x, y, fx=None, fy=None):
        return '<Row T="%s" IX="%d"><Cell N="X" V="%.5f"%s/><Cell N="Y" V="%.5f"%s/></Row>' % (t, i, x, ' F="%s"' % fx if fx else "", y, ' F="%s"' % fy if fy else "")
    head = '<Section N="Geometry" IX="0"><Cell N="NoFill" V="0"/><Cell N="NoLine" V="0"/><Cell N="NoShow" V="0"/><Cell N="NoSnap" V="0"/><Cell N="NoQuickDrag" V="0"/>'
    if kind == "ellipse":
        return head + '<Row T="Ellipse" IX="1"><Cell N="X" V="%.5f" F="Width*0.5"/><Cell N="Y" V="%.5f" F="Height*0.5"/><Cell N="A" V="%.5f" F="Width*1"/><Cell N="B" V="%.5f" F="Height*0.5"/><Cell N="C" V="%.5f" F="Width*0.5"/><Cell N="D" V="%.5f" F="Height*1"/></Row></Section>' % (w / 2, h / 2, w, h / 2, w / 2, h)
    if kind == "diamond": pts = [(0, h / 2, None, "Height*0.5"), (w / 2, h, "Width*0.5", "Height*1"), (w, h / 2, "Width*1", "Height*0.5"), (w / 2, 0, "Width*0.5", None), (0, h / 2, None, "Height*0.5")]
    elif kind == "hex":
        q = min(w * 0.2, 0.3); pts = [(q, 0, None, None), (w - q, 0, "Width-%.5f" % q, None), (w, h / 2, "Width*1", "Height*0.5"), (w - q, h, "Width-%.5f" % q, "Height*1"), (q, h, None, "Height*1"), (0, h / 2, None, "Height*0.5"), (q, 0, None, None)]
    else: pts = [(0, 0, None, None), (w, 0, "Width*1", None), (w, h, "Width*1", "Height*1"), (0, h, None, "Height*1"), (0, 0, None, None)]
    return head + "".join(row("MoveTo" if i == 0 else "LineTo", i + 1, x, y, fx, fy) for i, (x, y, fx, fy) in enumerate(pts)) + "</Section>"


def _node_xml(sid, n, cx, cy, w, h):
    fill, line, geo = _style(n)
    dash = '<Cell N="LinePattern" V="2"/>' if node_kind(n) == "subnet" else '<Cell N="LinePattern" V="1"/>'
    return ('<Shape ID="%d" Type="Shape" Name="%s" NameU="%s"><Cell N="PinX" V="%.5f"/><Cell N="PinY" V="%.5f"/><Cell N="Width" V="%.5f"/><Cell N="Height" V="%.5f"/>'
            '<Cell N="LocPinX" V="%.5f" F="Width*0.5"/><Cell N="LocPinY" V="%.5f" F="Height*0.5"/><Cell N="Angle" V="0"/>'
            '<Cell N="FillForegnd" V="%s"/><Cell N="FillPattern" V="1"/><Cell N="LineColor" V="%s"/><Cell N="LineWeight" V="0.02"/>%s'
            '<Cell N="TxtPinX" V="%.5f" F="Width*0.5"/><Cell N="TxtPinY" V="%.5f" F="Height*0.5"/><Cell N="TxtWidth" V="%.5f" F="Width*1"/><Cell N="TxtHeight" V="%.5f" F="Height*1"/>'
            '<Cell N="TxtLocPinX" V="%.5f" F="TxtWidth*0.5"/><Cell N="TxtLocPinY" V="%.5f" F="TxtHeight*0.5"/>'
            '<Section N="Character"><Row IX="0"><Cell N="Size" V="0.11"/><Cell N="Color" V="#111827"/></Row></Section>%s<Text>%s</Text></Shape>'
            % (sid, escape(str(n.get("name") or ""), {'"': "&quot;"}), "Shape.%d" % sid, cx, cy, w, h, w / 2, h / 2, _hex(fill), _hex(line), dash, w / 2, h / 2, w, h, w / 2, h / 2,
               _geom(geo, w, h), escape(_label(n))))


def _conn_xml(sid, a, b, proto):
    (x1, y1), (x2, y2) = a, b; L = max(math.hypot(x2 - x1, y2 - y1), 0.01); ang = math.atan2(y2 - y1, x2 - x1)
    pat = {"": 1, "4 3": 2, "6 3": 2, "2 4": 3, "8 4": 2}.get(PROTO_DASH.get(proto, ""), 1)
    return ('<Shape ID="%d" Type="Shape" Name="Dynamic connector.%d" NameU="Dynamic connector.%d"><Cell N="PinX" V="%.5f"/><Cell N="PinY" V="%.5f"/><Cell N="Width" V="%.5f"/><Cell N="Height" V="0"/>'
            '<Cell N="LocPinX" V="%.5f" F="Width*0.5"/><Cell N="LocPinY" V="0" F="Height*0.5"/><Cell N="Angle" V="%.6f"/>'
            '<Cell N="BeginX" V="%.5f"/><Cell N="BeginY" V="%.5f"/><Cell N="EndX" V="%.5f"/><Cell N="EndY" V="%.5f"/><Cell N="ObjType" V="2"/>'
            '<Cell N="LineColor" V="%s"/><Cell N="LineWeight" V="0.02"/><Cell N="LinePattern" V="%d"/><Cell N="EndArrow" V="0"/><Cell N="BeginArrow" V="0"/>'
            '<Section N="Geometry" IX="0"><Cell N="NoFill" V="1"/><Cell N="NoLine" V="0"/><Row T="MoveTo" IX="1"><Cell N="X" V="0"/><Cell N="Y" V="0"/></Row>'
            '<Row T="LineTo" IX="2"><Cell N="X" V="%.5f" F="Width*1"/><Cell N="Y" V="0"/></Row></Section></Shape>'
            % (sid, sid, sid, (x1 + x2) / 2, (y1 + y2) / 2, L, L / 2, ang, x1, y1, x2, y2, _hex(PROTO_COLOR.get(proto, "#94a3b8")), pat, L))


def vsdx_bytes(vg, pos=None, title="Topology map"):
    """A valid Visio (.vsdx) package of the visible graph: one page, a shape per device (shape and colour by role) and a glued 1-D connector per link.
    pos = optional {str(node id): [x, y]} in layout pixels (the browser's current positions); anything missing uses the tiered layout."""
    pos = pos or {}; nodes = vg["nodes"]; tl = tier_layout(nodes, vg["edges"])
    px = {}
    for n in nodes:
        p = pos.get(str(n["id"]))
        try: px[n["id"]] = (float(p[0]), float(p[1])) if p and len(p) == 2 else tl[n["id"]]
        except (TypeError, ValueError): px[n["id"]] = tl[n["id"]]
    size = {n["id"]: (min(2.6, max(1.1, (slot_w(n) - 24) / PX)), 0.62 if "\n" in _label(n) else 0.5) for n in nodes}
    mx = 0.8
    x0 = min((px[i][0] / PX - size[i][0] / 2 for i in px), default=0); x1 = max((px[i][0] / PX + size[i][0] / 2 for i in px), default=1)
    y0 = min((px[i][1] / PX - size[i][1] / 2 for i in px), default=0); y1 = max((px[i][1] / PX + size[i][1] / 2 for i in px), default=1)
    pw, ph = max(x1 - x0 + 2 * mx, 4.0), max(y1 - y0 + 2 * mx, 3.0)
    at = {i: (px[i][0] / PX - x0 + mx, ph - (px[i][1] / PX - y0 + mx)) for i in px}   # Visio's Y axis points up
    sid, ids, shapes, conns = 0, {}, [], []
    edges = [e for e in vg["edges"] if e["s"] in at and e["t"] in at]
    csid = {}
    for e in edges: sid += 1; csid[id(e)] = sid
    for n in sorted(nodes, key=lambda n: (TIER[node_kind(n)], str(n.get("name") or "").lower())):
        sid += 1; ids[n["id"]] = sid; shapes.append(_node_xml(sid, n, at[n["id"]][0], at[n["id"]][1], *size[n["id"]]))
    lines = []
    for e in edges:
        lines.append(_conn_xml(csid[id(e)], at[e["s"]], at[e["t"]], e["proto"]))
        conns.append('<Connect FromSheet="%d" FromCell="BeginX" FromPart="9" ToSheet="%d" ToCell="PinX" ToPart="3"/><Connect FromSheet="%d" FromCell="EndX" FromPart="12" ToSheet="%d" ToCell="PinX" ToPart="3"/>'
                     % (csid[id(e)], ids[e["s"]], csid[id(e)], ids[e["t"]]))
    page = HDR + '<PageContents xmlns="%s" xmlns:r="%s" xml:space="preserve"><Shapes>%s%s</Shapes>%s</PageContents>' % (NS_V, NS_R, "".join(lines), "".join(shapes), "<Connects>%s</Connects>" % "".join(conns) if conns else "")
    now = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    ct = (HDR + '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
          '<Default Extension="xml" ContentType="application/xml"/><Override PartName="/visio/document.xml" ContentType="application/vnd.ms-visio.drawing.main+xml"/>'
          '<Override PartName="/visio/pages/pages.xml" ContentType="application/vnd.ms-visio.pages+xml"/><Override PartName="/visio/pages/page1.xml" ContentType="application/vnd.ms-visio.page+xml"/>'
          '<Override PartName="/docProps/core.xml" ContentType="application/vnd.openxmlformats-package.core-properties+xml"/>'
          '<Override PartName="/docProps/app.xml" ContentType="application/vnd.openxmlformats-officedocument.extended-properties+xml"/></Types>')
    rels = (HDR + '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.microsoft.com/visio/2010/relationships/document" Target="visio/document.xml"/>'
            '<Relationship Id="rId2" Type="http://schemas.openxmlformats.org/package/2006/relationships/metadata/core-properties" Target="docProps/core.xml"/>'
            '<Relationship Id="rId3" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/extended-properties" Target="docProps/app.xml"/></Relationships>')
    core = (HDR + '<cp:coreProperties xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties" xmlns:dc="http://purl.org/dc/elements/1.1/" xmlns:dcterms="http://purl.org/dc/terms/" '
            'xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"><dc:title>%s</dc:title><dc:creator>MMIT</dc:creator><dcterms:created xsi:type="dcterms:W3CDTF">%s</dcterms:created>'
            '<dcterms:modified xsi:type="dcterms:W3CDTF">%s</dcterms:modified></cp:coreProperties>' % (escape(title), now, now))
    app = HDR + '<Properties xmlns="http://schemas.openxmlformats.org/officeDocument/2006/extended-properties"><Application>Microsoft Visio</Application><AppVersion>16.0000</AppVersion></Properties>'
    style = ('<StyleSheet ID="0" Name="No Style" NameU="No Style"><Cell N="EnableLineProps" V="1"/><Cell N="EnableFillProps" V="1"/><Cell N="EnableTextProps" V="1"/><Cell N="HideForApply" V="0"/>'
             '<Cell N="LineWeight" V="0.01041666666666667"/><Cell N="LineColor" V="0"/><Cell N="LinePattern" V="1"/><Cell N="Rounding" V="0"/><Cell N="EndArrowSize" V="2"/><Cell N="BeginArrow" V="0"/>'
             '<Cell N="EndArrow" V="0"/><Cell N="LineCap" V="0"/><Cell N="BeginArrowSize" V="2"/><Cell N="LineColorTrans" V="0"/><Cell N="CompoundType" V="0"/>'
             '<Cell N="FillForegnd" V="1"/><Cell N="FillBkgnd" V="0"/><Cell N="FillPattern" V="1"/><Cell N="ShdwForegnd" V="0"/><Cell N="ShdwPattern" V="0"/>'
             '<Cell N="VerticalAlign" V="1"/><Cell N="TextBkgnd" V="0"/><Cell N="TextBkgndTrans" V="0"/><Cell N="LeftMargin" V="0.05555555555555555"/><Cell N="RightMargin" V="0.05555555555555555"/>'
             '<Cell N="TopMargin" V="0.05555555555555555"/><Cell N="BottomMargin" V="0.05555555555555555"/>'
             '<Section N="Character"><Row IX="0"><Cell N="Font" V="Calibri"/><Cell N="Color" V="0"/><Cell N="Style" V="0"/><Cell N="Size" V="0.1666666666666667"/></Row></Section>'
             '<Section N="Paragraph"><Row IX="0"><Cell N="HorzAlign" V="1"/></Row></Section></StyleSheet>')
    doc = (HDR + '<VisioDocument xmlns="%s" xmlns:r="%s" xml:space="preserve"><DocumentSettings TopPage="0" DefaultTextStyle="0" DefaultLineStyle="0" DefaultFillStyle="0">'
           '<GlueSettings>9</GlueSettings><SnapSettings>65847</SnapSettings><SnapExtensions>34</SnapExtensions><SnapAngles/><DynamicGridEnabled>1</DynamicGridEnabled>'
           '<ProtectStyles>0</ProtectStyles><ProtectShapes>0</ProtectShapes><ProtectMasters>0</ProtectMasters><ProtectBkgnds>0</ProtectBkgnds></DocumentSettings>'
           '<Colors><ColorEntry IX="0" RGB="#000000"/><ColorEntry IX="1" RGB="#FFFFFF"/></Colors><FaceNames><FaceName ID="0" Name="Calibri" UnicodeRanges="-536870145 1073786111 1 0" CharSets="1073741823 0" Panos="2 15 5 2 2 2 4 3 2 4" Flags="325"/></FaceNames>'
           '<StyleSheets>%s</StyleSheets></VisioDocument>' % (NS_V, NS_R, style))
    drels = HDR + '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.microsoft.com/visio/2010/relationships/pages" Target="pages/pages.xml"/></Relationships>'
    pages = (HDR + '<Pages xmlns="%s" xmlns:r="%s" xml:space="preserve"><Page ID="0" NameU="Topology" Name="Topology" ViewScale="-1" ViewCenterX="%.4f" ViewCenterY="%.4f"><PageSheet LineStyle="0" FillStyle="0" TextStyle="0">'
             '<Cell N="PageWidth" V="%.4f"/><Cell N="PageHeight" V="%.4f"/><Cell N="PageScale" V="1" U="IN"/><Cell N="DrawingScale" V="1" U="IN"/><Cell N="DrawingSizeType" V="3"/>'
             '<Cell N="DrawingScaleType" V="0"/><Cell N="InhibitSnap" V="0"/><Cell N="PageLockReplace" V="0"/><Cell N="PageLockDuplicate" V="0"/><Cell N="UIVisibility" V="0"/></PageSheet>'
             '<Rel r:id="rId1"/></Page></Pages>' % (NS_V, NS_R, pw / 2, ph / 2, pw, ph))
    prels = HDR + '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.microsoft.com/visio/2010/relationships/page" Target="page1.xml"/></Relationships>'
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for name, data in (("[Content_Types].xml", ct), ("_rels/.rels", rels), ("docProps/core.xml", core), ("docProps/app.xml", app), ("visio/document.xml", doc),
                           ("visio/_rels/document.xml.rels", drels), ("visio/pages/pages.xml", pages), ("visio/pages/_rels/pages.xml.rels", prels), ("visio/pages/page1.xml", page)):
            z.writestr(name, data)
    return buf.getvalue()
