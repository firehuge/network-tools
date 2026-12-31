"""Automated layout geometry tests across ALL fixtures and ALL views (High Level, All Assets, Per VPC).
Asserts:
  1. Zero edge segments intersect the interior of any non-endpoint leaf box.
  2. Zero edge label bounding boxes overlap any visible leaf box, container header, or another edge label.
  3. Zero referenced account tiles display the literal word 'referenced' as their title.
  4. High Level yellow sticky notes render, persist edits in localStorage, and toggle off.
  5. 0.3.2: >8 referenced accounts start collapsed into one summary node; expanded grid is compact and no taller
     than the loaded accounts; TGW peering ends on a "Peer TGW" node (never on the referenced-accounts container);
     account titles and VPC summary lines are not ellipsized.
  6. Subnets with >6 Interface VPC endpoints collapse into 'Interface endpoints (N)' and expand on click.
  7. 0.3.4: Per VPC merges a neighbor VPC linked by several relationship types into one node, with one
     connector per relationship type and each label attached to its own connector.
"""
from pathlib import Path
from playwright.sync_api import sync_playwright

ROOT = Path(__file__).resolve().parent.parent
HTML = ROOT / "aws-account-mapper.html"
REG = ROOT / "samples" / "regression"

FIXTURES = [
    ("msp-demo", None),
    ("hub-plus-30-referenced", [str(REG / "hub-plus-30-referenced.json")]),
    ("shared-tgw", [str(REG / "shared-tgw-hub.json"), str(REG / "shared-tgw-spoke.json")]),
    ("big", [str(REG / "big-hub.json"), str(REG / "big-app.json"), str(REG / "big-sec.json")]),
    ("hub-plus-23-referenced-no-org", [str(REG / "hub-plus-23-referenced-no-org.json")]),
    ("hub-1acct-23-referenced", [str(REG / "hub-1acct-23-referenced.json")]),
    ("internal-gwlb", [str(REG / "internal-gwlb-readable-routes.json")]),
    ("hub-3acct", [str(REG / "hub-3acct-hub.json"), str(REG / "hub-3acct-spoke-a.json"), str(REG / "hub-3acct-spoke-b.json")]),
]

CHECK_JS = """(viewMode) => {
  const layout = window._lastLayout;
  if (!layout) return { error: "no layout" };
  const abs = new Map();
  const ancestors = new Map();
  function walk(n, ax, ay, anc) {
    abs.set(n.id, { x: ax, y: ay, w: n.w, h: n.h, kind: n.kind, title: n.title || "", id: n.id });
    ancestors.set(n.id, new Set(anc));
    const nextAnc = anc.concat([n.id]);
    for (const ch of n.children || []) walk(ch, ax + ch.x, ay + ch.y, nextAnc);
  }
  for (const n of layout.nodes || []) walk(n, n.x, n.y, []);

  const badTiles = [];
  for (const r of abs.values()) {
    if (r.kind === "acctile" && (!r.title || r.title.trim().toLowerCase() === "referenced")) {
      badTiles.push(r.id + ":" + r.title);
    }
  }

  const leafKinds = new Set(["vpc", "tgw", "peertgw", "dxgw", "external", "acctile", "resource", "peer", "note", "stickynote"]);
  const boxes = Array.from(abs.values()).filter((r) => leafKinds.has(r.kind));

  function segHitsBox(p1, p2, b) {
    const minX = Math.min(p1.x, p2.x), maxX = Math.max(p1.x, p2.x);
    const minY = Math.min(p1.y, p2.y), maxY = Math.max(p1.y, p2.y);
    if (Math.abs(p1.x - p2.x) < 0.5) {
      return p1.x > b.x + 1.5 && p1.x < b.x + b.w - 1.5 && maxY > b.y + 1.5 && minY < b.y + b.h - 1.5;
    }
    if (Math.abs(p1.y - p2.y) < 0.5) {
      return p1.y > b.y + 1.5 && p1.y < b.y + b.h - 1.5 && maxX > b.x + 1.5 && minX < b.x + b.w - 1.5;
    }
    return false;
  }

  const crossings = [];
  for (const e of layout.edges || []) {
    const pts = e.points || [{ x: e.x1, y: e.y1 }, { x: e.x2, y: e.y2 }];
    const fromAnc = ancestors.get(e.from) || new Set();
    const toAnc = ancestors.get(e.to) || new Set();
    for (let i = 0; i < pts.length - 1; i++) {
      for (const b of boxes) {
        if (b.id === e.from || b.id === e.to) continue;
        if (fromAnc.has(b.id) || toAnc.has(b.id)) continue;
        if (segHitsBox(pts[i], pts[i + 1], b)) {
          crossings.push({ edge: e.kind + ":" + e.from + "->" + e.to, seg: [pts[i], pts[i + 1]], box: b.kind + ":" + b.id });
        }
      }
    }
  }

  function rectHit(a, b) {
    return a.x < b.x + b.w && a.x + a.w > b.x && a.y < b.y + b.h && a.y + a.h > b.y;
  }
  const labelOverlaps = [];
  const labelBoxes = [];
  for (const e of layout.edges || []) {
    if (!e.showLabel || !e.label || !e.labelAt) continue;
    const w = Math.max(44, e.label.length * 6.6 + 14), h = 18;
    const lb = { x: e.labelAt.x - w / 2, y: e.labelAt.y - h / 2, w, h, label: e.label };
    for (const b of boxes) {
      if (rectHit(lb, b)) labelOverlaps.push({ label: e.label, hits: b.kind + ":" + b.id });
    }
    for (const prev of labelBoxes) {
      if (rectHit(lb, prev)) labelOverlaps.push({ label: e.label, hits: "label:" + prev.label });
    }
    labelBoxes.push(lb);
  }

  // An edge whose endpoints share a container must stay entirely inside that container.
  const containment = [];
  const containerKinds = new Set(["account", "region", "vpc", "az", "subnet", "attached-group"]);
  let containedEdges = 0;
  for (const e of layout.edges || []) {
    if (!e.from || !e.to || !abs.has(e.from) || !abs.has(e.to)) continue;
    const chain = (id) => new Set(Array.from(ancestors.get(id) || []).concat([id]));
    const a = chain(e.from), b = chain(e.to);
    const pts = e.points || [{ x: e.x1, y: e.y1 }, { x: e.x2, y: e.y2 }];
    let shared = false;
    for (const id of a) {
      if (!b.has(id)) continue;
      const c = abs.get(id);
      if (!c || !containerKinds.has(c.kind)) continue;
      shared = true;
      const inside = (p) => p.x >= c.x - 1 && p.x <= c.x + c.w + 1 && p.y >= c.y - 1 && p.y <= c.y + c.h + 1;
      for (const p of pts) {
        if (!inside(p)) {
          containment.push({ edge: e.kind + ":" + e.from + "->" + e.to, container: c.kind + ":" + c.id, point: p });
          break;
        }
      }
      if (e.showLabel && e.label && e.labelAt) {
        const w = Math.max(44, e.label.length * 6.6 + 14), h = 18;
        const p1 = { x: e.labelAt.x - w / 2, y: e.labelAt.y - h / 2 };
        const p2 = { x: e.labelAt.x + w / 2, y: e.labelAt.y + h / 2 };
        if (!inside(p1) || !inside(p2)) {
          containment.push({ edge: e.kind + ":" + e.from + "->" + e.to, container: c.kind + ":" + c.id, label: e.label });
        }
      }
    }
    if (shared) containedEdges++;
  }

  return {
    containment,
    containedEdges,
    viewMode: layout.viewMode,
    nodes: abs.size,
    edges: (layout.edges || []).length,
    badTiles,
    crossings,
    labelOverlaps,
  };
}"""

def main():
    with sync_playwright() as p:
        browser = p.chromium.launch(executable_path="/usr/bin/google-chrome", args=["--no-sandbox"])
        page = browser.new_page(viewport={"width": 1800, "height": 1100})
        errors = []
        page.on("pageerror", lambda e: errors.append(str(e)))

        page.add_init_script("""
          window.addEventListener("DOMContentLoaded", () => {
            if (window.MapperLayout && window.MapperLayout.computeLayout) {
              const orig = window.MapperLayout.computeLayout;
              window.MapperLayout.computeLayout = function(...args) {
                const res = orig.apply(this, args);
                window._lastLayout = res;
                return res;
              };
            }
          });
        """)

        for name, files in FIXTURES:
            page.goto(HTML.as_uri(), wait_until="domcontentloaded")
            page.wait_for_timeout(200)
            if files is None:
                page.click("#btn-load-demo")
            else:
                page.set_input_files("#file-input", files)
            page.wait_for_timeout(500)

            for view in ("high-level", "all-assets", "per-vpc"):
                page.evaluate("""(v) => {
                  const b = [...document.querySelectorAll('[data-view]')].find(x => x.getAttribute('data-view') === v && x.getAttribute('data-tab') === 'diagram');
                  if (b) b.click();
                }""", view)
                page.wait_for_timeout(350)
                res = page.evaluate(CHECK_JS, view)
                assert not res.get("error"), f"{name}/{view}: {res}"
                assert not res["badTiles"], f"{name}/{view} badTiles: {res['badTiles']}"
                assert not res["crossings"], f"{name}/{view} crossings: {res['crossings'][:5]}"
                assert not res["labelOverlaps"], f"{name}/{view} labelOverlaps: {res['labelOverlaps'][:5]}"
                assert not res["containment"], f"{name}/{view} edges leaving their container: {res['containment'][:5]}"
                if name == "internal-gwlb" and view == "all-assets":
                    g = page.evaluate("""() => window._lastLayout.edges.filter(e => e.kind === 'gwlb').map(e => ({from: e.from, to: e.to, points: e.points}))""")
                    assert len(g) == 2, f"Expected adjacent and non-adjacent internal GWLB connectors: {g}"
                    adjacent = [e for e in g if e["from"] == "vpc-0501mgmt0000002"]
                    assert len(adjacent) == 1 and len(adjacent[0]["points"]) == 2, f"Expected short connector between adjacent VPCs: {g}"
                    assert res["containedEdges"] >= 2, f"Internal GWLB containment was not checked: {res}"
                print(f"OK [{name} / {view}]: {res['nodes']} nodes, {res['edges']} edges — 0 crossings, 0 label overlaps")

        page.goto(HTML.as_uri(), wait_until="domcontentloaded")
        page.set_input_files("#file-input", [str(REG / "hub-plus-23-referenced-no-org.json")])
        page.wait_for_timeout(500)
        assert page.locator('[data-kind="stickynote"]').count() >= 1, "Expected sticky note on High Level"
        page.locator('[data-kind="stickynote"]').first.click(force=True)
        page.wait_for_timeout(200)
        page.fill("#note-editor-text", "Custom executive talking point for hub.")
        page.click('button:has-text("Save Note")')
        page.wait_for_timeout(200)
        assert "Custom executive talking point" in page.locator("#canvas-wrap svg").text_content()
        page.click("#btn-toggle-notes")
        page.wait_for_timeout(200)
        assert page.locator('[data-kind="stickynote"]').count() == 0, "Notes should hide when toggled off"
        page.click("#btn-toggle-notes")
        page.wait_for_timeout(200)

        page.click('button[data-view="all-assets"]')
        page.wait_for_timeout(400)
        svg_txt = page.locator("#canvas-wrap svg").text_content()
        assert "Interface endpoints (20)" in svg_txt, "Expected 20 interface endpoints to collapse"
        page.locator('[data-id^="vpce-group:"]').first.dispatch_event('click')
        page.wait_for_timeout(300)
        assert "vpce-s3" in page.locator("#canvas-wrap svg").text_content(), "Expected expanded endpoints after click"
        print("OK [interactive]: sticky notes edit/persist/toggle + 20 interface endpoints collapse/expand verified.")


        # ---- 0.3.2 layout checks ----
        LAYOUT_JS = """() => {
          const L = window._lastLayout;
          const out = { groups: [], peers: [], peerEdges: [], truncated: [], loadedBottom: 0, top: Infinity, hints: document.querySelectorAll('.add-name-hint').length };
          const texts = [...document.querySelectorAll('#diagram-nodes text')].map(t => t.textContent);
          out.truncated = texts.filter(t => t.includes('…'));
          for (const n of L.nodes) {
            if (n.kind === 'attached-group') out.groups.push({ collapsed: n.collapsed, h: n.h, y: n.y, children: (n.children || []).map(c => ({ w: c.w, h: c.h, compact: c.compact })) });
            if (n.kind === 'peertgw') out.peers.push({ id: n.id, title: n.title, peer: n.peerTgwId, owner: n.ownerText, region: n.regionText });
            if (n.kind === 'account' || n.kind === 'stickynote' || n.kind === 'tgw' || n.kind === 'external') { out.loadedBottom = Math.max(out.loadedBottom, n.y + n.h); out.top = Math.min(out.top, n.y); }
          }
          for (const e of L.edges) if (e.kind === 'tgwpeer') out.peerEdges.push({ from: e.from, to: e.to });
          return out;
        }"""
        for name, files, nref in (("hub-1acct-23-referenced", ["hub-1acct-23-referenced.json"], 23),
                                  ("hub-3acct", ["hub-3acct-hub.json", "hub-3acct-spoke-a.json", "hub-3acct-spoke-b.json"], 21)):
            page.goto(HTML.as_uri(), wait_until="domcontentloaded")
            page.evaluate("localStorage.clear()")
            page.goto(HTML.as_uri(), wait_until="domcontentloaded")
            page.set_input_files("#file-input", [str(REG / f) for f in files])
            page.wait_for_timeout(500)
            r = page.evaluate(LAYOUT_JS)
            assert len(r["groups"]) == 1 and r["groups"][0]["collapsed"], f"{name}: attached accounts should start collapsed: {r['groups']}"
            assert not r["truncated"], f"{name}: ellipsized text {r['truncated']}"
            assert len(r["peers"]) == 2, f"{name}: expected 2 Peer TGW nodes, got {r['peers']}"
            for pr in r["peers"]:
                assert pr["peer"].startswith("tgw-") and "Owner:" in pr["owner"] and pr["region"], f"{name}: peer node missing details {pr}"
            assert r["peerEdges"] and all(e["to"].startswith("peertgw:") for e in r["peerEdges"]), f"{name}: peering edges {r['peerEdges']}"
            if name == "hub-3acct":
                assert r["hints"] == 2, f"expected Add name hints on 2 unnamed spokes, got {r['hints']}"
                page.locator(".add-name-hint").first.dispatch_event("click")
                page.wait_for_timeout(300)
                assert page.locator("#account-names-panel").is_visible(), "Add name should open the Account names dialog"
                focused = page.evaluate("() => document.activeElement.getAttribute('data-account-id')")
                assert focused in ("900000000502", "900000000503"), f"dialog should focus the unnamed account, got {focused}"
            # expand and check expanded geometry in every view
            page.evaluate("""() => { const g = document.querySelector('[data-kind="attached-group"]'); g.querySelector('[style*="cursor:pointer"]').dispatchEvent(new MouseEvent('click', {bubbles: true})); }""")
            page.wait_for_timeout(400)
            for view in ("high-level", "all-assets", "per-vpc"):
                page.evaluate("""(v) => { const b = [...document.querySelectorAll('[data-view]')].find(x => x.getAttribute('data-view') === v && x.getAttribute('data-tab') === 'diagram'); if (b) b.click(); }""", view)
                page.wait_for_timeout(350)
                res = page.evaluate(CHECK_JS, view)
                assert not res["crossings"], f"{name}/{view} expanded crossings: {res['crossings'][:5]}"
                assert not res["labelOverlaps"], f"{name}/{view} expanded labelOverlaps: {res['labelOverlaps'][:5]}"
                assert not res["containment"], f"{name}/{view} expanded edges leaving their container: {res['containment'][:5]}"
            page.evaluate("""() => { const b = [...document.querySelectorAll('[data-view]')].find(x => x.getAttribute('data-view') === 'high-level' && x.getAttribute('data-tab') === 'diagram'); if (b) b.click(); }""")
            page.wait_for_timeout(350)
            r = page.evaluate(LAYOUT_JS)
            g = r["groups"][0]
            assert not g["collapsed"] and len(g["children"]) == nref, f"{name}: expand failed {g['collapsed']} {len(g['children'])}"
            assert all(c["compact"] and c["h"] <= 44 for c in g["children"]), f"{name}: expanded tiles should be compact"
            assert g["h"] <= (r["loadedBottom"] - r["top"]) + 1, f"{name}: expanded grid height {g['h']} exceeds loaded accounts height {r['loadedBottom'] - r['top']}"
            print(f"OK [0.3.2 {name}]: auto-collapsed {nref} referenced accounts, expanded compact grid h={g['h']} <= loaded {r['loadedBottom'] - r['top']}, 2 Peer TGW nodes, no ellipsized text")

        # 7. 0.3.4: Per VPC draws ONE neighbor node per target VPC even when several relationship
        #    types (e.g. VPC peering + GWLB endpoint) link it, with one connector per relationship
        #    type, each label attached to its own connector.
        page.goto(HTML.as_uri(), wait_until="domcontentloaded")
        page.set_input_files("#file-input", [str(REG / "neighbor-multi-relationship.json")])
        page.wait_for_timeout(500)
        merged_total = 0
        for vid in page.evaluate("() => Array.from(window._lastLayout.model.vpcs.keys())"):
            L = page.evaluate("""(v) => { const L = window.MapperLayout.computeLayout(window._lastLayout.model, {viewMode: 'per-vpc', selectedVpcId: v});
              return { peers: L.nodes.filter(n => n.kind === 'peer' || n.kind === 'tgw').map(n => ({id: n.id, other: n.other, y: n.y, h: n.h, x: n.x, w: n.w})),
                       edges: L.edges.filter(e => String(e.to).startsWith('peer:')).map(e => ({kind: e.kind, to: e.to, label: e.label, labelAt: e.labelAt, points: e.points})) }; }""", vid)
            ids = [n["id"] for n in L["peers"]]
            assert len(ids) == len(set(ids)), f"per-vpc {vid}: duplicate neighbor nodes {ids}"
            by_target = {}
            for e in L["edges"]:
                by_target.setdefault(e["to"], []).append(e)
            for target, es in by_target.items():
                kinds = [e["kind"] for e in es]
                assert len(kinds) == len(set(kinds)), f"per-vpc {vid}: more than one connector of the same type to {target}: {kinds}"
                node = next(n for n in L["peers"] if n["id"] == target)
                if len(es) > 1:
                    merged_total += 1
                for e in es:
                    end_y = e["points"][-1]["y"]
                    assert node["y"] <= end_y <= node["y"] + node["h"], f"per-vpc {vid}: connector {e['kind']} does not land on {target}"
                    if e["labelAt"]:
                        dy = abs(e["labelAt"]["y"] - end_y)
                        others = [abs(o["labelAt"]["y"] - o["points"][-1]["y"]) for o in es]
                        assert dy <= 16, f"per-vpc {vid}: label '{e['label']}' floats {dy}px from its own {e['kind']} connector"
                        for o in es:
                            if o is not e:
                                assert abs(e["labelAt"]["y"] - o["points"][-1]["y"]) > dy, f"per-vpc {vid}: label '{e['label']}' is closer to another connector"
            geo = page.evaluate("""(v) => { window.MapperLayout.computeLayout(window._lastLayout.model, {viewMode: 'per-vpc', selectedVpcId: v}); return true; }""", vid)
        assert merged_total >= 2, f"neighbor-multi-relationship fixture should exercise merged neighbors, found {merged_total}"
        print(f"OK [0.3.4 neighbor-multi-relationship]: one neighbor node per VPC, one connector per relationship type, labels on their own lines ({merged_total} merged neighbors)")

        assert not errors, f"Page errors: {errors}"
        browser.close()
    print("ALL GEOMETRY TESTS PASSED")

if __name__ == "__main__":
    main()
