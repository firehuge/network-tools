
import json
from pathlib import Path
from playwright.sync_api import sync_playwright
ROOT = Path(__file__).resolve().parent.parent
HTML = ROOT / 'aws-account-mapper.html'
import sys
sys.path.insert(0, str(Path(__file__).resolve().parent))
from make_icon_fixture import build
ICON_ZIP = build()
OUT = ROOT / 'tests' / 'output'
OUT.mkdir(exist_ok=True)
with sync_playwright() as p:
    b = p.chromium.launch(executable_path='/usr/bin/google-chrome', args=['--no-sandbox'])
    ctx = b.new_context(viewport={'width': 1600, 'height': 1000})
    pg = ctx.new_page()
    errs = []; pg.on('pageerror', lambda e: errs.append(str(e)))
    net = []; pg.on('request', lambda r: net.append(r.url) if not r.url.startswith(('file://','blob:','data:')) else None)
    pg.goto(HTML.as_uri()); pg.click('#btn-load-demo'); pg.wait_for_timeout(500)
    assert pg.locator('#canvas-wrap svg image').count() == 0
    pg.set_input_files('#icon-pack-file', str(ICON_ZIP))
    pg.wait_for_timeout(800)
    slots = pg.evaluate('() => window.MapperIconPack.loaded()')
    print('slots', slots)
    imgs = pg.locator('#canvas-wrap svg image').count()
    print('images on high level', imgs)
    assert imgs > 0, 'official icons not rendered'
    pg.screenshot(path=str(OUT / 'icons-high.png'))
    pg.reload(); pg.wait_for_timeout(800)
    slots2 = pg.evaluate('() => window.MapperIconPack.loaded()')
    assert slots2 == slots, ('not persisted', slots2)
    pg.click('#btn-load-demo'); pg.wait_for_timeout(500)
    assert pg.locator('#canvas-wrap svg image').count() > 0
    pg.click('#btn-icon-pack-clear'); pg.wait_for_timeout(400)
    assert pg.locator('#canvas-wrap svg image').count() == 0
    assert not errs, errs
    assert not net, net
    print('OK icon pack: loaded locally, rendered, remembered in IndexedDB, cleared; no network')
    b.close()
