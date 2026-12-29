// SPDX-License-Identifier: Apache-2.0
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import { fileURLToPath, pathToFileURL } from 'node:url';

export const here = path.dirname(fileURLToPath(import.meta.url));
export const root = path.resolve(here, '..');
export const sample = path.join(root, 'samples', 'sample-srx300.conf');
export const sampleSet = path.join(root, 'samples', 'sample-srx300.set');
const require = createRequire(path.join(root, 'package.json'));
require(path.join(root, 'src', 'engine.js'));
export const E = globalThis.SRXEngine;
export const htmlPath = process.env.SRX_HTML ? path.resolve(process.env.SRX_HTML) : path.join(root, 'srx-config-studio.html');

export function inputFiles() {
  const args = process.argv.slice(2);
  return args.length ? args.map(f => path.resolve(f)) : [sample, sampleSet];
}

export function tempDir() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'srx-config-studio-test-'));
  process.on('exit', () => fs.rmSync(dir, { recursive: true, force: true }));
  return dir;
}

export const VIEWS = ['dashboard','secpol','nat','addresses','addrsets','apps','appsets','schedulers','interfaces','zones','routes','routing','dhcp','vpn','device','users','screens','groups','other','raw','changes','validate','export','search'];

export async function openBrowser() {
  let pw;
  try {
    pw = process.env.PLAYWRIGHT_MODULE ? require(path.resolve(process.env.PLAYWRIGHT_MODULE)) : require('playwright-core');
  } catch {
    pw = require('playwright');
  }
  const executablePath = process.env.CHROME_PATH || ['/usr/bin/google-chrome-stable', '/usr/bin/google-chrome', '/usr/bin/chromium', '/usr/bin/chromium-browser'].find(p => fs.existsSync(p));
  const browser = await pw.chromium.launch({ ...(executablePath ? { executablePath } : {}), args: ['--no-sandbox'] });
  const context = await browser.newContext({ viewport: { width: 1400, height: 900 }, acceptDownloads: true });
  const page = await context.newPage();
  const errors = [], requests = [], dialogs = [];
  page.on('pageerror', e => errors.push('pageerror: ' + e.message));
  page.on('console', m => { if (m.type() === 'error') errors.push('console: ' + m.text()); });
  const watch = p => p.on('request', r => { if (!/^(file:|blob:|data:)/.test(r.url())) requests.push(r.url()); });
  watch(page);
  page.on('dialog', d => { dialogs.push(d.message()); d.accept(); });
  await page.goto(pathToFileURL(htmlPath).href);

  async function view(name) { await page.click('nav a[data-view="' + name + '"]'); }
  async function load(name, text) {
    await page.setInputFiles('#file', { name: path.basename(name), mimeType: 'application/octet-stream', buffer: Buffer.isBuffer(text) ? text : Buffer.from(text) });
    await page.waitForFunction(n => {
      return window.SRXStudio.S.fileName === n || !!document.querySelector('#main .banner.err');
    }, path.basename(name));
  }
  async function download(action) {
    await view('export');
    let finished = false;
    const dl = page.waitForEvent('download').finally(() => { finished = true; });
    await page.click('[data-act="' + action + '"]');
    while (!finished) {
      if (await page.locator('#dlgAnyway').isVisible()) {
        await page.click('#dlgAnyway');
        break;
      }
      await new Promise(resolve => setTimeout(resolve, 25));
    }
    const d = await dl;
    return fs.readFileSync(await d.path());
  }
  async function close() {
    await browser.close();
    assert.deepEqual(errors, [], 'browser errors');
    assert.deepEqual(requests, [], 'unexpected network requests');
  }
  return { browser, context, page, errors, requests, dialogs, view, load, download, close };
}
