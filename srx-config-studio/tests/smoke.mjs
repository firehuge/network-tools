// SPDX-License-Identifier: Apache-2.0
import fs from 'node:fs';
import path from 'node:path';
import assert from 'node:assert/strict';
import { E, root, sample, sampleSet, htmlPath, openBrowser, VIEWS } from './helper.mjs';

const pkg = JSON.parse(fs.readFileSync(path.join(root, 'package.json'), 'utf8'));
const latest = 'https://github.com/firehuge/network-tools/tree/main/srx-config-studio';
const b = await openBrowser();
const { page } = b;

assert((await page.locator('#tool-meta').innerText()).includes('v' + pkg.version + ' · Public Beta · built ' + pkg.buildDate));
const links = page.locator('a', { hasText: 'Get the latest version' });
assert.equal(await links.count(), 2);
for (let i = 0; i < await links.count(); i++) {
  assert.equal(await links.nth(i).getAttribute('href'), latest);
  assert.match(await links.nth(i).getAttribute('rel'), /noreferrer/);
}
const csp = await page.locator('meta[http-equiv="Content-Security-Policy"]').getAttribute('content');
assert.match(csp, /connect-src 'none'/);
assert.match(csp, /default-src 'none'/);
const html = fs.readFileSync(htmlPath, 'utf8');
assert(!/\bfetch\s*\(|XMLHttpRequest|WebSocket|sendBeacon|EventSource|importScripts/.test(html), 'no network APIs');
assert.match(await page.locator('#main').innerText(), /not yet loaded on a real SRX/);

await page.click('#btnSample');
const loaded = await page.evaluate(() => window.SRXStudio.E.serCurly(window.SRXStudio.S.tree));
assert.equal(E.canonStr(E.parse(loaded).tree), E.canonStr(E.parse(fs.readFileSync(sample, 'utf8')).tree));

const files = process.argv.slice(2);
const inputs = files.length ? files.map(f => [path.basename(f), fs.readFileSync(f, 'utf8')]) :
  [['sample-srx300.conf', fs.readFileSync(sample, 'utf8')], ['sample-srx300.set', fs.readFileSync(sampleSet, 'utf8')]];
for (const [name, text] of inputs) {
  await b.load(name, text);
  for (const v of VIEWS) {
    await b.view(v);
    const err = await page.locator('#main .banner.err').allTextContents();
    assert.deepEqual(err, [], name + ' / ' + v);
  }
  if (!files.length) {
    const issues = await page.evaluate(() => validate());
    assert.deepEqual(issues.filter(i => i.level === 'error').map(i => i.where + ': ' + i.msg),
      ['untrust > trust policy missing-object: Destination address OLD-SERVER is unresolved']);
    assert(!issues.some(i => /host bits/.test(i.msg)), 'sample subnets are aligned');
  }
  console.log('ok all', VIEWS.length, 'pages', name);
}
await page.click('#btnTheme');
assert.equal(await page.locator('html').getAttribute('data-theme'), 'dark');

// The latest-version link opens only after a click. Intercept it so the test stays offline.
let clicked = [];
await b.context.route('https://github.com/**', route => {
  clicked.push(route.request().url());
  return route.fulfill({ status: 200, contentType: 'text/html', body: 'test' });
});
assert.deepEqual(b.requests, []);
const popup = b.context.waitForEvent('page');
await page.click('#tool-meta a');
const p2 = await popup;
await p2.waitForLoadState();
assert.deepEqual(clicked, [latest]);
await b.browser.close();
assert.deepEqual(b.errors, []);
console.log('ok version stamp, offline behavior and user-clicked link');
