// SPDX-License-Identifier: Apache-2.0
import fs from 'node:fs';
import assert from 'node:assert/strict';
import zlib from 'node:zlib';
import { sample, openBrowser } from './helper.mjs';

const b = await openBrowser();
const { page } = b;
const text = fs.readFileSync(sample, 'utf8');
await b.load('sample.conf.gz', zlib.gzipSync(text));
assert.equal(await page.evaluate(() => window.SRXStudio.S.fileName), 'sample.conf.gz');
assert.equal(await page.evaluate(() => window.SRXStudio.E.model.policyRows(window.SRXStudio.S.tree).length), 11);

for (const [name, body, format] of [
  ['config.xml', '<configuration><system><host-name>X</host-name></system></configuration>', 'XML'],
  ['config.json', JSON.stringify({ configuration: { system: { 'host-name': 'X' } } }), 'JSON'],
]) {
  await page.reload();
  await b.load(name, body);
  assert.equal(await page.evaluate(() => window.SRXStudio.S.tree), null);
  assert((await page.locator('#main').innerText()).includes(format));
}
await page.reload();
await page.fill('#pasteArea', text);
await page.click('#btnPaste');
assert.equal(await page.evaluate(() => window.SRXStudio.S.fileName), 'pasted text');
await b.close();
console.log('ok gzip, pasted input, rejected XML and JSON');
