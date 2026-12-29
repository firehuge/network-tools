// SPDX-License-Identifier: Apache-2.0
import fs from 'node:fs';
import path from 'node:path';
import assert from 'node:assert/strict';
import { here, openBrowser, VIEWS } from './helper.mjs';

const b = await openBrowser();
const { page } = b;
await b.load('hostile.conf', fs.readFileSync(path.join(here, 'fixtures', 'hostile.conf'), 'utf8'));
for (const v of VIEWS) {
  await b.view(v);
  assert.equal(await page.locator('#main img, #main script, nav img, nav script').count(), 0, v);
}
await b.view('raw');
assert((await page.locator('#main').innerText()).includes('<script>alert(3)</script>'));
await b.view('secpol');
await page.locator('[data-act="pol-edit"]').first().click();
assert.equal(await page.locator('#dlg img, #dlg script').count(), 0);
await page.locator('#dlgCancel').click();
assert.deepEqual(b.dialogs, []);
await b.close();
console.log('ok hostile strings are displayed as text');
