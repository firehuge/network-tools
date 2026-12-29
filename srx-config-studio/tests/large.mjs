// SPDX-License-Identifier: Apache-2.0
import fs from 'node:fs';
import path from 'node:path';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { openBrowser, tempDir } from './helper.mjs';

let s = 'version 21.4R1;\nsystem {\n    host-name BIG-SRX;\n    root-authentication { encrypted-password FAKE-LARGE-PASSWORD; }\n}\nsecurity {\n    address-book {\n        global {\n';
for (let i = 0; i < 10000; i++) s += `            address A${i} 2001:db8::${(i + 1).toString(16)}/128;\n`;
s += '        }\n    }\n    policies {\n        from-zone trust to-zone untrust {\n';
for (let i = 0; i < 5000; i++) s += `            policy P${i} {\n                match {\n                    source-address A${i};\n                    destination-address A${i+5000};\n                    application junos-http;\n                }\n                then {\n                    permit;\n                }\n            }\n`;
s += '        }\n    }\n}\n';

const b = await openBrowser();
const { page } = b;
let t = Date.now();
await b.load('large.conf', s);
console.log('load ms', Date.now() - t);
assert.equal(await page.evaluate(() => window.SRXStudio.E.model.policyRows(window.SRXStudio.S.tree).length), 5000);

t = Date.now(); await b.view('secpol');
console.log('policies view ms', Date.now() - t);
assert.equal(await page.locator('table tbody tr').count(), 500);
t = Date.now(); await page.click('nav a[data-view="addresses"]', { timeout: 120000 });
console.log('addresses view ms', Date.now() - t);
t = Date.now(); await b.view('raw');
assert(!(await page.locator('#rawpre').textContent()).includes('FAKE-LARGE-PASSWORD'));
console.log('raw view ms', Date.now() - t);
t = Date.now(); await b.view('changes');
console.log('changes view ms', Date.now() - t);

await b.view('secpol');
t = Date.now();
await page.locator('table tbody tr').first().locator('[data-act="pol-toggle"]').click();
assert.deepEqual(await page.evaluate(() => window.SRXStudio.DIFF().commands),
  ['deactivate security policies from-zone trust to-zone untrust policy P0']);
console.log('edit ms', Date.now() - t);

t = Date.now();
const file = path.join(tempDir(), 'large.xlsx');
fs.writeFileSync(file, await b.download('xlsx'));
const count = execFileSync('python3', ['-c',
  'import sys,openpyxl; w=openpyxl.load_workbook(sys.argv[1],read_only=True); s=w["Security Rules"]; print(sum(1 for _ in s.iter_rows(values_only=True)))',
  file], { encoding: 'utf8' }).trim();
assert.equal(Number(count), 5001);
console.log('ok large configuration: 5000 policies, 10000 addresses; Excel ms', Date.now() - t);
await b.close();
