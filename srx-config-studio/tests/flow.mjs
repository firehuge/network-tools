// SPDX-License-Identifier: Apache-2.0
import assert from 'node:assert/strict';
import { E, openBrowser } from './helper.mjs';

const b = await openBrowser();
const { page } = b;
await page.click('#btnSample');
const cmds = () => page.evaluate(() => window.SRXStudio.DIFF().commands);
const policies = () => page.evaluate(() => window.SRXStudio.E.model.policyRows(window.SRXStudio.S.tree).map(p => ({ name: p.name, off: !!p.node.i, desc: p.desc })));
const row = name => page.locator('tr', { hasText: name }).first();

await b.view('secpol');
await row('trust-block-telnet').locator('[data-act="pol-up"]').click();
assert.deepEqual((await policies()).slice(0, 2).map(p => p.name), ['trust-block-telnet', 'trust-web']);

await row('trust-web').locator('[data-act="pol-toggle"]').click();
assert((await policies()).find(p => p.name === 'trust-web').off);

await row('trust-to-hq').locator('[data-act="pol-edit"]').click();
await page.fill('#fDesc', 'Edited description');
await page.check('#fLogClose');
await page.click('#dlgOk');
assert.equal((await policies()).find(p => p.name === 'trust-to-hq').desc, 'Edited description');

await b.view('addresses');
await row('TRUST-NET').locator('[data-act="addr-rename"]').click();
await page.fill('#fName', 'TRUST-LAN');
await page.click('#dlgOk');
assert((await cmds()).some(c => c.includes('TRUST-LAN')));
const count = (await cmds()).length;
await page.click('#btnUndo');
assert((await cmds()).length < count);
await page.click('#btnRedo');
assert.equal((await cmds()).length, count);

await b.view('addresses');
await row('TRUST-LAN').locator('[data-act="addr-del"]').click();
assert(await page.locator('#dlg').isVisible(), 'deleting an object in use is blocked');
await page.click('#dlgCancel');
assert((await page.locator('#main').innerText()).includes('TRUST-LAN'));

const changes = (await b.download('exp-changes')).toString();
const lines = changes.split(String.fromCharCode(10)).filter(l => l && !l.startsWith('#'));
assert.deepEqual(lines, await cmds());
const applied = await page.evaluate(lines => {
  const X = window.SRXStudio;
  return X.E.selfCheck(X.S.orig, X.S.tree, lines);
}, lines);
assert(applied.ok, applied.reason);

for (const action of ['exp-full-curly', 'exp-full-set']) {
  const full = (await b.download(action)).toString();
    assert.deepEqual(E.flatLines(E.parse(full).tree).sort(), E.flatLines(E.parse(await page.evaluate(() => window.SRXStudio.E.serCurly(window.SRXStudio.S.tree))).tree).sort());
  assert(full.includes('TRUST-LAN'));
}
const xlsx = await b.download('xlsx');
assert.equal(xlsx.subarray(0, 2).toString(), 'PK');

await b.view('secpol');
await row('trust-block-telnet').locator('[data-act="pol-del"]').click();
assert(!(await policies()).some(p => p.name === 'trust-block-telnet'));
await b.close();
console.log('ok browser edits, undo, redo and exports');
