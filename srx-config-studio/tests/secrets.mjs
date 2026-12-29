// SPDX-License-Identifier: Apache-2.0
import fs from 'node:fs';
import path from 'node:path';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { E, here, openBrowser, tempDir, VIEWS } from './helper.mjs';

const tmp = tempDir();
const fixture = fs.readFileSync(path.join(here, 'fixtures', 'secrets.conf'), 'utf8');
// SSH key values also embed the LEAK marker.
function clean(text, where) {
  assert(!text.includes('LEAK'), where + ' contains a secret: ' + (text.match(/.{0,40}LEAK.{0,40}/s) || [''])[0]);
}
const b = await openBrowser();
const { page } = b;
for (const [format, text] of [['curly', fixture], ['set', E.serSet(E.parse(fixture).tree).replace('archived custom-entry', 'archived client-secret')]]) {
  await b.load('secrets-' + format + '.conf', text);
  for (const v of VIEWS) {
    await b.view(v);
    clean(await page.content(), format + ' page ' + v);
  }
  await b.view('raw');
  for (const f of ['set', 'curly']) {
    await page.selectOption('#rawFmt', f);
    clean(await page.content(), format + ' raw ' + f);
  }
  await b.view('export');
  assert((await page.locator('#main').innerText()).includes('Replaces recognized password hashes, pre-shared keys, SNMP communities'), 'ordinary interface text must remain readable');
  await b.view('search');
  await page.fill('#globalSearch', 'LEAK-TACACS');
  assert.match(await page.locator('#main').innerText(), /0 matches/, 'search must not reveal hidden secrets');
  await page.fill('#globalSearch', '');

  // Hidden exports must stay redacted even while the screen reveals secrets.
  await page.click('#btnReveal');
  await b.view('device');
  assert((await page.locator('#main').innerText()).includes('LEAK-TACACS'), 'Reveal secrets shows the value');
  await b.view('export');
  const red = (await b.download('exp-redacted')).toString();
  const csv = (await b.download('csv-rules')).toString();
  const xlsx = await b.download('xlsx');
  const xp = path.join(tmp, 'secrets.xlsx');
  fs.writeFileSync(xp, xlsx);
  const unpacked = execFileSync('python3', ['-c', 'import sys,zipfile; z=zipfile.ZipFile(sys.argv[1]); print("".join(z.read(n).decode("utf8") for n in z.namelist()))', xp], { encoding: 'utf8', maxBuffer: 20e6 });
  clean(red, format + ' redacted copy');
  clean(csv, format + ' CSV');
  clean(unpacked, format + ' Excel');
  assert.match(red, /NOT LOADABLE/);
  assert.match(red, /<REDACTED>/);
  assert.match(red, /BGP-CUSTOMER/, 'routing communities remain readable');
  const full = (await b.download('exp-full-curly')).toString();
  const fullSet = (await b.download('exp-full-set')).toString();
  assert.equal(E.canonStr(E.parse(full).tree), E.canonStr(E.parse(text).tree), 'full export keeps the configuration');
  assert(fullSet.includes('LEAK-TACACS'), 'full set export keeps working secrets');

  // Load again: a newly loaded configuration starts with secrets hidden.
  await b.load('again-' + format + '.conf', text);
  assert.equal(await page.evaluate(() => window.SRXStudio.S.reveal), false);

  // Changing a secret must also hide the old and new values on the Changes page.
  await page.evaluate(() => {
    const X = window.SRXStudio;
    const root = X.S.tree.children.find(n => !n.cm && n.k[0].v === 'system');
    const t = root.c.find(n => n.k[0].v === 'tacplus-server');
    const walk = n => { if (!n.cm && n.k[0].v === 'secret') n.k[1].v = 'LEAK-NEW-TACACS'; if (n.c) n.c.forEach(walk); };
    walk(t);
    afterChange();
  });
  await b.view('changes');
  clean(await page.content(), format + ' changes');
  console.log('ok secrets', format);
}
await b.close();
