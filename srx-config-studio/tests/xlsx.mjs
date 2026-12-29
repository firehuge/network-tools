// SPDX-License-Identifier: Apache-2.0
import fs from 'node:fs';
import path from 'node:path';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { E, here, inputFiles, sample, openBrowser, tempDir } from './helper.mjs';

const tmp = tempDir();
const out = process.env.SRX_XLSX_OUT ? path.resolve(process.env.SRX_XLSX_OUT) : tmp;
fs.mkdirSync(out, { recursive: true });
const b = await openBrowser();
const { page } = b;
const checks = [];

async function save(name, expected) {
  const file = path.join(out, name + '.xlsx');
  fs.writeFileSync(file, await b.download('xlsx'));
  const counts = await page.evaluate(() => ({
    security: window.SRXStudio.E.model.policyRows(window.SRXStudio.S.tree).length,
    nat: window.SRXStudio.E.model.natRows(window.SRXStudio.S.tree).length,
  }));
  checks.push({ file, name, ...counts, ...expected });
}

let index = 0;
for (const file of inputFiles()) {
  await b.load('input-' + (++index) + '-' + path.basename(file), fs.readFileSync(file));
  await save(index === 1 && !process.argv[2] ? 'sample' : 'input-' + index, {});
}

const edge = `version 21.4R1;
system {
    host-name EDGE;
    root-authentication {
        encrypted-password "$6$abc$FAKEHASHVALUE";
    }
}
security {
    ike {
        policy P {
            pre-shared-key ascii-text "$9$FAKEPSK";
        }
    }
    address-book {
        global {
            address "=EVIL" 192.0.2.1/32;
            address "+PLUS" 192.0.2.2/32;
            address "-MINUS" 192.0.2.3/32;
            address "@AT" 192.0.2.4/32;
            address "QUOTE<&>" 192.0.2.5/32;
            address-set BIG {
${Array.from({length: 1800}, (_, i) => '                address M' + i + ';').join('\n')}
            }
            address-set NEST {
                address-set BIG;
                address "=EVIL";
            }
${Array.from({length: 1800}, (_, i) => '            address M' + i + ' 2001:db8::' + (i + 1).toString(16) + '/128;').join('\n')}
        }
    }
    policies {
        from-zone trust to-zone untrust {
            policy "=formula-name" {
                description "starts with = and has <b>&\\"quotes\\"</b>";
                match {
                    source-address NEST;
                    destination-address [ "=EVIL" "+PLUS" "-MINUS" "@AT" "QUOTE<&>" ];
                    application [ junos-http junos-unknown-xyz ];
                }
                then {
                    permit {
                        tunnel {
                            ipsec-vpn VPN1;
                        }
                    }
                }
            }
        }
    }
}
`;
await b.load('edge.conf', edge);
await save('edge', {});
await b.load('empty.conf', "version 21.4R1;\nsystem {\n    host-name EMPTY;\n}\n");
await save('empty', {});
await b.load('nested-sets.conf', fs.readFileSync(path.join(here, 'fixtures', 'nested-sets.conf'), 'utf8'));
await save('nested', {});

await b.load('edited.conf', fs.readFileSync(sample, 'utf8'));
await b.view('secpol');
await page.locator('tr', { hasText: 'trust-block-telnet' }).first().locator('[data-act="pol-up"]').click();
await page.locator('tr', { hasText: 'trust-web' }).first().locator('[data-act="pol-toggle"]').click();
await page.locator('tr', { hasText: 'trust-to-hq' }).first().locator('[data-act="pol-edit"]').click();
await page.fill('#fDesc', 'Edited description');
await page.click('#dlgOk');
await save('edited', {});

const manifest = path.join(tmp, 'manifest.json');
fs.writeFileSync(manifest, JSON.stringify(checks));
process.stdout.write(execFileSync('python3', [path.join(here, 'check_xlsx.py'), manifest], { encoding: 'utf8' }));
await b.close();
