// SPDX-License-Identifier: Apache-2.0
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const here = path.dirname(fileURLToPath(import.meta.url));
const root = path.resolve(here, '..');
const tests = [
  ['python3', 'xcheck.py'],
  [process.execPath, 'selfcheck.mjs'],
  [process.execPath, 'editcheck.mjs'],
  [process.execPath, 'smoke.mjs'],
  [process.execPath, 'inputs.mjs'],
  [process.execPath, 'flow.mjs'],
  [process.execPath, 'hostile.mjs'],
  [process.execPath, 'secrets.mjs'],
  [process.execPath, 'xlsx.mjs'],
  [process.execPath, 'large.mjs'],
];
const failed = [];
for (const [cmd, file] of tests) {
  if (file === 'large.mjs' && process.argv.includes('--skip-large')) continue;
  const r = spawnSync(cmd, [path.join(here, file)], { cwd: root, stdio: 'inherit', env: { ...process.env, PYTHONDONTWRITEBYTECODE: '1' } });
  if (r.status !== 0) failed.push(file);
}
if (failed.length) {
  console.error('Failed: ' + failed.join(', '));
  process.exit(1);
}
console.log('All SRX Config Studio tests passed.');
