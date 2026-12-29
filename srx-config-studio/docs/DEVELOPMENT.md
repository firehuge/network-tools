# Build and run tests

Requires Python 3, Node.js 20 or later, openpyxl and Chrome or Chromium for the tests.

```sh
cd srx-config-studio
npm install
npm test
```

`python3 src/assemble.py` builds `srx-config-studio.html` from `src/` and `samples/sample-srx300.conf`.
Version and build date come from `package.json`.

Set `CHROME_PATH` to use a specific browser. If Playwright is installed elsewhere, set `PLAYWRIGHT_MODULE` to its directory.
`node tests/run.mjs --skip-large` skips the 5,000-rule test. `node tests/selfcheck.mjs`, `node tests/editcheck.mjs`,
`python3 tests/xcheck.py`, `node tests/smoke.mjs` and `node tests/xlsx.mjs` also accept configuration files as arguments.
Set `SRX_XLSX_OUT` to keep the workbooks written by the Excel tests.

The built-in sample is copied into the HTML at build time. After changing `samples/sample-srx300.conf`, regenerate the set-format sample:

```sh
node -e "require('./src/engine.js'); const fs=require('fs'); const E=globalThis.SRXEngine; fs.writeFileSync('samples/sample-srx300.set', E.serSet(E.parse(fs.readFileSync('samples/sample-srx300.conf','utf8')).tree));"
```

Use only synthetic configurations in the repository.
