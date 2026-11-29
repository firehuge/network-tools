# Install

## Use it (no install)
1. Copy `ipsec-tunnel-maker.html` from this repository.
2. Open it in a current Chrome, Edge, Firefox or Safari. It is one self-contained file. It works offline from `file://` and makes no network requests.
3. Optionally, put it on a shared drive for your team.

## Build it from source
You need Node.js 18 or newer.
```
npm install
npm run build        # writes ipsec-tunnel-maker.html
```
`tools/assemble.mjs` inlines these files into `src/template.html`:
- `src/style.css`
- `src/core.js` (model, profiles, renderers, pre-checks, importers)
- `src/samples.js`
- `src/app.js`

It pins the script and style with sha256 CSP hashes. The build fails if the JavaScript uses any network API, `eval`, or `innerHTML`, or if the page has inline `style=` attributes.

## Run the tests
```
npm test             # build + node tests + headless browser test
npm run test:core    # node tests only
npm run golden:update  # after an intended output change; review the diff in tests/golden/
npm run docs:cloud   # regenerate docs/CLOUD.md (checked by the tests)
npm run docs:cis     # regenerate docs/CIS.md (checked by the tests)
TERRAFORM=/path/to/terraform npm run tf:check   # optional: fmt -check + validate every cloud Terraform output (downloads providers)
sudo npm run sim:cloud # optional, Linux: strongSwan + FRR namespace simulation of the cloud samples
```
- The browser test (`tests/ui.mjs`) needs Google Chrome or Chromium. Set `CHROME_PATH` if it is not at a standard path; without one, the test is skipped.
- The golden tests render every fixture in `tests/fixtures/` and every built-in sample, then compare the result byte-for-byte with `tests/golden/`.
- The fixtures in `tests/fixtures/` are the lab designs.
