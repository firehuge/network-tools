#!/usr/bin/env python3
"""Validate generated Terraform with 'terraform validate' and CloudFormation with cfn-lint.
Only validates local files; never contacts AWS. Skips each check when its tools are missing."""
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


class SkipCheck(Exception):
    pass


def find_tool(names, env_name, fallbacks=()):
    override = os.environ.get(env_name)
    if override:
        return shutil.which(override)
    for name in names:
        found = shutil.which(name)
        if found:
            return found
        beside = Path(sys.executable).parent / name
        if beside.is_file():
            return str(beside)
    for path in fallbacks:
        found = shutil.which(str(path))
        if found:
            return found
    return None


GENERATE = r"""
const fs = require('fs'), path = require('path'), vm = require('vm');
const [root, out] = process.argv.slice(1);
const c = vm.createContext({console, TextEncoder, TextDecoder, Uint8Array, DataView, ArrayBuffer});
c.window = c; c.self = c;
const html = fs.readFileSync(path.join(root, 'aws-account-mapper.html'), 'utf8');
// Use the exact modules embedded in the built page.
for (const name of ['nva', 'parser', 'iac']) {
  const source = fs.readFileSync(path.join(root, 'src', 'js', name + '.js'), 'utf8');
  if (!html.includes(source)) throw new Error(name + '.js differs from the built HTML; run python3 src/assemble.py');
  vm.runInContext(source, c);
}
const dir = d => fs.readdirSync(path.join(root, 'samples', d)).filter(f => f.endsWith('.json')).sort()
  .map(f => path.join('samples', d, f));
const groups = {
  demo: dir('msp-demo'),
  hub30: ['samples/regression/hub-plus-30-referenced.json'],
  multi: ['samples/regression/big-hub.json', 'samples/regression/big-app.json', 'samples/regression/big-sec.json'],
};
const manifest = [];
for (const [group, files] of Object.entries(groups)) {
  const bundles = files.map(f => JSON.parse(fs.readFileSync(path.join(root, f), 'utf8')));
  for (const redact of [false, true]) {
    for (const [kind, fn] of [['tf', c.MapperIac.buildTerraform], ['cfn', c.MapperIac.buildCloudFormation]]) {
      const folder = path.join(out, group + (redact ? '-redacted' : '') + '-' + kind);
      fs.mkdirSync(folder, {recursive: true});
      const result = fn(bundles, {redact});
      for (const [name, content] of Object.entries(result.files)) {
        if (path.basename(name) !== name) throw new Error('Unexpected export filename: ' + name);
        fs.writeFileSync(path.join(folder, name), content);
      }
      const templates = {};
      if (kind === 'cfn') {
        for (const b of bundles) for (const region of Object.keys(b.regional || {})) {
          const n = String(b.accountId) + '-' + region;
          let ident = n.replace(/[^A-Za-z0-9_]/g, '_');
          if (!/^[A-Za-z_]/.test(ident)) ident = '_' + ident;
          if (redact) ident = c.MapperIac.makeRedactor(bundles, true, true)(ident);
          templates[ident + '.yaml'] = region;
        }
      }
      if (redact) {
        const ids = new Set(bundles.map(b => String(b.accountId)));
        for (const [name, content] of Object.entries(result.files)) {
          for (const id of ids) {
            if (name.includes(id) || content.includes(id)) throw new Error(kind + ' redacted export leaked an account ID in ' + group);
          }
        }
      }
      manifest.push({kind, folder, templates});
    }
  }
}
fs.writeFileSync(path.join(out, 'manifest.json'), JSON.stringify(manifest));
"""


def run(cmd, **kwargs):
    return subprocess.run(cmd, text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=300, **kwargs)


def generated(tmp):
    tmp = Path(tmp)
    node = shutil.which("node")
    if not node:
        raise SkipCheck("node is not installed")
    p = run([node, "-e", GENERATE, str(ROOT), str(tmp)])
    assert p.returncode == 0, p.stdout + p.stderr
    return json.loads((tmp / "manifest.json").read_text())


def provider_mirror():
    candidates = []
    for env in ("AAM_TF_PROVIDER_MIRROR", "TF_PLUGIN_CACHE_DIR"):
        if os.environ.get(env):
            candidates.append(Path(os.environ[env]))
    candidates += [Path("/tmp/tfcache"), Path.home() / ".terraform.d" / "plugins"]
    for c in candidates:
        aws = c / "registry.terraform.io" / "hashicorp" / "aws"
        if aws.is_dir() and any(p.is_file() for p in aws.glob("*/linux_*/terraform-provider-aws*")):
            return c
        if aws.is_dir() and any(x.is_file() for x in aws.rglob('*')):
            return c
    return None


def check_terraform(tmp):
    terraform = find_tool(["terraform"], "TERRAFORM_BIN", ["/tmp/tfbin/terraform"])
    if not terraform:
        raise SkipCheck("terraform is not installed")
    tmp = Path(tmp)
    items = [x for x in generated(tmp) if x["kind"] == "tf"]
    env = dict(os.environ)
    env["CHECKPOINT_DISABLE"] = "1"
    env["TF_IN_AUTOMATION"] = "1"
    mirror = provider_mirror()
    init = [terraform, "init", "-backend=false", "-input=false", "-no-color"]
    if mirror:
        init.append("-plugin-dir=" + str(mirror))
    # Initialize one provider directory and reuse it for every generated export.
    env["TF_DATA_DIR"] = str(tmp / "tfdata")
    first = Path(items[0]["folder"])
    p = run(init, cwd=first, env=env)
    assert p.returncode == 0, f"terraform init failed:\n{p.stdout}\n{p.stderr}"
    failures = []
    for item in items:
        folder = Path(item["folder"])
        assert list(folder.glob("*.tf")), f"No Terraform generated in {folder.name}"
        if folder != first:
            shutil.copyfile(first / ".terraform.lock.hcl", folder / ".terraform.lock.hcl")
        v = run([terraform, "validate", "-no-color"], cwd=folder, env=env)
        if v.returncode:
            failures.append(f"{folder.name}:\n{v.stdout}\n{v.stderr}")
        else:
            print(f"OK terraform validate: {folder.name}", flush=True)
    assert not failures, "\n".join(failures)


def check_cfn(tmp):
    lint = find_tool(["cfn-lint"], "CFN_LINT_BIN")
    if not lint:
        raise SkipCheck("cfn-lint is not installed")
    failures = []
    for item in generated(tmp):
        if item["kind"] != "cfn":
            continue
        folder = Path(item["folder"])
        templates = sorted(folder.glob("*.yaml"))
        assert templates, f"No CloudFormation generated in {folder.name}"
        assert isinstance(json.loads((folder / "import-mapping.json").read_text()), list)
        ok = True
        warnings = 0
        for t in templates:
            # Subnets retain their collected Availability Zones for importing existing resources,
            # which cfn-lint reports as warnings. Fail on errors and keep a warning count.
            cmd = [lint, "--format", "parseable", "--non-zero-exit-code", "error"]
            region = item["templates"].get(t.name)
            assert region and re.fullmatch(r"[a-z0-9-]+", region), f"Unknown region for {folder.name}/{t.name}"
            cmd += ["--regions", region, "--template", str(t)]
            p = run(cmd)
            warnings += len(re.findall(r":W\d{4}:", p.stdout))
            if p.returncode:
                ok = False
                failures.append(f"{folder.name}/{t.name}:\n{p.stdout}\n{p.stderr}")
        if ok:
            print(f"OK cfn-lint: {folder.name} ({len(templates)} templates, {warnings} warnings)", flush=True)
    assert not failures, "\n".join(failures)


CHECKS = {"terraform": check_terraform, "cloudformation": check_cfn}


def run_pytest_check(name, tmp_path):
    import pytest
    try:
        CHECKS[name](tmp_path)
    except SkipCheck as e:
        pytest.skip(str(e))


def test_terraform_export(tmp_path):
    run_pytest_check("terraform", tmp_path)


def test_cloudformation_export(tmp_path):
    run_pytest_check("cloudformation", tmp_path)


def main():
    failed = False
    for name, check in CHECKS.items():
        with tempfile.TemporaryDirectory(prefix="aam-iac-") as tmp:
            try:
                check(tmp)
            except SkipCheck as e:
                print(f"SKIP {name}: {e}", flush=True)
            except AssertionError as e:
                failed = True
                print(f"FAIL {name}: {e}", file=sys.stderr, flush=True)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
