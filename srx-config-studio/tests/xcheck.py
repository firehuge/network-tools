#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
import json
import os
import subprocess
import sys

here = os.path.dirname(os.path.abspath(__file__))
root = os.path.dirname(here)
sys.dont_write_bytecode = True
sys.path.insert(0, here)
import junos_sim as S

files = sys.argv[1:] or [os.path.join(root, "samples", n) for n in ("sample-srx300.conf", "sample-srx300.set")]
failed = False

def sim_flat(tree):
    return [" ".join([a] + list(p)) for a, p in S.flat(tree)]

for f in files:
    js = subprocess.run(["node", "-e", """
require(process.argv[1]);const E=globalThis.SRXEngine;const fs=require("fs");
const r=E.parse(fs.readFileSync(process.argv[2],"utf8"));
const curly=E.serCurly(r.tree), set=E.serSet(r.tree);
const c=E.parse(curly), s=E.parse(set);
process.stdout.write(JSON.stringify({format:r.format,curly:curly, flat:E.flatLines(r.tree),
 curlyFlat:E.flatLines(c.tree),setFlat:E.flatLines(s.tree),
 errors:r.errors.concat(c.errors,s.errors),diff:E.diffTrees(r.tree, E.cloneTree(r.tree)).commands}));
""", os.path.join(root, "src", "engine.js"), os.path.abspath(f)], capture_output=True, text=True)
    if js.returncode:
        print(js.stderr, file=sys.stderr)
        failed = True
        continue
    d = json.loads(js.stdout)
    jf = [x.replace("\u0001", " ") for x in d["flat"]]
    pf = sim_flat(S.parse_curly(d["curly"]))
    problems = []
    if d["errors"]:
        problems.append("parse errors: %d" % len(d["errors"]))
    if sorted(pf) != sorted(jf):
        problems.append("independent simulator reads different statements")
    if sorted(d["curlyFlat"]) != sorted(d["flat"]):
        problems.append("curly-brace round trip differs")
    if sorted(d["setFlat"]) != sorted(d["flat"]):
        problems.append("set round trip differs")
    if d["diff"]:
        problems.append("unedited configuration produced change commands")
    if d["format"] == "curly":
        with open(f, encoding="utf-8") as fh:
            original = sim_flat(S.parse_curly(fh.read()))
        if sorted(original) != sorted(jf):
            problems.append("tool and independent simulator read the original file differently")
    print(("FAIL " if problems else "ok ") + "round trip " + os.path.basename(f), str(len(jf)) + " statements", "; ".join(problems))
    failed = failed or bool(problems)
sys.exit(1 if failed else 0)
