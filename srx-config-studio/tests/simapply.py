#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
import os
import sys

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import junos_sim as S

def read(p):
    with open(p, encoding="utf-8") as f:
        return f.read()

def ordered_items(flat):
    """First-seen order of policies and NAT rules, which affects traffic."""
    seen = []
    known = set()
    for _, parts in flat:
        for i in range(len(parts) - 1):
            if parts[i] in ('policy', 'rule', 'rule-set'):
                key = tuple(parts[:i + 2])
                if key not in known:
                    known.add(key)
                    seen.append(key)
    return seen

o, c, e = sys.argv[1:4]
root = S.parse_curly(read(o))
cmds = [l for l in read(c).splitlines() if l.strip()]
try:
    got = S.apply(root, cmds)
except Exception as ex:
    print("SIMERROR", ex)
    sys.exit(0)
want = S.parse_curly(read(e))
if S.canon(got) == S.canon(want):
    print("OK exact")
elif S.flat(got) == S.flat(want):
    print("OK same statements and order")
elif sorted(map(str, S.flat(got))) == sorted(map(str, S.flat(want))) and ordered_items(S.flat(got)) == ordered_items(S.flat(want)):
    # A replaced single-valued setting (such as host-name) may move; its position has no effect.
    print("OK same content and rule order")
elif sorted(map(str, S.flat(got))) == sorted(map(str, S.flat(want))):
    print("RULE ORDER MISMATCH")
else:
    fg, fw = set(map(str, S.flat(got))), set(map(str, S.flat(want)))
    print("MISMATCH extra=%d missing=%d" % (len(fg - fw), len(fw - fg)))
