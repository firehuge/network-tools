#!/usr/bin/env python3
"""Strip held-back p4 modules from the MODULES list of a STAGED public copy (never edits the private source tree).

  python scripts/strip_held_modules.py PATH_TO_STAGED_TREE [--module NAME ...]

Release archives built from the private repo remove held-back module files (for example app/p4/iosxe.py) but used to
leave the name in MODULES inside app/p4/__init__.py. Any name in MODULES whose app/p4/<name>.py is not present in the
staged tree is removed from that list, keeping the order of the remaining names (so "repcatalog" stays right before
"apiread" and "servicenow" stays last). --module NAME also removes NAME even if its file is still present.
Idempotent: running it twice changes nothing the second time. Exit 0 on success, 2 when the tree or list cannot be read.
"""
import argparse, ast, pathlib, re, sys

LIST_RE = re.compile(r"^MODULES\s*=\s*\[(?P<body>[^\]]*)\]", re.M)


def read_modules(init_py):
    """-> list of module names from the MODULES assignment (parsed, never executed)."""
    m = LIST_RE.search(pathlib.Path(init_py).read_text(encoding="utf-8"))
    if not m:
        raise ValueError("MODULES = [...] not found in " + str(init_py))
    value = ast.literal_eval("[" + m.group("body") + "]")
    if not isinstance(value, list) or not all(isinstance(x, str) for x in value):
        raise ValueError("MODULES is not a list of strings in " + str(init_py))
    return value


def missing_modules(tree):
    tree = pathlib.Path(tree)
    init_py = tree / "app" / "p4" / "__init__.py"
    if not init_py.is_file():
        return []
    return [m for m in read_modules(init_py) if not (tree / "app" / "p4" / (m + ".py")).is_file()]


def strip(tree, extra=()):
    """Remove missing (and --module) names from MODULES in the staged tree. -> list of removed names."""
    tree = pathlib.Path(tree)
    init_py = tree / "app" / "p4" / "__init__.py"
    if not init_py.is_file():
        return []
    text = init_py.read_text(encoding="utf-8")
    mods = read_modules(init_py)
    drop = set(missing_modules(tree)) | {m for m in extra if m in mods}
    if not drop:
        return []
    keep = [m for m in mods if m not in drop]
    m = LIST_RE.search(text)
    new = "MODULES = [" + ", ".join('"%s"' % k for k in keep) + "]"
    init_py.write_text(text[: m.start()] + new + text[m.end():], encoding="utf-8")
    return [x for x in mods if x in drop]


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("tree")
    ap.add_argument("--module", action="append", default=[])
    a = ap.parse_args(argv)
    tree = pathlib.Path(a.tree)
    if not tree.is_dir():
        print("tree not found:", a.tree, file=sys.stderr)
        return 2
    if tree.resolve() == pathlib.Path(__file__).resolve().parent.parent:
        print("refusing to edit the source repo itself; pass a staged copy", file=sys.stderr)
        return 2
    try:
        removed = strip(tree, a.module)
    except (ValueError, SyntaxError) as e:
        print("cannot strip MODULES:", e, file=sys.stderr)
        return 2
    print("stripped from MODULES: " + (", ".join(removed) if removed else "nothing (all listed modules present)"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
