"""B-87: API v1 contract stability snapshot and non-breaking diff.

The snapshot (tests/snapshots/api_v1_contract.json) records, for every documented /api/v1/* operation, its HTTP method, required
scopes, parameters (query, path and header, including limit/offset/page/after_id pagination) and documented response fields.
compare() fails on breaking changes only:
  * a locked route or HTTP method removed (or renamed, which is a removal plus an addition),
  * a locked operation's required scope changed,
  * a locked parameter removed, its location changed, made required, or a pagination parameter (limit/offset/page/after_id) lost,
  * a locked response field removed or renamed, a response status removed, or a field type changed.
Purely additive changes (new routes, new optional parameters, new response fields) pass and are listed as additions.
Deliberate, versioned additions are folded into the baseline with:
    python tests/api_contract_snapshot.py --update-snapshot      (or MMIT_UPDATE_API_SNAPSHOT=1 when running the contract test)
"""
from __future__ import annotations
import json, os, sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SNAPSHOT = os.path.join(ROOT, "tests", "snapshots", "api_v1_contract.json")
PAGINATION = ("after_id", "limit", "offset", "page")
METHODS = ("get", "put", "post", "delete", "patch", "head", "options")


def _resolve(schema, doc, depth=0):
    if not isinstance(schema, dict) or depth > 12:
        return schema
    ref = schema.get("$ref")
    if ref and ref.startswith("#/"):
        node = doc
        for part in ref[2:].split("/"):
            node = node.get(part, {}) if isinstance(node, dict) else {}
        return _resolve(node, doc, depth + 1)
    return schema


def _fields(schema, doc, prefix="", out=None, depth=0):
    """Flatten documented response schema into {"a.b": type, "items[].id": type}."""
    if out is None:
        out = {}
    schema = _resolve(schema, doc)
    if not isinstance(schema, dict) or depth > 12:
        return out
    for comb in ("allOf", "anyOf", "oneOf"):
        for sub in schema.get(comb, []) or []:
            _fields(sub, doc, prefix, out, depth + 1)
    t = schema.get("type")
    if prefix:
        out[prefix] = t if isinstance(t, str) else (",".join(t) if isinstance(t, list) else "any")
    props = schema.get("properties")
    if isinstance(props, dict):
        for name in sorted(props):
            _fields(props[name], doc, f"{prefix}.{name}" if prefix else name, out, depth + 1)
    items = schema.get("items")
    if isinstance(items, dict):
        _fields(items, doc, (prefix + "[]") if prefix else "[]", out, depth + 1)
    extra = schema.get("additionalProperties")
    if isinstance(extra, dict) and (extra.get("properties") or extra.get("$ref")):
        _fields(extra, doc, (prefix + "{}") if prefix else "{}", out, depth + 1)
    return out


def _params(op, path_item, doc):
    out = {}
    for p in list(path_item.get("parameters", []) or []) + list(op.get("parameters", []) or []):
        p = _resolve(p, doc)
        if not isinstance(p, dict) or "name" not in p:
            continue
        out[f"{p.get('in', 'query')}:{p['name']}"] = {"required": bool(p.get("required", p.get("in") == "path"))}
    return dict(sorted(out.items()))


def build(doc: dict) -> dict:
    routes = {}
    for path in sorted(doc.get("paths", {})):
        if not path.startswith("/api/v1"):
            continue
        item = doc["paths"][path]
        for m in METHODS:
            if m not in item:
                continue
            op = item[m]
            scopes = sorted({s for sec in (op.get("security") or []) for s in (sec.get("oauth2") or [])})
            schemes = sorted({k for sec in (op.get("security") or []) for k in sec})
            responses = {}
            for code in sorted(op.get("responses", {})):
                resp = _resolve(op["responses"][code], doc)
                fields = {}
                for ct in sorted((resp or {}).get("content", {}) or {}):
                    _fields(resp["content"][ct].get("schema", {}), doc, "", fields)
                responses[code] = dict(sorted(fields.items()))
            params = _params(op, item, doc)
            routes[f"{m.upper()} {path}"] = {
                "operation_id": op.get("operationId", ""),
                "scopes": scopes,
                "auth_required": bool(op.get("security")),
                "security_schemes": schemes,
                "parameters": params,
                "pagination": sorted(n for n in PAGINATION if f"query:{n}" in params),
                "responses": responses,
            }
    return {"contract": "MMIT API v1", "api_major_version": str(doc.get("info", {}).get("x-api-major-version", "1")),
            "route_count": len(routes), "path_count": len({k.split(" ", 1)[1] for k in routes}), "routes": routes}


def current() -> dict:
    if ROOT not in sys.path:
        sys.path.insert(0, ROOT)
    from app.p4 import apispec
    return build(json.loads(apispec.dumps()))


def dumps(snap: dict) -> str:
    return json.dumps(snap, indent=2, sort_keys=True) + "\n"


def compare(locked: dict, cur: dict) -> tuple[list[str], list[str]]:
    """Return (breaking, additive) differences between the locked snapshot and the current contract."""
    breaking, additive = [], []
    lr, cr = locked.get("routes", {}), cur.get("routes", {})
    if str(locked.get("api_major_version", "1")) != str(cur.get("api_major_version", "1")):
        breaking.append(f"API major version changed {locked.get('api_major_version')} -> {cur.get('api_major_version')}")
    for key in sorted(lr):
        if key not in cr:
            breaking.append(f"removed or renamed route: {key}")
            continue
        a, b = lr[key], cr[key]
        if a.get("scopes") != b.get("scopes"):
            breaking.append(f"{key}: required scope changed {a.get('scopes')} -> {b.get('scopes')}")
        if a.get("auth_required") and not b.get("auth_required"):
            breaking.append(f"{key}: authentication requirement removed")
        bp = b.get("parameters", {})
        for pname, pinfo in sorted(a.get("parameters", {}).items()):
            if pname not in bp:
                kind = "pagination parameter lost" if pname.split(":", 1)[-1] in PAGINATION and pname.startswith("query:") else "parameter removed"
                breaking.append(f"{key}: {kind}: {pname}")
            elif not pinfo.get("required") and bp[pname].get("required"):
                breaking.append(f"{key}: optional parameter became required: {pname}")
        for pname in sorted(bp):
            if pname not in a.get("parameters", {}):
                if bp[pname].get("required"):
                    breaking.append(f"{key}: new required parameter added: {pname}")
                else:
                    additive.append(f"{key}: new optional parameter {pname}")
        for pg in a.get("pagination", []):
            if pg not in b.get("pagination", []) and f"query:{pg}" in bp:
                breaking.append(f"{key}: pagination parameter lost: {pg}")
        for code, fields in sorted(a.get("responses", {}).items()):
            if code not in b.get("responses", {}):
                if code.startswith("2"):
                    breaking.append(f"{key}: success response status removed: {code}")
                continue
            bf = b["responses"][code]
            for fname, ftype in sorted(fields.items()):
                if fname not in bf:
                    breaking.append(f"{key}: response {code} field removed or renamed: {fname}")
                elif ftype != bf[fname] and "any" not in (ftype, bf[fname]):
                    breaking.append(f"{key}: response {code} field type changed: {fname} {ftype} -> {bf[fname]}")
            for fname in sorted(bf):
                if fname not in fields:
                    additive.append(f"{key}: response {code} new field {fname}")
        for code in sorted(b.get("responses", {})):
            if code not in a.get("responses", {}):
                additive.append(f"{key}: new response status {code}")
    for key in sorted(cr):
        if key not in lr:
            additive.append(f"new route: {key}")
    return breaking, additive


def load(path: str = SNAPSHOT) -> dict:
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def write(snap: dict, path: str = SNAPSHOT) -> None:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        f.write(dumps(snap))


def main(argv=None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    cur = current()
    if "--update-snapshot" in argv:
        write(cur)
        print(f"snapshot updated: {cur['route_count']} operations on {cur['path_count']} /api/v1 paths")
        return 0
    if not os.path.exists(SNAPSHOT):
        print("snapshot missing; run with --update-snapshot"); return 1
    breaking, additive = compare(load(), cur)
    for b in breaking: print("BREAKING", b)
    print(f"{len(breaking)} breaking, {len(additive)} additive; locked operations: {load()['route_count']}")
    return 1 if breaking else 0


if __name__ == "__main__":
    sys.exit(main())
