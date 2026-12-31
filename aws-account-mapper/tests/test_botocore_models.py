#!/usr/bin/env python3
"""Check all sample fixtures and collector operations against botocore service models."""
import json
import sys
from pathlib import Path
import botocore.session

ROOT = Path(__file__).resolve().parent.parent
SAMPLES_DIR = ROOT / "samples" / "msp-demo"

session = botocore.session.get_session()


def cli_to_api(op_name: str) -> str:
    return "".join(part.capitalize() for part in op_name.split("-"))


def check_shape(val, shape, path: str, errors: list):
    if val is None:
        return
    t = shape.type_name
    if t == "structure":
        if not isinstance(val, dict):
            errors.append(f"{path}: expected dict, got {type(val).__name__}")
            return
        for k, v in val.items():
            if k not in shape.members:
                errors.append(f"{path}.{k}: unknown member for shape {shape.name}")
            else:
                check_shape(v, shape.members[k], f"{path}.{k}", errors)
    elif t == "list":
        if not isinstance(val, list):
            errors.append(f"{path}: expected list, got {type(val).__name__}")
            return
        for idx, item in enumerate(val):
            check_shape(item, shape.member, f"{path}[{idx}]", errors)
    elif t == "map":
        if not isinstance(val, dict):
            errors.append(f"{path}: expected map/dict, got {type(val).__name__}")
            return
        for mk, mv in val.items():
            check_shape(mv, shape.value, f"{path}[{mk}]", errors)
    elif t in ("string", "timestamp"):
        if not isinstance(val, str):
            errors.append(f"{path}: expected str for {t}, got {type(val).__name__}")
    elif t in ("integer", "long"):
        if not isinstance(val, int) or isinstance(val, bool):
            errors.append(f"{path}: expected int, got {type(val).__name__}")
    elif t == "boolean":
        if not isinstance(val, bool):
            errors.append(f"{path}: expected bool, got {type(val).__name__}")


def check_op_payload(svc: str, op: str, payload, prefix: str, errors: list):
    model = session.get_service_model(svc)
    api_op = cli_to_api(op)
    if api_op not in model.operation_names:
        errors.append(f"{prefix}: unknown operation {svc}:{op}")
        return
    out_shape = model.operation_model(api_op).output_shape
    if op == "describe-instances" and isinstance(payload, dict) and "Instances" in payload:
        inst_shape = out_shape.members["Reservations"].member.members["Instances"]
        for idx, item in enumerate(payload["Instances"]):
            # State is summarized as string in collector; check remaining fields
            copy_item = {k: v for k, v in item.items() if k != "State"}
            check_shape(copy_item, inst_shape.member, f"{prefix}.Instances[{idx}]", errors)
        return
    if op == "describe-target-health" and isinstance(payload, dict):
        for tg_arn, sub in payload.items():
            check_shape(sub, out_shape, f"{prefix}.{tg_arn}", errors)
        return
    if op == "search-transit-gateway-routes" and isinstance(payload, dict):
        for rtb_id, sub in payload.items():
            check_shape(sub, out_shape, f"{prefix}.{rtb_id}", errors)
    elif svc == "network-firewall" and op == "describe-firewall" and isinstance(payload, dict) and "Firewalls" in payload:
        for idx, sub in enumerate(payload["Firewalls"]):
            check_shape(sub, out_shape, f"{prefix}.Firewalls[{idx}]", errors)
    else:
        check_shape(payload, out_shape, prefix, errors)


def main():
    errors = []
    files = sorted(SAMPLES_DIR.glob("*.json"))
    assert len(files) >= 4, f"Expected >= 4 sample files, found {len(files)}"
    checked_ops = 0
    for f in files:
        bundle = json.loads(f.read_text(encoding="utf-8"))
        for svc, ops in bundle.get("global", {}).items():
            for op, payload in ops.items():
                check_op_payload(svc, op, payload, f"{f.name}:global.{svc}.{op}", errors)
                checked_ops += 1
        for reg, svcs in bundle.get("regional", {}).items():
            for svc, ops in svcs.items():
                for op, payload in ops.items():
                    check_op_payload(svc, op, payload, f"{f.name}:{reg}.{svc}.{op}", errors)
                    checked_ops += 1

    if errors:
        print("BOTOCORE SHAPE ERRORS:", file=sys.stderr)
        for e in errors:
            print("  -", e, file=sys.stderr)
        sys.exit(1)
    print(f"OK: Checked {checked_ops} operation payloads across {len(files)} sample bundles against botocore {botocore.__version__}.")


if __name__ == "__main__":
    main()
