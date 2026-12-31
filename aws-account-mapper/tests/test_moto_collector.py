#!/usr/bin/env python3
"""Run REAL collect-aws.sh and Collect-Aws.ps1 against local moto_server (GovCloud + Commercial)."""
import json
from concurrent.futures import ThreadPoolExecutor
import os
import socket
import subprocess
import sys
import tempfile
import time
import zipfile
from pathlib import Path
import boto3

ROOT = Path(__file__).resolve().parent.parent
VENV_BIN = Path("/tmp/aws-mapper-venv/bin")
PWSH = "/tmp/pwsh/pwsh"

FAKE_AK = "ASIAFAKEKEYTEST12345"
FAKE_SK = "FakeSecretMaterialForZeroLeakTest999999"
FAKE_ST = "FakeSessionTokenZeroLeakTest8888888888"


def free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def wait_port(port, timeout=15):
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.5):
                return True
        except OSError:
            time.sleep(0.2)
    return False


def seed_moto(endpoint: str, region: str):
    kw = dict(
        endpoint_url=endpoint,
        region_name=region,
        aws_access_key_id=FAKE_AK,
        aws_secret_access_key=FAKE_SK,
        aws_session_token=FAKE_ST,
    )
    ec2 = boto3.client("ec2", **kw)
    elbv2 = boto3.client("elbv2", **kw)

    vpc1 = ec2.create_vpc(CidrBlock="10.88.0.0/16")["Vpc"]["VpcId"]
    ec2.create_tags(Resources=[vpc1], Tags=[{"Key": "Name", "Value": f"moto-hub-{region}"}])
    sub1 = ec2.create_subnet(VpcId=vpc1, CidrBlock="10.88.1.0/24", AvailabilityZone=f"{region}a")["Subnet"]["SubnetId"]
    sub2 = ec2.create_subnet(VpcId=vpc1, CidrBlock="10.88.2.0/24", AvailabilityZone=f"{region}b")["Subnet"]["SubnetId"]
    ec2.create_tags(Resources=[sub1], Tags=[{"Key": "Name", "Value": "moto-public-az1"}])
    ec2.create_tags(Resources=[sub2], Tags=[{"Key": "Name", "Value": "moto-private-az2"}])

    igw = ec2.create_internet_gateway()["InternetGateway"]["InternetGatewayId"]
    ec2.attach_internet_gateway(InternetGatewayId=igw, VpcId=vpc1)

    rtb = ec2.create_route_table(VpcId=vpc1)["RouteTable"]["RouteTableId"]
    ec2.associate_route_table(RouteTableId=rtb, SubnetId=sub1)
    ec2.create_route(RouteTableId=rtb, DestinationCidrBlock="0.0.0.0/0", GatewayId=igw)

    eip = ec2.allocate_address(Domain="vpc")["AllocationId"]
    ec2.create_nat_gateway(SubnetId=sub1, AllocationId=eip)

    vpc2 = ec2.create_vpc(CidrBlock="10.89.0.0/16")["Vpc"]["VpcId"]
    ec2.create_tags(Resources=[vpc2], Tags=[{"Key": "Name", "Value": f"moto-spoke-{region}"}])
    pcx = ec2.create_vpc_peering_connection(VpcId=vpc1, PeerVpcId=vpc2)["VpcPeeringConnection"]["VpcPeeringConnectionId"]
    ec2.accept_vpc_peering_connection(VpcPeeringConnectionId=pcx)

    tgw = ec2.create_transit_gateway(Description="Moto Test TGW")["TransitGateway"]["TransitGatewayId"]
    ec2.create_transit_gateway_vpc_attachment(TransitGatewayId=tgw, VpcId=vpc1, SubnetIds=[sub1])

    ec2.create_vpc_endpoint(VpcId=vpc1, ServiceName=f"com.amazonaws.{region}.s3", VpcEndpointType="Gateway", RouteTableIds=[rtb])

    cgw = ec2.create_customer_gateway(Type="ipsec.1", PublicIp="203.0.113.55", BgpAsn=65055)["CustomerGateway"]["CustomerGatewayId"]
    vgw = ec2.create_vpn_gateway(Type="ipsec.1")["VpnGateway"]["VpnGatewayId"]
    ec2.attach_vpn_gateway(VpnGatewayId=vgw, VpcId=vpc1)
    ec2.create_vpn_connection(Type="ipsec.1", CustomerGatewayId=cgw, VpnGatewayId=vgw)

    try:
        elbv2.create_load_balancer(Name="moto-gwlb-test", Subnets=[sub1, sub2], Type="gateway")
    except Exception:
        pass

    # Account names: IAM alias + Organizations (management account can list accounts)
    try:
        boto3.client("iam", **kw).create_account_alias(AccountAlias="moto-alias-demo")
    except Exception as ex:
        print("alias seed:", ex)
    try:
        org = boto3.client("organizations", **kw)
        try:
            org.create_organization(FeatureSet="ALL")
        except Exception:
            pass
        org.create_account(Email="spoke-demo@example.com", AccountName="moto-org-spoke")
    except Exception as ex:
        print("org seed:", ex)

    ami = sorted(i["ImageId"] for i in ec2.describe_images()["Images"])[0]
    ec2.run_instances(ImageId=ami, MinCount=1, MaxCount=1, InstanceType="t3.micro", SubnetId=sub1)

    return {"vpc1": vpc1, "vpc2": vpc2, "tgw": tgw, "pcx": pcx}


def check_bundle(bundle_path: Path, expected_region: str, label: str):
    raw_text = bundle_path.read_text(encoding="utf-8")
    # 1. Zero credential leakage
    for secret in (FAKE_AK, FAKE_SK, FAKE_ST):
        assert secret not in raw_text, f"{label}: credential leaked into bundle!"
    # 2. VPN PSK / CustomerGatewayConfiguration stripped
    assert "CustomerGatewayConfiguration" not in raw_text, f"{label}: CustomerGatewayConfiguration was not stripped!"
    assert "PreSharedKey" not in raw_text, f"{label}: PreSharedKey was not stripped!"

    b = json.loads(raw_text)
    assert b["schema"] == "aws-account-mapper-bundle/v1"
    assert expected_region in b["regional"]
    ec2 = b["regional"][expected_region].get("ec2", {})
    vpcs = ec2.get("describe-vpcs", {}).get("Vpcs", [])
    tgws = ec2.get("describe-transit-gateways", {}).get("TransitGateways", [])
    vpns = ec2.get("describe-vpn-connections", {}).get("VpnConnections", [])
    assert len(vpcs) >= 2, f"{label}: expected >= 2 VPCs, got {len(vpcs)}"
    assert len(tgws) >= 1, f"{label}: expected >= 1 TGW, got {len(tgws)}"
    assert len(vpns) >= 1, f"{label}: expected >= 1 VPN, got {len(vpns)}"

    by_status = {}
    for m in b["manifest"]:
        by_status[m["status"]] = by_status.get(m["status"], 0) + 1
    print(f"OK [{label}]: region={expected_region} vpcs={len(vpcs)} tgws={len(tgws)} vpns={len(vpns)} manifest={by_status}")
    return b


def main():
    port = free_port()
    endpoint = f"http://127.0.0.1:{port}"
    moto = subprocess.Popen(
        [str(VENV_BIN / "moto_server"), "-H", "127.0.0.1", "-p", str(port)],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    try:
        assert wait_port(port), "moto_server failed to start"
        seed_moto(endpoint, "us-gov-west-1")
        seed_moto(endpoint, "us-east-1")

        env = os.environ.copy()
        env["PATH"] = f"{VENV_BIN}:{env.get('PATH', '')}"
        env["AWS_ACCESS_KEY_ID"] = FAKE_AK
        env["AWS_SECRET_ACCESS_KEY"] = FAKE_SK
        env["AWS_SESSION_TOKEN"] = FAKE_ST

        with tempfile.TemporaryDirectory() as td:
            out_sh = Path(td) / "sh-out"
            out_ps = Path(td) / "ps-out"

            # 1. Run REAL collect-aws.sh against GovCloud region on moto_server (with --zip)
            r_sh = subprocess.run(
                [
                    str(ROOT / "collector" / "collect-aws.sh"),
                    "--partition", "aws-us-gov",
                    "--regions", "us-gov-west-1",
                    "--output", str(out_sh),
                    "--zip",
                    "--endpoint-url", endpoint,
                ],
                env=env, capture_output=True, text=True,
            )
            if r_sh.returncode != 0:
                print(r_sh.stdout)
                print(r_sh.stderr, file=sys.stderr)
                sys.exit(1)
            sh_bundles = list(out_sh.glob("aws-bundle-*.json"))
            sh_zips = list(out_sh.glob("aws-bundle-*.zip"))
            assert len(sh_bundles) == 1 and len(sh_zips) == 1
            b_sh = check_bundle(sh_bundles[0], "us-gov-west-1", "collect-aws.sh GovCloud")

            # Verify zip contains no secret material
            with zipfile.ZipFile(sh_zips[0]) as zf:
                ztxt = zf.read(zf.namelist()[0]).decode("utf-8")
                assert FAKE_SK not in ztxt and "CustomerGatewayConfiguration" not in ztxt

            # Save a copy for headless Chrome E2E test
            Path("/tmp/moto-govcloud-bundle.json").write_text(sh_bundles[0].read_text(encoding="utf-8"), encoding="utf-8")
            Path("/tmp/moto-govcloud-bundle.zip").write_bytes(sh_zips[0].read_bytes())

            # 2. Run REAL Collect-Aws.ps1 via pwsh against GovCloud region on moto_server (Bash/PS parity!)
            r_ps = subprocess.run(
                [
                    PWSH, "-NoProfile", "-File", str(ROOT / "collector" / "Collect-Aws.ps1"),
                    "-Partition", "aws-us-gov",
                    "-Regions", "us-gov-west-1",
                    "-OutputDir", str(out_ps),
                    "-EndpointUrl", endpoint,
                ],
                env=env, capture_output=True, text=True,
            )
            if r_ps.returncode != 0:
                print(r_ps.stdout)
                print(r_ps.stderr, file=sys.stderr)
                sys.exit(1)
            ps_bundles = list(out_ps.glob("aws-bundle-*.json"))
            assert len(ps_bundles) == 1
            b_ps = check_bundle(ps_bundles[0], "us-gov-west-1", "Collect-Aws.ps1 GovCloud")

            # Verify Bash / PowerShell parity on key counts
            sh_vpcs = len(b_sh["regional"]["us-gov-west-1"]["ec2"]["describe-vpcs"]["Vpcs"])
            ps_vpcs = len(b_ps["regional"]["us-gov-west-1"]["ec2"]["describe-vpcs"]["Vpcs"])
            assert sh_vpcs == ps_vpcs, f"Bash/PS VPC parity mismatch: {sh_vpcs} vs {ps_vpcs}"
            print(f"OK [Parity]: Bash and PowerShell collected identical VPC count ({sh_vpcs}) in us-gov-west-1.")
            sh_ops = sorted(b_sh["regional"]["us-gov-west-1"]["ec2"].keys())
            ps_ops = sorted(b_ps["regional"]["us-gov-west-1"]["ec2"].keys())
            assert sh_ops == ps_ops, f"ec2 op parity mismatch: only bash={set(sh_ops)-set(ps_ops)} only ps={set(ps_ops)-set(sh_ops)}"
            print(f"OK [Parity]: identical ec2 operations collected by Bash and PowerShell ({len(sh_ops)}).")

            for label, bundle in (("bash", b_sh), ("powershell", b_ps)):
                reg = bundle["regional"]["us-gov-west-1"]
                assert bundle["regions"] == ["us-gov-west-1"], f"{label}: regions must be an array"
                assert isinstance(bundle["manifest"], list), f"{label}: manifest must be an array"
                assert "describe-security-groups" in reg["ec2"], f"{label}: default security groups missing"
                assert reg["ec2"]["describe-instances"]["Instances"], f"{label}: default instances missing"
                assert reg["ec2"]["describe-images"]["Images"][0]["ImageId"] == reg["ec2"]["describe-instances"]["Instances"][0]["ImageId"], f"{label}: AMI lookup missing"
                for op in ("list-resolver-endpoints", "list-resolver-rules", "list-resolver-rule-associations"):
                    assert any(m["service"] == "route53resolver" and m["operation"] == op for m in bundle["manifest"]), f"{label}: {op} missing"
            assert b_sh["regional"]["us-gov-west-1"]["ec2"]["describe-images"] == b_ps["regional"]["us-gov-west-1"]["ec2"]["describe-images"]
            for label, bundle in (("bash", b_sh), ("powershell", b_ps)):
                g = bundle.get("global", {})
                assert bundle.get("accountAlias") == "moto-alias-demo", f"{label}: alias {bundle.get('accountAlias')!r}"
                names = [a.get("Name") for a in g.get("organizations", {}).get("list-accounts", {}).get("Accounts", [])]
                assert "moto-org-spoke" in names, f"{label}: organizations list-accounts names {names}"
                d = g.get("organizations", {}).get("describe-account", {}).get("Account", {})
                assert d.get("Id") == bundle["accountId"] and d.get("Name"), f"{label}: describe-account {d}"
                assert "Email" not in d, f"{label}: describe-account stored email"
                assert any(m["service"] == "organizations" and m["operation"] == "describe-account" and m["status"] == "ok" for m in bundle["manifest"]), label
            print("OK [Account names]: IAM alias, Organizations list-accounts and describe-account collected by Bash and PowerShell.")

            print("OK [Defaults]: security groups, instances, identical AMI summaries, and Route 53 Resolver collected by default.")

            # Additional default/opt-out cases use a fast stub CLI so every default region can be checked.
            stub_envs = {}
            for part in ("aws-us-gov", "aws"):
                stub_dir = Path(td) / ("stub-" + part)
                stub_dir.mkdir()
                stub = stub_dir / "aws"
                stub.write_text("""#!/bin/sh
case "$1 $2" in
  "sts get-caller-identity")
    echo '{"Account":"111111111111","Arn":"arn:__PART__:iam::111111111111:role/Test","UserId":"TEST"}' ;;
  "ec2 describe-regions")
    echo '{"Regions":[{"RegionName":"us-east-1","OptInStatus":"opt-in-not-required"},{"RegionName":"us-west-2","OptInStatus":"opted-in"},{"RegionName":"af-south-1","OptInStatus":"not-opted-in"}]}' ;;
  "ec2 describe-instances")
    echo '{"Reservations":[{"Instances":[{"InstanceId":"i-test001","ImageId":"ami-test001"}]}]}' ;;
  "ec2 describe-images")
    echo '{"Images":[{"ImageId":"ami-test001","Name":"test-image","ProductCodes":[]}]}' ;;
  "ec2 describe-vpcs")
    case " $* " in
      *" us-gov-east-1 "*) echo 'An error occurred (UnauthorizedOperation) when calling DescribeVpcs' >&2; exit 254 ;;
      *) echo '{"Vpcs":[]}' ;;
    esac ;;
  *) echo '{}' ;;
esac
""".replace("__PART__", part), encoding="utf-8")
                stub.chmod(0o755)
                e = env.copy()
                e["PATH"] = str(stub_dir) + os.pathsep + env["PATH"]
                stub_envs[part] = e

            def run_case(kind, name, partition, args):
                out = Path(td) / f"{kind}-{name}"
                if kind == "bash":
                    cmd = [str(ROOT / "collector" / "collect-aws.sh"), "--partition", partition, "--output", str(out), "--endpoint-url", endpoint] + args
                else:
                    cmd = [PWSH, "-NoProfile", "-File", str(ROOT / "collector" / "Collect-Aws.ps1"), "-Partition", partition, "-OutputDir", str(out), "-EndpointUrl", endpoint] + args
                r = subprocess.run(cmd, env=stub_envs[partition], capture_output=True, text=True)
                assert r.returncode == 0, f"{kind} {name} failed:\n{r.stdout}\n{r.stderr}"
                files = list(out.glob("aws-bundle-*.json"))
                assert len(files) == 1
                return json.loads(files[0].read_text(encoding="utf-8"))

            cases = []
            for kind in ("bash", "powershell"):
                cases.append((kind, "default", "aws-us-gov", []))
                if kind == "bash":
                    cases.append((kind, "optout", "aws-us-gov", ["--regions", "us-gov-west-1", "--no-security-groups", "--no-instances", "--no-resolver"]))
                else:
                    cases.append((kind, "optout", "aws-us-gov", ["-Regions", "us-gov-west-1", "-NoSecurityGroups", "-NoInstances", "-NoResolver"]))
            cases.append(("bash", "legacy", "aws-us-gov", ["--regions", "us-gov-west-1", "--include-security-groups", "--include-instances", "--include-resolver"]))
            cases.append(("powershell", "legacy", "aws-us-gov", ["-Regions", "us-gov-west-1", "-IncludeSecurityGroups", "-IncludeInstances", "-IncludeResolver"]))
            cases.append(("bash", "commercial", "aws", []))
            cases.append(("powershell", "commercial", "aws", []))

            with ThreadPoolExecutor(max_workers=4) as pool:
                results = list(pool.map(lambda c: run_case(*c), cases))
            for (kind, name, partition, _), bundle in zip(cases, results):
                assert isinstance(bundle["regions"], list) and isinstance(bundle["manifest"], list)
                if name == "default":
                    expected = ["us-gov-west-1", "us-gov-east-1"]
                    assert bundle["regions"] == expected, f"{kind} default regions: {bundle['regions']}"
                    denied = [m for m in bundle["manifest"] if m["scope"] == "us-gov-east-1" and m["operation"] == "describe-vpcs"]
                    assert denied and denied[0]["status"] == "access_denied", f"{kind}: denied call not recorded"
                    assert "describe-subnets" in bundle["regional"]["us-gov-east-1"]["ec2"], f"{kind}: collection stopped after denied call"
                elif name == "commercial":
                    assert any(m["service"] == "ec2" and m["operation"] == "describe-regions" for m in bundle["manifest"])
                    assert bundle["regions"] == ["us-east-1", "us-west-2"], f"{kind} commercial regions: {bundle['regions']}"
                else:
                    assert bundle["regions"] == ["us-gov-west-1"]
                    ops = {(m["service"], m["operation"]) for m in bundle["manifest"]}
                    for op in (("ec2", "describe-security-groups"), ("ec2", "describe-instances"), ("ec2", "describe-images"),
                               ("route53resolver", "list-resolver-endpoints"), ("route53resolver", "list-resolver-rules"),
                               ("route53resolver", "list-resolver-rule-associations")):
                        assert (op in ops) == (name == "legacy"), f"{kind} {name}: unexpected presence of {op}: {op in ops}"
                print(f"OK [{kind} {name}]: partition={bundle['partition']} regions={len(bundle['regions'])}")

            # Report which services moto supported vs did not
            ok_svcs = sorted({f"{m['service']}:{m['operation']}" for m in b_sh["manifest"] if m["status"] == "ok"})
            non_ok = sorted({f"{m['service']}:{m['operation']}({m['status']})" for m in b_sh["manifest"] if m["status"] != "ok"})
            print(f"Moto OK ops ({len(ok_svcs)}): {', '.join(ok_svcs[:10])} ...")
            print(f"Moto non-OK ops ({len(non_ok)}): {', '.join(non_ok)}")
    finally:
        moto.terminate()
        moto.wait(timeout=5)


if __name__ == "__main__":
    main()
