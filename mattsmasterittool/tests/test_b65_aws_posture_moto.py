"""End-to-end Moto tests for read-only AWS cloud posture (IAM, S3, EC2, Security Groups, CloudTrail, KMS),
plus multi-tenant UI isolation and /api/v1/cloud/aws/* contract checks.
Real boto3 calls against Moto (@mock_aws); own temp DB removed in finally; 192.0.2.x fixtures only."""
import datetime as dt, json, os, re, shutil, sys, tempfile, time

D = tempfile.mkdtemp(prefix="b65moto-")
os.environ["ITOPS_DB"] = os.path.join(D, "t.db")
os.environ["DATA_DIR"] = D
for k in ("ITOPS_POLLER", "ITOPS_SCANNER", "ITOPS_RUNNER", "ITOPS_P4"):
    os.environ[k] = "0"
# Standard Moto test credentials (not real AWS keys)
os.environ["AWS_ACCESS_KEY_ID"] = "testing"
os.environ["AWS_SECRET_ACCESS_KEY"] = "testing"
os.environ["AWS_SECURITY_TOKEN"] = "testing"
os.environ["AWS_SESSION_TOKEN"] = "testing"
os.environ["AWS_DEFAULT_REGION"] = "us-east-1"

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

try:
    import boto3
    from moto import mock_aws
    from fastapi.testclient import TestClient
    import app.main as M
    from app.main import app
    from app.db import ex, hashpw, q, now
    from app.p4 import awsposture as AWP, apiq, tenancy as ten

    def ok(m): print("PASS", m)
    PW = "Pw-12345678!x"

    def login(cl, un):
        t = cl.get("/login").text
        m = re.search(r'name="csrf_token" value="([^"]+)"', t)
        cl.post("/login", data={"username": un, "password": PW, **({"csrf_token": m.group(1)} if m else {})})

    def csrf(cl):
        return re.search(r'name="csrf-token" content="([^"]+)"', cl.get("/about", follow_redirects=True).text).group(1)

    def by_check(run_id):
        rows = ten.q_raw("SELECT * FROM aws_posture_findings WHERE run_id=?", (run_id,))
        m = {}
        for r in rows:
            m.setdefault(r["check_id"], []).append(r)
        return m

    with TestClient(app) as plat, TestClient(app) as ta, TestClient(app) as tb, TestClient(app) as api:
        for un, g, pa in (("padm", "Admin,ISSO", 1), ("ta", "ISSO", 0), ("tb", "ISSO", 0)):
            ex("INSERT INTO users(username,pw_hash,name,email,groups,platform_admin) VALUES(?,?,?,?,?,?)",
               (un, hashpw(PW), un, f"{un}@example.org", g, pa))
        O = {n: ex("INSERT INTO orgs(name,parent_id,ts) VALUES(?,?,?)", (f"Org {n}", None, now())) for n in ("A", "B")}
        ex("INSERT INTO org_members(username,org_id,role) VALUES(?,?,?)", ("ta", O["A"], "tenant_admin"))
        ex("INSERT INTO org_members(username,org_id,role) VALUES(?,?,?)", ("tb", O["B"], "tenant_admin"))
        for cl, un in ((plat, "padm"), (ta, "ta"), (tb, "tb")):
            login(cl, un)

        # Create opt-in target for Org A (off by default)
        r = ta.post("/cloud/aws/targets", data={
            "csrf_token": csrf(ta), "org_id": str(O["A"]), "label": "OrgA-AWS", "region": "us-east-1", "auth_mode": "default"
        }, follow_redirects=False)
        assert r.status_code == 303
        tA = (ten.q_raw("SELECT * FROM aws_posture_targets WHERE label='OrgA-AWS'") or [None])[0]
        assert tA and tA["org_id"] == O["A"] and tA["enabled"] == 0
        ok("AWS posture target created opt-in (disabled by default) and org-scoped")

        # Toggle enabled
        assert ta.post(f"/cloud/aws/targets/{tA['id']}/toggle", data={"csrf_token": csrf(ta)}, follow_redirects=False).status_code == 303
        assert (ten.q_raw("SELECT enabled FROM aws_posture_targets WHERE id=?", (tA["id"],)) or [None])[0]["enabled"] == 1
        ok("target enable/disable toggle works")

        # ==================== PHASE 1: MISCONFIGURED AWS RESOURCES (ALL FAIL) ====================
        with mock_aws():
            iam = boto3.client("iam", region_name="us-east-1")
            s3 = boto3.client("s3", region_name="us-east-1")
            ec2 = boto3.client("ec2", region_name="us-east-1")
            ct = boto3.client("cloudtrail", region_name="us-east-1")
            kms = boto3.client("kms", region_name="us-east-1")

            # IAM: user with console password + no MFA + access key; wildcard admin policy; no password policy
            iam.create_user(UserName="alice")
            iam.create_login_profile(UserName="alice", Password="TempPassword123!")
            iam.create_access_key(UserName="alice")
            wild_doc = json.dumps({"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]})
            wild_arn = iam.create_policy(PolicyName="BadAdminPolicy", PolicyDocument=wild_doc)["Policy"]["Arn"]

            # S3: unhardened bucket (no PAB, no encryption, versioning disabled)
            s3.create_bucket(Bucket="mmit-unhardened-bucket")
            try:
                s3.delete_bucket_encryption(Bucket="mmit-unhardened-bucket")
            except Exception:
                pass

            # EC2: IMDSv1 allowed (HttpTokens=optional) + unencrypted EBS volume
            inst = ec2.run_instances(
                ImageId="ami-12345678", MinCount=1, MaxCount=1, InstanceType="t3.micro",
                MetadataOptions={"HttpTokens": "optional", "HttpEndpoint": "enabled"},
            )["Instances"][0]
            vol = ec2.create_volume(AvailabilityZone="us-east-1a", Size=10, Encrypted=False)

            # Security Group: 0.0.0.0/0 on 22 and ::/0 on 5432
            vpc_id = ec2.describe_vpcs()["Vpcs"][0]["VpcId"]
            bad_sg = ec2.create_security_group(GroupName="bad-open-sg", Description="open", VpcId=vpc_id)["GroupId"]
            ec2.authorize_security_group_ingress(GroupId=bad_sg, IpPermissions=[
                {"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]},
                {"IpProtocol": "tcp", "FromPort": 5432, "ToPort": 5432, "Ipv6Ranges": [{"CidrIpv6": "::/0"}]},
            ])

            # CloudTrail: single-region trail, no log validation, no KMS, not logging
            ct.create_trail(Name="bad-trail", S3BucketName="mmit-unhardened-bucket", IsMultiRegionTrail=False, EnableLogFileValidation=False)

            # KMS: enabled CMK with rotation disabled
            bad_kms = kms.create_key(Description="unrotated-cmk")["KeyMetadata"]

            # Run real scanner end-to-end (advance clock 100 days so alice's access key is >90d old)
            future = dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=100)
            run1 = AWP.run_scan(tA["id"], triggered_by="ta", now_utc=future)
            r1_row = (ten.q_raw("SELECT * FROM aws_posture_runs WHERE id=?", (run1,)) or [None])[0]
            assert r1_row["status"] == "ok" and r1_row["failed"] >= 10, r1_row
            f1 = by_check(run1)

            assert f1["IAM-PASSWORD-POLICY"][0]["status"] == "fail"
            assert any(x["resource_id"] == "iam:user/alice" and x["status"] == "fail" for x in f1["IAM-USER-MFA"])
            assert any("alice" in x["resource_id"] and x["status"] == "fail" for x in f1["IAM-KEY-ROTATION"])
            assert any(x["resource_id"] == wild_arn and x["status"] == "fail" for x in f1["IAM-WILDCARD-POLICY"])
            assert any(x["resource_id"] == "s3://mmit-unhardened-bucket" and x["status"] == "fail" for x in f1["S3-PUBLIC-ACCESS-BLOCK"])
            assert any(x["resource_id"] == "s3://mmit-unhardened-bucket" and x["status"] == "fail" for x in f1["S3-DEFAULT-ENCRYPTION"])
            assert any(x["resource_id"] == "s3://mmit-unhardened-bucket" and x["status"] == "fail" for x in f1["S3-VERSIONING"])
            assert any(x["resource_id"] == inst["InstanceId"] and x["status"] == "fail" for x in f1["EC2-IMDSV2"])
            assert any(x["resource_id"] == vol["VolumeId"] and x["status"] == "fail" for x in f1["EC2-EBS-ENCRYPTION"])
            assert any(x["resource_id"] == bad_sg and x["status"] == "fail" and "22" in x["detail"] and "5432" in x["detail"] for x in f1["SG-OPEN-SENSITIVE"])
            assert f1["CT-MULTI-REGION-LOGGING"][0]["status"] == "fail"
            assert any(x["status"] == "fail" for x in f1["CT-LOG-VALIDATION"])
            assert any(x["status"] == "fail" for x in f1["CT-KMS-ENCRYPTION"])
            assert any(bad_kms["KeyId"] in x["resource_id"] and x["status"] == "fail" for x in f1["KMS-KEY-ROTATION"])
            assert "IAM-ROOT-MFA" in f1 and "IAM-ROOT-KEYS" in f1
            ok("Moto Phase 1: all 6 AWS services detect every misconfiguration as FAIL")

            # ==================== PHASE 2: HARDENED AWS RESOURCES (ALL FLIP TO PASS) ====================
            # Harden IAM
            iam.update_account_password_policy(
                MinimumPasswordLength=14, RequireSymbols=True, RequireNumbers=True,
                RequireUppercaseCharacters=True, RequireLowercaseCharacters=True,
                PasswordReusePrevention=24, MaxPasswordAge=90,
            )
            mfa = iam.create_virtual_mfa_device(VirtualMFADeviceName="alice-mfa")["VirtualMFADevice"]
            iam.enable_mfa_device(UserName="alice", SerialNumber=mfa["SerialNumber"], AuthenticationCode1="123456", AuthenticationCode2="654321")
            iam.delete_policy(PolicyArn=wild_arn)
            good_doc = json.dumps({"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": ["s3:GetObject"], "Resource": "arn:aws:s3:::mmit-unhardened-bucket/*"}]})
            good_arn = iam.create_policy(PolicyName="ScopedReadPolicy", PolicyDocument=good_doc)["Policy"]["Arn"]

            # Harden S3
            s3.put_public_access_block(
                Bucket="mmit-unhardened-bucket",
                PublicAccessBlockConfiguration={"BlockPublicAcls": True, "IgnorePublicAcls": True, "BlockPublicPolicy": True, "RestrictPublicBuckets": True},
            )
            s3.put_bucket_encryption(
                Bucket="mmit-unhardened-bucket",
                ServerSideEncryptionConfiguration={"Rules": [{"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "AES256"}}]},
            )
            s3.put_bucket_versioning(Bucket="mmit-unhardened-bucket", VersioningConfiguration={"Status": "Enabled"})

            # Harden EC2: modify IMDSv2 to required + replace unencrypted volume with encrypted volume
            ec2.modify_instance_metadata_options(InstanceId=inst["InstanceId"], HttpTokens="required")
            ec2.delete_volume(VolumeId=vol["VolumeId"])
            enc_vol = ec2.create_volume(AvailabilityZone="us-east-1a", Size=10, Encrypted=True)

            # Harden Security Group: revoke 0.0.0.0/0 & ::/0, allow only 192.0.2.0/24
            ec2.revoke_security_group_ingress(GroupId=bad_sg, IpPermissions=[
                {"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]},
                {"IpProtocol": "tcp", "FromPort": 5432, "ToPort": 5432, "Ipv6Ranges": [{"CidrIpv6": "::/0"}]},
            ])
            ec2.authorize_security_group_ingress(GroupId=bad_sg, IpPermissions=[
                {"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "IpRanges": [{"CidrIp": "192.0.2.0/24"}]},
            ])

            # Harden KMS
            kms.enable_key_rotation(KeyId=bad_kms["KeyId"])

            # Harden CloudTrail: update to multi-region + log validation + KMS + start logging
            ct.update_trail(Name="bad-trail", IsMultiRegionTrail=True, EnableLogFileValidation=True, KmsKeyId=bad_kms["Arn"])
            ct.start_logging(Name="bad-trail")

            # Run real scanner again (at current time so alice's key is fresh)
            run2 = AWP.run_scan(tA["id"], triggered_by="ta", now_utc=dt.datetime.now(dt.timezone.utc))
            f2 = by_check(run2)

            assert f2["IAM-PASSWORD-POLICY"][0]["status"] == "pass"
            assert any(x["resource_id"] == "iam:user/alice" and x["status"] == "pass" for x in f2["IAM-USER-MFA"])
            assert any("alice" in x["resource_id"] and x["status"] == "pass" for x in f2["IAM-KEY-ROTATION"])
            assert any(x["resource_id"] == good_arn and x["status"] == "pass" for x in f2["IAM-WILDCARD-POLICY"])
            assert any(x["resource_id"] == "s3://mmit-unhardened-bucket" and x["status"] == "pass" for x in f2["S3-PUBLIC-ACCESS-BLOCK"])
            assert any(x["resource_id"] == "s3://mmit-unhardened-bucket" and x["status"] == "pass" for x in f2["S3-DEFAULT-ENCRYPTION"])
            assert any(x["resource_id"] == "s3://mmit-unhardened-bucket" and x["status"] == "pass" for x in f2["S3-VERSIONING"])
            assert any(x["resource_id"] == inst["InstanceId"] and x["status"] == "pass" for x in f2["EC2-IMDSV2"])
            assert any(x["resource_id"] == enc_vol["VolumeId"] and x["status"] == "pass" for x in f2["EC2-EBS-ENCRYPTION"])
            assert any(x["resource_id"] == bad_sg and x["status"] == "pass" for x in f2["SG-OPEN-SENSITIVE"])
            assert f2["CT-MULTI-REGION-LOGGING"][0]["status"] == "pass"
            assert any(x["status"] == "pass" for x in f2["CT-LOG-VALIDATION"])
            assert any(x["status"] == "pass" for x in f2["CT-KMS-ENCRYPTION"])
            assert any(bad_kms["KeyId"] in x["resource_id"] and x["status"] == "pass" for x in f2["KMS-KEY-ROTATION"])
            ok("Moto Phase 2: all 6 AWS services flip accurately from FAIL to PASS after hardening")

        # ==================== UI & TENANT ISOLATION ====================
        hA = ta.get("/cloud/aws/posture").text
        assert "OrgA-AWS" in hA and "S3-PUBLIC-ACCESS-BLOCK" in hA and "CIS-AWS-2.1.5" in hA
        hA_s3 = ta.get("/cloud/aws/posture?service=s3&status=pass").text
        assert "S3-VERSIONING" in hA_s3 and "IAM-PASSWORD-POLICY" not in hA_s3
        ok("UI renders posture summary, findings, and filters by service/status")

        hB = tb.get("/cloud/aws/posture").text
        assert "OrgA-AWS" not in hB and "mmit-unhardened-bucket" not in hB
        assert tb.post(f"/cloud/aws/targets/{tA['id']}/scan", data={"csrf_token": csrf(tb)}, follow_redirects=False).status_code == 404
        assert tb.post(f"/cloud/aws/targets/{tA['id']}/delete", data={"csrf_token": csrf(tb)}, follow_redirects=False).status_code == 404
        ok("UI tenant isolation: Org B cannot view, scan, or delete Org A's AWS posture targets or findings")

        # ==================== /api/v1 PARITY & TENANT ISOLATION ====================
        def mkclient(org, name):
            cid = "mmit_" + name
            ex("INSERT INTO api_clients(org_id,name,client_id,secret_hash,scopes,created_by,ts) VALUES(?,?,?,?,?,?,?)",
               (org, name, cid, hashpw("sec-" + name), " ".join(sorted(ten.SCOPES)), "padm", now()))
            return cid
        N = [0]
        def mktok(cid, org, scopes):
            N[0] += 1
            t = apiq.PAT_PREFIX + f"b65-test-{N[0]:04d}-not-a-secret"
            ex("INSERT INTO api_tokens(token_hash,client_id,org_id,scopes,exp,kind,name,created,org_ids,revoked) VALUES(?,?,?,?,?,'pat',?,?,?,0)",
               (apiq._hash(t), cid, org, scopes, time.time() + 3600, "t", now(), None))
            return t
        cA, cB = mkclient(O["A"], "awsa"), mkclient(O["B"], "awsb")
        tA_tok = mktok(cA, O["A"], "compliance:read")
        tB_tok = mktok(cB, O["B"], "compliance:read")
        tNo_tok = mktok(cA, O["A"], "tickets:read")
        H = lambda t: {"Authorization": "Bearer " + t}

        assert api.get("/api/v1/cloud/aws/posture").status_code == 401
        assert api.get("/api/v1/cloud/aws/posture", headers=H(tNo_tok)).status_code == 403
        assert api.get("/api/v1/cloud/aws/findings", headers=H(tNo_tok)).status_code == 403

        rp = api.get("/api/v1/cloud/aws/posture", headers=H(tA_tok))
        assert rp.status_code == 200 and len(rp.json()["items"]) == 2
        assert set(rp.json()["items"][0]) <= {c[0] for c in AWP.COLS_POSTURE_RUNS}
        assert api.get("/api/v1/cloud/aws/posture", headers=H(tB_tok)).json()["items"] == []

        rf = api.get("/api/v1/cloud/aws/findings?f_service=s3&limit=100", headers=H(tA_tok))
        assert rf.status_code == 200 and len(rf.json()["items"]) >= 6
        assert all(x["service"] == "s3" and x["org_id"] == O["A"] for x in rf.json()["items"])
        assert set(rf.json()["items"][0]) <= {c[0] for c in AWP.COLS_POSTURE_FINDINGS}
        assert api.get("/api/v1/cloud/aws/findings", headers=H(tB_tok)).json()["items"] == []
        ok("/api/v1/cloud/aws/posture and /api/v1/cloud/aws/findings enforce scope, allow-lists, filtering, and tenant isolation")

        # Verify optional boto3 lazy import degrades cleanly
        orig_boto = sys.modules.get("boto3")
        sys.modules["boto3"] = None
        try:
            try:
                AWP._boto3()
                raise AssertionError("expected RuntimeError when boto3 missing")
            except RuntimeError as e:
                assert "boto3 is not installed" in str(e)
        finally:
            if orig_boto is not None:
                sys.modules["boto3"] = orig_boto
            else:
                sys.modules.pop("boto3", None)
        ok("optional boto3 import fails gracefully with clear message when absent")

    print("ALL B-65 AWS POSTURE MOTO E2E TESTS PASS")
finally:
    shutil.rmtree(D, ignore_errors=True)
