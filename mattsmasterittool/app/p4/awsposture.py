"""Read-only AWS cloud security posture assessment across IAM, S3, EC2, Security Groups, CloudTrail, and KMS.

Opt-in and off by default. Multi-tenant scoped by org_id. Imports boto3 lazily so MMIT
boots and runs normally when boto3 is not installed. Stores target configuration (never
echoing credentials in HTML or API), persistent scan runs, and findings mapped to NIST
800-53 and CIS AWS Benchmark control IDs (IDs only, no licensed benchmark text)."""
from __future__ import annotations
import json
import datetime as dt, json, logging
from fastapi import APIRouter, Request, Depends, HTTPException, Form
from fastapi.responses import HTMLResponse, RedirectResponse
from ..db import q, ex, now
from ..main import user, require, render, audit
from .. import nav
from . import tenancy as ten

log = logging.getLogger("mmit.awsposture")
router = APIRouter()

SCHEMA = """
CREATE TABLE IF NOT EXISTS aws_posture_targets(
  id INTEGER PRIMARY KEY, org_id INTEGER, label TEXT NOT NULL, region TEXT NOT NULL DEFAULT 'us-east-1',
  auth_mode TEXT NOT NULL DEFAULT 'default', role_arn TEXT NOT NULL DEFAULT '', external_id TEXT NOT NULL DEFAULT '',
  vault_cred_id INTEGER, enabled INTEGER NOT NULL DEFAULT 0,
  created_by TEXT, created_at TEXT, updated_at TEXT);
CREATE INDEX IF NOT EXISTS ix_awsp_t_org ON aws_posture_targets(org_id);
CREATE TABLE IF NOT EXISTS aws_posture_runs(
  id INTEGER PRIMARY KEY, target_id INTEGER NOT NULL, org_id INTEGER, account_id TEXT, region TEXT,
  status TEXT NOT NULL, total_checks INTEGER NOT NULL DEFAULT 0, passed INTEGER NOT NULL DEFAULT 0,
  failed INTEGER NOT NULL DEFAULT 0, critical_failed INTEGER NOT NULL DEFAULT 0, high_failed INTEGER NOT NULL DEFAULT 0,
  error TEXT, triggered_by TEXT, started_at TEXT, finished_at TEXT);
CREATE INDEX IF NOT EXISTS ix_awsp_r_org ON aws_posture_runs(org_id, id);
CREATE TABLE IF NOT EXISTS aws_posture_findings(
  id INTEGER PRIMARY KEY, run_id INTEGER NOT NULL, target_id INTEGER NOT NULL, org_id INTEGER,
  service TEXT NOT NULL, check_id TEXT NOT NULL, title TEXT NOT NULL, resource_id TEXT NOT NULL,
  status TEXT NOT NULL, severity TEXT NOT NULL, detail TEXT, remediation TEXT,
  nist_controls TEXT, cis_controls TEXT, checked_at TEXT);
CREATE INDEX IF NOT EXISTS ix_awsp_f_org ON aws_posture_findings(org_id, run_id, service, status);
"""

AUTH_MODES = ("default", "assume_role", "vault")
SERVICES = ("iam", "s3", "ec2", "sg", "cloudtrail", "kms")
SENSITIVE_PORTS = {22: "SSH", 3389: "RDP", 3306: "MySQL", 5432: "PostgreSQL", 1433: "MSSQL", 27017: "MongoDB", 6379: "Redis", 5985: "WinRM-HTTP", 5986: "WinRM-HTTPS"}
ROLES = ("Admin", "ISSO", "Network", "Server")

COLS_POSTURE_RUNS = [
    ("id", "Run ID", "int"),
    ("target_id", "Target ID", "int"),
    ("org_id", "Organization ID", "int"),
    ("account_id", "AWS account ID"),
    ("region", "AWS region"),
    ("status", "Run status"),
    ("total_checks", "Total checks evaluated", "int"),
    ("passed", "Checks passed", "int"),
    ("failed", "Checks failed", "int"),
    ("critical_failed", "Critical failures", "int"),
    ("high_failed", "High failures", "int"),
    ("triggered_by", "Triggered by"),
    ("started_at", "Started at", "datetime"),
    ("finished_at", "Finished at", "datetime"),
]

COLS_POSTURE_FINDINGS = [
    ("id", "Finding ID", "int"),
    ("run_id", "Run ID", "int"),
    ("target_id", "Target ID", "int"),
    ("org_id", "Organization ID", "int"),
    ("service", "AWS service"),
    ("check_id", "Check ID"),
    ("title", "Check title"),
    ("resource_id", "Resource identifier"),
    ("status", "Check status (pass or fail)"),
    ("severity", "Severity (critical, high, medium, low)"),
    ("detail", "Finding detail"),
    ("remediation", "Remediation summary"),
    ("nist_controls", "NIST 800-53 control IDs"),
    ("cis_controls", "CIS AWS Benchmark control IDs"),
    ("checked_at", "Checked at", "datetime"),
]


def _boto3():
    try:
        import boto3
        return boto3
    except ImportError as e:
        raise RuntimeError("boto3 is not installed; install boto3 to run AWS posture scans") from e


def _session_for(target: dict):
    boto3 = _boto3()
    region = (target.get("region") or "us-east-1").strip()
    mode = (target.get("auth_mode") or "default").strip()
    if mode == "vault" and target.get("vault_cred_id"):
        from .. import cloud
        row = (ten.q_raw("SELECT * FROM vault_creds WHERE id=?", (int(target["vault_cred_id"]),)) or [None])[0]
        if not row or (target.get("org_id") is not None and row.get("org_id") != target.get("org_id")):
            raise RuntimeError("Referenced vault credential not found in this organization")
        sec = cloud.dec(row.get("secret_enc") or "") if row.get("secret_enc") else {}
        return boto3.Session(
            aws_access_key_id=sec.get("access_key") or row.get("username") or None,
            aws_secret_access_key=sec.get("secret_key") or sec.get("password") or None,
            aws_session_token=sec.get("session_token") or None,
            region_name=region,
        )
    base = boto3.Session(region_name=region)
    if mode == "assume_role" and (target.get("role_arn") or "").strip():
        sts = base.client("sts")
        kw = {"RoleArn": target["role_arn"].strip(), "RoleSessionName": "mmit-aws-posture-ro"}
        if (target.get("external_id") or "").strip():
            kw["ExternalId"] = target["external_id"].strip()
        creds = sts.assume_role(**kw)["Credentials"]
        return boto3.Session(
            aws_access_key_id=creds["AccessKeyId"],
            aws_secret_access_key=creds["SecretAccessKey"],
            aws_session_token=creds["SessionToken"],
            region_name=region,
        )
    return base


def _finding(service, check_id, title, resource_id, passed: bool, severity: str, detail: str, remediation: str, nist: str, cis: str) -> dict:
    return {
        "service": service,
        "check_id": check_id,
        "title": title,
        "resource_id": str(resource_id)[:200],
        "status": "pass" if passed else "fail",
        "severity": severity,
        "detail": detail[:400],
        "remediation": remediation[:300],
        "nist_controls": nist,
        "cis_controls": cis,
    }


def _has_wildcard_admin(doc: dict) -> bool:
    stmts = doc.get("Statement", [])
    if isinstance(stmts, dict):
        stmts = [stmts]
    for st in stmts:
        if not isinstance(st, dict) or st.get("Effect") != "Allow":
            continue
        acts = st.get("Action", [])
        ress = st.get("Resource", [])
        acts = [acts] if isinstance(acts, str) else list(acts or [])
        ress = [ress] if isinstance(ress, str) else list(ress or [])
        act_star = any(a in ("*", "*:*") for a in acts)
        res_star = any(r == "*" for r in ress)
        if act_star and res_star:
            return True
    return False


def _port_hits(perm: dict) -> list[int]:
    proto = str(perm.get("IpProtocol", ""))
    if proto == "-1":
        return sorted(SENSITIVE_PORTS)
    fp = perm.get("FromPort")
    tp = perm.get("ToPort")
    if fp is None or tp is None:
        return []
    return sorted(p for p in SENSITIVE_PORTS if int(fp) <= p <= int(tp))


def _check_iam(sess, acct: str, now_utc: dt.datetime) -> list[dict]:
    out = []
    iam = sess.client("iam")
    summary = iam.get_account_summary().get("SummaryMap", {})
    root_mfa = int(summary.get("AccountMFAEnabled", 0)) == 1
    out.append(_finding("iam", "IAM-ROOT-MFA", "Root account MFA enabled", f"account:{acct}", root_mfa, "critical",
                        "Root account MFA is enabled" if root_mfa else "Root account MFA is not enabled",
                        "Enable hardware or virtual MFA on the AWS root user.", "IA-2(1)", "CIS-AWS-1.5"))

    root_keys = int(summary.get("AccountAccessKeysPresent", 0)) == 0
    out.append(_finding("iam", "IAM-ROOT-KEYS", "Root account access keys absent", f"account:{acct}", root_keys, "critical",
                        "No root access keys present" if root_keys else "Root account has active access keys",
                        "Delete all access keys on the AWS root user.", "AC-6(2)", "CIS-AWS-1.4"))

    # Password policy
    try:
        pol = iam.get_account_password_policy().get("PasswordPolicy", {})
        strong = (
            int(pol.get("MinimumPasswordLength", 0)) >= 14
            and bool(pol.get("RequireSymbols"))
            and bool(pol.get("RequireNumbers"))
            and bool(pol.get("RequireUppercaseCharacters"))
            and bool(pol.get("RequireLowercaseCharacters"))
            and int(pol.get("PasswordReusePrevention", 0)) >= 24
            and 0 < int(pol.get("MaxPasswordAge", 0)) <= 90
        )
        detail = f"MinLen={pol.get('MinimumPasswordLength', 0)}, Reuse={pol.get('PasswordReusePrevention', 0)}, MaxAge={pol.get('MaxPasswordAge', 0)}"
    except Exception:
        strong = False
        detail = "No IAM account password policy is configured"
    out.append(_finding("iam", "IAM-PASSWORD-POLICY", "Strong IAM account password policy", f"account:{acct}", strong, "medium",
                        detail, "Configure an IAM password policy with minimum length 14, complexity, reuse 24, and max age 90 days.", "IA-5(1)", "CIS-AWS-1.8"))

    # Users: console MFA & access key age > 90d
    users = iam.list_users().get("Users", [])
    for u in users:
        uname = u["UserName"]
        has_console = False
        try:
            iam.get_login_profile(UserName=uname)
            has_console = True
        except Exception:
            has_console = False
        if has_console:
            mfas = iam.list_mfa_devices(UserName=uname).get("MFADevices", [])
            ok_mfa = len(mfas) > 0
            out.append(_finding("iam", "IAM-USER-MFA", "Console IAM user has MFA enabled", f"iam:user/{uname}", ok_mfa, "high",
                                "MFA device attached" if ok_mfa else "Console password enabled with no MFA device",
                                "Attach an MFA device to every IAM user with console access.", "IA-2(1)", "CIS-AWS-1.10"))
        keys = iam.list_access_keys(UserName=uname).get("AccessKeyMetadata", [])
        for k in keys:
            if k.get("Status") != "Active":
                continue
            created = k.get("CreateDate")
            if isinstance(created, dt.datetime):
                if created.tzinfo is None:
                    created = created.replace(tzinfo=dt.timezone.utc)
                age = (now_utc - created).days
            else:
                age = 0
            fresh = age <= 90
            out.append(_finding("iam", "IAM-KEY-ROTATION", "Active IAM access key rotated within 90 days", f"iam:key/{uname}/{k['AccessKeyId']}", fresh, "medium",
                                f"Active access key age is {age} days",
                                "Rotate IAM user access keys at least every 90 days.", "IA-5(1)", "CIS-AWS-1.14"))

    # Customer-managed wildcard admin policies
    pols = iam.list_policies(Scope="Local").get("Policies", [])
    for p in pols:
        arn = p["Arn"]
        ver = p.get("DefaultVersionId", "v1")
        try:
            doc = iam.get_policy_version(PolicyArn=arn, VersionId=ver)["PolicyVersion"]["Document"]
            if isinstance(doc, str):
                doc = json.loads(doc)
            wild = _has_wildcard_admin(doc)
        except Exception:
            wild = False
        out.append(_finding("iam", "IAM-WILDCARD-POLICY", "Customer-managed policy avoids wildcard admin (*:*)", arn, not wild, "high",
                            "Policy does not grant Allow * on *" if not wild else "Policy grants full wildcard administrative permissions (*:*)",
                            "Scope IAM policy actions and resources to least privilege.", "AC-6", "CIS-AWS-1.16"))
    return out


def _check_s3(sess) -> list[dict]:
    out = []
    s3 = sess.client("s3")
    buckets = s3.list_buckets().get("Buckets", [])
    for b in buckets:
        name = b["Name"]
        # Public access block (all 4 flags)
        try:
            cfg = s3.get_public_access_block(Bucket=name).get("PublicAccessBlockConfiguration", {})
            pab_ok = all(bool(cfg.get(k)) for k in ("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets"))
            pab_det = "All four S3 Public Access Block flags are enabled" if pab_ok else "One or more S3 Public Access Block flags are disabled"
        except Exception:
            pab_ok = False
            pab_det = "No S3 Public Access Block configuration is set on bucket"
        out.append(_finding("s3", "S3-PUBLIC-ACCESS-BLOCK", "S3 bucket Public Access Block enabled", f"s3://{name}", pab_ok, "high",
                            pab_det, "Enable all four Public Access Block settings on the bucket.", "AC-3", "CIS-AWS-2.1.5"))

        # Default encryption
        try:
            rules = s3.get_bucket_encryption(Bucket=name).get("ServerSideEncryptionConfiguration", {}).get("Rules", [])
            algos = [r.get("ApplyServerSideEncryptionByDefault", {}).get("SSEAlgorithm", "") for r in rules]
            enc_ok = any(a in ("AES256", "aws:kms", "aws:kms:dsse") for a in algos)
            enc_det = f"Default encryption configured ({', '.join(a for a in algos if a)})" if enc_ok else "Bucket encryption rule missing valid SSE algorithm"
        except Exception:
            enc_ok = False
            enc_det = "No default server-side encryption configured on bucket"
        out.append(_finding("s3", "S3-DEFAULT-ENCRYPTION", "S3 bucket default encryption enabled", f"s3://{name}", enc_ok, "high",
                            enc_det, "Enable SSE-S3 or SSE-KMS default encryption on the bucket.", "SC-28", "CIS-AWS-2.1.1"))

        # Versioning
        try:
            ver_st = s3.get_bucket_versioning(Bucket=name).get("Status", "")
            ver_ok = ver_st == "Enabled"
            ver_det = "Bucket versioning is Enabled" if ver_ok else f"Bucket versioning status is {ver_st or 'Disabled'}"
        except Exception:
            ver_ok = False
            ver_det = "Could not confirm bucket versioning"
        out.append(_finding("s3", "S3-VERSIONING", "S3 bucket versioning enabled", f"s3://{name}", ver_ok, "medium",
                            ver_det, "Enable bucket versioning to protect against accidental deletion or overwrite.", "CP-9", "CIS-AWS-2.1.3"))
    return out


def _check_ec2_and_sg(sess) -> list[dict]:
    out = []
    ec2 = sess.client("ec2")

    # EC2 instances: IMDSv2 required
    for res in ec2.describe_instances().get("Reservations", []):
        for inst in res.get("Instances", []):
            st = (inst.get("State") or {}).get("Name", "")
            if st not in ("running", "stopped"):
                continue
            iid = inst["InstanceId"]
            tokens = (inst.get("MetadataOptions") or {}).get("HttpTokens", "optional")
            imds_ok = tokens == "required"
            out.append(_finding("ec2", "EC2-IMDSV2", "EC2 instance requires IMDSv2", iid, imds_ok, "high",
                                f"HttpTokens={tokens} (state={st})",
                                "Require IMDSv2 by setting HttpTokens=required on instance metadata options.", "AC-3", "CIS-AWS-5.6"))

    # EBS volumes: encrypted
    for vol in ec2.describe_volumes().get("Volumes", []):
        vid = vol["VolumeId"]
        enc = bool(vol.get("Encrypted"))
        out.append(_finding("ec2", "EC2-EBS-ENCRYPTION", "EBS volume is encrypted", vid, enc, "high",
                            "EBS volume is encrypted at rest" if enc else "EBS volume is unencrypted",
                            "Enable EBS encryption by default and migrate unencrypted volumes to encrypted snapshots.", "SC-28", "CIS-AWS-2.2.1"))

    # Security groups: 0.0.0.0/0 or ::/0 on sensitive ports
    for sg in ec2.describe_security_groups().get("SecurityGroups", []):
        gid = sg["GroupId"]
        exposed = set()
        for perm in sg.get("IpPermissions", []):
            is_world = any(r.get("CidrIp") == "0.0.0.0/0" for r in perm.get("IpRanges", [])) or \
                       any(r.get("CidrIpv6") == "::/0" for r in perm.get("Ipv6Ranges", []))
            if not is_world:
                continue
            for p in _port_hits(perm):
                exposed.add(p)
        ok_sg = not exposed
        detail = "No sensitive ports exposed to 0.0.0.0/0 or ::/0" if ok_sg else \
                 "Open to world on sensitive port(s): " + ", ".join(f"{p} ({SENSITIVE_PORTS[p]})" for p in sorted(exposed))
        out.append(_finding("sg", "SG-OPEN-SENSITIVE", "Security group restricts sensitive ingress ports", gid, ok_sg, "critical",
                            detail, "Restrict ingress on administrative and database ports to trusted CIDR ranges.", "SC-7", "CIS-AWS-5.2"))
    return out


def _check_cloudtrail(sess, acct: str) -> list[dict]:
    out = []
    ct = sess.client("cloudtrail")
    trails = ct.describe_trails().get("trailList", [])
    multi_logging = False
    for tr in trails:
        tarn = tr.get("TrailARN") or tr.get("Name") or "trail"
        is_multi = bool(tr.get("IsMultiRegionTrail"))
        try:
            logging_on = bool(ct.get_trail_status(Name=tarn).get("IsLogging"))
        except Exception:
            logging_on = False
        if is_multi and logging_on:
            multi_logging = True
        val_ok = bool(tr.get("LogFileValidationEnabled"))
        out.append(_finding("cloudtrail", "CT-LOG-VALIDATION", "CloudTrail log file validation enabled", tarn, val_ok, "medium",
                            "Log file validation is enabled" if val_ok else "Log file validation is disabled",
                            "Enable CloudTrail log file validation to detect tampering.", "AU-9", "CIS-AWS-3.2"))
        kms_ok = bool((tr.get("KmsKeyId") or "").strip())
        out.append(_finding("cloudtrail", "CT-KMS-ENCRYPTION", "CloudTrail logs encrypted with KMS", tarn, kms_ok, "medium",
                            "KMS key configured for trail logs" if kms_ok else "Trail logs are not encrypted with a KMS CMK",
                            "Configure a KMS key ID on the CloudTrail trail.", "SC-28", "CIS-AWS-3.7"))

    out.append(_finding("cloudtrail", "CT-MULTI-REGION-LOGGING", "Multi-region CloudTrail trail is logging", f"account:{acct}", multi_logging, "critical",
                        "At least one multi-region trail is actively logging" if multi_logging else "No actively logging multi-region CloudTrail trail found",
                        "Create and start a multi-region CloudTrail trail.", "AU-2", "CIS-AWS-3.1"))
    return out


def _check_kms(sess) -> list[dict]:
    out = []
    kms = sess.client("kms")
    for k in kms.list_keys().get("Keys", []):
        kid = k["KeyId"]
        try:
            meta = kms.describe_key(KeyId=kid).get("KeyMetadata", {})
        except Exception:
            continue
        if meta.get("KeyManager") != "CUSTOMER" or meta.get("KeyState") != "Enabled":
            continue
        try:
            rot = bool(kms.get_key_rotation_status(KeyId=kid).get("KeyRotationEnabled"))
        except Exception:
            rot = False
        out.append(_finding("kms", "KMS-KEY-ROTATION", "Customer-managed KMS key has automatic rotation enabled", meta.get("Arn") or kid, rot, "medium",
                            "Automatic key rotation is enabled" if rot else "Automatic key rotation is disabled",
                            "Enable automatic annual key rotation on enabled customer-managed KMS keys.", "SC-12", "CIS-AWS-3.8"))
    return out


def run_scan(target_id: int, *, triggered_by: str = "manual", session=None, now_utc: dt.datetime | None = None) -> int:
    """Execute a read-only AWS posture scan for one target and persist run + findings."""
    t = (ten.q_raw("SELECT * FROM aws_posture_targets WHERE id=?", (int(target_id),)) or [None])[0]
    if not t:
        raise HTTPException(404, "AWS posture target not found")
    started = now()
    rid = ex(
        "INSERT INTO aws_posture_runs(target_id,org_id,region,status,triggered_by,started_at) VALUES(?,?,?,?,?,?)",
        (t["id"], t["org_id"], t["region"], "running", triggered_by, started),
    )
    now_u = now_utc or dt.datetime.now(dt.timezone.utc)
    try:
        sess = session if session is not None else _session_for(t)
        acct = "unknown"
        try:
            acct = sess.client("sts").get_caller_identity().get("Account", "unknown")
        except Exception:
            pass
        findings = []
        findings.extend(_check_iam(sess, acct, now_u))
        findings.extend(_check_s3(sess))
        findings.extend(_check_ec2_and_sg(sess))
        findings.extend(_check_cloudtrail(sess, acct))
        findings.extend(_check_kms(sess))

        ts = now()
        for f in findings:
            ex(
                "INSERT INTO aws_posture_findings(run_id,target_id,org_id,service,check_id,title,resource_id,status,severity,detail,remediation,nist_controls,cis_controls,checked_at) "
                "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (rid, t["id"], t["org_id"], f["service"], f["check_id"], f["title"], f["resource_id"],
                 f["status"], f["severity"], f["detail"], f["remediation"], f["nist_controls"], f["cis_controls"], ts),
            )
        passed = sum(1 for f in findings if f["status"] == "pass")
        failed = sum(1 for f in findings if f["status"] == "fail")
        crit = sum(1 for f in findings if f["status"] == "fail" and f["severity"] == "critical")
        high = sum(1 for f in findings if f["status"] == "fail" and f["severity"] == "high")
        ex(
            "UPDATE aws_posture_runs SET account_id=?, status='ok', total_checks=?, passed=?, failed=?, critical_failed=?, high_failed=?, finished_at=? WHERE id=?",
            (acct, len(findings), passed, failed, crit, high, now(), rid),
        )
    except Exception as e:
        log.exception("aws posture scan target=%s", target_id)
        ex("UPDATE aws_posture_runs SET status='failed', error=?, finished_at=? WHERE id=?",
           (f"{type(e).__name__}: {str(e)[:240]}", now(), rid))
    return rid


# ---------------- UI routes ----------------
def _visible_orgs(u) -> set[int] | None:
    if u.get("is_platform_admin"):
        return None
    sc = ten.scope_for_user(u["username"])
    if not isinstance(sc, dict):
        return None
    return set(sc.get("allowed") or [])


def _target_for(u, tid: int, write: bool = False) -> dict:
    t = (ten.q_raw("SELECT * FROM aws_posture_targets WHERE id=?", (int(tid),)) or [None])[0]
    if not t:
        raise HTTPException(404, "AWS posture target not found")
    if not u.get("is_platform_admin"):
        allowed = _visible_orgs(u) or set()
        if t.get("org_id") not in allowed:
            raise HTTPException(404, "AWS posture target not found")
        if write:
            ten.require_org_access(u, int(t["org_id"]), write=True)
    return t


def _go(msg: str = ""):
    from urllib.parse import quote
    return RedirectResponse("/cloud/aws/posture" + (f"?msg={quote(msg)}" if msg else ""), 303)


@router.get("/cloud/aws/posture", response_class=HTMLResponse)
def posture_page(request: Request, service: str = "", status: str = "", severity: str = "", target_id: str = "", msg: str = "", u=Depends(user)):
    if nav.is_customer_only(u):
        raise HTTPException(403, "Cloud posture is for IT staff")
    allowed = _visible_orgs(u)
    if allowed is None:
        targets = ten.q_raw("SELECT * FROM aws_posture_targets ORDER BY id DESC")
        runs = ten.q_raw("SELECT * FROM aws_posture_runs ORDER BY id DESC LIMIT 50")
    else:
        ids_j = json.dumps([int(i) for i in sorted(allowed)])
        targets = ten.q_raw("SELECT * FROM aws_posture_targets WHERE org_id IN (SELECT CAST(value AS INTEGER) FROM json_each(?)) ORDER BY id DESC", (ids_j,))
        runs = ten.q_raw("SELECT * FROM aws_posture_runs WHERE org_id IN (SELECT CAST(value AS INTEGER) FROM json_each(?)) ORDER BY id DESC LIMIT 50", (ids_j,))

    # Findings from latest completed run per target (or filtered target)
    latest_run_ids = {}
    for r in runs:
        if r["status"] == "ok" and r["target_id"] not in latest_run_ids:
            latest_run_ids[r["target_id"]] = r["id"]
    if target_id.isdigit() and int(target_id) in latest_run_ids:
        rids = [latest_run_ids[int(target_id)]]
    else:
        rids = list(latest_run_ids.values())

    findings = []
    if rids:
        svc_f = service if service in SERVICES else ""
        st_f = status if status in ("pass", "fail") else ""
        sev_f = severity if severity in ("critical", "high", "medium", "low") else ""
        findings = ten.q_raw(
            "SELECT * FROM aws_posture_findings "
            "WHERE run_id IN (SELECT CAST(value AS INTEGER) FROM json_each(?)) "
            "AND (? = '' OR service=?) AND (? = '' OR status=?) AND (? = '' OR severity=?) "
            "ORDER BY CASE status WHEN 'fail' THEN 0 ELSE 1 END, CASE severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 ELSE 3 END, id DESC LIMIT 500",
            (json.dumps([int(i) for i in rids]), svc_f, svc_f, st_f, st_f, sev_f, sev_f),
        )

    tot_pass = sum(r["passed"] for r in runs if r["id"] in rids)
    tot_fail = sum(r["failed"] for r in runs if r["id"] in rids)
    tot_crit = sum(r["critical_failed"] for r in runs if r["id"] in rids)
    tot_high = sum(r["high_failed"] for r in runs if r["id"] in rids)
    orgs = ten.writable_orgs(u) if not u.get("is_platform_admin") else ten.q_raw("SELECT id, name FROM orgs ORDER BY lower(name)")
    can_write = bool(u.get("is_platform_admin") or (set(u.get("group_list") or []) & set(ROLES) and orgs))
    return render(request, "aws_posture.html", u, targets=targets, runs=runs, findings=findings,
                  services=SERVICES, service=service, status=status, severity=severity, target_id=target_id,
                  tot_pass=tot_pass, tot_fail=tot_fail, tot_crit=tot_crit, tot_high=tot_high,
                  orgs=orgs, can_write=can_write, msg=msg)


@router.post("/cloud/aws/targets")
def create_target(
    u=Depends(user),
    label: str = Form(...),
    region: str = Form("us-east-1"),
    auth_mode: str = Form("default"),
    role_arn: str = Form(""),
    external_id: str = Form(""),
    vault_cred_id: str = Form(""),
    org_id: str = Form(""),
    enabled: str = Form(""),
):
    require(u, *ROLES)
    lbl = label.strip()[:80]
    if not lbl:
        return _go("Target label is required")
    mode = auth_mode.strip() if auth_mode.strip() in AUTH_MODES else "default"
    if u.get("is_platform_admin"):
        oid = int(org_id) if org_id.strip().isdigit() else None
    else:
        oid = ten.require_create_org(u, org_id)
    vcid = int(vault_cred_id) if vault_cred_id.strip().isdigit() else None
    en = 1 if enabled in ("1", "on", "true", "yes") else 0
    tid = ex(
        "INSERT INTO aws_posture_targets(org_id,label,region,auth_mode,role_arn,external_id,vault_cred_id,enabled,created_by,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?)",
        (oid, lbl, (region.strip() or "us-east-1")[:32], mode, role_arn.strip()[:200], external_id.strip()[:120], vcid, en, u["username"], now(), now()),
    )
    audit(u, f"aws_posture: target created id={tid} label={lbl} org={oid} mode={mode}")
    return _go(f"AWS posture target '{lbl}' saved.")


@router.post("/cloud/aws/targets/{tid:int}/toggle")
def toggle_target(tid: int, u=Depends(user)):
    require(u, *ROLES)
    t = _target_for(u, tid, write=True)
    nxt = 0 if t["enabled"] else 1
    ex("UPDATE aws_posture_targets SET enabled=?, updated_at=? WHERE id=?", (nxt, now(), tid))
    audit(u, f"aws_posture: target id={tid} enabled={nxt}")
    return _go(f"Target '{t['label']}' {'enabled' if nxt else 'disabled'}.")


@router.post("/cloud/aws/targets/{tid:int}/scan")
def trigger_scan(tid: int, u=Depends(user)):
    require(u, *ROLES)
    t = _target_for(u, tid, write=True)
    rid = run_scan(tid, triggered_by=u["username"])
    r = (ten.q_raw("SELECT * FROM aws_posture_runs WHERE id=?", (rid,)) or [None])[0]
    audit(u, f"aws_posture: scan run={rid} target={tid} status={r['status']} failed={r['failed']}")
    if r["status"] != "ok":
        return _go(f"Scan failed: {r['error']}")
    return _go(f"Scan complete: {r['passed']} passed, {r['failed']} failed.")


@router.post("/cloud/aws/targets/{tid:int}/delete")
def delete_target(tid: int, u=Depends(user)):
    require(u, *ROLES)
    t = _target_for(u, tid, write=True)
    ex("DELETE FROM aws_posture_findings WHERE target_id=?", (tid,))
    ex("DELETE FROM aws_posture_runs WHERE target_id=?", (tid,))
    ex("DELETE FROM aws_posture_targets WHERE id=?", (tid,))
    audit(u, f"aws_posture: target deleted id={tid} label={t['label']}")
    return _go(f"Target '{t['label']}' removed.")


# ---------------- Read-only /api/v1 endpoints ----------------
def _org_in(tok) -> str:
    ids = ",".join(str(int(i)) for i in sorted(tok.get("allowed") or [])) or "NULL"
    return f"org_id IN ({ids})"


@router.get("/api/v1/cloud/aws/posture")
def api_posture_runs(request: Request):
    from . import apiq
    tok = ten.api_auth(request, "compliance:read")
    allowed_j = json.dumps([int(i) for i in sorted(tok.get("allowed") or [])])
    sql = (
        "SELECT id, target_id, org_id, account_id, region, status, total_checks, passed, failed, "
        "critical_failed, high_failed, triggered_by, started_at, finished_at "
        "FROM aws_posture_runs WHERE org_id IS NOT NULL AND org_id IN (SELECT CAST(value AS INTEGER) FROM json_each(?))"
    )
    return apiq.listing(request, tok, "aws posture runs", sql, [allowed_j], COLS_POSTURE_RUNS)


@router.get("/api/v1/cloud/aws/findings")
def api_posture_findings(request: Request):
    from . import apiq
    tok = ten.api_auth(request, "compliance:read")
    allowed_j = json.dumps([int(i) for i in sorted(tok.get("allowed") or [])])
    sql = (
        "SELECT id, run_id, target_id, org_id, service, check_id, title, resource_id, status, "
        "severity, detail, remediation, nist_controls, cis_controls, checked_at "
        "FROM aws_posture_findings WHERE org_id IS NOT NULL AND org_id IN (SELECT CAST(value AS INTEGER) FROM json_each(?))"
    )
    return apiq.listing(request, tok, "aws posture findings", sql, [allowed_j], COLS_POSTURE_FINDINGS)


# ── Pillar 96: AWS Cloud Security Posture & Account Compliance Auditor ────────

def audit_aws_posture_hygiene(*, top_n: int = 25) -> dict:
    """Audit aws_posture_runs and aws_posture_findings for failed runs, critical/high findings, and stale >14d scans."""
    from datetime import datetime, timezone, timedelta
    now_dt = datetime.now(timezone.utc)
    stale_cut = (now_dt - timedelta(days=14)).isoformat()
    try:
        runs = [dict(r) for r in q("SELECT id, target_id, account_id, region, status, critical_failed, high_failed, error, finished_at FROM aws_posture_runs ORDER BY id DESC LIMIT 500")]
    except Exception:
        runs = []
    try:
        findings_rows = [dict(r) for r in q("SELECT id, service, check_id, title, resource_id, status, severity FROM aws_posture_findings WHERE lower(status)='fail' AND lower(severity) IN ('critical','high') ORDER BY id DESC LIMIT 500")]
    except Exception:
        findings_rows = []
    failed_runs = [r for r in runs if (r.get("status") or "").lower() in ("failed", "error") or bool((r.get("error") or "").strip())]
    latest_ts = (runs[0].get("finished_at") or "") if runs else ""
    stale_scan = bool(runs and latest_ts and latest_ts < stale_cut)
    findings = []
    for f in findings_rows[:top_n]:
        findings.append({
            "severity": (f.get("severity") or "high").lower(),
            "category": "aws_posture_high_critical_finding",
            "check_id": f.get("check_id"),
            "detail": f"AWS {f.get('service')} check {f.get('check_id')} failed on {f.get('resource_id')}: {f.get('title')}.",
        })
    for r in failed_runs[:top_n]:
        findings.append({
            "severity": "high",
            "category": "aws_posture_run_error",
            "run_id": r.get("id"),
            "detail": f"AWS posture run #{r.get('id')} ({r.get('region')}) failed: {r.get('error') or r.get('status')}.",
        })
    if stale_scan:
        findings.append({
            "severity": "medium",
            "category": "stale_aws_posture_scan",
            "detail": f"Latest AWS posture scan ({latest_ts}) is older than 14 days.",
        })
    score = 100
    score -= min(45, len(findings_rows) * 10)
    score -= min(35, len(failed_runs) * 15)
    score -= 20 if stale_scan else 0
    score = max(0, score)
    grade = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))
    return {
        "schema": "mmit.compliance.aws_posture_hygiene.v1",
        "generated_at": now_dt.isoformat(),
        "score": score,
        "grade": grade,
        "summary": {
            "total_runs": len(runs),
            "failed_runs": len(failed_runs),
            "open_high_critical_findings": len(findings_rows),
            "stale_scan": stale_scan,
        },
        "findings": findings[:top_n],
        "findings_count": len(findings),
    }


@router.get("/api/v1/compliance/aws-posture-hygiene-audit")
def api_aws_posture_hygiene_audit(request: Request, top_n: int = 25, format: str = "json"):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_aws_posture_hygiene(top_n=max(1, min(int(top_n), 200)))
    if (format or "").lower() == "md":
        sm = data["summary"]
        lines = [
            f"# AWS Cloud Security Posture & Account Compliance ({data['grade']} / {data['score']})",
            f"- Runs: {sm['total_runs']} (failed {sm['failed_runs']}) | Open High/Crit Findings: {sm['open_high_critical_findings']} | Stale (>14d): {sm['stale_scan']}",
        ]
        for f in data["findings"]:
            lines.append(f"- [{f['severity'].upper()}] {f['detail']}")
        return PlainTextResponse("\n".join(lines) + "\n", media_type="text/markdown")
    return JSONResponse(data)
