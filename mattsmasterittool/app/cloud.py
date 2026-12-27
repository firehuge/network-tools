"""Cloud accounts & FinOps: AWS (commercial + GovCloud), Azure (commercial + Government), GCP. Read-only creds encrypted at rest (Fernet).
Live public pricing: Azure Retail Prices API (no auth). AWS Pricing API needs creds (boto3). FOCUS 1.x CSV import for offline/air-gapped."""
import os, io, csv, json, datetime as dt, httpx
from .db import q, ex, now, DATA_DIR
from . import alerts

# Secrets at rest go through the key ring (app/keyvault.py: rotation, versioned Fernet / AES-256-GCM ciphertext, FIPS-strict).
def enc(d):
    from . import keyvault; return keyvault.encrypt_bytes(json.dumps(d).encode())
def dec(s):
    from . import keyvault; return json.loads(keyvault.decrypt_bytes(s)) if s else {}

IAM_DOCS = {
 "aws": "IAM role/user with AWS managed policy ReadOnlyAccess (or ViewOnlyAccess) + inline: ce:GetCostAndUsage, ce:GetCostForecast, pricing:GetProducts, cloudwatch:GetMetricStatistics. GovCloud: create in the aws-us-gov partition; Cost Explorer for GovCloud lives in the linked commercial payer account.",
 "azure": "App registration (service principal) with Reader + Cost Management Reader on the subscription. Azure Government uses login.microsoftonline.us and management.usgovcloudapi.net.",
 "gcp": "Service account with roles/viewer (or compute.viewer) on the project + roles/billing.viewer on the billing account + BigQuery Data Viewer/Job User on the billing export dataset.",
}
AZ_ENDPOINTS = {"commercial": ("https://login.microsoftonline.com", "https://management.azure.com"), "government": ("https://login.microsoftonline.us", "https://management.usgovcloudapi.net")}

# ---------- live public pricing ----------
def azure_price(sku, region):
    """Azure Retail Prices API, no auth. Linux pay-as-you-go hourly price."""
    f = f"serviceName eq 'Virtual Machines' and armSkuName eq '{sku}' and armRegionName eq '{region}' and priceType eq 'Consumption'"
    r = httpx.get("https://prices.azure.com/api/retail/prices", params={"$filter": f}, timeout=20); r.raise_for_status()
    items = [i for i in r.json()["Items"] if "Windows" not in i["productName"] and "Spot" not in i["skuName"] and "Low Priority" not in i["skuName"]]
    return (min(i["retailPrice"] for i in items), "Azure Retail Prices API (live)") if items else (None, "not found")

AWS_REGION_NAMES = {"us-east-1": "US East (N. VA)", "us-east-2": "US East (Ohio)", "us-west-2": "US West (Oregon)", "us-gov-west-1": "AWS GovCloud (US-West)", "us-gov-east-1": "AWS GovCloud (US-East)"}
def aws_price(sku, region, session=None, creds=None):
    """AWS Pricing API. Requires an explicit session or account creds — never ambient instance/role defaults."""
    import boto3
    if session is None:
        if not creds or not creds.get("access_key"):
            return None, "AWS price check needs a connected account (no ambient credentials)"
        session = boto3.Session(aws_access_key_id=creds["access_key"], aws_secret_access_key=creds["secret_key"],
                                region_name=creds.get("region") or "us-east-1")
    cl = session.client("pricing", region_name="us-east-1")
    r = cl.get_products(ServiceCode="AmazonEC2", Filters=[{"Type": "TERM_MATCH", "Field": k, "Value": v} for k, v in
        {"instanceType": sku, "location": AWS_REGION_NAMES.get(region, region), "operatingSystem": "Linux", "tenancy": "Shared", "preInstalledSw": "NA", "capacitystatus": "Used"}.items()], MaxResults=1)
    for p in r["PriceList"]:
        od = json.loads(p)["terms"]["OnDemand"]
        for t in od.values():
            for d in t["priceDimensions"].values(): return float(d["pricePerUnit"]["USD"]), "AWS Pricing API (live)"
    return None, "not found"

# ---------- connectors (need real read-only creds) ----------
def sync_aws(acc, creds):
    import boto3
    s = boto3.Session(aws_access_key_id=creds["access_key"], aws_secret_access_key=creds["secret_key"], region_name=creds.get("region") or ("us-gov-west-1" if acc["partition"] == "govcloud" else "us-east-1"))
    n = 0; regions = [r.strip() for r in (creds.get("regions") or s.region_name).split(",")]
    for reg in regions:
        ec2 = s.client("ec2", region_name=reg); cw = s.client("cloudwatch", region_name=reg)
        for res in ec2.describe_instances()["Reservations"]:
            for i in res["Instances"]:
                tags = {t["Key"]: t["Value"] for t in i.get("Tags", [])}
                st = cw.get_metric_statistics(Namespace="AWS/EC2", MetricName="CPUUtilization", Dimensions=[{"Name": "InstanceId", "Value": i["InstanceId"]}],
                     StartTime=dt.datetime.utcnow() - dt.timedelta(days=14), EndTime=dt.datetime.utcnow(), Period=86400, Statistics=["Average"])["Datapoints"]
                cpu = sum(d["Average"] for d in st) / len(st) if st else None
                try: price, src = aws_price(i["InstanceType"], reg, s)
                except Exception: price, src = None, "pricing unavailable"
                upsert_res(acc, i["InstanceId"], "VM", tags.get("Name", i["InstanceId"]), reg, i["InstanceType"], i["State"]["Name"], tags.get("Owner"), tags.get("Project"), cpu, price, src); n += 1
        for v in ec2.describe_volumes()["Volumes"]:
            upsert_res(acc, v["VolumeId"], "Disk", v["VolumeId"], reg, f"{v['VolumeType']} {v['Size']}GB", v["State"], None, None, None, v["Size"] * 0.08 / 730, "est $0.08/GB-mo", attached=int(bool(v["Attachments"]))); n += 1
        for a in ec2.describe_addresses()["Addresses"]:
            upsert_res(acc, a.get("AllocationId", a["PublicIp"]), "Public IP", a["PublicIp"], reg, "EIP", "allocated", None, None, None, 0.005, "AWS public IPv4 $0.005/h", attached=int("AssociationId" in a)); n += 1
    try:
        ce = s.client("ce", region_name="us-east-1"); end = dt.date.today(); start = end - dt.timedelta(days=30)
        r = ce.get_cost_and_usage(TimePeriod={"Start": str(start), "End": str(end)}, Granularity="DAILY", Metrics=["UnblendedCost"], GroupBy=[{"Type": "DIMENSION", "Key": "SERVICE"}])
        ex("DELETE FROM cloud_costs WHERE account_id=? AND source='aws-ce'", (acc["id"],))
        for day in r["ResultsByTime"]:
            for g in day["Groups"]:
                add_cost(acc, day["TimePeriod"]["Start"], g["Keys"][0], float(g["Metrics"]["UnblendedCost"]["Amount"]), "aws-ce")
    except Exception as e: n_err = str(e)  # GovCloud: CE lives in the commercial payer account
    return n

def sync_azure(acc, creds):
    login, mgmt = AZ_ENDPOINTS["government" if acc["partition"] == "government" else "commercial"]
    tok = httpx.post(f"{login}/{creds['tenant_id']}/oauth2/v2.0/token", data={"grant_type": "client_credentials", "client_id": creds["client_id"], "client_secret": creds["client_secret"], "scope": mgmt + "/.default"}, timeout=20).json()["access_token"]
    H = {"Authorization": "Bearer " + tok}; sub = acc["account_ref"]; n = 0
    vms = httpx.get(f"{mgmt}/subscriptions/{sub}/providers/Microsoft.Compute/virtualMachines?api-version=2023-09-01&statusOnly=true", headers=H, timeout=30).json().get("value", [])
    for v in vms:
        tags = v.get("tags") or {}; sku = v["properties"]["hardwareProfile"]["vmSize"]
        try: price, src = azure_price(sku, v["location"])
        except Exception: price, src = None, "pricing unavailable"
        state = next((s["code"].split("/")[-1] for s in v["properties"].get("instanceView", {}).get("statuses", []) if s["code"].startswith("PowerState")), "unknown")
        upsert_res(acc, v["id"], "VM", v["name"], v["location"], sku, state, tags.get("Owner"), tags.get("Project"), None, price, src); n += 1
    body = {"type": "ActualCost", "timeframe": "MonthToDate", "dataset": {"granularity": "Daily", "aggregation": {"c": {"name": "Cost", "function": "Sum"}}, "grouping": [{"type": "Dimension", "name": "ServiceName"}]}}
    r = httpx.post(f"{mgmt}/subscriptions/{sub}/providers/Microsoft.CostManagement/query?api-version=2023-03-01", headers=H, json=body, timeout=60).json()
    ex("DELETE FROM cloud_costs WHERE account_id=? AND source='azure-cm'", (acc["id"],))
    for row in r.get("properties", {}).get("rows", []):
        add_cost(acc, str(row[1])[:4] + "-" + str(row[1])[4:6] + "-" + str(row[1])[6:8], row[2], float(row[0]), "azure-cm")
    return n

def sync_gcp(acc, creds):
    """Needs google-cloud-bigquery + a billing export table (creds JSON field 'billing_table' = project.dataset.table)."""
    from google.oauth2 import service_account  # pip install google-cloud-bigquery
    from google.cloud import bigquery
    sa = service_account.Credentials.from_service_account_info(json.loads(creds["service_account_json"]))
    bq = bigquery.Client(credentials=sa, project=sa.project_id)
    import re as _re
    tbl = str(creds.get("billing_table") or "").strip()
    if not _re.fullmatch(r"[A-Za-z0-9_.-]{3,200}", tbl):
        raise ValueError("Invalid BigQuery billing_table identifier")
    bq_sql = " ".join(("SELECT DATE(usage_start_time) d, service.description s, SUM(cost) c FROM", f"`{tbl}`", "WHERE usage_start_time > TIMESTAMP_SUB(CURRENT_TIMESTAMP(), INTERVAL 30 DAY) GROUP BY 1,2"))
    rows = bq.query(bq_sql).result()
    ex("DELETE FROM cloud_costs WHERE account_id=? AND source='gcp-bq'", (acc["id"],))
    for r in rows: add_cost(acc, str(r["d"]), r["s"], float(r["c"]), "gcp-bq")
    return 0

def sync(acc_id, expect_org=None):
    """Sync one account. expect_org (optional) re-checks owner before decrypting credentials (scheduler/jobs).
    ITOPS_CLOUD_STUB=1 writes deterministic fake rows and never calls a provider."""
    acc = q("SELECT * FROM cloud_accounts WHERE id=?", (acc_id,), one=True)
    if not acc: return "FAILED: account not found"
    if expect_org is not None and acc.get("org_id") != expect_org:
        return "FAILED: ownership changed — sync blocked"
    if acc["demo"]: return "DEMO account: nothing to call. Add a real account with read-only creds."
    if os.environ.get("ITOPS_CLOUD_STUB") == "1":
        upsert_res(acc, f"stub/{acc['provider']}/{acc_id}/vm-1", "VM", f"{acc['name']}-vm", "stub-region", "stub.sku", "running",
                   acc.get("owner_group"), acc.get("project"), 3.0, 0.1, "stub", demo=0)
        add_cost(acc, now()[:10], "Compute", 1.23, "stub"); st = "OK 1 resources (stub)"
        ex("UPDATE cloud_accounts SET last_sync=?, status=? WHERE id=?", (now(), st, acc_id)); return st
    if not acc.get("creds_enc"):
        st = "FAILED: no credentials on file"; ex("UPDATE cloud_accounts SET last_sync=?, status=? WHERE id=?", (now(), st, acc_id)); return st
    f = {"aws": sync_aws, "azure": sync_azure, "gcp": sync_gcp}[acc["provider"]]
    try: n = f(acc, dec(acc["creds_enc"])); st = f"OK {n} resources"
    except Exception as e: st = f"FAILED {type(e).__name__}: {str(e)[:150]}"
    ex("UPDATE cloud_accounts SET last_sync=?, status=? WHERE id=?", (now(), st, acc_id)); return st

# ---------- shared ----------
def upsert_res(acc, rid, kind, name, region, sku, state, owner, project, cpu, price, src, attached=1, demo=0, hours=None):
    hours = hours if hours is not None else (730 if state in ("running", "available", "allocated", "in-use") or kind != "VM" else 0)
    est = round((price or 0) * hours, 2)
    ex("""INSERT INTO cloud_resources(account_id,rid,kind,name,region,sku,state,owner,project,hours,cpu_avg,unit_price,price_source,est_monthly,attached,demo)
          VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(account_id,rid) DO UPDATE SET state=excluded.state,cpu_avg=excluded.cpu_avg,unit_price=excluded.unit_price,
          price_source=excluded.price_source,est_monthly=excluded.est_monthly,attached=excluded.attached,hours=excluded.hours,sku=excluded.sku""",
       (acc["id"], rid, kind, name, region, sku, state, owner or acc["owner_group"], project or acc["project"], hours, cpu, price, src, est, attached, demo))
    r = q("SELECT * FROM cloud_resources WHERE account_id=? AND rid=?", (acc["id"], rid), one=True)
    if kind in ("VM", "Database", "Load Balancer") and not r["asset_id"]:  # into CMDB
        aid = ex("INSERT INTO assets(name,type,vendor,model,os_version,serial,site,owner_group,cost,demo) VALUES(?,?,?,?,?,?,?,?,?,?)",
                 (name, "Cloud " + kind, {"aws": "Amazon Web Services", "azure": "Microsoft Azure", "gcp": "Google Cloud"}[acc["provider"]], sku, "", rid,
                  f"{acc['name']} / {region}", owner or acc["owner_group"], 0, demo))
        # org_id column exists only after tenancy migrate; stamp when present (never invent ownership)
        if acc.get("org_id") is not None:
            try: ex("UPDATE assets SET org_id=? WHERE id=? AND org_id IS NULL", (acc["org_id"], aid))
            except Exception: pass
        ex("UPDATE cloud_resources SET asset_id=? WHERE id=?", (aid, r["id"]))

def add_cost(acc, day, service, cost, source, team=None, project=None, demo=0):
    ex("INSERT INTO cloud_costs(account_id,day,service,team,project,cost,source,demo) VALUES(?,?,?,?,?,?,?,?)",
       (acc["id"] if acc else None, day, service, team or (acc or {}).get("owner_group"), project or (acc or {}).get("project"), cost, source, demo))

def recommendations():
    out = []
    for r in q("SELECT r.*, a.name acct FROM cloud_resources r JOIN cloud_accounts a ON a.id=r.account_id"):
        if r["kind"] == "VM" and r["state"] == "running" and r["cpu_avg"] is not None and r["cpu_avg"] < 5:
            out.append(("red", r, f"Idle: avg CPU {r['cpu_avg']:.1f}% (14d). Stop or delete", r["est_monthly"]))
        elif r["kind"] == "VM" and r["state"] == "running" and r["cpu_avg"] is not None and r["cpu_avg"] < 20:
            out.append(("yellow", r, f"Rightsize: avg CPU {r['cpu_avg']:.1f}%. Drop one size", round((r["est_monthly"] or 0) / 2, 2)))
        elif r["kind"] in ("Disk", "Public IP") and not r["attached"]:
            out.append(("red", r, f"Unattached {r['kind'].lower()}: paying for nothing. Snapshot + delete" if r["kind"] == "Disk" else "Idle public IP: release it", r["est_monthly"]))
        elif r["kind"] == "VM" and r["state"] == "stopped":
            out.append(("grey", r, "Stopped VM: disks still billed. Delete if not needed", 0))
    return sorted(out, key=lambda x: -(x[3] or 0))

def fiscal_year(d): d = dt.date.fromisoformat(str(d)[:10]); return d.year + 1 if d.month >= 10 else d.year

def budget_check(fire=True, platform_budget_only=False):
    """Spent/forecast and Cloud budget row use SCOPE_HOOK (tenant sees own cloud costs + own Cloud budget)."""
    fy = fiscal_year(dt.date.today())
    spent = q("SELECT COALESCE(SUM(cost),0) s FROM cloud_costs WHERE day >= ?", (f"{fy-1}-10-01",), one=True)["s"]
    days = max(1, (dt.date.today() - dt.date(fy - 1, 10, 1)).days + 1); forecast = spent / days * 365
    b = q("SELECT amount FROM budgets WHERE fy=? AND category='Cloud'", (fy,), one=True)
    if not b: return {"fy": fy, "budget": None, "spent": spent, "forecast": forecast}
    if fire and b["amount"]:
        if spent > b["amount"]: alerts.fire("BUDGET_OVERRUN", "critical", f"→ Finance: Cloud FY{fy} spend ${spent:,.0f} is OVER budget ${b['amount']:,.0f}")
        elif forecast > b["amount"]: alerts.fire("BUDGET_FORECAST", "warning", f"→ Finance: Cloud FY{fy} on pace for ${forecast:,.0f} vs budget ${b['amount']:,.0f}")
    return {"fy": fy, "budget": b["amount"], "spent": spent, "forecast": forecast}

FOCUS_MAP = {"day": ["ChargePeriodStart", "BillingPeriodStart"], "cost": ["BilledCost", "EffectiveCost"], "service": ["ServiceName"], "account": ["SubAccountName", "SubAccountId", "BillingAccountName"],
             "provider": ["ProviderName", "Provider"], "region": ["RegionId", "Region"], "rid": ["ResourceId"], "rname": ["ResourceName"], "tags": ["Tags"]}
def import_focus(text, org_id=None):
    """FOCUS 1.0/1.1 CSV. New accounts inherit org_id. Existing accounts must already be in caller's SCOPE_HOOK view."""
    rd = csv.DictReader(io.StringIO(text)); n = 0; total = 0.0
    g = lambda r, k: next((r[c] for c in FOCUS_MAP[k] if r.get(c)), "")
    for r in rd:
        prov = g(r, "provider").lower(); prov = "aws" if "amazon" in prov or "aws" in prov else "azure" if "microsoft" in prov or "azure" in prov else "gcp" if "google" in prov else "other"
        name = g(r, "account") or "FOCUS import"
        acc = q("SELECT * FROM cloud_accounts WHERE name=? AND provider=?", (name, prov), one=True)
        if not acc:
            ex("INSERT INTO cloud_accounts(provider,partition,name,account_ref,status,org_id) VALUES(?,?,?,?,?,?)",
               (prov, "", name, name, "FOCUS CSV import (offline)", org_id))
            acc = q("SELECT * FROM cloud_accounts WHERE name=? AND provider=?", (name, prov), one=True)
        elif org_id is not None and acc.get("org_id") != org_id:
            continue  # never write costs into another tenant's account
        try: tags = json.loads(g(r, "tags") or "{}")
        except ValueError: tags = {}
        cost = float(g(r, "cost") or 0); total += cost
        add_cost(acc, g(r, "day")[:10], g(r, "service"), cost, "focus-csv", tags.get("Owner") or tags.get("team"), tags.get("Project") or tags.get("project")); n += 1
    return n, total
