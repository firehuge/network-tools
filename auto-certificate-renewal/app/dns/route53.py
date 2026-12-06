"""AWS Route 53 DNS-01 provider (boto3).

Credentials, in order: the DNS account / issuer secret {aws_access_key_id, aws_secret_access_key} if set
(optionally exchanged for settings.role_arn via STS AssumeRole), otherwise the normal AWS chain (AWS_ACCESS_KEY_ID/AWS_SECRET_ACCESS_KEY env, AWS_PROFILE, or an instance/task role).
The IAM policy needs only route53:ChangeResourceRecordSets and ListResourceRecordSets on the one hosted
zone, and route53:GetChange (see docs/SETUP-LETSENCRYPT.md). No ListHostedZones: the zone id is configured.
"""
import time
from collections import defaultdict


class Route53:
    def __init__(self, settings, secret, cfg):
        import boto3
        self.zone_id = (settings.get("zone_id") or cfg.route53_zone_id or "").replace("/hostedzone/", "")
        if not self.zone_id:
            raise ValueError("Route 53 hosted zone id is not set (ACR_ROUTE53_ZONE_ID or issuer setting zone_id)")
        kw = {}
        if secret.get("aws_access_key_id"):
            kw = {"aws_access_key_id": secret["aws_access_key_id"], "aws_secret_access_key": secret["aws_secret_access_key"]}
        if settings.get("region"):
            kw["region_name"] = settings["region"]
        if settings.get("role_arn"):  # optional: assume a zone-limited role (keys or the server's own role sign the STS call)
            sts = boto3.client("sts", **kw)
            c = sts.assume_role(RoleArn=settings["role_arn"], RoleSessionName="acr-dns01", DurationSeconds=900)["Credentials"]
            kw = {"aws_access_key_id": c["AccessKeyId"], "aws_secret_access_key": c["SecretAccessKey"], "aws_session_token": c["SessionToken"],
                  **({"region_name": settings["region"]} if settings.get("region") else {})}
        self.r53 = boto3.client("route53", **kw)
        self.ttl = int(settings.get("ttl", 60))

    def _change(self, action, records: dict[str, list[str]]):
        changes = [{"Action": action, "ResourceRecordSet": {
            "Name": name, "Type": "TXT", "TTL": self.ttl,
            "ResourceRecords": [{"Value": f'"{v}"'} for v in sorted(set(vals))]}} for name, vals in records.items()]
        r = self.r53.change_resource_record_sets(HostedZoneId=self.zone_id, ChangeBatch={
            "Comment": "ACR ACME DNS-01", "Changes": changes})
        return r["ChangeInfo"]["Id"]

    def set_txt(self, records: list[tuple[str, str]], log=print):
        grouped = defaultdict(list)
        for name, val in records:
            grouped[name.rstrip(".") + "."].append(val)
        cid = self._change("UPSERT", grouped)
        log(f"route53: UPSERT {len(grouped)} TXT record set(s), change {cid}")
        self.r53.get_waiter("resource_record_sets_changed").wait(Id=cid, WaiterConfig={"Delay": 5, "MaxAttempts": 60})
        log("route53: change is INSYNC")
        self._pending = grouped

    def clear_txt(self, records: list[tuple[str, str]], log=print):
        grouped = defaultdict(list)
        for name, val in records:
            grouped[name.rstrip(".") + "."].append(val)
        try:
            self._change("DELETE", grouped)
            log("route53: removed challenge TXT records")
        except Exception as e:  # record already gone or changed; never fail an issuance on cleanup
            log(f"route53: cleanup warning: {type(e).__name__}: {e}")

    # ---- readiness / "Fix it" (only ListResourceRecordSets + ChangeResourceRecordSets on the one zone) ----
    def zone_name(self) -> str:
        r = self.r53.list_resource_record_sets(HostedZoneId=self.zone_id, MaxItems="1")
        return r["ResourceRecordSets"][0]["Name"].rstrip(".") if r["ResourceRecordSets"] else ""

    def get_records(self, name: str, rtype: str) -> list[str]:
        fq = name.rstrip(".") + "."
        norm = lambda n: n.lower().rstrip(".").replace("\\052", "*")
        r = self.r53.list_resource_record_sets(HostedZoneId=self.zone_id, StartRecordName=fq, StartRecordType=rtype, MaxItems="1")
        for rs in r["ResourceRecordSets"]:
            if norm(rs["Name"]) == norm(fq) and rs["Type"] == rtype:
                return [x["Value"] for x in rs.get("ResourceRecords", [])]
        return []

    def nameservers(self) -> list[str]:
        z = self.zone_name()
        return [v.rstrip(".").lower() for v in self.get_records(z, "NS")] if z else []

    def add_values(self, name: str, rtype: str, values: list[str], ttl: int = 300, log=print):
        """Add values to a record set, keeping every value already there (never removes anything)."""
        have = self.get_records(name, rtype)
        merged = list(dict.fromkeys(have + [v for v in values if v not in have]))
        if merged == have:
            log(f"route53: {name} {rtype} already has the value(s)")
            return None
        r = self.r53.change_resource_record_sets(HostedZoneId=self.zone_id, ChangeBatch={"Comment": "ACR readiness fix", "Changes": [
            {"Action": "UPSERT", "ResourceRecordSet": {"Name": name.rstrip(".") + ".", "Type": rtype, "TTL": ttl,
                                                       "ResourceRecords": [{"Value": v} for v in merged]}}]})
        log(f"route53: added {len(merged) - len(have)} {rtype} value(s) at {name}")
        return r["ChangeInfo"]["Id"]

    def delete_values(self, name: str, rtype: str, values: list[str]):
        """Test cleanup only: remove a record set ACR created itself (exact values and TTL)."""
        fq = name.rstrip(".") + "."
        r = self.r53.list_resource_record_sets(HostedZoneId=self.zone_id, StartRecordName=fq, StartRecordType=rtype, MaxItems="1")
        ttl = next((rs["TTL"] for rs in r["ResourceRecordSets"] if rs["Name"].lower() == fq.lower() and rs["Type"] == rtype), 300)
        self.r53.change_resource_record_sets(HostedZoneId=self.zone_id, ChangeBatch={"Comment": "ACR test cleanup", "Changes": [
            {"Action": "DELETE", "ResourceRecordSet": {"Name": fq, "Type": rtype, "TTL": ttl,
                                                       "ResourceRecords": [{"Value": v} for v in values]}}]})

    def check(self) -> dict:
        r = self.r53.list_resource_record_sets(HostedZoneId=self.zone_id, MaxItems="1")
        return {"ok": True, "zone_id": self.zone_id, "first_record": r["ResourceRecordSets"][0]["Name"] if r["ResourceRecordSets"] else None}


def wait_public(records, resolvers: list[str], timeout=180, log=print):
    """Optional: poll public resolvers until every TXT value is visible (dnspython, if installed)."""
    if not resolvers:
        return
    try:
        import dns.resolver
    except ImportError:
        log("dns check skipped: dnspython not installed")
        return
    res = dns.resolver.Resolver(configure=False)
    res.nameservers = resolvers
    deadline = time.time() + timeout
    todo = {(n.rstrip("."), v) for n, v in records}
    while todo and time.time() < deadline:
        for n, v in list(todo):
            try:
                vals = {b"".join(r.strings).decode() for r in res.resolve(n, "TXT")}
                if v in vals:
                    todo.discard((n, v))
            except Exception:
                pass
        if todo:
            time.sleep(5)
    log("dns check: all TXT values visible" if not todo else f"dns check: {len(todo)} value(s) not visible yet, continuing")
