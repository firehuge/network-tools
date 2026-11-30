"""AWS Route 53 DNS-01 provider (boto3).

Credentials, in order: issuer secret {aws_access_key_id, aws_secret_access_key} if set, otherwise the
normal AWS chain (AWS_ACCESS_KEY_ID/AWS_SECRET_ACCESS_KEY env, AWS_PROFILE, or an instance/task role).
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
