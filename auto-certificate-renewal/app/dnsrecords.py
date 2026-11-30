"""Optional helper: keep A records for device names in Route 53 (e.g. pa440.lab.example.org -> 10.1.0.3)."""
import boto3


def upsert_a(zone_id: str, records: dict[str, str], ttl: int = 300, creds: dict | None = None) -> str:
    kw = {}
    if creds and creds.get("aws_access_key_id"):
        kw = {"aws_access_key_id": creds["aws_access_key_id"], "aws_secret_access_key": creds["aws_secret_access_key"]}
    r53 = boto3.client("route53", **kw)
    changes = [{"Action": "UPSERT", "ResourceRecordSet": {"Name": n.rstrip(".") + ".", "Type": "A", "TTL": ttl,
                                                          "ResourceRecords": [{"Value": ip}]}} for n, ip in records.items()]
    r = r53.change_resource_record_sets(HostedZoneId=zone_id, ChangeBatch={"Comment": "ACR device names", "Changes": changes})
    return r["ChangeInfo"]["Id"]
