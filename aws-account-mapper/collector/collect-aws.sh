#!/usr/bin/env bash
# AWS Account Mapper - Read-Only Collector (Bash)
# Pull-only: calls ONLY allowlisted describe-*, list-*, get-*, and
# ec2:search-transit-gateway-routes operations. Zero writes or mutations.
# Supports AWS GovCloud (US) (aws-us-gov, default us-gov-west-1) and Commercial (aws).

set -euo pipefail

TOOL_VERSION="0.3.4-beta"
PARTITION="aws-us-gov"
PROFILE=""
REGIONS_ARG=""
ALL_REGIONS=0
OUTPUT_DIR="./aws-mapper-output"
INCLUDE_SG=1
INCLUDE_INSTANCES=1
INCLUDE_RESOLVER=1
MAKE_ZIP=0
ENDPOINT_URL=""
MAX_RETRIES=3

# Central strict allowlist: "service:operation"
# Only read-only operations are permitted. Any other call is refused before invoking AWS CLI.
readonly -a ALLOWED_OPERATIONS=(
  "sts:get-caller-identity"
  "iam:list-account-aliases"
  "organizations:describe-organization"
  "organizations:list-accounts"
  "organizations:describe-account"
  "ec2:describe-regions"
  "ec2:describe-vpcs"
  "ec2:describe-subnets"
  "ec2:describe-route-tables"
  "ec2:describe-internet-gateways"
  "ec2:describe-egress-only-internet-gateways"
  "ec2:describe-nat-gateways"
  "ec2:describe-vpc-peering-connections"
  "ec2:describe-vpc-endpoints"
  "ec2:describe-vpc-endpoint-services"
  "ec2:describe-vpc-endpoint-service-configurations"
  "ec2:describe-vpc-endpoint-connections"
  "ec2:describe-transit-gateways"
  "ec2:describe-transit-gateway-attachments"
  "ec2:describe-transit-gateway-vpc-attachments"
  "ec2:describe-transit-gateway-peering-attachments"
  "ec2:describe-transit-gateway-route-tables"
  "ec2:search-transit-gateway-routes"
  "ec2:describe-vpn-gateways"
  "ec2:describe-customer-gateways"
  "ec2:describe-vpn-connections"
  "ec2:describe-network-interfaces"
  "ec2:describe-security-groups"
  "ec2:describe-network-acls"
  "ec2:describe-instances"
  "ec2:describe-prefix-lists"
  "ec2:describe-managed-prefix-lists"
  "ec2:describe-images"
  "ec2:describe-addresses"
  "ec2:get-transit-gateway-route-table-associations"
  "ec2:get-transit-gateway-route-table-propagations"
  "elbv2:describe-load-balancers"
  "elbv2:describe-target-groups"
  "elbv2:describe-target-health"
  "elbv2:describe-listeners"
  "elbv2:describe-load-balancer-attributes"
  "elb:describe-load-balancers"
  "directconnect:describe-connections"
  "directconnect:describe-virtual-interfaces"
  "directconnect:describe-direct-connect-gateways"
  "directconnect:describe-direct-connect-gateway-associations"
  "directconnect:describe-direct-connect-gateway-attachments"
  "network-firewall:list-firewalls"
  "network-firewall:describe-firewall"
  "ram:get-resource-shares"
  "ram:get-resource-share-associations"
  "route53resolver:list-resolver-endpoints"
  "route53resolver:list-resolver-rules"
  "route53resolver:list-resolver-rule-associations"
)

usage() {
  cat <<'EOF'
AWS Account Mapper - Read-Only Collector (v0.3.4-beta)

Usage:
  ./collect-aws.sh [options]

Options:
  --partition <aws-us-gov|aws>   AWS partition (default: aws-us-gov)
  --profile <name>               AWS CLI profile name (uses default/SSO/CloudShell if omitted)
  --regions <r1,r2,...>          Comma-separated region list (default: us-gov-west-1,us-gov-east-1 for GovCloud;
                                 all enabled regions for Commercial). Fewer regions collect faster
  --all-regions                  Collect from all enabled regions in the account
  --output <dir>                 Output directory (default: ./aws-mapper-output)
  --no-security-groups           Skip EC2 security groups (collected by default)
  --no-instances                 Skip EC2 instance summaries and AMI lookups (collected by default;
                                 needed to detect firewalls running on EC2)
  --no-resolver                  Skip Route 53 Resolver endpoints and rules (collected by default)
  --zip                          Also create a .zip archive of the bundle
  --endpoint-url <url>           Optional custom endpoint URL (for local mock testing only)
  -h, --help                     Show this help

Notes:
  - Strictly read-only: only allowlisted describe/list/get/search-transit-gateway-routes calls run.
  - VPN tunnel pre-shared keys (CustomerGatewayConfiguration) are stripped before writing output.
  - Never writes AWS credentials, tokens, or environment variables to disk.
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --partition) PARTITION="$2"; shift 2 ;;
    --profile) PROFILE="$2"; shift 2 ;;
    --regions) REGIONS_ARG="$2"; shift 2 ;;
    --all-regions) ALL_REGIONS=1; shift ;;
    --output) OUTPUT_DIR="$2"; shift 2 ;;
    --include-security-groups) INCLUDE_SG=1; shift ;;
    --include-instances) INCLUDE_INSTANCES=1; shift ;;
    --no-security-groups) INCLUDE_SG=0; shift ;;
    --no-instances) INCLUDE_INSTANCES=0; shift ;;
    --include-resolver) INCLUDE_RESOLVER=1; shift ;;
    --no-resolver) INCLUDE_RESOLVER=0; shift ;;
    --zip) MAKE_ZIP=1; shift ;;
    --endpoint-url) ENDPOINT_URL="$2"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown option: $1" >&2; usage >&2; exit 2 ;;
  esac
done

for bin in aws jq; do
  if ! command -v "$bin" >/dev/null 2>&1; then
    echo "ERROR: Required tool '$bin' not found in PATH." >&2
    exit 1
  fi
done

is_allowed_operation() {
  local key="$1:$2"
  local item
  for item in "${ALLOWED_OPERATIONS[@]}"; do
    if [[ "$item" == "$key" ]]; then
      return 0
    fi
  done
  return 1
}

classify_error() {
  local err="$1"
  if echo "$err" | grep -qiE "ExpiredToken|ExpiredTokenException"; then
    echo "expired_token"
  elif echo "$err" | grep -qiE "AccessDenied|UnauthorizedOperation|AuthFailure|AccessDeniedException|Forbidden"; then
    echo "access_denied"
  elif echo "$err" | grep -qiE "Could not connect to the endpoint|UnknownEndpoint|EndpointConnectionError|InvalidAction|NotImplemented|not available in|not supported in|OptInRequired|SubscriptionRequiredException|AWSOrganizationsNotInUseException"; then
    echo "not_available_in_partition"
  elif echo "$err" | grep -qiE "Throttling|RequestLimitExceeded|TooManyRequestsException|SlowDown"; then
    echo "throttled"
  else
    echo "error"
  fi
}

# Single guarded wrapper for ALL AWS CLI invocations.
# Refuses any service:operation not in ALLOWED_OPERATIONS.
LAST_RESULT=""
LAST_STATUS=""
LAST_ERROR=""

aws_ro() {
  local service="$1"
  local operation="$2"
  local region="$3"
  shift 3

  if ! is_allowed_operation "$service" "$operation"; then
    echo "FATAL: Refused non-allowlisted operation '$service $operation' (read-only enforcement)." >&2
    exit 99
  fi

  local -a cmd=(aws "$service" "$operation" --output json)
  if [[ -n "$PROFILE" ]]; then
    cmd+=(--profile "$PROFILE")
  fi
  if [[ -n "$region" ]]; then
    cmd+=(--region "$region")
  fi
  if [[ -n "$ENDPOINT_URL" ]]; then
    cmd+=(--endpoint-url "$ENDPOINT_URL")
  fi
  if [[ $# -gt 0 ]]; then
    cmd+=("$@")
  fi

  local attempt=1
  local out_file err_file rc err_text status_kind
  out_file="$(mktemp)"
  err_file="$(mktemp)"

  while [[ $attempt -le $MAX_RETRIES ]]; do
    set +e
    AWS_PAGER="" "${cmd[@]}" >"$out_file" 2>"$err_file"
    rc=$?
    set -e

    if [[ $rc -eq 0 ]]; then
      LAST_RESULT="$(cat "$out_file")"
      LAST_STATUS="ok"
      LAST_ERROR=""
      rm -f "$out_file" "$err_file"
      return 0
    fi

    err_text="$(tr '\r\n' ' ' < "$err_file" | sed 's/  */ /g' | cut -c1-300)"
    status_kind="$(classify_error "$err_text")"

    if [[ "$status_kind" == "throttled" && $attempt -lt $MAX_RETRIES ]]; then
      sleep $((attempt * 2))
      attempt=$((attempt + 1))
      continue
    fi

    LAST_RESULT=""
    LAST_STATUS="$status_kind"
    LAST_ERROR="$err_text"
    rm -f "$out_file" "$err_file"
    return 1
  done
}

# Strip sensitive VPN tunnel XML/PSK fields before persisting
sanitize_vpn_connections() {
  jq 'if .VpnConnections then .VpnConnections |= map(
    del(.CustomerGatewayConfiguration)
    | if .Options and .Options.TunnelOptions then
        .Options.TunnelOptions |= map(del(.PreSharedKey))
      else . end
  ) else . end'
}

# Summarize network interfaces and instances to keep bundles compact
summarize_enis() {
  jq '{NetworkInterfaces: ((.NetworkInterfaces // []) | map({
    NetworkInterfaceId, SubnetId, VpcId, AvailabilityZone, Description,
    InterfaceType, OwnerId, PrivateIpAddress, Status, RequesterId,
    Attachment: (if .Attachment then {InstanceId: .Attachment.InstanceId, AttachmentId: .Attachment.AttachmentId, Status: .Attachment.Status} else null end),
    Groups: ((.Groups // []) | map({GroupId, GroupName}))
  }))}'
}

summarize_instances() {
  jq '{Instances: ((.Reservations // []) | map(.Instances // []) | add // [] | map({
    InstanceId, ImageId, InstanceType, VpcId, SubnetId, SourceDestCheck,
    ProductCodes: (.ProductCodes // []),
    State: (.State.Name // "unknown"),
    PrivateIpAddress, PublicIpAddress,
    Placement: {AvailabilityZone: (.Placement.AvailabilityZone // null)},
    NetworkInterfaces: ((.NetworkInterfaces // []) | map({NetworkInterfaceId, SubnetId, SourceDestCheck, PrivateIpAddress, PrivateIpAddresses: ((.PrivateIpAddresses // []) | map({PrivateIpAddress, Primary}))})),
    Tags: (.Tags // [])
  }))}'
}

DEFAULT_REGION="us-gov-west-1"
if [[ "$PARTITION" == "aws" ]]; then
  DEFAULT_REGION="us-east-1"
fi

echo "[*] Verifying caller identity (read-only)..."
if ! aws_ro sts get-caller-identity "$DEFAULT_REGION"; then
  echo "ERROR: sts get-caller-identity failed ($LAST_STATUS): $LAST_ERROR" >&2
  exit 1
fi

ACCOUNT_ID="$(echo "$LAST_RESULT" | jq -r '.Account // "unknown"')"
CALLER_ARN="$(echo "$LAST_RESULT" | jq -r '.Arn // ""')"
if [[ "$CALLER_ARN" == arn:aws-us-gov:* ]]; then
  PARTITION="aws-us-gov"
elif [[ "$CALLER_ARN" == arn:aws:* ]]; then
  PARTITION="aws"
fi
echo "[*] Account: $ACCOUNT_ID (partition: $PARTITION)"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT
MANIFEST_FILE="$TMP_DIR/manifest.jsonl"
DATA_DIR="$TMP_DIR/data"
mkdir -p "$DATA_DIR"
touch "$MANIFEST_FILE"

record_call() {
  local scope="$1" service="$2" op="$3" status="$4" err="$5"
  jq -nc --arg scope "$scope" --arg service "$service" --arg op "$op" --arg status "$status" --arg error "$err" \
    '{scope:$scope, service:$service, operation:$op, status:$status, error:$error}' >> "$MANIFEST_FILE"
}

save_data() {
  local rel_path="$1" content="$2"
  mkdir -p "$(dirname "$DATA_DIR/$rel_path")"
  printf '%s\n' "$content" > "$DATA_DIR/$rel_path"
}

# Account alias (global)
ACCOUNT_ALIAS=""
if aws_ro iam list-account-aliases "$DEFAULT_REGION"; then
  ACCOUNT_ALIAS="$(echo "$LAST_RESULT" | jq -r '.AccountAliases[0] // ""')"
  save_data "global/iam/list-account-aliases.json" "$LAST_RESULT"
  record_call "global" "iam" "list-account-aliases" "ok" ""
else
  record_call "global" "iam" "list-account-aliases" "$LAST_STATUS" "$LAST_ERROR"
fi

# Organizations (optional, global)
if aws_ro organizations describe-organization "$DEFAULT_REGION"; then
  save_data "global/organizations/describe-organization.json" "$LAST_RESULT"
  record_call "global" "organizations" "describe-organization" "ok" ""
else
  record_call "global" "organizations" "describe-organization" "$LAST_STATUS" "$LAST_ERROR"
fi

if aws_ro organizations list-accounts "$DEFAULT_REGION"; then
  save_data "global/organizations/list-accounts.json" "$LAST_RESULT"
  record_call "global" "organizations" "list-accounts" "ok" ""
else
  record_call "global" "organizations" "list-accounts" "$LAST_STATUS" "$LAST_ERROR"
fi

# Organization account name of this account (optional; needs organizations:DescribeAccount)
if aws_ro organizations describe-account "$DEFAULT_REGION" --account-id "$ACCOUNT_ID"; then
  save_data "global/organizations/describe-account.json" "$(printf '%s' "$LAST_RESULT" | jq '{Account: ((.Account // {}) | {Id, Name, Status})}')"
  record_call "global" "organizations" "describe-account" "ok" ""
else
  record_call "global" "organizations" "describe-account" "$LAST_STATUS" "$LAST_ERROR"
fi

# Determine regions to collect
declare -a REGIONS=()
if [[ -n "$REGIONS_ARG" ]]; then
  IFS=',' read -r -a REGIONS <<< "$REGIONS_ARG"
elif [[ $ALL_REGIONS -eq 1 || "$PARTITION" == "aws" ]]; then
  if aws_ro ec2 describe-regions "$DEFAULT_REGION"; then
    mapfile -t REGIONS < <(echo "$LAST_RESULT" | jq -r '.Regions[] | select((.OptInStatus // "opt-in-not-required") != "not-opted-in") | .RegionName')
    record_call "global" "ec2" "describe-regions" "ok" ""
  else
    record_call "global" "ec2" "describe-regions" "$LAST_STATUS" "$LAST_ERROR"
    if [[ "$PARTITION" == "aws" ]]; then
      REGIONS=(us-east-1 us-east-2 us-west-2 us-west-1 eu-west-1 ap-southeast-1)
    else
      REGIONS=(us-gov-west-1 us-gov-east-1)
    fi
  fi
else
  REGIONS=(us-gov-west-1 us-gov-east-1)
fi

echo "[*] Regions to collect: ${REGIONS[*]}"

collect_op() {
  local region="$1" service="$2" op="$3" filter="${4:-}"
  shift 4 2>/dev/null || shift 3
  if aws_ro "$service" "$op" "$region" "$@"; then
    local payload="$LAST_RESULT"
    if [[ "$filter" == "vpn" ]]; then
      payload="$(printf '%s' "$payload" | sanitize_vpn_connections)"
    elif [[ "$filter" == "eni" ]]; then
      payload="$(printf '%s' "$payload" | summarize_enis)"
    elif [[ "$filter" == "instances" ]]; then
      payload="$(printf '%s' "$payload" | summarize_instances)"
    fi
    save_data "regions/$region/$service/$op.json" "$payload"
    record_call "$region" "$service" "$op" "ok" ""
    return 0
  else
    record_call "$region" "$service" "$op" "$LAST_STATUS" "$LAST_ERROR"
    return 1
  fi
}

for region in "${REGIONS[@]}"; do
  region="$(echo "$region" | xargs)"
  [[ -z "$region" ]] && continue
  echo "[*] Collecting region: $region"

  collect_op "$region" ec2 describe-vpcs "" || true
  collect_op "$region" ec2 describe-subnets "" || true
  collect_op "$region" ec2 describe-route-tables "" || true
  collect_op "$region" ec2 describe-internet-gateways "" || true
  collect_op "$region" ec2 describe-egress-only-internet-gateways "" || true
  collect_op "$region" ec2 describe-nat-gateways "" || true
  collect_op "$region" ec2 describe-vpc-peering-connections "" || true
  collect_op "$region" ec2 describe-vpc-endpoints "" || true
  collect_op "$region" ec2 describe-vpc-endpoint-services "" || true
  collect_op "$region" ec2 describe-vpc-endpoint-service-configurations "" || true
  collect_op "$region" ec2 describe-vpc-endpoint-connections "" || true
  collect_op "$region" ec2 describe-transit-gateways "" || true
  collect_op "$region" ec2 describe-transit-gateway-attachments "" || true
  collect_op "$region" ec2 describe-transit-gateway-vpc-attachments "" || true
  collect_op "$region" ec2 describe-transit-gateway-peering-attachments "" || true
  if collect_op "$region" ec2 describe-transit-gateway-route-tables ""; then
    TGW_RT_FILE="$DATA_DIR/regions/$region/ec2/describe-transit-gateway-route-tables.json"
    TGW_ROUTES_OUT="$TMP_DIR/tgw-routes-$region.json"
    echo '{}' > "$TGW_ROUTES_OUT"
    while IFS= read -r rt_id; do
      [[ -z "$rt_id" ]] && continue
      if aws_ro ec2 search-transit-gateway-routes "$region" \
          --transit-gateway-route-table-id "$rt_id" \
          --filters "Name=state,Values=active,blackhole"; then
        jq --arg id "$rt_id" --argjson val "$LAST_RESULT" '.[$id] = $val' "$TGW_ROUTES_OUT" > "$TGW_ROUTES_OUT.tmp"
        mv "$TGW_ROUTES_OUT.tmp" "$TGW_ROUTES_OUT"
        record_call "$region" "ec2" "search-transit-gateway-routes:$rt_id" "ok" ""
      else
        record_call "$region" "ec2" "search-transit-gateway-routes:$rt_id" "$LAST_STATUS" "$LAST_ERROR"
      fi
    done < <(jq -r '(.TransitGatewayRouteTables // [])[].TransitGatewayRouteTableId' "$TGW_RT_FILE")
    save_data "regions/$region/ec2/search-transit-gateway-routes.json" "$(cat "$TGW_ROUTES_OUT")"
  fi

  collect_op "$region" ec2 describe-vpn-gateways "" || true
  collect_op "$region" ec2 describe-customer-gateways "" || true
  collect_op "$region" ec2 describe-vpn-connections "vpn" || true
  collect_op "$region" ec2 describe-network-interfaces "eni" || true
  collect_op "$region" ec2 describe-managed-prefix-lists "" || true
  collect_op "$region" ec2 describe-addresses "" || true
  collect_op "$region" ec2 describe-network-acls "" || true

  if [[ $INCLUDE_SG -eq 1 ]]; then
    collect_op "$region" ec2 describe-security-groups "" || true
  fi
  if [[ $INCLUDE_INSTANCES -eq 1 ]]; then
    if collect_op "$region" ec2 describe-instances "instances"; then
      INST_FILE="$DATA_DIR/regions/$region/ec2/describe-instances.json"
      mapfile -t AMI_IDS < <(jq -r '(.Instances // [])[].ImageId // empty' "$INST_FILE" | sort -u)
      if [[ ${#AMI_IDS[@]} -gt 0 ]]; then
        if aws_ro ec2 describe-images "$region" --image-ids "${AMI_IDS[@]}"; then
          save_data "regions/$region/ec2/describe-images.json" "$(printf '%s' "$LAST_RESULT" | jq '{Images: ((.Images // []) | map({ImageId, Name, Description, ProductCodes: (.ProductCodes // []), ImageOwnerAlias}))}')"
          record_call "$region" "ec2" "describe-images" "ok" ""
        else
          record_call "$region" "ec2" "describe-images" "$LAST_STATUS" "$LAST_ERROR"
        fi
      fi
    fi
  fi

  collect_op "$region" elbv2 describe-load-balancers "" || true
  if collect_op "$region" elbv2 describe-target-groups ""; then
    TG_FILE="$DATA_DIR/regions/$region/elbv2/describe-target-groups.json"
    TG_HEALTH="$TMP_DIR/tg-health-$region.json"
    echo '{}' > "$TG_HEALTH"
    while IFS= read -r tg_arn; do
      [[ -z "$tg_arn" ]] && continue
      if aws_ro elbv2 describe-target-health "$region" --target-group-arn "$tg_arn"; then
        jq --arg arn "$tg_arn" --argjson val "$LAST_RESULT" '.[$arn] = $val' "$TG_HEALTH" > "$TG_HEALTH.tmp"
        mv "$TG_HEALTH.tmp" "$TG_HEALTH"
        record_call "$region" "elbv2" "describe-target-health" "ok" ""
      else
        record_call "$region" "elbv2" "describe-target-health" "$LAST_STATUS" "$LAST_ERROR"
      fi
    done < <(jq -r '(.TargetGroups // [])[] | select(.Protocol=="GENEVE" or .Protocol=="TCP" or .Protocol=="UDP" or .Protocol=="TCP_UDP" or .Protocol=="TLS") | .TargetGroupArn' "$TG_FILE")
    save_data "regions/$region/elbv2/describe-target-health.json" "$(cat "$TG_HEALTH")"
  fi

  # Load balancer listeners and attributes (per load balancer), plus Classic Load Balancers.
  LB_FILE="$DATA_DIR/regions/$region/elbv2/describe-load-balancers.json"
  if [[ -f "$LB_FILE" ]]; then
    LB_LISTENERS="$TMP_DIR/lb-listeners-$region.json"
    LB_ATTRS="$TMP_DIR/lb-attrs-$region.json"
    echo '{}' > "$LB_LISTENERS"
    echo '{}' > "$LB_ATTRS"
    while IFS= read -r lb_arn; do
      [[ -z "$lb_arn" ]] && continue
      if aws_ro elbv2 describe-listeners "$region" --load-balancer-arn "$lb_arn"; then
        jq --arg arn "$lb_arn" --argjson val "$LAST_RESULT" '.[$arn] = $val' "$LB_LISTENERS" > "$LB_LISTENERS.tmp"
        mv "$LB_LISTENERS.tmp" "$LB_LISTENERS"
        record_call "$region" "elbv2" "describe-listeners" "ok" ""
      else
        record_call "$region" "elbv2" "describe-listeners" "$LAST_STATUS" "$LAST_ERROR"
      fi
      if aws_ro elbv2 describe-load-balancer-attributes "$region" --load-balancer-arn "$lb_arn"; then
        jq --arg arn "$lb_arn" --argjson val "$LAST_RESULT" '.[$arn] = $val' "$LB_ATTRS" > "$LB_ATTRS.tmp"
        mv "$LB_ATTRS.tmp" "$LB_ATTRS"
        record_call "$region" "elbv2" "describe-load-balancer-attributes" "ok" ""
      else
        record_call "$region" "elbv2" "describe-load-balancer-attributes" "$LAST_STATUS" "$LAST_ERROR"
      fi
    done < <(jq -r '(.LoadBalancers // [])[].LoadBalancerArn // empty' "$LB_FILE")
    save_data "regions/$region/elbv2/describe-listeners.json" "$(cat "$LB_LISTENERS")"
    save_data "regions/$region/elbv2/describe-load-balancer-attributes.json" "$(cat "$LB_ATTRS")"
  fi
  collect_op "$region" elb describe-load-balancers "" || true

  collect_op "$region" directconnect describe-connections "" || true
  collect_op "$region" directconnect describe-virtual-interfaces "" || true
  collect_op "$region" directconnect describe-direct-connect-gateways "" || true
  collect_op "$region" directconnect describe-direct-connect-gateway-associations "" || true
  collect_op "$region" directconnect describe-direct-connect-gateway-attachments "" || true

  if collect_op "$region" network-firewall list-firewalls ""; then
    NFW_LIST="$DATA_DIR/regions/$region/network-firewall/list-firewalls.json"
    NFW_DETAIL="$TMP_DIR/nfw-$region.json"
    echo '{"Firewalls":[]}' > "$NFW_DETAIL"
    while IFS= read -r fw_arn; do
      [[ -z "$fw_arn" ]] && continue
      if aws_ro network-firewall describe-firewall "$region" --firewall-arn "$fw_arn"; then
        jq --argjson val "$LAST_RESULT" '.Firewalls += [$val]' "$NFW_DETAIL" > "$NFW_DETAIL.tmp"
        mv "$NFW_DETAIL.tmp" "$NFW_DETAIL"
        record_call "$region" "network-firewall" "describe-firewall" "ok" ""
      else
        record_call "$region" "network-firewall" "describe-firewall" "$LAST_STATUS" "$LAST_ERROR"
      fi
    done < <(jq -r '(.Firewalls // [])[].FirewallArn' "$NFW_LIST")
    save_data "regions/$region/network-firewall/describe-firewall.json" "$(cat "$NFW_DETAIL")"
  fi

  RAM_SHARES="$TMP_DIR/ram-shares-$region.json"
  echo '{"resourceShares":[]}' > "$RAM_SHARES"
  for owner_kind in SELF OTHER-ACCOUNTS; do
    if aws_ro ram get-resource-shares "$region" --resource-owner "$owner_kind"; then
      jq --argjson val "$LAST_RESULT" '.resourceShares += ($val.resourceShares // [])' "$RAM_SHARES" > "$RAM_SHARES.tmp"
      mv "$RAM_SHARES.tmp" "$RAM_SHARES"
      record_call "$region" "ram" "get-resource-shares:$owner_kind" "ok" ""
    else
      record_call "$region" "ram" "get-resource-shares:$owner_kind" "$LAST_STATUS" "$LAST_ERROR"
    fi
  done
  save_data "regions/$region/ram/get-resource-shares.json" "$(cat "$RAM_SHARES")"

  RAM_ASSOC="$TMP_DIR/ram-assoc-$region.json"
  echo '{"resourceShareAssociations":[]}' > "$RAM_ASSOC"
  for assoc_kind in PRINCIPAL RESOURCE; do
    if aws_ro ram get-resource-share-associations "$region" --association-type "$assoc_kind"; then
      jq --argjson val "$LAST_RESULT" '.resourceShareAssociations += ($val.resourceShareAssociations // [])' "$RAM_ASSOC" > "$RAM_ASSOC.tmp"
      mv "$RAM_ASSOC.tmp" "$RAM_ASSOC"
      record_call "$region" "ram" "get-resource-share-associations:$assoc_kind" "ok" ""
    else
      record_call "$region" "ram" "get-resource-share-associations:$assoc_kind" "$LAST_STATUS" "$LAST_ERROR"
    fi
  done
  save_data "regions/$region/ram/get-resource-share-associations.json" "$(cat "$RAM_ASSOC")"

  if [[ $INCLUDE_RESOLVER -eq 1 ]]; then
    collect_op "$region" route53resolver list-resolver-endpoints "" || true
    collect_op "$region" route53resolver list-resolver-rules "" || true
    collect_op "$region" route53resolver list-resolver-rule-associations "" || true
  fi
done

mkdir -p "$OUTPUT_DIR"
STAMP="$(date -u +"%Y%m%dT%H%M%SZ")"
COLLECTED_AT="$(date -u +"%Y-%m-%dT%H:%M:%SZ")"
BUNDLE_NAME="aws-bundle-${ACCOUNT_ID}-${STAMP}.json"
BUNDLE_PATH="$OUTPUT_DIR/$BUNDLE_NAME"

REGIONS_JSON="$(printf '%s\n' "${REGIONS[@]}" | jq -R . | jq -s .)"
MANIFEST_JSON="$(jq -s '.' "$MANIFEST_FILE")"

BUNDLE_TMP="$TMP_DIR/bundle.json"
jq -n \
  --arg schema "aws-account-mapper-bundle/v1" \
  --arg toolVersion "$TOOL_VERSION" \
  --arg accountId "$ACCOUNT_ID" \
  --arg accountAlias "$ACCOUNT_ALIAS" \
  --arg partition "$PARTITION" \
  --arg collectedAt "$COLLECTED_AT" \
  --argjson regions "$REGIONS_JSON" \
  --argjson manifest "$MANIFEST_JSON" \
  '{
    schema: $schema,
    toolVersion: $toolVersion,
    accountId: $accountId,
    accountAlias: $accountAlias,
    partition: $partition,
    collectedAt: $collectedAt,
    regions: $regions,
    global: {},
    regional: {},
    manifest: $manifest
  }' > "$BUNDLE_TMP"

while IFS= read -r fpath; do
  rel="${fpath#"$DATA_DIR/"}"
  if [[ "$rel" == global/* ]]; then
    rest="${rel#global/}"
    svc="${rest%%/*}"
    op="${rest#*/}"
    op="${op%.json}"
    jq --arg svc "$svc" --arg op "$op" --slurpfile val "$fpath" \
      '.global[$svc][$op] = $val[0]' "$BUNDLE_TMP" > "$BUNDLE_TMP.next"
    mv "$BUNDLE_TMP.next" "$BUNDLE_TMP"
  elif [[ "$rel" == regions/* ]]; then
    rest="${rel#regions/}"
    reg="${rest%%/*}"
    rest2="${rest#*/}"
    svc="${rest2%%/*}"
    op="${rest2#*/}"
    op="${op%.json}"
    jq --arg reg "$reg" --arg svc "$svc" --arg op "$op" --slurpfile val "$fpath" \
      '.regional[$reg][$svc][$op] = $val[0]' "$BUNDLE_TMP" > "$BUNDLE_TMP.next"
    mv "$BUNDLE_TMP.next" "$BUNDLE_TMP"
  fi
done < <(find "$DATA_DIR" -type f -name '*.json' | sort)

mv "$BUNDLE_TMP" "$BUNDLE_PATH"
echo "[+] Wrote bundle: $BUNDLE_PATH"

if [[ $MAKE_ZIP -eq 1 ]]; then
  if command -v zip >/dev/null 2>&1; then
    ZIP_PATH="${BUNDLE_PATH%.json}.zip"
    (cd "$OUTPUT_DIR" && zip -q "$(basename "$ZIP_PATH")" "$(basename "$BUNDLE_PATH")")
    echo "[+] Wrote zip: $ZIP_PATH"
  else
    echo "[!] 'zip' not found; skipped zip creation." >&2
  fi
fi

OK_COUNT="$(jq '[.manifest[] | select(.status=="ok")] | length' "$BUNDLE_PATH")"
DENIED_COUNT="$(jq '[.manifest[] | select(.status=="access_denied")] | length' "$BUNDLE_PATH")"
NA_COUNT="$(jq '[.manifest[] | select(.status=="not_available_in_partition")] | length' "$BUNDLE_PATH")"
ERR_COUNT="$(jq '[.manifest[] | select(.status=="error" or .status=="throttled" or .status=="expired_token")] | length' "$BUNDLE_PATH")"
echo "[*] Summary: ok=$OK_COUNT access_denied=$DENIED_COUNT not_available=$NA_COUNT errors=$ERR_COUNT"
