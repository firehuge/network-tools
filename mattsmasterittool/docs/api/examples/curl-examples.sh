#!/bin/sh
# Copy-paste examples for the MMIT integrator API. Replace HOST and the token. 192.0.2.x addresses are documentation examples.
HOST="$MMIT_URL"; [ -n "$HOST" ] || HOST=https://mmit.example.org
TOKEN="$MMIT_TOKEN"; [ -n "$TOKEN" ] || { echo "set MMIT_TOKEN to a personal access token (API tokens page) or an OAuth access token" >&2; exit 1; }

# who am I, what may I do, when does it expire, what is my rate limit
curl -s -H "Authorization: Bearer $TOKEN" "$HOST/api/v1/token"

# open P1 and P2 tickets, newest first, 100 per page (B-13 filter grammar: =a|b any of, !=x not equal)
curl -s -H "Authorization: Bearer $TOKEN" "$HOST/api/v1/tickets?f_status=!=Closed&f_priority=P1%7CP2&sort=-created&limit=100"

# next page: pass next_page back (sorted lists) or next_after_id as after_id (default order); the Link header has the URL
curl -si -H "Authorization: Bearer $TOKEN" "$HOST/api/v1/assets?limit=200" | grep -i '^link:\|^x-total-count:\|^x-ratelimit'

# conditional request: send the ETag back, a 304 has no body
ETAG=$(curl -si -H "Authorization: Bearer $TOKEN" "$HOST/api/v1/software?limit=1" | tr -d '\r' | awk -F': ' 'tolower($1)=="etag"{print $2}')
curl -s -o /dev/null -w '%{http_code}\n' -H "Authorization: Bearer $TOKEN" -H "If-None-Match: $ETAG" "$HOST/api/v1/software?limit=1"

# create a ticket: the Idempotency-Key makes a retry safe (the second call returns the first answer with Idempotent-Replayed: true)
curl -s -H "Authorization: Bearer $TOKEN" -H "Idempotency-Key: demo-run-0001-step-1" -H "Content-Type: application/json" \
     -d '{"title":"Router 192.0.2.10 down","priority":"P2","description":"link flapping"}' "$HOST/api/v1/tickets"

# create an asset
curl -s -H "Authorization: Bearer $TOKEN" -H "Idempotency-Key: demo-run-0001-step-2" -H "Content-Type: application/json" \
     -d '{"name":"edge-fw-01","type":"firewall","vendor":"Acme","ip":"192.0.2.99","site":"HQ"}' "$HOST/api/v1/assets"

# CMDB sync: devices changed since a date, retired ones included (status=retired), 1000 per page
curl -s -H "Authorization: Bearer $TOKEN" "$HOST/api/v1/assets?changed_since=2026-12-01&limit=1000"

# client-credentials token instead of a personal access token (valid one hour)
# curl -s -u CLIENT_ID:CLIENT_SECRET -d grant_type=client_credentials "$HOST/oauth/token"
