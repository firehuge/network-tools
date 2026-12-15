# REST API for integrators (BETA)

The integrator API lives under `/api/v1`. This release adds a generated OpenAPI document, one error format, rate-limit headers, one list format, conditional requests, idempotent creates and scoped personal access tokens. Existing clients keep working (see section 10).

## 1. Where the API description is

| What | Where |
|---|---|
| OpenAPI 3.1 document, generated from the real routes | `GET /api/v1/openapi.json` |
| Readable API docs page (works offline) | `/apidocs` (menu: API docs) |
| Static copy in the repository | `docs/api/openapi-v1.json` |
| Examples | `docs/api/examples/curl-examples.sh`, `docs/api/examples/mmit_client.py` |
| Reference | `docs/api/README.md` |

Endpoints in the document: `assets` (list, create, get one), `tickets` (list, create, get one), `findings`, `systems`, `systems/{sid}/poam`, `changes`, `audit`, `finance`, `licenses`, `software`, `vulns`, `edge-eos`, `esign/verify`, `token`, `openapi.json`, and `POST /oauth/token`.

`/api/...` routes used by agents, collectors and MMIT's own pages are internal and not covered by these promises.

## 2. Authentication and personal access tokens

Send `Authorization: Bearer <token>`. The token is either:

- a **personal access token** (`mmit_pat_...`) from **API tokens** (`/apitokens`), or
- a 1-hour access token from `POST /oauth/token` (client credentials).

Personal access tokens:

- Belong to an API client, which sets the customer and the maximum scopes. A token can hold a subset of the client's scopes.
- **Expire**: 1 to 365 days by default. The form defaults to 90 days, and a global administrator can change the maximum.
- Can have an optional **address allow-list** (IP addresses and networks, up to 20).
- Are shown **once**, stored only as a hash, and can be revoked. Last use, last address and use count are recorded.
- Disabling the API client disables its tokens. Creating and revoking are audited.

`GET /api/v1/token` tells a script what its token can do, when it expires and its rate limit.

Scopes: `assets:read`, `findings:read`, `grc:read`, `esign:read`, `changes:read`, `tickets:read`, `finance:read`, `software:read`, `licenses:read`, `audit:read`, `vulns:read`, `edge:read`, `tickets:write`, `assets:write`.

Every call is limited to the API client's customer and the customers below it.

Request log: every authenticated call and every refusal (401, 403, 429) is recorded with time, client, token, method, path, status, address and duration (kept 90 days by default) and shown on the API tokens page.

```sh
export MMIT_URL=https://mmit.example.org
export MMIT_TOKEN=...   # a personal access token; never put it in scripts you share
curl -s -H "Authorization: Bearer $MMIT_TOKEN" "$MMIT_URL/api/v1/token"
```

## 3. Errors and request ids

Every `/api/v1` error keeps the older `detail` field and adds an `error` object:

```json
{
  "detail": "Unknown filter column f_colour",
  "error": {"code": "invalid_filter", "message": "Unknown filter column f_colour", "status": 400, "request_id": "7f3c2a91d0e4"},
  "request_id": "7f3c2a91d0e4"
}
```

- Branch on `error.code`, not on the message text.
- Every answer carries `X-Request-Id`. If you send your own id (8 to 64 safe characters), MMIT echoes it. Quote the request id when reporting a problem.
- `/oauth/token` keeps its RFC 6749 error body.

| Status | Codes |
|---|---|
| 401 | `missing_token`, `invalid_token` |
| 403 | `insufficient_scope`, `ip_not_allowed`, `org_not_allowed` |
| 404 | `not_found`, `unsupported_version` |
| 409 | `already_exists`, `idempotency_in_progress` |
| 422 | `validation_error`, `asset_not_found`, `invalid_group`, `idempotency_key_reuse` |
| 400 | `invalid_query`, `invalid_filter`, `invalid_parameter`, `invalid_json`, `idempotency_key_required`, `invalid_idempotency_key` |
| 413 | `payload_too_large` |
| 429 | `rate_limited`, `too_many_failures` |

New codes may be added within v1. Treat an unknown code by its HTTP status.

## 4. Rate limits

- Limit: per API client per minute, default **600**. Change it with `MMIT_API_RATE_PER_MIN` or on the API tokens page (global administrators).
- Every authenticated answer carries `X-RateLimit-Limit`, `X-RateLimit-Remaining` and `X-RateLimit-Reset` (Unix time).
- Over the limit: **429** with `Retry-After` (seconds).
- Failed authentications are limited per address (30 per minute) for the API and `/oauth/token`.
- Counters are kept per server process.

## 5. Lists, filters and paging

Every list returns one envelope:

```json
{"items": [ ... ], "count": 100, "total": 1240, "next_after_id": 812, "next_page": 2}
```

with `X-Total-Count` and `Link: <...>; rel="next"`.

**Paging:**
- `limit` (1 to 5000) + `after_id`: default order. Pass `next_after_id` back as `after_id`.
- `limit` + `page`: any sort. Pass `next_page` back as `page`.
- A `limit` above 5000 is clamped, not refused.

**Filters** use the same grammar as the web lists:

| Filter | Meaning |
|---|---|
| `q=router` | keyword search (quoted phrases, `-word` to exclude) |
| `f_name=edge` | contains (text columns) |
| `f_status==Open` | equals |
| `f_status=!=Closed` | not equal |
| `f_priority==P1\|P2` | any of |
| `f_name=^edge` / `f_name=$01` | starts with / ends with |
| `f_created=:-7d..:today` | relative date range |
| `f_owner=:null` / `:notnull` | empty / not empty |
| `sort=-created,name` | sort, up to three keys; `-` for descending |

An unknown column, sort or unreadable filter returns **400** and is never ignored, so automation never acts on a wrongly filtered list.

```sh
# open P1 and P2 tickets, newest first
curl -s -H "Authorization: Bearer $MMIT_TOKEN" \
  "$MMIT_URL/api/v1/tickets?f_status=!=Closed&f_priority=P1%7CP2&sort=-created&limit=100"
```

## 6. Conditional requests (ETag)

Every successful GET returns an `ETag`. Send it back as `If-None-Match`; if nothing changed you get **304** with no body.

```sh
ETAG=$(curl -si -H "Authorization: Bearer $MMIT_TOKEN" "$MMIT_URL/api/v1/software?limit=1" | tr -d '\r' | awk -F': ' 'tolower($1)=="etag"{print $2}')
curl -s -o /dev/null -w '%{http_code}\n' -H "Authorization: Bearer $MMIT_TOKEN" -H "If-None-Match: $ETAG" "$MMIT_URL/api/v1/software?limit=1"
```

## 7. Idempotent creates

`POST /api/v1/tickets` (`tickets:write`) and `POST /api/v1/assets` (`assets:write`) **require** an `Idempotency-Key` header (8 to 128 characters from `A-Za-z0-9._:-`).

| Repeat | Result |
|---|---|
| Same key, same body | The first answer again, with `Idempotent-Replayed: true`. Nothing new is created. |
| Same key, different body | 422 `idempotency_key_reuse` |
| Same key while the first request is still running | 409 `idempotency_in_progress` |
| No key / bad key | 400 `idempotency_key_required` / `invalid_idempotency_key` |

Keys are kept per API client for 24 hours. A refused attempt (4xx) does not use up the key. Creates take the customer from the token, record the API client as requester, and are audited.

```sh
curl -s -H "Authorization: Bearer $MMIT_TOKEN" -H "Idempotency-Key: sync-20261215-0001" \
  -H "Content-Type: application/json" \
  -d '{"title":"Router 192.0.2.10 down","priority":"P2","description":"link flapping"}' \
  "$MMIT_URL/api/v1/tickets"
```

## 8. Versioning

- The major version is in the URL: `/api/v1/...`. `X-API-Version` on every answer says which version answered.
- An unknown version (for example `/api/v2/...` today) returns 404 `unsupported_version` with `X-API-Supported-Versions`.
- The OpenAPI document has its own `info.version` (1.2.0 in this build).
- Within v1, changes only add endpoints, fields, optional parameters, scopes or error codes. Ignore fields you do not know.
- A breaking change needs `/api/v2`; v1 keeps working next to it.
- Deprecation: a deprecated endpoint or field answers with `Deprecation: true`, `Sunset: <HTTP date>` and `Link: <...>; rel="deprecation"`, at least 6 months before removal. Nothing is deprecated today.

## 9. Tenant and permission checks

- Scope errors are 403 `insufficient_scope`; a token used from an address outside its allow-list gets 403 `ip_not_allowed`.
- Records outside the token's customer are not visible.

## 10. Backward compatibility

Older clients keep working:
- `detail` stays in error bodies.
- `assets`, `findings` and `systems` still return every row when no `limit` is sent.
- The older `status` and `since` filters still work.
- `/api/<report>` keeps its list-of-objects shape.

Browser pages that change data still need the CSRF token; that does not apply to bearer-token API calls.
