# MMIT integrator API

The machine-readable contract is [openapi-v1.json](openapi-v1.json) (OpenAPI 3.1, generated from the real routes; also served at `/api/v1/openapi.json`, with a readable page at `/apidocs` that works offline). Working examples are in [examples/](examples/): a standard-library Python client and curl commands. Only 192.0.2.x addresses appear in them.

Regenerate the static copy after any API change (a test fails until you do):

    python -m app.p4.apispec --write

## What an integrator can rely on

| Topic | Behaviour |
|---|---|
| Authentication | `Authorization: Bearer <token>`. Either a 1-hour token from `POST /oauth/token` (client credentials) or a **personal access token** from *API tokens* (`/apitokens`). |
| Tenant boundary | Every call is limited to the API client's customer and the customers below it. Platform-wide clients are not issued. |
| Scopes | `assets:read`, `findings:read`, `grc:read`, `esign:read`, `changes:read`, `tickets:read`, `finance:read`, `software:read`, `licenses:read`, `audit:read`, `vulns:read`, `edge:read`, and the write scopes `tickets:write`, `assets:write`. A client holds the ceiling; a token holds a subset. |
| Personal access tokens | Named, scoped to some of the client's scopes, **expiring** (1 to 365 days by default, administrator-configurable), optional **address allow-list** (IPs and networks), shown once, stored as a hash, revocable, last use and use count recorded. Disabling the client kills its tokens. Create and revoke are audited. |
| Token-use audit | `api_requests` keeps every authenticated call and every refusal (401/403/429) with time, client, token id, method, path, status, address and duration (90 days by default); the *API tokens* page shows it. Reads and creates also appear in the audit log as `api:<client>`. |
| Errors | `{"detail": "...", "error": {"code", "message", "status", "request_id", "details"?}, "request_id"}`. `detail` is the older field and stays. Branch on `error.code`. `/oauth/token` keeps its RFC 6749 body. Codes below. |
| Request ids | Every answer has `X-Request-Id` (a client-sent id of 8-64 safe characters is echoed). |
| Rate limits | Per API client per minute (default 600; `MMIT_API_RATE_PER_MIN` or the *API tokens* page). `X-RateLimit-Limit`, `-Remaining`, `-Reset` (Unix time) on every authenticated answer; 429 adds `Retry-After`. Failed sign-ins are limited per address (30 per minute). Counters are per server process. |
| Lists | `{"items", "count", "total", "next_after_id", "next_page"}`, `X-Total-Count`, and `Link: <...>; rel="next"`. Page with `limit` (1-5000) + `after_id` (default order) or `limit` + `page` (any sort). |
| Filtering | The B-13 grammar of the web lists: `q`, `f_<column>`, `sort`. `=a|b` any of, `!=x` not equal, `^` starts, `$` ends, ranges, `:null`, relative dates. Unknown columns and unreadable filters are **400**, never ignored. Columns are listed per endpoint in the document. |
| Conditional requests | `ETag` on every successful GET; `If-None-Match` gets 304. |
| Idempotency | `Idempotency-Key` (8-128 of `A-Za-z0-9._:-`) is **required** on creates. Same key + same body: the first answer again with `Idempotent-Replayed: true`, nothing created. Same key + other body: 422 `idempotency_key_reuse`. Keys are per API client and last 24 hours. A refused attempt (4xx) does not use the key. |
| Versioning | See below. |

### Error codes

`missing_token`, `invalid_token` (401); `insufficient_scope`, `ip_not_allowed`, `org_not_allowed` (403); `not_found`, `unsupported_version` (404); `already_exists`, `idempotency_in_progress` (409); `validation_error`, `asset_not_found`, `invalid_group`, `idempotency_key_reuse` (422); `invalid_query`, `invalid_filter`, `invalid_parameter`, `invalid_json`, `idempotency_key_required`, `invalid_idempotency_key` (400); `payload_too_large` (413); `rate_limited`, `too_many_failures` (429). New codes may be added inside v1; treat an unknown code by its status.

## Versioning and deprecation policy

* The **major version is in the URL**: `/api/v1/...`. `X-API-Version` on every answer says which version answered. An unknown version (`/api/v2/...` today) is a 404 with `error.code = unsupported_version` and `X-API-Supported-Versions`.
* The OpenAPI document has its own `info.version` (currently 1.2.0). Within v1 a change is **additive only**: new endpoints, new response fields, new optional parameters, new scopes, new error codes. Clients must ignore fields they do not know.
* A breaking change (removing or renaming a field, endpoint or scope, tightening validation of something that was accepted, changing a type or default) needs **/api/v2**. v1 keeps working next to it.
* <a id="deprecations"></a>Deprecation: an endpoint or field marked for removal answers with `Deprecation: true`, `Sunset: <HTTP date>` and `Link: <...>; rel="deprecation"`, is marked `deprecated` in the document, and is announced in the CHANGELOG. The Sunset date is at least **6 months** after the first release that carries the header. Nothing is deprecated today.
* v1 compatibility choices kept on purpose: `assets`, `findings` and `systems` still return every row when no `limit` is sent (a later major version will default to a page); `status` and `since` remain as the older filters; `detail` remains in error bodies; `limit` above 5000 is clamped, not refused.

## Not in the stable API

`/api/...` routes used by agents, collectors and MMIT's own pages (listed as internal, with the reason, in `app/p4/apispec.py`) are not covered by these promises. `tests/test_api_contract.py` fails when a new `/api` or `/oauth` route is neither documented nor listed there.
