# MMIT API versioning and deprecation policy

This is the compatibility promise for the MMIT integrator API (`/api/v1`). The endpoint reference is in [README.md](README.md); the machine-readable contract is [openapi-v1.json](openapi-v1.json).

## 1. Version in the URL and in the response

* The **major version is in the URL**: every stable endpoint lives under `/api/v1/...`.
* Every `/api/v1/*` answer, success or error, carries `X-API-Version: 1`, the major version that answered, and `X-Request-Id`.
* A URL with a major version this server does not speak (`/api/v2/...` today) is a 404 with `error.code = unsupported_version` and an `X-API-Supported-Versions: 1` header.
* The OpenAPI document has its own `info.version` (currently 1.5.0). Its minor number goes up for additive changes; it is not the URL version.

## 2. Compatible (additive) changes inside v1

These can ship in any release without a new major version. Clients must ignore fields, headers and error codes they do not know.

* Adding an endpoint, or a new HTTP method on an existing path.
* Adding a response field, or a response header.
* Adding an **optional** request parameter, header or body field.
* Adding a scope. A new scope never removes access an existing scope already grants.
* Adding an error code. Branch on `error.code` when you know it, otherwise on the HTTP status.
* Making a previously required request field optional, or widening an accepted range.
* Documentation fixes that do not change behaviour.

## 3. Breaking changes

These need a new major version (`/api/v2`), and v1 keeps working next to it:

* Removing or renaming an endpoint, method, parameter, response field or scope.
* Changing the type, format or meaning of a field, or the meaning of a status code.
* Making an optional parameter required, or tightening validation of input that was accepted.
* Changing authentication, the tenant boundary, or the error envelope shape (removing top-level `detail`, for example).
* Changing defaults in a way that changes what an unchanged request returns, or changing pagination so a client silently receives fewer rows.

Deliberate exceptions are announced in the CHANGELOG and in the README section `Versioning and deprecation policy` before they ship.

## 4. Deprecation window and headers

* An endpoint, method or field marked for removal keeps working for at least **6 months** after the first release that marks it deprecated, and is announced in the CHANGELOG and README.
* While deprecated, its answers carry:
  * `Deprecation: true` (RFC 9745 style signal that the resource is deprecated)
  * `Sunset: <HTTP-date>` (RFC 8594), the earliest date it may be removed
  * `Link: <URL of the replacement>; rel="successor-version"` pointing at the replacement, plus `Link: <docs URL>; rel="deprecation"` for the migration notes
* The operation is marked `"deprecated": true` in openapi-v1.json.
* Nothing is deprecated today.

## 5. Static contract and the stability gate

* `docs/api/openapi-v1.json` is generated from the real routes by `python -m app.p4.apispec --write` and committed. It is the release artifact of the contract: every release copies it to `mmit-openapi-v1-<version>.json` next to the signed archives, covered by SHA256SUMS.
* `tests/test_api_contract.py` and `tests/test_api_gate.py` fail when the committed document differs from what the code generates, when a route is undocumented, or when the `ErrorEnvelope` schema is missing. `scripts/release.sh` runs the same check and refuses to build a release on drift.
* The contract snapshot check in `tests/test_api_contract.py` fails on a breaking change to any locked v1 operation (removed or renamed route, changed scope, lost pagination, renamed response field) and passes purely additive changes.

## 6. Behaviour guarantees inside v1

* **Rate limits.** Per API client per minute. Authenticated answers carry `X-RateLimit-Limit`, `X-RateLimit-Remaining` and `X-RateLimit-Reset`; a 429 has `error.code = rate_limited` and `Retry-After` in seconds. Limits may be tuned by an administrator, and the headers always state the limit in force.
* **Pagination.** Every list returns the envelope `items, count, total, next_after_id, next_page` with `X-Total-Count` and `Link: <...>; rel="next"`. `limit` defaults to 100 and is at most 1000 (a larger value is reduced, and `X-Page-Limit` says which was used). Page with `limit` + `after_id`, or `limit` + `page` with any sort. Unknown filters or sort columns are a 400, never ignored.
* **ETag.** Every successful GET returns an `ETag`. Sending it back as `If-None-Match` returns 304 with no body while the representation is unchanged. Updates that support optimistic locking use `If-Match` (412 when it does not match, 428 when it is missing).
* **Idempotency-Key.** Required on creates. The same key with the same body returns the first answer again with `Idempotent-Replayed: true` and creates nothing. The same key with a different body is 422 `idempotency_key_reuse`. Keys are scoped to the API client, are kept for 24 hours, and are replayed only to the same key; a refused attempt does not consume the key.
* **Errors.** Every `/api/v1` error keeps top-level `detail` and adds `error` (`code`, `message`, `status`, `request_id`). `request_id` equals the `X-Request-Id` response header.
