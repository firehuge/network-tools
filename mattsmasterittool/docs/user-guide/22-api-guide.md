# API guide

MMIT has a REST API under `/api/v1`. This short guide explains how a client signs in, what scopes control, and how lists are paged. The full list of endpoints is in the OpenAPI spec, not in this guide.

## Where the full spec is

- In the repository: `docs/api/openapi-v1.json` (OpenAPI 3.1).
- With each signed release: the `mmit-openapi-v1-<version>.json` asset, which lists every path.
- On a running MMIT: `/apidocs` is a readable page that works offline, and `/api/v1/openapi.json` returns the spec to a signed-in session or a valid API key.

## Authentication

Send the token in the `Authorization: Bearer <token>` header. A token is either:

- a 1-hour token from `POST /oauth/token` (client credentials), or
- a personal access token (key) created on the API keys page (`/apitokens`, under **Admin > Users & access**).

Every call is limited to the API client's customer and the customers below it. A key can be narrowed further to chosen customers. Secrets such as passwords, keys and tokens are never returned, whatever the scopes.

## Scopes

Each endpoint requires a scope. A client holds the maximum set of scopes, and a key holds a subset of its client's scopes. Two scopes you will often use:

| Scope | What it reads |
|---|---|
| `compliance:read` | Control status per device (framework and control IDs, no licensed text) |
| `proposals:read` | Proposals workspace: requirements, compliance matrix, outline, reviews and readiness |

A missing or bad token returns 401. A valid token without the required scope returns 403. Errors use the envelope `{"detail", "error": {"code", "message", "status", "request_id"}, "request_id"}`; branch on `error.code`.

## Pagination

Every list returns `{"items", "count", "total", "next_after_id", "next_page"}`, plus an `X-Total-Count` header and a `Link` header with `rel="next"` when there is another page.

1. `limit` is 100 by default and at most 1000. A larger value is reduced, and `X-Page-Limit` tells you which limit was used.
2. To get the next page, repeat the request with `after_id` set to `next_after_id` from the previous answer.
3. Stop when `next_after_id` is empty.
