# Renewal scheduling, maintenance windows, groups and exposure

## When a certificate renews

The default is **automatic**. ACR renews inside the CA's ACME Renewal Information (ARI, RFC 9773) window
when the CA publishes one. Otherwise it renews when one third of the certificate's lifetime is left. That
works the same for 90-day, 47-day and 6-day certificates.

| Field | Meaning | Default |
|---|---|---|
| `renew_before_days` | Renew when this many days of validity are left. Overrides the automatic time. | unset (automatic) |
| `honor_ari` | If the CA's ARI window starts earlier, use it. | `true` |
| `windows` | Names of maintenance windows. A deploy may only start inside one of them. | none (any time) |
| `issue_early` | Get the new certificate as soon as it is due and hold the deploy for the next window. If `false`, issue at the window. | `true` |

## Maintenance windows

```json
{"kind": "oneoff", "start": "2026-12-06T01:00-06:00", "end": "2026-12-06T03:00-06:00"}
{"kind": "recurring", "tz": "America/Chicago", "days": ["sun"], "start": "01:00", "duration_minutes": 120}
{"kind": "recurring", "tz": "UTC", "cron": "0 2 * * 1-5", "duration_minutes": 60}
```

Recurring windows use the IANA time zone you give them, so daylight-saving changes are handled for you. When a
binding has several windows, a deploy may only start while **all** of them are open at once (the overlap). If the deployed certificate would expire
before the next window opens, ACR shows a warning on the Bindings page, in `acr schedule` and in the
`/api/bindings` output. It does not deploy outside the window on its own. Use **Renew now** for that.

## Precedence

Each field is resolved separately. The most specific level wins:

**binding > cert > group > device > global**

A binding can be in more than one group, either as a manual member or by matching a group's rules. If those
groups disagree on a field, ACR flags the conflict and uses the most restrictive value:

- `renew_before_days`: the largest value (renew earliest).
- `windows`: every group's windows apply, so the deploy must fall where they all overlap.
- `issue_early`: `false` if any group sets `false`.
- `honor_ari`: `true` if any group sets `true`.

## Groups

A group has manual members (certificates or bindings) and can also have rules. A binding joins the group
automatically when it matches every rule key. Inside one key, any listed value matches.

```json
{"device_kind": ["panos", "panorama"], "exposure": ["external"], "issuer_type": ["public-acme"], "tag": ["edge"]}
```

## Exposure and issuer type

- **Exposure** is either `external` (reachable from the internet) or `internal`. ACR suggests a value from public
  DNS (1.1.1.1 and 8.8.8.8): a name that resolves to a public IP, or a service such as GlobalProtect, a VPN or
  a public virtual server, is suggested as external. Anything else is internal. A value you set on the binding or
  the certificate always wins over the suggestion.
- **Issuer type** is one of `public-acme` (Let's Encrypt production), `public-acme-test` (staging),
  `private-ca` (AD CS) or `lab-test-ca`.

Example: the PA-440 GlobalProtect portal is external with a public ACME issuer. The PA-440 management UI is
internal with an AD CS issuer.

## Renew now

Renew now issues a certificate and deploys it right away, outside any window. It always asks for confirmation,
and both the start and the result are written to the audit log.

- GUI: on the **Bindings** page, tick bindings (or pick a group), click **Renew now**, then confirm on the next page.
- CLI: `acr renew-now --target 3 --target 4` or `acr renew-now --group external-gp`. Nothing runs until you add `--yes`.
- API: `POST /api/renew-now {"targets":[3], "confirm": true}`. Without `confirm` the call only returns what would run.

## CLI

```sh
acr add-window sun-0100 '{"kind":"recurring","tz":"America/Chicago","days":["sun"],"start":"01:00","duration_minutes":120}'
acr set-policy global '{"honor_ari": true}'
acr add-group edge --rules '{"exposure":["external"]}'
acr set-policy group edge '{"windows":["sun-0100"],"renew_before_days":20}'
acr group-add edge --target 7
acr set-exposure binding 7 external      # or: auto
acr schedule --exposure external
```
