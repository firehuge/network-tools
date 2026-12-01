# Monitor mode vs enforced mode in Falcon firewall events

Research notes behind the **Effective** and **Mode** columns. Researched 2026-12-01 from public sources only. Confidence is
**High** (stated by CrowdStrike or by several independent sources), **Medium** (one reasonable source, or consistent but indirect) or **Low**
(inference). Nothing here comes from a customer environment.

## What CrowdStrike says about the two modes

| Finding | Confidence | Source |
|---|---|---|
| A firewall policy has **Enforce policy** (apply the policy's rules, override the host's own firewall settings) and **Monitor mode** (needs Enforce on). Monitor mode text in the console: "Override all block rules in this policy and turn on monitoring. Allows all traffic and shows block events as 'would be blocked.'" | High | CrowdStrike Developer Center, Terraform provider `firewall_policy`: <https://developer.crowdstrike.com/cac/terraform/provider/firewall-management/resources/firewall-policy/> (same wording quoted by a user in <https://www.reddit.com/r/crowdstrike/comments/wdm7av/crowdstrike_firewall_monitor_mode_question/>) |
| In monitor mode all traffic is allowed, and Activity > Firewall events shows **"Would be blocked"** for traffic the policy would block once monitoring is turned off. Events are summarised and sent roughly hourly. | High (CrowdStrike staff answer) | <https://www.reddit.com/r/crowdstrike/comments/ufgo09/can_you_enable_cs_firewall_monitor_mode_to_pull/> |
| Two ways to report events: **Watch mode** on an individual rule reports that rule's matching traffic; **Monitor mode** on the policy reports all matching traffic that would be blocked, but allows it. | Medium-High (CrowdStrike release post, secondhand quote of the release notes) | <https://www.reddit.com/r/crowdstrike/comments/f3xaas/product_release_falcon_firewall_management/> |
| Rule-level setting: `watch_mode` "Enable watch mode (monitoring) for this rule instead of enforcing". In the API a rule has `action` (ALLOW / DENY), `log` and `monitor {count, period_ms}`; the policy container has `enforce` and `test_mode`. | High that the fields exist, Medium that `test_mode` is the console's Monitor mode (the Terraform provider calls it `monitor_mode`) | <https://developer.crowdstrike.com/cac/terraform/provider/firewall-management/resources/firewall-rule-group/>, <https://github.com/CrowdStrike/falconpy/blob/main/src/falconpy/firewall_management.py>, <https://github.com/CrowdStrike/terraform-provider-crowdstrike/pull/344> |
| Firewall events are also available as `FirewallRuleIP4Matched` / `FirewallRuleIP6Matched` (and `FirewallMatchEvent` on the event stream). | High | same Reddit thread as above |

## What the event fields mean

| Field | Finding | Confidence | Source |
|---|---|---|---|
| `RuleAction` | **0 = invalid, 1 = allow, 2 = deny (block).** CrowdStrike's own LogScale content transform, and Microsoft Sentinel's ASIM parser (`invalid` / `allowed` / `blocked`). Public sample events for block rules carry `ruleAction=2`. | High | <https://github.com/CrowdStrike/logscale-community-content/blob/main/Log-Sources/CrowdStrike/FLTR/standalone-content/transforms/RuleAction.logscale>, <https://github.com/Azure/Azure-Sentinel/blob/master/Parsers/ASimNetworkSession/Parsers/vimNetworkSessionCrowdStrikeFalconHost.yaml>, sample rows in <https://github.com/Azure/Azure-Sentinel/blob/master/Sample%20Data/ASIM/CrowdStrike_FalconHost_ASimNetworkSession_RawLogs.txt> |
| `ConnectionDirection` | 0 outbound, 1 inbound, 2 neither, 3 both (CrowdStrike LogScale transform). The Sentinel host parser instead maps 1 = inbound and 2 = outbound. Exports seen so far contain only 0 and 1, which both agree on. | Medium-High | LogScale `ConnectionDirection.logscale` in the same folder; Sentinel parser above |
| `NetworkProfile` | 0 invalid, 1 domain, 2 public, 4 private, 255 any | Medium-High | LogScale `NetworkProfile.logscale` |
| `MonitorFlag` / `AuditFlag` / `LogFlag` (event stream: `Flags.Monitor`, `Flags.Audit`, `Flags.Log`) | Documented only as "CrowdStrike monitor / audit / log flag" booleans, with no further meaning. | High that they exist, **Low** on semantics | Elastic integration fields: <https://github.com/elastic/integrations/blob/main/packages/crowdstrike/data_stream/falcon/fields/fields.yml>, Sentinel table <https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/crowdstrikeauditevents> ("firewall rule flags (Audit, Log, Monitor)") |
| `Status` | Documented only as "CrowdStrike status". | Low | Elastic fields.yml (above) |
| How monitor vs enforced shows up in an event | **Not publicly documented.** The one public fixture with a flag set is a block rule ("Inbound SMB Block & Log Private") with `RuleAction` 2 and `Flags.Monitor` true (Audit false). No public sample with `Monitor` false was found. | Low | <https://github.com/elastic/integrations/blob/main/packages/crowdstrike/data_stream/falcon/_dev/test/pipeline/test-falcon-firewall.log> |

## Observation from real exports (no values)

In the two Falcon console exports this tool was tested with, every non-failed row has `MonitorFlag` true, `AuditFlag` true and
`RuleAction` 1, and every one of those rows comes from a rule whose name or description says "block". The policies were monitor-mode
policies. Combined with CrowdStrike's description (monitor mode allows the traffic and reports what it would block), the most likely
reading is that in monitor mode `RuleAction` shows what actually happened (allow) rather than the rule's configured action. This is
an inference (**Low-Medium**), not documented.

## How the viewer uses this

- `action` decodes `RuleAction` as above (1 allow, 2 block). Editable in **Field mapping**.
- `mode` is `monitor` when `MonitorFlag` is true and `enforced` when it is false (blank when the flag is empty). Interpretation, **Low-Medium**.
- `effective` combines them:

  | RuleAction | MonitorFlag | Effective |
  |---|---|---|
  | allow | false | `allowed` |
  | block | false | `blocked` |
  | block | true | `would-block` |
  | allow | true | `would-allow` |

  Because exports do not say what a monitor-mode rule was configured to do, `would-allow` can hide a would-be block (see the observation
  above). The optional **pattern** in Field mapping (for example `block|deny`) reclassifies monitor-mode allows from rules whose name or
  description matches as `would-block`. It is a heuristic and is off by default.
- The **Policy mode** switch (Auto | Monitor | Enforce) overrides the flag for the whole view when you know which mode the policy was in: Monitor makes every row `would-allow` / `would-block`, Enforce makes every row `allowed` / `blocked`.
- Everything is editable: which column is the flag, whether true or false means monitor, the values that count as true, or ignoring the flag.

## Open questions

- Confirm in a console that a monitor-mode policy writes `MonitorFlag` true and an enforced one false, and what `RuleAction` a would-be-blocked event carries.
- Whether rule-level **Watch mode** also sets `MonitorFlag` in an enforced policy.
- Meaning of `AuditFlag`, `LogFlag` and `Status`.
