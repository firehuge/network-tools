# Change Enablement (ITIL)

MMIT's change module follows the **ITIL Change Enablement** practice. ITIL (Version 5) launched in February 2026. It keeps
Change Enablement as one of its 34 management practices, with the same purpose: "ensuring that risks are properly assessed,
authorizing changes to proceed and managing a change schedule in order to maximize the number of successful service and
product changes." The detailed ITIL 5 practice guidance for Change Enablement wasn't public when this was built, so the
detailed rules below follow the **ITIL 4 Change Enablement practice guide**, which ITIL 5 carries forward.

Everything lives under **Changes**: the list, the record form, the **Standard change catalog** (`/change/models`), the
**Change schedule** (`/calendar`), **Metrics** (`/change/metrics`) and **Policy & freezes** (`/change/policy`).
The rules are in one module, `app/p4/chgctl.py`, and every path that changes a record uses them: the record Save, the state
field, list bulk edits, the approval buttons and the automation that raises changes.

## Change types and who authorizes them

| Type | Risk | Change authority |
|---|---|---|
| Standard, from an approved model | any | Pre-authorized by the model's approval. No per-change approval. |
| Standard, no model | any | Peer review by the owning team |
| Normal | Low | Peer review by the owning team |
| Normal | Medium | Owning team, then ISSO security review |
| Normal | High | Owning team, ISSO, then CAB (Admin). A test plan is required. |
| Emergency | any | ECAB (Admin). The work can start first and be authorized afterwards. A PIR is always required. |

* Approvers e-sign by re-entering their password. The requester can't approve their own change, and one person can't sign two
  steps of the same approval round.
* If the type or risk changes after approval started, the approvals reset and are re-routed to the right authority.
* Nobody can set **Approved** by hand. A change gets there only through its approval steps, or by being pre-authorized.

## Before approval (readiness)

Normal and standard changes need a planned start and end, an implementation plan, a backout plan, and a test plan if risk is
High. The window also can't overlap a change freeze. A new change that is missing any of these is saved as a **Draft**, and the
record lists what's missing. Approve and **Request approval** are refused until it is ready. Emergency changes skip these checks
and catch up afterwards.

## Risk assessment

The **Risk** tab asks five questions: service impact, whether it was tested, how easy the backout is, whether it was done before,
and business hours. It also adds the criticality and number of the affected CIs. A score of 0 to 3 is Low, 4 to 7 is Medium, and
8 or more is High. The result sets the risk and the approval route. An unanswered question counts as its riskiest option.

## States

Draft → Pending Approval → Approved → Scheduled → In Progress → Completed / Failed - Backed Out (plus Rejected and Cancelled).

* Only authorized changes can be scheduled or started. The exception is an emergency change, which gets a **Retrospective
  approval** flag and raises an alert.
* Normal and standard changes can't start inside a change freeze.
* Work that has started can only be closed. Closed changes are read-only except for work notes, and they can't be reopened.

## Closure and post-implementation review (PIR)

Closing needs a close code: **Successful**, **Successful with issues**, **Unsuccessful** or **Backed out**. Notes are required
unless the change was fully successful. The actual start and end times are recorded.

A PIR (outcome plus lessons learned) is **required** for emergency changes, high-risk changes, changes that weren't fully
successful, changes whose retrospective approval was rejected, and changes that caused an incident. Outstanding PIRs show on
Metrics.

## Standard change catalog (change models)

Staff propose a model with a name, when to use it, implementation, backout and test plans, the owning team, and the longest
window it allows. An Admin (the change manager) approves it with an e-signature. The proposer can't approve their own model.
Approval lasts 12 months. Any edit sends the model back to Proposed.

**Use** on an approved model creates a **Scheduled** standard change with the model's plans and no approval wait. Freezes still
apply. Four starter models are included as *Proposed*, so nothing is pre-authorized until an Admin approves it.

## Change schedule and freezes

The change schedule shows changes by day, with freezes marked ❄. The record warns about overlapping changes, and calls it a
conflict when they share affected CIs. Admins manage freezes (blackout windows) under Policy & freezes. Saving a freeze lists
any planned changes that now fall inside it.

## Links to CIs, tickets, incidents and findings

Affected CIs (assets, circuits and services) come from the CMDB. Tickets, findings and config versions captured during the change
are linked on the record. **Incidents caused by this change** can be recorded under Related. Recording one makes a PIR required
and counts in the metrics.

## Unauthorized change detection

Each config backup is compared to the device's approved baseline. Drift counts as **expected** only when an authorized change
lists the device and its window is open. That means the change is in progress, or the window started at most an hour ago and
ended no more than a day ago. Any other drift is an **unauthorized change**: it raises an alert and is listed on Metrics, with
**Raise retrospective change**.

## Metrics (`/change/metrics`)

For the last 30, 90, 180 or 365 days: change success rate, emergency change percentage, standard (pre-authorized) percentage,
average time from request to approval, changes that caused incidents, unauthorized changes, outstanding PIRs, and emergency
changes still waiting for retrospective approval. Changes created before this release have no created time, so they don't count
in the period figures.

## Notifications

Approval requests, full approvals, emergency starts and **Notify owners** create in-app alerts. They're also delivered to the
alert sinks that are configured (webhook, Splunk HEC, SMTP). With no sinks configured, nothing is sent outside MMIT.
