# Plan-only vs live push (tool → Panorama → firewall)

There are three ways a finished change plan can land on a device. The
default is the safest: **do not push from the tool**. Live Panorama
push is opt-in, per customer, and today only the test environment
`example` has it on.

## The three paths

### 1. Change plan only (always available)

Generate the plan, paste it into the CR, and stop. An engineer applies
the GUI steps or the CLI during a change window, on their own.

This is the right path for any customer that is not explicitly opted
in, and it is always available for `example` too.

### 2. Plan-only apply of the plan's CLI (engineer, by hand or script)

Use the **CLI** and **Rollback** sections of the change plan:

1. Apply the `set` commands (or the equivalent XML API operations) to
   **Panorama**, not directly to the firewall, when the customer is
   Panorama-managed.
2. Commit on Panorama (the commit description is the CR number).
3. Push only to the intended device: `commit-all` of the device group
   and, if the plan changed templates, the template stack, **limited
   to that serial**.
4. Verify on the firewall with the plan's **Verification** commands
   (and, for a managed firewall, `show config pushed-shared-policy`
   and `show config pushed-template`, not only the local running
   config).
5. If you need to back out, use the plan's **Rollback** CLI, then
   commit and push the same way, and verify the objects and rules are
   gone.

Do not leave a candidate hanging on Panorama. If a commit or push
fails because a device is rebooting or upgrading, wait and retry.

## Step by step (GUI live push, `example`)

1. Finish an FCR or decommission plan and read it. If anything is
   red-flagged or needs a human, stop and fix the plan first.
2. Open the **Push** area. You need the **push** permission, and the target must be in your scope. The bar is
   red on purpose.
3. You should see **Panorama: live apply opted in** on `example`, or
   **Panorama: dry run only** on other customers.
4. Enter the approved **CR** number. The button on a live Panorama
   customer reads **Apply + commit to Panorama, then push to
   firewalls**. Confirm the target.
5. Wait for the push report: operations applied, Panorama commit,
   device-group and/or template-stack `commit-all`, verification.
6. To back out, use **Roll back this push** on the session page, or the **Roll back** box in
   **All recent pushes** (hostname confirmation still required). Rollback commits to Panorama and
   pushes to the same device groups and firewalls, then re-verifies (see Rollback point below).

The CLI equivalent:

```text
paat push --customer example --changeset <file.json> --apply --commit --cr CHG...
paat rollback --customer example --session <id> --confirm-target <target>
```

A dry-run (no `--apply`) only prints what would be sent.

## What you should see

- Dry-run: set commands and a commit-and-push *plan*, with a clear
  note that they were **not** executed (except on an opted-in customer
  after you actually apply).
- Live `example`: a job on Panorama, then a `commit-all` limited to the
  firewall, then a report. The firewall's local running-config xpath
  may still look empty; check **pushed-shared-policy** and
  **pushed-template**.
- Rollback: the new rules come out first, then unused objects the
  change created, then another commit and push.

## Safety checks already in the tool

- The **push** permission, the red bar, and an approved CR are required to apply.
- If the customer has `two_person_approval` on, a different person with the `approve` permission must record an approval before Prepare or Apply. The person who built the change cannot be that approver. The flag is off by default.
- `--apply` and `--commit` go together; the tool will not leave a
  half-written candidate as a supported path.
- `commit-all` is limited to the target serials in the plan, not
  "all devices".
- Suggested VR routes are never auto-pushed.
- Backup-file plans cannot be pushed.
- Policy-match verification is skipped on Panorama itself (it is not
  a forwarding device); verification runs against the firewall
  where it applies.
- If the flag is off, apply and rollback refuse even if someone
  tampered with a session file.

## Side-by-side preview

Two places show, for every planned write, the config **before** (left) and **after** (right), one block per item,
with red for removed lines, green for added lines and yellow for changed lines:

- **Push session page, after Prepare** (*Preview: running vs candidate*). The left column is the running config Prepare
  just read from the device (its pre-push backup). The right column is that same node after this change: a new rule
  or object in full, a member added to an existing rule's list, a description changed on an existing object, an item
  deleted, or a rule's position before and after a move. Nothing has been written at this point.
- **Change plan page → Side-by-side preview** (`/changesets/<customer>/<stem>/preview`), for the reviewer or
  approver before anyone prepares. It reads the newest PAAT backup of each target (read only, no device contact), shows
  the plain-language plan and the same side-by-side blocks, and the approval card. If a device has no backup yet,
  the page says so, and the preview appears on the session page after Prepare.

The plain dry-run diff (`+ rule ...`, `= address ... (reused)`) is still shown below the side-by-side view.

## Rollback point and one-click rollback

Every push that commits records a **rollback point** on the session:

- the snapshot of the running config taken right before the write (`pre-apply` backup; Panorama's config for a
  Panorama push), who applied it, when, the commit job, and how many items a rollback would remove;
- an audit line `rollback-point`.

Where to roll back from:

- the **session page** (red panel *Rollback point (CR ...)* with **Roll back this push**);
- the push page of the change set (**Pushes of this change set**), or **All recent pushes**
  (`/push/<customer>/history`), which lists every push with a **Roll back** box on each committed one.

You still type the device's hostname to confirm, and the target must be in your scope. Rollback is not held back by the
two-person approval or the change window: backing a change out must always be possible. Every rollback is audited.

What Roll back does:

1. Takes the locks (see below) and a fresh `pre-rollback` backup.
2. Deletes the push's rules, then only the objects it created that nothing else references (the shared tag is kept).
3. Commits. For a Panorama push it then pushes the same device groups to the same firewalls.
4. Verifies: each item is gone from the running config; **matches the pre-push snapshot** (every removed item was not
   there before the push, so nothing that existed before was taken out); and for a Panorama push, each target firewall
   no longer matches the removed rule for its flow (`test security-policy-match`). When the plan names no firewall serials
   (pushed "to all members" of a device group), PAAT reads the group's member firewalls from the Panorama config it backed
   up and checks each one, after apply as well as after rollback. A group with no members is reported as "not run".
   Any failed check makes the status `rollback-failed` and shows what to look at.

## Change windows

A customer can have change windows. Without them, the only window control is the checkbox on the Prepare form
("This CR is approved and I am inside its change window"), as before. With them, PAAT checks the clock itself:

```yaml
# customers/<name>/profile.yaml, or the server override /etc/panlab/customers/<name>.yaml (wins)
change_windows:
  mode: block              # block (default) or warn
  timezone: America/Chicago
  windows:
    - days: [mon, tue, wed, thu]
      start: "22:00"
      end: "05:00"         # an end at or before the start runs into the next morning
```

- **Inside a window**, the push page shows a green note naming the window.
- **Outside, `mode: block`**: Prepare and Apply refuse and nothing is read from or written to the device. A
  platform admin (user-admin permission) sees a *Platform admin override* box, must give a reason, and can go ahead.
  The reason is stored on the session and written to the audit log (`window-override`). From the CLI, add
  `--window-reason "..."` (shell access on the server counts as platform admin).
- **Outside, `mode: warn`**: the push goes ahead with a yellow warning and an optional reason, and the audit log gets
  `window-outside` with result `warned`.
- Apply checks the window again, so a change prepared at 04:55 cannot be applied at 05:05 without an override. The
  session stays prepared.
- **Rollback is never blocked by a window.** Backing a change out must always be possible. A rollback outside the
  window is recorded (`window-outside`, result `allowed`).
- The session page has a **Change window** section showing, for prepare, apply and rollback, whether each was inside
  the window or the override and reason used.

The two-person approval (when the customer has it on) is still checked first; a window override does not replace it.

## Commit and config locks

Apply and rollback hold locks for as long as they run, so nobody else can change or commit the device in the middle
of a push:

1. **PAAT lock.** One PAAT push per target at a time. A second person who presses Apply on the same device sees
   *PAAT lock on &lt;target&gt; is held by &lt;user&gt;* and can retry when the first push finishes. A PAAT lock older
   than 20 minutes is treated as abandoned and taken over (audit line `lock-expired`).
2. **Device locks.** Before writing, PAAT reads the device's config locks and commit locks. For a Panorama push it
   also reads the commit locks on every firewall the push goes to. If another administrator holds one, Apply (or
   Rollback) refuses, names the admin, the time and their lock comment, and writes nothing. The session stays
   **prepared**, so you can press Apply again once they release it.
3. PAAT then takes a **config lock** and a **commit lock** on the device (Panorama for a Panorama push) with the
   comment `panlab:<session> <CR> <user>`, so other admins see who holds it and why.
4. PAN-OS releases the committer's locks when the commit finishes. For a Panorama push PAAT takes them again
   right after the Panorama commit, so they are held while Panorama pushes to the firewalls (`lock-retake` in the
   audit log). When a device group is pushed "to all members", the firewalls checked are the group's members in
   the Panorama config backed up at prepare.
5. The locks are always released at the end, even when the write or commit fails. The audit log shows `lock-take`
   and `lock-release` lines around every apply and rollback.

Lock times are shown in **America/Chicago with the zone label** (for example `2026-11-28 16:08:13 CST`), whatever
zone the device is set to. PAAT reads each device's own clock (`show clock`, through Panorama for a managed firewall),
works out its offset from UTC, and converts the lock's creation time. If a device's clock cannot be read, the lock is
shown as the device printed it with "(device clock, zone unknown)" rather than a guess.

**The same locks and change windows apply to other flows that commit to a device:**

| Flow | Change window | Locks |
|---|---|---|
| Rule push (apply, rollback) | Prepare and apply gated; rollback never blocked | PAAT lock + config and commit locks for the whole push |
| URL filter push and rollback | Push gated; rollback never blocked | Same, on the customer's URL filter target (Panorama: and commit locks on the device group's firewalls) |
| EDL firewall object push and rollback | Push gated; rollback never blocked | Same |
| OS upgrade: install | Gated | PAAT lock + config and commit locks held until the install job ends |
| OS upgrade: reboot, HA suspend | Gated | Refuses while another administrator holds a lock; takes none (a reboot drops them) |
| OS upgrade: HA functional | Gated | Not checked (it is the way back from a suspend) |
| OS upgrade: download, content, checks, backups | Not gated (they only stage files or read) | None |

Outside a window the Push button (or the next-step button of an upgrade) shows the same override box: a platform admin
gives a reason, which is audited. A refusal for a lock or a window happens before anything is written or started.

Prepare never takes a lock. It does read them: a lock held by someone else shows as a warning on the session page
(*Apply will refuse until this is released*).

A lock PAAT left behind on the device (for example after the server restarted mid-push) has a `panlab:` comment.
The next push releases it first and writes `lock-stale-released`. To clear another admin's lock by hand, use the
device: **Panorama/Device → Config Lock / Commit Lock** in the GUI, or `request config-lock remove` /
`request commit-lock remove admin <name>` in the CLI (superuser).

## Troubleshooting

| What you see | What to try |
| --- | --- |
| "Panorama: dry run only" and no real push | The customer is not opted in. Use the plan's CLI, or confirm `allow_live_panorama_push` is on and that `/etc/paat/customers/<name>.yaml` is not turning it off. |
| Push refused for a backup-built change set | Recreate the plan from a live export. |
| Commit-all fails, Panorama commit succeeded | The candidate is already committed. Read the job details on Panorama (`CommitAll`). Fix the validation error, then push again. Do not keep editing on the firewall locally. |
| "Zone of type unknown" on the firewall | The policy reached the device before the zones in the template stack did. Push the template stack first, confirm zones in `pushed-template`, then push the device group. |
| Verification says rules are missing | Look at `show config pushed-shared-policy` on a managed firewall. Local `running` xpaths often do not show Panorama-pushed rules. |
| Device is upgrading or rebooting | Wait, then retry the same commit or push. Do not invent a new design in the middle of an upgrade. |
| "another administrator holds a lock" | Someone is editing or committing on the device. Ask them to finish, or clear the lock on the device (see Commit and config locks). Then press Apply again; the session is still prepared. |
| "Prepare refused: outside the change window" | Wait for the window shown on the page, or ask a platform admin to override with a reason. |
| "PAAT lock on ... is held by" | Another PAAT push to the same device is running. Wait for it, then retry. |
| Rollback kept an object | Something else still references it. That is intentional. The report lists kept objects. |



## Which device is this? Hostname and serial

The push pages lead with what the device itself reports (`show system info`):
**`HOSTNAME · SN serial`**, with the profile target name in small grey text
(or `[brackets]` in the dropdown, reports and audit log). Page headings read
**Customer: <name>**.

- The **Target** list shows what each device last reported, or
  `fw-1 · hostname unknown · SN unknown` (profile name first) if it has not
  been read yet.
- **Prepare** reads the hostname and serial again (read-only), shows them on
  the session page, writes them to the audit log (`device-identity (prepare)`)
  and into the push report ("Device (as it reported itself)").
- **Apply** and **Rollback** ask you to type the **hostname the device
  reports** (the serial when the hostname is unknown or not unique). They read
  the identity again and refuse, writing nothing, if a different serial
  answers.
- If the hostname cannot be read, the session page shows a yellow
  "Could not read the hostname" box and falls back to the target name. Check
  the device itself before you apply.
- The CR change plan lists every profile device with the hostname and serial
  it last reported, near the top.
- The audit log has a **Device (hostname, serial)** column.

