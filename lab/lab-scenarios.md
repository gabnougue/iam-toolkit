# Lab Scenarios — IAM Misconfiguration Catalog

This document catalogues every IAM misconfiguration intentionally introduced by
[seed-test-users.ps1](seed-test-users.ps1). For each scenario it documents the real-world
context, the threat model, which detection script surfaces it, and the expected
remediation.

The lab is designed so that **the same principal often appears in two, three or even all four reports**.
Those cross-vector findings are the highest-priority items in any real audit — they tell
you that multiple controls failed on the same identity.

## How to use this document

1. Run `seed-test-users.ps1` against your `lab.local` domain.
2. Run the detection scripts (see the validation walkthrough at the bottom).
3. Open each CSV alongside the relevant scenario section here to interpret the findings.
4. For client-facing work: this catalogue is the source material for explaining "what we
   look for and why" in scoping conversations.

## Narrative calibration (26 August 2026 lab run)

The first real lab run surfaced a hard AD constraint that reshapes several scenarios
below: **three attributes cannot be backdated via LDAP writes** regardless of caller
privilege — `whenCreated` (schema-protected), `lastLogonTimestamp` (owned by the SAM),
and `pwdLastSet` (accepts only 0 / -1). The seed keeps the `InactiveDays` marker for
pedagogical intent, but every seeded account observably appears as **never
authenticated**, and `PasswordAge` is uniform across seeded accounts.

The lab therefore does not demonstrate "inactive since 400 days" as an observable
signal. What it demonstrates is: privileged accounts and service accounts that **were
never used since their creation and yet hold Domain Admin / Backup Operators plus
PasswordNeverExpires** — a finding at least as damning in an audit, because nobody knows
what those accounts are for, nobody watches them, and the credentials could have been
compromised at provisioning and never noticed.

Scenarios below have been rewritten to reflect this reality. The threat models remain
identical — only the observable signal changes from "N days idle" to "never
authenticated since creation".

### A criterion that matches 100% of the perimeter is not a criterion

The 27 August re-run confirmed the point: `inactive.csv` returns **every enabled
account** in the lab (28 rows out of 31 — all users minus the 3 disabled; 32 out of 35
since the Kerberoasting fixtures were added; 35 out of 38 since the ACL fixtures,
measured 29-Nov-2026). That is not
a symptom of a dormant estate; it is a symptom of the observable being uniform across
the seeded surface. **In a real audit, an inactivity column that surfaces the entire
perimeter means the directory-side data is not exploitable** — typical causes: a
freshly migrated tenant where `lastLogonTimestamp` has not yet caught up, replication
broken, `msDS-LogonTimeSyncInterval` misconfigured, or a truly dormant window that
pre-dates the retention of authentication logs. The next step then is not "everyone is
dormant, disable them all" but to walk to the authentication telemetry (event 4624
across DCs, sign-in logs, whatever the environment exposes) and treat the directory
column as noise.

The lab preserves this reality: `inactive.csv` is retained as a data source but the
prioritisation happens on the intersection with `privileged.csv` and `pne.csv`, not on
the inactivity column alone.

---

## Scenario 1 — Stale Domain Admin

**Persona**: `mlefevre` (Marc Lefevre, OU=IT)

**Configuration in the lab**:
- Direct member of `Domain Admins`
- Seed intent: inactive 180 days. Observable: never authenticated since creation
  (`lastLogonTimestamp` is SAM-owned and cannot be backdated via LDAP — see the
  calibration note at the top of this document).
- Account enabled

**Real-world context**: the IT manager who left the company six months ago and whose
account was never disabled. Sometimes a deliberate "break-glass" account that nobody
remembers documenting. Sometimes the result of an off-boarding ticket that closed without
the AD step actually being performed.

**Threat model**: the account holds full domain administrative rights, **and** nobody is
watching for activity on it. If the credentials leak (laptop never recovered, password
reused on a now-breached SaaS, phishing of the ex-employee's personal email), the
attacker has unmonitored DA. Detection of misuse depends on logon telemetry that nobody
reviews because "that account isn't supposed to be used."

**Detection**:
- `Get-PrivilegedUsers.ps1` → row `mlefevre, Domain Admins, Direct, user, Enabled=true, AdminCount=1`
- `Get-InactiveUsers.ps1 -IncludeNewlyCreated` → surfaces near the top (AdminCount=1
  sort priority), `LastLogon = Never`

**Cross-vector**: 2 reports — this is the canonical "stale-priv" finding pattern.

**Remediation**: disable the account immediately, then audit recent logon events from
every DC for any sign of recent use. Rotate any service-account or shared credentials
the user had access to.

---

## Scenario 2 — Legacy Sysadmin (Triple Finding)

**Persona**: `sysadmin-legacy` (OU=IT)

**Configuration in the lab**:
- Direct member of `Backup Operators`
- `PasswordNeverExpires = true`
- Seed intent: inactive 250 days, password 900 days old. Observable: never authenticated
  since creation, `PasswordAge = ~0` (see calibration note).

**Real-world context**: the admin account from when the domain was first deployed.
Probably created with `sysadmin / sysadmin` or similar, granted broad rights "until we
finish migrating," never decommissioned. Often shared among the original deployment
team.

**Threat model**: `Backup Operators` membership grants `SeBackupPrivilege` on domain
controllers, which is sufficient to read `NTDS.dit` and the `SYSTEM` registry hive. From
there the attacker extracts the `krbtgt` hash offline and forges Golden Tickets — full
forest compromise without ever touching a DA account. In the real-world archetype
this is compounded by a long-standing password (likely present in old credential
dumps) and by inactivity (nobody watching). In the lab the observable is more
severe: **the account was never used since creation** yet holds Backup Operators —
its purpose is unknown, its provisioning credentials are theoretically still valid.

**Detection**:
- `Get-PrivilegedUsers.ps1` → `sysadmin-legacy, Backup Operators, Direct`
- `Get-InactiveUsers.ps1 -IncludeNewlyCreated` → AdminCount=1, `LastLogon = Never`
- `Get-PasswordNeverExpires.ps1` → AdminCount=1, `PasswordAge = ~0` (uniform across
  seeded PNE accounts in this lab)

**Cross-vector**: **3 reports** — the "everything's wrong" tier. In a real audit, this
is page-one of the report.

**Remediation**: rotate the password immediately (twice if `Backup Operators` membership
gave access to `krbtgt`-relevant data — see krbtgt-rotation guidance), then disable
the account. Replace with named admin accounts that go through PIM/JIT access for
backup operations.

---

## Scenario 3 — Service Account With Domain Admin (Kerberoasting Prime Target)

**Persona**: `svc-backup` (OU=Service Accounts)

**Configuration in the lab**:
- Direct member of `Domain Admins`
- `PasswordNeverExpires = true`
- Seed intent: 1100-day-old password (Kerberoastable with unlimited crack time).
  Observable: `PasswordAge = ~0` in the lab (see calibration note); the threat model
  below still holds because the *architectural* misconfiguration (svc account +
  DA + PNE) is what the audit is meant to flag.
- SPN `MSSQLSvc/bkp-sql01.lab.local:1433`, set by the seed through the
  `servicePrincipalName` attribute.
- `msDS-SupportedEncryptionTypes = 0x04` (RC4 only): the service ticket an attacker
  requests is RC4-encrypted, the fastest case to crack offline.
- With an SPN, DA membership and a non-rotating password, `svc-backup` is literally
  Kerberoastable in the lab: it is the worst case `Get-KerberoastableAccounts.ps1`
  grades **Critical**. The other encryption-type branches are covered by four
  unprivileged fixtures (Scenario 15).

**Real-world context**: "the backup vendor's documentation said the service account
needs `Domain Admin` rights," nobody pushed back, the account was created in 2022 and
never reviewed. Variant: an internal script that "needs admin" because the original
author didn't want to figure out granular delegation.

**Threat model**: this is the **single most exploited path in mid-market AD breaches**.
The service account exposes a Service Principal Name (SPN) so Windows services can
authenticate to it. Any authenticated user — including an attacker who phished a
help-desk laptop — can request a TGS for that SPN. The returned ticket is encrypted with
a derivation of the account's password, which the attacker takes offline and cracks at
leisure. Because `PasswordNeverExpires` is set, the cracked password remains valid
indefinitely; the attacker can return months later and use it directly to authenticate
as `Domain Admin`.

This is **Kerberoasting**. It is the reason every modern AD security baseline says
service accounts must not hold DA rights and must rotate passwords.

**Detection**:
- `Get-PrivilegedUsers.ps1` → `svc-backup, Domain Admins, Direct, user, AdminCount=1`.
  Naming pattern (`svc-*`) is the human-readable signal that this is a service account
  in DA, not a person.
- `Get-PasswordNeverExpires.ps1` → surfaces at the top of the privileged tier (AdminCount=1),
  `PasswordAge = ~0` in the lab (uniform across seeded PNE accounts; in a real audit the
  age would be measured in years)
- `Get-KerberoastableAccounts.ps1` → `Critical, svc-backup, EncryptionType = RC4,
  SupportedEncryptionTypesRaw = 4`, first row of the report. Requires SDProp to have
  set `adminCount = 1` (lab-setup.md, Step 10); before that the row reads `Medium`.

**Cross-vector**: 3 reports — privileged membership, a non-rotating password, and an
RC4 service ticket anyone can request. Read together, they say "any domain user is one
offline cracking run away from Domain Admin".

**Remediation** (in order of preference):
1. Migrate to a Group Managed Service Account (gMSA). Automatic 30-day rotation,
   no SPN-to-cleartext path.
2. If migration is impossible (vendor product locked to a specific account):
   - Replace `Domain Admins` membership with the narrowest delegated permission set
     that actually works (e.g., specific OU-level write rights).
   - Remove `PasswordNeverExpires`, enforce rotation via a PAM/vault product that owns
     the account.
   - Set a long, randomly generated password (>=25 chars) to make Kerberoasting
     cracking infeasible in practice.

---

## Scenario 4 — Worst Case: Dormant Privileged Service Account

**Persona**: `svc-legacy` (OU=Service Accounts)

**Configuration in the lab**:
- Direct member of `Domain Admins`
- `PasswordNeverExpires = true`
- Seed intent: inactive 400 days, password 1400 days old. Observable in the lab:
  **never authenticated since creation**, `PasswordAge = ~0` (see calibration note).
- The observable is arguably *worse* than the intent: an account created in a
  privileged group that has *never authenticated* raises a question the "inactive
  for 400 days" narrative does not — "what was this account provisioned for, and was
  its initial password ever known outside the provisioning workflow?"

**Real-world context**: the service this account supported was decommissioned years
ago. The application owner left. Nobody owns the account anymore, so nobody dares
delete it "in case something breaks." Or — the lab-flavour variant — an account
provisioned for a project that was cancelled before rollout, but the identity request
had already granted DA and PNE for "we need it before Friday" reasons.

**Threat model**: combines every other scenario.
- Same Kerberoasting path as Scenario 3 as soon as an SPN is set on it (the lab
  leaves `svc-legacy` without one; `svc-backup` carries the Kerberoasting case).
- Nobody would notice if it were used — operational blind spot.
- Forgotten = unmonitored = a potential persistence mechanism for an attacker who has
  already compromised the environment.
- Provisioning-time credential exposure: whoever set the initial password (helpdesk
  template? ticket attachment? Slack DM?) still knows it, and it has never rotated.

**Detection**: **three of the four reports** — inactive, privileged and PNE. It does not
appear in the Kerberoasting report: `svc-legacy` carries no SPN (see Scenario 3 for the
privileged account that does).
- `Get-PrivilegedUsers.ps1` → `Direct, Domain Admins, AdminCount=1`
- `Get-InactiveUsers.ps1 -IncludeNewlyCreated` → top of report, `LastLogon = Never`
- `Get-PasswordNeverExpires.ps1` → top of privileged tier, `PasswordAge = ~0`

The intersection of the three account-hygiene CSVs (inactive, privileged, PNE), joined
on SamAccountName, is the audit's
highest-severity findings list. This persona is the worked example for that join.

**Remediation**: disable immediately. Investigate why it remained enabled — the gap in
the off-boarding/decommission process is the underlying finding. Document an account
ownership matrix so the next svc-legacy is impossible.

---

## Scenario 5 — Stale Executive with PasswordNeverExpires

**Persona**: `ccfo` (Catherine CFO, OU=Management)

**Configuration in the lab**:
- No protected-group membership (`AdminCount = 0`)
- `PasswordNeverExpires = true`
- Seed intent: inactive 100 days, password 600 days old. Observable in the lab:
  never authenticated since creation, `PasswordAge = ~0` (see calibration note).

**Real-world context**: executive who travels constantly, uses a personal laptop for
most work, rarely touches the corporate AD-joined environment. IT enabled `PNE` "for
convenience" so password expiry doesn't lock them out at a critical moment. Nobody
revisits the decision.

**Threat model**: lower severity than a privileged account but still significant.
Executive accounts are prime targets for Business Email Compromise (BEC) and social
engineering. The 600-day-old password may exist in past credential dumps; the executive
likely reused some variant of it elsewhere. The infrequent logon means a hostile
session would not be quickly noticed.

**Detection**:
- `Get-InactiveUsers.ps1 -IncludeNewlyCreated` → mid-report (`AdminCount = null`)
- `Get-PasswordNeverExpires.ps1` → mid-report

**Cross-vector**: 2 reports — non-privileged but still worth flagging because the
combination raises the risk.

**Remediation**: remove `PNE`, enforce strong MFA on the account, document the expected
usage pattern so deviations are detectable.

---

## Scenario 6 — Provisioning Ghost (Never Logged In)

**Personas**: `cstein` (OU=IT), `jthomas` (OU=HR), `svc-print` (OU=Service Accounts)

**Configuration in the lab**:
- Enabled, no group memberships (or minimal)
- `lastLogonTimestamp` = null
- `pwdLastSet` = today (account created today, never used)

**Real-world context**: the joiner-mover-leaver pipeline created the account, but the
person never started (offer rescinded, new role chosen, project cancelled) or the
service was never deployed. The account stays enabled because nobody owns the cleanup.

**Threat model**: individually low risk. **Cumulatively**, large numbers of never-used
accounts are a symptom of a broken provisioning process and a measurable inflation of
the attack surface. Every ghost account is a potential foothold; the password is whatever
was set at provisioning (often a predictable template like `Welcome2026!`).

Service-account variants (`svc-print`) are slightly higher priority: a never-used
service account suggests either a misconfigured deployment (the service won't start) or
a service that was abandoned mid-rollout.

**Detection**:
- `Get-InactiveUsers.ps1 -IncludeNewlyCreated` → LastLogon = "Never". Without
  `-IncludeNewlyCreated`, all three are filtered out as too-young — see Scenario 7.

**Remediation**: review against HR/IT records. Onboard the person if they are still
expected, or disable the account. Strengthen the off-boarding pipeline to include an
automated "never-logged-in after N days" sweep.

---

## Scenario 7 — Too-Young Account (Negative Test)

**Persona**: `ldubois` (Lucas Dubois, OU=IT)

**Configuration in the lab**:
- Enabled, no group memberships
- `lastLogonTimestamp` = null
- `whenCreated` = today (cannot be backdated — `whenCreated` is schema-protected
  with `NO_USER_MODIFY`)

**Real-world context**: an account created yesterday for a person starting Monday. It
has not logged on because the person has not started yet. This is **not a finding** and
the script must not flag it.

**Threat model**: none yet. Premature flagging would erode the auditor's credibility
("the report has noise — we'll ignore the next one too").

**Detection**:
- `Get-InactiveUsers.ps1` (no `-IncludeNewlyCreated`) → **excluded** by the
  `whenCreated > cutoff` filter. The expected behaviour.
- `Get-InactiveUsers.ps1 -IncludeNewlyCreated` → surfaces as `LastLogon = Never`. This
  is correct in the lab context where every seeded user has `whenCreated = today` and
  the operator explicitly opts to include them; it would surface as a finding in a
  post-migration audit too.

This persona is the **negative test** that validates the too-young filter works as
designed. In a normal run (no switch), `ldubois` does not appear. With the switch, it
does. The contrast demonstrates the filter behaviour to a reviewer.

**Remediation**: none — by design.

---

## Scenario 8 — Excessive Operator Privilege on a Business Role

**Persona**: `aceo` (Alex CEO, OU=Management)

**Configuration in the lab**:
- Direct member of `Account Operators`
- Otherwise normal (active, password rotation enabled)

**Real-world context**: an executive demanded admin access for some self-service
operation, IT pushed back, IT was overruled, IT compromised by granting `Account
Operators`. Variant: an Identity Manager role assignment was misconfigured and granted
the operator role instead of a read-only equivalent.

**Threat model**: `Account Operators` is one of the
**[AdminSDHolder protected groups](https://learn.microsoft.com/windows-server/identity/ad-ds/plan/security-best-practices/appendix-c--protected-accounts-and-groups-in-active-directory)** — within an hour of being added, the user's `adminCount`
is set to `1` and their ACL is propagated by SDProp. They can:
- Create, modify, and delete user/group/computer objects that are not themselves in the
  protected set.
- Modify membership of non-protected groups, which often includes operationally
  important ones (e.g., custom IT groups, GPO-scoping groups).

This is enough to pivot to a Domain Admin position in many environments by:
1. Creating a new user.
2. Adding that user to a non-protected group that has write access to the OU containing
   privileged users via a misconfigured delegation.
3. Resetting a DA password via that delegation.

**Detection**:
- `Get-PrivilegedUsers.ps1` → `aceo, Account Operators, Direct, AdminCount=1`. The
  `OU=Management` location is the auditor's contextual cue that this is a business role
  with unexpected admin privilege.

**Remediation**: revoke the membership. Implement a Privileged Identity Management
solution (or the equivalent) so admin role requests are auditable, time-bound, and
justified per-instance rather than standing.

---

## Scenario 9 — Shadow Privilege via Nested Custom Group

**Personas**: `GG-IT-Admins` (group) containing `jadams` and `mlefevre`, nested in
`Domain Admins`.

**Configuration in the lab**:
- `GG-IT-Admins` is a Global Security group in OU=IT.
- `GG-IT-Admins` is itself a member of `Domain Admins`.
- Users `jadams` and `mlefevre` are direct members of `GG-IT-Admins` (and also direct
  in DA for this lab — in production typically only the nesting exists).

**Real-world context**: IT created a "team" group for convenience: every IT hire is
added to `GG-IT-Admins` and inherits the standard IT permissions. Once upon a time
someone needed `DA` rights to do something quickly, nested `GG-IT-Admins` in `DA`
"temporarily," forgot to undo it. Two years later, every IT hire is implicitly DA from
day one.

**Threat model**: **shadow privilege escalation**. Adding a user to `GG-IT-Admins` looks
like a routine, low-stakes change in a ticket — and it bypasses any change control around
DA membership. The org's DA membership review process inspects DA directly and sees a
short list (the nested group); it does not inspect the contents of the nested group.

This is one of the most common findings in real audits because the team that owns the
nested group is rarely the same team that owns DA.

**Detection**:
- `Get-PrivilegedUsers.ps1` → one row per (account, group). `MembershipType` reads
  `Direct` because `jadams` and `mlefevre` are also direct members of DA (lab quirk —
  production would usually show pure Nested). The nested path is no longer lost behind
  that `Direct`: the `MembershipPaths` column lists every path and `PathCount` counts
  them. Values **measured 28-Nov-2026** (the column was added after the 27-Nov-2026 run;
  the 16 rows are unchanged):

  | Account    | GroupName        | MembershipPaths                                     | PathCount |
  |------------|------------------|-----------------------------------------------------|:---------:|
  | `jadams`   | `Domain Admins`  | `Direct; via GG-IT-Admins`                          | 2 |
  | `mlefevre` | `Domain Admins`  | `Direct; via GG-IT-Admins`                          | 2 |
  | `jadams`   | `Administrators` | `via Domain Admins; via Domain Admins > GG-IT-Admins` | 2 |
  | `mlefevre` | `Administrators` | `via Domain Admins; via Domain Admins > GG-IT-Admins` | 2 |

  For comparison, accounts with a single path: `svc-backup` and `svc-legacy` read
  `via Domain Admins` (1) on `Administrators`; `labadmin` reads `Direct` (1) on
  `Domain Admins`.

  The clearest example of the column is `labadmin` on `Administrators` (measured
  28-Nov-2026): `Direct; via Domain Admins; via Enterprise Admins`, `PathCount = 3`.
  One account, one row, three memberships to remove before the privilege is gone.

  `PathCount = 2` is the remediation signal: removing `jadams` from DA alone leaves the
  privilege in place through `GG-IT-Admins`, and the next audit shows the same row as
  `Nested`. Every path has to be cut.

**Remediation**: flatten the nesting. Either remove `GG-IT-Admins` from `Domain Admins`
and require direct DA membership with an approval workflow, or split the group into
"members who actually need DA" and "members who do not."

---

## Scenario 10 — Empty / Orphan Groups

**Personas**: `GG-Empty-Legacy` and `GG-Orphan-2018` (both in OU=IT, both with zero
members).

**Configuration in the lab**:
- Created with descriptive `Description` indicating their legacy / orphan nature.
- Zero members.

**Real-world context**: groups created for projects that ended, for team reorgs that
happened years ago, for vendor migrations completed long since. Nobody owns them,
nobody deletes them.

**Threat model**: mostly hygiene. **But** the risk surface is:
1. Empty groups frequently still hold ACLs on file shares, SharePoint sites, or are
   scoped on GPOs. Adding any user to the group implicitly grants those rights.
2. Misleading names create social engineering vectors. An attacker who can manipulate
   group membership (Account Operators, delegated group manager) chooses a
   harmless-looking orphan group whose name suggests a normal team — e.g.,
   `GG-Backup-Operators-Team`, the cousin of our `GG-Backup-Operators-Team` in
   Scenario 11.

**Detection**: the current toolkit does **not** include a dedicated empty-group
detector. `Get-PrivilegedUsers.ps1` will note empty privileged groups under `-Verbose`
but will not surface ordinary empty groups. This is a **known gap** to address in a
future iteration (Phase 2 candidate: `Get-OrphanGroups.ps1`).

**Remediation**: review the group's intended purpose and ownership. Delete if obsolete,
or assign an owner and document the purpose. Implement a quarterly orphan-group sweep
as a recurring control.

---

## Scenario 11 — Nested Privilege via Service-Team Group

**Personas**: `GG-Backup-Operators-Team` (group) containing `svc-sql`, nested in
`Backup Operators`.

**Configuration in the lab**:
- `GG-Backup-Operators-Team` is in OU=Service Accounts.
- `svc-sql` is direct member of both `Backup Operators` and `GG-Backup-Operators-Team`.

**Real-world context**: a team owns multiple backup-related services. Rather than
adding each service account directly to `Backup Operators`, they created a team group.
Same pattern as Scenario 9 but applied to service accounts. Same risk: any future
service account dropped into the team group inherits Backup Operators (and therefore
the NTDS.dit extraction path).

**Threat model**: identical to Scenario 2's underlying threat (`Backup Operators`
ability to extract `NTDS.dit`), but the nesting structure hides which principals
ultimately hold the privilege. A reviewer inspecting `Backup Operators` membership sees
one group; they have to walk into the group to see the actual accounts.

**Detection**:
- `Get-PrivilegedUsers.ps1` → one row `svc-sql, Backup Operators`, `MembershipType =
  Direct` (in this lab `svc-sql` is both a direct and a nested member). The intermediate
  group no longer has to be found by inspecting `Backup Operators` by hand: the row
  carries both paths. **Measured 28-Nov-2026**:
  `MembershipPaths = Direct; via GG-Backup-Operators-Team`, `PathCount = 2`. Removing
  the direct membership alone would leave `svc-sql` in `Backup Operators` through the
  team group.

**Remediation**: same as Scenario 9 — flatten where possible, or formalise the team
group as a managed object (owner, justification, review cadence).

---

## Scenario 12 — Non-Privileged User with PasswordNeverExpires

**Persona**: `rmills` (Robert Mills, OU=IT)

**Configuration in the lab**:
- Standard user, no admin role
- `PasswordNeverExpires = true`
- `PasswordAge = ~0` in the lab (uniform across seeded PNE accounts — see calibration
  note). The scenario's narrative assumes a real 2-year-old password.

**Real-world context**: a user complained about password reset prompts, escalated,
helpdesk enabled `PNE` "just for them." Variant: an application required a static
password and the user's account was repurposed to hold that password.

**Threat model**: a 2-year-old password is statistically likely to appear in some
credential dump or have been reused on a now-breached personal account. The risk is
proportional to the user's effective access — `rmills` is in IT, which usually means
non-trivial access to file shares, business systems, perhaps source repositories.

Standalone this is a moderate finding; the higher-priority cousin is when `PNE` is set
on accounts with `AdminCount = 1` (Scenarios 2, 3, 4).

**Detection**:
- `Get-PasswordNeverExpires.ps1` → mid-report (`AdminCount = null`, `PasswordAge = ~0`
  in the lab — see calibration note)

**Remediation**: revoke `PNE`, force a password change at next logon, document the
business reason if `PNE` is genuinely required (rare).

---

## Scenario 13 — Disabled Accounts (Negative Test)

**Personas**: `jsmith`, `rpark`, `wlegacy` (all OU=Disabled Users)

**Configuration in the lab**:
- `Enabled = false`
- `wlegacy` is a former Domain Admins member **whose `PasswordNeverExpires` flag was
  never removed at off-boarding** — the account was disabled and its group membership
  stripped, but the UAC bit survived the process.

**Real-world context**: former employees, properly off-boarded. Kept disabled for audit
trail or for the retention period mandated by HR/legal. The `wlegacy` variant is the
common incomplete off-boarding: the ticket checklist covers "disable" and "remove from
groups" but not "reset the account flags", so the PNE bit persists indefinitely on a
dormant object.

**Threat model**: none for active exploitation while the account stays disabled —
disabled accounts cannot authenticate. The risk is **re-enablement**: if the account is
ever reactivated (helpdesk mistake, a "we need this back for the audit" request, an
attacker with Account Operators rights), it comes back with a non-expiring password
that nobody has rotated since the employee left. The hygiene question — delete, or move
to a deletion-pending OU after retention — is a policy call, not a detection-script one.

**Detection**:
- `Get-InactiveUsers.ps1` → excluded by the `Enabled = true` filter (negative test —
  correct behaviour).
- `Get-PrivilegedUsers.ps1` → `wlegacy` is no longer in any privileged group (the lab
  simulates an off-boarding where group membership was removed before disabling), so
  does not appear. Negative test — correct behaviour.
- `Get-PasswordNeverExpires.ps1` → excluded by default. **With `-IncludeDisabled`,
  `wlegacy` surfaces**, alongside the built-in `Guest` account (also disabled and
  PNE-flagged by default in a fresh domain). This is the positive test that makes
  `-IncludeDisabled` demonstrable in the lab rather than merely executable.

The default behaviour is correct: the auditor's report does not waste lines on accounts
that cannot authenticate. The `-IncludeDisabled` pass is the deliberate second look —
run it when the engagement scope includes off-boarding-process review, which is exactly
where `wlegacy` is the finding.

---

## Scenario 14 — Must-Change-At-Next-Logon (Configuration Edge Case)

**Persona**: `ptaylor` (Patricia Taylor, OU=IT)

**Configuration in the lab**:
- Enabled, `ChangePasswordAtLogon = true` (which sets `pwdLastSet = 0`)
- No other anomalies

**Real-world context**: helpdesk just reset the password and required the user to
change it at next logon. Or: a new hire whose account was created with the must-change
flag.

**Threat model**: not a finding by itself. **But** it is a hygiene case worth surfacing
because:
1. If combined with `PasswordNeverExpires = true`, it is a configuration contradiction
   (the must-change flag is satisfied at next logon, but `PNE` then prevents further
   rotation — a confusing state to a future reviewer).
2. A long-standing `pwdLastSet = 0` (months without anyone logging in to change it)
   suggests the password reset was never used → unused account.

**Detection**:
- `Get-PasswordNeverExpires.ps1` → for `ptaylor`, this script returns **no row**: the
  `ChangePasswordAtLogon` flag alone does not put an account in this report, only the
  `DONT_EXPIRE_PASSWORD` UAC bit does, and `ptaylor` does not carry it. `ptaylor` is
  therefore the *mechanism* reference for `pwdLastSet = 0`, not an occurrence in the
  output.
- The `PasswordAge = null` sort branch **is** exercised in the lab — by the built-in
  **`Guest`** account when `-IncludeDisabled` is passed. `Guest` is disabled, carries
  `PasswordNeverExpires`, and has `pwdLastSet = 0` (no password ever set), so its row
  comes back with both `PasswordLastSet` and `PasswordAge` empty and sorts below every
  row with a known age. Confirmed on the 10-Sep-2026 test session.

**Reading an empty `PasswordLastSet` / `PasswordAge` pair**: this is not missing data
or a script error. It is the signal that `pwdLastSet = 0` on the object — the account
is awaiting its first authenticated logon and no password has been chosen yet. An
auditor who dismisses the empty cells as a tooling glitch loses the finding. See the
`.NOTES` of `Get-PasswordNeverExpires.ps1` for the audit-side interpretation when the
empty pair is combined with `PasswordNeverExpires = true`.

**Remediation**: no action unless `pwdLastSet = 0` persists for an extended period, in
which case treat as a never-used-after-reset finding.

---

## Scenario 15 — Kerberoasting Exposure Graded by Encryption Type

**Personas**: `svc-web`, `svc-mixed`, `svc-default`, `svc-modern`, `svc-rc4aes`,
`svc-nocipher` (all OU=Service Accounts, no privileged group), alongside `svc-backup`
from Scenario 3. `svc-rc4aes` and `svc-nocipher` were added by the seed of
December 2026.

**Configuration in the lab**: each account carries one SPN in `lab.local` and a
different `msDS-SupportedEncryptionTypes` value, so that every branch of the
decoding and severity grading in `Get-KerberoastableAccounts.ps1` is exercised:

| Account        | SPN                                   | Encryption types                | EncryptionType   | Severity, default posture (Unknown) | Severity, `-DcRc4Posture Protected` |
|----------------|---------------------------------------|---------------------------------|------------------|-------------------------------------|-------------------------------------|
| `svc-backup`   | `MSSQLSvc/bkp-sql01.lab.local:1433`   | `0x04` — RC4 only               | `RC4`            | Critical (Domain Admins)            | Critical                            |
| `svc-web`      | `HTTP/intranet.lab.local`             | `0x04` — RC4 only               | `RC4`            | Medium                              | Medium                              |
| `svc-rc4aes`   | `HTTP/keytab-app.lab.local`           | `0x24` — RC4 + AES session keys | `RC4`            | Medium                              | Medium                              |
| `svc-mixed`    | `MSSQLSvc/app-sql01.lab.local:1433`   | `0x1C` — RC4 + AES              | `RC4+AES`        | Medium                              | **Low**                             |
| `svc-nocipher` | `HTTP/session-only.lab.local`         | `0x20` — session-key bit only   | `NoTicketCipher` | Medium                              | **Low**                             |
| `svc-default`  | `HTTP/legacy-app.lab.local`           | attribute absent                | `NotConfigured`  | Medium                              | **Low**                             |
| `svc-modern`   | `HTTP/portal.lab.local`               | `0x18` — AES only               | `AES`            | Low                                 | Low                                 |

`Rc4Basis` is `Attribute` for the four accounts graded on their attribute alone, and
`DcPosture:<posture>` for `svc-mixed`, `svc-nocipher` and `svc-default`, whose grade
follows the DC posture (measured on lab.local, 2 January 2027, under the three
postures).

The seed writes these attributes and nothing else: it requests no ticket and runs no
attack. The SPN host names do not need to exist — an SPN is a string the KDC maps to
an account.

**Real-world context**: service accounts accumulate SPNs over years of application
deployments, and almost none of them have `msDS-SupportedEncryptionTypes` set
explicitly — `svc-default` is the most common case in production, not the exception.
`svc-mixed` is what an incomplete AES migration looks like: AES was added, RC4 was
never removed.

**Threat model**: identical to Scenario 3 without the privilege. Any domain user can
request a ticket for each of these SPNs and attack it offline. The encryption type
sets how long that takes — hours for RC4, far longer for AES, unless the password is
weak. Without privilege, a cracked password yields only what the service account can
reach (typically the application's data), hence Medium / Low rather than Critical.

**Detection**: `Get-KerberoastableAccounts.ps1` — the six rows above, below
`svc-backup`. Inside a tier the oldest password comes first, then `SamAccountName`:
under the default posture, `svc-default`, `svc-mixed`, `svc-web` (27 November) then
`svc-nocipher`, `svc-rc4aes` (12 December) in the Medium tier; under `Protected`,
`svc-web`, `svc-rc4aes` in Medium and `svc-default`, `svc-mixed`, `svc-modern`,
`svc-nocipher` in Low.

**Ticket types observed** (27-Nov-2026, defensive check: service tickets requested
with `klist get` from a standard Windows client on the DC, cross-checked against the
4769 events. `klist` and 4769 agree):

| Account       | `msDS-SupportedEncryptionTypes` | Ticket issued        |
|---------------|---------------------------------|----------------------|
| `svc-backup`  | `0x04`                          | RC4 (`0x17`)         |
| `svc-web`     | `0x04`                          | RC4 (`0x17`)         |
| `svc-mixed`   | `0x1C`                          | AES256 (`0x12`)      |
| `svc-default` | absent                          | AES256 (`0x12`)      |
| `svc-modern`  | `0x18`                          | AES256 (`0x12`)      |

**Client restricted to RC4** (29 December 2026, point 5b of the script's Validation
status; session runbook [sessions/2026-12-rc4-5b.md](sessions/2026-12-rc4-5b.md)).
Member server `SRV01` (20348.6019) with the local policy *Configure encryption types
allowed for Kerberos* set to RC4 only, tickets requested by an unprivileged account,
KDC `DC01` at 20348.5873 with no `DefaultDomainSupportedEncTypes`:

| Account        | `msDS-SupportedEncryptionTypes` | Standard client (14 Dec)          | RC4-only client (29 Dec)                  | KDCSVC (System log) |
|----------------|---------------------------------|-----------------------------------|-------------------------------------------|---------------------|
| `svc-backup`   | `0x04`                          | RC4                               | RC4                                       | —                   |
| `svc-web`      | `0x04`                          | RC4                               | RC4                                       | —                   |
| `svc-rc4aes`   | `0x24`                          | RC4, AES256 session key           | RC4                                       | —                   |
| `svc-mixed`    | `0x1C`                          | AES256                            | **AES256 ticket, RC4 session key**        | —                   |
| `svc-modern`   | `0x18`                          | AES256                            | refused (4769 failure `0xE`)              | 208, Error          |
| `svc-default`  | absent                          | AES256                            | refused (4769 failure `0xE`)              | 203, Error          |
| `svc-nocipher` | `0x20`                          | AES256                            | refused (4769 failure `0xE`)              | 203, Error          |

What the measurements changed:

- The KDC picks the **ticket** cipher from the service account; the client's list
  only decides the session key. `svc-mixed` is therefore not RC4-crackable on this
  KDC, and `0x1C` is graded from the DC posture (Low under `Protected`). `0x24` still
  gives an RC4 ticket: `svc-rc4aes` stays Medium on its attribute.
- `0x20` alone is handled like an absent attribute (203, not 208): `NoTicketCipher`
  is graded exactly like `NotConfigured`.
- A refusal leaves a failed 4769 with `0xE` only because failure auditing was
  enabled (the default of a Server 2022 DC audits success only); KDCSVC 203 / 208
  are logged at level Error by `Microsoft-Windows-Kerberos-Key-Distribution-Center`.
- With `DefaultDomainSupportedEncTypes` forced to `0x1C` (31 December), `svc-default`
  was no longer refused but still got an AES256 ticket (RC4 session key); the KDC
  logged two 205 at level Warning. A value without AES was not tested.
- For the two RC4-only accounts, every legitimate ticket is `0x17`. An alert on 4769
  with type `0x17` is only discriminating once the account has been moved to AES.
- Limit: an `RC4+AES` account whose password predates the domain's move to the
  Windows Server 2008 functional level has no AES key and would get an RC4 ticket;
  LDAP does not show it.

**Remediation**: same order as Scenario 3 — remove SPNs nothing uses, migrate to a
gMSA, otherwise set `0x18` and reset the password to a long random value so AES keys
are regenerated.

---

## Scenario 16 — Domain Admin-Equivalent Rights Through Directory ACLs

**Personas**: `svc-sync`, `svc-dirsync` (OU=Service Accounts), `hd-legacy` (OU=IT). None
of them is a member of any group.

**Configuration in the lab**: the seed writes four Allow ACEs, no membership:

| Account       | Object                          | ACE                                                             | Measured (`Get-DangerousAdPermissions.ps1`, 29-Nov-2026) |
|---------------|---------------------------------|-----------------------------------------------------------------|---------------------------------------------|
| `svc-sync`    | domain root (`DC=lab,DC=local`) | `DS-Replication-Get-Changes` + `DS-Replication-Get-Changes-All` | 2 rows, Critical (DCSync)                   |
| `svc-dirsync` | domain root                     | `DS-Replication-Get-Changes` only                               | 1 row, Medium                               |
| `hd-legacy`   | `CN=AdminSDHolder,CN=System`    | `WriteDacl`                                                     | 1 row Critical on AdminSDHolder (`Source = Direct`) + 1 row Critical per SDProp-protected group (`Source = AdminSDHolder`) |

**Measured on 29 November 2026**, after SDProp was forced: 14 rows, 13 Critical and
1 Medium, all with `IsInherited = False`. `hd-legacy` appears on the 10
SDProp-protected groups among the 13 audited ones (Enterprise Admins, Schema Admins,
Enterprise Key Admins, Domain Admins, Key Admins, Administrators, Account Operators,
Server Operators, Print Operators, Backup Operators) with `Source = AdminSDHolder`,
and not on DnsAdmins, Cert Publishers or Group Policy Creator Owners, which SDProp
does not protect. The baseline run before the extended seed returned 0 rows on 15
audited objects, with 3 default ACEs set aside by the allowlist (lab-setup.md,
Step 9). The seed is idempotent on the ACLs: first run `AclUpdated = 4`, second run
`AclUpdated = 0`, `AclUnchanged = 4`.

Only two rights are exercised by these fixtures: the replication extended rights and
`WriteDacl`. The other rules of the detector (owner, `GenericAll`, `GenericWrite`,
`WriteOwner`, `WriteProperty` on `member`, Self-Membership, reset password) are
covered by its Pester tests only.

**Real-world context**:
- `svc-sync` — a former synchronisation tool (identity connector, old directory sync
  product) that was granted "Replicating Directory Changes" and "... All" to read
  password hashes, then decommissioned. The service is gone, the rights are not.
- `svc-dirsync` — an export tool that only needed the directory content: one
  replication right, without the secrets.
- `hd-legacy` — a helpdesk account given a right on AdminSDHolder "temporarily", to
  stop SDProp from reverting a delegation on an admin account. The fix outlived the
  incident.

**Threat model**:
- **DCSync** (`svc-sync`): whoever controls the account asks a DC to replicate any
  secret — `krbtgt` included — from any machine on the network. No code runs on the
  DC, no group changes, and the traffic is the DC-to-DC replication protocol. The
  account is Domain Admin in all but name, and appears in no membership report.
- **Replication without secrets** (`svc-dirsync`): the whole directory can be
  exported (accounts, groups, attributes, ACLs), password hashes excluded. Graded
  Medium: exposure, not control — but one right short of DCSync.
- **AdminSDHolder** (`hd-legacy`): SDProp copies the AdminSDHolder DACL to every
  protected group and account every 60 minutes of PDC uptime. `WriteDacl` there means
  `WriteDacl` on Domain Admins and on each of its members — grant yourself
  `WriteProperty` on `member`, add yourself to DA. Removing the ACE from Domain Admins
  achieves nothing: SDProp puts it back.

**Detection**:
- `Get-PrivilegedUsers.ps1` → nothing: no membership. `adminCount` stays unset on all
  three accounts. Measured: `privileged-users.csv` is byte-identical before and after
  the extended seed.
- `Get-InactiveUsers.ps1 -IncludeNewlyCreated` → the three accounts, among the
  non-discriminating rows. Nothing marks them out.
- `Get-CorrelatedRisks.ps1` → nothing: it does not read the ACL report yet (roadmap),
  and the three accounts trigger no rule. Measured: `correlated-risks.csv` is
  byte-identical before and after the extended seed; the three accounts are among the
  19 that trigger no rule. `PrivilegeLevel None` means "member of none of the audited
  groups", not "harmless".
- `Get-DangerousAdPermissions.ps1` → the rows in the table above. The `Source` column
  on the group rows points to AdminSDHolder: one cause, ten symptoms.

This is the scenario the detector exists for: Domain Admin-equivalent privilege that
every membership-based control misses.

**Remediation**:
- Remove the replication ACEs of `svc-sync` and `svc-dirsync` from the domain root
  (after confirming no live service uses them), then disable the accounts. For
  `svc-sync`, treat the `krbtgt` key as potentially exposed: two `krbtgt` password
  resets, spaced by the ticket lifetime.
- Remove the `hd-legacy` ACE **from AdminSDHolder**, then force SDProp: the copies on
  the protected groups disappear with it. Removing them group by group first is
  wasted work.
- Review the DACL of the domain root and of AdminSDHolder after any change of
  synchronisation or helpdesk tooling: these two objects carry the delegations that
  outlive their reason.

---

## Scenario 17 — Localised Domain Controller (Group Names Not in English)

**Status**: **run on lab.local on 3 December 2026** (Windows Server 2022, Windows
PowerShell 5.1.20348). Every value below is measured, and matched the values computed
beforehand from the sample results. The first attempt failed at step 2, and that
failure is a result of the scenario, not an incident: see "Why Backup Operators keeps
its CN" below.

**Personas**: no new account. The scenario renames four existing groups to their
real French names with `lab/Set-LabLocalizedGroupNames.ps1`:

| SID                  | English name        | French name (lab)                    | Renamed          |
|----------------------|---------------------|--------------------------------------|------------------|
| `<domain SID>-512`   | `Domain Admins`     | `Admins du domaine`                  | sAMAccountName + CN |
| `S-1-5-32-551`       | `Backup Operators`  | `Opérateurs de sauvegarde`           | sAMAccountName only |
| `<domain SID>-519`   | `Enterprise Admins` | `Administrateurs de l'entreprise`    | sAMAccountName + CN |
| `<domain SID>-518`   | `Schema Admins`     | `Administrateurs du schéma`          | sAMAccountName + CN |

**Why Backup Operators keeps its CN.** Measured on lab.local, 3-Dec-2026: its
`systemFlags` is `0x8C000000` (DISALLOW_DELETE | DOMAIN_DISALLOW_RENAME |
DOMAIN_DISALLOW_MOVE) and `Rename-ADObject` fails with "A system flag has been set on
the object and does not allow the object to be moved or renamed" — after the
accented `sAMAccountName` had been accepted. That first run (three-group version of
the script, groups processed in order) left Domain Admins fully renamed, Backup
Operators half-renamed (French `sAMAccountName`, English CN, `systemFlags =
-1946157056` read back) and Enterprise Admins untouched. `-Revert` restored that
state (`Renamed = 2`, `Unchanged = 1`), then `Unchanged = 3`: the revert works by SID
and on each name separately, which is what made a half-renamed group recoverable. The script now reads `systemFlags` and,
when `FLAG_DOMAIN_DISALLOW_RENAME` (0x08000000) is set, renames the `sAMAccountName`
only and says so: `CN locked by systemFlags: sAMAccountName only`. Schema Admins is
added so an accented letter still lands in a CN, hence in a DN.

**What the simulation does not reproduce.** On a real localised DC the builtin groups
are created with localised names at promotion, CN included. On the lab, Backup
Operators has a French `sAMAccountName` and an English CN / DN. What each tool reads:

| Output                                           | Property read            | Backup Operators on the lab |
|--------------------------------------------------|--------------------------|-----------------------------|
| `Get-PrivilegedUsers` `GroupName`                | `sAMAccountName`         | French                      |
| `Get-PrivilegedUsers` `MembershipPaths`          | `Name` (CN) of each intermediate group | — (nested in no audited group) |
| `Get-CorrelatedRisks` `PrivilegedGroups`         | `GroupName` of the CSV, so `sAMAccountName` | French      |
| `Get-DangerousAdPermissions` `TargetName`        | internal English label   | English                     |
| `Get-DangerousAdPermissions` `TargetDN`          | DN (CN)                  | English                     |

The accent (`é`, U+00E9) and the apostrophe (ASCII, U+0027) are deliberate: they
exercise the encoding of every output (CSV, Markdown summary, console) and an
apostrophe inside a group name, a path and a DN. The script builds them with `[char]`
codes and stays pure ASCII. Nothing else changes: memberships, ACLs and AdminSDHolder
are untouched. Enterprise Admins and Schema Admins are forest-root groups; lab.local
is a single-domain forest, so their SIDs are `<domain SID>-519` and `-518`.

**Real-world context**: a Windows Server installed in French, Spanish or German
creates its built-in groups under localised names. Public-sector and mid-market
estates in France routinely run French DCs. A tool that looks groups up by their
English name finds nothing there — and says nothing.

**Threat model**: not an attack, an audit blind spot. Up to v1.4.1,
`Get-PrivilegedUsers.ps1` called `Get-ADGroup -Identity 'Domain Admins'`; on a
localised DC the call fails, the script warns and skips the group, and the report
looks complete. Every downstream conclusion built on it — correlation included — is
then wrong in the reassuring direction.

**Procedure and results** (prerequisite: lab seeded, SDProp forced, Step 11 of
lab-setup.md done). Measured on 3 December 2026:

1. **Non-regression, English names, fixed script.** `Get-PrivilegedUsers.ps1`: the
   13 groups resolved by SID, no warning, `Found 16 privileged member entr(y/ies)
   across 13 group(s)`. Compare-Object against the 29-Nov-2026 sample on
   SamAccountName / GroupName / MembershipType / MembershipPaths / PathCount /
   AdminCount: empty. `GroupSid` and `MemberSid` filled on every row; `MemberSid`
   ends in `-500` on the five `labadmin` rows. The correlation on that CSV is
   identical, line for line, to the 29-Nov-2026 sample (17 rows, 4 Critical, 0 High,
   4 Medium, 6 Low, 3 Info): on an English domain, classifying by SID gives the same
   result as classifying by name.
2. **Localise.** `.\lab\Set-LabLocalizedGroupNames.ps1` → `Renamed = 4`, with one
   `CN locked by systemFlags (0x8C000000): sAMAccountName only` line, for
   `S-1-5-32-551`. Second run → `Renamed = 0`, `Unchanged = 4`. The six `-ceq` checks
   of the names read back are True; the DN of Schema Admins comes back with its accent
   unescaped (`CN=Administrateurs du schéma,CN=Users,DC=lab,DC=local`).
3. **Before the fix.** The v1.4.1 script, extracted from `origin/main` to a file
   outside the clone. It looks groups up with `Get-ADGroup -Identity <English
   name>`, which matches the `sAMAccountName` — so it loses Backup Operators too,
   although its CN is still English. Four warnings (`Group 'Enterprise Admins' not
   found`, `'Schema Admins'`, `'Domain Admins'`, `'Backup Operators'`), then **7 rows
   instead of 16** — and the console still says `across 13 group(s)`. What remains:
   - `aceo` / Account Operators;
   - 5 Administrators rows, which still show the privilege as nested — the loss is
     easy to miss:
     - `jadams`, `mlefevre`: `via Admins du domaine; via Admins du domaine > GG-IT-Admins`
     - `svc-backup`, `svc-legacy`: `via Admins du domaine`
     - `labadmin`: `Direct; via Administrateurs de l'entreprise; via Admins du domaine`
   - `labadmin` / Group Policy Creator Owners.

   **The correlation then produces a wrong diagnosis, not only a gap.** On that CSV:
   17 rows, but **2 Critical instead of 4** (2 Critical, 0 High, 4 Medium, 8 Low,
   3 Info), with the warning `GroupSid column missing`. `svc-sql` and
   `sysadmin-legacy`, members of Backup Operators only, lose their privilege and fall
   from Critical (R2) to Low with **R9 "adminCount orphan"**: the report tells the
   auditor their `adminCount = 1` is a leftover of a past membership, when they are
   current members of a group that gives control of the domain. `svc-backup` and
   `svc-legacy` stay Critical through their nested Administrators rows; `labadmin`
   stays Info (R10), with `PrivilegedGroups = Administrators; Group Policy Creator
   Owners`.
4. **After the fix.** The current `Get-PrivilegedUsers.ps1`: no warning, **16 rows**,
   the same as step 1 except:
   - `GroupName` (the `sAMAccountName`) is localised on 9 rows: `Admins du domaine`
     (5), `Opérateurs de sauvegarde` (2), `Administrateurs de l'entreprise` (1),
     `Administrateurs du schéma` (1);
   - `MembershipPaths` (the CN of each intermediate group) carries the French names
     on the 5 Administrators rows that go through Domain Admins or Enterprise Admins;
     for `labadmin` the paths are re-ordered by the alphabetical tie-break: `Direct;
     via Administrateurs de l'entreprise; via Admins du domaine` (English: `Direct;
     via Domain Admins; via Enterprise Admins`);
   - `GroupSid` and `MemberSid` identical to step 1. Compare-Object against step 1
     through a four-name mapping, paths compared as sets: empty.

   Correlation on that CSV: the same 17 rows, severities and rules as step 1
   (Compare-Object empty), no `GroupSid column missing` warning. `PrivilegedGroups`
   shows the French names — `Opérateurs de sauvegarde` for `svc-sql` and
   `sysadmin-legacy`, `Administrateurs de l'entreprise; Administrateurs du schéma;
   Administrators; Admins du domaine; Group Policy Creator Owners` for `labadmin`.

   Encoding, files read as UTF-8 (occurrences of Admins du domaine / Opérateurs de
   sauvegarde / Administrateurs de l'entreprise / Administrateurs du schéma):

   | File | BOM | DA | BO | EA | SA | Mojibake (`Ã©`) |
   |---|---|---:|---:|---:|---:|---|
   | privileged CSV | yes | 12 | 2 | 2 | 1 | none |
   | correlated CSV | yes | 5 | 2 | 1 | 1 | none |
   | correlated summary (.md) | yes | 2 | 2 | 0 | 0 | none |

   The zeros of the summary are expected: it lists only the Critical and High
   accounts, and `labadmin`, the only holder of Enterprise Admins and Schema Admins,
   is Info.

   `Get-DangerousAdPermissions.ps1` on the localised domain (groups resolved by SID):
   the same 14 rows as Step 11 (13 Critical, 1 Medium), the same 3 allowlisted ACEs,
   no warning; Compare-Object on TrusteeSID / Right / RightDetail / Source /
   IsInherited / Severity, and on TargetDN mapped back to English: both empty.
   `hd-legacy` has one row on each of the four renamed groups. `TargetName` keeps the
   internal English label (known, backlog); `TargetDN` carries the French CN for
   Domain Admins, Enterprise Admins and Schema Admins and stays
   `CN=Backup Operators,CN=Builtin,...`.
5. **Revert.** `-Revert` → `Renamed = 4` (with the same `CN locked` line); again →
   `Unchanged = 4`. `Get-PrivilegedUsers.ps1` and `Get-DangerousAdPermissions.ps1`
   identical, line for line, to the start of the session; the seed reports no change.

**Always revert before re-running the seed**: `seed-test-users.ps1` adds members to
`Domain Admins` and `Backup Operators` by name and fails on the renamed groups.

**Detection**: `Get-PrivilegedUsers.ps1` resolves the 13 default groups by SID
(builtin `S-1-5-32-RID`, domain or forest-root SID + RID); only `DnsAdmins`, which has
no fixed SID, is looked up by `sAMAccountName`, with an explicit warning when it is
missing. `Get-CorrelatedRisks.ps1` classifies privilege by `GroupSid`, and falls back
on `GroupName` — with the warning "GroupSid column missing: classification by name,
unreliable on non-English domains" — only for a CSV written before the column
existed.

**Limits** — what this scenario does not prove:
- **No real DC installed in another language.** Four groups are renamed; every
  other group keeps its English name, the builtin group keeps its English CN (a real
  localised DC localises it at promotion), and the exact typography of a real French
  DC (apostrophe U+0027 or U+2019) has not been checked.
- **DnsAdmins on a non-English DC**: whether its name is localised has not been
  verified. If it is, `Get-PrivilegedUsers.ps1` skips it with a warning.
- **Multi-domain forest**: never run. The forest-root lookup of Enterprise Admins,
  Schema Admins and Enterprise Key Admins from a child domain is untested code, and
  `Set-LabLocalizedGroupNames.ps1` refuses to run outside the forest root.

---

## Cross-vector findings matrix

The table below shows which seeded principals surface in each of the five reports.
The rows with several cells set are the highest-priority findings in any real audit.
The Kerberoastable column gives the severity `Get-KerberoastableAccounts.ps1` assigns
(`—` = not in that report), and the Dangerous ACL column the severity
`Get-DangerousAdPermissions.ps1` assigns (measured 29-Nov-2026).

**The Inactive column has lost its discriminating power in this lab.** Every enabled
account has `whenCreated = today` AND `lastLogonTimestamp = null` (see calibration
note), so `Get-InactiveUsers.ps1 -IncludeNewlyCreated` returns all 35 enabled
seeded accounts (measured 29-Nov-2026; 32 before the seed carried the three Scenario
16 accounts). The column is marked "yes" for every enabled seeded account below, kept for
completeness. In an audit report of the lab this signal would be **discounted, not
consumed** — the priority list is derived from the intersection with `Privileged` and
`PNE` (see the join query below), and the `Inactive` column is treated as noise for
this dataset.

| Persona            | Inactive | Privileged | PNE | Kerberoastable | Dangerous ACL | Notes |
|--------------------|:--------:|:----------:|:---:|:--------------:|:-------------:|---|
| `svc-legacy`       | yes      | yes        | yes | — | — | Worst case — surfaces in all 3 reports (see Scenario 4) |
| `sysadmin-legacy`  | yes      | yes        | yes | — | — | Backup Op + PNE + never-authenticated (see Scenario 2) |
| `svc-backup`       | yes      | yes        | yes | Critical | — | Kerberoasting worst case: DA + PNE + RC4 SPN — the only persona in all 4 reports (see Scenario 3) |
| `svc-sql`          | yes      | yes        | yes | — | — | Backup Op + PNE. Now 3-way for the same reason |
| `mlefevre`         | yes      | yes        | —   | — | — | Stale DA (never-authenticated) |
| `ccfo`             | yes      | —          | yes | — | — | Exec + PNE |
| `alopez`           | yes      | —          | yes | — | — | HR + PNE |
| `aceo`             | yes      | yes        | —   | — | — | Excessive operator (Account Operators) |
| `jadams`           | yes      | yes        | —   | — | — | Active DA — but observable is still "never authenticated" in the lab |
| `rmills`           | yes      | —          | yes | — | — | Standalone PNE |
| `pkim`             | yes      | —          | yes | — | — | Standalone PNE |
| `svc-monitor`      | yes      | —          | yes | — | — | Service PNE (not privileged) |
| `cstein`           | yes      | —          | —   | — | — | Provisioning ghost (never authenticated) |
| `jthomas`          | yes      | —          | —   | — | — | Provisioning ghost |
| `svc-print`        | yes      | —          | —   | — | — | Provisioning ghost (service) |
| `ldubois`\*        | yes      | —          | —   | — | — | Too-young filter validation |
| `ptaylor`          | yes      | —          | —   | — | — | Must-change-at-next-logon — appears alongside the others because Inactive discriminates nothing |
| `akovach`, `mbianchi`, `ksimon`, `ewright`, `dweber`, `gnakamura`, `msanchez`, `tbrown`, `hwhite`, `bcoo`, `dvp` | yes | — | — | — | — | Baseline users — surface in Inactive only because the column is non-discriminating in this lab |
| `svc-web`          | yes      | —          | —   | Medium | — | RC4-only SPN, unprivileged (Scenario 15) |
| `svc-mixed`        | yes      | —          | —   | Medium | — | RC4 + AES SPN — fixture for the 0x1C test; Low under `-DcRc4Posture Protected` (Scenario 15) |
| `svc-default`      | yes      | —          | —   | Medium | — | SPN, encryption types not configured; Low under `Protected` (Scenario 15) |
| `svc-modern`       | yes      | —          | —   | Low | — | AES-only SPN (Scenario 15) |
| `svc-rc4aes`       | yes      | —          | —   | Medium | — | SPN, `0x24`: RC4 ticket with AES session keys (Scenario 15) |
| `svc-nocipher`     | yes      | —          | —   | Medium | — | SPN, `0x20` alone, handled like an absent attribute; Low under `Protected` (Scenario 15) |
| `svc-sync`         | yes      | —          | —   | — | Critical | DCSync rights on the domain root, no membership (Scenario 16) |
| `svc-dirsync`      | yes      | —          | —   | — | Medium | `DS-Replication-Get-Changes` only (Scenario 16) |
| `hd-legacy`        | yes      | —          | —   | — | Critical | `WriteDacl` on AdminSDHolder, propagated by SDProp to 10 groups (Scenario 16) |
| `jsmith`/`rpark`/`wlegacy` | — | —      | —\* | — | — | Disabled — must NOT surface in any default-mode report |

\* `wlegacy` carries `PasswordNeverExpires` (former DA member, flag never removed at
off-boarding). It stays out of the default `pne.csv` because the LDAP filter excludes
disabled accounts, and surfaces only under `Get-PasswordNeverExpires.ps1
-IncludeDisabled`. See Scenario 13.

\* `ldubois` is functionally indistinguishable from `cstein` in observable state
(both never authenticated, both created today) — the distinction lives in the account
Description. The negative-test value of `ldubois` is preserved by running
`Get-InactiveUsers.ps1` **without** `-IncludeNewlyCreated`: zero rows should be
returned, confirming the too-young filter excludes every seeded user - as long as the
seeded accounts are younger than the 90-day threshold.

---

## Validation walkthrough

Run from the repository root on the lab DC (or a host with RSAT against `lab.local`):

```powershell
# 1. Seed the lab (idempotent — safe to re-run)
.\lab\seed-test-users.ps1

# 2. Run the detection scripts
.\scripts\powershell\Get-InactiveUsers.ps1          -IncludeNewlyCreated -OutputPath .\outputs\inactive.csv
.\scripts\powershell\Get-PrivilegedUsers.ps1        -OutputPath .\outputs\privileged.csv
.\scripts\powershell\Get-PasswordNeverExpires.ps1   -OutputPath .\outputs\pne.csv
.\scripts\powershell\Get-KerberoastableAccounts.ps1 -OutputPath .\outputs\kerberoastable.csv
.\scripts\powershell\Get-DangerousAdPermissions.ps1 -OutputPath .\outputs\dangerous-acl.csv
```

`Get-DangerousAdPermissions.ps1` needs SDProp to have run after the seed (lab-setup.md,
Step 10): until then `hd-legacy` appears on AdminSDHolder only.

### Expected counts (lab baseline — measured 29-Nov-2026 on the rebuilt lab, 38 seeded users)

| Report                          | Expected rows | Notes |
|---------------------------------|:-------------:|---|
| `inactive.csv` (with switch)    | **35**        | All enabled seeded users (38 − 3 disabled; measured 29-Nov-2026, 32 on 27-Nov-2026 with the 35-user seed). `Get-InactiveUsers.ps1` cannot distinguish them because `whenCreated = today` and `lastLogonTimestamp = null` on every account. See the "criterion that matches 100%" note above — read this column as noise, not signal, in the lab dataset. |
| `inactive.csv` (without switch) | 0             | All seeded users excluded as too-young — validates the filter. Measured 29-Nov-2026 with the v1.4.1 script: no file was written on 0 rows. Holds only while every account is younger than 90 days (until about 25-Feb-2027 for the 27-Nov-2026 seed). To check the header-only CSV, use the date-independent zero-result run: `-IncludeNewlyCreated -SearchBase "OU=Disabled Users,DC=lab,DC=local"` (measured 3-Dec-2026: header-only CSV, one line, BOM). |
| `privileged.csv`                | **16**        | Measured 27-Nov-2026; 3-Dec-2026 with the groups resolved by SID: same 16 rows, plus `MemberSid` / `GroupSid`. Direct + Nested walk across DA, Backup Ops, Account Ops, plus the built-in administrator account (RID 500: `labadmin` on Azure, `Administrator` on a hypervisor) appearing in five groups: Administrators, Domain Admins, Enterprise Admins, Schema Admins, Group Policy Creator Owners. Cross-check with `Step 10 — Force SDProp` in [lab-setup.md](lab-setup.md); `adminCount` is `$null` on fresh DA members until SDProp propagates. |
| `pne.csv`                       | 9             | Excludes disabled, excludes managed service accounts (none seeded) |
| `kerberoastable.csv`            | **5**         | Measured 27-Nov-2026, order and severities as listed. `svc-backup` (Critical), then `svc-default`, `svc-mixed`, `svc-web` (Medium), then `svc-modern` (Low). No other user object in the lab carries an SPN; `krbtgt` is excluded by the script. See Scenario 15. |
| `dangerous-acl.csv`             | 0, then **14** | Measured 29-Nov-2026. 0 on the baseline run (before the seed carries the Scenario 16 fixtures; 15 audited objects, 3 default ACEs set aside by the allowlist); 14 after the extended seed and SDProp, 13 Critical and 1 Medium: `svc-sync` 2 Critical, `svc-dirsync` 1 Medium, `hd-legacy` 1 Critical on AdminSDHolder + 10 Critical on the SDProp-protected groups. See Scenario 16. Always written, header-only when empty. |
| `pne.csv` (`-IncludeDisabled`)  | 11+           | The 9 above, plus `wlegacy` (seeded disabled former DA with the PNE flag left behind) and the built-in `Guest` (disabled, PNE, `pwdLastSet = 0` so it lands at the bottom of the sort with empty PasswordLastSet / PasswordAge). `krbtgt` may also appear depending on domain configuration. |

### Validation checks to perform

1. **Top of `pne.csv`**: the four privileged PNE accounts must appear first
   (`AdminCount = 1` sort priority). `PasswordAge` is uniform in the lab (see
   calibration note) so the tiebreaker falls to `SamAccountName` ascending — expect
   `svc-backup`, then `svc-legacy`, `svc-sql`, `sysadmin-legacy`. Below the
   privileged tier (`AdminCount = null`): `alopez`, `ccfo`, `pkim`, `rmills`,
   `svc-monitor`.
2. **Top of `inactive.csv`**: the privileged accounts must appear first
   (`AdminCount = 1` tier), then the rest of the enabled surface. Since `LastLogon`
   is `Never` on every row the ordering within each tier is by `SamAccountName`.
   Expect the privileged tier to contain `jadams`, `mlefevre`, `svc-backup`,
   `svc-legacy`, `svc-sql`, `sysadmin-legacy`, `aceo` (once SDProp has propagated),
   followed by the non-privileged enabled accounts alphabetically. Total 35 rows —
   see the calibration note before treating this as a finding.
3. **`privileged.csv`** should contain (at minimum) rows for `jadams`, `mlefevre`,
   `svc-backup`, `svc-legacy` all tagged `Direct, Domain Admins`, and each of them
   again as `Nested, Administrators` (via the default nesting of Domain Admins in
   the Built-in `Administrators` group). `svc-sql` should appear
   `Direct, Backup Operators`, with the path via `GG-Backup-Operators-Team` kept in
   `MembershipPaths` (see Scenarios 9 and 11 for the path values, measured
   28-Nov-2026). `labadmin` on `Administrators` should read `PathCount = 3`
   (`Direct; via Domain Admins; via Enterprise Admins`). The built-in administrator account
   (RID 500: `labadmin` on Azure, `Administrator` on a hypervisor) appears in five
   groups: `Administrators`, `Domain Admins`, `Enterprise Admins`, `Schema Admins`,
   `Group Policy Creator Owners`. Total 16 rows (measured 28-Nov-2026).
4. **None of the disabled users** (`jsmith`, `rpark`, `wlegacy`) should appear in any
   default-mode report.
5. **`-IncludeDisabled` positive test**: rerun
   `Get-PasswordNeverExpires.ps1 -IncludeDisabled` and confirm that `wlegacy` now
   appears (seeded disabled former DA whose PNE flag survived off-boarding) along with
   the built-in `Guest`. `Guest` must land at the bottom of the sort with both
   `PasswordLastSet` and `PasswordAge` empty — that empty pair is the `pwdLastSet = 0`
   signal, not missing data (Scenario 14).
6. **`kerberoastable.csv`** (default posture, measured 2-Jan-2027): 7 rows, in the
   order `svc-backup` (Critical / `RC4`), `svc-default` (Medium / `NotConfigured`),
   `svc-mixed` (Medium / `RC4+AES`), `svc-web` (Medium / `RC4`), `svc-nocipher`
   (Medium / `NoTicketCipher`), `svc-rc4aes` (Medium / `RC4`), `svc-modern`
   (Low / `AES`). Check `SupportedEncryptionTypesRaw` against Scenario 15 (`4`,
   empty, `28`, `4`, `32`, `36`, `24`) — that column is the evidence the decoding is
   right. With `-DcRc4Posture Protected`, `svc-default`, `svc-mixed` and
   `svc-nocipher` move to Low. If `svc-backup` reads `Medium`, SDProp has not run yet
   (lab-setup.md, Step 10).
7. **`dangerous-acl.csv`** (measured 29-Nov-2026): 14 rows, Critical first.
   `svc-sync` holds two rows on `Domain root` (`DS-Replication-Get-Changes`,
   `DS-Replication-Get-Changes-All`), both Critical with a DCSync reason;
   `svc-dirsync` one Medium row on `Domain root`; `hd-legacy` one `WriteDacl` row on
   `AdminSDHolder` with `Source = Direct` and one per SDProp-protected group with
   `Source = AdminSDHolder`. No row for DnsAdmins, Cert Publishers or Group Policy
   Creator Owners. If `hd-legacy` appears on AdminSDHolder only, SDProp has not run.

### Cross-vector join

```powershell
$inactive   = Import-Csv .\outputs\inactive.csv
$privileged = Import-Csv .\outputs\privileged.csv
$pne        = Import-Csv .\outputs\pne.csv

# Principals appearing in the three account-hygiene reports (inactive, privileged, PNE)
# — nominally the highest-priority findings
$inactive |
    Where-Object { $privileged.SamAccountName -contains $_.SamAccountName } |
    Where-Object { $pne.SamAccountName        -contains $_.SamAccountName } |
    Select-Object SamAccountName, DisplayName, LastLogon, AdminCount
```

In the lab this query returns **four rows**: `svc-backup`, `svc-legacy`, `svc-sql`,
`sysadmin-legacy` — the intersection of "privileged" and "PNE", since the "inactive"
predicate matches everything and does not narrow the set. The intended
executive-page-one framing (a single "worst case" bubbling to the top) is therefore
recovered by **either** dropping the `$inactive` clause (join becomes
`privileged ∩ pne`, same four rows) **or** filtering the join on
`AdminCount = 1` and `LastLogon = Never` together, which yields the same list in this
lab.

In a real audit where inactivity does discriminate, the join would collapse further —
often to a single line, which is the finding you build the executive summary around.
