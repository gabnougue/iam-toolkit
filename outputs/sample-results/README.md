# Sample audit results

These CSV files are **not client data**. Five were produced by running the toolkit's
five detection scripts against a reproducible lab domain (`lab.local`) populated by
[`lab/seed-test-users.ps1`](../../lab/seed-test-users.ps1), which creates 38 users
(35 of them enabled) across 6 OUs with deliberate IAM misconfigurations, and writes
four ACEs that grant three of them Domain Admin-equivalent rights without any group
membership. The sixth, `correlated-risks.csv`, is derived from four of them. See
[`lab/lab-scenarios.md`](../../lab/lab-scenarios.md) for the full catalogue of seeded
misconfigurations and the threat model behind each one.

Generated on 2026-11-29 against a single-DC Windows Server 2022 forest, domain
functional level 2016 (the lab rebuilt on Azure for Students from
[`lab/lab-setup.md`](../../lab/lab-setup.md)), after the seed's ACL extension and
a forced SDProp run. `privileged-users.csv` was regenerated on 2026-12-03,
`kerberoastable-accounts.csv` and `correlated-risks.csv` on 2027-01-02 (see below);
the three other files date from 2026-11-29.

| File | Script | Rows |
|---|---|---|
| `inactive-users.csv` | `Get-InactiveUsers.ps1 -IncludeNewlyCreated` | 35 |
| `privileged-users.csv` | `Get-PrivilegedUsers.ps1` | 16 |
| `password-never-expires.csv` | `Get-PasswordNeverExpires.ps1` | 9 |
| `kerberoastable-accounts.csv` | `Get-KerberoastableAccounts.ps1 -DcRc4Posture Protected` | 7 |
| `dangerous-ad-permissions.csv` | `Get-DangerousAdPermissions.ps1` | 14 |
| `correlated-risks.csv` | `Get-CorrelatedRisks.ps1` on the first four files, `-TotalEnabledAccounts 36` (full command below) | 19 |

From the root of the clone:

```powershell
.\scripts\powershell\Get-CorrelatedRisks.ps1 -InactiveCsv .\outputs\sample-results\inactive-users.csv -PrivilegedCsv .\outputs\sample-results\privileged-users.csv -PneCsv .\outputs\sample-results\password-never-expires.csv -KerberoastableCsv .\outputs\sample-results\kerberoastable-accounts.csv -TotalEnabledAccounts 36 -OutputPath .\outputs\sample-results\correlated-risks.csv
```

`privileged-users.csv` and `correlated-risks.csv` were regenerated on 2026-11-29 and
are identical to the 2026-11-28 run. That is a result in itself: the extended seed
(`svc-sync`, `svc-dirsync`, `hd-legacy`) adds no group member and triggers no
correlation rule, so its findings are visible only through
`Get-DangerousAdPermissions.ps1`. It illustrates the limit already written in
`Get-CorrelatedRisks.ps1`: `PrivilegeLevel None` means none of the audited groups,
not harmless. Compared with 2026-11-27, `inactive-users.csv` gains the three new
accounts, and `PasswordAge` reads 2 instead of 0 in the PNE and Kerberoastable files
(two days since the seed).

## Reading these results

Two artefacts of the lab environment are worth knowing before interpreting the data.

`LastLogon` is `Never` for every seeded account. `lastLogonTimestamp` is owned by the
SAM and cannot be written through LDAP, so seeded accounts cannot be given a synthetic
logon history — they are genuinely never-authenticated rather than aged. The intended
inactivity of each account is documented in its `Description` attribute and in the
seed plan.

`PasswordAge` is uniform across the accounts of one seed run for the same reason: `pwdLastSet` accepts
only `0` and `-1`, so password age cannot be backdated either. The column is
meaningful against a real directory but not demonstrable in this lab.

One empty value is expected rather than missing: `ptaylor` has no `PasswordLastSet`
because the account is flagged to change its password at next logon, which sets
`pwdLastSet` to `0`.

`kerberoastable-accounts.csv` was regenerated on 2027-01-02 with
`-DcRc4Posture Protected` (posture checked on the lab DC on 2026-12-12: build
20348.5873, no `DefaultDomainSupportedEncTypes`, no KDCSVC 205). It holds seven rows:
the five of 2026-11-29 plus `svc-rc4aes` (`0x24`) and `svc-nocipher` (`0x20` alone),
added by the seed on 2026-12-12. These two accounts appear in this file only - the
other reports predate them, and the 36 enabled accounts counted for the correlation
are those of 2026-11-29. `svc-default` has an empty `SupportedEncryptionTypesRaw`:
the attribute is absent, reported as `NotConfigured`. Under `Protected`,
`svc-default`, `svc-mixed` (`RC4+AES`) and `svc-nocipher` (`NoTicketCipher`) read
`Low` / `NotExposed` / `DcPosture:Protected`: measured from a client restricted to
RC4 (2026-12-29), `svc-mixed` was issued an AES256 ticket and the two others were
refused (KDCSVC 203). `svc-rc4aes` reads `Medium`: its ticket is RC4 whatever the
client. `Rc4Basis` says, row by row, whether the grade comes from the attribute or
from the declared posture.

`correlated-risks.csv` was recomputed on 2027-01-02 from the four sample files,
with `-TotalEnabledAccounts 36` as before: 19 rows (4 Critical, 0 High, 3 Medium,
9 Low, 3 Info). Against the 17-row file, exactly six lines differ: `svc-rc4aes`
(Medium, R6) and `svc-nocipher` (Low, R7) are new; `svc-default` and `svc-mixed` move
from Medium / R6 / `RC4Exposed` to Low / R7 / `AESOnly`. Every other row is
unchanged.

In `privileged-users.csv`, `MembershipPaths` lists every path by which the account
reaches the group (`Direct`, or `via` the intermediate groups) and `PathCount`
counts them. A `PathCount` above 1 means removing one membership does not remove the
privilege: `svc-sql` holds `Backup Operators` both directly and via
`GG-Backup-Operators-Team`, and `labadmin` holds `Administrators` by three paths.
The file was regenerated on 2026-12-03 with the version that resolves the audited
groups by SID: same 16 rows as on 2026-11-29 (identical on every earlier column), plus
two columns - `MemberSid` after `SamAccountName` and `GroupSid` after `GroupName`.
`GroupSid` is what `Get-CorrelatedRisks.ps1` classifies by, so the classification
holds on a non-English domain; `MemberSid` identifies `labadmin` as the built-in
RID 500 account (`...-500`) whatever its name. `correlated-risks.csv` computed from
the regenerated file is identical, line for line, to the 2026-11-29 one: on an
English domain, classifying by SID gives the same result as classifying by name.

`dangerous-ad-permissions.csv` lists dangerous rights granted by the DACL or the
owner of the domain root, AdminSDHolder and the 13 audited groups: 13 Critical, 1
Medium. `svc-sync` holds both replication rights on the domain root (DCSync, 2
rows); `svc-dirsync` holds only `DS-Replication-Get-Changes` (Medium); `hd-legacy`
holds `WriteDacl` on AdminSDHolder (`Source = Direct`) and, copied there by SDProp,
on the 10 protected groups among the 13 (`Source = AdminSDHolder`). The baseline run
before the seed's ACL extension returned 0 rows; on both runs the console reported 3
default ACEs set aside by the allowlist (Account Operators full control on the three
unprotected groups) - those ACEs are not in the CSV. Only the replication rights and
`WriteDacl` are exercised by this lab.

`correlated-risks.csv` is derived from the inactive, privileged, PNE and
Kerberoastable files, not from the directory; it does not read the ACL report. It
lists one row per account that triggers at least one correlation rule, with the
rules (`RulesTriggered`) and their justification: 4 Critical, 0 High, 4 Medium, 6
Low, 3 Info. No account is graded on inactivity: the inactive report covers 35 of
the 36 enabled user accounts of the domain (97.2 %, above the 80 % threshold), so the
script treats it as non-discriminating (a lab artefact, see `LastLogon` above). The
36 are the 35 enabled seeded accounts (38 seeded, 3 created disabled: `jsmith`,
`rpark`, `wlegacy`) - exactly the 35 rows of `inactive-users.csv` - plus `labadmin`,
the built-in RID 500 account renamed at VM creation (Azure forbids `Administrator`),
which has logged on and is therefore not inactive. The 19 accounts that trigger no
rule are not listed.

`AdminCount` is populated here because SDProp was forced after seeding. Without that
step the column is empty for recently added members of protected groups — SDProp runs
every 60 minutes of PDC *uptime*, not wall-clock time.