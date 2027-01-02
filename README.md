# IAM Toolkit

A practical toolkit to audit Identity and Access Management risks in Active
Directory environments.

It bundles three things:

- PowerShell scripts that detect common IAM misconfigurations in Active Directory
- A reproducible lab environment to exercise them end to end
- An audit methodology and a worked sample report

Built for IAM consultants, internal auditors, and sysadmins who need a quick,
repeatable way to surface identity hygiene issues in an AD domain.

## See what it produces

**[Read the sample audit report →](reports/sample-audit-report.md)**

A full audit pass run against the reproducible lab: six severity-graded findings,
each with the attack mechanism spelled out, a remediation, and an effort estimate.
The stated limits of the audit are part of the report.

The methodology behind it is documented in
[`docs/audit-methodology.md`](docs/audit-methodology.md) — how results are
cross-referenced, how severity is decided, and why tooling has to be validated
against a real directory before its output is trusted.

The sample report and the methodology are in French, the delivery language of an
audit conducted in France. The tooling, the lab guides and this README are in
English.

## What it detects

| Script | What it finds |
|---|---|
| `Get-InactiveUsers.ps1` | Enabled accounts with no recent logon activity |
| `Get-PrivilegedUsers.ps1` | Members (direct and nested) of sensitive AD groups |
| `Get-PasswordNeverExpires.ps1` | Accounts flagged with `PasswordNeverExpires` |
| `Get-KerberoastableAccounts.ps1` | User accounts carrying an SPN (Kerberoasting exposure), graded by privilege and RC4 exposure. RC4-only attributes (`0x04`, `0x24`) are exposed on their own; accounts without the attribute, with RC4 + AES (`0x1C`) or with a session-key bit only (`0x20`) are graded from the DCs' RC4 posture after CVE-2026-20833 (`-DcRc4Posture`, established by the auditor), as measured from an RC4-only client on the lab |
| `Get-DangerousAdPermissions.ps1` | Domain Admin-equivalent rights granted by ACLs rather than membership: DCSync, `WriteDacl` / `WriteOwner` / full control, write on `member` and Self-Membership, reset password, unexpected owners - on the domain root, AdminSDHolder and the 13 audited groups, with what SDProp copied from AdminSDHolder told apart |
| `Get-CorrelatedRisks.ps1` | Reads the first four CSVs above (no directory access) and lists the accounts whose findings combine into a compromise path, graded by explicit rules (R1-R10) with their justification - no numeric score |

Each script writes a CSV ready to be reviewed, filtered, or fed into a report.

![Get-PrivilegedUsers.ps1 console output](docs/images/privileged-users.png)

<details>
<summary>Console output of the two other scripts</summary>

![Get-InactiveUsers.ps1 console output](docs/images/inactive-users.png)

![Get-PasswordNeverExpires.ps1 console output](docs/images/password-never-expires.png)

</details>

Sample CSV output from a real lab run is in
[`outputs/sample-results/`](outputs/sample-results/).

## Quick start

```powershell
# Accounts inactive for more than 90 days
.\scripts\powershell\Get-InactiveUsers.ps1 -DaysInactive 90 -OutputPath .\outputs\inactive.csv

# Members of sensitive groups, direct and nested
.\scripts\powershell\Get-PrivilegedUsers.ps1 -OutputPath .\outputs\privileged.csv

# Enabled accounts with non-expiring passwords
.\scripts\powershell\Get-PasswordNeverExpires.ps1 -OutputPath .\outputs\pwd-never-expires.csv

# User accounts exposed to Kerberoasting
.\scripts\powershell\Get-KerberoastableAccounts.ps1 -OutputPath .\outputs\kerberoastable.csv

# Dangerous directory permissions (DCSync, AdminSDHolder, protected groups)
.\scripts\powershell\Get-DangerousAdPermissions.ps1 -OutputPath .\outputs\dangerous-acl.csv
```

Every script supports `-OutputPath` and ships with comment-based help
(`Get-Help .\Get-InactiveUsers.ps1 -Full`). The `.NOTES` block of each script
documents the threat model behind every detection, not just its parameters.

## Requirements

- Windows Server with the Active Directory PowerShell module (`RSAT-AD-PowerShell`)
- An account with read access to the directory
- PowerShell 5.1 or later
- `Get-CorrelatedRisks.ps1` reads CSVs only: no AD module, runs on Windows
  PowerShell 5.1 or PowerShell 7 (Windows, macOS, Linux)
- Tests (`tests/`): Pester 5 or later. Windows PowerShell 5.1 ships Pester 3.4,
  under which the tests do not run as is; install a current Pester
  (`Install-Module Pester -Scope CurrentUser -SkipPublisherCheck`) or run them
  under PowerShell 7

## Lab environment

The `lab/` directory contains everything needed to build a Windows Server domain
seeded with deliberate misconfigurations, so the scripts can be validated against
a state whose expected output is known in advance.

- [`lab/lab-setup.md`](lab/lab-setup.md) — building the DC from scratch, on a
  hypervisor or on Azure, with the gotchas specific to each
- [`lab/seed-test-users.ps1`](lab/seed-test-users.ps1) — populates the domain with
  40 users and clustered misconfigurations, including seven kerberoastable service
  accounts and three accounts holding Domain Admin-equivalent ACL rights without
  any group membership (idempotent)
- [`lab/lab-scenarios.md`](lab/lab-scenarios.md) — the 17 scenarios the lab
  simulates, each with its real-world context, threat model, and remediation;
  Scenario 16 covers the directory ACLs (DCSync rights, AdminSDHolder), Scenario 17
  a localised DC (group names not in English)
- [`lab/Set-LabLocalizedGroupNames.ps1`](lab/Set-LabLocalizedGroupNames.ps1) —
  gives `Domain Admins`, `Backup Operators`, `Enterprise Admins` and
  `Schema Admins` their French names, accent and apostrophe included (and back with
  `-Revert`), to exercise Scenario 17

## Repository layout

```
iam-toolkit/
├── scripts/powershell/ # Detection scripts + CSV correlation
├── tests/ # Pester tests (Pester 5+)
├── lab/ # Reproducible AD lab + seed script
├── docs/ # Audit methodology
├── outputs/sample-results/ # Sample CSV output (lab data only, never real)
└── reports/ # Sample audit report
```

## Roadmap

- **Phase 1 — complete.** Detection scripts, reproducible lab, seeded fixtures,
  threat-model catalogue.
- **Phase 2 — complete.** Lab validated against a live domain, sample outputs,
  sample audit report, methodology guide. Tagged `v1.0.0`.
- **Phase 3 — in progress.** Attack paths beyond group membership, one script per
  finding.
  - *Delivered:* `Get-KerberoastableAccounts.ps1`, validated against the rebuilt
    lab on 27 November 2026, with the seed extension and the matching findings in
    the sample report. Tagged `v1.1.0`.
  - *Delivered:* `Get-CorrelatedRisks.ps1`, cross-report correlation with explicit
    rules, validated on 28 November 2026. Tagged `v1.3.0`.
  - *Delivered:* `Get-DangerousAdPermissions.ps1`, validated against the lab on
    29 November 2026 (baseline 0 rows, 14 rows after the seed's ACL fixtures).
    Only the replication rights and `WriteDacl` are exercised by the lab; the
    other rules are covered by unit tests. Tagged `v1.4.0`; the matching finding
    (F-02) is in the sample report since `v1.4.1`.
  - *Delivered:* RC4 after CVE-2026-20833 in `Get-KerberoastableAccounts.ps1` —
    DC posture (`-DcRc4Posture`), `Rc4Exposure` / `Rc4Basis` columns, read by
    `Get-CorrelatedRisks.ps1`. What the DC issues to a client restricted to RC4
    was measured on 29 and 31 December 2026 from a member server (RC4 ticket for
    `0x04` / `0x24`, AES ticket for `0x1C`, refusals with 4769 `0xE` and KDCSVC
    203 / 208); the grading built on it was validated on 2 January 2027. Findings
    F-01 (detection) and F-05 of the sample report updated. Tagged `v1.6.0`.
  - *Next:* ACL detector v2 — effective rights through `tokenGroups` (rights
    combined across several groups, with the origin of each) and write access to
    `msDS-KeyCredentialLink` (shadow credentials); then its report fed into
    `Get-CorrelatedRisks.ps1`.
  - *Next:* `Get-KerberosDelegations.ps1` — unconstrained, constrained (with and
    without protocol transition) and resource-based constrained delegation, with
    the lab fixtures to match.
- **Phase 4.** Packaging as an "IAM Health Check Kit" for external use.

## License

MIT — see [LICENSE](LICENSE).

## Contributing

Issues and pull requests are welcome. See [CONTRIBUTING.md](CONTRIBUTING.md)
before submitting changes.

## Author

Gabin Nougué — IAM apprentice at Bordeaux Métropole, working on identity
governance in a public-sector Active Directory environment. Microsoft Certified:
Identity and Access Administrator Associate (SC-300).

[GitHub](https://github.com/gabnougue) · [LinkedIn](https://www.linkedin.com/in/gabin-nougu%C3%A9-41703b276/)
