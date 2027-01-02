# Lab Setup — Reproducible AD Environment

Step-by-step guide to build the lab environment used by the IAM Toolkit. At the end you
will have a single Windows Server domain controller running `lab.local`, populated with
the misconfigurations catalogued in [lab-scenarios.md](lab-scenarios.md), against which
the four detection scripts can be executed.

**Estimated total time**: 60–90 minutes (longer with Windows updates).

**Skill assumed**: ability to install Windows from an ISO. No prior Active Directory
experience required.

---

## What you will have at the end

- One Windows Server 2022 (or 2019) virtual machine, evaluation edition
- A single-DC forest, single domain: `lab.local`
- DNS hosted on the DC itself
- Root OU structure created (`IT`, `HR`, `Finance`, `Management`, `Service Accounts`,
  `Disabled Users`)
- ~40 seeded users with intentional IAM misconfigurations, including 7 service
  accounts with an SPN for the Kerberoasting audit and 3 accounts holding Domain
  Admin-equivalent directory permissions without any group membership
- 5 custom groups, including 2 empty/orphan groups
- Cross-references to existing built-in groups (`Domain Admins`, `Backup Operators`,
  `Account Operators`)
- Optionally (Step 13), a member server joined to `lab.local`, used as a Kerberos
  client restricted to RC4 to measure what the DC issues to an RC4-only client

---

## Safety note

This environment is intentionally vulnerable. **Do not connect the VM to a corporate
network or to any production Active Directory.** Use NAT or host-only networking only.
The seed script refuses to run against any domain other than `lab.local` unless you pass
`-Force`; that safety check exists precisely to prevent the lab personas from being
created in a real environment.

---

## Prerequisites

### Host machine

- 64-bit x86 or Apple Silicon (with x86 emulation)
- 8 GB host RAM minimum (16 GB comfortable)
- 80 GB free disk space
- Hardware virtualisation enabled (VT-x / AMD-V / Apple HVF)

### Hypervisor (choose one)

Any modern hypervisor works. The lab has been validated against:

| Hypervisor              | Notes |
|-------------------------|-------|
| VMware Workstation Pro  | Windows / Linux host, mature, paid |
| VMware Fusion           | macOS host, paid (free for personal use as of 2024) |
| Oracle VirtualBox       | Free, cross-platform, easiest for first-time users |
| Microsoft Hyper-V       | Built into Windows 10/11 Pro and Enterprise |
| UTM (Apple Silicon)     | Free, macOS-only, uses Apple Virtualization for ARM-native Windows |

If you have no preference, use **VirtualBox** on Windows/Linux or **UTM** on Apple
Silicon. The rest of this guide is hypervisor-agnostic — you create a VM, attach an
ISO, install Windows.

### Alternative — Azure VM (replaces Steps 1–4)

If you deploy the lab on Azure (or another public cloud), skip the ISO / VM-creation
steps and follow this section instead. Rejoin the guide at Step 5 once you can RDP into
Windows Server as the local admin.

**Recommended settings** (verified against Azure on 26 August 2026):

| Setting               | Value |
|-----------------------|-------|
| Image                 | *Windows Server 2022 Datacenter* from publisher **MicrosoftWindowsServer**. **Avoid** Azure Edition, Hotpatch, Server Core, and any *-smalldisk* variant. |
| VM size               | `Standard_D2als_v7` (2 vCPU, 4 GB RAM). The B-series is frequently `NotAvailableForSubscription` in France Central — do not rely on it. |
| Region                | Any that allows Windows Server. France Central works with the size above. |
| Local admin username  | Anything **except `Administrator`** — Azure forbids it. `labadmin` is a good pick. |
| Local admin password  | Anything satisfying the domain policy you will use later. Suggested: `LabAdmin!2026Demo`. |
| Public inbound ports  | RDP (3389) — restrict source IP to your workstation. |
| Virtual network       | New VNet, single subnet. Do NOT peer it to any production network. |
| Disk                  | Standard SSD, default 128 GB is fine. |

**Post-deploy configuration** (before jumping to Step 5):

1. **Do NOT fix the IP inside Windows.** On Azure, the NIC gets its IP from Azure
   DHCP. Setting a static IP inside Windows diverges from the platform view; the VM
   survives one reboot then loses RDP for good. Fix the IP in the portal instead:
   *Networking blade → Network interface → IP configurations → ipconfig1 → change
   Assignment from Dynamic to Static → Save.*
2. **DNS at the VNet level** (not inside Windows). For the DC to resolve `lab.local`
   after promotion, DNS must point at the DC itself:
   *Virtual network → DNS servers → Custom → add the VM's private IP → Save*, then
   **reboot the VM** so the DHCP lease is renewed. Do not use Windows'
   `Set-DnsClientServerAddress`.
3. **Local admin account and RID**. Because Azure forbids the name `Administrator`,
   the built-in admin is the account created at provisioning (in the example above,
   `labadmin`). Its RID is `-500` — same well-known Administrator SID suffix.
   Any detection script that filters on the account **name** would miss it. The
   toolkit filters on group membership and `adminCount`, so this is a non-issue for
   the shipped scripts; be aware if you extend them with name-based rules.

**Cost hygiene**:

- Stop the VM from the **Azure portal** (`Stop / Deallocate`), never from Windows.
  Shutting down inside Windows leaves the VM in the "Stopped" (still allocated)
  state and compute continues to bill.
- Once deallocated, only storage is charged (a few euros / month for the OS disk).

#### Azure for Students subscriptions

The settings above were verified on a pay-as-you-go subscription. An **Azure for
Students** subscription (on which the lab was rebuilt on 27 November 2026) adds
constraints that change several of them:

- **Region is imposed by policy.** The subscription only allows a short list of
  regions. On the 27-Nov-2026 rebuild it was `spaincentral`, `polandcentral`,
  `denmarkeast`, `austriaeast` and `norwayeast`, and **France Central was refused**.
  The list can differ between tenants. If a deployment fails on a policy error,
  read the allowed regions in the error details. The lab was rebuilt in
  `spaincentral`.
- **Quota is 0 on the v5 / v6 / v7 families**, `Standard_D2als_v7` included, so the
  size recommended above cannot be deployed. Use **`Standard_B2s_v2`** (used for the
  rebuild) or `Standard_B2as_v2`, both 2 vCPU / 8 GB.
- **Zonal VMs can fail to start.** If the VM is pinned to an availability zone, a
  later *Start* can fail for lack of capacity in that zone. At creation, set
  *Availability options* to **No infrastructure redundancy required**. If an
  existing zonal VM refuses to start, resize it to the other B-series size above
  and retry.
- **Auto-shutdown cannot be deployed** in these regions. Nothing stops the VM for
  you: **deallocate it by hand** from the portal at the end of every session (see
  *Cost hygiene* above). The student credit is the only budget.
- **winget is absent from the image** (as on any Windows Server 2022). Step 9
  installs Git through the GitHub releases API, which works here unchanged.

Rejoin the guide at **Step 5 — Install the Active Directory Domain Services role**.

---

## Step 1 — Download Windows Server ISO

1. Go to the Microsoft Evaluation Center: <https://www.microsoft.com/en-us/evalcenter/>.
2. Search for **Windows Server 2022** (or 2019 if you specifically need it).
3. Choose the ISO download (not VHD).
4. Register with a Microsoft account if prompted. The download is free, no product key
   required. The evaluation period is 180 days (renewable).
5. Save the ISO somewhere convenient. The file is ~5 GB and named something like
   `SERVER_EVAL_x64FRE_en-us.iso`.

---

## Step 2 — Create the virtual machine

Create a new VM with the following specifications. The values below are minimums for a
single-DC lab; double them if your host can spare the resources.

| Setting              | Value                                  |
|----------------------|----------------------------------------|
| Guest OS             | Windows Server 2022 (or 2019)          |
| vCPU                 | 2                                      |
| RAM                  | 4 GB (6 GB recommended)                |
| Disk                 | 60 GB, thin-provisioned                |
| Network adapter      | NAT *or* host-only — **never bridged** |
| Boot ISO             | the ISO from Step 1                    |
| Firmware             | UEFI                                   |
| Secure Boot          | Enabled (optional, off if it causes issues) |

Power on the VM and proceed with the Windows installer.

---

## Step 3 — Install Windows Server

When the installer launches:

1. **Language / region**: English (or your preference). Keyboard layout matters for the
   password you will set in Step 6 — pick one you can type reliably.
2. **Install now**.
3. **Select operating system**: choose **Windows Server 2022 Standard Evaluation (Desktop
   Experience)**. The Desktop Experience variant is much easier to navigate for first
   setup than Server Core.
4. **Accept the licence terms**.
5. **Custom: Install Windows only (advanced)**.
6. **Drive selection**: select the (single) unallocated disk, click **Next**.
7. Wait. Installation takes 5–15 minutes depending on your host.
8. The VM will reboot automatically. When it lands on the post-install screen, set the
   built-in `Administrator` password. **Write it down**. Suggested:
   `LabAdmin!2026Demo`.
9. Sign in with `Administrator` and the password you just set.

You should now see a Windows Server desktop with Server Manager auto-opened.

---

## Step 4 — Initial configuration

Perform these steps from the Windows desktop or via PowerShell as Administrator.

### 4a — Rename the host

Default name is something like `WIN-XXXXXXX`. Rename it to something sensible:

```powershell
Rename-Computer -NewName "DC01" -Restart
```

The VM reboots. Sign back in.

### 4b — Set a static IP

A domain controller must have a static IP and must point its own DNS at itself. Replace
`Ethernet0` with your actual adapter name (find it with `Get-NetAdapter`).

```powershell
# Inspect first
Get-NetAdapter
Get-NetIPAddress -AddressFamily IPv4

# Then set (adjust the addresses to your hypervisor's subnet)
New-NetIPAddress `
    -InterfaceAlias "Ethernet0" `
    -IPAddress      "192.168.56.10" `
    -PrefixLength   24 `
    -DefaultGateway "192.168.56.1"

# DNS must point to the DC itself (loopback is fine pre-promotion)
Set-DnsClientServerAddress -InterfaceAlias "Ethernet0" -ServerAddresses "127.0.0.1"
```

If you are on VirtualBox NAT, the gateway is usually `10.0.2.2` and the host gives the
VM `10.0.2.15`. On Hyper-V Default Switch, the subnet is dynamic — use NAT switch with a
fixed subnet for predictability.

If the static IP step is fiddly with your hypervisor, you can also use DHCP and rely on
the hypervisor's address pool, but a static IP is the documented best practice for a DC.

### 4c — (Optional) Apply Windows updates

```powershell
# Install the PSWindowsUpdate module to drive updates from PowerShell
Install-Module PSWindowsUpdate -Force
Import-Module PSWindowsUpdate
Get-WindowsUpdate -Install -AcceptAll -AutoReboot
```

This step is **optional for lab use**, takes 30–60 minutes, and is not required for the
detection scripts to function. Skip it if you want to get to seeding quickly.

---

## Step 5 — Install the Active Directory Domain Services role

From an elevated PowerShell prompt:

```powershell
Install-WindowsFeature -Name AD-Domain-Services -IncludeManagementTools
```

You should see a success summary with `ExitCode = Success`, no reboot required.

The `-IncludeManagementTools` flag installs RSAT (the `ActiveDirectory` PowerShell
module the detection scripts depend on). Confirm:

```powershell
Get-Module -ListAvailable -Name ActiveDirectory
```

A module entry should be listed.

---

## Step 6 — Promote the server to a Domain Controller

This creates a new forest with a single domain `lab.local`. The DSRM password is the
recovery password if the DC's directory service ever fails to start — keep it,
**different from the local admin password**.

```powershell
Install-ADDSForest `
    -DomainName                    "lab.local" `
    -DomainNetbiosName             "LAB" `
    -InstallDNS `
    -SafeModeAdministratorPassword (ConvertTo-SecureString "SafeMode!Lab2026" -AsPlainText -Force) `
    -DomainMode                    "WinThreshold" `
    -ForestMode                    "WinThreshold" `
    -NoRebootOnCompletion:$false `
    -Force
```

Expected behaviour:
- 5–10 minutes of work (schema setup, DNS install, replication initialisation).
- Several warnings about DNS delegation and best practices — these are normal for a
  standalone lab DC and can be ignored.
- The VM reboots automatically.

After the reboot, sign in as `LAB\Administrator` with the password from Step 3. The
domain `lab.local` is now live.

Verify:

```powershell
Get-ADDomain
Get-ADDomainController
```

Both commands should return the DC info, with `Forest = lab.local`,
`DNSRoot = lab.local`, `Name = DC01`.

---

## Step 7 — Create the root OU structure

The seed script will create its own sub-OUs (it creates `OU=IT`, `OU=HR`, etc.
directly under `DC=lab,DC=local`). The default `Users` and `Computers` containers are
left untouched.

You can either let the seed script create the OUs, or pre-create them now if you want
to apply specific delegations. To pre-create:

```powershell
$domainDN = (Get-ADDomain).DistinguishedName
foreach ($ou in 'IT', 'HR', 'Finance', 'Management', 'Service Accounts', 'Disabled Users') {
    if (-not (Get-ADOrganizationalUnit -Filter "Name -eq '$ou'" -SearchBase $domainDN -SearchScope OneLevel -ErrorAction SilentlyContinue)) {
        New-ADOrganizationalUnit -Name $ou -Path $domainDN -ProtectedFromAccidentalDeletion $false
    }
}
```

The seed script is idempotent and will detect existing OUs.

---

## Step 8 — Take a snapshot

**Do this before seeding.** Snapshots are free and revert in seconds.

In your hypervisor:
- **VirtualBox**: Machine -> Take Snapshot. Name it `clean-dc-no-seed`.
- **Hyper-V**: right-click VM -> Checkpoint.
- **VMware**: VM menu -> Snapshot -> Take Snapshot.
- **UTM**: VM menu -> Save Snapshot.

This lets you iterate on the seed script or detection scripts without rebuilding the DC.

---

## Step 9 — Clone the IAM Toolkit and run the seed

From an elevated PowerShell prompt on the DC:

```powershell
# Install Git if not already present, from the latest Git for Windows release
# (GitHub releases API). Works on a local hypervisor and on Azure alike.
$release = Invoke-RestMethod -Uri 'https://api.github.com/repos/git-for-windows/git/releases/latest'
$asset   = $release.assets | Where-Object { $_.name -match '^Git-[\d.]+-64-bit\.exe$' } |
           Select-Object -First 1
$setup   = Join-Path $env:TEMP $asset.name
Invoke-WebRequest -Uri $asset.browser_download_url -OutFile $setup -UseBasicParsing
Start-Process -FilePath $setup -ArgumentList '/VERYSILENT', '/NORESTART' -Wait
$env:Path += ';C:\Program Files\Git\cmd'   # current session; new sessions pick it up
git --version

# Clone the toolkit
cd C:\
git clone https://github.com/gabnougue/iam-toolkit.git
cd iam-toolkit

# Baseline for Get-DangerousAdPermissions - BEFORE the seed run that adds the ACL
# fixtures (see "ACL baseline" below)
mkdir .\outputs -Force
.\scripts\powershell\Get-DangerousAdPermissions.ps1 -OutputPath .\outputs\dangerous-acl-baseline.csv

# Run the seed
.\lab\seed-test-users.ps1
```

**ACL baseline.** `Get-DangerousAdPermissions.ps1` filters expected trustees by SID and
keeps the remaining default ACEs of a domain in an allowlist at the top of the script.
Run the detector once on a domain that does not carry the seed's ACL fixtures yet - a
fresh domain before its first seed, or an existing lab before re-running the extended
seed. Every row of `dangerous-acl-baseline.csv` is either a default ACE (add it to the
allowlist with its justification) or a real problem. Target: 0 rows. Measured on
29 November 2026 (Windows Server 2022): 0 rows on 15 audited objects, and the console
reports 3 ACEs set aside by the allowlist, 3 entries used (Account Operators full
control on DnsAdmins, Cert Publishers and Group Policy Creator Owners). On another
Windows Server version, re-run the baseline: its defaults may differ.

Windows Server 2022, the version this guide recommends, does not ship winget. On
Windows Server 2025, which does, `winget install --id Git.Git -e --source winget`
replaces the Git block above.

Expected output: an upfront advisory that `lastLogonTimestamp` / `pwdLastSet` cannot
be backdated via LDAP (this is expected; see the seed's `.NOTES`), then a summary
block showing `UsersCreated = 38`, `OUsCreated = 6` (or `OUsExisting = 6` if you
pre-created them in Step 7), `GroupsCreated = 5`, `MembershipsAdded = 15`,
`AclUpdated = 4`, and zero warnings. (Measured 27 November 2026 with the seed before
its ACL extension: `UsersCreated = 35`. On a lab already seeded with the 35-user
version, the extended seed reports `UsersCreated = 3` and `AclUpdated = 4` - measured
29 November 2026; the owners of the domain root and of AdminSDHolder are unchanged,
and their ACE counts go from 53 to 56 and from 23 to 24. A fresh domain should report
`UsersCreated = 38`; that path has not been run since the ACL extension.)

Re-run the script to verify idempotency. On the second run, the counters should
report `Existing` / `Unchanged`, `UsersUpdated = 0`, `KerberosConfigUpdated = 0` and
`AclUpdated = 0` / `AclUnchanged = 4` (the ACL counters: measured 29 November 2026).
The seed reads `ptaylor`'s change-password-at-next-logon flag back from `pwdLastSet`
and no longer re-applies it. (Measured on 28 November 2026: `UsersUpdated = 0`. The
27 November 2026 run, before this change, reported `UsersUpdated = 1` for `ptaylor`.)

---

## Step 10 — Force SDProp so adminCount propagates

**Force SDProp after every seed run**, not only the first one. The seed just added
several users to protected groups (`Domain Admins`, `Backup Operators`, `Account
Operators`), and wrote an ACE for `hd-legacy` on `AdminSDHolder` that SDProp must copy
to the protected groups (Scenario 16 in lab-scenarios.md). Until SDProp has run,
`Get-DangerousAdPermissions.ps1` shows `hd-legacy` on AdminSDHolder only. Their `adminCount` attribute is set by the Security
Descriptor Propagator (SDProp) task, which runs on the PDC emulator every **60 minutes
of PDC uptime** — not calendar time. On a fresh lab whose DC has been up for less than
an hour (typical on a cloud VM that was just started), SDProp has not run yet, and
`Get-PrivilegedUsers.ps1` reports `AdminCount = $null` on every direct DA member.

Force SDProp immediately (Domain Admin required):

```powershell
$root = [ADSI]"LDAP://RootDSE"
$root.Put("runProtectAdminGroupsTask", 1)
$root.SetInfo()
```

Wait 10–30 seconds, then verify:

```powershell
Get-ADUser -Filter "MemberOf -like '*Domain Admins*'" -Properties adminCount |
    Select-Object SamAccountName, adminCount
```

Every direct DA member should now show `adminCount = 1`.

And the AdminSDHolder ACE should now be on Domain Admins. Measured 29 November 2026
through `Get-DangerousAdPermissions.ps1`: the `hd-legacy` `WriteDacl` ACE is on all 10
SDProp-protected audited groups, `IsInherited = False`. The direct check on one group:

```powershell
$sid = (Get-ADUser hd-legacy).SID
(Get-ADGroup 'Domain Admins' -Properties nTSecurityDescriptor).nTSecurityDescriptor.Access |
    Where-Object { $_.IdentityReference.Translate([System.Security.Principal.SecurityIdentifier]) -eq $sid } |
    Select-Object ActiveDirectoryRights, IsInherited
# expect one WriteDacl entry, IsInherited = False
```

This same phenomenon occurs in production — right after a remediation that adds a user
to a protected group, right after a fresh compromise, or on a domain whose PDC has
recently rebooted. `Get-PrivilegedUsers.ps1` documents the caveat in its `.NOTES` and
its membership walk is authoritative regardless of `adminCount`, so a missed SDProp run
does not change the group membership listing — only the `AdminCount` column
prioritisation.

---

## Step 11 — Validate the lab

Run each detection script and confirm the row counts match the expectations in
[lab-scenarios.md](lab-scenarios.md#validation-walkthrough):

```powershell
mkdir C:\iam-toolkit\outputs -Force

.\scripts\powershell\Get-InactiveUsers.ps1        -IncludeNewlyCreated -OutputPath .\outputs\inactive.csv
.\scripts\powershell\Get-PrivilegedUsers.ps1      -OutputPath .\outputs\privileged.csv
.\scripts\powershell\Get-PasswordNeverExpires.ps1 -OutputPath .\outputs\pne.csv
.\scripts\powershell\Get-KerberoastableAccounts.ps1 -OutputPath .\outputs\kerberoastable.csv
.\scripts\powershell\Get-DangerousAdPermissions.ps1   -OutputPath .\outputs\dangerous-acl.csv

# Sanity checks - seed of December 2026 (40 seeded users, 37 of them enabled).
# Measured on the rebuilt lab: inactive, privileged, pne and kerberoastable on
# 12 December 2026 and 2 January 2027; dangerous-acl on 29 November 2026.
(Import-Csv .\outputs\inactive.csv).Count         # expect 37 — every enabled seeded account. See NOTE below.
(Import-Csv .\outputs\privileged.csv).Count       # expect 16
(Import-Csv .\outputs\pne.csv).Count              # expect 9
(Import-Csv .\outputs\kerberoastable.csv).Count   # expect 7 (measured 12-Dec-2026 and 2-Jan-2027) - svc-backup Critical once SDProp has run (Step 10)
(Import-Csv .\outputs\dangerous-acl.csv).Count    # expect 14 - 13 Critical, 1 Medium, once SDProp has run (Step 10)
```

The seed of December 2026 adds two Kerberoasting fixtures, `svc-rc4aes` (0x24) and
`svc-nocipher` (0x20 alone), for the RC4 measurements of Step 13. Measured on
12 December 2026 and 2 January 2027: `inactive.csv` 37 rows (40 seeded users, 37
enabled, plus `labadmin`: 38 enabled accounts), `privileged.csv` 16, `pne.csv` 9,
`kerberoastable.csv` 7 - the values of the block above. `Get-CorrelatedRisks.ps1`
with `-TotalEnabledAccounts 38`: 19 rows under the default posture (4 Critical,
0 High, 6 Medium, 6 Low, 3 Info - the two new accounts read Medium R6), 19 rows with
the Kerberoastable report of
`-DcRc4Posture Protected` (4 / 0 / 3 / 9 / 3 - `svc-default`, `svc-mixed` and
`svc-nocipher` read Low R7). On 29 November 2026, with the seed of that date (38
users, 35 enabled), `inactive.csv` read 35 and `kerberoastable.csv` 5.

Compared with the 27 November 2026 run (35-user seed), `inactive.csv` gains
`svc-sync`, `svc-dirsync` and `hd-legacy`: 35 rows instead of 32. The privileged,
PNE and Kerberoastable counts do not change - the three accounts are members of no
group, have no SPN and no `PasswordNeverExpires`, which is the point of Scenario 16.
`Get-CorrelatedRisks.ps1` does not see them either (it does not read the ACL report):
its 17 rows are unchanged.

Run `Get-InactiveUsers.ps1` **with** `-IncludeNewlyCreated`. Without it every seeded
account is excluded as too young and the script finds 0 accounts. Up to v1.4.1 it then
wrote no file, and `Get-CorrelatedRisks.ps1` reported the inactivity input as Unknown,
exactly as if the script had not been run (observed 29 November 2026). The four
historical detectors now write a header-only CSV on zero results, which the
correlation reads as zero findings (measured 3 December 2026 under Windows PowerShell
5.1: one header line with a BOM per detector, the four inputs read with 0 rows, no
StrictMode error, a header-only correlation CSV). To check
the zero-result case, do not rely on the too-young filter: it stops returning 0 rows
once the seeded accounts are 90 days old (around 25 February 2027 for a lab seeded on
27 November 2026). Use the date-independent combination instead -
`-IncludeNewlyCreated -SearchBase "OU=Disabled Users,DC=lab,DC=local"`: the three
accounts of that OU are disabled, and the lab has no managed service account.

**NOTE on `inactive.csv = 37`.** Because `lastLogonTimestamp` cannot be backdated via
LDAP (it is owned by the SAM) and every seeded account has `whenCreated = today`, the
inactivity column matches the entire enabled surface in the lab. This is a symptom of
a non-discriminating criterion, not of a dormant estate — see the calibration note in
[lab-scenarios.md](lab-scenarios.md#a-criterion-that-matches-100-of-the-perimeter-is-not-a-criterion)
for the full explanation. In a real audit an inactivity column that returns 100% of
the perimeter tells you to switch to authentication logs, not to disable everyone.

Verify the cross-vector join (the top-of-report findings):

```powershell
$inactive   = Import-Csv .\outputs\inactive.csv
$privileged = Import-Csv .\outputs\privileged.csv
$pne        = Import-Csv .\outputs\pne.csv

$inactive |
    Where-Object { $privileged.SamAccountName -contains $_.SamAccountName } |
    Where-Object { $pne.SamAccountName        -contains $_.SamAccountName } |
    Select-Object SamAccountName, DisplayName, LastLogon, AdminCount
```

Expected output: **four rows**, `svc-backup`, `svc-legacy`, `svc-sql`,
`sysadmin-legacy`. Because the `Inactive` predicate matches the whole enabled surface,
this join reduces to `Privileged ∩ PNE`. If you see those four, the entire toolchain
is wired correctly.

---

## Step 12 — (Optional) Simulate a localised DC

Run this after Step 11, once the English-name baseline has been checked. It
reproduces a French domain controller by giving four groups their real French
names — `Admins du domaine`, `Opérateurs de sauvegarde`, `Administrateurs de
l'entreprise`, `Administrateurs du schéma` — and shows whether `Get-PrivilegedUsers.ps1` still finds them (it
resolves them by SID) and keeps the accent and the apostrophe intact in its CSV. Full procedure and measured values:
[lab-scenarios.md, Scenario 17](lab-scenarios.md#scenario-17--localised-domain-controller-group-names-not-in-english).

```powershell
.\lab\Set-LabLocalizedGroupNames.ps1          # Renamed = 4 (Backup Operators: sAMAccountName only)
.\scripts\powershell\Get-PrivilegedUsers.ps1 -OutputPath .\outputs\privileged-localised.csv
.\lab\Set-LabLocalizedGroupNames.ps1 -Revert  # Renamed = 4 - restores the English names
```

**Revert before anything else.** The seed (Step 9) and the checks of Step 10 refer to
`Domain Admins` by name: run `-Revert` before re-running them. The script refuses to
run outside `lab.local` unless `-Force` is passed, refuses a domain that is not the
forest root, and touches nothing but the four names (no membership, no ACL, nothing
on AdminSDHolder).

Measured on 3 December 2026: `Renamed = 4`, then `Unchanged = 4`;
`Get-PrivilegedUsers.ps1` finds the four renamed groups with no warning (16 rows,
the same as with English names); `-Revert` gives `Renamed = 4`, then `Unchanged = 4`,
and the reports return, line for line, to their English-name state.

`Backup Operators` gets its `sAMAccountName` renamed only: its CN is locked by
`systemFlags`. The first run, with the earlier version of the script, showed it:
`systemFlags = 0x8C000000`, `Rename-ADObject` refused with "A system flag has been set
on the object and does not allow the object to be moved or renamed" - after the
accented `sAMAccountName` had been accepted, leaving the group half-renamed. `-Revert`
restored that state. The script now reads `systemFlags` and says so (`CN locked by
systemFlags: sAMAccountName only`). On a real French DC the CN of the builtin groups
is localised at promotion; the lab does not reproduce that.

---

## Step 13 — (Optional) Member server and RC4-only client

Used for point 5b of `Get-KerberoastableAccounts.ps1`: what does the DC issue, or
refuse, when a client advertises RC4 only? A standard client always asks for AES
first, so the DC alone cannot answer it (27 November 2026: every account readable in
AES came back in AES). The measurement itself - accounts, expected tickets, 4769 and
KDCSVC events - is in [sessions/2026-12-rc4-5b.md](sessions/2026-12-rc4-5b.md).
Everything in this step is **VERIFY-ON-FIRST-RUN**: written before the first run.

Why a member server and not the DC: the RC4 restriction is a machine-wide client
policy. On the DC it would also apply to the DC's own computer account and to every
ticket the DC requests for itself. A disposable member server keeps the restriction
away from the KDC under test.

### 13a — Create the VM (Azure for Students)

Same constraints as the DC (see *Azure for Students subscriptions* above):

| Setting | Value |
|---|---|
| Virtual machine name | `SRV01` - Azure gives this name to Windows at creation, so no rename is needed (same convention as `DC01`) |
| Image | *Windows Server 2022 Datacenter*, publisher **MicrosoftWindowsServer** (same as the DC) |
| Size | `Standard_B2s_v2` (or `Standard_B2as_v2`) |
| Region | The DC's region (`spaincentral` for the current lab) |
| Availability options | **No infrastructure redundancy required** |
| Virtual network / subnet | **The DC's VNet and subnet** - not a new VNet |
| Local admin username | Not `labadmin`, to tell local from domain logons apart - e.g. `srvadmin` |
| Public inbound ports | RDP (3389), source restricted to your workstation |

Before creating it, check the regional vCPU quota (*Subscriptions → Usage + quotas*):
the two VMs need 4 vCPU of the B-series family. **Keep the local admin credentials
at hand**: they are the way back in if domain logons fail once the client is
restricted to RC4.

### 13b — DNS and domain join

The VNet DNS already points at the DC (Azure post-deploy step 2): the new VM inherits
it through DHCP. Do not set DNS or a static IP inside Windows. Fix the private IP in
the portal (*Network interface → IP configurations → Static*), as for the DC.

From the member server, as the local admin:

```powershell
Resolve-DnsName lab.local                   # must return the DC's private IP
Test-NetConnection -ComputerName 'PASTE-DC-PRIVATE-IP' -Port 88   # Kerberos reachable: TcpTestSucceeded True
Add-Computer -DomainName lab.local -Credential LAB\labadmin -Restart
```

Then log on as `LAB\labadmin`. The ticket requests themselves are made by an
unprivileged domain account, `kerb-tester`, created for the session and disabled at
its end (runbook, step 2b), through `runas`. The account does not change which
encryption types the client advertises - that is a machine setting - but it keeps
the measurement close to what an ordinary user can do.

### 13c — Restrict the client to RC4 only

No snapshot: if the restoration of 13d does not bring the server back to the
state recorded here, the server is deleted (13e).

**Record the state before** (the full commands are in the session runbook, step 3):

- on the member server: the value `SupportedEncryptionTypes` under
  `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Kerberos\Parameters`
  (expected absent) and a full export of the local security policy
  (`secedit /export /cfg C:\lab-rc4\secpol-before.inf`);
- on the DC: `msDS-SupportedEncryptionTypes` of the `SRV01` computer object.
  A Windows machine writes this attribute on its own computer object from its
  client policy, so the restriction is expected to change it.

Then, on the member server: `secpol.msc` → *Local Policies → Security Options* →
**Network security: Configure encryption types allowed for Kerberos** → tick
**RC4_HMAC_MD5 only** → OK → restart the server.

After the restart, record the same three values again. The registry path above is
**measured** (lab.local, 29-Dec-2026): after the change, the value
`SupportedEncryptionTypes = 4` is read under that key, and the only difference
between the two `secedit` exports is
`MACHINE\Software\Microsoft\Windows\CurrentVersion\Policies\System\Kerberos\Parameters\SupportedEncryptionTypes=4,4`.
The computer object's `msDS-SupportedEncryptionTypes` went from 28 to 4.

After the restoration of 13d (measured 31-Dec-2026), the value is gone but the
`Kerberos\Parameters` key stays, empty, where it was absent before: no effect,
expected residue.

### 13d — Restore the client

Run it once the measurements are done (runbook step 4), **after** the optional
DC-side demonstration (runbook step 5), which needs the restricted client.

1. Re-import the policy exported before the change, overwriting the local security
   database (it then no longer holds the Kerberos setting):

   ```powershell
   secedit /configure /db C:\Windows\security\database\secedit.sdb /cfg C:\lab-rc4\secpol-before.inf /overwrite /areas SECURITYPOLICY /quiet
   ```

2. Remove the registry value if it is still there (a policy removed from the
   database is not removed from the registry - "tattooing"):

   ```powershell
   Remove-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Kerberos\Parameters' -Name SupportedEncryptionTypes -ErrorAction SilentlyContinue
   ```

3. Restart, then check the three values against the "before" state: the exported
   policy, a standard ticket round identical to the one taken before the
   restriction, and `msDS-SupportedEncryptionTypes` of `SRV01`.

**If any of the three differs, or a step above fails, the server is deleted (13e),
not repaired.** It is disposable by design; a lab client in an unexplained state
would contaminate every later measurement.

### 13e — Delete the member server

In this order: Azure resources first (a running, still-joined server would
re-register its DNS record), then the directory. Record what is deleted.

**Azure** - from Cloud Shell (Bash). List first, check the names, then delete:

```bash
RG='PASTE-RESOURCE-GROUP'
VM='SRV01'                  # the VM name given at 13a
az resource list -g "$RG" --query "[].{name:name, type:type}" -o table
OSDISK=$(az vm show -g "$RG" -n "$VM" --query storageProfile.osDisk.managedDisk.id -o tsv)
NICS=$(az vm show -g "$RG" -n "$VM" --query "networkProfile.networkInterfaces[].id" -o tsv)
PIPS=""; NSGS=""
for nic in $NICS; do
  PIPS="$PIPS $(az network nic show --ids "$nic" --query "ipConfigurations[].publicIPAddress.id" -o tsv)"
  NSGS="$NSGS $(az network nic show --ids "$nic" --query "networkSecurityGroup.id" -o tsv)"
done
echo "OS disk:    $OSDISK"; echo "NICs:       $NICS"; echo "Public IPs: $PIPS"; echo "NSGs:       $NSGS"
```

Every ID printed must carry the member server's name. **The NSG is deleted only if
it belongs to the member server alone** (the portal's default is `<vm>-nsg`); never
delete an NSG, VNet or subnet shared with the DC.

```bash
az vm delete -g "$RG" -n "$VM" --yes
az disk delete --ids "$OSDISK" --yes
for nic in $NICS; do az network nic delete --ids "$nic"; done
for pip in $PIPS; do az network public-ip delete --ids "$pip"; done
# Only after checking its name above:
# az network nsg delete --ids 'PASTE-MEMBER-SERVER-NSG-ID'
az resource list -g "$RG" --query "[].{name:name, type:type}" -o table
```

Expected after: no resource carrying the member server's name; the DC, its disk,
NIC, public IP, NSG and the VNet unchanged.

**Directory and DNS** - on the DC, as `LAB\labadmin`, elevated:

```powershell
$SrvName = 'SRV01'
'--- before'
Get-ADComputer -Identity $SrvName | Select-Object Name, DistinguishedName | Format-List
Get-DnsServerResourceRecord -ZoneName 'lab.local' -Name $SrvName -ErrorAction SilentlyContinue | Format-Table -AutoSize
Get-ADComputer -Identity $SrvName | Remove-ADObject -Recursive -Confirm:$false
Get-DnsServerResourceRecord -ZoneName 'lab.local' -Name $SrvName -ErrorAction SilentlyContinue |
    Remove-DnsServerResourceRecord -ZoneName 'lab.local' -Force
'--- after'
'Computer objects: {0}' -f @(Get-ADComputer -Filter "Name -eq '$SrvName'").Count
'DNS records: {0}' -f @(Get-DnsServerResourceRecord -ZoneName 'lab.local' -Name $SrvName -ErrorAction SilentlyContinue).Count
```

Expected after: `Computer objects: 0`, `DNS records: 0`. `-Recursive` removes the
leaf objects a computer account can carry (BitLocker or similar children): a plain
`Remove-ADComputer` refuses a non-leaf object.

**Deallocate every VM still present at the end of the session**: auto-shutdown is
not available on Azure for Students.

---

## Troubleshooting

### `Get-ADDomain` returns "Unable to find a default server"

Your DNS settings probably do not point to the DC. Verify:

```powershell
Get-DnsClientServerAddress -InterfaceAlias "Ethernet0"
```

The first entry must be `127.0.0.1` (or the DC's IP). Re-apply Step 4b if needed.

### `Install-ADDSForest` rejects the DSRM password

The default complexity policy requires 7+ characters with three of four character
classes (upper/lower/digit/symbol). The example `SafeMode!Lab2026` meets it. If you
chose your own, increase its complexity.

### Seed script: "Refusing to seed: current domain 'X' is not 'lab.local'"

This is the safety check working as intended. Confirm `(Get-ADDomain).DNSRoot` returns
exactly `lab.local`. If it does and the check still fires, your shell is connected to a
different domain context — open a new elevated PowerShell on the DC itself.

### Seed script: single upfront warning about backdating

The current seed emits one advisory at the start explaining that `lastLogonTimestamp`
and `pwdLastSet` cannot be aged via LDAP (`lastLogonTimestamp` is SAM-owned;
`pwdLastSet` accepts only 0 and -1). This is expected and does not affect any of the
seed's successful operations — the affected accounts appear as never-authenticated in
`Get-InactiveUsers.ps1`, which is what the current lab scenarios assume. See the
seed's `.NOTES` and [lab-scenarios.md](lab-scenarios.md) for the calibrated narrative.

### `Get-PrivilegedUsers.ps1` returns `AdminCount = $null` on freshly added members

Expected until SDProp propagates — see **Step 10** above for the forcing procedure.
The membership rows themselves are correct; only the `AdminCount` column is empty.

### Detection scripts return zero rows for `inactive.csv` without `-IncludeNewlyCreated`

Expected behaviour. All seeded users have `whenCreated = today` because the
`whenCreated` AD attribute is schema-protected and cannot be backdated. The
`-IncludeNewlyCreated` switch bypasses the too-young filter for lab validation. See
[lab-scenarios.md, Scenario 7](lab-scenarios.md#scenario-7--too-young-account-negative-test)
for the full explanation.

### Seed script fails to add members to `Domain Admins` / `Backup Operators`

The groups are probably still renamed by Step 12. Run
`.\lab\Set-LabLocalizedGroupNames.ps1 -Revert`, then re-run the seed.

### Time-related authentication failures (Kerberos clock skew)

Kerberos rejects requests with a clock skew greater than 5 minutes. If your VM's clock
drifts (common after host sleep/resume), fix it:

```powershell
w32tm /resync
```

---

## Resetting the lab

To start over, revert to the `clean-dc-no-seed` snapshot taken in Step 8 and re-run
Step 9. The seed script is idempotent so re-running it on a partially seeded state is
also safe.

To delete everything seeded but keep the DC, a cleanup script is **not** included in
this version of the toolkit. As a workaround, every seeded object has its `Description`
field starting with `[SEEDED-LAB]`, so the following one-liner removes them:

```powershell
# DESTRUCTIVE — review the matched objects with -WhatIf first
Get-ADUser  -Filter "Description -like '[SEEDED-LAB]*'" | Remove-ADUser  -Confirm:$false -WhatIf
Get-ADGroup -Filter "Description -like '[SEEDED-LAB]*'" | Remove-ADGroup -Confirm:$false -WhatIf
```

Remove the `-WhatIf` once you have confirmed the list. This will not delete the OUs
(create them empty is fine for re-seeding).

---

## What is intentionally NOT covered

The lab is the minimum environment needed to exercise the toolkit's four detection
scripts. The following are out of scope for Phase 1 and would be added if/when the
toolkit covers the corresponding detection:

- Additional domain controllers (would let you exercise `-AccurateMode` on
  `Get-InactiveUsers.ps1`, and a DC with a different RC4 posture for
  `Get-KerberoastableAccounts.ps1 -DcRc4Posture`)
- Read-only domain controllers (the RODC clause of the DC listing in
  `Get-KerberoastableAccounts.ps1` and the `krbtgt_<n>` exclusion)
- Domain trusts and Foreign Security Principals (would exercise the FSP handling in
  `Get-PrivilegedUsers.ps1`)
- Group Managed Service Accounts (requires `Add-KdsRootKey` and a second waiting
  period; would exercise the gMSA paths in `Get-InactiveUsers.ps1` and
  `Get-PasswordNeverExpires.ps1`)
- Active Directory Certificate Services (would exercise ADCS-related findings)
- Multiple sites and inter-site replication
- Fine-Grained Password Policies (PSOs)

These are candidates for a future lab expansion as the toolkit grows.
