<#
.SYNOPSIS
    Idempotently populates an Active Directory lab with intentionally misconfigured users,
    groups, and OUs that exercise every detection vector of the IAM Toolkit scripts.

.DESCRIPTION
    Creates ~40 users distributed across realistic OUs (IT, HR, Finance, Management, Service
    Accounts, Disabled Users) with deliberate IAM misconfigurations clustered to mirror
    patterns seen in production audits: stale privileged accounts, legacy service accounts
    with DA + PNE, never-logged-in provisioning leftovers, empty/orphan groups, a
    too-young account that demonstrates the `Get-InactiveUsers.ps1` exclusion filter,
    seven service accounts carrying an SPN - one per branch of the encryption-type
    decoding and severity grading in `Get-KerberoastableAccounts.ps1` - and three
    accounts holding Domain Admin-equivalent directory permissions without any group
    membership, for `Get-DangerousAdPermissions.ps1`.

    The seed only writes attributes and ACEs. It requests no Kerberos ticket, runs no
    replication and no attack; it reproduces, in an isolated lab with synthetic data,
    the configurations the read-only audit scripts are meant to detect.

    The script is idempotent: re-running it leaves the lab in the same final state and
    reports what was created vs. updated vs. left untouched.

    Every seeded object carries the marker "[SEEDED-LAB]" at the start of its Description
    attribute so a future cleanup script can identify them precisely.

    Safety: by default the script refuses to run against any domain other than `lab.local`.
    Pass -Force to override (you assume responsibility for the target).

.PARAMETER DomainDN
    Distinguished name of the target domain. Auto-detected via Get-ADDomain when omitted.

.PARAMETER DefaultPassword
    Password assigned to every seeded user. Must satisfy the domain password policy.
    Default: 'LabPass!2026Demo' (meets default Win Server policy: 16 chars, 4 character
    classes, no username substring).

.PARAMETER Force
    Bypass the lab.local safety check. Use only when you have verified the target domain
    is isolated and intended for IAM toolkit testing.

.EXAMPLE
    .\seed-test-users.ps1
    Seeds the lab using auto-detected lab.local domain.

.EXAMPLE
    .\seed-test-users.ps1 -DefaultPassword 'CustomLab!2026'
    Uses a different password for seeded users.

.NOTES
    Misconfiguration coverage (as observed against the lab after seed run - the
    inactivity intent is preserved via the InactiveDays / NeverLoggedIn markers on
    New-LabUser, but AD prevents backdating lastLogonTimestamp via LDAP so both
    kinds of accounts appear as never-authenticated in Get-InactiveUsers.ps1):

      Never-authenticated (visible with Get-InactiveUsers -IncludeNewlyCreated) : 9 enabled
        - 5 carry InactiveDays intent  : mlefevre, sysadmin-legacy, alopez, ccfo, svc-legacy
        - 4 carry NeverLoggedIn intent : cstein, ldubois, jthomas, svc-print
        (in practice every enabled seeded account is never-authenticated: 32 rows)
      Privileged (direct DA membership)          : 4  (spec: 3+)
      Privileged (other sensitive groups)        : 3
      PasswordNeverExpires set (enabled)         : 9  (spec: 5+)
      PasswordNeverExpires set (disabled, seen with -IncludeDisabled) : 1  (wlegacy)
      Service account with DA                    : 2  (spec: 1+)
      Empty/orphan groups                        : 2  (spec: 2+)
      Nested group memberships (privilege)       : 2 chains
      Must-change-at-next-logon                  : 1  (edge-case finding)
      User accounts with an SPN (kerberoastable) : 7  (one per decoding branch)

    Cross-vector findings (the gold for lab demos):
      svc-legacy        : DA + PNE + never authenticated since creation - nobody
                          knows what it is for, nobody watches it, and it holds DA
      sysadmin-legacy   : BackupOp + PNE + never authenticated
      svc-backup        : DA + PNE + SPN in RC4 - the Kerberoasting worst case
                          (Critical in Get-KerberoastableAccounts.ps1)
      mlefevre          : DA + never authenticated (stale-privileged semantic)
      ldubois           : created today, never authenticated - demonstrates the
                          too-young filter of Get-InactiveUsers.ps1

    Why every seeded user has whenCreated = today AND appears never-authenticated:
      Three AD-owned attributes cannot be backdated via LDAP writes, regardless of
      caller privilege:
        - whenCreated        - schema flags OPERATIONAL + NO_USER_MODIFY. Absolute refusal.
        - lastLogonTimestamp - owned by the SAM ("Access to the attribute is not
                               permitted because the attribute is owned by the
                               Security Accounts Manager"). Populated only by real
                               authentications.
        - pwdLastSet         - accepts only 0 (force change at next logon) and -1
                               (mark as just changed). Any past FileTime value is
                               rejected with "The parameter is incorrect".
      Consequences for the lab:
        - InactiveDays and NeverLoggedIn are semantic markers (visible in the
          account Description). They do NOT drive AD attribute writes.
        - PasswordAge in the Get-PasswordNeverExpires.ps1 report is uniform (~seed
          run day) across seeded accounts. The lab demonstrates PNE detection, not
          age comparison across accounts.
        - lab-scenarios.md is calibrated for this reality: privileged service
          accounts never used since creation are themselves a finding at least as
          severe as "inactive for 400 days".

    Kerberoastable service accounts (Get-KerberoastableAccounts.ps1 fixtures):
      One account per branch of the encryption-type decoding and severity grading.
      Expected output of the audit script after SDProp has propagated (7 rows,
      default -DcRc4Posture Unknown):

        Account       Groups         msDS-SupportedEncryptionTypes  Expected
        ------------  -------------  -----------------------------  -----------------------
        svc-backup    Domain Admins  0x04 (RC4 only)                Critical / RC4
        svc-web       none           0x04 (RC4 only)                Medium   / RC4
        svc-mixed     none           0x1C (RC4 + AES128 + AES256)   Medium   / RC4+AES
        svc-rc4aes    none           0x24 (RC4 + AES session key)   Medium   / RC4
        svc-nocipher  none           0x20 (AES session key alone)   Medium   / NoTicketCipher
        svc-default   none           attribute absent               Medium   / NotConfigured
        svc-modern    none           0x18 (AES128 + AES256)         Low      / AES

      With -DcRc4Posture Protected, svc-default, svc-mixed and svc-nocipher move to
      Low (NotExposed, DcPosture:Protected); the four other rows are graded from
      their attribute. Measured on lab.local, 2-Jan-2027 (three postures, 21 rows
      as expected).

      svc-mixed is the fixture for point 5b of the audit script's Validation status.
      Measured 29-Dec-2026: a client that advertises RC4 only gets an AES256 ticket
      (RC4 session key) for this 0x1C account. svc-rc4aes carries the value
      KB5073381 suggests for a keytab that only holds RC4 keys (0x24): RC4 ticket
      (measured), AES session key with a standard client. svc-nocipher carries a
      non-zero value with no ticket cipher bit, not documented by Microsoft:
      measured as handled like an absent attribute (KDCSVC 203 for an RC4-only
      client, AES256 ticket for a standard one). svc-backup only reads Critical once SDProp
      has set adminCount = 1 (lab-setup.md, Step 10).

      How the SPN is set: by writing the servicePrincipalName attribute directly
      (Set-ADUser -Replace), not with setspn.exe. Same LDAP write path as every
      other attribute the seed manages, so the current value can be read back and
      compared before writing (strict idempotency), and no extra binary is needed.
      Domain controllers enforce SPN uniqueness on write (Windows Server 2012 R2 and
      later), which is the protection setspn -S would otherwise add. Every SPN uses
      a lab.local host name; the hosts do not need to exist - an SPN is a string
      the KDC maps to an account, and nothing in the seed resolves it.

    Dangerous directory permissions (Get-DangerousAdPermissions.ps1 fixtures):
      Three accounts that are members of no protected group, so that
      Get-PrivilegedUsers and adminCount never see them:

        Account      ACE written                                  Expected
        -----------  -------------------------------------------  ------------------
        svc-sync     DS-Replication-Get-Changes and               2 rows, Critical
                     DS-Replication-Get-Changes-All on the        (DCSync)
                     domain root
        svc-dirsync  DS-Replication-Get-Changes only, domain root 1 row, Medium
        hd-legacy    WriteDacl on CN=AdminSDHolder,CN=System      1 row Critical on
                                                                  AdminSDHolder +
                                                                  1 per SDProp-
                                                                  protected group

      hd-legacy's ACE is written on AdminSDHolder, never on a protected group
      directly: SDProp would erase an ACE set on Domain Admins at its next run. Once
      SDProp has run (forced in lab-setup.md, Step 10), the ACE is on each of the 10
      SDProp-protected groups among the 13 audited ones, and on every protected
      account. The ACEs carry no Description: cleanup identifies them by their
      trustee, a [SEEDED-LAB] account.

      Scenarios: svc-sync is a former synchronisation tool whose rights were never
      removed; svc-dirsync exports the directory without the secrets; hd-legacy is a
      helpdesk right granted "temporarily" long ago.

    Backdating that would work but is not attempted here:
      Manipulating the DC clock (Set-Date on the DC while stopped, or Azure VM
      snapshot / restore) can produce past PasswordLastSet values organically. That
      belongs to a separate lab-helper if ever needed - the seed stays LDAP-only.

    Idempotency:
      OUs:           queried by Name under parent; created only if absent.
      Users:         queried by SamAccountName; created if absent, updated if
                     Description / Enabled / PasswordNeverExpires /
                     ChangePasswordAtLogon differ. ChangePasswordAtLogon is read
                     back from the raw pwdLastSet (Int64 FileTime, 0 = must
                     change at next logon) and re-applied only when requested
                     and pwdLastSet is not 0. A second run reports
                     UsersUpdated = 0. The reverse case (pwdLastSet = 0 on an
                     account that does not request it) is not corrected: no
                     seeded account is in that state.
      Groups:        queried by Name; created if absent.
      Memberships:   Get-ADGroupMember checked before Add-ADGroupMember.
      SPN / enc.:    servicePrincipalName compared as a case-insensitive set, and
                     msDS-SupportedEncryptionTypes compared as an integer with
                     absent-vs-absent handled explicitly; written only on a real
                     difference. A second run reports KerberosConfigUpdated = 0.
      ACEs:          the explicit (non-inherited) Allow ACEs of the target are read
                     and the ACE is added only if none already grants the same
                     trustee the same rights on the same object GUID. A second run
                     reports AclUpdated = 0.

    Requires the ActiveDirectory PowerShell module (RSAT-AD-PowerShell) and Domain
    Admin rights (to add members to protected groups and to write the DACL of the
    domain root and of AdminSDHolder; adminCount and AdminSDHolder propagation depend
    on SDProp scheduling - see lab-setup.md for the forcing procedure).
#>

[CmdletBinding()]
param(
    [Parameter()]
    [string]$DomainDN,

    [Parameter()]
    [string]$DefaultPassword = 'LabPass!2026Demo',

    [Parameter()]
    [switch]$Force
)

if (-not (Get-Module -ListAvailable -Name ActiveDirectory)) {
    throw "The ActiveDirectory module is not installed. Install RSAT (RSAT-AD-PowerShell) and re-run."
}
Import-Module ActiveDirectory -ErrorAction Stop
# System.DirectoryServices provides ActiveDirectoryRights / ActiveDirectoryAccessRule
# for the ACL fixtures; loaded explicitly rather than relying on the AD module.
Add-Type -AssemblyName System.DirectoryServices

# --- Safety: refuse non-lab domains unless -Force ---
try {
    $domain = Get-ADDomain -ErrorAction Stop
}
catch {
    throw "Cannot reach an Active Directory domain. Run this script on a domain controller or a host with RSAT and a working domain context."
}

if (-not $DomainDN) { $DomainDN = $domain.DistinguishedName }
$domainName = $domain.DNSRoot

if ($domainName -ne 'lab.local' -and -not $Force) {
    throw "Refusing to seed: current domain '$domainName' is not 'lab.local'. Re-run with -Force only after verifying the target is an isolated lab environment."
}

Write-Host "Seeding lab domain: $domainName ($DomainDN)" -ForegroundColor Cyan

# Single upfront advisory (replaces the per-account backdate warnings from earlier versions)
Write-Warning @"
Backdating notice: lastLogonTimestamp and pwdLastSet cannot be aged via LDAP writes
(lastLogonTimestamp is SAM-owned, pwdLastSet accepts only 0 / -1). Accounts marked
InactiveDays=N or NeverLoggedIn=true in the seed plan will appear as never-authenticated
in Get-InactiveUsers.ps1 output. The semantic intent lives in each account's Description
and in the seed plan itself. See the .NOTES block of this script for the full explanation.
"@

# --- Summary state ---
$summary = [PSCustomObject]@{
    OUsCreated             = 0
    OUsExisting            = 0
    UsersCreated           = 0
    UsersUpdated           = 0
    UsersExistingUnchanged = 0
    GroupsCreated          = 0
    GroupsExisting         = 0
    MembershipsAdded       = 0
    MembershipsExisting    = 0
    KerberosConfigUpdated  = 0
    KerberosConfigUnchanged = 0
    AclUpdated             = 0
    AclUnchanged           = 0
    Warnings               = New-Object System.Collections.Generic.List[string]
}

$marker = '[SEEDED-LAB]'

# msDS-SupportedEncryptionTypes cipher bits (MS-KILE 2.2.7) and the combinations
# the Kerberoasting fixtures use. Same bit values as Get-KerberoastableAccounts.ps1.
$ENCTYPE_RC4_HMAC  = 0x04
$ENCTYPE_AES128    = 0x08
$ENCTYPE_AES256    = 0x10
$ENCTYPES_RC4_ONLY = $ENCTYPE_RC4_HMAC                                  # 0x04
$ENCTYPES_AES_ONLY = $ENCTYPE_AES128 -bor $ENCTYPE_AES256               # 0x18
$ENCTYPES_RC4_AES  = $ENCTYPE_RC4_HMAC -bor $ENCTYPES_AES_ONLY          # 0x1C
$ENCTYPE_AES_SK    = 0x20                                               # AES256-CTS-HMAC-SHA1-96-SK, session key only
$ENCTYPES_RC4_AESSK = $ENCTYPE_RC4_HMAC -bor $ENCTYPE_AES_SK            # 0x24
$ENCTYPES_SK_ONLY  = $ENCTYPE_AES_SK                                    # 0x20, no ticket cipher
$ENCTYPES_ATTR     = 'msDS-SupportedEncryptionTypes'

# Extended-right GUIDs used by the ACL fixtures. Fixed by the AD schema, identical
# in every forest; same values as Get-DangerousAdPermissions.ps1.
$GUID_DS_REPLICATION_GET_CHANGES     = [guid]'1131f6aa-9c07-11d1-f79f-00c04fc2dcd2'   # DS-Replication-Get-Changes
$GUID_DS_REPLICATION_GET_CHANGES_ALL = [guid]'1131f6ad-9c07-11d1-f79f-00c04fc2dcd2'   # DS-Replication-Get-Changes-All

# --- Helpers ---

function New-LabOU {
    param([string]$Name, [string]$ParentDN)

    $existing = Get-ADOrganizationalUnit -Filter "Name -eq `"$Name`"" -SearchBase $ParentDN -SearchScope OneLevel -ErrorAction SilentlyContinue
    if ($existing) {
        $script:summary.OUsExisting++
        return $existing.DistinguishedName
    }
    try {
        $ou = New-ADOrganizationalUnit -Name $Name -Path $ParentDN -ProtectedFromAccidentalDeletion $false -PassThru -ErrorAction Stop
        $script:summary.OUsCreated++
        return $ou.DistinguishedName
    }
    catch {
        $script:summary.Warnings.Add("OU '$Name' create failed: $($_.Exception.Message)")
        throw
    }
}

function Add-LabGroupMember {
    param([string]$Group, [string]$MemberSam)

    try {
        $current = Get-ADGroupMember -Identity $Group -ErrorAction Stop
        if ($current | Where-Object { $_.SamAccountName -eq $MemberSam -or $_.Name -eq $MemberSam }) {
            $script:summary.MembershipsExisting++
            return
        }
        Add-ADGroupMember -Identity $Group -Members $MemberSam -ErrorAction Stop
        $script:summary.MembershipsAdded++
    }
    catch {
        $script:summary.Warnings.Add("Add '$MemberSam' to '$Group' failed: $($_.Exception.Message)")
    }
}

function Set-LabServiceAccountKerberos {
    # Converges servicePrincipalName and msDS-SupportedEncryptionTypes on one
    # account. Desired $SupportedEncryptionTypes = $null means "attribute absent".
    param(
        [Parameter(Mandatory)][string]$Sam,
        [Parameter(Mandatory)][string[]]$ServicePrincipalNames,
        [Parameter()][AllowNull()][object]$SupportedEncryptionTypes
    )

    try {
        # Verified on lab.local, 27-Nov-2026: the hyphenated attribute name is
        # accepted by -Properties and comes back as $null when absent, an integer
        # when set.
        $u = Get-ADUser -Identity $Sam -Properties servicePrincipalName, $ENCTYPES_ATTR -ErrorAction Stop
    }
    catch {
        $script:summary.Warnings.Add("Kerberos config read on '$Sam' failed: $($_.Exception.Message)")
        return
    }

    # SPNs compared as a case-insensitive set. Nulls are filtered first: an absent
    # attribute must become an empty set - @($null) has Count 1 and would never
    # compare equal, re-writing the attribute on every run.
    $normalize = {
        param($values)
        (@($values | Where-Object { $_ } | ForEach-Object { ([string]$_).ToLowerInvariant() }) | Sort-Object -Unique) -join "`n"
    }
    $spnInSync = (& $normalize $u.servicePrincipalName) -ceq (& $normalize $ServicePrincipalNames)

    $currentEnc = $u.$ENCTYPES_ATTR
    if ($null -ne $currentEnc) { $currentEnc = [int]$currentEnc }
    if ($null -eq $SupportedEncryptionTypes) {
        $encInSync = ($null -eq $currentEnc)
    }
    else {
        $encInSync = ($null -ne $currentEnc) -and ($currentEnc -eq [int]$SupportedEncryptionTypes)
    }

    if ($spnInSync -and $encInSync) {
        $script:summary.KerberosConfigUnchanged++
        return
    }

    Write-Verbose ("Kerberos config '{0}': spnInSync={1} enc current={2} desired={3}" -f `
        $Sam, $spnInSync, $currentEnc, $SupportedEncryptionTypes)

    if (-not $spnInSync) {
        try {
            # SPN written through the attribute, not setspn.exe.
            # Verified on lab.local, 27-Nov-2026.
            Set-ADUser -Identity $u -Replace @{ servicePrincipalName = [string[]]$ServicePrincipalNames } -ErrorAction Stop
        }
        catch {
            $script:summary.Warnings.Add("SPN write on '$Sam' failed: $($_.Exception.Message)")
            return
        }
    }

    if (-not $encInSync) {
        try {
            # Replace with an int and Clear on the hyphenated attribute.
            # Verified on lab.local, 27-Nov-2026: first run KerberosConfigUpdated = 5,
            # second run KerberosConfigUpdated = 0.
            if ($null -eq $SupportedEncryptionTypes) {
                Set-ADUser -Identity $u -Clear $ENCTYPES_ATTR -ErrorAction Stop
            }
            else {
                Set-ADUser -Identity $u -Replace @{ $ENCTYPES_ATTR = [int]$SupportedEncryptionTypes } -ErrorAction Stop
            }
        }
        catch {
            $script:summary.Warnings.Add("$ENCTYPES_ATTR write on '$Sam' failed: $($_.Exception.Message)")
            return
        }
    }

    $script:summary.KerberosConfigUpdated++
}

function Set-LabAce {
    <#
        Adds one explicit Allow ACE (no inheritance) for a seeded account on a
        target object, unless an explicit Allow ACE already grants that trustee at
        least those rights on that object GUID.
    #>
    param(
        [Parameter(Mandatory)][string]$TargetDN,
        [Parameter(Mandatory)][string]$TrusteeSam,
        [Parameter(Mandatory)][System.DirectoryServices.ActiveDirectoryRights]$Rights,
        [Parameter()][guid]$ObjectType = [guid]::Empty
    )

    $label = "ACE $Rights$(if ($ObjectType -ne [guid]::Empty) { " ($ObjectType)" }) for '$TrusteeSam' on '$TargetDN'"
    try {
        $sid = (Get-ADUser -Identity $TrusteeSam -ErrorAction Stop).SID
        $obj = Get-ADObject -Identity $TargetDN -Properties nTSecurityDescriptor -ErrorAction Stop
    }
    catch {
        $script:summary.Warnings.Add("$label read failed: $($_.Exception.Message)")
        return
    }

    $sd = $obj.nTSecurityDescriptor
    $wanted = [int]$Rights
    $present = @($sd.GetAccessRules($true, $false, [System.Security.Principal.SecurityIdentifier]) | Where-Object {
        $_.IdentityReference.Value -eq $sid.Value -and
        $_.AccessControlType -eq [System.Security.AccessControl.AccessControlType]::Allow -and
        (([int]$_.ActiveDirectoryRights -band $wanted) -eq $wanted) -and
        $_.ObjectType -eq $ObjectType
    })
    if ($present.Count -gt 0) {
        $script:summary.AclUnchanged++
        return
    }

    try {
        $rule = New-Object System.DirectoryServices.ActiveDirectoryAccessRule(
            $sid, $Rights, [System.Security.AccessControl.AccessControlType]::Allow, $ObjectType,
            [System.DirectoryServices.ActiveDirectorySecurityInheritance]::None)
        $sd.AddAccessRule($rule)
        # DACL written back with Set-ADObject -Replace on nTSecurityDescriptor (no
        # AD: drive dependency). Measured on lab.local, 29-Nov-2026: the write
        # succeeds on the domain root and on AdminSDHolder (AclUpdated = 4), owners
        # unchanged, ACE count 53 -> 56 on the root and 23 -> 24 on AdminSDHolder;
        # second run AclUpdated = 0, AclUnchanged = 4.
        Set-ADObject -Identity $TargetDN -Replace @{ nTSecurityDescriptor = $sd } -ErrorAction Stop
        $script:summary.AclUpdated++
    }
    catch {
        $script:summary.Warnings.Add("$label write failed: $($_.Exception.Message)")
    }
}

function New-LabUser {
    param(
        [Parameter(Mandatory)][string]$Sam,
        [Parameter(Mandatory)][string]$Name,
        [Parameter(Mandatory)][string]$OU,
        [Parameter()][string]$Description = $marker,
        [Parameter()][bool]$PNE = $false,
        [Parameter()][bool]$ChangePasswordAtLogon = $false,
        [Parameter()][bool]$Disabled = $false,
        # Semantic-only markers: preserved so the seed plan carries pedagogical
        # intent (readable in the plan and echoed in the Description). NOT applied
        # to lastLogonTimestamp - that attribute is SAM-owned and refuses LDAP writes.
        [Parameter()][bool]$NeverLoggedIn = $false,
        [Parameter()][int]$InactiveDays = 0,
        [Parameter()][string[]]$AddToGroups = @(),
        # Kerberoasting fixtures: managed only when at least one SPN is given.
        # $SupportedEncryptionTypes = $null then means "attribute absent".
        [Parameter()][string[]]$ServicePrincipalNames = @(),
        [Parameter()][AllowNull()][object]$SupportedEncryptionTypes = $null
    )

    $ouDN = "OU=$OU,$script:DomainDN"
    # userAccountControl is fetched so we can derive Enabled and PasswordNeverExpires
    # directly from its bits. The friendly .Enabled / .PasswordNeverExpires properties
    # were not reliably comparable across seed re-runs (10-Sep-2026 observation:
    # 9 spurious "updated" events per re-run, exactly matching the count of PNE=$true
    # accounts, because $existing.PasswordNeverExpires read as unequal to $PNE even
    # when the account was already correctly configured). Deriving from UAC bypasses
    # that friendly-property quirk entirely.
    # pwdLastSet is fetched raw so ChangePasswordAtLogon can be read back (0 = the
    # user must change the password at next logon).
    $existing = Get-ADUser -Filter "SamAccountName -eq `"$Sam`"" -Properties Description, userAccountControl, pwdLastSet -ErrorAction SilentlyContinue

    if (-not $existing) {
        $securePwd = ConvertTo-SecureString $DefaultPassword -AsPlainText -Force
        $parts = $Name -split ' ', 2
        $first = $parts[0]
        $last  = if ($parts.Count -gt 1) { $parts[1] } else { $parts[0] }

        try {
            New-ADUser `
                -Name              $Name `
                -SamAccountName    $Sam `
                -UserPrincipalName "$Sam@$script:domainName" `
                -GivenName         $first `
                -Surname           $last `
                -DisplayName       $Name `
                -Description       $Description `
                -Path              $ouDN `
                -AccountPassword   $securePwd `
                -Enabled           (-not $Disabled) `
                -PasswordNeverExpires:$PNE `
                -ChangePasswordAtLogon:$ChangePasswordAtLogon `
                -ErrorAction Stop
            $script:summary.UsersCreated++
        }
        catch {
            $script:summary.Warnings.Add("User '$Sam' create failed: $($_.Exception.Message)")
            return
        }
    }
    else {
        # Idempotent update: align only the attributes we care about.
        # Enabled and PasswordNeverExpires are derived from the UAC bits directly
        # (see the fetch comment above).
        $uac            = [int]$existing.userAccountControl
        $currentEnabled = -not (($uac -band 0x2)     -ne 0)   # 0x2     = ACCOUNTDISABLE
        $currentPNE     =        ($uac -band 0x10000) -ne 0   # 0x10000 = DONT_EXPIRE_PASSWORD

        # ChangePasswordAtLogon = $true is stored as pwdLastSet = 0. The raw value
        # is an Int64 FileTime: compare it as [Int64], never as a date. A missing
        # value is treated as "not set", so the flag is re-applied rather than
        # silently skipped.
        # Verified on lab.local, 28-Nov-2026: -Properties pwdLastSet returns the raw
        # Int64, and the second run reports UsersUpdated = 0 (ptaylor no longer
        # re-applied).
        $currentMustChange = ($null -ne $existing.pwdLastSet) -and ([Int64]$existing.pwdLastSet -eq 0)

        $updateParams = @{}
        if ($existing.Description -ne $Description)     { $updateParams.Description          = $Description }
        if ($currentEnabled       -ne (-not $Disabled)) { $updateParams.Enabled              = (-not $Disabled) }
        if ($currentPNE           -ne $PNE)             { $updateParams.PasswordNeverExpires = $PNE }
        if ($ChangePasswordAtLogon -and -not $currentMustChange) {
            # Requested but not in effect (pwdLastSet -ne 0): re-apply. The reverse
            # case is out of scope - see Idempotency in .NOTES.
            $updateParams.ChangePasswordAtLogon = $true
        }

        if ($updateParams.Count -gt 0) {
            # Diagnostic trace: on a re-run against unchanged state this should not
            # print at all (ptaylor included, now that ChangePasswordAtLogon is read
            # back from pwdLastSet). Any account appearing here means a comparison is
            # misfiring - the printed uac / pwdLastSet / current / desired values
            # say which one.
            Write-Verbose ("Updating '{0}': uac=0x{1:X} pwdLastSet={2} enabled {3}->{4} pne {5}->{6} mustChange {7}->{8} fields=[{9}]" -f `
                $Sam, $uac, $existing.pwdLastSet, $currentEnabled, (-not $Disabled), $currentPNE, $PNE, `
                $currentMustChange, $ChangePasswordAtLogon, ($updateParams.Keys -join ','))
            try {
                Set-ADUser -Identity $existing @updateParams -ErrorAction Stop
                $script:summary.UsersUpdated++
            }
            catch {
                $script:summary.Warnings.Add("User '$Sam' update failed: $($_.Exception.Message)")
            }
        }
        else {
            $script:summary.UsersExistingUnchanged++
        }
    }

    # Group memberships
    foreach ($g in $AddToGroups) { Add-LabGroupMember -Group $g -MemberSam $Sam }

    # SPN and encryption types (Kerberoasting fixtures only)
    if ($ServicePrincipalNames.Count -gt 0) {
        Set-LabServiceAccountKerberos -Sam $Sam -ServicePrincipalNames $ServicePrincipalNames -SupportedEncryptionTypes $SupportedEncryptionTypes
    }
}

function New-LabGroup {
    param(
        [Parameter(Mandatory)][string]$Name,
        [Parameter(Mandatory)][string]$OU,
        [Parameter()][string]$Description = $marker,
        [Parameter()][string[]]$Members = @(),
        [Parameter()][string[]]$NestedIn = @()
    )

    $ouDN = "OU=$OU,$script:DomainDN"
    $existing = Get-ADGroup -Filter "Name -eq `"$Name`"" -Properties Description -ErrorAction SilentlyContinue

    if (-not $existing) {
        try {
            New-ADGroup -Name $Name -SamAccountName $Name -GroupCategory Security -GroupScope Global -Path $ouDN -Description $Description -ErrorAction Stop
            $script:summary.GroupsCreated++
        }
        catch {
            $script:summary.Warnings.Add("Group '$Name' create failed: $($_.Exception.Message)")
            return
        }
    }
    else {
        $script:summary.GroupsExisting++
        if ($existing.Description -ne $Description) {
            try { Set-ADGroup -Identity $existing -Description $Description -ErrorAction Stop } catch {}
        }
    }

    foreach ($m in $Members)  { Add-LabGroupMember -Group $Name   -MemberSam $m }
    foreach ($p in $NestedIn) { Add-LabGroupMember -Group $p      -MemberSam $Name }
}

# --- Seed plan ---

# OUs
$ouNames = 'IT', 'HR', 'Finance', 'Management', 'Service Accounts', 'Disabled Users'
foreach ($ou in $ouNames) { [void] (New-LabOU -Name $ou -ParentDN $DomainDN) }

# Users (40 total) - clustered to produce realistic cross-vector findings.
# NOTE: PasswordAgeDays was removed after the 26-Aug-2026 lab run - pwdLastSet only
# accepts 0 / -1 via LDAP. InactiveDays / NeverLoggedIn remain as semantic markers.
$users = @(
    # IT (9) - privileged + stale + legacy
    @{ Sam='jadams';          Name='James Adams';        OU='IT'; Description="$marker IT admin, active, Direct DA";                              AddToGroups=@('Domain Admins') }
    @{ Sam='mlefevre';        Name='Marc Lefevre';       OU='IT'; Description="$marker Stale DA - intent inactive 180d (appears never-authenticated in reports)";          AddToGroups=@('Domain Admins'); InactiveDays=180 }
    @{ Sam='sysadmin-legacy'; Name='Legacy Sysadmin';    OU='IT'; Description="$marker Triple finding: BackupOp + PNE + intent inactive 250d";           AddToGroups=@('Backup Operators'); PNE=$true; InactiveDays=250 }
    @{ Sam='ptaylor';         Name='Patricia Taylor';    OU='IT'; Description="$marker Must change password at next logon";                       ChangePasswordAtLogon=$true }
    @{ Sam='akovach';         Name='Anna Kovach';        OU='IT'; Description="$marker Normal IT user (baseline)" }
    @{ Sam='rmills';          Name='Robert Mills';       OU='IT'; Description="$marker PNE set (uniform PasswordAge across seeded PNE accounts)";                                PNE=$true }
    @{ Sam='cstein';          Name='Catherine Stein';    OU='IT'; Description="$marker Provisioning leftover - never logged in";                  NeverLoggedIn=$true }
    @{ Sam='ldubois';         Name='Lucas Dubois';       OU='IT'; Description="$marker Edge case: created today, never logged in (too-young filter demo)"; NeverLoggedIn=$true }
    @{ Sam='hd-legacy';       Name='Helpdesk Legacy';    OU='IT'; Description="$marker Helpdesk: WriteDacl on AdminSDHolder granted 'temporarily' long ago (expected Critical, propagated by SDProp)" }

    # HR (6) - mostly normal + a stale PNE
    @{ Sam='mbianchi';        Name='Maria Bianchi';      OU='HR'; Description="$marker HR manager" }
    @{ Sam='ksimon';          Name='Karen Simon';        OU='HR'; Description="$marker HR analyst" }
    @{ Sam='alopez';          Name='Ana Lopez';          OU='HR'; Description="$marker PNE + intent inactive 120d";                                      PNE=$true; InactiveDays=120 }
    @{ Sam='jthomas';         Name='John Thomas';        OU='HR'; Description="$marker Never logged in (HR ghost)";                               NeverLoggedIn=$true }
    @{ Sam='ewright';         Name='Emily Wright';       OU='HR'; Description="$marker Normal HR user" }
    @{ Sam='dweber';          Name='Daniel Weber';       OU='HR'; Description="$marker Normal HR user" }

    # Finance (5)
    @{ Sam='gnakamura';       Name='Gen Nakamura';       OU='Finance'; Description="$marker Finance director" }
    @{ Sam='pkim';            Name='Paul Kim';           OU='Finance'; Description="$marker PNE set";                                              PNE=$true }
    @{ Sam='msanchez';        Name='Maria Sanchez';      OU='Finance'; Description="$marker Normal finance user" }
    @{ Sam='tbrown';          Name='Thomas Brown';       OU='Finance'; Description="$marker Normal finance user" }
    @{ Sam='hwhite';          Name='Henry White';        OU='Finance'; Description="$marker Normal finance user" }

    # Management (4) - excessive privilege + PNE on a key role
    @{ Sam='aceo';            Name='Alex CEO';           OU='Management'; Description="$marker CEO with excessive Account Operators privilege";  AddToGroups=@('Account Operators') }
    @{ Sam='bcoo';            Name='Brian COO';          OU='Management'; Description="$marker Normal exec" }
    @{ Sam='ccfo';            Name='Catherine CFO';      OU='Management'; Description="$marker CFO with PNE + intent inactive 100d";                    PNE=$true; InactiveDays=100 }
    @{ Sam='dvp';             Name='David VP';           OU='Management'; Description="$marker Normal VP" }

    # Service Accounts (13) - the high-value findings
    @{ Sam='svc-backup';      Name='svc-backup';         OU='Service Accounts'; Description="$marker Legacy service account: DA + PNE + SPN in RC4 (Kerberoasting worst case)"; AddToGroups=@('Domain Admins');      PNE=$true; ServicePrincipalNames=@('MSSQLSvc/bkp-sql01.lab.local:1433'); SupportedEncryptionTypes=$ENCTYPES_RC4_ONLY }
    @{ Sam='svc-sql';         Name='svc-sql';            OU='Service Accounts'; Description="$marker BackupOp + PNE";                                          AddToGroups=@('Backup Operators');   PNE=$true }
    @{ Sam='svc-print';       Name='svc-print';          OU='Service Accounts'; Description="$marker Service account never logged in (dead service?)";          NeverLoggedIn=$true }
    @{ Sam='svc-monitor';     Name='svc-monitor';        OU='Service Accounts'; Description="$marker PNE, no admin";                                            PNE=$true }
    @{ Sam='svc-legacy';      Name='svc-legacy';         OU='Service Accounts'; Description="$marker WORST CASE: DA + PNE + never authenticated since creation";                     AddToGroups=@('Domain Admins');      PNE=$true; InactiveDays=400 }

    # Kerberoastable fixtures - one per encryption-type branch (see .NOTES)
    @{ Sam='svc-web';         Name='svc-web';            OU='Service Accounts'; Description="$marker SPN, RC4 only, unprivileged (expected Medium / RC4)";            ServicePrincipalNames=@('HTTP/intranet.lab.local');          SupportedEncryptionTypes=$ENCTYPES_RC4_ONLY }
    @{ Sam='svc-modern';      Name='svc-modern';         OU='Service Accounts'; Description="$marker SPN, AES only, unprivileged (expected Low / AES)";               ServicePrincipalNames=@('HTTP/portal.lab.local');            SupportedEncryptionTypes=$ENCTYPES_AES_ONLY }
    @{ Sam='svc-mixed';       Name='svc-mixed';          OU='Service Accounts'; Description="$marker SPN, RC4 + AES (0x1C), unprivileged (expected Medium / RC4+AES)"; ServicePrincipalNames=@('MSSQLSvc/app-sql01.lab.local:1433'); SupportedEncryptionTypes=$ENCTYPES_RC4_AES }
    @{ Sam='svc-default';     Name='svc-default';        OU='Service Accounts'; Description="$marker SPN, enc. types attribute absent (expected Medium / NotConfigured)"; ServicePrincipalNames=@('HTTP/legacy-app.lab.local');       SupportedEncryptionTypes=$null }
    # The two fixtures below: first written on lab.local 12-Dec-2026 (run 1: 2
    # created, KerberosConfigUpdated 2; run 2: 0 / 0); unchanged on 2-Jan-2027.
    @{ Sam='svc-rc4aes';      Name='svc-rc4aes';         OU='Service Accounts'; Description="$marker SPN, RC4 + AES session key (0x24), unprivileged (expected Medium / RC4)"; ServicePrincipalNames=@('HTTP/keytab-app.lab.local');    SupportedEncryptionTypes=$ENCTYPES_RC4_AESSK }
    @{ Sam='svc-nocipher';    Name='svc-nocipher';       OU='Service Accounts'; Description="$marker SPN, 0x20 alone - no ticket cipher bit, unprivileged (expected Medium / NoTicketCipher)"; ServicePrincipalNames=@('HTTP/session-only.lab.local'); SupportedEncryptionTypes=$ENCTYPES_SK_ONLY }

    # Dangerous ACL fixtures - no group membership (see .NOTES)
    @{ Sam='svc-sync';        Name='svc-sync';           OU='Service Accounts'; Description="$marker Former sync tool: both replication rights on the domain root never removed (expected Critical / DCSync)" }
    @{ Sam='svc-dirsync';     Name='svc-dirsync';        OU='Service Accounts'; Description="$marker Directory export tool: DS-Replication-Get-Changes only (expected Medium)" }

    # Disabled Users (3) - should NOT appear in default-mode reports
    @{ Sam='jsmith';          Name='Jane Smith';         OU='Disabled Users'; Description="$marker Disabled, intent inactive 300d";                       Disabled=$true; InactiveDays=300 }
    @{ Sam='rpark';           Name='Ryan Park';          OU='Disabled Users'; Description="$marker Disabled, normal";                             Disabled=$true }
    @{ Sam='wlegacy';         Name='Walter Legacy';      OU='Disabled Users'; Description="$marker Disabled former DA member - PNE flag never removed at off-boarding (surfaces in Get-PasswordNeverExpires -IncludeDisabled)"; Disabled=$true; PNE=$true; InactiveDays=500 }
)

foreach ($u in $users) {
    $params = @{}
    foreach ($k in $u.Keys) { $params[$k] = $u[$k] }
    New-LabUser @params
}

# Groups (5) - empty/orphan + nesting chains
$groups = @(
    @{ Name='GG-IT-Admins';               OU='IT';               Description="$marker IT admin group, nested in Domain Admins";       Members=@('jadams','mlefevre');   NestedIn=@('Domain Admins') }
    @{ Name='GG-Finance-ReadOnly';        OU='Finance';          Description="$marker Finance read-only group (normal baseline)";     Members=@('gnakamura','pkim','tbrown') }
    @{ Name='GG-Empty-Legacy';            OU='IT';               Description="$marker Empty orphan group (legacy)" }
    @{ Name='GG-Orphan-2018';             OU='IT';               Description="$marker Empty orphan group (created 2018, never cleaned up)" }
    @{ Name='GG-Backup-Operators-Team';   OU='Service Accounts'; Description="$marker Nested in Backup Operators";                    Members=@('svc-sql');             NestedIn=@('Backup Operators') }
)

foreach ($g in $groups) {
    $params = @{}
    foreach ($k in $g.Keys) { $params[$k] = $g[$k] }
    New-LabGroup @params
}

# Dangerous ACL fixtures (3 accounts, 4 ACEs) - see .NOTES
$adminSdHolderDN = "CN=AdminSDHolder,CN=System,$DomainDN"
$aclFixtures = @(
    @{ TargetDN = $DomainDN;        TrusteeSam = 'svc-sync';    Rights = 'ExtendedRight'; ObjectType = $GUID_DS_REPLICATION_GET_CHANGES }
    @{ TargetDN = $DomainDN;        TrusteeSam = 'svc-sync';    Rights = 'ExtendedRight'; ObjectType = $GUID_DS_REPLICATION_GET_CHANGES_ALL }
    @{ TargetDN = $DomainDN;        TrusteeSam = 'svc-dirsync'; Rights = 'ExtendedRight'; ObjectType = $GUID_DS_REPLICATION_GET_CHANGES }
    # On AdminSDHolder, not on a protected group: SDProp would erase it there.
    @{ TargetDN = $adminSdHolderDN; TrusteeSam = 'hd-legacy';   Rights = 'WriteDacl' }
)
foreach ($a in $aclFixtures) { Set-LabAce @a }

# --- Summary ---
Write-Host ""
Write-Host "=== SEED SUMMARY ===" -ForegroundColor Cyan
$summary | Select-Object * -ExcludeProperty Warnings | Format-List

if ($summary.Warnings.Count -gt 0) {
    Write-Host "Warnings ($($summary.Warnings.Count)):" -ForegroundColor Yellow
    foreach ($w in $summary.Warnings) { Write-Host "  - $w" -ForegroundColor Yellow }
}
else {
    Write-Host "No warnings." -ForegroundColor Green
}

Write-Host ""
Write-Host "Next step: force SDProp so adminCount propagates immediately to the new" -ForegroundColor Cyan
Write-Host "  members of protected groups, and the AdminSDHolder ACE (hd-legacy) reaches" -ForegroundColor Cyan
Write-Host "  every protected group (otherwise Get-PrivilegedUsers under-reports and" -ForegroundColor Cyan
Write-Host "  Get-DangerousAdPermissions shows hd-legacy on AdminSDHolder only, until" -ForegroundColor Cyan
Write-Host "  SDProp runs - every 60 min of PDC uptime, not wall-clock time)." -ForegroundColor Cyan
Write-Host "  See lab-setup.md for the one-liner and the rationale." -ForegroundColor Cyan

Write-Host ""
Write-Host "Validate with (from the repository root):" -ForegroundColor Cyan
Write-Host "  .\scripts\powershell\Get-InactiveUsers.ps1        -IncludeNewlyCreated"
Write-Host "  .\scripts\powershell\Get-PrivilegedUsers.ps1"
Write-Host "  .\scripts\powershell\Get-PasswordNeverExpires.ps1"
Write-Host "  .\scripts\powershell\Get-KerberoastableAccounts.ps1"
Write-Host "  .\scripts\powershell\Get-DangerousAdPermissions.ps1"
