<#
.SYNOPSIS
    Detects user accounts exposed to Kerberoasting: enabled user objects that carry a
    Service Principal Name (SPN), graded by privilege and by the Kerberos encryption
    types the account accepts.

.DESCRIPTION
    Read-only audit. Queries the directory for user objects (never computers) whose
    servicePrincipalName attribute is populated, using a server-side LDAP filter, and
    reports each match with what an auditor needs to prioritise remediation:
    privilege (AdminCount), the encryption types the account accepts for service
    tickets (decoded from msDS-SupportedEncryptionTypes), and the age of its password.

    The script changes nothing in the directory and requests no Kerberos ticket. It
    identifies the configuration that makes an account crackable offline so that the
    configuration can be corrected before anyone exploits it.

    Computer accounts are excluded on purpose: they carry many legitimate SPNs, and
    their passwords are 120-character random values rotated automatically every
    30 days, which puts them out of reach of offline cracking. Group / standalone
    Managed Service Accounts are excluded for the same reason (random, rotated
    passwords) - they are not user objects in the LDAP filter used here.

    Each row is assigned a fixed Severity value:
      Critical  - privileged (AdminCount = 1) AND RC4 still accepted
      High      - privileged AND AES only
      Medium    - not privileged AND RC4 still accepted
      Low       - not privileged AND AES only
    Password age breaks ties inside a tier (oldest first).

.PARAMETER IncludeDisabled
    Include disabled accounts. By default only enabled accounts are returned: the
    KDC does not issue service tickets for a disabled service principal, so a
    disabled account with an SPN is hygiene, not exposure.

.PARAMETER SearchBase
    Distinguished name of an OU to scope the search. If omitted, the whole domain is
    scanned.

.PARAMETER Server
    Specific domain controller to query. If omitted, the nearest available DC is used.

.PARAMETER OutputPath
    Path of the CSV file to write. Defaults to
    .\KerberoastableAccounts_<yyyyMMdd_HHmmss>.csv in the current directory.

.EXAMPLE
    .\Get-KerberoastableAccounts.ps1
    Reports enabled user accounts that carry an SPN, Critical tier first.

.EXAMPLE
    .\Get-KerberoastableAccounts.ps1 -OutputPath .\outputs\kerberoastable.csv
    Writes to an explicit path.

.EXAMPLE
    .\Get-KerberoastableAccounts.ps1 -SearchBase "OU=Service Accounts,DC=lab,DC=local"
    Restricts the audit to the service accounts OU.

.NOTES
    Threat model (why an SPN on a user account is a finding):

      Starting position: any authenticated domain account, no privilege
        Requesting a service ticket (TGS) for an SPN is ordinary Kerberos behaviour:
        every domain user is allowed to do it, for any SPN in the forest. An attacker
        who holds a single low-privilege account - a phished helpdesk laptop, a
        contractor login - is therefore already in position. No elevation, no
        exploit, no foothold on a server is required. That is what makes this
        exposure serious: the bar to start is the lowest one in the domain.

      Mechanism
        Part of the service ticket the KDC returns is encrypted with a key derived
        from the service account's password. The attacker takes that ticket offline
        and runs a password-guessing attack against it, with no further contact with
        the domain. Every successful guess yields the account's cleartext password.
        For a computer account the password is random and the attack is pointless;
        for a user account the password was chosen by a human, so it is guessable.

      Role of the encryption type
        RC4-HMAC: the key is an unsalted MD4 hash of the password. Commodity GPU
        hardware tests billions of candidates per second; a typical human-chosen
        service account password falls in hours.
        AES128 / AES256: the key derivation is salted and iterated (PBKDF2, 4096
        rounds), orders of magnitude slower to attack. AES REDUCES the risk, it does
        not REMOVE it: a weak or reused password under AES is still recovered, just
        later. That is why an AES-only account with an old password stays in the
        report (Low or High tier) rather than disappearing from it.

      Why detect the configuration rather than the attack
        The ticket request is a legitimate operation. On the domain controller it
        produces an ordinary event 4769 indistinguishable, in volume and form, from
        normal service access - unless the environment specifically alerts on RC4
        tickets (encryption type 0x17) or on honey SPNs. The cracking itself happens
        on the attacker's machine and leaves no trace in the domain at all. In
        practice the attack is silent. The defensible move is to find and fix the
        exposed configuration upstream: this script.
        An alert on 4769 with encryption type 0x17 (RC4) is noisy for RC4-only
        accounts: every legitimate ticket they receive is 0x17 (observed on
        lab.local, 27-Nov-2026). It only becomes discriminating once the account
        is moved to AES - from then on an RC4 ticket for it is an anomaly. The
        remediation is therefore what makes the detection possible.

      Worst case - tie-in to finding F-01 of the sample audit report
        An account that is both kerberoastable AND privileged turns "any domain
        user" into "Domain Admin" in one offline step. F-01 of
        reports/sample-audit-report.md describes privileged service accounts with
        PasswordNeverExpires (svc-backup, svc-legacy, svc-sql, sysadmin-legacy).
        Add an SPN to any of them and the password never rotates, so a password
        cracked once stays valid indefinitely. That combination is why
        privileged + RC4 is the Critical tier, and why this report should always be
        read next to password-never-expires.csv.

    msDS-SupportedEncryptionTypes decoding:
      The attribute is a bit mask (MS-KILE 2.2.7). Cipher-family bits:
        0x01  DES-CBC-CRC                (legacy, disabled by default since 2008 R2)
        0x02  DES-CBC-MD5                (legacy, idem)
        0x04  RC4-HMAC
        0x08  AES128-CTS-HMAC-SHA1-96
        0x10  AES256-CTS-HMAC-SHA1-96
      Bits that do NOT change how the service ticket is encrypted, and are ignored
      by the EncryptionType column:
        0x20     AES256-CTS-HMAC-SHA1-96-SK (AES session key only, added Nov 2022)
        0x10000+ feature flags (FAST, compound identity, claims, resource SID
                 compression)
      The raw integer is exported in SupportedEncryptionTypesRaw so the decoding can
      be checked by hand.

      EncryptionType values (fixed strings):
        AES            - only AES bits set. The KDC encrypts the ticket with AES.
        RC4            - RC4 set, no AES.
        RC4+AES        - both set. The account keeps an RC4 key and declares RC4
                         as accepted, so it is graded as RC4-exposed - a
                         conservative classification. With a standard client,
                         a 0x1C account receives an AES256 ticket (lab.local,
                         27-Nov-2026). Whether the KDC still issues RC4 when the
                         client requests RC4 only is NOT tested (see Validation
                         status, point 5).
        DES / DES+...  - legacy DES bits present. Treated as RC4-exposed (worse).
        NotConfigured  - attribute absent or no cipher bit set. See below.

      NotConfigured - the default behaviour:
        Most user service accounts never have the attribute set. The KDC then falls
        back to the domain default (registry value DefaultDomainSupportedEncTypes
        under HKLM\SYSTEM\CurrentControlSet\Services\KDC on each DC). Historically
        that default produces RC4-encrypted service tickets for such accounts; the
        November 2022 hardening kept RC4 for the ticket while moving the session key
        to AES. Microsoft's ongoing RC4 deprecation is changing the default again,
        and the effective value depends on each DC's patch level and registry. This
        script cannot read the KDC registry, so it treats NotConfigured as
        RC4-exposed - the conservative reading. Confirm on the target DCs before
        downgrading any NotConfigured row.
        Observed on lab.local, 27-Nov-2026 (Windows Server 2022 DC, fully
        patched): an account without the attribute receives an AES256 service
        ticket from a standard client. The RC4-exposed grading is kept anyway: the
        effective default depends on each DC's registry and patch level, and one
        lab DC says nothing about a client's DCs.

    AES keys may not exist even when the attribute says AES:
      An account only holds AES keys if its password was last set after the domain
      functional level reached Windows Server 2008. A service account whose password
      predates that raise has no AES keys, and the KDC falls back to RC4 regardless
      of msDS-SupportedEncryptionTypes. A very old PasswordAge on an AES row is the
      cue: reset the password and the AES keys are generated.

    Privilege is read from adminCount - it can be wrong in both directions:
      Under-grading: adminCount is set by SDProp, which runs every 60 minutes of
      PDC uptime. A principal added to a protected group very recently can still
      read AdminCount = null and be graded one tier too low.
      Over-grading: SDProp never clears adminCount. An account removed from a
      protected group keeps adminCount = 1 indefinitely (orphaned adminCount,
      common in production) and surfaces as Critical / High although it no longer
      holds that privilege.
      Scope limit: adminCount only reflects membership of the AdminSDHolder
      protected groups. An account privileged by other means - local admin on
      servers, DCSync rights granted through ACLs, delegated rights on OUs - reads
      as non-privileged and is graded Medium / Low.
      Cross-check with Get-PrivilegedUsers.ps1, whose membership walk is
      authoritative for protected-group membership.

    Exclusions:
      - Computer objects (objectCategory = computer): out of scope, see DESCRIPTION.
      - Managed service accounts: not matched by objectCategory = person.
      - krbtgt (RID 502) and RODC krbtgt_<n> accounts: they carry an SPN
        (kadmin/changepw) and are disabled, so they would surface under
        -IncludeDisabled. Their keys are random and system-managed; they are not a
        Kerberoasting target and are always excluded.

    Remediation, in order of preference:
      1. Remove the SPN if nothing uses it (stale SPNs from decommissioned services
         are common).
      2. Migrate the service to a gMSA: random 120-character password, automatic
         rotation, the attack becomes irrelevant.
      3. If the account must stay a user account: set msDS-SupportedEncryptionTypes
         to AES only (0x18), reset the password to a long random value (25+
         characters) so AES keys are regenerated, and remove privileged group
         membership in favour of narrowly delegated rights.

    Validation status - first run against lab.local on 27-Nov-2026:
      The lab was rebuilt on Azure for Students (single DC) from
      lab/lab-setup.md and seeded with five kerberoastable service accounts.
      The script returned the five expected rows, in the expected order and with
      the expected severities (lab/lab-scenarios.md, scenario 15).
      Verified:
        1. msDS-SupportedEncryptionTypes retrieval and decoding: the hyphenated
           name is accepted by -Properties; an absent attribute comes back as
           $null (NotConfigured), a set one as an integer (4, 24, 28 decoded as
           RC4, AES, RC4+AES). krbtgt carries the attribute with the value 0, not
           absent - decoded as NotConfigured, and excluded anyway (point 3).
        2. Enabled and PasswordLastSet are populated when requested by name.
        3. krbtgt is excluded by RID 502, including under -IncludeDisabled. The
           krbtgt_<n> clause was not exercised: the lab has no RODC.
        5. Ticket encryption actually issued, tested defensively on 27-Nov-2026:
           service tickets requested with klist get (standard Windows client, on
           the DC) and cross-checked against the 4769 events. svc-backup and
           svc-web (0x04) -> RC4 (0x17); svc-mixed (0x1C), svc-default (absent)
           and svc-modern (0x18) -> AES256 (0x12). klist and 4769 agree.
      Not yet verified - still tagged VERIFY-ON-FIRST-RUN:
        5b. A client that requests RC4 only, against a 0x1C account: does the KDC
           still issue an RC4 ticket? A standard client asks for AES first, so the
           test above does not answer it. Until it is tested, RC4+AES stays graded
           as RC4-exposed (svc-mixed reads Medium), and so does NotConfigured,
           whose behaviour also depends on each DC.
      (Point 4 of the pre-run checklist - zero rows against the unextended seed -
      no longer applies: the seed now carries the SPN fixtures.)

    Zero results - header-only CSV:
      The CSV is always written. With no finding it holds the header line only,
      with the same columns ($COLUMNS) and the same encoding as a populated report.
      A run that found nothing can therefore be told apart from a run that never
      happened: Get-CorrelatedRisks.ps1 reads a missing file as Unknown and a
      header-only file as zero findings.
      Measured on lab.local, 3-Dec-2026, Windows PowerShell 5.1.20348:
      -SearchBase 'OU=HR,DC=lab,DC=local'
      -> "0 result(s). Header-only CSV written to: ...", no warning; the file
      holds one line, with a BOM, and its header is identical (-ceq) to the
      populated report of the same session.

    Requires the ActiveDirectory PowerShell module (RSAT-AD-PowerShell) and read
    access to the directory. No privilege beyond an ordinary domain account is
    needed: everything read here is readable by Authenticated Users by default.
#>

[CmdletBinding()]
param(
    [Parameter()]
    [switch]$IncludeDisabled,

    [Parameter()]
    [string]$SearchBase,

    [Parameter()]
    [string]$Server,

    [Parameter()]
    [string]$OutputPath = ".\KerberoastableAccounts_$(Get-Date -Format 'yyyyMMdd_HHmmss').csv"
)

# Output columns, defined once: used for a populated report and for the
# header-only file written when there is no result.
$COLUMNS = @(
    'Severity'
    'SamAccountName'
    'DisplayName'
    'ServicePrincipalName'
    'EncryptionType'
    'SupportedEncryptionTypesRaw'
    'PasswordAge'
    'PasswordLastSet'
    'AdminCount'
    'Enabled'
    'OU'
    'DistinguishedName'
)

if (-not (Get-Module -ListAvailable -Name ActiveDirectory)) {
    throw "The ActiveDirectory module is not installed. Install RSAT (RSAT-AD-PowerShell) and re-run."
}

Import-Module ActiveDirectory -ErrorAction Stop

# UAC bit used by the LDAP bitwise filter
$ACCOUNTDISABLE = 0x2

# msDS-SupportedEncryptionTypes cipher-family bits (MS-KILE 2.2.7). Higher bits
# (0x20 AES session-key, 0x10000+ feature flags) do not change ticket encryption.
$ETYPE_DES_CBC_CRC = 0x01
$ETYPE_DES_CBC_MD5 = 0x02
$ETYPE_RC4_HMAC    = 0x04
$ETYPE_AES128      = 0x08
$ETYPE_AES256      = 0x10

$ETYPE_DES_MASK = $ETYPE_DES_CBC_CRC -bor $ETYPE_DES_CBC_MD5
$ETYPE_AES_MASK = $ETYPE_AES128 -bor $ETYPE_AES256

$ENCTYPES_ATTR = 'msDS-SupportedEncryptionTypes'

function ConvertTo-EncryptionTypeLabel {
    param([AllowNull()]$RawValue)

    # Verified on lab.local, 27-Nov-2026: the AD module returns $null when the
    # attribute is absent and an [int] when it is set. A value of 0 (krbtgt) has
    # no cipher bit and falls through to NotConfigured below.
    if ($null -eq $RawValue) { return 'NotConfigured' }

    $mask = [int]$RawValue
    $families = @()
    if ($mask -band $ETYPE_DES_MASK) { $families += 'DES' }
    if ($mask -band $ETYPE_RC4_HMAC) { $families += 'RC4' }
    if ($mask -band $ETYPE_AES_MASK) { $families += 'AES' }

    if ($families.Count -eq 0) { return 'NotConfigured' }
    return ($families -join '+')
}

# objectCategory=person excludes computers (whose objectClass also contains 'user')
# and managed service accounts. 1.2.840.113556.1.4.803 = LDAP_MATCHING_RULE_BIT_AND.
$ldapClauses = @(
    '(objectCategory=person)'
    '(objectClass=user)'
    '(servicePrincipalName=*)'
)
if (-not $IncludeDisabled) {
    $ldapClauses += "(!(userAccountControl:1.2.840.113556.1.4.803:=$ACCOUNTDISABLE))"
}
$ldapFilter = '(&' + ($ldapClauses -join '') + ')'
Write-Verbose "LDAP filter: $ldapFilter"

$adParams = @{ ErrorAction = 'Stop' }
if ($PSBoundParameters.ContainsKey('Server'))     { $adParams.Server     = $Server }
if ($PSBoundParameters.ContainsKey('SearchBase')) { $adParams.SearchBase = $SearchBase }

# Calculated properties are requested by name: the AD module does not derive
# PasswordLastSet from pwdLastSet on its own (26-Aug-2026 lab run).
# Verified on lab.local, 27-Nov-2026: the hyphenated attribute name is accepted by
# -Properties and readable with $u.'msDS-SupportedEncryptionTypes'.
$queryProps = @(
    'DisplayName', 'servicePrincipalName', $ENCTYPES_ATTR,
    'PasswordLastSet', 'adminCount', 'Enabled'
)

try {
    $users = Get-ADUser -LDAPFilter $ldapFilter -Properties $queryProps @adParams
}
catch {
    throw "Failed to query Active Directory: $($_.Exception.Message)"
}

Write-Verbose "Retrieved $(@($users).Count) user account(s) with an SPN"

$now = Get-Date

$rawRows = foreach ($u in $users) {
    # krbtgt (RID 502) and RODC krbtgt_<n>: system-managed random keys, not a target.
    # RID 502 exclusion verified on lab.local, 27-Nov-2026 (-IncludeDisabled).
    # The krbtgt_<n> clause has not been exercised: the lab has no RODC.
    if ($u.SID -and $u.SID.Value -match '-502$') { continue }
    if ($u.SamAccountName -like 'krbtgt_*')     { continue }

    $rawEnc   = $u.$ENCTYPES_ATTR
    $encLabel = ConvertTo-EncryptionTypeLabel -RawValue $rawEnc

    # Only AES-only accounts escape the RC4-exposed grading (see .NOTES)
    # VERIFY-ON-FIRST-RUN: point 5b of the Validation status - a standard client
    # gets AES256 for a 0x1C account (27-Nov-2026); a client requesting RC4 only
    # has not been tested. RC4+AES stays RC4-exposed until it is.
    $rc4Exposed = $encLabel -ne 'AES'
    $privileged = ($u.adminCount -eq 1)

    $severity = if     ($privileged -and $rc4Exposed) { 'Critical' }
                elseif ($privileged)                  { 'High' }
                elseif ($rc4Exposed)                  { 'Medium' }
                else                                  { 'Low' }

    $passwordAge = if ($u.PasswordLastSet) { [int]($now - $u.PasswordLastSet).TotalDays } else { $null }

    # Strip the leading CN=... component, handling escaped commas inside the CN
    $ou = ($u.DistinguishedName -split '(?<!\\),', 2)[1]

    [PSCustomObject]@{
        Severity                    = $severity
        SamAccountName              = $u.SamAccountName
        DisplayName                 = $u.DisplayName
        ServicePrincipalName        = (@($u.servicePrincipalName) | Sort-Object) -join '; '
        EncryptionType              = $encLabel
        SupportedEncryptionTypesRaw = $rawEnc
        PasswordAge                 = $passwordAge
        PasswordLastSetDt           = $u.PasswordLastSet
        AdminCount                  = $u.adminCount
        Enabled                     = $u.Enabled
        OU                          = $ou
        DistinguishedName           = $u.DistinguishedName
    }
}

$severityRank = @{ 'Critical' = 0; 'High' = 1; 'Medium' = 2; 'Low' = 3 }

# Severity tier first, then oldest password (unknown age last), then SAM.
# @() makes $results an array in every case (0, 1 or n rows): .Count is used below.
$results = @($rawRows |
    Sort-Object `
        @{Expression = { $severityRank[$_.Severity] } }, `
        @{Expression = { if ($null -ne $_.PasswordAge) { 0 } else { 1 } } }, `
        @{Expression = 'PasswordAge'; Descending = $true }, `
        SamAccountName |
    ForEach-Object {
        [PSCustomObject]@{
            Severity                    = $_.Severity
            SamAccountName              = $_.SamAccountName
            DisplayName                 = $_.DisplayName
            ServicePrincipalName        = $_.ServicePrincipalName
            EncryptionType              = $_.EncryptionType
            SupportedEncryptionTypesRaw = $_.SupportedEncryptionTypesRaw
            PasswordAge                 = $_.PasswordAge
            PasswordLastSet             = if ($_.PasswordLastSetDt) { $_.PasswordLastSetDt.ToString('yyyy-MM-dd HH:mm:ss') } else { $null }
            AdminCount                  = $_.AdminCount
            Enabled                     = $_.Enabled
            OU                          = $_.OU
            DistinguishedName           = $_.DistinguishedName
        }
    })

# Always write a file: the header line only when there is no result, so that
# "ran, found nothing" cannot be mistaken for "not run" (see .NOTES).
try {
    if ($results.Count -eq 0) {
        # Measured on lab.local, 3-Dec-2026, Windows PowerShell 5.1.20348: one line,
        # BOM, header identical to the populated report. Also covered by
        # tests/Detectors.EmptyResult.Tests.ps1 (pwsh 7).
        $header = ($COLUMNS | ForEach-Object { '"{0}"' -f $_ }) -join ','
        Set-Content -LiteralPath $OutputPath -Value $header -Encoding UTF8
    }
    else {
        # -NoTypeInformation is required on 5.1 and obsolete (warns) on 7.
        $exportParams = @{ LiteralPath = $OutputPath; Encoding = 'UTF8' }
        if ($PSVersionTable.PSVersion.Major -lt 6) { $exportParams.NoTypeInformation = $true }
        $results | Select-Object $COLUMNS | Export-Csv @exportParams
    }
}
catch {
    throw "Failed to write CSV to '$OutputPath': $($_.Exception.Message)"
}

if ($results.Count -eq 0) {
    Write-Host "0 result(s). Header-only CSV written to: $OutputPath"
}
else {
    Write-Host "Found $($results.Count) kerberoastable user account(s). Report written to: $OutputPath"
}

$results
