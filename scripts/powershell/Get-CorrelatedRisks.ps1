<#
.SYNOPSIS
    Correlates the CSVs of the four detection scripts and lists the accounts whose
    findings combine into a compromise path, graded by explicit rules.

.DESCRIPTION
    Automates the central rule of docs/audit-methodology.md: an account present in
    a single report is a deviation; an account present in several reports is a
    compromise path. The script joins the four detection CSVs on SamAccountName
    (case-insensitive), derives five signals per account, evaluates ten explicit
    rules (R1-R10, see .NOTES) and writes one row per account that triggers at
    least one rule.

    There is no numeric score. Every row carries the rules it triggered and the
    sentence that justifies each of them, so an auditor can read, check and contest
    the grading. The severity of a row is the highest severity among its rules.

    The script reads CSV files only: no ActiveDirectory module, no directory query.
    It runs under Windows PowerShell 5.1 and PowerShell 7 (Windows, macOS, Linux),
    so the correlation can be done on the auditor's workstation, away from the
    client's DC.

    A missing input file is not treated as "no finding": the signals it feeds are
    set to Unknown, the rules that depend on them are not evaluated, a warning is
    emitted and the script carries on. A file that is present with zero rows (the
    detection scripts write a header-only CSV when they find nothing) is read: its
    signals are False / None and its rules are evaluated. See .NOTES.

.PARAMETER InactiveCsv
    Output of Get-InactiveUsers.ps1. Default: outputs/sample-results/inactive-users.csv.

.PARAMETER PrivilegedCsv
    Output of Get-PrivilegedUsers.ps1. Default:
    outputs/sample-results/privileged-users.csv. This file is the only source of the
    privilege level - AdminCount is never used for it. The group is identified by
    the GroupSid column when present, by GroupName otherwise (see .NOTES).

.PARAMETER PneCsv
    Output of Get-PasswordNeverExpires.ps1. Default:
    outputs/sample-results/password-never-expires.csv.

.PARAMETER KerberoastableCsv
    Output of Get-KerberoastableAccounts.ps1. Default:
    outputs/sample-results/kerberoastable-accounts.csv.

.PARAMETER TotalEnabledAccounts
    Number of enabled accounts in the audited scope, used to decide whether the
    inactivity criterion discriminates (see .NOTES). Not computed by this script:
    count it on the directory side, with the same SearchBase as Get-InactiveUsers.
    When omitted, inactivity is context only and never raises a severity.

.PARAMETER InactivityThresholdPercent
    Share of enabled accounts above which the inactivity criterion is considered
    non-discriminating. Default: 80.

.PARAMETER OutputPath
    Path of the output CSV. Default: CorrelatedRisks_<timestamp>.csv in the current
    directory.

.PARAMETER SummaryPath
    Optional. Path of a Markdown summary: accounts per severity, Critical and High
    accounts with their justification, status of the inactivity criterion, unknown
    signals, and the limits of the correlation.

.EXAMPLE
    .\Get-CorrelatedRisks.ps1 -TotalEnabledAccounts 36 -OutputPath .\correlated.csv

    Correlates the lab sample results in outputs/sample-results/.

.EXAMPLE
    .\Get-CorrelatedRisks.ps1 `
        -InactiveCsv .\outputs\inactive.csv -PrivilegedCsv .\outputs\privileged.csv `
        -PneCsv .\outputs\pne.csv -KerberoastableCsv .\outputs\kerberoastable.csv `
        -TotalEnabledAccounts 4210 -OutputPath .\outputs\correlated.csv `
        -SummaryPath .\outputs\correlated.md

    Correlates the CSVs of an audit run and writes the Markdown summary as well.

.NOTES
    Author: Gabin Nougue
    Part of iam-toolkit - https://github.com/gabnougue/iam-toolkit

    Signals per account (key: SamAccountName, case-insensitive):
      PrivilegeLevel    DomainEquivalent / Operator / None, from privileged-users.csv
                        only (table $PRIVILEGE_TIERS below; the highest tier among
                        the account's groups wins). Unknown if that CSV is missing.
                        A group absent from the table is treated as Operator, with a
                        warning: it was audited as sensitive, so None would be wrong.
                        The group is identified by its GroupSid (see "Group
                        identification" below), not by its name.
      Kerberoast        RC4Exposed or AESOnly, read from the Rc4Exposure column
                        (Exposed / NotExposed), the conclusion of
                        Get-KerberoastableAccounts.ps1 - it already weighs the DC
                        RC4 posture for accounts without the attribute. None (not
                        in the CSV), or Unknown (CSV missing). AESOnly means "not
                        RC4-exposed": an account without the attribute on DCs
                        declared protected reads AESOnly too.
                        Fallback on EncryptionType (see "Kerberoast signal" below)
                        when the column is missing or a cell is empty or
                        unrecognised.
      PasswordNeverExpires  True / False / Unknown.
      Inactive          True / False / Unknown.
      AdminCountOrphan  True when AdminCount = 1 in any input CSV but the account is
                        absent from privileged-users.csv. Unknown if that CSV is
                        missing.

    Inactivity criterion - when does it count?
      ratio = rows of inactive-users.csv / TotalEnabledAccounts.
      - TotalEnabledAccounts omitted: the ratio cannot be computed; inactivity is
        context only (shown in the Inactive column, no effect on severity).
      - ratio >= InactivityThresholdPercent: the criterion does not discriminate
        (it flags almost everyone - typical of a lab whose accounts never logged on,
        or of a lastLogonTimestamp that is not maintained); context only, and the
        summary says actual inactivity must come from authentication logs.
      - ratio < InactivityThresholdPercent: the criterion discriminates and R3
        applies.
      The measured ratio is always printed and written to the summary.

    Rules - all are evaluated; the row's severity is the highest one; every rule
    triggered is listed in RulesTriggered and justified in Justification:
      R1  Critical  DomainEquivalent and Kerberoast RC4Exposed
      R2  Critical  DomainEquivalent and PasswordNeverExpires
      R3  High      DomainEquivalent and Inactive (only if the criterion discriminates)
      R4  High      DomainEquivalent and Kerberoast AESOnly
      R5  Medium    Operator
      R6  Medium    PrivilegeLevel None and Kerberoast RC4Exposed
      R7  Low       PrivilegeLevel None and Kerberoast AESOnly
      R8  Low       PrivilegeLevel None and PasswordNeverExpires
      R9  Low       AdminCountOrphan
      R10 Info      DomainEquivalent and no other rule triggered
    The justification sentences are in $RULES below. A rule whose inputs are Unknown
    does not trigger; the summary lists which rules could not be evaluated.
    Accounts that trigger no rule (for example only present in a non-discriminating
    inactivity report) are not listed; their number is in the console output and in
    the summary.

    Output order: severity (Critical > High > Medium > Low > Info), then number of
    reports the account appears in (descending), then SamAccountName.

    Zero results - header-only CSV:
      The output CSV is always written. When no account triggers a rule it holds
      the header line only ($COLUMNS), with the same encoding as a populated
      report, and the console says "0 result(s): no account triggered a rule".

    Group identification - GroupSid first, GroupName as a fallback:
      Group names are localised ("Admins du domaine" on a French DC); SIDs are not.
      Each row of privileged-users.csv is mapped to a canonical group by its
      GroupSid column:
        S-1-5-32-<RID>             builtin groups: 544 Administrators, 548 Account
                                   Operators, 549 Server Operators, 550 Print
                                   Operators, 551 Backup Operators
        S-1-5-21-<a>-<b>-<c>-<RID> domain groups: 512 Domain Admins, 517 Cert
                                   Publishers, 518 Schema Admins, 519 Enterprise
                                   Admins, 520 Group Policy Creator Owners, 526 Key
                                   Admins, 527 Enterprise Key Admins
        DnsAdmins                  no fixed RID: classified by name, as
                                   Get-PrivilegedUsers.ps1 resolves it.
      The canonical name then gives the tier in $PRIVILEGE_TIERS.
      Unknown GroupSid - classified Operator, with a warning: any SID that is none
      of the above (a custom group passed to Get-PrivilegedUsers.ps1 -Groups, a
      typo, a group of another forest) is an unknown group. The warning reads
      "privileged-users: group '<GroupName> (<GroupSid>)' is not in the privilege
      table - treated as Operator". Operator, not None: the group was audited as
      sensitive, so None would understate it. Not DomainEquivalent either: nothing
      in the CSV proves it. This holds even when GroupName is one of the English
      names: with a SID present, the name is not trusted (a group renamed "Domain
      Admins" is not Domain Admins). Add a group the audit scope relies on to the
      tables with a justification, and say so in the report.
      A CSV without the GroupSid column (Get-PrivilegedUsers.ps1 of v1.4.1 and
      earlier) is classified by GroupName, with the warning "GroupSid column
      missing: classification by name, unreliable on non-English domains" - on
      such a domain every group would fall to the unknown-group default (Operator).
      A row whose GroupSid is empty is classified by name as well, with a warning.

    Kerberoast signal - Rc4Exposure first, EncryptionType as a fallback:
      Rc4Exposure = Exposed -> RC4Exposed, NotExposed -> AESOnly.
      A CSV without the Rc4Exposure column (Get-KerberoastableAccounts.ps1 of
      v1.5.0 and earlier) is graded from EncryptionType, with the warning
      "Rc4Exposure column missing: graded from EncryptionType (NotConfigured
      treated as RC4-exposed whatever the DCs)": AES -> AESOnly; RC4, RC4+AES,
      DES..., NoTicketCipher, NotConfigured -> RC4Exposed; anything else ->
      RC4Exposed with a warning. A row whose Rc4Exposure is empty or
      unrecognised falls back on its EncryptionType the same way, with a
      warning naming the account.
      Measured on lab.local (Windows PowerShell 5.1): Rc4Exposure read from the
      reports of the three postures, 12/14-Dec-2026 and 2-Jan-2027 - kerb-unknown
      19 rows (4 Critical / 0 / 6 Medium / 6 Low / 3 Info), kerb-protected 19 rows
      (4 / 0 / 3 / 9 / 3: svc-default, svc-mixed and svc-nocipher R7 AESOnly);
      the 29-Nov sample without the column: 17 rows, the warning above once.

    Missing file versus zero findings:
      The four detection scripts always write their CSV; with no finding it holds
      the header line only. The two cases are therefore distinct:
        - file present, zero rows (header-only, or an empty file): status "read",
          Rows 0. PasswordNeverExpires and Inactive are False, Kerberoast is None,
          PrivilegeLevel is None for every account; the rules are evaluated.
        - file absent: status "missing", signals Unknown, never False; the rules
          that depend on it are not evaluated and are listed in the summary.
      A missing file now means the script was not run, or its output was not
      passed here. Detectors of v1.4.1 and earlier wrote no file on zero findings:
      with their outputs, a missing file stays ambiguous (not run, or nothing
      found) - rerun the detector to settle it.
      With zero inactive rows and -TotalEnabledAccounts given, the ratio is 0.0 %:
      the criterion is applied, and R3 simply matches nobody.

    Limits:
      - The built-in administrator account (RID 500) is not recognised: its name
        varies (Administrator, labadmin on Azure, renamed by policy), and although
        privileged-users.csv now carries MemberSid, no rule reads it yet. The
        finding "built-in administrator account in use" is therefore not
        produced; it stays a manual check.
      - Privilege covers the 13 groups audited by Get-PrivilegedUsers.ps1 only:
        ACL-based rights, Kerberos delegations, GPO rights and AD CS templates are
        not seen. PrivilegeLevel None means "none of those groups", not "harmless".
      - AdminCountOrphan only sees accounts present in at least one other CSV: an
        orphan that is active, has no SPN and an expiring password is in none of
        them.
      - The correlation is only as current as the CSVs: run the four detection
        scripts in the same session.

    Validation status:
      Verified on lab.local (Windows PowerShell 5.1), 28-Nov-2026, and under pwsh 7
      on macOS: run against outputs/sample-results/ with -TotalEnabledAccounts 32,
      no parse error, identical output on both - 17 rows (4 Critical, 0 High,
      4 Medium, 6 Low, 3 Info), svc-backup R1; R2 with ReportCount 4, inactivity
      criterion at 100.0 % and ignored, 16 accounts with no rule not listed,
      Markdown summary written.
      Re-run on lab.local, 29-Nov-2026, on the sample results regenerated after the
      seed's ACL extension, with -TotalEnabledAccounts 36: the same 17 rows and
      severities, inactivity criterion at 97.2 % (35 / 36) and ignored, 19 accounts
      with no rule not listed (the three ACL fixture accounts among them: this
      script does not read the ACL report).
      Classification by GroupSid: validated on lab.local, 3-Dec-2026, Windows
      PowerShell 5.1.20348. On the English-name run, 17 rows (4 Critical, 0 High,
      4 Medium, 6 Low, 3 Info), 19 accounts with no rule, the CSV identical line
      for line to the 29-Nov-2026 sample (classification by GroupSid gives the
      same result as by name on an English domain). On the localised run
      (scenario 17, four groups renamed), the same 17 rows, severities and rules,
      no GroupSid warning, PrivilegedGroups carrying the French names intact.
      On the CSV of the pre-fix Get-PrivilegedUsers (no GroupSid column): the
      "GroupSid column missing" warning, 2 Critical / 0 High / 4 Medium / 8 Low /
      3 Info. Also covered by the Pester tests on synthetic CSVs (every SID of the
      table, DnsAdmins by name, unknown SID, missing column).
      Not exercised by the lab, covered only by tests/Get-CorrelatedRisks.Tests.ps1
      on synthetic CSVs (Pester 5 or later, run under pwsh 7): R3 (discriminating
      inactivity), R4, R9 (adminCount orphan), a missing input CSV,
      -TotalEnabledAccounts omitted, and header-only inputs (zero findings: status
      read, signals False / None, inactivity ratio 0.0 %).
      Header-only inputs under Windows PowerShell 5.1: validated on lab.local,
      3-Dec-2026, on the four header-only CSVs of the session - no StrictMode
      error, the four inputs read with 0 rows, inactivity ratio 0.0 % and
      criterion Applied, "0 result(s): no account triggered a rule", header-only
      output CSV (one line, header identical to the populated report).
#>

[CmdletBinding()]
param(
    [string]$InactiveCsv = [System.IO.Path]::Combine($PSScriptRoot, '..', '..', 'outputs', 'sample-results', 'inactive-users.csv'),

    [string]$PrivilegedCsv = [System.IO.Path]::Combine($PSScriptRoot, '..', '..', 'outputs', 'sample-results', 'privileged-users.csv'),

    [string]$PneCsv = [System.IO.Path]::Combine($PSScriptRoot, '..', '..', 'outputs', 'sample-results', 'password-never-expires.csv'),

    [string]$KerberoastableCsv = [System.IO.Path]::Combine($PSScriptRoot, '..', '..', 'outputs', 'sample-results', 'kerberoastable-accounts.csv'),

    [ValidateRange(1, 2147483647)]
    [int]$TotalEnabledAccounts,

    [ValidateRange(1, 100)]
    [int]$InactivityThresholdPercent = 80,

    [string]$OutputPath = (Join-Path (Get-Location) ("CorrelatedRisks_{0}.csv" -f (Get-Date -Format 'yyyyMMdd_HHmmss'))),

    [string]$SummaryPath
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

# ---------------------------------------------------------------------------
# Privilege tiers. Keyed by the canonical (English) group name; a row of
# privileged-users.csv is mapped to that name by its GroupSid (tables below),
# or by GroupName when the CSV has no GroupSid column.
# DomainEquivalent: membership gives control of the domain, directly or by a
# well-known one-step path. Operator: an indirect elevation path, depending on
# what else is delegated.
# ---------------------------------------------------------------------------
$PRIVILEGE_TIERS = @{
    # Full control of every object in the domain.
    'Domain Admins'               = 'DomainEquivalent'
    # Full control of every domain of the forest.
    'Enterprise Admins'           = 'DomainEquivalent'
    # Edits the schema, including the default security descriptor of every new object.
    'Schema Admins'               = 'DomainEquivalent'
    # Builtin Administrators: full control of the DCs and of the domain partition.
    'Administrators'              = 'DomainEquivalent'
    # Backup privilege on DCs bypasses ACLs: read NTDS.dit, extract the krbtgt key.
    'Backup Operators'            = 'DomainEquivalent'
    # Logs on to DCs and reconfigures services: code execution as SYSTEM on a DC.
    'Server Operators'            = 'DomainEquivalent'
    # Logs on to DCs and holds SeLoadDriverPrivilege: kernel code on a DC.
    'Print Operators'             = 'DomainEquivalent'
    # Writes msDS-KeyCredentialLink across the domain (shadow credentials).
    'Key Admins'                  = 'DomainEquivalent'
    # Same as Key Admins, forest-wide.
    'Enterprise Key Admins'       = 'DomainEquivalent'
    # DEBATABLE: makes the DNS service load an arbitrary DLL (ServerLevelPluginDll),
    # i.e. SYSTEM on every DC running DNS - but it needs a DNS service restart and
    # Microsoft treats it as by design. Kept DomainEquivalent; downgrade to Operator
    # here if the audit scope argues otherwise, and say so in the report.
    'DnsAdmins'                   = 'DomainEquivalent'
    # Creates and edits most non-protected users and groups, logs on to DCs.
    'Account Operators'           = 'Operator'
    # Creates GPOs; linking them needs separate rights, so the path is indirect.
    'Group Policy Creator Owners' = 'Operator'
    # Publishes certificates in the directory; normally holds only CA computers.
    'Cert Publishers'             = 'Operator'
}

# GroupSid -> canonical group name. Builtin groups have a fixed SID; domain and
# forest-root groups a fixed RID under the domain SID. DnsAdmins has neither (RID
# allocated when the DNS Server role is installed): classified by name.
$GROUP_BY_BUILTIN_SID = @{
    'S-1-5-32-544' = 'Administrators'
    'S-1-5-32-548' = 'Account Operators'
    'S-1-5-32-549' = 'Server Operators'
    'S-1-5-32-550' = 'Print Operators'
    'S-1-5-32-551' = 'Backup Operators'
}
$GROUP_BY_DOMAIN_RID = @{
    '512' = 'Domain Admins'
    '517' = 'Cert Publishers'
    '518' = 'Schema Admins'
    '519' = 'Enterprise Admins'
    '520' = 'Group Policy Creator Owners'
    '526' = 'Key Admins'
    '527' = 'Enterprise Key Admins'
}
$GROUPS_BY_NAME_ONLY = @('DnsAdmins')

# Output columns, defined once: used for a populated report and for the
# header-only file written when no account triggers a rule.
$COLUMNS = @(
    'Severity'
    'SamAccountName'
    'PrivilegeLevel'
    'PrivilegedGroups'
    'Reports'
    'ReportCount'
    'RulesTriggered'
    'Justification'
    'Kerberoast'
    'PasswordNeverExpires'
    'Inactive'
    'AdminCountOrphan'
)

$PRIVILEGE_RANK = @{ 'DomainEquivalent' = 2; 'Operator' = 1; 'None' = 0 }
$SEVERITY_RANK  = @{ 'Critical' = 0; 'High' = 1; 'Medium' = 2; 'Low' = 3; 'Info' = 4 }

# Report labels, in the order they are listed in the Reports column.
$REPORT_ORDER = @('privileged-users', 'password-never-expires', 'kerberoastable-accounts', 'inactive-users')

# ---------------------------------------------------------------------------
# Rules. $a is the per-account signal record, $ctx the run context. Conditions
# compare exact strings, so an Unknown signal never satisfies a condition.
# R10 is evaluated after the others (it depends on them).
# ---------------------------------------------------------------------------
$RULES = @(
    @{ Id = 'R1'; Severity = 'Critical'
       Text = 'Any domain account can obtain this privilege by cracking a ticket offline.'
       Test = { param($a, $ctx) $a.PrivilegeLevel -eq 'DomainEquivalent' -and $a.Kerberoast -eq 'RC4Exposed' } }
    @{ Id = 'R2'; Severity = 'Critical'
       Text = 'A frozen secret gives control of the domain.'
       Test = { param($a, $ctx) $a.PrivilegeLevel -eq 'DomainEquivalent' -and $a.PasswordNeverExpires -eq 'True' } }
    @{ Id = 'R3'; Severity = 'High'
       Text = 'Dormant privileged account: nobody watches its use.'
       Test = { param($a, $ctx) $ctx.InactivityDiscriminates -and $a.PrivilegeLevel -eq 'DomainEquivalent' -and $a.Inactive -eq 'True' } }
    @{ Id = 'R4'; Severity = 'High'
       Text = 'Same path as R1, costly unless the password is weak.'
       Test = { param($a, $ctx) $a.PrivilegeLevel -eq 'DomainEquivalent' -and $a.Kerberoast -eq 'AESOnly' } }
    @{ Id = 'R5'; Severity = 'Medium'
       Text = 'Indirect elevation paths; check that the role is needed.'
       Test = { param($a, $ctx) $a.PrivilegeLevel -eq 'Operator' } }
    @{ Id = 'R6'; Severity = 'Medium'
       Text = 'Password crackable offline; the gain is limited to what the account reaches.'
       Test = { param($a, $ctx) $a.PrivilegeLevel -eq 'None' -and $a.Kerberoast -eq 'RC4Exposed' } }
    @{ Id = 'R7'; Severity = 'Low'
       Text = 'Kerberoastable in AES only: offline cracking is costly unless the password is weak; the gain is limited to what the account reaches.'
       Test = { param($a, $ctx) $a.PrivilegeLevel -eq 'None' -and $a.Kerberoast -eq 'AESOnly' } }
    @{ Id = 'R8'; Severity = 'Low'
       Text = 'Frozen secret on an unprivileged account: exposure grows with time; the gain is limited to what the account reaches.'
       Test = { param($a, $ctx) $a.PrivilegeLevel -eq 'None' -and $a.PasswordNeverExpires -eq 'True' } }
    @{ Id = 'R9'; Severity = 'Low'
       Text = 'Persistent adminCount: permission inheritance probably cut, misleading account.'
       Test = { param($a, $ctx) $a.AdminCountOrphan -eq 'True' } }
    @{ Id = 'R10'; Severity = 'Info'
       Text = 'Expected privilege; review whether it is needed.'
       Test = { param($a, $ctx) $a.PrivilegeLevel -eq 'DomainEquivalent' -and $a.RulesSoFar -eq 0 } }
)

# Which input each rule depends on - used to list the rules that could not be
# evaluated when an input is missing.
$RULE_INPUTS = @{
    'R1' = @('privileged-users', 'kerberoastable-accounts')
    'R2' = @('privileged-users', 'password-never-expires')
    'R3' = @('privileged-users', 'inactive-users')
    'R4' = @('privileged-users', 'kerberoastable-accounts')
    'R5' = @('privileged-users')
    'R6' = @('privileged-users', 'kerberoastable-accounts')
    'R7' = @('privileged-users', 'kerberoastable-accounts')
    'R8' = @('privileged-users', 'password-never-expires')
    'R9' = @('privileged-users')
    'R10' = @('privileged-users')
}

$invariant = [System.Globalization.CultureInfo]::InvariantCulture

function Resolve-CanonicalGroup {
    <#
        Maps a privileged-users.csv row to the canonical group name that keys
        $PRIVILEGE_TIERS. With a GroupSid: builtin SID table, then domain RID
        table, then the name-only groups (DnsAdmins). Without one: the name.
        Returns the canonical name, or $null when the SID is none of the
        well-known ones (the caller then applies the unknown-group default). A
        known English name with an unknown SID is NOT trusted: only the
        name-only groups are classified by name when a GroupSid is present.
    #>
    param([AllowEmptyString()][string]$GroupSid, [AllowEmptyString()][string]$GroupName)
    if ([string]::IsNullOrWhiteSpace($GroupSid)) { return $GroupName }
    $sid = $GroupSid.Trim()
    if ($GROUP_BY_BUILTIN_SID.ContainsKey($sid)) { return $GROUP_BY_BUILTIN_SID[$sid] }
    if ($sid -match '^S-1-5-21-\d+-\d+-\d+-(\d+)$' -and $GROUP_BY_DOMAIN_RID.ContainsKey($Matches[1])) {
        return $GROUP_BY_DOMAIN_RID[$Matches[1]]
    }
    if ($GROUPS_BY_NAME_ONLY -contains $GroupName) { return $GroupName }
    return $null
}

function Import-DetectionCsv {
    <#
        Returns @{ Present = bool; Rows = object[]; Columns = string[] }. Columns
        is the header of the file (empty when the file is missing or empty). A
        missing file is Present =
        $false (signal Unknown). An empty or header-only file is Present = $true
        with zero rows. A file lacking a required column throws: it is the wrong
        file, and guessing would grade accounts on garbage.
    #>
    param(
        [Parameter(Mandatory)][string]$Path,
        [Parameter(Mandatory)][string]$Label,
        [Parameter(Mandatory)][string[]]$RequiredColumns
    )

    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
        Write-Warning ("{0}: file not found ('{1}'). Signals from this report are Unknown, not False; the rules that depend on it are not evaluated." -f $Label, $Path)
        return @{ Present = $false; Rows = @(); Columns = @() }
    }

    try {
        $firstLine = Get-Content -LiteralPath $Path -TotalCount 1
    }
    catch {
        throw ("{0}: cannot read '{1}': {2}" -f $Label, $Path, $_.Exception.Message)
    }

    if ($null -eq $firstLine -or [string]::IsNullOrWhiteSpace([string]$firstLine)) {
        Write-Verbose ("{0}: '{1}' is empty - read as zero rows." -f $Label, $Path)
        return @{ Present = $true; Rows = @(); Columns = @() }
    }

    $header = @(([string]$firstLine).TrimStart([char]0xFEFF) -split ',' | ForEach-Object { $_.Trim().Trim('"') })
    $missing = @($RequiredColumns | Where-Object { $header -notcontains $_ })
    if ($missing.Count -gt 0) {
        throw ("{0}: '{1}' lacks the column(s) {2}. Wrong file passed?" -f $Label, $Path, ($missing -join ', '))
    }

    try {
        $rows = @(Import-Csv -LiteralPath $Path)
    }
    catch {
        throw ("{0}: cannot parse '{1}': {2}" -f $Label, $Path, $_.Exception.Message)
    }

    $valid = @($rows | Where-Object { -not [string]::IsNullOrWhiteSpace($_.SamAccountName) })
    if ($valid.Count -lt $rows.Count) {
        Write-Warning ("{0}: {1} row(s) without SamAccountName ignored." -f $Label, ($rows.Count - $valid.Count))
    }
    Write-Verbose ("{0}: {1} row(s) read from '{2}'." -f $Label, $valid.Count, $Path)
    return @{ Present = $true; Rows = $valid; Columns = $header }
}

function Get-AccountRecord {
    param([hashtable]$Accounts, [string]$Sam)
    if (-not $Accounts.ContainsKey($Sam)) {
        $Accounts[$Sam] = @{
            SamAccountName   = $Sam
            Reports          = New-Object System.Collections.Generic.HashSet[string]
            Groups           = New-Object 'System.Collections.Generic.SortedSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
            Tier             = 'None'
            Kerberoast       = 'None'
            AdminCountOne    = $false
        }
    }
    return $Accounts[$Sam]
}

# ---------------------------------------------------------------------------
# 1. Read the four inputs
# ---------------------------------------------------------------------------
$inputs = [ordered]@{
    'privileged-users'        = Import-DetectionCsv -Path $PrivilegedCsv     -Label 'privileged-users'        -RequiredColumns @('SamAccountName', 'GroupName')
    'password-never-expires'  = Import-DetectionCsv -Path $PneCsv            -Label 'password-never-expires'  -RequiredColumns @('SamAccountName')
    'kerberoastable-accounts' = Import-DetectionCsv -Path $KerberoastableCsv -Label 'kerberoastable-accounts' -RequiredColumns @('SamAccountName', 'EncryptionType')
    'inactive-users'          = Import-DetectionCsv -Path $InactiveCsv       -Label 'inactive-users'          -RequiredColumns @('SamAccountName')
}

$present = @{}
foreach ($k in $inputs.Keys) { $present[$k] = [bool]$inputs[$k].Present }

# PowerShell hashtables are case-insensitive on string keys: SamAccountName
# matching is case-insensitive by construction. The first spelling seen is kept.
$accounts = @{}
$unknownGroups = New-Object System.Collections.Generic.HashSet[string] ([System.StringComparer]::OrdinalIgnoreCase)
$emptySidGroups = New-Object System.Collections.Generic.HashSet[string] ([System.StringComparer]::OrdinalIgnoreCase)

# GroupSid is absent from privileged-users.csv written by Get-PrivilegedUsers.ps1
# v1.4.1 and earlier: fall back on the group name, and say how fragile that is.
$privHasGroupSid = @($inputs['privileged-users'].Columns) -contains 'GroupSid'
if ($present['privileged-users'] -and @($inputs['privileged-users'].Rows).Count -gt 0 -and -not $privHasGroupSid) {
    Write-Warning 'privileged-users: GroupSid column missing: classification by name, unreliable on non-English domains.'
}

# Rc4Exposure is absent from kerberoastable-accounts.csv written by
# Get-KerberoastableAccounts.ps1 v1.5.0 and earlier: fall back on EncryptionType.
$kerbHasRc4Exposure = @($inputs['kerberoastable-accounts'].Columns) -contains 'Rc4Exposure'
if ($present['kerberoastable-accounts'] -and @($inputs['kerberoastable-accounts'].Rows).Count -gt 0 -and -not $kerbHasRc4Exposure) {
    Write-Warning 'kerberoastable-accounts: Rc4Exposure column missing: graded from EncryptionType (NotConfigured treated as RC4-exposed whatever the DCs).'
}

foreach ($label in $inputs.Keys) {
    foreach ($row in $inputs[$label].Rows) {
        $rec = Get-AccountRecord -Accounts $accounts -Sam $row.SamAccountName.Trim()
        [void]$rec.Reports.Add($label)

        if ($row.PSObject.Properties['AdminCount'] -and [string]$row.AdminCount -eq '1') {
            $rec.AdminCountOne = $true
        }

        switch ($label) {
            'privileged-users' {
                $group = ([string]$row.GroupName).Trim()
                [void]$rec.Groups.Add($group)
                $groupSid = ''
                if ($privHasGroupSid) {
                    $groupSid = ([string]$row.GroupSid).Trim()
                    if ($groupSid -eq '') { [void]$emptySidGroups.Add($group) }
                }
                $canonical = Resolve-CanonicalGroup -GroupSid $groupSid -GroupName $group
                $tier = $null
                if ($null -ne $canonical -and $PRIVILEGE_TIERS.ContainsKey($canonical)) { $tier = $PRIVILEGE_TIERS[$canonical] }
                if (-not $tier) {
                    # Not $label: that is the loop variable of the input being read.
                    $unknownGroupLabel = if ($groupSid) { '{0} ({1})' -f $group, $groupSid } else { $group }
                    [void]$unknownGroups.Add($unknownGroupLabel)
                    $tier = 'Operator'
                }
                if ($PRIVILEGE_RANK[$tier] -gt $PRIVILEGE_RANK[$rec.Tier]) { $rec.Tier = $tier }
            }
            'kerberoastable-accounts' {
                $k = $null
                if ($kerbHasRc4Exposure) {
                    $exposure = ([string]$row.Rc4Exposure).Trim()
                    if ($exposure -eq 'Exposed')        { $k = 'RC4Exposed' }
                    elseif ($exposure -eq 'NotExposed') { $k = 'AESOnly' }
                    else {
                        Write-Warning ("kerberoastable-accounts: Rc4Exposure '{0}' on '{1}' not recognised - graded from EncryptionType." -f $exposure, $row.SamAccountName)
                    }
                }
                if ($null -eq $k) {
                    $enc = ([string]$row.EncryptionType).Trim()
                    if ($enc -eq 'AES') {
                        $k = 'AESOnly'
                    }
                    elseif ($enc -eq 'RC4' -or $enc -eq 'RC4+AES' -or $enc -eq 'NotConfigured' -or $enc -eq 'NoTicketCipher' -or $enc -like 'DES*') {
                        $k = 'RC4Exposed'
                    }
                    else {
                        Write-Warning ("kerberoastable-accounts: unrecognised EncryptionType '{0}' on '{1}' - graded RC4Exposed." -f $enc, $row.SamAccountName)
                        $k = 'RC4Exposed'
                    }
                }
                # Several rows for one account: the weakest configuration wins.
                if ($rec.Kerberoast -ne 'RC4Exposed') { $rec.Kerberoast = $k }
            }
        }
    }
}

foreach ($g in $emptySidGroups) {
    Write-Warning ("privileged-users: empty GroupSid on group '{0}' - classified by name, unreliable on non-English domains." -f $g)
}
foreach ($g in $unknownGroups) {
    Write-Warning ("privileged-users: group '{0}' is not in the privilege table - treated as Operator. Add it to `$PRIVILEGE_TIERS with a justification." -f $g)
}

# ---------------------------------------------------------------------------
# 2. Inactivity criterion
# ---------------------------------------------------------------------------
$inactiveRows = @($inputs['inactive-users'].Rows).Count
$ratioPercent = $null
$inactivityDiscriminates = $false

if (-not $present['inactive-users']) {
    $inactivityStatus  = 'Unknown'
    $inactivityMessage = 'Inactivity criterion unknown: inactive-users CSV not found. R3 not evaluated.'
}
elseif (-not $PSBoundParameters.ContainsKey('TotalEnabledAccounts')) {
    $inactivityStatus  = 'Undetermined'
    $inactivityMessage = ('Inactivity criterion used as context only: -TotalEnabledAccounts not given, so the share of enabled accounts it covers ({0} row(s)) cannot be judged. R3 not applied.' -f $inactiveRows)
}
else {
    $ratioPercent = 100.0 * $inactiveRows / $TotalEnabledAccounts
    $ratioText = $ratioPercent.ToString('0.0', $invariant)
    if ($inactiveRows -gt $TotalEnabledAccounts) {
        Write-Warning ("inactive-users holds {0} row(s) for {1} enabled account(s): the two counts do not describe the same scope." -f $inactiveRows, $TotalEnabledAccounts)
    }
    if ($ratioPercent -ge $InactivityThresholdPercent) {
        $inactivityStatus  = 'Ignored'
        $inactivityMessage = ('Inactivity criterion ignored: it covers {0} % of enabled accounts; actual inactivity must be established from authentication logs.' -f $ratioText)
    }
    else {
        $inactivityStatus  = 'Applied'
        $inactivityDiscriminates = $true
        $inactivityMessage = ('Inactivity criterion applied: it covers {0} % of enabled accounts (threshold {1} %). R3 applies.' -f $ratioText, $InactivityThresholdPercent)
    }
}

if ($inactivityStatus -eq 'Applied') { Write-Host $inactivityMessage } else { Write-Warning $inactivityMessage }

$ctx = @{ InactivityDiscriminates = $inactivityDiscriminates }

# ---------------------------------------------------------------------------
# 3. Signals and rules per account
# ---------------------------------------------------------------------------
function Format-Tristate {
    param([bool]$Known, [bool]$Value)
    if (-not $Known) { return 'Unknown' }
    if ($Value) { return 'True' } else { return 'False' }
}

$results   = New-Object System.Collections.Generic.List[object]
$unlisted  = 0

foreach ($rec in $accounts.Values) {
    $signals = @{
        PrivilegeLevel       = if ($present['privileged-users']) { $rec.Tier } else { 'Unknown' }
        Kerberoast           = if ($present['kerberoastable-accounts']) { $rec.Kerberoast } else { 'Unknown' }
        PasswordNeverExpires = Format-Tristate $present['password-never-expires'] $rec.Reports.Contains('password-never-expires')
        Inactive             = Format-Tristate $present['inactive-users'] $rec.Reports.Contains('inactive-users')
        AdminCountOrphan     = Format-Tristate $present['privileged-users'] ($rec.AdminCountOne -and -not $rec.Reports.Contains('privileged-users'))
        RulesSoFar           = 0
    }

    $fired = New-Object System.Collections.Generic.List[object]
    foreach ($rule in $RULES) {
        $signals.RulesSoFar = $fired.Count
        if (& $rule.Test $signals $ctx) { $fired.Add($rule) }
    }

    if ($fired.Count -eq 0) {
        $unlisted++
        continue
    }

    $severity = ($fired | Sort-Object { $SEVERITY_RANK[$_.Severity] } | Select-Object -First 1).Severity
    $reports  = @($REPORT_ORDER | Where-Object { $rec.Reports.Contains($_) })

    $results.Add([PSCustomObject]@{
        Severity             = $severity
        SamAccountName       = $rec.SamAccountName
        PrivilegeLevel       = $signals.PrivilegeLevel
        PrivilegedGroups     = (@($rec.Groups) -join '; ')
        Reports              = ($reports -join '; ')
        ReportCount          = $reports.Count
        RulesTriggered       = (@($fired | ForEach-Object { $_.Id }) -join '; ')
        Justification        = (@($fired | ForEach-Object { '{0}: {1}' -f $_.Id, $_.Text }) -join ' ')
        Kerberoast           = $signals.Kerberoast
        PasswordNeverExpires = $signals.PasswordNeverExpires
        Inactive             = $signals.Inactive
        AdminCountOrphan     = $signals.AdminCountOrphan
    })
}

$sorted = @($results | Sort-Object `
    @{ Expression = { $SEVERITY_RANK[$_.Severity] } }, `
    @{ Expression = { $_.ReportCount }; Descending = $true }, `
    @{ Expression = { $_.SamAccountName } })

# Rules that could not be evaluated because an input is missing.
$notEvaluated = @($RULES | Where-Object {
    $id = $_.Id
    @($RULE_INPUTS[$id] | Where-Object { -not $present[$_] }).Count -gt 0
} | ForEach-Object { $_.Id })

# ---------------------------------------------------------------------------
# 4. Output
# ---------------------------------------------------------------------------
$counts = [ordered]@{}
foreach ($s in @('Critical', 'High', 'Medium', 'Low', 'Info')) {
    $counts[$s] = @($sorted | Where-Object { $_.Severity -eq $s }).Count
}

# Always write a file: the header line only when no account triggers a rule, so
# that "ran, nothing to correlate" cannot be mistaken for "not run" - the same
# contract as the four detection scripts.
try {
    if ($sorted.Count -eq 0) {
        # Measured on lab.local, 3-Dec-2026, Windows PowerShell 5.1.20348: one
        # line, header identical to the populated report. Also covered by Pester.
        $header = ($COLUMNS | ForEach-Object { '"{0}"' -f $_ }) -join ','
        Set-Content -LiteralPath $OutputPath -Value $header -Encoding UTF8
    }
    else {
        # -NoTypeInformation is required on 5.1 and obsolete (warns) on 7.
        $exportParams = @{ LiteralPath = $OutputPath; Encoding = 'UTF8' }
        if ($PSVersionTable.PSVersion.Major -lt 6) { $exportParams.NoTypeInformation = $true }
        $sorted | Select-Object $COLUMNS | Export-Csv @exportParams
    }
}
catch {
    throw "Failed to write CSV to '$OutputPath': $($_.Exception.Message)"
}

if ($sorted.Count -eq 0) {
    Write-Host "0 result(s): no account triggered a rule. Header-only CSV written to: $OutputPath"
}
else {
    Write-Host ("{0} account(s) listed ({1}). Report written to: {2}" -f $sorted.Count,
        (($counts.Keys | ForEach-Object { '{0} {1}' -f $counts[$_], $_ }) -join ', '), $OutputPath)
}
Write-Host ("{0} account(s) present in the inputs triggered no rule and are not listed." -f $unlisted)
if ($notEvaluated.Count -gt 0) {
    Write-Warning ("Rules not evaluated (missing input): {0}." -f ($notEvaluated -join ', '))
}

if ($SummaryPath) {
    $md = New-Object System.Collections.Generic.List[string]
    $md.Add('# Correlated IAM risks')
    $md.Add('')
    $md.Add(('Generated {0} by Get-CorrelatedRisks.ps1.' -f (Get-Date -Format 'yyyy-MM-dd HH:mm')))
    $md.Add('')
    $md.Add('## Inputs')
    $md.Add('')
    $md.Add('| Report | Status | Rows |')
    $md.Add('|---|---|---:|')
    foreach ($k in $inputs.Keys) {
        # Present with zero rows is 'read', not missing: a header-only CSV is how
        # the detection scripts report "ran, found nothing".
        $status = if ($present[$k]) { 'read' } else { 'missing - signals Unknown' }
        $md.Add(('| `{0}` | {1} | {2} |' -f $k, $status, @($inputs[$k].Rows).Count))
    }
    if ($notEvaluated.Count -gt 0) {
        $md.Add('')
        $md.Add(('Rules not evaluated because an input is missing: {0}.' -f ($notEvaluated -join ', ')))
    }
    $md.Add('')
    $md.Add('## Accounts per severity')
    $md.Add('')
    $md.Add('| Severity | Accounts |')
    $md.Add('|---|---:|')
    foreach ($s in $counts.Keys) { $md.Add(('| {0} | {1} |' -f $s, $counts[$s])) }
    $md.Add(('| Not listed (no rule triggered) | {0} |' -f $unlisted))
    $md.Add('')
    $md.Add('## Inactivity criterion')
    $md.Add('')
    if ($null -ne $ratioPercent) {
        $md.Add(('Measured ratio: {0} inactive row(s) / {1} enabled account(s) = {2} % (threshold {3} %).' -f
            $inactiveRows, $TotalEnabledAccounts, $ratioPercent.ToString('0.0', $invariant), $InactivityThresholdPercent))
    }
    else {
        $md.Add('Measured ratio: not computable.')
    }
    $md.Add('')
    $md.Add(('Status: **{0}**. {1}' -f $inactivityStatus, $inactivityMessage))

    foreach ($s in @('Critical', 'High')) {
        $md.Add('')
        $md.Add(('## {0}' -f $s))
        $md.Add('')
        $rows = @($sorted | Where-Object { $_.Severity -eq $s })
        if ($rows.Count -eq 0) {
            $md.Add('None.')
            continue
        }
        $md.Add('| Account | Groups | Rules | Justification |')
        $md.Add('|---|---|---|---|')
        foreach ($r in $rows) {
            $md.Add(('| `{0}` | {1} | {2} | {3} |' -f $r.SamAccountName, $r.PrivilegedGroups, $r.RulesTriggered, $r.Justification))
        }
    }

    $md.Add('')
    $md.Add('## Limits')
    $md.Add('')
    $md.Add('- The built-in administrator account (RID 500) cannot be recognised: the input CSVs carry no SID and its name varies (Administrator, labadmin on Azure, renamed by policy). The finding "built-in administrator account in use" is not produced; it stays a manual check.')
    $md.Add('- Privilege covers only the 13 groups audited by Get-PrivilegedUsers.ps1. ACL-based rights, Kerberos delegations, GPO rights and AD CS templates are not seen: PrivilegeLevel None means "none of those groups", not "harmless".')
    $md.Add('- AdminCountOrphan only sees accounts present in at least one other report.')
    $md.Add('- A missing input is graded Unknown, never False. An input present with zero rows (the detection scripts write a header-only CSV when they find nothing) is read: its signals are False / None and its rules are evaluated.')

    try {
        Set-Content -LiteralPath $SummaryPath -Value $md -Encoding UTF8
    }
    catch {
        throw "Failed to write summary to '$SummaryPath': $($_.Exception.Message)"
    }
    Write-Host "Summary written to: $SummaryPath"
}

$sorted
