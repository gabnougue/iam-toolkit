<#
.SYNOPSIS
    Simulates a localised (French) domain controller on the lab by giving four
    privileged groups their French names, or restores the English names with
    -Revert.

.DESCRIPTION
    Lab-only helper for lab/lab-scenarios.md, scenario 17 ("Localised DC"). On a
    French DC the built-in groups carry French names; a tool that looks groups up
    by their English name silently loses them. This script reproduces that on
    lab.local by renaming:

      Domain Admins      (<domain SID>-512)  ->  Admins du domaine
      Backup Operators   (S-1-5-32-551)      ->  Operateurs de sauvegarde, with an
                                                 e acute on the first e (U+00E9)
                                                 - sAMAccountName only, see below
      Enterprise Admins  (<domain SID>-519)  ->  Administrateurs de l'entreprise
      Schema Admins      (<domain SID>-518)  ->  Administrateurs du schema, with an
                                                 e acute on the second e (U+00E9)

    For Domain Admins, Enterprise Admins and Schema Admins (CN=Users), both the
    sAMAccountName and the CN (the object's RDN, hence its Name and its
    DistinguishedName) are changed. Schema Admins is there to put an accented
    letter in a CN, hence in a DistinguishedName.

    Backup Operators (CN=Builtin) gets its sAMAccountName renamed only. Its
    systemFlags carry FLAG_DOMAIN_DISALLOW_RENAME (0x08000000): measured on
    lab.local, 3-Dec-2026, systemFlags = 0x8C000000 (DISALLOW_DELETE |
    DOMAIN_DISALLOW_RENAME | DOMAIN_DISALLOW_MOVE), and Rename-ADObject failed with
    "A system flag has been set on the object and does not allow the object to be
    moved or renamed" - after the sAMAccountName had been accepted. The script now
    reads systemFlags first: when that bit is set it renames the sAMAccountName
    only and says so ("CN locked by systemFlags: sAMAccountName only").

    What the simulation does not reproduce: on a real localised DC the builtin
    groups are created with localised names at promotion, CN included (for
    instance CN=Operateurs de sauvegarde,CN=Builtin, with the accent). Here the
    builtin group keeps CN=Backup Operators, so its Name and DistinguishedName stay
    English while its sAMAccountName is French. A tool that reads the CN or the DN
    of a builtin group sees the English name on the lab and would see the French
    one on a real French DC.

    The French names are the real ones, accent and apostrophe included, so the
    scenario also exercises the encoding of every output (CSV, Markdown summary,
    console) and an apostrophe in a group name. The accented letter is built with
    [char]0xE9: this file stays pure ASCII, because Windows PowerShell 5.1 reads
    BOM-less scripts as ANSI. The apostrophe is the ASCII one (U+0027).

    Enterprise Admins and Schema Admins live in the forest root domain. lab.local
    is a single-domain forest, so their SIDs are <domain SID>-519 and -518; the
    script refuses to run in a domain that is not the forest root.

    The groups are found by SID, never by name, so the script works in both
    directions and is idempotent: a group that already carries the target name is
    counted as Unchanged and not written.

    Nothing else is touched: no membership, no description, no ACL, nothing on
    AdminSDHolder. SDProp does not care about a group's name.

.PARAMETER Revert
    Restore the English names (Domain Admins, Backup Operators, Enterprise Admins,
    Schema Admins). Same rule as above: the sAMAccountName only on a group whose CN
    is locked by systemFlags. -Revert also repairs a half-renamed state (one name
    changed, the other not) - measured on lab.local, 3-Dec-2026, after the failed
    first run.

.PARAMETER Server
    Specific domain controller to write to. If omitted, the nearest DC is used.

.PARAMETER Force
    Bypass the lab.local safety check. Use only on an isolated test domain.

.EXAMPLE
    .\lab\Set-LabLocalizedGroupNames.ps1
    Renames the four groups to their French names (Backup Operators: sAMAccountName
    only).

.EXAMPLE
    .\lab\Set-LabLocalizedGroupNames.ps1 -Revert
    Restores the English names.

.EXAMPLE
    .\lab\Set-LabLocalizedGroupNames.ps1 -WhatIf
    Shows what would be renamed, writes nothing.

.OUTPUTS
    One summary object: Marker ([SEEDED-LAB]), Mode (Localise / Revert), Renamed,
    Unchanged, and Groups (one line per group: SID, old name, new name, Scope -
    Full or SamAccountNameOnly - and action).

.NOTES
    Run -Revert before re-running lab/seed-test-users.ps1: the seed adds members to
    "Domain Admins" and "Backup Operators" by name and fails on the renamed groups.
    Same for the lab-setup.md checks that filter on "Domain Admins".

    Requires the ActiveDirectory module and the right to rename the four groups
    (Domain Admins / Enterprise Admins on the lab).

    The exact spelling on a real French DC has not been checked against one - in
    particular whether the apostrophe is U+0027 or U+2019. The scenario only needs
    non-English names with an accent and an apostrophe.

    Validation status:
      Measured on lab.local, 3-Dec-2026 (three-group version): Rename-ADObject
      refused on Backup Operators (systemFlags, see above); the accented
      sAMAccountName was accepted; -Revert restored the half-renamed state, then
      Unchanged = 3.
      Measured on lab.local, 3-Dec-2026 (four-group version, Windows PowerShell
      5.1.20348): first run Renamed = 4, one "CN locked by systemFlags
      (0x8C000000)" line, for S-1-5-32-551 only (Scope SamAccountNameOnly, the
      three others Full); second run Renamed = 0 / Unchanged = 4; -Revert
      Renamed = 4; -Revert again Unchanged = 4. systemFlags read back through
      Get-ADGroup -Properties systemFlags: -1946157056 (0x8C000000) on Backup
      Operators, no value on Schema Admins. Schema Admins accepted the CN rename
      with an accented letter, Enterprise Admins the apostrophe in its
      sAMAccountName and CN; the six -ceq checks on the names read back were
      True, and the accented DN came back unescaped
      (CN=Administrateurs du schema with the e acute, CN=Users,DC=lab,DC=local).
#>

[CmdletBinding(SupportsShouldProcess)]
param(
    [switch]$Revert,

    [string]$Server,

    [switch]$Force
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

$MARKER = '[SEEDED-LAB]'

if (-not (Get-Module -ListAvailable -Name ActiveDirectory)) {
    throw "The ActiveDirectory module is not installed. Install RSAT (RSAT-AD-PowerShell) and re-run."
}
Import-Module ActiveDirectory -ErrorAction Stop

$adParams = @{ ErrorAction = 'Stop' }
if ($PSBoundParameters.ContainsKey('Server')) { $adParams.Server = $Server }

# --- Safety: refuse non-lab domains unless -Force ---
try {
    $domain = Get-ADDomain @adParams
}
catch {
    throw "Failed to read the current domain: $($_.Exception.Message)"
}
$domainName = [string]$domain.DNSRoot
if ($domainName -ne 'lab.local' -and -not $Force) {
    throw "Refusing to rename groups: current domain '$domainName' is not 'lab.local'. Re-run with -Force only after verifying the target is an isolated lab environment."
}

$domainSid = [string]$domain.DomainSID.Value

# Enterprise Admins and Schema Admins are forest-root groups: <root domain SID>-519
# and -518. Only the single-domain case (domain = forest root) is supported.
try {
    $forest = Get-ADForest @adParams
}
catch {
    throw "Failed to read the forest: $($_.Exception.Message)"
}
if (-not [string]::Equals([string]$forest.RootDomain, $domainName, [System.StringComparison]::OrdinalIgnoreCase)) {
    throw "Domain '$domainName' is not the forest root ('$($forest.RootDomain)'): Enterprise Admins and Schema Admins cannot be renamed from here. This lab helper supports a single-domain forest only."
}

# French names built from ASCII source: [char]0xE9 is e acute, [char]0x27 the
# ASCII apostrophe (written as a char code to keep it out of quoting).
$E_ACUTE    = [char]0xE9
$APOSTROPHE = [char]0x27

# English name / lab name, keyed by SID.
$targets = @(
    @{ Sid = "$domainSid-512"; English = 'Domain Admins';     Localised = 'Admins du domaine' }
    @{ Sid = 'S-1-5-32-551';   English = 'Backup Operators';  Localised = ('Op{0}rateurs de sauvegarde' -f $E_ACUTE) }
    @{ Sid = "$domainSid-519"; English = 'Enterprise Admins'; Localised = ('Administrateurs de l{0}entreprise' -f $APOSTROPHE) }
    @{ Sid = "$domainSid-518"; English = 'Schema Admins';     Localised = ('Administrateurs du sch{0}ma' -f $E_ACUTE) }
)

# systemFlags bit that forbids renaming the object (its CN). Set on the builtin
# groups (measured on lab.local: 0x8C000000 on Backup Operators).
$FLAG_DOMAIN_DISALLOW_RENAME = 0x08000000

$mode = if ($Revert) { 'Revert' } else { 'Localise' }
Write-Host "$MARKER Set-LabLocalizedGroupNames - mode $mode on $domainName" -ForegroundColor Cyan

$renamed   = 0
$unchanged = 0
$report    = New-Object System.Collections.Generic.List[object]

foreach ($t in $targets) {
    $wanted = if ($Revert) { $t.English } else { $t.Localised }

    try {
        $group = Get-ADGroup -Identity $t.Sid -Properties systemFlags @adParams
    }
    catch {
        throw "Group with SID $($t.Sid) ($($t.English)) not found: $($_.Exception.Message)"
    }

    $currentSam = [string]$group.SamAccountName
    $currentCn  = [string]$group.Name

    # systemFlags read back through -Properties systemFlags (measured on lab.local,
    # 3-Dec-2026: -1946157056 on Backup Operators, no value on Schema Admins).
    # Absent attribute = no flag.
    $systemFlags = 0
    if ($group.PSObject.Properties['systemFlags'] -and $null -ne $group.systemFlags) {
        $systemFlags = [int64]$group.systemFlags
        # systemFlags is a signed 32-bit attribute: 0x8C000000 reads back negative.
        if ($systemFlags -lt 0) { $systemFlags += 4294967296 }
    }
    $cnLocked = ($systemFlags -band $FLAG_DOMAIN_DISALLOW_RENAME) -ne 0
    $scope    = if ($cnLocked) { 'SamAccountNameOnly' } else { 'Full' }

    $done = if ($cnLocked) { $currentSam -ceq $wanted } else { $currentSam -ceq $wanted -and $currentCn -ceq $wanted }
    if ($done) {
        $unchanged++
        $report.Add([PSCustomObject]@{ Sid = $t.Sid; From = $currentSam; To = $wanted; Scope = $scope; Action = 'Unchanged' })
        Write-Host "$MARKER $($t.Sid): '$currentSam' already in place - unchanged."
        continue
    }

    $what = if ($cnLocked) { "Rename to '$wanted' (sAMAccountName only, CN locked by systemFlags)" } else { "Rename to '$wanted' (sAMAccountName and CN)" }
    if ($PSCmdlet.ShouldProcess("$($group.DistinguishedName) ($($t.Sid))", $what)) {
        if ($cnLocked) {
            Write-Host ("{0} {1}: CN locked by systemFlags (0x{2:X8}): sAMAccountName only. CN stays '{3}'." -f $MARKER, $t.Sid, $systemFlags, $currentCn) -ForegroundColor Yellow
        }
        try {
            if ($currentSam -cne $wanted) {
                Set-ADGroup -Identity $t.Sid -SamAccountName $wanted @adParams
            }
            if (-not $cnLocked -and $currentCn -cne $wanted) {
                # The DN changes with the CN: rename by ObjectGUID, not by the old DN.
                Rename-ADObject -Identity $group.ObjectGUID -NewName $wanted @adParams
            }
        }
        catch {
            throw "Rename of $($t.Sid) ('$currentSam' -> '$wanted') failed: $($_.Exception.Message)"
        }
        $renamed++
        $report.Add([PSCustomObject]@{ Sid = $t.Sid; From = $currentSam; To = $wanted; Scope = $scope; Action = 'Renamed' })
        Write-Host "$MARKER $($t.Sid): '$currentSam' -> '$wanted'."
    }
}

Write-Host "$MARKER Renamed = $renamed, Unchanged = $unchanged" -ForegroundColor Cyan
if (-not $Revert -and $renamed -gt 0) {
    Write-Host "$MARKER Run this script with -Revert before re-running seed-test-users.ps1 (it adds members by English group name)." -ForegroundColor Yellow
}

[PSCustomObject]@{
    Marker    = $MARKER
    Mode      = $mode
    Renamed   = $renamed
    Unchanged = $unchanged
    Groups    = $report.ToArray()
}
