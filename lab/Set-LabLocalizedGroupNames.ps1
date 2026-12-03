<#
.SYNOPSIS
    Simulates a localised (French) domain controller on the lab by renaming three
    privileged groups to their French names, or restores the English names with
    -Revert.

.DESCRIPTION
    Lab-only helper for lab/lab-scenarios.md, scenario 17 ("Localised DC"). On a
    French DC the built-in groups carry French names; a tool that looks groups up
    by their English name silently loses them. This script reproduces that on
    lab.local by renaming:

      Domain Admins      (<domain SID>-512)  ->  Admins du domaine
      Backup Operators   (S-1-5-32-551)      ->  Operateurs de sauvegarde, with an
                                                 e acute on the first e (U+00E9)
      Enterprise Admins  (<domain SID>-519)  ->  Administrateurs de l'entreprise

    Both the sAMAccountName and the CN (the object's RDN, hence its Name and its
    DistinguishedName) are changed. The French names are the real ones, accent and
    apostrophe included, so the scenario also exercises the encoding of every
    output (CSV, Markdown summary, console) and an apostrophe in a group name. The
    accented letter is built with [char]0xE9: this file stays pure ASCII, because
    Windows PowerShell 5.1 reads BOM-less scripts as ANSI. The apostrophe is the
    ASCII one (U+0027).

    Enterprise Admins lives in the forest root domain. lab.local is a single-domain
    forest, so its SID is <domain SID>-519; the script refuses to run in a domain
    that is not the forest root.

    The groups are found by SID, never by name, so the script works in both
    directions and is idempotent: a group that already carries the target name is
    counted as Unchanged and not written.

    Nothing else is touched: no membership, no description, no ACL, nothing on
    AdminSDHolder. SDProp does not care about a group's name.

.PARAMETER Revert
    Restore the English names (Domain Admins, Backup Operators, Enterprise Admins).

.PARAMETER Server
    Specific domain controller to write to. If omitted, the nearest DC is used.

.PARAMETER Force
    Bypass the lab.local safety check. Use only on an isolated test domain.

.EXAMPLE
    .\lab\Set-LabLocalizedGroupNames.ps1
    Renames the three groups to their French names.

.EXAMPLE
    .\lab\Set-LabLocalizedGroupNames.ps1 -Revert
    Restores the English names.

.EXAMPLE
    .\lab\Set-LabLocalizedGroupNames.ps1 -WhatIf
    Shows what would be renamed, writes nothing.

.OUTPUTS
    One summary object: Marker ([SEEDED-LAB]), Mode (Localise / Revert), Renamed,
    Unchanged, and Groups (one line per group: SID, old name, new name, action).

.NOTES
    Run -Revert before re-running lab/seed-test-users.ps1: the seed adds members to
    "Domain Admins" and "Backup Operators" by name and fails on the renamed groups.
    Same for the lab-setup.md checks that filter on "Domain Admins".

    Requires the ActiveDirectory module and the right to rename the three groups
    (Domain Admins / Enterprise Admins on the lab).

    The names are those of a French Windows Server as documented; whether a real
    French DC spells the apostrophe as U+0027 or U+2019 has not been checked. The
    scenario only needs a non-English name with an accent and an apostrophe.

    Validation status: written without a DC, December 2026.
    VERIFY-ON-FIRST-RUN: first run on lab.local - Renamed = 3; second run
    Renamed = 0 / Unchanged = 3; -Revert Renamed = 3; -Revert again Unchanged = 3.
    Also to measure: that Rename-ADObject is accepted on the builtin Backup
    Operators group (CN=Builtin), that a sAMAccountName with an accented letter and
    an apostrophe is accepted, and that the names read back intact.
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

# Enterprise Admins is a forest-root group: its SID is <root domain SID>-519.
# Only the single-domain case (domain = forest root) is supported.
try {
    $forest = Get-ADForest @adParams
}
catch {
    throw "Failed to read the forest: $($_.Exception.Message)"
}
if (-not [string]::Equals([string]$forest.RootDomain, $domainName, [System.StringComparison]::OrdinalIgnoreCase)) {
    throw "Domain '$domainName' is not the forest root ('$($forest.RootDomain)'): Enterprise Admins cannot be renamed from here. This lab helper supports a single-domain forest only."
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
)

$mode = if ($Revert) { 'Revert' } else { 'Localise' }
Write-Host "$MARKER Set-LabLocalizedGroupNames - mode $mode on $domainName" -ForegroundColor Cyan

$renamed   = 0
$unchanged = 0
$report    = New-Object System.Collections.Generic.List[object]

foreach ($t in $targets) {
    $wanted = if ($Revert) { $t.English } else { $t.Localised }

    try {
        $group = Get-ADGroup -Identity $t.Sid @adParams
    }
    catch {
        throw "Group with SID $($t.Sid) ($($t.English)) not found: $($_.Exception.Message)"
    }

    $currentSam = [string]$group.SamAccountName
    $currentCn  = [string]$group.Name

    if ($currentSam -ceq $wanted -and $currentCn -ceq $wanted) {
        $unchanged++
        $report.Add([PSCustomObject]@{ Sid = $t.Sid; From = $currentSam; To = $wanted; Action = 'Unchanged' })
        Write-Host "$MARKER $($t.Sid): '$currentSam' already in place - unchanged."
        continue
    }

    if ($PSCmdlet.ShouldProcess("$($group.DistinguishedName) ($($t.Sid))", "Rename to '$wanted' (sAMAccountName and CN)")) {
        try {
            if ($currentSam -cne $wanted) {
                Set-ADGroup -Identity $t.Sid -SamAccountName $wanted @adParams
            }
            if ($currentCn -cne $wanted) {
                # The DN changes with the CN: rename by ObjectGUID, not by the old DN.
                Rename-ADObject -Identity $group.ObjectGUID -NewName $wanted @adParams
            }
        }
        catch {
            throw "Rename of $($t.Sid) ('$currentSam' -> '$wanted') failed: $($_.Exception.Message)"
        }
        $renamed++
        $report.Add([PSCustomObject]@{ Sid = $t.Sid; From = $currentSam; To = $wanted; Action = 'Renamed' })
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
