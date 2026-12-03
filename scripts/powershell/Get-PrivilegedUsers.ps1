<#
.SYNOPSIS
    Audits direct and nested members of sensitive Active Directory groups.

.DESCRIPTION
    Walks the membership of a configurable list of high-privilege AD groups (13 by default,
    covering forest, domain, and Built-in scopes - see -Groups). For every leaf principal
    (user, computer, gMSA, FSP) reachable through these groups, the script reports whether
    the membership is Direct or Nested, plus the metadata an auditor needs to triage:
    ObjectClass, Enabled state, AdminCount, and DistinguishedName.

    Membership is resolved by walking the `member` attribute of each group manually rather
    than via Get-ADGroupMember. This avoids the well-known cmdlet failure on Foreign
    Security Principals from trusted domains and on cross-domain memberships.

    Schema Admins, Enterprise Admins and Enterprise Key Admins live only in the forest
    root domain; from a child domain they are queried against the root domain, and a
    failure is reported as a warning and skipped, not a fatal error (not tested: the
    lab is a single-domain forest).

    Every path from the audited group down to the principal is enumerated. The report
    keeps one row per (principal, audited group); MembershipType is Direct when at least
    one path is direct, Nested otherwise. All the paths are listed in MembershipPaths
    and counted in PathCount - see .NOTES before remediating.

    Nesting cycles are guarded per path: a group already on the current path is not
    re-entered, while a group reached through a different path is walked again (that
    is a second path, not a cycle).

    The 13 default groups are resolved by security identifier, never by name, so the
    audit works on a localised domain controller ("Admins du domaine", "Operateurs de
    sauvegarde"): fixed builtin SIDs, domain SID + RID, forest root domain SID + RID.
    DnsAdmins, which has no fixed SID, is the only one looked up by sAMAccountName.
    GroupName in the report is the name read from the directory - localised on a
    localised DC - and GroupSid carries the SID, which is what downstream tools
    should key on.

.PARAMETER Groups
    Sensitive groups to audit. Defaults to 13 groups across three scopes. The 13
    default names are keys, not lookups: each one is mapped to its well-known SID
    (see .NOTES, "Group resolution") and the group is found by SID, whatever its
    name in the directory. Any other value (a custom group name, a DN or a SID) is
    passed to Get-ADGroup -Identity as is.

      Forest scope (root domain only):
        Enterprise Admins, Schema Admins

      Domain scope:
        Domain Admins, DnsAdmins, Cert Publishers, Group Policy Creator Owners,
        Key Admins, Enterprise Key Admins

      Built-in scope (CN=Builtin):
        Administrators, Account Operators, Backup Operators,
        Server Operators, Print Operators

.PARAMETER Server
    Specific domain controller to query. If omitted, the nearest available DC is used.

.PARAMETER OutputPath
    Path of the CSV file to write. Defaults to .\PrivilegedUsers_<yyyyMMdd_HHmmss>.csv in
    the current directory.

.OUTPUTS
    CSV, one row per (principal, audited group), columns in this order:
      SamAccountName, MemberSid, DisplayName, GroupName, GroupSid, MembershipType,
      MembershipPaths, PathCount, ObjectClass, Enabled, AdminCount,
      DistinguishedName
    GroupName  - the group's sAMAccountName as read from the directory (localised
                 on a localised DC).
    GroupSid   - the audited group's SID: S-1-5-32-<RID> for builtin groups,
                 <domain SID>-<RID> otherwise. Stable across languages; classify
                 on this column, not on GroupName.
    MemberSid  - the principal's objectSid. For a foreign security principal, the
                 SID of the principal in the trusted domain. Lets a reader
                 recognise the built-in administrator account (RID 500) whatever
                 its name.
    The same objects are also written to the pipeline.

.EXAMPLE
    .\Get-PrivilegedUsers.ps1
    Audits the default 13 sensitive groups.

.EXAMPLE
    .\Get-PrivilegedUsers.ps1 -Groups 'Domain Admins','Enterprise Admins'
    Restricts the audit to two groups.

.EXAMPLE
    .\Get-PrivilegedUsers.ps1 -Server dc01.lab.local -OutputPath .\priv.csv
    Targets a specific DC and writes to an explicit path.

.NOTES
    Why these groups matter (threat model):

      Domain / Enterprise / Schema Admins
        Full administrative control over the domain or forest.

      Administrators (Builtin)
        Most powerful built-in group; nests Domain Admins and Enterprise Admins by default.
        Controls the AdminSDHolder object whose ACL is propagated by SDProp every hour to
        every member of the protected groups.

      Account Operators
        Can create, modify, and delete user/group/computer objects that are NOT in the
        AdminSDHolder protected set. Sufficient to pivot to Domain Admin in many setups.

      Backup Operators
        Holds SeBackupPrivilege on DCs - can read NTDS.dit and the SYSTEM hive, then
        extract the krbtgt hash offline and forge Golden Tickets. Full domain compromise.

      Server Operators
        Can stop/start services and modify service binaries on DCs - privesc to SYSTEM.

      Print Operators
        Can load printer drivers on DCs (SeLoadDriverPrivilege) - code execution path.

      DnsAdmins
        The DNS service runs as SYSTEM on DCs. Members can configure a server-level plugin
        (ServerLevelPluginDll) loaded by the service - code execution as SYSTEM on the DC.

      Group Policy Creator Owners
        Can create GPOs. If a created GPO is later linked to a sensitive OU, the creator
        retains write access to the GPO and can deploy code to the targets.

      Key Admins / Enterprise Key Admins
        Can write the msDS-KeyCredentialLink attribute on user/computer objects, enabling
        the Shadow Credentials attack: authentication as the target principal via PKINIT.

      Cert Publishers
        Can publish certificates to NTDS. Combined with ADCS misconfigurations (ESC1-ESC8)
        this opens authentication-impersonation paths.

    Group resolution - by SID, not by name:
      Group names are localised: on a French DC, Domain Admins is "Admins du
      domaine", Backup Operators "Operateurs de sauvegarde" (with an e acute,
      omitted here to keep this file ASCII) and Enterprise Admins "Administrateurs
      de l'entreprise". A lookup by English name finds nothing there, and the group
      silently drops out of the audit. The 13 default groups are therefore resolved
      by SID:
        Domain scope, <domain SID>-<RID>:
          512 Domain Admins, 517 Cert Publishers, 520 Group Policy Creator Owners,
          526 Key Admins
        Forest root domain, <forest root domain SID>-<RID>:
          518 Schema Admins, 519 Enterprise Admins, 527 Enterprise Key Admins
        Builtin, fixed SID:
          S-1-5-32-544 Administrators, -548 Account Operators, -549 Server
          Operators, -550 Print Operators, -551 Backup Operators
        DnsAdmins - no fixed SID: its RID is allocated when the DNS Server role is
          installed. Looked up by sAMAccountName; when it is not found, a warning
          says so and the audit carries on without it.
      A default group whose SID is not found is skipped with an explicit warning
      that names the SID - never silently.
      The domain SID comes from Get-ADDomain, the forest root domain from
      Get-ADForest. In a child domain, the forest root domain's SID is read from
      the root domain and the three forest-scope groups are queried and walked
      against it (-Server <root domain>). Not tested: the lab is a single-domain
      forest. Members of those groups from other domains may then fail to resolve
      (one warning per member).
      Which name goes where:
        GroupName       - the audited group's sAMAccountName (its Name / CN only
                          when sAMAccountName is empty).
        MembershipPaths - the Name (CN) of each intermediate group.
      On a real DC the two agree. On the lab they differ for Backup Operators:
      its CN is locked by systemFlags (FLAG_DOMAIN_DISALLOW_RENAME), so
      Set-LabLocalizedGroupNames.ps1 renames its sAMAccountName only - GroupName
      is French, the CN and DN stay English. Backup Operators is nested in no
      audited group, so no path shows it either way.
      Limits of what has been checked:
        - DnsAdmins on a non-English DC: whether its sAMAccountName is localised
          has not been verified. If it is, the lookup by name finds nothing and
          the group is skipped with the warning above - never silently, but the
          group is not audited.
        - No test on a real DC installed in another language. The lab simulates a
          French DC by renaming four groups (lab/Set-LabLocalizedGroupNames.ps1,
          scenario 17); every other group keeps its English name there, and the
          builtin group keeps its English CN (a real French DC localises the CN
          of builtin groups at promotion).
        - Multi-domain forest: never run. The forest-root lookup and the walk of
          cross-domain members are untested code.

    Replication and precision:
      lastLogonTimestamp (referenced indirectly via member objects) replicates with up to
      14-day delay. The membership data itself replicates promptly within a domain.

    MembershipPaths and PathCount - read this before remediating:
      A principal can hold a privileged membership through several paths at once:
      directly, and through one or more nested groups. MembershipType alone shows
      only "Direct" in that case, and the nested path disappears from the report.
      MembershipPaths lists every path, separated by "; ":
        Direct                     the principal is a direct member of the group
        via A > B                  A is a direct member of the audited group, B a
                                   member of A, ... and the principal is a direct
                                   member of the last group named
      Example: "Direct; via GG-IT-Admins" on jadams / Domain Admins.
      PathCount is the total number of paths. Remediation must cut ALL of them:
      removing the direct membership while the account stays in GG-IT-Admins leaves
      the privilege in place, and the next audit reports the same row as Nested.
      Group nesting can make the path count explode. At most 10 paths are written
      out; the rest is summarised as "... (+N)", and PathCount keeps the full count.
      Past 10000 group visits for one audited group, enumeration stops with a
      warning and PathCount is a lower bound for that group's rows.

    Default nesting in AD:
      Domain Admins and Enterprise Admins are themselves Direct members of the Built-in
      Administrators group at provisioning time. This is normal AD architecture, not a
      finding - expect rows showing Domain Admins members as Nested in Administrators.

    Known limitation - primary group membership is not walked:
      The walk reads the `member` attribute. AD does not list in `member` the
      principals whose PRIMARY group (primaryGroupID) is the group itself: that
      membership is implicit, derived from primaryGroupID = RID of the group. An
      account whose primary group were set to Domain Admins (RID 512) would hold
      the privilege and appear on no path, and therefore in no row of this report.
      Rare - the default primary group is Domain Users (513) - but a known way to
      hide a privileged membership from tools that read `member` only. Possible
      future improvement: also list the accounts whose primaryGroupID equals the
      RID of each audited group. Not implemented.

    Known LDAP limitation:
      The `member` attribute is range-limited by AD to 5000 values per fetch. Privileged
      groups with more than 5000 direct members would be silently truncated. In practice
      this never happens - a privileged group with thousands of direct members is itself
      a critical finding (and almost always indicates a control misconfiguration) - but
      the limitation is noted here for transparency.

    adminCount and SDProp - read this before trusting the AdminCount column:
      adminCount is not set at the moment a principal is added to a protected group.
      It is set by the SDProp (Security Descriptor Propagator) task, which runs on
      the PDC emulator every 60 minutes of *PDC uptime* - not calendar time. On a
      lab cloud VM that is deallocated most of the day, or on a DC that was just
      promoted, SDProp may never have run yet: the new DA member exists in the
      Domain Admins `member` list but adminCount is still empty, and this script's
      AdminCount column reads $null for that principal.

      Same phenomenon in production:
        - Right after a remediation that added a user to a protected group.
        - Right after a fresh compromise where the attacker added themselves.
        - On a domain whose PDC emulator has recently rebooted.
      In all of these cases an audit based on adminCount will UNDER-REPORT. The
      membership walk in this script is authoritative regardless of adminCount -
      always cross-check the GroupName column, not just AdminCount.

      Forcing SDProp (Domain Admin only):
        $root = [ADSI]"LDAP://RootDSE"
        $root.Put("runProtectAdminGroupsTask", 1)
        $root.SetInfo()
      After the task completes (seconds to minutes), adminCount is set on every
      current member of the protected groups.

    Validation status - all-paths walk, verified on lab.local, 28-Nov-2026:
      The rewrite (path-scoped cycle guard, per-run caches, aggregation per leaf
      DN) was written without a DC in November 2026, then run on the rebuilt lab.
        1. Non-regression: the output holds exactly the same 16 rows as the
           previous walk's run of 27-Nov-2026, compared on SamAccountName,
           GroupName, MembershipType and AdminCount (Compare-Object returned
           nothing). Re-run this check after any change to the walk:
             $key = { '{0}|{1}|{2}|{3}' -f $_.SamAccountName, $_.GroupName, $_.MembershipType, $_.AdminCount }
             $old = Import-Csv .\outputs\sample-results\privileged-users.csv | ForEach-Object $key
             $new = Import-Csv .\outputs\privileged.csv                         | ForEach-Object $key
             Compare-Object $old $new     # must return nothing; both counts must be 16
        2. MembershipPaths / PathCount match every value in lab/lab-scenarios.md
           (scenarios 9 and 11, validation check 3), including labadmin on
           Administrators: Direct; via Domain Admins; via Enterprise Admins (3).
        3. Path order holds on PowerShell 5.1: Direct first, then fewest
           segments (jadams / Administrators).
      Not exercised by the lab: the "... (+N)" cap and the visit budget (no
      principal has more than 3 paths), and Foreign Security Principals (no
      trust).

    Zero results - header-only CSV:
      The CSV is always written. With no finding it holds the header line only,
      with the same columns ($COLUMNS) and the same encoding as a populated report.
      A run that found nothing can therefore be told apart from a run that never
      happened: Get-CorrelatedRisks.ps1 reads a missing file as Unknown and a
      header-only file as zero findings.
      Measured on lab.local, 3-Dec-2026, Windows PowerShell 5.1.20348:
      -Groups 'Print Operators','Server Operators'
      -> "0 result(s). Header-only CSV written to: ...", no warning; the file
      holds one line, with a BOM, and its header is identical (-ceq) to the
      populated report of the same session.

    Validation status - resolution by SID, GroupSid / MemberSid:
      Validated on lab.local, 3-Dec-2026, Windows PowerShell 5.1.20348
      (lab/lab-scenarios.md, scenario 17):
        1. English names: the 13 groups resolved by SID, no warning, 16 rows;
           Compare-Object against the 29-Nov-2026 sample on SamAccountName /
           GroupName / MembershipType / MembershipPaths / PathCount / AdminCount
           empty. GroupSid and MemberSid filled on every row; MemberSid of the
           five labadmin rows ends in -500.
        2. Four groups renamed to their French names (Backup Operators:
           sAMAccountName only, its CN is locked by systemFlags): no warning,
           16 rows; GroupName localised on 9 rows; Compare-Object against step 1
           through a four-name mapping, paths compared as sets, empty. CSV read
           as UTF-8: BOM, accent and apostrophe intact in GroupName and
           MembershipPaths, no mojibake.
        3. Before the fix (v1.4.1 from main, same localised directory): four
           "not found" warnings, 7 rows instead of 16 - and the correlation then
           grades svc-sql and sysadmin-legacy Low with R9 (adminCount orphan), a
           wrong diagnosis: they are Backup Operators members.
        4. After -Revert: identical, line for line, to step 1.
      Also covered by tests/Get-PrivilegedUsers.Tests.ps1 against a test double of
      the ActiveDirectory module (missing Server Operators, missing DnsAdmins).
      Never run: the child-domain path, a real DC installed in another language.

    Requires the ActiveDirectory PowerShell module (RSAT-AD-PowerShell) and read access to
    the directory.
#>

[CmdletBinding()]
param(
    [Parameter()]
    [string[]]$Groups = @(
        # Forest scope (root domain only)
        'Enterprise Admins'
        'Schema Admins'

        # Domain scope
        'Domain Admins'
        'DnsAdmins'                       # DLL-injection privesc via DNS service running as SYSTEM on DCs
        'Cert Publishers'                 # ADCS abuse vectors (ESC1-ESC8)
        'Group Policy Creator Owners'     # GPO-based privesc when a created GPO is later linked sensitively
        'Key Admins'                      # Shadow Credentials attack via msDS-KeyCredentialLink
        'Enterprise Key Admins'           # Forest-wide variant of Key Admins

        # Built-in (CN=Builtin), domain-local
        'Administrators'                  # Most powerful builtin; nests Domain Admins + Enterprise Admins
        'Account Operators'               # Can manage non-AdminSDHolder-protected accounts
        'Backup Operators'                # SeBackupPrivilege on DCs -> NTDS.dit extraction -> Golden Ticket
        'Server Operators'                # Service / system manipulation on DCs
        'Print Operators'                 # SeLoadDriverPrivilege on DCs
    ),

    [Parameter()]
    [string]$Server,

    [Parameter()]
    [string]$OutputPath = ".\PrivilegedUsers_$(Get-Date -Format 'yyyyMMdd_HHmmss').csv"
)

# Output columns, defined once: used for a populated report and for the
# header-only file written when there is no result.
$COLUMNS = @(
    'SamAccountName'
    'MemberSid'
    'DisplayName'
    'GroupName'
    'GroupSid'
    'MembershipType'
    'MembershipPaths'
    'PathCount'
    'ObjectClass'
    'Enabled'
    'AdminCount'
    'DistinguishedName'
)

if (-not (Get-Module -ListAvailable -Name ActiveDirectory)) {
    throw "The ActiveDirectory module is not installed. Install RSAT (RSAT-AD-PowerShell) and re-run."
}

Import-Module ActiveDirectory -ErrorAction Stop

$adCommonParams = @{ ErrorAction = 'Stop' }
if ($PSBoundParameters.ContainsKey('Server')) { $adCommonParams.Server = $Server }

# UserAccountControl bit 0x2 = ACCOUNTDISABLE
$ACCOUNTDISABLE = 0x2

# MembershipPaths: number of paths written out per (principal, group) row; the
# rest is summarised as "... (+N)". PathCount always carries the full count.
$MAX_LISTED_PATHS = 10

# Path enumeration budget per audited group, counted in group visits. All-paths
# enumeration is exponential on pathological nesting (many groups nesting each
# other in layers); past this budget the walk stops and warns, and PathCount
# becomes a lower bound for that group.
$MAX_GROUP_VISITS = 10000

# The 13 default groups, keyed by their English name, resolved by SID (see .NOTES,
# "Group resolution"). Hashtable keys are case-insensitive.
$WELL_KNOWN_GROUPS = @{
    'Enterprise Admins'           = @{ Scope = 'ForestRoot'; Rid = 519 }
    'Schema Admins'               = @{ Scope = 'ForestRoot'; Rid = 518 }
    'Enterprise Key Admins'       = @{ Scope = 'ForestRoot'; Rid = 527 }
    'Domain Admins'               = @{ Scope = 'Domain';     Rid = 512 }
    'Cert Publishers'             = @{ Scope = 'Domain';     Rid = 517 }
    'Group Policy Creator Owners' = @{ Scope = 'Domain';     Rid = 520 }
    'Key Admins'                  = @{ Scope = 'Domain';     Rid = 526 }
    'Administrators'              = @{ Scope = 'Builtin';    Rid = 544 }
    'Account Operators'           = @{ Scope = 'Builtin';    Rid = 548 }
    'Server Operators'            = @{ Scope = 'Builtin';    Rid = 549 }
    'Print Operators'             = @{ Scope = 'Builtin';    Rid = 550 }
    'Backup Operators'            = @{ Scope = 'Builtin';    Rid = 551 }
    # No fixed SID: RID allocated when the DNS Server role is installed.
    'DnsAdmins'                   = @{ Scope = 'Name' }
}

# Directory parameters of the walk in progress. Same as $adCommonParams, except for
# a forest-scope group audited from a child domain (Server = forest root domain).
$script:walkParams = $adCommonParams

function Get-SidString {
    # SecurityIdentifier (or anything with .Value) -> 'S-1-...' string; $null stays $null.
    param($Sid)
    if ($null -eq $Sid) { return $null }
    if ($Sid -is [string]) { return $Sid }
    if ($Sid.PSObject.Properties['Value']) { return [string]$Sid.Value }
    return [string]$Sid
}

# Per-run caches keyed by DN. A sub-group reached by several paths, or nested under
# several audited groups (Domain Admins under Administrators), is fetched once.
$script:groupMemberCache = @{}   # group DN  -> member DNs (empty if the fetch failed)
$script:objectCache      = @{}   # member DN -> AD object ($null if resolution failed)

function Get-CachedGroupMember {
    param([Parameter(Mandatory)][string]$GroupDN)

    if (-not $script:groupMemberCache.ContainsKey($GroupDN)) {
        try {
            $walk = $script:walkParams
            $g = Get-ADGroup -Identity $GroupDN -Properties member @walk
            $script:groupMemberCache[$GroupDN] = @($g.member)
        }
        catch {
            Write-Warning "Failed to enumerate group '$GroupDN': $($_.Exception.Message)"
            $script:groupMemberCache[$GroupDN] = @()
        }
    }
    $script:groupMemberCache[$GroupDN]
}

function Get-CachedADObject {
    param([Parameter(Mandatory)][string]$DN)

    if (-not $script:objectCache.ContainsKey($DN)) {
        try {
            $walk = $script:walkParams
            $script:objectCache[$DN] = Get-ADObject -Identity $DN `
                -Properties objectClass, sAMAccountName, displayName, userAccountControl, adminCount, objectSid `
                @walk
        }
        catch {
            Write-Warning "Failed to resolve member '$DN': $($_.Exception.Message)"
            $script:objectCache[$DN] = $null
        }
    }
    $script:objectCache[$DN]
}

function ConvertTo-PrivilegedRow {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]$AdObject,
        [Parameter(Mandatory)][string]$TargetGroupName,
        [Parameter()][AllowNull()][AllowEmptyString()][string]$TargetGroupSid,
        [Parameter(Mandatory)][bool]$IsDirect,
        [Parameter(Mandatory)][string]$MembershipPaths,
        [Parameter(Mandatory)][int]$PathCount
    )

    $type = if ($IsDirect) { 'Direct' } else { 'Nested' }
    $memberSid = Get-SidString $AdObject.objectSid

    if ($AdObject.objectClass -eq 'foreignSecurityPrincipal') {
        # FSP CN is the SID of the foreign principal - use it as the identifier
        # since sAMAccountName is not populated for cross-forest principals
        return [PSCustomObject]@{
            SamAccountName    = $AdObject.Name
            MemberSid         = if ($memberSid) { $memberSid } else { [string]$AdObject.Name }
            DisplayName       = '(foreign security principal)'
            GroupName         = $TargetGroupName
            GroupSid          = $TargetGroupSid
            MembershipType    = $type
            MembershipPaths   = $MembershipPaths
            PathCount         = $PathCount
            ObjectClass       = 'foreignSecurityPrincipal'
            Enabled           = $null
            AdminCount        = $null
            DistinguishedName = $AdObject.DistinguishedName
        }
    }

    $enabled = if ($null -eq $AdObject.userAccountControl) { $null }
               else { -not [bool]($AdObject.userAccountControl -band $ACCOUNTDISABLE) }

    [PSCustomObject]@{
        SamAccountName    = $AdObject.sAMAccountName
        MemberSid         = $memberSid
        DisplayName       = $AdObject.displayName
        GroupName         = $TargetGroupName
        GroupSid          = $TargetGroupSid
        MembershipType    = $type
        MembershipPaths   = $MembershipPaths
        PathCount         = $PathCount
        ObjectClass       = $AdObject.objectClass
        Enabled           = $enabled
        AdminCount        = $AdObject.adminCount
        DistinguishedName = $AdObject.DistinguishedName
    }
}

function Resolve-GroupMembership {
    # Enumerates every path from the audited group down to each leaf principal and
    # records it in $State.Leaves (leaf DN -> object + list of path strings).
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$CurrentGroupDN,
        # Names of the groups crossed so far, from the audited group's direct member
        # down to the current group. Empty for the audited group itself.
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [string[]]$PathNames,
        # Groups on the CURRENT path only. The first call passes an empty HashSet;
        # Mandatory validation on typed collections rejects that unless
        # AllowEmptyCollection is set.
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [System.Collections.Generic.HashSet[string]]$Ancestors,
        [Parameter(Mandatory)]$State
    )

    if ($State.Visits -ge $MAX_GROUP_VISITS) {
        $State.Truncated = $true
        return
    }
    $State.Visits++

    # Cycle guard, path-scoped: a group already on the current path closes a cycle
    # and is not re-entered. A group reached again through a DIFFERENT path is a
    # second, legitimate path and is walked again - a run-wide visited set would
    # drop exactly the paths this column exists to show.
    if (-not $Ancestors.Add($CurrentGroupDN)) { return }

    try {
        foreach ($memberDN in (Get-CachedGroupMember -GroupDN $CurrentGroupDN)) {
            $obj = Get-CachedADObject -DN $memberDN
            if ($null -eq $obj) { continue }

            if ($obj.objectClass -eq 'group') {
                Resolve-GroupMembership `
                    -CurrentGroupDN $memberDN `
                    -PathNames      ($PathNames + [string]$obj.Name) `
                    -Ancestors      $Ancestors `
                    -State          $State
            }
            else {
                $path = if ($PathNames.Count -eq 0) { 'Direct' }
                        else { 'via ' + ($PathNames -join ' > ') }
                $key = [string]$obj.DistinguishedName
                if (-not $State.Leaves.ContainsKey($key)) {
                    $State.Leaves[$key] = @{
                        Object = $obj
                        Paths  = [System.Collections.Generic.List[string]]::new()
                    }
                }
                $State.Leaves[$key].Paths.Add($path)
            }
        }
    }
    finally {
        [void]$Ancestors.Remove($CurrentGroupDN)
    }
}

# Path order inside MembershipPaths: Direct first, then shortest nesting first,
# then alphabetical - deterministic, and the path to cut first reads first.
$pathSortKeys = @(
    @{ Expression = { if ($_ -eq 'Direct') { 0 } else { 1 } } }
    @{ Expression = { @($_ -split ' > ').Count } }
    @{ Expression = { $_ } }
)

# Domain SID and forest root domain SID, to build the SIDs of the default groups.
try {
    $domain = Get-ADDomain @adCommonParams
}
catch {
    throw "Failed to read the domain, needed to build the SIDs of the audited groups: $($_.Exception.Message)"
}
$domainSid  = Get-SidString $domain.DomainSID
$rootSid    = $null
$rootServer = $null     # set only when the forest root is another domain
try {
    $forest = Get-ADForest @adCommonParams
    if ([string]::Equals([string]$forest.RootDomain, [string]$domain.DNSRoot, [System.StringComparison]::OrdinalIgnoreCase)) {
        $rootSid = $domainSid
    }
    else {
        # NOT VALIDATED: child-domain path - never run, the lab is a single-domain
        # forest (limit stated in .NOTES, Group resolution).
        $rootServer = [string]$forest.RootDomain
        $rootSid    = Get-SidString (Get-ADDomain -Identity $rootServer -Server $rootServer -ErrorAction Stop).DomainSID
    }
}
catch {
    Write-Warning "Forest root domain SID unavailable ($($_.Exception.Message)): Enterprise Admins, Schema Admins and Enterprise Key Admins cannot be resolved and will be skipped."
}
Write-Verbose "Domain SID: $domainSid; forest root domain SID: $rootSid"

$results = foreach ($groupName in $Groups) {
    $spec = if ($WELL_KNOWN_GROUPS.ContainsKey($groupName)) { $WELL_KNOWN_GROUPS[$groupName] } else { $null }
    $lookupParams = $adCommonParams.Clone()
    $group = $null

    if ($null -eq $spec) {
        # Not one of the 13 defaults: a name, DN or SID given by the caller.
        try {
            $group = Get-ADGroup -Identity $groupName @lookupParams
        }
        catch {
            Write-Warning "Group '$groupName' not found or inaccessible (skipped): $($_.Exception.Message)"
            continue
        }
    }
    elseif ($spec.Scope -eq 'Name') {
        # DnsAdmins: no fixed SID. Measured on lab.local (English DC) by the
        # previous name lookup; a localised or renamed DnsAdmins is not found.
        try {
            $found = @(Get-ADGroup -LDAPFilter "(sAMAccountName=$groupName)" @lookupParams)
        }
        catch {
            Write-Warning "Group '$groupName' lookup by sAMAccountName failed (skipped): $($_.Exception.Message)"
            continue
        }
        if ($found.Count -eq 0) {
            Write-Warning "Group '$groupName' not found by sAMAccountName (skipped). It has no fixed SID: it only exists once the DNS Server role has been installed in the domain, and a renamed or localised copy is not found by this lookup."
            continue
        }
        $group = $found[0]
    }
    else {
        $sid = switch ($spec.Scope) {
            'Builtin'    { 'S-1-5-32-{0}' -f $spec.Rid }
            'Domain'     { '{0}-{1}' -f $domainSid, $spec.Rid }
            'ForestRoot' { if ($rootSid) { '{0}-{1}' -f $rootSid, $spec.Rid } else { $null } }
        }
        if (-not $sid) {
            Write-Warning "Group '$groupName' skipped: the forest root domain SID is unavailable (see the warning above)."
            continue
        }
        if ($spec.Scope -eq 'ForestRoot' -and $rootServer) { $lookupParams.Server = $rootServer }
        # Get-ADGroup -Identity <SID string>: measured on lab.local, 3-Dec-2026 -
        # the 13 groups resolved (builtin S-1-5-32-5xx, domain and forest-root
        # RIDs), the same 16 rows as the name lookup of 29-Nov-2026.
        try {
            $group = Get-ADGroup -Identity $sid @lookupParams
        }
        catch {
            Write-Warning ("Group '{0}' (SID {1}) not found or inaccessible (skipped): {2}" -f $groupName, $sid, $_.Exception.Message)
            continue
        }
    }

    $script:walkParams = $lookupParams
    # The name the directory gives the group - localised on a localised DC.
    $auditedName = if ($group.SamAccountName) { [string]$group.SamAccountName } else { [string]$group.Name }
    $auditedSid  = Get-SidString $group.SID

    $state = @{
        Leaves    = @{}
        Visits    = 0
        Truncated = $false
    }

    # Verified on lab.local, 28-Nov-2026: 16 rows, identical to the previous walk;
    # MembershipPaths / PathCount match lab/lab-scenarios.md (scenarios 9 and 11).
    Resolve-GroupMembership `
        -CurrentGroupDN $group.DistinguishedName `
        -PathNames      @() `
        -Ancestors      ([System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)) `
        -State          $state

    if ($state.Truncated) {
        Write-Warning ("Path enumeration for '{0}' stopped after {1} group visits (pathological nesting). PathCount is a lower bound for this group's rows." -f $auditedName, $MAX_GROUP_VISITS)
    }

    if ($state.Leaves.Count -eq 0) {
        Write-Verbose "Group '$auditedName' has no resolvable members (empty, or all sub-groups empty)."
        continue
    }

    # One row per (principal, audited group): the row count is unchanged by the
    # path enumeration, only the two path columns are added.
    foreach ($leaf in $state.Leaves.Values) {
        # Verified on lab.local, 28-Nov-2026 (PowerShell 5.1): Direct first, then
        # fewest segments - see jadams / Administrators.
        $paths  = @($leaf.Paths | Sort-Object -Property $pathSortKeys)
        $listed = @($paths | Select-Object -First $MAX_LISTED_PATHS)
        $text   = $listed -join '; '
        if ($paths.Count -gt $MAX_LISTED_PATHS) {
            $text += '; ... (+{0})' -f ($paths.Count - $MAX_LISTED_PATHS)
        }

        ConvertTo-PrivilegedRow `
            -AdObject        $leaf.Object `
            -TargetGroupName $auditedName `
            -TargetGroupSid  $auditedSid `
            -IsDirect        ($paths -contains 'Direct') `
            -MembershipPaths $text `
            -PathCount       $paths.Count
    }
}

# @() makes $results an array in every case (0, 1 or n rows): .Count is used below.
$results = @($results | Sort-Object GroupName, MembershipType, SamAccountName)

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
    Write-Host "Found $($results.Count) privileged member entr(y/ies) across $(@($Groups).Count) group(s). Report written to: $OutputPath"
}

$results
