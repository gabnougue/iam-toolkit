<#
.SYNOPSIS
    Detects Domain Admin-equivalent permissions granted through directory ACLs - on
    the domain root, AdminSDHolder and the protected groups - without any membership
    in a protected group.

.DESCRIPTION
    Covers the blind spot of membership-based auditing: an account that holds the
    replication rights on the domain root (DCSync), WriteDacl on AdminSDHolder, or
    write access to the member attribute of Domain Admins controls the domain without
    belonging to any protected group. Get-PrivilegedUsers.ps1 does not see it, and
    adminCount is never set on it.

    Read-only. Audited objects:
      - the domain root (the domain naming context head);
      - CN=AdminSDHolder,CN=System,<domain>;
      - the 13 groups audited by Get-PrivilegedUsers.ps1, resolved by SID (or by
        well-known RID), never by name - names are localised on non-English DCs.

    Rights looked for, on Allow ACEs only:
      - GenericAll, WriteDacl, WriteOwner, GenericWrite;
      - WriteProperty on the member attribute (groups, AdminSDHolder) or with no
        object GUID (= every attribute);
      - the validated write Self-Membership ("add/remove self as member", groups,
        AdminSDHolder), or Self with no object GUID (= every validated write);
      - the User-Force-Change-Password extended right (domain root, AdminSDHolder),
        or ExtendedRight with no object GUID (= every extended right);
      - on the domain root: DS-Replication-Get-Changes and
        DS-Replication-Get-Changes-All;
      - the owner of each audited object.

    Expected trustees are filtered by SID: Domain Admins (-512), Enterprise Admins
    (-519, forest root domain), Administrators (S-1-5-32-544), SYSTEM (S-1-5-18),
    Enterprise Domain Controllers (S-1-5-9), Domain Controllers (-516); for the
    replication rights only, also Read-only Domain Controllers (-521) and Enterprise
    Read-only Domain Controllers (-498, forest root domain). Default ACEs of a
    domain that remain after that filter are listed, with a justification, in
    $DEFAULT_ACE_ALLOWLIST at the top of the script. Nothing is set aside in
    silence: the end of the run prints how many ACEs the allowlist removed, with
    one line per entry used and its justification.

    Severity:
      - Critical: both replication rights held by the same trustee (DCSync);
      - Critical: any other dangerous right on the domain root, AdminSDHolder or a
        protected group, or an unexpected owner of one of these objects;
      - Medium: DS-Replication-Get-Changes alone (the whole directory can be read
        by replication, secrets excluded), or DS-Replication-Get-Changes-All alone
        (one right short of DCSync).

    ACEs on an SDProp-protected group that exist identically on AdminSDHolder are
    flagged Source = AdminSDHolder: they were copied there by SDProp, and removing
    them from the group alone is undone at the next SDProp run. The cause has to be
    fixed on AdminSDHolder.

    The CSV is always written, with the header line only when nothing is found, so
    that a missing file means "not run" for Get-CorrelatedRisks.ps1, never "nothing
    found".

.PARAMETER Server
    Specific DC to query. Default: the AD module's default domain controller.
    Forest-scope groups (Enterprise Admins, Schema Admins, Enterprise Key Admins)
    are always read from the forest root domain.

.PARAMETER OutputPath
    Path of the output CSV. Default: DangerousAdPermissions_<timestamp>.csv in the
    current directory.

.EXAMPLE
    .\Get-DangerousAdPermissions.ps1 -OutputPath .\outputs\dangerous-acl.csv

.EXAMPLE
    .\Get-DangerousAdPermissions.ps1 -Server dc01.contoso.com |
        Where-Object Severity -eq 'Critical' | Format-Table TargetName, TrusteeName, Right, RightDetail, Source

.NOTES
    Author: Gabin Nougue
    Part of iam-toolkit - https://github.com/gabnougue/iam-toolkit

    Why these rights are Domain Admin-equivalent:
      - DCSync: DS-Replication-Get-Changes plus DS-Replication-Get-Changes-All on
        the domain root let a trustee ask a DC to replicate any secret, krbtgt
        included, from any machine on the network. No code runs on the DC, no
        membership changes, and the request looks like normal DC-to-DC traffic.
      - DS-Replication-Get-Changes alone replicates every non-secret attribute: the
        whole directory can be exported. Graded Medium: exposure without secrets.
      - WriteDacl / WriteOwner / GenericAll on the domain root: the trustee can
        grant itself the replication rights, so it is one step from DCSync.
      - AdminSDHolder: SDProp copies its DACL to every protected group and account
        every 60 minutes of PDC uptime. A right granted there is granted on Domain
        Admins and on each of its members, and comes back after every removal made
        on the protected objects themselves.
      - WriteProperty on member of a protected group: the trustee adds any account,
        its own included, to the group.
      - Self-Membership on a protected group: the trustee can add only itself -
        which is all it takes. Graded Critical, like WriteProperty on member.
      - User-Force-Change-Password: resets a password without knowing it. On
        AdminSDHolder it reaches every protected account; on the domain root it is
        inherited by the user objects below it.
      - Owner: an owner can always rewrite the DACL (implicit WRITE_DAC), unless an
        OWNER RIGHTS (S-1-3-4) ACE restricts it - not evaluated in v1.

    Inherit-only ACEs:
      On the domain root, an inherit-only ACE does not apply to the root itself but
      to the objects below it (all of them, or one class - see RightDetail). It is
      reported, with the same severity: GenericAll inherited by every computer
      object reaches the domain controllers' computer accounts, which SDProp does
      not protect. On AdminSDHolder and on the groups, inherit-only ACEs have no
      effect on the audited object and are skipped. Replication rights are only
      evaluated on ACEs that apply to the root itself.

    Deny ACEs are ignored, deliberately. A Deny may cancel an Allow for a given
    trustee, but evaluating that needs effective-access computation (order, group
    expansion, inheritance) that this script does not do. Reporting the Allow is the
    conservative choice: the auditor checks whether a Deny neutralises it.

    Limits:
      - Rights obtained by combining two groups (one replication right through
        group A, the other through group B) are not detected as DCSync in v1: the
        pairing is per trustee SID, without group expansion. Each half is reported
        Medium, and the Reason says so.
      - No analysis of individual accounts, OUs, GPOs, AD CS objects, or of
        permission chains (A can write B, which can write C). That is the ground of
        BloodHound-class tooling.
      - WriteProperty on attributes other than member is not reported (for
        example msDS-KeyCredentialLink, msDS-AllowedToActOnBehalfOfOtherIdentity),
        nor validated writes other than Self-Membership (for example on
        servicePrincipalName or dNSHostName).
      - Deny ACEs and OWNER RIGHTS ACEs are not evaluated (see above).
      - SDProp-protected groups are the default set. If dsHeuristics excludes
        Account, Server, Print or Backup Operators from SDProp (dwAdminSDExMask),
        their ACEs are still flagged Source = AdminSDHolder when they match.

    Allowlist reporting:
      An ACE removed by $DEFAULT_ACE_ALLOWLIST does not appear in the CSV, but it is
      never removed in silence. The console output ends with the number of ACEs the
      allowlist set aside, then one line per entry actually used: count, trustee
      SID, right, target, justification. An entry that matches nothing is not
      listed - on the baseline run, that is the sign it can be removed. Trustees
      filtered as expected by SID (Domain Admins, SYSTEM...) are not part of this
      count: they are the definition of a legitimate trustee, not an exception.

    Collections:
      Every function that returns a collection returns it with return ,@(...) -
      or return ,$list.ToArray() for a generic List (@() on a List[object] of
      hashtables throws "Argument types do not match" under pwsh 7): the caller
      always gets an array, with 0, 1 or n elements, and assigns it directly
      ($x = Get-Thing). Never @(Get-Thing): the array would be nested in a
      one-element array. Never piped straight into a cmdlet either: it would travel
      as one object. Under Windows PowerShell 5.1 with StrictMode, .Count fails on
      $null and on a scalar - the unrolled return of an empty or one-element
      collection. First lab run, 29-Nov-2026: the baseline (0 rows) failed in
      Export-FindingCsv for that reason; pwsh 7 tolerates it, so the tests on macOS
      could not see it.

    Validation status - validated on lab.local (Windows Server 2022, Windows
    PowerShell 5.1), 29-Nov-2026:
      a) Baseline, before the extended seed: 0 rows on 15 audited objects (domain
         root, AdminSDHolder, the 13 groups); 3 ACEs set aside by the allowlist, 3
         entries used (Account Operators GenericAll on DnsAdmins, Cert Publishers,
         Group Policy Creator Owners). An earlier attempt failed writing the empty
         CSV (see Collections above); fixed before the measured run.
      b) Extended seed, SDProp forced (lab-setup.md, Step 10), detector: 14 rows,
         13 Critical and 1 Medium, same allowlist report -
           svc-sync     domain root    2 rows, Critical (DCSync), Direct
           svc-dirsync  domain root    1 row,  Medium (Get-Changes alone), Direct
           hd-legacy    AdminSDHolder  1 row,  Critical WriteDacl, Direct
           hd-legacy    the 10 SDProp-protected audited groups: 10 rows,
                        Critical WriteDacl, Source AdminSDHolder, IsInherited False
         No row on DnsAdmins, Cert Publishers or Group Policy Creator Owners, which
         SDProp does not protect.
      c) Seed: first run AclUpdated = 4, second run AclUpdated = 0 and
         AclUnchanged = 4.
      Exercised on the lab as reported rows: ExtendedRight (the two replication
      rights) and WriteDacl only. Owner, GenericAll, GenericWrite, WriteOwner,
      WriteProperty on member, Self-Membership and Self with no GUID, reset
      password and inherit-only ACEs on the root are covered by the Pester unit
      tests only. GenericAll decoding ran on the lab only through the 3 allowlisted
      defaults, never as a reported row. Also not exercised: the child-domain path
      (single-domain lab) and a localised DnsAdmins name.

    Requires the ActiveDirectory PowerShell module (RSAT-AD-PowerShell) and read
    access to the directory, the configuration and the schema partitions. Reading
    nTSecurityDescriptor returns the owner and the DACL without extra privilege.
#>

[CmdletBinding()]
param(
    [string]$Server,

    [string]$OutputPath = (Join-Path (Get-Location) ("DangerousAdPermissions_{0}.csv" -f (Get-Date -Format 'yyyyMMdd_HHmmss')))
)

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

# Access mask bits, ADS_RIGHTS_ENUM (MS-ADTS 5.1.3.2). Integers, not
# [System.DirectoryServices.ActiveDirectoryRights], so that the evaluation logic
# runs (and is tested) where System.DirectoryServices does not exist.
$ADS_RIGHT_DS_SELF           = 0x00000008
$ADS_RIGHT_DS_WRITE_PROP     = 0x00000020
$ADS_RIGHT_DS_CONTROL_ACCESS = 0x00000100
$ADS_RIGHT_WRITE_DAC         = 0x00040000
$ADS_RIGHT_WRITE_OWNER       = 0x00080000
$ADS_RIGHT_GENERIC_ALL_AD    = 0x000F01FF   # every AD-specific and standard right
$ADS_RIGHT_GENERIC_WRITE_AD  = 0x00020028   # READ_CONTROL | WRITE_PROP | SELF
$ADS_RIGHT_GENERIC_ALL       = 0x10000000   # raw GENERIC_ALL, normally mapped away by AD
$ADS_RIGHT_GENERIC_WRITE     = 0x40000000   # raw GENERIC_WRITE, normally mapped away by AD

# PropagationFlags.InheritOnly
$PROPAGATION_INHERIT_ONLY = 0x2

$EMPTY_GUID = '00000000-0000-0000-0000-000000000000'

# Well-known GUIDs, fixed by the Active Directory schema and identical in every
# forest. They are re-read from the directory at run time (rightsGuid in
# CN=Extended-Rights, schemaIDGUID in the schema) and a mismatch is reported;
# the constants are the fallback when the lookup fails.
$WELL_KNOWN_GUIDS = @{
    # Extended right DS-Replication-Get-Changes (MS-ADTS 5.1.3.2.1, controlAccessRight).
    GetChanges    = @{ Guid = '1131f6aa-9c07-11d1-f79f-00c04fc2dcd2'; Name = 'DS-Replication-Get-Changes';     Kind = 'right' }
    # Extended right DS-Replication-Get-Changes-All (replicates secret attributes).
    GetChangesAll = @{ Guid = '1131f6ad-9c07-11d1-f79f-00c04fc2dcd2'; Name = 'DS-Replication-Get-Changes-All'; Kind = 'right' }
    # Extended right User-Force-Change-Password ("Reset password"). Not to be confused
    # with User-Change-Password (ab721a53-...), which requires the old password.
    ResetPassword = @{ Guid = '00299570-246d-11d0-a768-00aa006e0529'; Name = 'User-Force-Change-Password';     Kind = 'right' }
    # schemaIDGUID of the attribute 'member' (MS-ADA2).
    Member        = @{ Guid = 'bf9679c0-0de6-11d0-a285-00aa003049e2'; Name = 'member';                         Kind = 'attribute' }
}

# The 13 groups audited by Get-PrivilegedUsers.ps1, same list. Identified by SID:
# 'Rid' is relative to the domain (Scope Domain) or to the forest root domain
# (Scope Forest); 'Sid' is a fixed Builtin SID. DnsAdmins has no well-known RID
# (created by the DNS Server role) and is the only one looked up by name.
# SdProp: protected by SDProp by default (its DACL is a copy of AdminSDHolder's).
$AUDITED_GROUPS = @(
    @{ Name = 'Enterprise Admins';           Scope = 'Forest';  Rid = 519; SdProp = $true }
    @{ Name = 'Schema Admins';               Scope = 'Forest';  Rid = 518; SdProp = $true }
    @{ Name = 'Enterprise Key Admins';       Scope = 'Forest';  Rid = 527; SdProp = $true }
    @{ Name = 'Domain Admins';               Scope = 'Domain';  Rid = 512; SdProp = $true }
    @{ Name = 'Key Admins';                  Scope = 'Domain';  Rid = 526; SdProp = $true }
    @{ Name = 'Cert Publishers';             Scope = 'Domain';  Rid = 517; SdProp = $false }
    @{ Name = 'Group Policy Creator Owners'; Scope = 'Domain';  Rid = 520; SdProp = $false }
    @{ Name = 'DnsAdmins';                   Scope = 'Domain';  SamAccountName = 'DnsAdmins'; SdProp = $false }
    @{ Name = 'Administrators';              Scope = 'Builtin'; Sid = 'S-1-5-32-544'; SdProp = $true }
    @{ Name = 'Account Operators';           Scope = 'Builtin'; Sid = 'S-1-5-32-548'; SdProp = $true }
    @{ Name = 'Server Operators';            Scope = 'Builtin'; Sid = 'S-1-5-32-549'; SdProp = $true }
    @{ Name = 'Print Operators';             Scope = 'Builtin'; Sid = 'S-1-5-32-550'; SdProp = $true }
    @{ Name = 'Backup Operators';            Scope = 'Builtin'; Sid = 'S-1-5-32-551'; SdProp = $true }
)

# Expected trustees, by SID. {DomainSID} and {RootDomainSID} are expanded at run time.
$EXPECTED_TRUSTEES = @(
    '{DomainSID}-512'       # Domain Admins
    '{RootDomainSID}-519'   # Enterprise Admins
    'S-1-5-32-544'          # Builtin Administrators
    'S-1-5-18'              # SYSTEM
    'S-1-5-9'               # Enterprise Domain Controllers
    '{DomainSID}-516'       # Domain Controllers
)
# Also expected, for the replication rights only.
$EXPECTED_REPLICATION_TRUSTEES = @(
    '{DomainSID}-521'       # Read-only Domain Controllers
    '{RootDomainSID}-498'   # Enterprise Read-only Domain Controllers
)

# Default ACEs of a domain that the rules would flag although they are expected.
# One entry = trustee SID + target + right (+ RightDetail, '*' = any) + why.
# Measured on lab.local (Windows Server 2022), 29-Nov-2026: baseline 0 rows on 15
# audited objects, each of the 3 entries below set aside exactly 1 ACE. Defaults
# can differ on another OS version or on a domain upgraded from an older
# functional level: re-run the baseline there. Every remaining row is either added
# here with its justification or reported as a real problem; an entry that
# matches nothing on a baseline is removed.
$DEFAULT_ACE_ALLOWLIST = @(
    @{ Trustee = 'S-1-5-32-548'; Target = 'DnsAdmins'; Right = 'GenericAll'; Detail = '*'
       Justification = 'Schema defaultSecurityDescriptor of the group class grants Account Operators full control of every group SDProp does not protect. Account Operators membership is itself audited (Get-PrivilegedUsers; Operator tier in Get-CorrelatedRisks).' }
    @{ Trustee = 'S-1-5-32-548'; Target = 'Cert Publishers'; Right = 'GenericAll'; Detail = '*'
       Justification = 'Same default as DnsAdmins: Cert Publishers is not SDProp-protected.' }
    @{ Trustee = 'S-1-5-32-548'; Target = 'Group Policy Creator Owners'; Right = 'GenericAll'; Detail = '*'
       Justification = 'Same default as DnsAdmins: Group Policy Creator Owners is not SDProp-protected.' }
)

$OUTPUT_COLUMNS = @('Severity', 'TargetName', 'TargetDN', 'TrusteeName', 'TrusteeSID', 'TrusteeType',
                    'Right', 'RightDetail', 'IsInherited', 'Source', 'Reason')

$SEVERITY_RANK = @{ 'Critical' = 0; 'Medium' = 1 }

# ---------------------------------------------------------------------------
# Pure logic - no AD dependency. An ACE is a plain object:
#   Sid, AccessType ('Allow'/'Deny'), Rights (int), ObjectType (guid string),
#   InheritedObjectType (guid string), IsInherited (bool), InheritanceFlags (int),
#   PropagationFlags (int)
# ---------------------------------------------------------------------------

function ConvertTo-GuidKey {
    param($Value)
    if ($null -eq $Value) { return $EMPTY_GUID }
    $s = ([string]$Value).Trim().Trim('{', '}').ToLowerInvariant()
    if ($s -eq '') { return $EMPTY_GUID }
    return $s
}

function Expand-SidTemplate {
    param([string[]]$Template, [string]$DomainSid, [string]$RootDomainSid)
    $out = New-Object System.Collections.Generic.List[string]
    foreach ($t in $Template) {
        $out.Add($t.Replace('{DomainSID}', $DomainSid).Replace('{RootDomainSID}', $RootDomainSid))
    }
    return ,$out.ToArray()
}

function Get-GuidName {
    param([string]$Guid, [hashtable]$GuidNames)
    $k = ConvertTo-GuidKey $Guid
    if ($GuidNames -and $GuidNames.ContainsKey($k)) { return $GuidNames[$k] }
    return $k
}

function Get-AceKey {
    # Identity of an ACE for the AdminSDHolder comparison: everything SDProp copies.
    param($Ace)
    '{0}|{1}|{2}|{3}|{4}|{5}|{6}' -f $Ace.Sid, $Ace.AccessType, [int64]$Ace.Rights,
        (ConvertTo-GuidKey $Ace.ObjectType), (ConvertTo-GuidKey $Ace.InheritedObjectType),
        [int]$Ace.InheritanceFlags, [int]$Ace.PropagationFlags
}

function Test-InheritOnly {
    param($Ace)
    return (([int]$Ace.PropagationFlags -band $PROPAGATION_INHERIT_ONLY) -ne 0)
}

function Get-DangerousRight {
    <#
        Returns the dangerous rights an Allow ACE grants on a target of kind
        DomainRoot / AdminSDHolder / Group, as objects @{ Right; Detail;
        Replication }. Replication is 'GetChanges' / 'GetChangesAll' for the two
        replication rights, $null otherwise. Deny ACEs return an empty array.
        Always an array (see Collections in .NOTES).
    #>
    param($Ace, [string]$TargetKind, [hashtable]$Guids, [hashtable]$GuidNames)

    if ($Ace.AccessType -ne 'Allow') { return ,@() }

    $mask = [int64]$Ace.Rights
    $ot   = ConvertTo-GuidKey $Ace.ObjectType
    $out  = New-Object System.Collections.Generic.List[object]

    $isGenericAll = (($mask -band $ADS_RIGHT_GENERIC_ALL) -ne 0) -or
                    (($mask -band $ADS_RIGHT_GENERIC_ALL_AD) -eq $ADS_RIGHT_GENERIC_ALL_AD)
    if ($isGenericAll) {
        $out.Add(@{ Right = 'GenericAll'; Detail = 'Full control'; Replication = $null })
        return ,$out.ToArray()
    }

    if ($mask -band $ADS_RIGHT_WRITE_DAC)   { $out.Add(@{ Right = 'WriteDacl';  Detail = 'Modify permissions'; Replication = $null }) }
    if ($mask -band $ADS_RIGHT_WRITE_OWNER) { $out.Add(@{ Right = 'WriteOwner'; Detail = 'Take ownership';     Replication = $null }) }

    if ($ot -eq $EMPTY_GUID) {
        $isGenericWrite = (($mask -band $ADS_RIGHT_GENERIC_WRITE) -ne 0) -or
                          (($mask -band $ADS_RIGHT_GENERIC_WRITE_AD) -eq $ADS_RIGHT_GENERIC_WRITE_AD)
        if ($isGenericWrite) {
            $out.Add(@{ Right = 'GenericWrite'; Detail = 'All properties'; Replication = $null })
        }
        else {
            if ($mask -band $ADS_RIGHT_DS_WRITE_PROP) {
                $out.Add(@{ Right = 'WriteProperty'; Detail = 'All properties'; Replication = $null })
            }
            # Self with no GUID = every validated write, Self-Membership included.
            if (($mask -band $ADS_RIGHT_DS_SELF) -and $TargetKind -ne 'DomainRoot') {
                $out.Add(@{ Right = 'Self'; Detail = 'All validated writes (Self-Membership included)'; Replication = $null })
            }
        }
        if ($mask -band $ADS_RIGHT_DS_CONTROL_ACCESS) {
            $out.Add(@{ Right = 'ExtendedRight'; Detail = 'All extended rights'; Replication = $null })
        }
    }
    else {
        if (($mask -band $ADS_RIGHT_DS_WRITE_PROP) -and $ot -eq $Guids.Member -and $TargetKind -ne 'DomainRoot') {
            $out.Add(@{ Right = 'WriteProperty'; Detail = (Get-GuidName $ot $GuidNames); Replication = $null })
        }
        # Validated write Self-Membership: its rightsGuid is the schemaIDGUID of
        # member, so the same constant identifies it. The trustee can add itself
        # (only itself) to the group - enough to become Domain Admin.
        if (($mask -band $ADS_RIGHT_DS_SELF) -and $ot -eq $Guids.Member -and $TargetKind -ne 'DomainRoot') {
            $out.Add(@{ Right = 'Self'; Detail = 'Self-Membership'; Replication = $null })
        }
        if ($mask -band $ADS_RIGHT_DS_CONTROL_ACCESS) {
            if ($ot -eq $Guids.ResetPassword -and $TargetKind -ne 'Group') {
                $out.Add(@{ Right = 'ExtendedRight'; Detail = (Get-GuidName $ot $GuidNames); Replication = $null })
            }
            elseif ($ot -eq $Guids.GetChanges -and $TargetKind -eq 'DomainRoot') {
                $out.Add(@{ Right = 'ExtendedRight'; Detail = (Get-GuidName $ot $GuidNames); Replication = 'GetChanges' })
            }
            elseif ($ot -eq $Guids.GetChangesAll -and $TargetKind -eq 'DomainRoot') {
                $out.Add(@{ Right = 'ExtendedRight'; Detail = (Get-GuidName $ot $GuidNames); Replication = 'GetChangesAll' })
            }
        }
    }
    return ,$out.ToArray()
}

function Get-ReplicationCoverage {
    <#
        Which replication rights an ACE on the domain root grants: GenericAll and
        "all extended rights" cover both. Inherit-only ACEs cover none (they do not
        apply to the root). Returns @{ GetChanges = bool; GetChangesAll = bool }.
    #>
    param($Ace, [hashtable]$Guids)
    $r = @{ GetChanges = $false; GetChangesAll = $false }
    if ($Ace.AccessType -ne 'Allow' -or (Test-InheritOnly $Ace)) { return $r }
    $mask = [int64]$Ace.Rights
    $ot   = ConvertTo-GuidKey $Ace.ObjectType
    $all  = (($mask -band $ADS_RIGHT_GENERIC_ALL) -ne 0) -or
            (($mask -band $ADS_RIGHT_GENERIC_ALL_AD) -eq $ADS_RIGHT_GENERIC_ALL_AD) -or
            (($mask -band $ADS_RIGHT_DS_CONTROL_ACCESS) -and $ot -eq $EMPTY_GUID)
    $cr   = ($mask -band $ADS_RIGHT_DS_CONTROL_ACCESS) -ne 0
    $r.GetChanges    = $all -or ($cr -and $ot -eq $Guids.GetChanges)
    $r.GetChangesAll = $all -or ($cr -and $ot -eq $Guids.GetChangesAll)
    return $r
}

function Get-AllowlistKey {
    param($Entry)
    '{0}|{1}|{2}|{3}' -f $Entry.Trustee, $Entry.Target, $Entry.Right, $Entry.Detail
}

function Test-Allowlisted {
    <#
        True when an allowlist entry matches. Never silent: when -Hits is given,
        the use of the entry is counted there (key -> @{ Entry; Count }), so the
        run can report every ACE it set aside and why.
    #>
    param([string]$Sid, [string]$TargetName, [string]$Right, [string]$Detail, [object[]]$Allowlist, [hashtable]$Hits)
    foreach ($e in $Allowlist) {
        if ($e.Trustee -ne $Sid) { continue }
        if ($e.Target -ne '*' -and $e.Target -ne $TargetName) { continue }
        if ($e.Right -ne $Right) { continue }
        if ($e.Detail -ne '*' -and $e.Detail -ne $Detail) { continue }
        if ($null -ne $Hits) {
            $k = Get-AllowlistKey $e
            if (-not $Hits.ContainsKey($k)) { $Hits[$k] = @{ Entry = $e; Count = 0 } }
            $Hits[$k].Count++
        }
        return $true
    }
    return $false
}

function Format-AllowlistReport {
    # One line per allowlist entry actually used, with its justification.
    param([hashtable]$Hits)
    if ($null -eq $Hits) { $Hits = @{} }
    $lines = New-Object System.Collections.Generic.List[string]
    $total = 0
    foreach ($h in $Hits.Values) { $total += $h.Count }
    $lines.Add(('{0} ACE(s) set aside by the allowlist ({1} entr(y/ies) used):' -f $total, $Hits.Count))
    foreach ($k in ($Hits.Keys | Sort-Object)) {
        $h = $Hits[$k]
        $lines.Add(('  - {0} x {1} {2} on {3}: {4}' -f $h.Count, $h.Entry.Trustee, $h.Entry.Right, $h.Entry.Target, $h.Entry.Justification))
    }
    return ,$lines.ToArray()
}

function Get-FindingReason {
    param([string]$TargetKind, [string]$TargetName, [string]$Right, [string]$Detail)
    $t = $TargetName
    switch ($Right) {
        'GenericAll' {
            if ($TargetKind -eq 'DomainRoot') { return 'Full control of the domain root, the replication rights (DCSync) included.' }
            return "Full control of $t."
        }
        'WriteDacl' {
            if ($TargetKind -eq 'DomainRoot') { return 'Can rewrite the DACL of the domain root and grant itself the replication rights (DCSync).' }
            return "Can rewrite the DACL of $t and grant itself any right on it."
        }
        'WriteOwner' {
            if ($TargetKind -eq 'DomainRoot') { return 'Can take ownership of the domain root, then grant itself the replication rights (DCSync).' }
            return "Can take ownership of $t, then rewrite its DACL."
        }
        { $_ -eq 'GenericWrite' -or $_ -eq 'WriteProperty' } {
            if ($Detail -eq 'All properties') {
                if ($TargetKind -eq 'Group') { return "Can write every attribute of $t, member included: can add any account to the group." }
                return "Can write every attribute of $t."
            }
            return "Can add any account to $t."
        }
        'Self' {
            return "Can add itself to $t (validated write Self-Membership), then use the group's rights."
        }
        'ExtendedRight' {
            if ($Detail -eq 'All extended rights') {
                if ($TargetKind -eq 'DomainRoot')    { return 'All extended rights on the domain root include both replication rights (DCSync).' }
                if ($TargetKind -eq 'AdminSDHolder') { return 'All extended rights on AdminSDHolder include password reset on every protected account.' }
                return "All extended rights on $t."
            }
            return "Can reset passwords without knowing them on the objects this ACE reaches ($t)."
        }
        'Owner' {
            return "Owner of ${t}: an owner can always rewrite the DACL (implicit WRITE_DAC)."
        }
    }
    return ''
}

function Invoke-AclEvaluation {
    <#
        Evaluates the audited targets and returns the finding rows (unsorted).
        Targets: objects @{ Name; DN; Kind ('DomainRoot'/'AdminSDHolder'/'Group');
          SdProp (bool); OwnerSid; Aces }.
        Context: @{ ExpectedSids; ReplicationSids (HashSet[string]);
          Allowlist; AllowlistHits (hashtable, filled with every allowlist entry
          used and its count - optional); Guids (lower-case guid strings: Member,
          ResetPassword, GetChanges, GetChangesAll); GuidNames (guid -> name);
          ResolveTrustee (scriptblock: sid -> @{ Name; Type }) }
        Always returns an array, even with 0 or 1 row (see Collections in .NOTES):
        assign it directly, never through @().
    #>
    param([object[]]$Targets, [hashtable]$Context)

    $rows = New-Object System.Collections.Generic.List[object]
    # Optional key: read with ContainsKey, a missing key fails under StrictMode.
    $hits = $null
    if ($Context.ContainsKey('AllowlistHits')) { $hits = $Context['AllowlistHits'] }

    $adminSdHolder = @($Targets | Where-Object { $_.Kind -eq 'AdminSDHolder' }) | Select-Object -First 1
    $holderKeys = New-Object System.Collections.Generic.HashSet[string]
    if ($adminSdHolder) {
        foreach ($a in $adminSdHolder.Aces) { [void]$holderKeys.Add((Get-AceKey $a)) }
    }

    # Pending replication findings on the root, graded once every ACE is read.
    $replication = New-Object System.Collections.Generic.List[object]
    $coverage = @{}

    foreach ($target in $Targets) {
        foreach ($ace in $target.Aces) {
            if ($ace.AccessType -ne 'Allow') { continue }
            $inheritOnly = Test-InheritOnly $ace
            if ($inheritOnly -and $target.Kind -ne 'DomainRoot') { continue }

            $found = Get-DangerousRight -Ace $ace -TargetKind $target.Kind -Guids $Context.Guids -GuidNames $Context.GuidNames
            foreach ($f in $found) {
                if ($inheritOnly -and $f.Replication) { continue }

                $expected = $Context.ExpectedSids.Contains($ace.Sid) -or
                            ($f.Replication -and $Context.ReplicationSids.Contains($ace.Sid))
                if ($expected) { continue }
                if (Test-Allowlisted -Sid $ace.Sid -TargetName $target.Name -Right $f.Right -Detail $f.Detail -Allowlist $Context.Allowlist -Hits $hits) { continue }

                $detail = $f.Detail
                $reason = Get-FindingReason -TargetKind $target.Kind -TargetName $target.Name -Right $f.Right -Detail $f.Detail
                $ioType = ConvertTo-GuidKey $ace.InheritedObjectType
                if ($inheritOnly) {
                    # Not exercised on the lab (29-Nov-2026): no inherit-only ACE
                    # reached the report. The wording is covered by the unit tests only.
                    $scope = if ($ioType -ne $EMPTY_GUID) { 'descendant {0} objects only' -f (Get-GuidName $ioType $Context.GuidNames) } else { 'descendant objects only' }
                    $detail = '{0} ({1})' -f $detail, $scope
                    $reason = '{0} Inherit-only ACE: applies to {1}, not to the root itself.' -f $reason, $scope
                }
                elseif ($ioType -ne $EMPTY_GUID) {
                    $detail = '{0} (inherited by {1} objects)' -f $detail, (Get-GuidName $ioType $Context.GuidNames)
                }

                $source = 'Direct'
                if ($target.Kind -eq 'Group' -and $target.SdProp -and $holderKeys.Contains((Get-AceKey $ace))) {
                    $source = 'AdminSDHolder'
                    $reason += ' Copied by SDProp from AdminSDHolder: remove it there - removing it from the group alone is undone at the next SDProp run.'
                }
                elseif ($target.Kind -eq 'AdminSDHolder') {
                    $reason += ' SDProp copies it to every protected group and account within 60 minutes.'
                }

                $trustee = & $Context.ResolveTrustee $ace.Sid
                $row = [PSCustomObject]@{
                    Severity    = 'Critical'
                    TargetName  = $target.Name
                    TargetDN    = $target.DN
                    TrusteeName = $trustee.Name
                    TrusteeSID  = $ace.Sid
                    TrusteeType = $trustee.Type
                    Right       = $f.Right
                    RightDetail = $detail
                    IsInherited = [string][bool]$ace.IsInherited
                    Source      = $source
                    Reason      = $reason
                }
                if ($f.Replication) { $replication.Add(@{ Row = $row; Kind = $f.Replication }) } else { $rows.Add($row) }
            }

            if ($target.Kind -eq 'DomainRoot' -and -not $Context.ExpectedSids.Contains($ace.Sid) -and -not $Context.ReplicationSids.Contains($ace.Sid)) {
                $c = Get-ReplicationCoverage -Ace $ace -Guids $Context.Guids
                if (-not $coverage.ContainsKey($ace.Sid)) { $coverage[$ace.Sid] = @{ GetChanges = $false; GetChangesAll = $false } }
                if ($c.GetChanges)    { $coverage[$ace.Sid].GetChanges    = $true }
                if ($c.GetChangesAll) { $coverage[$ace.Sid].GetChangesAll = $true }
            }
        }

        # Owner
        if ($target.OwnerSid -and -not $Context.ExpectedSids.Contains($target.OwnerSid) -and
            -not (Test-Allowlisted -Sid $target.OwnerSid -TargetName $target.Name -Right 'Owner' -Detail 'Object owner' -Allowlist $Context.Allowlist -Hits $hits)) {
            $trustee = & $Context.ResolveTrustee $target.OwnerSid
            $rows.Add([PSCustomObject]@{
                Severity    = 'Critical'
                TargetName  = $target.Name
                TargetDN    = $target.DN
                TrusteeName = $trustee.Name
                TrusteeSID  = $target.OwnerSid
                TrusteeType = $trustee.Type
                Right       = 'Owner'
                RightDetail = 'Object owner'
                IsInherited = ''
                Source      = 'Owner'
                Reason      = (Get-FindingReason -TargetKind $target.Kind -TargetName $target.Name -Right 'Owner' -Detail '')
            })
        }
    }

    # Replication: DCSync when the SAME trustee holds both rights (directly, or
    # through GenericAll / all extended rights). No group expansion in v1.
    foreach ($p in $replication) {
        $cov = $coverage[$p.Row.TrusteeSID]
        if ($cov -and $cov.GetChanges -and $cov.GetChangesAll) {
            $p.Row.Severity = 'Critical'
            $p.Row.Reason = 'DCSync: this trustee holds both DS-Replication-Get-Changes and DS-Replication-Get-Changes-All on the domain root - it can replicate every password hash, krbtgt included.'
        }
        elseif ($p.Kind -eq 'GetChanges') {
            $p.Row.Severity = 'Medium'
            $p.Row.Reason = 'DS-Replication-Get-Changes alone: the whole directory can be exported by replication, secrets excluded. One right short of DCSync - check whether another group grants DS-Replication-Get-Changes-All (not correlated in v1).'
        }
        else {
            $p.Row.Severity = 'Medium'
            $p.Row.Reason = 'DS-Replication-Get-Changes-All without DS-Replication-Get-Changes on the same trustee: not usable alone, one right short of DCSync - check whether another group grants DS-Replication-Get-Changes (not correlated in v1).'
        }
        $rows.Add($p.Row)
    }

    return ,$rows.ToArray()
}

function Sort-Finding {
    # Always returns an array, even with 0 or 1 row. $null rows are dropped.
    param([object[]]$Rows, [string[]]$TargetOrder)
    $order = @{}
    $i = 0
    foreach ($t in $TargetOrder) { if (-not $order.ContainsKey($t)) { $order[$t] = $i }; $i++ }
    # foreach, not @($Rows): on 5.1, @() of a typed [object[]] parameter bound to
    # $null yields $null, and .Count on it fails under StrictMode.
    $list = New-Object System.Collections.Generic.List[object]
    foreach ($r in $Rows) { if ($null -ne $r) { $list.Add($r) } }
    if ($list.Count -eq 0) { return ,@() }
    return ,@($list | Sort-Object `
        @{ Expression = { $SEVERITY_RANK[$_.Severity] } }, `
        @{ Expression = { if ($order.ContainsKey($_.TargetName)) { $order[$_.TargetName] } else { 999 } } }, `
        @{ Expression = { $_.TrusteeName } }, `
        @{ Expression = { $_.Right } }, `
        @{ Expression = { $_.RightDetail } })
}

function Export-FindingCsv {
    # Always writes a file: the header line only when there is no row. Accepts
    # $null, an empty array, one row or many; $null rows are dropped.
    param([object[]]$Rows, [string]$Path)
    $list = New-Object System.Collections.Generic.List[object]
    foreach ($r in $Rows) { if ($null -ne $r) { $list.Add($r) } }
    if ($list.Count -eq 0) {
        $header = ($OUTPUT_COLUMNS | ForEach-Object { '"{0}"' -f $_ }) -join ','
        Set-Content -LiteralPath $Path -Value $header -Encoding UTF8
        return
    }
    $exportParams = @{ LiteralPath = $Path; Encoding = 'UTF8' }
    if ($PSVersionTable.PSVersion.Major -lt 6) { $exportParams.NoTypeInformation = $true }
    $list | Select-Object $OUTPUT_COLUMNS | Export-Csv @exportParams
}

# ---------------------------------------------------------------------------
# Directory access - everything below needs the ActiveDirectory module.
# Skipped when the script is dot-sourced (tests load the functions above only).
# ---------------------------------------------------------------------------

function ConvertFrom-AdSecurityDescriptor {
    # ActiveDirectorySecurity -> @{ OwnerSid; Aces } with plain ACE objects.
    param($SecurityDescriptor)
    $sidType = [System.Security.Principal.SecurityIdentifier]
    $aces = New-Object System.Collections.Generic.List[object]
    foreach ($r in $SecurityDescriptor.GetAccessRules($true, $true, $sidType)) {
        $aces.Add([PSCustomObject]@{
            Sid                 = $r.IdentityReference.Value
            AccessType          = [string]$r.AccessControlType
            Rights              = [int64][int]$r.ActiveDirectoryRights
            ObjectType          = [string]$r.ObjectType
            InheritedObjectType = [string]$r.InheritedObjectType
            IsInherited         = [bool]$r.IsInherited
            InheritanceFlags    = [int]$r.InheritanceFlags
            PropagationFlags    = [int]$r.PropagationFlags
        })
    }
    $owner = $null
    try { $owner = $SecurityDescriptor.GetOwner($sidType).Value } catch { Write-Warning "Owner unreadable: $($_.Exception.Message)" }
    return @{ OwnerSid = $owner; Aces = $aces.ToArray() }
}

function Invoke-Main {
    Set-StrictMode -Version 2.0
    $ErrorActionPreference = 'Stop'

    if (-not (Get-Module -ListAvailable -Name ActiveDirectory)) {
        throw 'The ActiveDirectory module is not installed. Install RSAT (RSAT-AD-PowerShell) and re-run.'
    }
    Import-Module ActiveDirectory -ErrorAction Stop

    $adParams = @{}
    if ($Server) { $adParams.Server = $Server }

    try {
        $domain = Get-ADDomain @adParams
        $forest = Get-ADForest @adParams
        $rootDse = Get-ADRootDSE @adParams
    }
    catch {
        throw "Cannot reach the domain: $($_.Exception.Message)"
    }

    $domainSid = $domain.DomainSID.Value
    $rootParams = $adParams
    $rootDomainSid = $domainSid
    if ($forest.RootDomain -ne $domain.DNSRoot) {
        # Not exercised on the lab: lab.local is a single-domain forest.
        $rootParams = @{ Server = $forest.RootDomain }
        try { $rootDomainSid = (Get-ADDomain -Identity $forest.RootDomain @rootParams).DomainSID.Value }
        catch { Write-Warning "Forest root domain '$($forest.RootDomain)' unreachable: forest-scope groups skipped, Enterprise Admins SID unknown. $($_.Exception.Message)"; $rootDomainSid = $null }
    }

    # --- GUID translation, read from the directory ------------------------------
    $guidNames = @{}
    try {
        # rightsGuid is a string attribute (no braces). Measured on lab.local,
        # 29-Nov-2026: the replication rights resolved to their directory names.
        $rights = Get-ADObject -SearchBase ("CN=Extended-Rights,{0}" -f $rootDse.configurationNamingContext) `
            -LDAPFilter '(objectClass=controlAccessRight)' -Properties name, rightsGuid @adParams
        foreach ($r in $rights) { if ($r.rightsGuid) { $guidNames[(ConvertTo-GuidKey $r.rightsGuid)] = [string]$r.name } }
    }
    catch { Write-Warning "Extended rights unreadable, falling back to the built-in names: $($_.Exception.Message)" }
    try {
        # schemaIDGUID comes back as byte[]; a few thousand objects. Measured on
        # lab.local, 29-Nov-2026: read without error, member GUID resolved.
        $schema = Get-ADObject -SearchBase $rootDse.schemaNamingContext -LDAPFilter '(schemaIDGUID=*)' `
            -Properties lDAPDisplayName, schemaIDGUID @adParams
        foreach ($s in $schema) {
            if ($s.schemaIDGUID) { $guidNames[(ConvertTo-GuidKey ([guid][byte[]]$s.schemaIDGUID))] = [string]$s.lDAPDisplayName }
        }
    }
    catch { Write-Warning "Schema unreadable, falling back to the built-in names: $($_.Exception.Message)" }

    $guids = @{}
    foreach ($k in $WELL_KNOWN_GUIDS.Keys) {
        $wk = $WELL_KNOWN_GUIDS[$k]
        $g = ConvertTo-GuidKey $wk.Guid
        $guids[$k] = $g
        $dirName = $guidNames[$g]
        if (-not $dirName) {
            Write-Warning ("GUID {0} ({1}) not found in the directory - using the built-in name." -f $g, $wk.Name)
            $guidNames[$g] = $wk.Name
        }
        elseif ($dirName -ne $wk.Name) {
            Write-Warning ("GUID {0}: the directory names it '{1}', expected '{2}'. Check the constant." -f $g, $dirName, $wk.Name)
        }
    }

    # --- Expected trustees and allowlist ------------------------------------------
    $expectedSids = New-Object System.Collections.Generic.HashSet[string] ([System.StringComparer]::OrdinalIgnoreCase)
    $replicationSids = New-Object System.Collections.Generic.HashSet[string] ([System.StringComparer]::OrdinalIgnoreCase)
    $root = if ($rootDomainSid) { $rootDomainSid } else { $domainSid }
    foreach ($s in (Expand-SidTemplate $EXPECTED_TRUSTEES $domainSid $root)) { [void]$expectedSids.Add($s) }
    foreach ($s in (Expand-SidTemplate $EXPECTED_REPLICATION_TRUSTEES $domainSid $root)) { [void]$replicationSids.Add($s) }
    $allowlist = foreach ($e in $DEFAULT_ACE_ALLOWLIST) {
        @{ Trustee = (Expand-SidTemplate @($e.Trustee) $domainSid $root)[0]; Target = $e.Target; Right = $e.Right; Detail = $e.Detail; Justification = $e.Justification }
    }

    # --- Targets ---------------------------------------------------------------
    $targets = New-Object System.Collections.Generic.List[object]

    function Add-Target {
        param([string]$Name, [string]$Kind, [bool]$SdProp, [string]$Identity, [hashtable]$Params)
        try {
            $o = Get-ADObject -Identity $Identity -Properties nTSecurityDescriptor @Params
            $sd = ConvertFrom-AdSecurityDescriptor $o.nTSecurityDescriptor
            $targets.Add([PSCustomObject]@{ Name = $Name; DN = $o.DistinguishedName; Kind = $Kind; SdProp = $SdProp; OwnerSid = $sd.OwnerSid; Aces = $sd.Aces })
        }
        catch {
            Write-Warning ("{0}: security descriptor unreadable ({1}) - not audited." -f $Name, $_.Exception.Message)
        }
    }

    Add-Target -Name 'Domain root'   -Kind 'DomainRoot'    -SdProp $false -Identity $domain.DistinguishedName -Params $adParams
    Add-Target -Name 'AdminSDHolder' -Kind 'AdminSDHolder' -SdProp $false -Identity ("CN=AdminSDHolder,CN=System,{0}" -f $domain.DistinguishedName) -Params $adParams

    foreach ($g in $AUDITED_GROUPS) {
        $params = $adParams
        $groupDn = $null
        try {
            if ($g.Scope -eq 'Forest') {
                if (-not $rootDomainSid) { Write-Warning "$($g.Name): forest root unreachable - skipped."; continue }
                $params = $rootParams
                $groupDn = (Get-ADGroup -Identity ('{0}-{1}' -f $rootDomainSid, $g.Rid) @params).DistinguishedName
            }
            elseif ($g.ContainsKey('Sid')) {
                $groupDn = (Get-ADGroup -Identity $g.Sid @params).DistinguishedName
            }
            elseif ($g.ContainsKey('Rid')) {
                $groupDn = (Get-ADGroup -Identity ('{0}-{1}' -f $domainSid, $g.Rid) @params).DistinguishedName
            }
            else {
                # DnsAdmins is looked up by sAMAccountName (no well-known RID).
                # Measured on lab.local (English DC), 29-Nov-2026: found, 15 audited
                # objects. A localised DC is not tested.
                $found = @(Get-ADGroup -Filter ("sAMAccountName -eq '{0}'" -f $g.SamAccountName) @params)
                if ($found.Count -eq 0) { Write-Warning "$($g.Name): not found (DNS Server role not installed?) - skipped."; continue }
                $groupDn = $found[0].DistinguishedName
            }
        }
        catch {
            Write-Warning ("{0}: not found - skipped. {1}" -f $g.Name, $_.Exception.Message)
            continue
        }
        Add-Target -Name $g.Name -Kind 'Group' -SdProp $g.SdProp -Identity $groupDn -Params $params
    }

    if (-not @($targets | Where-Object Kind -eq 'AdminSDHolder')) {
        Write-Warning 'AdminSDHolder not audited: ACEs copied by SDProp cannot be told apart (Source reads Direct).'
    }

    # --- Trustee resolution, cached ----------------------------------------------
    $trusteeCache = @{}
    $resolve = {
        param([string]$Sid)
        if ($trusteeCache.ContainsKey($Sid)) { return $trusteeCache[$Sid] }
        $res = @{ Name = $Sid; Type = 'other' }
        try {
            $o = @(Get-ADObject -Filter "objectSid -eq '$Sid'" -Properties sAMAccountName, objectClass @adParams) | Select-Object -First 1
            if ($o) {
                $res.Name = if ($o.sAMAccountName) { [string]$o.sAMAccountName } else { [string]$o.Name }
                $cls = [string]$o.ObjectClass
                $res.Type = switch ($cls) {
                    'computer'                          { 'computer' }
                    'msDS-GroupManagedServiceAccount'   { 'computer' }
                    'msDS-ManagedServiceAccount'        { 'computer' }
                    'user'                              { 'user' }
                    'inetOrgPerson'                     { 'user' }
                    'group'                             { 'group' }
                    default                             { 'other' }
                }
            }
            else {
                $res.Name = (New-Object System.Security.Principal.SecurityIdentifier($Sid)).Translate([System.Security.Principal.NTAccount]).Value
            }
        }
        catch { Write-Verbose "SID $Sid not resolvable: $($_.Exception.Message)" }
        $trusteeCache[$Sid] = $res
        return $res
    }.GetNewClosure()

    $context = @{
        ExpectedSids    = $expectedSids
        ReplicationSids = $replicationSids
        Allowlist       = @($allowlist)
        AllowlistHits   = @{}
        Guids           = $guids
        GuidNames       = $guidNames
        ResolveTrustee  = $resolve
    }

    # Both functions always return an array (0, 1 or n rows): assigned directly,
    # never through @(), which would nest it.
    $rows = Invoke-AclEvaluation -Targets $targets.ToArray() -Context $context
    $order = @('Domain root', 'AdminSDHolder') + @($AUDITED_GROUPS | ForEach-Object { $_.Name })
    $sorted = Sort-Finding -Rows $rows -TargetOrder $order

    try { Export-FindingCsv -Rows $sorted -Path $OutputPath }
    catch { throw "Failed to write CSV to '$OutputPath': $($_.Exception.Message)" }

    if ($sorted.Count -gt 0) {
        $crit = @($sorted | Where-Object Severity -eq 'Critical').Count
        Write-Host ("Found {0} dangerous permission(s) on {1} audited object(s) ({2} Critical, {3} Medium). Report written to: {4}" -f
            $sorted.Count, $targets.Count, $crit, ($sorted.Count - $crit), $OutputPath)
    }
    else {
        Write-Host ("No dangerous permission found on {0} audited object(s). Header-only report written to: {1}" -f $targets.Count, $OutputPath)
    }
    # Never set aside in silence: what the allowlist removed, and why.
    foreach ($line in (Format-AllowlistReport -Hits $context.AllowlistHits)) { Write-Host $line }
    $sorted
}

if ($MyInvocation.InvocationName -ne '.') {
    Invoke-Main
}
