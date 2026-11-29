<#
.SYNOPSIS
    Pester tests for the AD-free logic of scripts/powershell/Get-DangerousAdPermissions.ps1.

.DESCRIPTION
    The script is dot-sourced: its main body (directory access) does not run, only
    its functions are loaded. ACEs are simulated as plain objects - the same shape
    the script builds from the real security descriptors.

    Covered: decoding of the access mask and object GUIDs into rights (including
    the Self-Membership validated write), GUID translation, filtering of expected
    trustees by SID (including the replication-only trustees), the default ACE
    allowlist and its end-of-run report, the pairing of the two
    replication rights (DCSync), the Source = AdminSDHolder detection, owners,
    inherit-only ACEs, sorting, the header-only CSV, the expected 14 rows of
    the extended lab seed, and the array contract of every function returning a
    collection (0 and 1 element, under StrictMode 2.0).

    The 5.1-only failure of the first lab run (29-Nov-2026) cannot be reproduced
    under pwsh 7, which tolerates .Count on $null. The contract tests check the
    cause instead: an unrolled return (`$null` or a scalar) is not an array.

    NOT covered - needs a DC: reading nTSecurityDescriptor, the GUID lookup in
    CN=Extended-Rights and the schema, SID resolution to names, the default ACEs of
    a real domain (allowlist), SDProp behaviour.

    Run from the repository root:
        Invoke-Pester ./tests/Get-DangerousAdPermissions.Tests.ps1 -Output Detailed

    Requires Pester 5 or later (Windows PowerShell 5.1 ships Pester 3.4; run under
    PowerShell 7 or install a current Pester). No ActiveDirectory module needed.
#>

BeforeAll {
    . ([System.IO.Path]::Combine($PSScriptRoot, '..', 'scripts', 'powershell', 'Get-DangerousAdPermissions.ps1'))

    $script:DomainSid = 'S-1-5-21-1000-2000-3000'
    $script:G = @{
        Member        = 'bf9679c0-0de6-11d0-a285-00aa003049e2'
        ResetPassword = '00299570-246d-11d0-a768-00aa006e0529'
        GetChanges    = '1131f6aa-9c07-11d1-f79f-00c04fc2dcd2'
        GetChangesAll = '1131f6ad-9c07-11d1-f79f-00c04fc2dcd2'
    }
    $script:GuidNames = @{
        $G.Member        = 'member'
        $G.ResetPassword = 'User-Force-Change-Password'
        $G.GetChanges    = 'DS-Replication-Get-Changes'
        $G.GetChangesAll = 'DS-Replication-Get-Changes-All'
        'bf967aba-0de6-11d0-a285-00aa003049e2' = 'user'
        'bf967a86-0de6-11d0-a285-00aa003049e2' = 'computer'
    }
    $script:UserClass     = 'bf967aba-0de6-11d0-a285-00aa003049e2'
    $script:ComputerClass = 'bf967a86-0de6-11d0-a285-00aa003049e2'
    $script:OtherAttr     = '5b47d60f-6090-40b2-9f37-2a4de88f3063'   # msDS-KeyCredentialLink

    $script:SyncSid    = "$DomainSid-1201"
    $script:DirsyncSid = "$DomainSid-1202"
    $script:HdSid      = "$DomainSid-1203"
    $script:OtherSid   = "$DomainSid-1204"
    $script:DaSid      = "$DomainSid-512"
    $script:RodcSid    = "$DomainSid-521"
    $script:AoSid      = 'S-1-5-32-548'

    function New-Ace {
        param([string]$Sid, [int64]$Rights, [string]$ObjectType = '', [string]$InheritedObjectType = '',
              [string]$AccessType = 'Allow', [bool]$IsInherited = $false, [int]$InheritanceFlags = 0, [int]$PropagationFlags = 0)
        [PSCustomObject]@{
            Sid = $Sid; AccessType = $AccessType; Rights = $Rights; ObjectType = $ObjectType
            InheritedObjectType = $InheritedObjectType; IsInherited = $IsInherited
            InheritanceFlags = $InheritanceFlags; PropagationFlags = $PropagationFlags
        }
    }

    function New-Target {
        param([string]$Name, [string]$Kind = 'Group', [bool]$SdProp = $false, [object[]]$Aces = @(), [string]$OwnerSid = $script:DaSid)
        [PSCustomObject]@{ Name = $Name; DN = "CN=$Name,DC=t,DC=local"; Kind = $Kind; SdProp = $SdProp; OwnerSid = $OwnerSid; Aces = $Aces }
    }

    function New-Context {
        param([object[]]$Allowlist = @())
        $expected = New-Object System.Collections.Generic.HashSet[string] ([System.StringComparer]::OrdinalIgnoreCase)
        foreach ($s in (Expand-SidTemplate $EXPECTED_TRUSTEES $script:DomainSid $script:DomainSid)) { [void]$expected.Add($s) }
        $repl = New-Object System.Collections.Generic.HashSet[string] ([System.StringComparer]::OrdinalIgnoreCase)
        foreach ($s in (Expand-SidTemplate $EXPECTED_REPLICATION_TRUSTEES $script:DomainSid $script:DomainSid)) { [void]$repl.Add($s) }
        $names = @{ $script:SyncSid = 'svc-sync'; $script:DirsyncSid = 'svc-dirsync'; $script:HdSid = 'hd-legacy'; $script:OtherSid = 'other' }
        @{
            ExpectedSids    = $expected
            ReplicationSids = $repl
            Allowlist       = $Allowlist
            Guids           = $script:G
            GuidNames       = $script:GuidNames
            ResolveTrustee  = { param($Sid) if ($names.ContainsKey($Sid)) { @{ Name = $names[$Sid]; Type = 'user' } } else { @{ Name = $Sid; Type = 'other' } } }.GetNewClosure()
        }
    }

    function Get-Right {
        param($Ace, [string]$Kind)
        $out = foreach ($r in (Get-DangerousRight -Ace $Ace -TargetKind $Kind -Guids $script:G -GuidNames $script:GuidNames)) {
            '{0}|{1}' -f $r.Right, $r.Detail
        }
        @($out)
    }
}

Describe 'Access mask and GUID decoding' {
    It 'reports full control once, as GenericAll' {
        Get-Right (New-Ace $OtherSid 0xF01FF) 'Group' | Should -Be @('GenericAll|Full control')
        Get-Right (New-Ace $OtherSid 0x10000000) 'Group' | Should -Be @('GenericAll|Full control')
    }

    It 'reports WriteDacl and WriteOwner separately' {
        Get-Right (New-Ace $OtherSid 0xC0000) 'Group' | Should -Be @('WriteDacl|Modify permissions', 'WriteOwner|Take ownership')
    }

    It 'reports GenericWrite without a duplicate WriteProperty row' {
        Get-Right (New-Ace $OtherSid 0x20028) 'Group' | Should -Be @('GenericWrite|All properties')
    }

    It 'reports WriteProperty with no GUID as all properties' {
        Get-Right (New-Ace $OtherSid 0x20) 'Group' | Should -Be @('WriteProperty|All properties')
    }

    It 'reports WriteProperty on member for groups and AdminSDHolder, not for the root' {
        Get-Right (New-Ace $OtherSid 0x20 $G.Member) 'Group'         | Should -Be @('WriteProperty|member')
        Get-Right (New-Ace $OtherSid 0x20 $G.Member) 'AdminSDHolder' | Should -Be @('WriteProperty|member')
        Get-Right (New-Ace $OtherSid 0x20 $G.Member) 'DomainRoot'    | Should -BeNullOrEmpty
    }

    It 'ignores WriteProperty and validated writes on another attribute (documented limit)' {
        Get-Right (New-Ace $OtherSid 0x20 $OtherAttr) 'Group' | Should -BeNullOrEmpty
        Get-Right (New-Ace $OtherSid 0x8 $OtherAttr) 'Group'  | Should -BeNullOrEmpty
    }

    It 'reports Self-Membership on groups and AdminSDHolder, not on the root' {
        Get-Right (New-Ace $OtherSid 0x8 $G.Member) 'Group'         | Should -Be @('Self|Self-Membership')
        Get-Right (New-Ace $OtherSid 0x8 $G.Member) 'AdminSDHolder' | Should -Be @('Self|Self-Membership')
        Get-Right (New-Ace $OtherSid 0x8 $G.Member) 'DomainRoot'    | Should -BeNullOrEmpty
    }

    It 'reports Self with no GUID as every validated write, but not inside GenericWrite' {
        Get-Right (New-Ace $OtherSid 0x8) 'Group'     | Should -Be @('Self|All validated writes (Self-Membership included)')
        Get-Right (New-Ace $OtherSid 0x20028) 'Group' | Should -Be @('GenericWrite|All properties')
    }

    It 'reports all extended rights, and reset password outside groups only' {
        Get-Right (New-Ace $OtherSid 0x100) 'Group'                       | Should -Be @('ExtendedRight|All extended rights')
        Get-Right (New-Ace $OtherSid 0x100 $G.ResetPassword) 'AdminSDHolder' | Should -Be @('ExtendedRight|User-Force-Change-Password')
        Get-Right (New-Ace $OtherSid 0x100 $G.ResetPassword) 'Group'      | Should -BeNullOrEmpty
    }

    It 'reports the replication rights on the domain root only' {
        Get-Right (New-Ace $OtherSid 0x100 $G.GetChanges) 'DomainRoot' | Should -Be @('ExtendedRight|DS-Replication-Get-Changes')
        Get-Right (New-Ace $OtherSid 0x100 $G.GetChanges) 'Group'      | Should -BeNullOrEmpty
    }

    It 'ignores Deny ACEs' {
        Get-Right (New-Ace $OtherSid 0xF01FF -AccessType 'Deny') 'DomainRoot' | Should -BeNullOrEmpty
    }

    It 'translates GUIDs whatever their case and braces' {
        Get-Right (New-Ace $OtherSid 0x100 '{1131F6AD-9C07-11D1-F79F-00C04FC2DCD2}') 'DomainRoot' |
            Should -Be @('ExtendedRight|DS-Replication-Get-Changes-All')
        Get-GuidName 'deadbeef-0000-0000-0000-000000000000' $GuidNames | Should -Be 'deadbeef-0000-0000-0000-000000000000'
    }
}

Describe 'Expected trustees and allowlist' {
    It 'filters Domain Admins by SID' {
        $t = New-Target 'Domain root' 'DomainRoot' -Aces @(New-Ace $DaSid 0xF01FF)
        (Invoke-AclEvaluation -Targets @($t) -Context (New-Context)).Count | Should -Be 0
    }

    It 'accepts Read-only DCs for replication, not for other rights' {
        $t = New-Target 'Domain root' 'DomainRoot' -Aces @((New-Ace $RodcSid 0x100 $G.GetChanges), (New-Ace $RodcSid 0x40000))
        $rows = (Invoke-AclEvaluation -Targets @($t) -Context (New-Context))
        $rows.Count | Should -Be 1
        $rows[0].Right | Should -Be 'WriteDacl'
        $rows[0].Severity | Should -Be 'Critical'
    }

    It 'applies the allowlist on trustee + target + right only' {
        $allow = @(@{ Trustee = $AoSid; Target = 'DnsAdmins'; Right = 'GenericAll'; Detail = '*'; Justification = 'test' })
        $dns = New-Target 'DnsAdmins' -Aces @(New-Ace $AoSid 0xF01FF)
        $da  = New-Target 'Domain Admins' -SdProp $true -Aces @(New-Ace $AoSid 0xF01FF)
        $rows = (Invoke-AclEvaluation -Targets @($dns, $da) -Context (New-Context -Allowlist $allow))
        $rows.Count | Should -Be 1
        $rows[0].TargetName | Should -Be 'Domain Admins'
    }

    It 'grades Self-Membership on a protected group Critical' {
        $da = New-Target 'Domain Admins' -SdProp $true -Aces @(New-Ace $OtherSid 0x8 $G.Member)
        $rows = (Invoke-AclEvaluation -Targets @($da) -Context (New-Context))
        $rows.Count | Should -Be 1
        $rows[0].Severity | Should -Be 'Critical'
        $rows[0].Right    | Should -Be 'Self'
        $rows[0].Reason   | Should -Match 'Can add itself to Domain Admins'
    }

    It 'counts every ACE the allowlist sets aside, with the justification of each entry used' {
        $allow = @(
            @{ Trustee = $AoSid; Target = 'DnsAdmins';       Right = 'GenericAll'; Detail = '*'; Justification = 'default on DnsAdmins' }
            @{ Trustee = $AoSid; Target = 'Cert Publishers'; Right = 'GenericAll'; Detail = '*'; Justification = 'default on Cert Publishers' }
            @{ Trustee = $AoSid; Target = 'Unused';          Right = 'GenericAll'; Detail = '*'; Justification = 'never matches' }
        )
        $ctx = New-Context -Allowlist $allow
        $ctx.AllowlistHits = @{}
        $targets = @(
            (New-Target 'DnsAdmins' -Aces @((New-Ace $AoSid 0xF01FF), (New-Ace $AoSid 0xF01FF -InheritanceFlags 1)))
            (New-Target 'Cert Publishers' -Aces @(New-Ace $AoSid 0xF01FF))
        )
        (Invoke-AclEvaluation -Targets $targets -Context $ctx).Count | Should -Be 0
        $lines = Format-AllowlistReport -Hits $ctx.AllowlistHits
        $lines.Count | Should -Be 3
        $lines[0] | Should -Be '3 ACE(s) set aside by the allowlist (2 entr(y/ies) used):'
        ($lines -join "`n") | Should -Match '2 x S-1-5-32-548 GenericAll on DnsAdmins: default on DnsAdmins'
        ($lines -join "`n") | Should -Match '1 x S-1-5-32-548 GenericAll on Cert Publishers: default on Cert Publishers'
        ($lines -join "`n") | Should -Not -Match 'never matches'
    }

    It 'reports zero when the allowlist sets nothing aside' {
        (Format-AllowlistReport -Hits @{}) | Should -Be @('0 ACE(s) set aside by the allowlist (0 entr(y/ies) used):')
    }

    It 'expands the SID templates' {
        (Expand-SidTemplate @('{DomainSID}-512', '{RootDomainSID}-519', 'S-1-5-18') 'S-1-5-21-1' 'S-1-5-21-9') |
            Should -Be @('S-1-5-21-1-512', 'S-1-5-21-9-519', 'S-1-5-18')
    }
}

Describe 'Replication rights pairing (DCSync)' {
    It 'grades both rights held by the same trustee Critical' {
        $t = New-Target 'Domain root' 'DomainRoot' -Aces @((New-Ace $SyncSid 0x100 $G.GetChanges), (New-Ace $SyncSid 0x100 $G.GetChangesAll))
        $rows = (Invoke-AclEvaluation -Targets @($t) -Context (New-Context))
        $rows.Count | Should -Be 2
        @($rows | Where-Object Severity -eq 'Critical').Count | Should -Be 2
        $rows[0].Reason | Should -Match '^DCSync'
    }

    It 'grades DS-Replication-Get-Changes alone Medium' {
        $t = New-Target 'Domain root' 'DomainRoot' -Aces @(New-Ace $DirsyncSid 0x100 $G.GetChanges)
        $rows = (Invoke-AclEvaluation -Targets @($t) -Context (New-Context))
        $rows.Count | Should -Be 1
        $rows[0].Severity | Should -Be 'Medium'
    }

    It 'does not pair rights held by two different trustees (v1 limit)' {
        $t = New-Target 'Domain root' 'DomainRoot' -Aces @((New-Ace $SyncSid 0x100 $G.GetChanges), (New-Ace $OtherSid 0x100 $G.GetChangesAll))
        $rows = (Invoke-AclEvaluation -Targets @($t) -Context (New-Context))
        @($rows | Where-Object Severity -eq 'Medium').Count | Should -Be 2
        ($rows | Where-Object TrusteeSID -eq $OtherSid).Reason | Should -Match 'without DS-Replication-Get-Changes'
    }

    It 'counts all extended rights as covering both replication rights' {
        $t = New-Target 'Domain root' 'DomainRoot' -Aces @((New-Ace $SyncSid 0x100 $G.GetChanges), (New-Ace $SyncSid 0x100))
        $rows = (Invoke-AclEvaluation -Targets @($t) -Context (New-Context))
        ($rows | Where-Object RightDetail -eq 'DS-Replication-Get-Changes').Severity | Should -Be 'Critical'
        ($rows | Where-Object RightDetail -eq 'All extended rights').Severity       | Should -Be 'Critical'
    }

    It 'ignores an inherit-only replication ACE (it does not apply to the root)' {
        $t = New-Target 'Domain root' 'DomainRoot' -Aces @((New-Ace $SyncSid 0x100 $G.GetChanges), (New-Ace $SyncSid 0x100 $G.GetChangesAll -PropagationFlags 2))
        $rows = (Invoke-AclEvaluation -Targets @($t) -Context (New-Context))
        $rows.Count | Should -Be 1
        $rows[0].Severity | Should -Be 'Medium'
    }
}

Describe 'Source = AdminSDHolder' {
    BeforeAll {
        $script:HolderAce = New-Ace $HdSid 0x40000
    }

    It 'flags an SDProp-protected group ACE identical to AdminSDHolder' {
        $holder = New-Target 'AdminSDHolder' 'AdminSDHolder' -Aces @($HolderAce)
        $da     = New-Target 'Domain Admins' -SdProp $true -Aces @(New-Ace $HdSid 0x40000)
        $rows = (Invoke-AclEvaluation -Targets @($holder, $da) -Context (New-Context))
        ($rows | Where-Object TargetName -eq 'AdminSDHolder').Source | Should -Be 'Direct'
        ($rows | Where-Object TargetName -eq 'Domain Admins').Source | Should -Be 'AdminSDHolder'
        ($rows | Where-Object TargetName -eq 'Domain Admins').Reason | Should -Match 'remove it there'
    }

    It 'keeps Direct on a group SDProp does not protect' {
        $holder = New-Target 'AdminSDHolder' 'AdminSDHolder' -Aces @($HolderAce)
        $dns    = New-Target 'DnsAdmins' -SdProp $false -Aces @(New-Ace $HdSid 0x40000)
        $rows = (Invoke-AclEvaluation -Targets @($holder, $dns) -Context (New-Context))
        ($rows | Where-Object TargetName -eq 'DnsAdmins').Source | Should -Be 'Direct'
    }

    It 'keeps Direct when the ACE differs from the AdminSDHolder one' {
        $holder = New-Target 'AdminSDHolder' 'AdminSDHolder' -Aces @($HolderAce)
        $da     = New-Target 'Domain Admins' -SdProp $true -Aces @(New-Ace $HdSid 0xC0000)
        $rows = (Invoke-AclEvaluation -Targets @($holder, $da) -Context (New-Context))
        @($rows | Where-Object TargetName -eq 'Domain Admins' | Select-Object -ExpandProperty Source -Unique) | Should -Be @('Direct')
    }
}

Describe 'Owners and inherit-only ACEs' {
    It 'reports an unexpected owner, not an expected one' {
        $a = New-Target 'Domain Admins' -SdProp $true -OwnerSid $OtherSid
        $b = New-Target 'Backup Operators' -SdProp $true -OwnerSid $DaSid
        $rows = (Invoke-AclEvaluation -Targets @($a, $b) -Context (New-Context))
        $rows.Count | Should -Be 1
        $rows[0].Right  | Should -Be 'Owner'
        $rows[0].Source | Should -Be 'Owner'
        $rows[0].Severity | Should -Be 'Critical'
    }

    It 'skips inherit-only ACEs on groups and reports them on the root with their scope' {
        $da   = New-Target 'Domain Admins' -SdProp $true -Aces @(New-Ace $OtherSid 0xF01FF -PropagationFlags 2)
        $root = New-Target 'Domain root' 'DomainRoot' -Aces @(New-Ace $OtherSid 0xF01FF -InheritedObjectType $ComputerClass -PropagationFlags 2)
        $rows = (Invoke-AclEvaluation -Targets @($da, $root) -Context (New-Context))
        $rows.Count | Should -Be 1
        $rows[0].TargetName  | Should -Be 'Domain root'
        $rows[0].RightDetail | Should -Be 'Full control (descendant computer objects only)'
    }
}

Describe 'Extended lab seed (Scenario 16)' {
    It 'produces the 14 expected rows' {
        $protected = 'Enterprise Admins', 'Schema Admins', 'Enterprise Key Admins', 'Domain Admins', 'Key Admins',
                     'Administrators', 'Account Operators', 'Server Operators', 'Print Operators', 'Backup Operators'
        $targets = @(
            New-Target 'Domain root' 'DomainRoot' -Aces @(
                (New-Ace $SyncSid 0x100 $G.GetChanges), (New-Ace $SyncSid 0x100 $G.GetChangesAll),
                (New-Ace $DirsyncSid 0x100 $G.GetChanges), (New-Ace $DaSid 0xF01FF), (New-Ace $RodcSid 0x100 $G.GetChanges))
            New-Target 'AdminSDHolder' 'AdminSDHolder' -Aces @((New-Ace $HdSid 0x40000), (New-Ace $DaSid 0xF01FF))
        )
        foreach ($p in $protected) { $targets += New-Target $p -SdProp $true -Aces @((New-Ace $HdSid 0x40000), (New-Ace $DaSid 0xF01FF)) }
        foreach ($p in 'Cert Publishers', 'Group Policy Creator Owners', 'DnsAdmins') { $targets += New-Target $p -Aces @(New-Ace $AoSid 0xF01FF) }
        $allow = foreach ($p in 'Cert Publishers', 'Group Policy Creator Owners', 'DnsAdmins') { @{ Trustee = $AoSid; Target = $p; Right = 'GenericAll'; Detail = '*' } }

        $rows = Sort-Finding -Rows (Invoke-AclEvaluation -Targets $targets -Context (New-Context -Allowlist @($allow))) `
            -TargetOrder (@('Domain root', 'AdminSDHolder') + $protected)

        $rows.Count | Should -Be 14
        @($rows | Where-Object TrusteeName -eq 'svc-sync' | Where-Object Severity -eq 'Critical').Count | Should -Be 2
        ($rows | Where-Object TrusteeName -eq 'svc-dirsync').Severity | Should -Be 'Medium'
        @($rows | Where-Object { $_.TrusteeName -eq 'hd-legacy' -and $_.Source -eq 'Direct' }).TargetName | Should -Be 'AdminSDHolder'
        @($rows | Where-Object { $_.TrusteeName -eq 'hd-legacy' -and $_.Source -eq 'AdminSDHolder' }).Count | Should -Be 10
        $rows[-1].TrusteeName | Should -Be 'svc-dirsync'   # Medium sorts last
        $rows[0].TargetName   | Should -Be 'Domain root'
    }
}

Describe 'Array contract (StrictMode 2.0, 0 and 1 element)' {
    # First lab run, 29-Nov-2026, Windows PowerShell 5.1: the baseline (0 rows)
    # failed on .Count because Sort-Finding returned $null. Every function that
    # returns a collection must return an array, whatever its size.
    BeforeAll {
        # One finding row built by hand: isolates the functions under test.
        function New-Row {
            $row = [ordered]@{}
            foreach ($c in $OUTPUT_COLUMNS) { $row[$c] = '' }
            $row.Severity = 'Medium'; $row.TargetName = 'Domain root'; $row.TrusteeName = 'svc-dirsync'
            [PSCustomObject]$row
        }
    }
    BeforeEach { Set-StrictMode -Version 2.0 }
    AfterEach  { Set-StrictMode -Off }

    It 'Sort-Finding returns an empty array for 0 row' {
        $r = Sort-Finding -Rows @() -TargetOrder @('Domain root')
        ($r -is [array]) | Should -BeTrue
        $r.Count | Should -Be 0
    }

    It 'Sort-Finding returns a one-element array for 1 row' {
        $r = Sort-Finding -Rows @(New-Row) -TargetOrder @('Domain root')
        ($r -is [array]) | Should -BeTrue
        $r.Count | Should -Be 1
        $r[0].TrusteeName | Should -Be 'svc-dirsync'
    }

    It 'Sort-Finding accepts $null' {
        $r = Sort-Finding -Rows $null -TargetOrder $null
        ($r -is [array]) | Should -BeTrue
        $r.Count | Should -Be 0
    }

    It 'Invoke-AclEvaluation returns an array for 0 and 1 row' {
        $none = Invoke-AclEvaluation -Targets @(New-Target 'Domain Admins' -Aces @(New-Ace $DaSid 0xF01FF)) -Context (New-Context)
        ($none -is [array]) | Should -BeTrue
        $none.Count | Should -Be 0
        $one = Invoke-AclEvaluation -Targets @(New-Target 'Domain root' 'DomainRoot' -Aces @(New-Ace $DirsyncSid 0x100 $G.GetChanges)) -Context (New-Context)
        ($one -is [array]) | Should -BeTrue
        $one.Count | Should -Be 1
    }

    It 'Get-DangerousRight, Expand-SidTemplate and Format-AllowlistReport return arrays' {
        $deny = Get-DangerousRight -Ace (New-Ace $OtherSid 0xF01FF -AccessType 'Deny') -TargetKind 'Group' -Guids $G -GuidNames $GuidNames
        ($deny -is [array]) | Should -BeTrue
        $deny.Count | Should -Be 0
        $one = Get-DangerousRight -Ace (New-Ace $OtherSid 0x40000) -TargetKind 'Group' -Guids $G -GuidNames $GuidNames
        ($one -is [array]) | Should -BeTrue
        $one.Count | Should -Be 1
        $sid = Expand-SidTemplate @('{DomainSID}-512') 'S-1-5-21-1' 'S-1-5-21-1'
        ($sid -is [array]) | Should -BeTrue
        $sid.Count | Should -Be 1
        $rep = Format-AllowlistReport -Hits @{}
        ($rep -is [array]) | Should -BeTrue
        $rep.Count | Should -Be 1
    }
}

Describe 'CSV output' {
    It 'writes the header line only when nothing is found' {
        $path = Join-Path $TestDrive 'empty.csv'
        Export-FindingCsv -Rows @() -Path $path
        $content = @(Get-Content -LiteralPath $path)
        $content.Count | Should -Be 1
        $content[0] | Should -Be '"Severity","TargetName","TargetDN","TrusteeName","TrusteeSID","TrusteeType","Right","RightDetail","IsInherited","Source","Reason"'
        @(Import-Csv -LiteralPath $path).Count | Should -Be 0
    }

    It 'writes the header line only for $null, under StrictMode 2.0' {
        Set-StrictMode -Version 2.0
        try {
            $path = Join-Path $TestDrive 'null.csv'
            Export-FindingCsv -Rows $null -Path $path
            $content = @(Get-Content -LiteralPath $path)
            $content.Count | Should -Be 1
            $content[0] | Should -Be '"Severity","TargetName","TargetDN","TrusteeName","TrusteeSID","TrusteeType","Right","RightDetail","IsInherited","Source","Reason"'
        }
        finally { Set-StrictMode -Off }
    }

    It 'writes the header and the row for 1 row, under StrictMode 2.0' {
        Set-StrictMode -Version 2.0
        try {
            $path = Join-Path $TestDrive 'one.csv'
            $row = [PSCustomObject]@{ Severity = 'Medium'; TargetName = 'Domain root'; TargetDN = ''; TrusteeName = 'svc-dirsync'
                TrusteeSID = ''; TrusteeType = ''; Right = ''; RightDetail = ''; IsInherited = ''; Source = ''; Reason = '' }
            Export-FindingCsv -Rows @($row) -Path $path
            @(Get-Content -LiteralPath $path).Count | Should -Be 2
            $csv = @(Import-Csv -LiteralPath $path)
            $csv.Count | Should -Be 1
            $csv[0].TrusteeName | Should -Be 'svc-dirsync'
        }
        finally { Set-StrictMode -Off }
    }

    It 'writes the columns in the documented order' {
        $path = Join-Path $TestDrive 'rows.csv'
        $t = New-Target 'Domain root' 'DomainRoot' -Aces @(New-Ace $DirsyncSid 0x100 $G.GetChanges)
        Export-FindingCsv -Rows (Invoke-AclEvaluation -Targets @($t) -Context (New-Context)) -Path $path
        (Get-Content -LiteralPath $path -TotalCount 1) | Should -Be '"Severity","TargetName","TargetDN","TrusteeName","TrusteeSID","TrusteeType","Right","RightDetail","IsInherited","Source","Reason"'
    }
}
