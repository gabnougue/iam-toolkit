<#
.SYNOPSIS
    Pester tests for the group resolution of scripts/powershell/Get-PrivilegedUsers.ps1.

.DESCRIPTION
    The script runs end to end against tests/helpers/ActiveDirectory, a test double
    of the ActiveDirectory module (in-memory directory, no domain controller), set up
    as a localised DC with the real French names: "Admins du domaine", "Operateurs
    de sauvegarde" with an e acute (built with [char]0xE9 - this file stays ASCII)
    and "Administrateurs de l'entreprise". Covered: resolution of the default groups
    by SID, the accent and the apostrophe kept intact through the CSV (UTF-8),
    GroupName read from the directory, the GroupSid / MemberSid columns and their
    position, the explicit warnings for a missing fixed-SID group and for a missing
    DnsAdmins.

    Not covered here: the real Get-ADGroup -Identity <SID string> - measured on
    lab.local on 3-Dec-2026 (lab/lab-scenarios.md, scenario 17) - and the
    child-domain path, never run.

    Run from the repository root:
        Invoke-Pester ./tests/Get-PrivilegedUsers.Tests.ps1 -Output Detailed
    Requires Pester 5 or later.
#>

BeforeAll {
    $script:BoName = 'Op{0}rateurs de sauvegarde' -f [char]0xE9
    $script:EaName = 'Administrateurs de l{0}entreprise' -f [char]0x27
    $script:Helpers = [System.IO.Path]::Combine($PSScriptRoot, 'helpers')
    $script:OldPath = $env:PSModulePath
    $env:PSModulePath = $Helpers + [System.IO.Path]::PathSeparator + $env:PSModulePath
    Import-Module ([System.IO.Path]::Combine($Helpers, 'ActiveDirectory', 'ActiveDirectory.psm1')) -Force
    $script:Sut = [System.IO.Path]::Combine($PSScriptRoot, '..', 'scripts', 'powershell', 'Get-PrivilegedUsers.ps1')

    function New-Group {
        param([string]$Sam, [string]$Sid, [string]$Container = 'CN=Users,DC=t,DC=local', [string[]]$Member = @())
        [pscustomobject]@{
            ObjectClass = 'group'; Name = $Sam; SamAccountName = $Sam
            DistinguishedName = "CN=$Sam,$Container"
            SID = (New-AdStubSid $Sid); objectSid = (New-AdStubSid $Sid); member = $Member
        }
    }
    function New-User {
        param([string]$Sam, [string]$Sid, [int]$AdminCount = 1)
        [pscustomobject]@{
            ObjectClass = 'user'; Name = $Sam; SamAccountName = $Sam; DisplayName = $Sam
            DistinguishedName = "CN=$Sam,OU=IT,DC=t,DC=local"
            objectSid = (New-AdStubSid $Sid); userAccountControl = 0x200; adminCount = $AdminCount
        }
    }

    # A localised single-domain forest t.local (domain SID S-1-5-21-1-2-3, the
    # default of the test double). Present: the groups below. Absent on purpose:
    # Server Operators (fixed SID, to check the warning) and DnsAdmins (no DNS role).
    function Set-LocalisedDirectory {
        param([switch]$WithDnsAdmins, [switch]$LabBuiltinCn)
        $jadams   = New-User 'jadams'   'S-1-5-21-1-2-3-1104'
        $admin    = New-User 'labadmin' 'S-1-5-21-1-2-3-500'
        $svcSql   = New-User 'svc-sql'  'S-1-5-21-1-2-3-1120'
        $da       = New-Group 'Admins du domaine'        'S-1-5-21-1-2-3-512' -Member @($jadams.DistinguishedName, $admin.DistinguishedName)
        $bo       = New-Group $script:BoName             'S-1-5-32-551' 'CN=Builtin,DC=t,DC=local' -Member @($svcSql.DistinguishedName)
        if ($LabBuiltinCn) {
            # As on lab.local after Set-LabLocalizedGroupNames: the builtin group's CN
            # is locked by systemFlags, only its sAMAccountName is French.
            $bo.Name = 'Backup Operators'
            $bo.DistinguishedName = 'CN=Backup Operators,CN=Builtin,DC=t,DC=local'
        }
        $ea       = New-Group $script:EaName             'S-1-5-21-1-2-3-519' -Member @($admin.DistinguishedName)
        # As on a real DC: Domain Admins and Enterprise Admins nested in Administrators.
        $adm      = New-Group 'Administrateurs'          'S-1-5-32-544' 'CN=Builtin,DC=t,DC=local' -Member @($da.DistinguishedName, $ea.DistinguishedName)
        $objects  = @(
            $jadams, $admin, $svcSql, $da, $bo, $ea, $adm
            New-Group 'Administrateurs du schema'        'S-1-5-21-1-2-3-518'
            New-Group 'Administrateurs cles Enterprise'  'S-1-5-21-1-2-3-527'
            New-Group 'Editeurs de certificats'          'S-1-5-21-1-2-3-517'
            New-Group 'Proprietaires createurs de la strategie de groupe' 'S-1-5-21-1-2-3-520'
            New-Group 'Administrateurs cles'             'S-1-5-21-1-2-3-526'
            New-Group 'Operateurs de compte'             'S-1-5-32-548' 'CN=Builtin,DC=t,DC=local'
            New-Group 'Operateurs d''impression'         'S-1-5-32-550' 'CN=Builtin,DC=t,DC=local'
        )
        if ($WithDnsAdmins) { $objects += New-Group 'DnsAdmins' 'S-1-5-21-1-2-3-1101' }
        Set-AdStubDirectory $objects
    }

    function Invoke-Sut {
        param([hashtable]$Params = @{})
        $warnings = $null
        $out  = Join-Path $TestDrive ('priv-{0}.csv' -f [guid]::NewGuid())
        $rows = @(& $script:Sut @Params -OutputPath $out -WarningVariable warnings -WarningAction SilentlyContinue 6>$null)
        @{ Rows = $rows; Warnings = @($warnings | ForEach-Object { [string]$_ }); Csv = $out }
    }
}

AfterAll {
    $env:PSModulePath = $script:OldPath
    Remove-Module ActiveDirectory -ErrorAction SilentlyContinue
}

Describe 'Default groups resolved by SID on a localised DC' {
    BeforeEach { Reset-AdStub; Set-LocalisedDirectory }

    It 'finds the renamed groups and reports their localised name with their SID' {
        $r = Invoke-Sut
        $da = @($r.Rows | Where-Object GroupSid -eq 'S-1-5-21-1-2-3-512')
        $da.Count | Should -Be 2
        $da[0].GroupName | Should -BeExactly 'Admins du domaine'
        $bo = @($r.Rows | Where-Object GroupSid -eq 'S-1-5-32-551')
        $bo.Count | Should -Be 1
        $bo[0].GroupName      | Should -BeExactly $BoName
        $bo[0].SamAccountName | Should -Be 'svc-sql'
    }

    It 'builds forest-scope SIDs from the forest root domain (single-domain forest: the domain SID)' {
        $r = Invoke-Sut
        $ea = @($r.Rows | Where-Object GroupSid -eq 'S-1-5-21-1-2-3-519')
        $ea.Count | Should -Be 1
        $ea[0].SamAccountName | Should -Be 'labadmin'
    }

    It 'names the nested group by its directory name in MembershipPaths' {
        $r = Invoke-Sut
        $row = @($r.Rows | Where-Object { $_.GroupSid -eq 'S-1-5-32-544' -and $_.SamAccountName -eq 'jadams' })
        $row.Count | Should -Be 1
        $row[0].MembershipType  | Should -Be 'Nested'
        $row[0].MembershipPaths | Should -BeExactly 'via Admins du domaine'
    }

    It 'fills MemberSid with the principal SID (RID 500 recognisable whatever its name)' {
        $r = Invoke-Sut
        $rows = @($r.Rows | Where-Object SamAccountName -eq 'labadmin')
        $rows.Count | Should -Be 3
        foreach ($x in $rows) { $x.MemberSid | Should -Be 'S-1-5-21-1-2-3-500' }
    }

    It 'warns, naming the SID, when a fixed-SID group is not found, and carries on' {
        $r = Invoke-Sut
        ($r.Warnings -join "`n") | Should -Match ([regex]::Escape("Group 'Server Operators' (SID S-1-5-32-549) not found or inaccessible (skipped)"))
        # DA 2 + Backup 1 + Administrators 2 (via DA) + Enterprise Admins 1
        $r.Rows.Count | Should -Be 6
    }

    It 'warns when DnsAdmins is not found by sAMAccountName, and carries on' {
        $r = Invoke-Sut
        ($r.Warnings -join "`n") | Should -Match "Group 'DnsAdmins' not found by sAMAccountName \(skipped\)\. It has no fixed SID"
        $r.Rows.Count | Should -BeGreaterThan 0
    }

    It 'resolves DnsAdmins by sAMAccountName when it exists (no warning)' {
        Reset-AdStub; Set-LocalisedDirectory -WithDnsAdmins
        $r = Invoke-Sut
        ($r.Warnings -join "`n") | Should -Not -Match 'DnsAdmins'
    }

    It 'never looks a default group up by its English name' {
        # The localised directory holds no group named 'Domain Admins'. Any lookup
        # by that name would throw in the test double and produce a warning.
        $r = Invoke-Sut
        ($r.Warnings -join "`n") | Should -Not -Match "Group 'Domain Admins'"
        ($r.Warnings -join "`n") | Should -Not -Match "Group 'Backup Operators'"
    }

    It 'passes a non-default -Groups value to Get-ADGroup -Identity as is' {
        $r = Invoke-Sut @{ Groups = @('Admins du domaine') }
        $r.Rows.Count | Should -Be 2
        $r.Rows[0].GroupSid | Should -Be 'S-1-5-21-1-2-3-512'
    }
}

Describe 'Accented and apostrophe group names' {
    BeforeEach { Reset-AdStub; Set-LocalisedDirectory }

    It 'writes them intact to the CSV, in GroupName and in MembershipPaths (UTF-8)' {
        $r = Invoke-Sut
        $text = [System.IO.File]::ReadAllText($r.Csv, [System.Text.Encoding]::UTF8)
        $text | Should -Match ([regex]::Escape('"' + $BoName + '"'))
        $text | Should -Match ([regex]::Escape('"' + $EaName + '"'))
        # Mojibake of e acute read as Windows-1252: 0xC3 0xA9.
        $text | Should -Not -Match ([regex]::Escape(([string][char]0xC3) + [char]0xA9))
        $rows = @(Import-Csv -LiteralPath $r.Csv -Encoding UTF8)
        @($rows | Where-Object GroupName -ceq $BoName).Count | Should -Be 1
        @($rows | Where-Object GroupName -ceq $EaName).Count | Should -Be 1
        # labadmin reaches Administrators through Enterprise Admins.
        $adm = @($rows | Where-Object { $_.SamAccountName -eq 'labadmin' -and $_.GroupSid -eq 'S-1-5-32-544' })
        $adm.Count | Should -Be 1
        $adm[0].MembershipPaths | Should -BeExactly ('via ' + $EaName + '; via Admins du domaine')
    }
}

Describe 'GroupName source' {
    It 'is the sAMAccountName, not the CN (builtin group renamed by sAMAccountName only, as on the lab)' {
        Reset-AdStub; Set-LocalisedDirectory -LabBuiltinCn
        $r = Invoke-Sut
        $bo = @($r.Rows | Where-Object GroupSid -eq 'S-1-5-32-551')
        $bo.Count | Should -Be 1
        $bo[0].GroupName | Should -BeExactly $BoName
    }
}

Describe 'CSV columns' {
    BeforeEach { Reset-AdStub; Set-LocalisedDirectory }

    It 'places MemberSid after SamAccountName and GroupSid after GroupName' {
        $r = Invoke-Sut
        $header = (Get-Content -LiteralPath $r.Csv -TotalCount 1).TrimStart([char]0xFEFF)
        $header | Should -BeExactly '"SamAccountName","MemberSid","DisplayName","GroupName","GroupSid","MembershipType","MembershipPaths","PathCount","ObjectClass","Enabled","AdminCount","DistinguishedName"'
    }
}
