<#
.SYNOPSIS
    Pester tests for lab/Set-LabLocalizedGroupNames.ps1.

.DESCRIPTION
    The lab helper runs end to end against tests/helpers/ActiveDirectory, the test
    double of the ActiveDirectory module. Rename-ADObject in the double refuses an
    object whose systemFlags carry FLAG_DOMAIN_DISALLOW_RENAME, as the DC did on
    lab.local on 3-Dec-2026 for Backup Operators (systemFlags 0x8C000000).

    Covered: the four renames (CN included for the CN=Users groups, sAMAccountName
    only for the builtin group), the "CN locked by systemFlags" message, the
    idempotency in both directions, the repair of a half-renamed state, the refusal
    outside the forest root.

    Not covered here: the real Get-ADGroup -Properties systemFlags and the real
    rename of an accented / apostrophe CN - measured on lab.local on 3-Dec-2026
    (see the script's .NOTES).

    Run from the repository root:
        Invoke-Pester ./tests/Set-LabLocalizedGroupNames.Tests.ps1 -Output Detailed
    Requires Pester 5 or later.
#>

BeforeAll {
    $script:DaName = 'Admins du domaine'
    $script:BoName = 'Op{0}rateurs de sauvegarde' -f [char]0xE9
    $script:EaName = 'Administrateurs de l{0}entreprise' -f [char]0x27
    $script:SaName = 'Administrateurs du sch{0}ma' -f [char]0xE9
    $script:Helpers = [System.IO.Path]::Combine($PSScriptRoot, 'helpers')
    $script:OldPath = $env:PSModulePath
    $env:PSModulePath = $Helpers + [System.IO.Path]::PathSeparator + $env:PSModulePath
    Import-Module ([System.IO.Path]::Combine($Helpers, 'ActiveDirectory', 'ActiveDirectory.psm1')) -Force
    $script:Sut = [System.IO.Path]::Combine($PSScriptRoot, '..', 'lab', 'Set-LabLocalizedGroupNames.ps1')

    function New-Group {
        param([string]$Name, [string]$Sid, [string]$Container, $SystemFlags)
        $o = [pscustomobject]@{
            ObjectClass = 'group'; Name = $Name; SamAccountName = $Name
            DistinguishedName = "CN=$Name,$Container"
            SID = (New-AdStubSid $Sid); ObjectGUID = [guid]::NewGuid()
        }
        if ($null -ne $SystemFlags) { $o | Add-Member -NotePropertyName systemFlags -NotePropertyValue $SystemFlags }
        $o
    }

    function Set-EnglishDirectory {
        # systemFlags as AD returns it: a signed Int32, 0x8C000000 = -1946157056.
        $script:Groups = @{
            DA = New-Group 'Domain Admins'     'S-1-5-21-1-2-3-512' 'CN=Users,DC=t,DC=local'
            BO = New-Group 'Backup Operators'  'S-1-5-32-551'       'CN=Builtin,DC=t,DC=local' -SystemFlags ([int]-1946157056)
            EA = New-Group 'Enterprise Admins' 'S-1-5-21-1-2-3-519' 'CN=Users,DC=t,DC=local'
            SA = New-Group 'Schema Admins'     'S-1-5-21-1-2-3-518' 'CN=Users,DC=t,DC=local'
        }
        Set-AdStubDirectory @($Groups.DA, $Groups.BO, $Groups.EA, $Groups.SA)
    }

    function Invoke-Sut {
        param([hashtable]$Params = @{})
        $all = @(& $script:Sut @Params -Force 6>&1)
        @{
            Result = @($all | Where-Object { $_ -is [pscustomobject] -and $_.PSObject.Properties['Renamed'] })[0]
            Host   = (@($all | Where-Object { $_ -is [System.Management.Automation.InformationRecord] } | ForEach-Object { [string]$_ }) -join "`n")
        }
    }
}

AfterAll {
    $env:PSModulePath = $script:OldPath
    Remove-Module ActiveDirectory -ErrorAction SilentlyContinue
}

Describe 'Localise' {
    BeforeEach { Reset-AdStub; Set-EnglishDirectory }

    It 'renames the four groups, CN included except on the builtin group' {
        $r = Invoke-Sut
        $r.Result.Renamed   | Should -Be 4
        $r.Result.Unchanged | Should -Be 0
        $Groups.DA.SamAccountName    | Should -BeExactly $DaName
        $Groups.DA.Name              | Should -BeExactly $DaName
        $Groups.EA.DistinguishedName | Should -BeExactly ('CN={0},CN=Users,DC=t,DC=local' -f $EaName)
        $Groups.SA.SamAccountName    | Should -BeExactly $SaName
        $Groups.SA.DistinguishedName | Should -BeExactly ('CN={0},CN=Users,DC=t,DC=local' -f $SaName)
        $Groups.BO.SamAccountName    | Should -BeExactly $BoName
        $Groups.BO.Name              | Should -BeExactly 'Backup Operators'
        $Groups.BO.DistinguishedName | Should -BeExactly 'CN=Backup Operators,CN=Builtin,DC=t,DC=local'
    }

    It 'announces the CN lock for the builtin group only, and reports the scope' {
        $r = Invoke-Sut
        $r.Host | Should -Match ([regex]::Escape('S-1-5-32-551: CN locked by systemFlags (0x8C000000): sAMAccountName only.'))
        @([regex]::Matches($r.Host, 'CN locked by systemFlags')).Count | Should -Be 1
        $bo = @($r.Result.Groups | Where-Object Sid -eq 'S-1-5-32-551')
        $bo[0].Scope | Should -Be 'SamAccountNameOnly'
        @($r.Result.Groups | Where-Object Scope -eq 'Full').Count | Should -Be 3
    }

    It 'is idempotent: second run Unchanged = 4' {
        $null = Invoke-Sut
        $r = Invoke-Sut
        $r.Result.Renamed   | Should -Be 0
        $r.Result.Unchanged | Should -Be 4
    }
}

Describe 'Revert' {
    BeforeEach { Reset-AdStub; Set-EnglishDirectory }

    It 'restores the English names, then Unchanged = 4' {
        $null = Invoke-Sut
        $r = Invoke-Sut @{ Revert = $true }
        $r.Result.Renamed | Should -Be 4
        $Groups.DA.Name           | Should -BeExactly 'Domain Admins'
        $Groups.BO.SamAccountName | Should -BeExactly 'Backup Operators'
        $Groups.EA.SamAccountName | Should -BeExactly 'Enterprise Admins'
        $Groups.SA.Name           | Should -BeExactly 'Schema Admins'
        $r = Invoke-Sut @{ Revert = $true }
        $r.Result.Unchanged | Should -Be 4
    }

    It 'repairs a half-renamed group (sAMAccountName changed, CN not)' {
        # State left on lab.local by the failed first run of 3-Dec-2026, and the
        # same split on a CN=Users group.
        $Groups.BO.SamAccountName = $BoName
        $Groups.DA.SamAccountName = $DaName
        $r = Invoke-Sut @{ Revert = $true }
        $r.Result.Renamed   | Should -Be 2
        $r.Result.Unchanged | Should -Be 2
        $Groups.BO.SamAccountName | Should -BeExactly 'Backup Operators'
        $Groups.DA.SamAccountName | Should -BeExactly 'Domain Admins'
        $Groups.DA.Name           | Should -BeExactly 'Domain Admins'
    }
}

Describe 'Safety' {
    BeforeEach { Reset-AdStub; Set-EnglishDirectory }

    It 'refuses a domain that is not the forest root' {
        Set-AdStubHandler 'Get-ADForest' { param($b) [pscustomobject]@{ Name = 'root.local'; RootDomain = 'root.local'; Domains = @('root.local', 't.local') } }
        { & $script:Sut -Force 6>$null } | Should -Throw '*is not the forest root*'
        $Groups.DA.Name | Should -BeExactly 'Domain Admins'
    }
}
