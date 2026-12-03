<#
.SYNOPSIS
    Pester tests for the CSV contract of the four historical detection scripts:
    Get-InactiveUsers, Get-PrivilegedUsers, Get-PasswordNeverExpires and
    Get-KerberoastableAccounts.

.DESCRIPTION
    Each script must always write its CSV: the header line only when it finds
    nothing, with the same columns as a populated report. Get-CorrelatedRisks.ps1
    relies on it - a missing file is Unknown, a header-only file is zero findings.

    The scripts run end to end against tests/helpers/ActiveDirectory, a test double
    of the ActiveDirectory module (in-memory directory, no domain controller). What
    this does NOT cover: Windows PowerShell 5.1 itself (encoding, BOM, .Count on
    scalars) and the real cmdlets' output - both measured on lab.local on
    3-Dec-2026 (one zero-result run per detector, see each script's .NOTES).

    Column reference: the header of each sample result in outputs/sample-results/,
    produced on lab.local. A drift guard compares the properties of the objects a
    script emits with the header of the CSV it writes, so a column added to the
    rows but not to $COLUMNS fails here instead of disappearing from the report.

    Run from the repository root:
        Invoke-Pester ./tests/Detectors.EmptyResult.Tests.ps1 -Output Detailed
    Requires Pester 5 or later.
#>

BeforeDiscovery {
    $script:Detectors = @(
        @{ Name = 'Get-InactiveUsers';          Sample = 'inactive-users.csv' }
        @{ Name = 'Get-PrivilegedUsers';        Sample = 'privileged-users.csv' }
        @{ Name = 'Get-PasswordNeverExpires';   Sample = 'password-never-expires.csv' }
        @{ Name = 'Get-KerberoastableAccounts'; Sample = 'kerberoastable-accounts.csv' }
    )
}

BeforeAll {
    $script:Root     = [System.IO.Path]::Combine($PSScriptRoot, '..')
    $script:Helpers  = [System.IO.Path]::Combine($PSScriptRoot, 'helpers')
    $script:OldPath  = $env:PSModulePath
    $env:PSModulePath = $Helpers + [System.IO.Path]::PathSeparator + $env:PSModulePath
    Import-Module ([System.IO.Path]::Combine($Helpers, 'ActiveDirectory', 'ActiveDirectory.psm1')) -Force

    function Get-Sut { param([string]$Name) [System.IO.Path]::Combine($script:Root, 'scripts', 'powershell', "$Name.ps1") }

    function Get-SampleHeader {
        param([string]$File)
        $line = Get-Content -LiteralPath ([System.IO.Path]::Combine($script:Root, 'outputs', 'sample-results', $File)) -TotalCount 1
        ([string]$line).TrimStart([char]0xFEFF)
    }

    function Test-Bom {
        param([string]$Path)
        $b = [System.IO.File]::ReadAllBytes($Path)
        $b.Length -ge 3 -and $b[0] -eq 0xEF -and $b[1] -eq 0xBB -and $b[2] -eq 0xBF
    }

    # Runs a detector; returns the emitted rows and the Write-Host lines apart.
    function Invoke-Detector {
        param([string]$Name, [hashtable]$Params)
        $all  = @(& (Get-Sut $Name) @Params -WarningAction SilentlyContinue 6>&1)
        $info = @($all | Where-Object { $_ -is [System.Management.Automation.InformationRecord] } | ForEach-Object { [string]$_.MessageData })
        $rows = @($all | Where-Object { $_ -isnot [System.Management.Automation.InformationRecord] })
        @{ Rows = $rows; Info = $info }
    }

    $script:Group = [pscustomobject]@{
        ObjectClass = 'group'; Name = 'Print Operators'; SamAccountName = 'Print Operators'
        DistinguishedName = 'CN=Print Operators,CN=Builtin,DC=t,DC=local'
        SID = (New-AdStubSid 'S-1-5-32-550'); member = @()
    }
    $script:Member = [pscustomobject]@{
        ObjectClass = 'user'; Name = 'jdoe'; SamAccountName = 'jdoe'; DisplayName = 'J Doe'
        DistinguishedName = 'CN=jdoe,OU=IT,DC=t,DC=local'; SID = (New-AdStubSid 'S-1-5-21-1-2-3-1105')
        userAccountControl = 0x200; adminCount = 1
    }

    # Per detector: extra parameters, and how to make the directory return 0 or 1
    # finding.
    $script:Setup = @{
        'Get-InactiveUsers' = @{
            Params = @{}
            Empty  = { Set-AdStubHandler 'Get-ADUser' { } }
            One    = {
                Set-AdStubHandler 'Get-ADUser' {
                    [pscustomobject]@{
                        SamAccountName = 'jdoe'; DisplayName = 'J Doe'; ObjectClass = 'user'
                        PasswordLastSet = [datetime]'2025-01-01'; whenCreated = [datetime]'2020-01-01'
                        Enabled = $true; adminCount = $null; LastLogonDate = $null
                        DistinguishedName = 'CN=jdoe,OU=IT,DC=t,DC=local'
                    }
                }
            }
        }
        'Get-PrivilegedUsers' = @{
            Params = @{ Groups = @('Print Operators') }
            Empty  = { Set-AdStubDirectory @($script:Group) }
            One    = {
                $g = $script:Group.PSObject.Copy()
                $g.member = @($script:Member.DistinguishedName)
                Set-AdStubDirectory @($g, $script:Member)
            }
        }
        'Get-PasswordNeverExpires' = @{
            Params = @{}
            Empty  = { Set-AdStubHandler 'Get-ADObject' { } }
            One    = {
                Set-AdStubHandler 'Get-ADObject' {
                    [pscustomobject]@{
                        SamAccountName = 'svc-x'; DisplayName = 'svc-x'; ObjectClass = 'user'
                        userAccountControl = 0x10200; pwdLastSet = ([datetime]'2025-01-01').ToFileTime()
                        adminCount = $null; DistinguishedName = 'CN=svc-x,OU=Service Accounts,DC=t,DC=local'
                    }
                }
            }
        }
        'Get-KerberoastableAccounts' = @{
            Params = @{}
            Empty  = { Set-AdStubHandler 'Get-ADUser' { } }
            One    = {
                Set-AdStubHandler 'Get-ADUser' {
                    [pscustomobject]@{
                        SamAccountName = 'svc-web'; DisplayName = 'svc-web'
                        SID = (New-AdStubSid 'S-1-5-21-1-2-3-1106')
                        servicePrincipalName = @('HTTP/intranet.t.local')
                        'msDS-SupportedEncryptionTypes' = 4
                        PasswordLastSet = [datetime]'2025-01-01'; adminCount = $null; Enabled = $true
                        DistinguishedName = 'CN=svc-web,OU=Service Accounts,DC=t,DC=local'
                    }
                }
            }
        }
    }
}

AfterAll {
    $env:PSModulePath = $script:OldPath
    Remove-Module ActiveDirectory -ErrorAction SilentlyContinue
}

Describe '<Name> - CSV on zero and one result' -ForEach $Detectors {
    BeforeEach { Reset-AdStub }

    It 'writes a header-only CSV on zero results, with the columns of the lab report' {
        & $Setup[$Name].Empty
        $out = Join-Path $TestDrive "$Name-empty.csv"
        $r = Invoke-Detector $Name ($Setup[$Name].Params + @{ OutputPath = $out })

        $r.Rows.Count | Should -Be 0
        Test-Path -LiteralPath $out | Should -BeTrue
        $lines = @(Get-Content -LiteralPath $out | Where-Object { $_ -ne '' })
        $lines.Count | Should -Be 1
        $lines[0].TrimStart([char]0xFEFF) | Should -BeExactly (Get-SampleHeader $Sample)
        @(Import-Csv -LiteralPath $out).Count | Should -Be 0
        ($r.Info -join "`n") | Should -Match ('0 result\(s\)\. Header-only CSV written to: ' + [regex]::Escape($out))
    }

    It 'writes the same header, from the same column list, on one result' {
        & $Setup[$Name].Empty
        $empty = Join-Path $TestDrive "$Name-empty2.csv"
        $null = Invoke-Detector $Name ($Setup[$Name].Params + @{ OutputPath = $empty })

        Reset-AdStub
        & $Setup[$Name].One
        $out = Join-Path $TestDrive "$Name-one.csv"
        $r = Invoke-Detector $Name ($Setup[$Name].Params + @{ OutputPath = $out })

        $r.Rows.Count | Should -Be 1
        $header = (Get-Content -LiteralPath $out -TotalCount 1).TrimStart([char]0xFEFF)
        $header | Should -BeExactly (Get-SampleHeader $Sample)
        @(Import-Csv -LiteralPath $out).Count | Should -Be 1
        # Drift guard: every property of the emitted row is a column of the CSV.
        ('"' + (@($r.Rows[0].PSObject.Properties.Name) -join '","') + '"') | Should -BeExactly $header
        # Same encoding on both paths (UTF-8; BOM on 5.1, none on 7).
        (Test-Bom $out) | Should -Be (Test-Bom $empty)
        ($r.Info -join "`n") | Should -Match '^Found 1 '
    }
}
