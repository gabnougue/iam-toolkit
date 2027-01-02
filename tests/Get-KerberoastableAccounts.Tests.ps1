<#
.SYNOPSIS
    Pester tests for scripts/powershell/Get-KerberoastableAccounts.ps1.

.DESCRIPTION
    Two layers.
      - The pure functions, dot-sourced (the main body does not run):
        ConvertTo-EncryptionTypeLabel on every mask of interest,
        Get-DcOsAssessment, Resolve-DcRc4Posture (the directory can harden the
        declared posture, never soften it), Get-Rc4Exposure and the severity.
      - The script end to end against tests/helpers/ActiveDirectory (the test
        double of the ActiveDirectory module): the seven seeded fixtures under
        the three postures, the warning when a Protected declaration is
        contradicted, the DC listing scoped to the whole domain.

    NOT covered - needs a DC: the real attribute values (operatingSystem*,
    msDS-SupportedEncryptionTypes) as the AD module returns them, and what the
    KDC actually issues (point 5b, lab/sessions/2026-12-rc4-5b.md).

    The functions return single objects or strings, never collections; the tests
    still run under Set-StrictMode -Version 2.0, as the repository convention asks.

    Run from the repository root:
        Invoke-Pester ./tests/Get-KerberoastableAccounts.Tests.ps1 -Output Detailed
    Requires Pester 5 or later.
#>

BeforeAll {
    Set-StrictMode -Version 2.0
    $script:Sut = [System.IO.Path]::Combine($PSScriptRoot, '..', 'scripts', 'powershell', 'Get-KerberoastableAccounts.ps1')
    . $script:Sut
}

Describe 'ConvertTo-EncryptionTypeLabel' {
    It 'decodes <Raw> as <Label>' -ForEach @(
        @{ Raw = 0x04;    Label = 'RC4' }
        @{ Raw = 0x18;    Label = 'AES' }
        @{ Raw = 0x1C;    Label = 'RC4+AES' }
        @{ Raw = 0x24;    Label = 'RC4' }              # RC4 ticket, AES session key
        @{ Raw = 0x20;    Label = 'NoTicketCipher' }   # session-key bit alone
        @{ Raw = 0x3C;    Label = 'RC4+AES' }
        @{ Raw = 0x38;    Label = 'AES' }              # 0x20 does not add RC4
        @{ Raw = 0x10018; Label = 'AES' }              # feature flag ignored
        @{ Raw = 0x10000; Label = 'NoTicketCipher' }
        @{ Raw = 0;       Label = 'NotConfigured' }    # krbtgt
        @{ Raw = $null;   Label = 'NotConfigured' }    # attribute absent
        @{ Raw = 0x07;    Label = 'DES+RC4' }
        @{ Raw = 0x1F;    Label = 'DES+RC4+AES' }
    ) {
        ConvertTo-EncryptionTypeLabel -RawValue $Raw | Should -BeExactly $Label
    }

    It 'grades every RC4 mask without an AES bit as RC4-exposed, even under Protected, whatever 0x20 says' {
        foreach ($raw in 0x04, 0x05, 0x24, 0x10004) {
            $label = ConvertTo-EncryptionTypeLabel -RawValue $raw
            $label | Should -Match 'RC4'
            (Get-Rc4Exposure -EncryptionType $label -DcPosture 'Protected').Exposure | Should -Be 'Exposed'
        }
    }

    It 'grades every RC4 + AES mask from the DC posture, whatever 0x20 says' {
        foreach ($raw in 0x0C, 0x14, 0x1C, 0x2C, 0x3C, 0x1001C) {
            $label = ConvertTo-EncryptionTypeLabel -RawValue $raw
            $label | Should -BeExactly 'RC4+AES'
            (Get-Rc4Exposure -EncryptionType $label -DcPosture 'Unknown').Exposure   | Should -Be 'Exposed'
            (Get-Rc4Exposure -EncryptionType $label -DcPosture 'Protected').Exposure | Should -Be 'NotExposed'
        }
    }
}

Describe 'Get-DcOsAssessment' {
    It '<Os> <Ver> -> <Status>, hardens <Hardens>' -ForEach @(
        @{ Os = 'Windows Server 2022 Datacenter';     Ver = '10.0 (20348)'; Status = 'Covered';      Hardens = $false }
        @{ Os = 'Windows Server 2016 Standard';       Ver = '10.0 (14393)'; Status = 'Covered';      Hardens = $false }
        @{ Os = 'Windows Server 2019 Datacenter';     Ver = '10.0 (17763)'; Status = 'Covered';      Hardens = $false }
        @{ Os = 'Windows Server 2025 Datacenter';     Ver = '10.0 (26100)'; Status = 'Covered';      Hardens = $false }
        @{ Os = 'Windows Server Datacenter';          Ver = '10.0 (25398)'; Status = 'Covered';      Hardens = $false }
        @{ Os = 'Windows Server 2012 R2 Standard';    Ver = '6.3 (9600)';   Status = 'EsuOnly';      Hardens = $false }
        @{ Os = 'Windows Server 2012 Standard';       Ver = '6.2 (9200)';   Status = 'EsuOnly';      Hardens = $false }
        @{ Os = 'Windows Server 2008 R2 Enterprise';  Ver = '6.1 (7601)';   Status = 'OutOfSupport'; Hardens = $true }
        @{ Os = 'Windows Server 2003';                Ver = '5.2 (3790)';   Status = 'OutOfSupport'; Hardens = $true }
        @{ Os = 'Windows Server 2016 Technical Preview'; Ver = '10.0 (10586)'; Status = 'OutOfSupport'; Hardens = $true }
        @{ Os = 'Windows Server Datacenter';          Ver = '10.0 (29999)'; Status = 'NewerBuild';   Hardens = $false }
        @{ Os = 'Samba';                              Ver = '4.19.5';       Status = 'NonWindows';   Hardens = $true }
        @{ Os = '';                                   Ver = '';             Status = 'Unreadable';   Hardens = $false }
        @{ Os = 'Windows Server 2022 Datacenter';     Ver = 'garbage';      Status = 'Unreadable';   Hardens = $false }
    ) {
        $a = Get-DcOsAssessment -OperatingSystem $Os -OperatingSystemVersion $Ver
        $a.Status  | Should -Be $Status
        $a.Hardens | Should -Be $Hardens
    }

    It 'accepts $null for both attributes' {
        (Get-DcOsAssessment -OperatingSystem $null -OperatingSystemVersion $null).Status | Should -Be 'Unreadable'
    }
}

Describe 'Resolve-DcRc4Posture' {
    BeforeAll {
        function New-Dc { param($Name, $Os, $Ver, [bool]$Ro = $false) [pscustomobject]@{ Name = $Name; OperatingSystem = $Os; OperatingSystemVersion = $Ver; IsReadOnly = $Ro } }
        $script:Dc2022 = New-Dc 'DC01' 'Windows Server 2022 Datacenter' '10.0 (20348)'
        $script:Dc2008 = New-Dc 'OLD01' 'Windows Server 2008 R2 Enterprise' '6.1 (7601)' $true
        $script:Dc2012 = New-Dc 'ESU01' 'Windows Server 2012 R2 Standard' '6.3 (9600)'
    }

    It 'keeps <Declared> when every DC is updatable' -ForEach @(
        @{ Declared = 'Unknown' }, @{ Declared = 'Exposed' }, @{ Declared = 'Protected' }
    ) {
        $p = Resolve-DcRc4Posture -Declared $Declared -DomainControllers @($Dc2022)
        $p.Effective | Should -Be $Declared
        $p.DcCount   | Should -Be 1
        @($p.Messages).Count | Should -Be 0
    }

    It 'hardens Unknown to Exposed on an out-of-support DC, RODC included' {
        $p = Resolve-DcRc4Posture -Declared 'Unknown' -DomainControllers @($Dc2022, $Dc2008)
        $p.Effective | Should -Be 'Exposed'
        ($p.Messages -join "`n") | Should -Match 'Unknown hardened to Exposed.*OLD01'
        @($p.Assessments | Where-Object { $_.IsReadOnly }).Count | Should -Be 1
    }

    It 'grades a contradicted Protected declaration Exposed, and says so' {
        $p = Resolve-DcRc4Posture -Declared 'Protected' -DomainControllers @($Dc2022, $Dc2008)
        $p.Effective | Should -Be 'Exposed'
        ($p.Messages -join "`n") | Should -Match '-DcRc4Posture Protected is contradicted by the directory - graded Exposed: OLD01'
    }

    It 'never softens: Exposed stays Exposed, without a message, on an all-updatable domain' {
        (Resolve-DcRc4Posture -Declared 'Exposed' -DomainControllers @($Dc2022)).Effective | Should -Be 'Exposed'
    }

    It 'warns on a 2012 R2 DC (ESU not visible) without changing the posture' {
        $p = Resolve-DcRc4Posture -Declared 'Protected' -DomainControllers @($Dc2022, $Dc2012)
        $p.Effective | Should -Be 'Protected'
        ($p.Messages -join "`n") | Should -Match 'ESU01: .*only with ESU'
    }

    It 'says the directory neither confirms nor contradicts when the listing fails or is empty' {
        foreach ($case in @(@{ Dcs = $null; Failed = $true }, @{ Dcs = @(); Failed = $false })) {
            $p = Resolve-DcRc4Posture -Declared 'Protected' -DomainControllers $case.Dcs -ListingFailed $case.Failed
            $p.Effective | Should -Be 'Protected'
            $p.DcCount   | Should -Be 0
            ($p.Messages -join "`n") | Should -Match 'neither confirmed nor contradicted'
        }
    }
}

Describe 'Get-Rc4Exposure and severity' {
    It '<Enc> under <Posture> -> <Exposure> / <Basis>' -ForEach @(
        @{ Enc = 'NotConfigured';  Posture = 'Unknown';   Exposure = 'Exposed';    Basis = 'DcPosture:Unknown' }
        @{ Enc = 'NotConfigured';  Posture = 'Exposed';   Exposure = 'Exposed';    Basis = 'DcPosture:Exposed' }
        @{ Enc = 'NotConfigured';  Posture = 'Protected'; Exposure = 'NotExposed'; Basis = 'DcPosture:Protected' }
        @{ Enc = 'AES';            Posture = 'Unknown';   Exposure = 'NotExposed'; Basis = 'Attribute' }
        @{ Enc = 'AES';            Posture = 'Exposed';   Exposure = 'NotExposed'; Basis = 'Attribute' }
        @{ Enc = 'RC4';            Posture = 'Protected'; Exposure = 'Exposed';    Basis = 'Attribute' }
        @{ Enc = 'DES+RC4';        Posture = 'Protected'; Exposure = 'Exposed';    Basis = 'Attribute' }
        @{ Enc = 'DES+RC4+AES';    Posture = 'Protected'; Exposure = 'Exposed';    Basis = 'Attribute' }
        # RC4+AES (0x1C) and NoTicketCipher (0x20) follow the posture, like NotConfigured.
        @{ Enc = 'RC4+AES';        Posture = 'Unknown';   Exposure = 'Exposed';    Basis = 'DcPosture:Unknown' }
        @{ Enc = 'RC4+AES';        Posture = 'Exposed';   Exposure = 'Exposed';    Basis = 'DcPosture:Exposed' }
        @{ Enc = 'RC4+AES';        Posture = 'Protected'; Exposure = 'NotExposed'; Basis = 'DcPosture:Protected' }
        @{ Enc = 'NoTicketCipher'; Posture = 'Unknown';   Exposure = 'Exposed';    Basis = 'DcPosture:Unknown' }
        @{ Enc = 'NoTicketCipher'; Posture = 'Exposed';   Exposure = 'Exposed';    Basis = 'DcPosture:Exposed' }
        @{ Enc = 'NoTicketCipher'; Posture = 'Protected'; Exposure = 'NotExposed'; Basis = 'DcPosture:Protected' }
    ) {
        $r = Get-Rc4Exposure -EncryptionType $Enc -DcPosture $Posture
        $r.Exposure | Should -BeExactly $Exposure
        $r.Basis    | Should -BeExactly $Basis
    }

    It 'grades a privileged RC4+AES account Critical under <Posture>, High under Protected' -ForEach @(
        @{ Posture = 'Unknown' }, @{ Posture = 'Exposed' }
    ) {
        $exposed = Get-Rc4Exposure -EncryptionType 'RC4+AES' -DcPosture $Posture
        Get-KerberoastSeverity -Privileged $true -Rc4Exposed ($exposed.Exposure -eq 'Exposed') | Should -Be 'Critical'
        $protected = Get-Rc4Exposure -EncryptionType 'RC4+AES' -DcPosture 'Protected'
        Get-KerberoastSeverity -Privileged $true -Rc4Exposed ($protected.Exposure -eq 'Exposed') | Should -Be 'High'
    }

    It 'grades Critical > High > Medium > Low' {
        Get-KerberoastSeverity -Privileged $true  -Rc4Exposed $true  | Should -Be 'Critical'
        Get-KerberoastSeverity -Privileged $true  -Rc4Exposed $false | Should -Be 'High'
        Get-KerberoastSeverity -Privileged $false -Rc4Exposed $true  | Should -Be 'Medium'
        Get-KerberoastSeverity -Privileged $false -Rc4Exposed $false | Should -Be 'Low'
    }
}

Describe 'End to end on the seeded fixtures (AD test double)' {
    BeforeAll {
        $script:Helpers = [System.IO.Path]::Combine($PSScriptRoot, 'helpers')
        $script:OldPath = $env:PSModulePath
        $env:PSModulePath = $Helpers + [System.IO.Path]::PathSeparator + $env:PSModulePath
        Import-Module ([System.IO.Path]::Combine($Helpers, 'ActiveDirectory', 'ActiveDirectory.psm1')) -Force

        function New-SvcUser {
            param([string]$Sam, [string]$Spn, $Enc, $AdminCount = $null, [int]$Rid)
            [pscustomobject]@{
                SamAccountName = $Sam; DisplayName = $Sam; SID = (New-AdStubSid "S-1-5-21-1-2-3-$Rid")
                servicePrincipalName = @($Spn); 'msDS-SupportedEncryptionTypes' = $Enc
                PasswordLastSet = [datetime]'2026-11-27 12:00:00'; adminCount = $AdminCount; Enabled = $true
                DistinguishedName = "CN=$Sam,OU=Service Accounts,DC=t,DC=local"
            }
        }
        # The seven fixtures of lab/seed-test-users.ps1.
        $script:Fixtures = @(
            New-SvcUser 'svc-backup'   'MSSQLSvc/bkp-sql01.t.local:1433' 0x04 1 1101
            New-SvcUser 'svc-web'      'HTTP/intranet.t.local'           0x04 $null 1102
            New-SvcUser 'svc-modern'   'HTTP/portal.t.local'             0x18 $null 1103
            New-SvcUser 'svc-mixed'    'MSSQLSvc/app-sql01.t.local:1433' 0x1C $null 1104
            New-SvcUser 'svc-default'  'HTTP/legacy-app.t.local'         $null $null 1105
            New-SvcUser 'svc-rc4aes'   'HTTP/keytab-app.t.local'         0x24 $null 1106
            New-SvcUser 'svc-nocipher' 'HTTP/session-only.t.local'       0x20 $null 1107
        )

        function Set-Directory {
            param([object[]]$Dcs)
            Reset-AdStub
            $script:Calls = New-Object System.Collections.Generic.List[hashtable]
            $users = $script:Fixtures
            Set-AdStubHandler 'Get-ADUser' { param($b) $users }.GetNewClosure()
            $dcs = $Dcs
            $calls = $script:Calls
            Set-AdStubHandler 'Get-ADComputer' { param($b) $calls.Add($b); $dcs }.GetNewClosure()
        }

        $script:Dc2022 = [pscustomobject]@{ Name = 'DC01'; operatingSystem = 'Windows Server 2022 Datacenter'; operatingSystemVersion = '10.0 (20348)'; userAccountControl = 0x82000 }
        $script:Rodc2008 = [pscustomobject]@{ Name = 'RODC01'; operatingSystem = 'Windows Server 2008 R2 Enterprise'; operatingSystemVersion = '6.1 (7601)'; userAccountControl = 0x04001000 }

        function Invoke-Kerb {
            param([hashtable]$Params = @{})
            $out = Join-Path $TestDrive ('kerb-{0}.csv' -f [guid]::NewGuid())
            $warnings = $null
            $all = @(& $script:Sut @Params -OutputPath $out -WarningVariable warnings -WarningAction SilentlyContinue 6>&1)
            $map = @{}
            foreach ($row in @($all | Where-Object { $_ -isnot [System.Management.Automation.InformationRecord] })) {
                $map[$row.SamAccountName] = '{0}|{1}|{2}|{3}' -f $row.Severity, $row.EncryptionType, $row.Rc4Exposure, $row.Rc4Basis
            }
            @{
                Map      = $map
                Csv      = @(Import-Csv -LiteralPath $out)
                Info     = (@($all | Where-Object { $_ -is [System.Management.Automation.InformationRecord] } | ForEach-Object { [string]$_.MessageData }) -join "`n")
                Warnings = (@($warnings | ForEach-Object { [string]$_ }) -join "`n")
            }
        }
    }

    AfterAll {
        $env:PSModulePath = $script:OldPath
        Remove-Module ActiveDirectory -ErrorAction SilentlyContinue
    }

    It 'grades the seven fixtures under the default posture (Unknown)' {
        Set-Directory @($Dc2022)
        $r = Invoke-Kerb
        $r.Map.Count | Should -Be 7
        $r.Map['svc-backup']   | Should -Be 'Critical|RC4|Exposed|Attribute'
        $r.Map['svc-web']      | Should -Be 'Medium|RC4|Exposed|Attribute'
        $r.Map['svc-mixed']    | Should -Be 'Medium|RC4+AES|Exposed|DcPosture:Unknown'
        $r.Map['svc-rc4aes']   | Should -Be 'Medium|RC4|Exposed|Attribute'
        $r.Map['svc-nocipher'] | Should -Be 'Medium|NoTicketCipher|Exposed|DcPosture:Unknown'
        $r.Map['svc-default']  | Should -Be 'Medium|NotConfigured|Exposed|DcPosture:Unknown'
        $r.Map['svc-modern']   | Should -Be 'Low|AES|NotExposed|Attribute'
        $r.Info | Should -Match 'DC RC4 posture: declared Unknown, effective Unknown \(1 DC\(s\) read from the directory\)\.'
        $r.Warnings | Should -BeNullOrEmpty
    }

    It 'grades under -DcRc4Posture Exposed exactly like Unknown, basis aside' {
        Set-Directory @($Dc2022)
        $r = Invoke-Kerb @{ DcRc4Posture = 'Exposed' }
        $r.Map['svc-mixed']    | Should -Be 'Medium|RC4+AES|Exposed|DcPosture:Exposed'
        $r.Map['svc-nocipher'] | Should -Be 'Medium|NoTicketCipher|Exposed|DcPosture:Exposed'
        $r.Map['svc-default']  | Should -Be 'Medium|NotConfigured|Exposed|DcPosture:Exposed'
        $r.Map['svc-web']      | Should -Be 'Medium|RC4|Exposed|Attribute'
        @($r.Csv | Where-Object Severity -eq 'Medium').Count | Should -Be 5
    }

    It 'moves svc-default, svc-mixed and svc-nocipher to Low under -DcRc4Posture Protected' {
        Set-Directory @($Dc2022)
        $r = Invoke-Kerb @{ DcRc4Posture = 'Protected' }
        $r.Map['svc-backup']   | Should -Be 'Critical|RC4|Exposed|Attribute'
        $r.Map['svc-default']  | Should -Be 'Low|NotConfigured|NotExposed|DcPosture:Protected'
        $r.Map['svc-mixed']    | Should -Be 'Low|RC4+AES|NotExposed|DcPosture:Protected'
        $r.Map['svc-nocipher'] | Should -Be 'Low|NoTicketCipher|NotExposed|DcPosture:Protected'
        $r.Map['svc-rc4aes']   | Should -Be 'Medium|RC4|Exposed|Attribute'
        $r.Map['svc-web']      | Should -Be 'Medium|RC4|Exposed|Attribute'
        $r.Map['svc-modern']   | Should -Be 'Low|AES|NotExposed|Attribute'
        @($r.Csv | Where-Object Severity -eq 'Medium').Count | Should -Be 2   # web, rc4aes
        @($r.Csv | Where-Object Severity -eq 'Low').Count    | Should -Be 4   # default, mixed, nocipher, modern
    }

    It 'keeps svc-default Medium when an old RODC contradicts Protected, with a warning' {
        Set-Directory @($Dc2022, $Rodc2008)
        $r = Invoke-Kerb @{ DcRc4Posture = 'Protected' }
        $r.Map['svc-default'] | Should -Be 'Medium|NotConfigured|Exposed|DcPosture:Exposed'
        $r.Map['svc-mixed']   | Should -Be 'Medium|RC4+AES|Exposed|DcPosture:Exposed'
        $r.Warnings | Should -Match 'Protected is contradicted by the directory - graded Exposed: RODC01'
        $r.Info     | Should -Match 'declared Protected, effective Exposed \(2 DC\(s\)'
    }

    It 'lists the DCs domain-wide, writable and read-only, whatever -SearchBase says' {
        Set-Directory @($Dc2022)
        $null = Invoke-Kerb @{ SearchBase = 'OU=Service Accounts,DC=t,DC=local' }
        $script:Calls.Count | Should -Be 1
        $script:Calls[0].ContainsKey('SearchBase') | Should -BeFalse
        $script:Calls[0].LDAPFilter | Should -BeExactly '(|(userAccountControl:1.2.840.113556.1.4.803:=8192)(userAccountControl:1.2.840.113556.1.4.803:=67108864))'
    }

    It 'writes Rc4Exposure and Rc4Basis right after SupportedEncryptionTypesRaw' {
        Set-Directory @($Dc2022)
        $r = Invoke-Kerb
        @($r.Csv[0].PSObject.Properties.Name)[4..7] -join ',' | Should -BeExactly 'EncryptionType,SupportedEncryptionTypesRaw,Rc4Exposure,Rc4Basis'
    }

    It 'sorts Critical first, Low last' {
        Set-Directory @($Dc2022)
        $r = Invoke-Kerb
        $r.Csv[0].SamAccountName  | Should -Be 'svc-backup'
        $r.Csv[-1].SamAccountName | Should -Be 'svc-modern'
    }
}
