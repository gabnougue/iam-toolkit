<#
.SYNOPSIS
    Pester tests for scripts/powershell/Get-CorrelatedRisks.ps1.

.DESCRIPTION
    Covers, on small synthetic CSVs, the cases the lab sample results do not
    exercise: R3 (discriminating inactivity), R4 (privileged AES-only SPN), R9
    (adminCount orphan), a missing input CSV, header-only inputs (zero findings,
    read as False / None, never Unknown), the inactivity ratio at 0 rows,
    TotalEnabledAccounts omitted, plus case-insensitive account matching.
    PrivilegeLevel by GroupSid: the SID -> privilege table, localised group names,
    the fallback on GroupName (with its warning) for a CSV without the GroupSid
    column. The lab case itself (17 rows) is checked against
    outputs/sample-results/.

    Run from the repository root:
        Invoke-Pester ./tests/Get-CorrelatedRisks.Tests.ps1 -Output Detailed

    Requires Pester 5 or later (written against Pester 5 syntax: BeforeAll,
    Should -Be). Windows PowerShell 5.1 ships Pester 3.4, under which these tests
    do not run as is - a limit of the bundled test framework, not of the script.
    On 5.1, either install a current Pester for the user:
        Install-Module Pester -MinimumVersion 5.0 -Scope CurrentUser -Force -SkipPublisherCheck
    or validate the script by running it on outputs/sample-results/ with
    -TotalEnabledAccounts 36 and checking the 17 rows (see the Validation status
    of the script). No ActiveDirectory module, no directory access.
#>

BeforeAll {
    $script:Sut = [System.IO.Path]::Combine($PSScriptRoot, '..', 'scripts', 'powershell', 'Get-CorrelatedRisks.ps1')

    $script:PrivHeader = '"SamAccountName","DisplayName","GroupName","MembershipType","MembershipPaths","PathCount","ObjectClass","Enabled","AdminCount","DistinguishedName"'
    $script:PneHeader  = '"SamAccountName","DisplayName","ObjectClass","Enabled","PasswordLastSet","PasswordAge","AdminCount","OU","DistinguishedName"'
    $script:KerbHeader = '"Severity","SamAccountName","DisplayName","ServicePrincipalName","EncryptionType","SupportedEncryptionTypesRaw","PasswordAge","PasswordLastSet","AdminCount","Enabled","OU","DistinguishedName"'
    $script:InacHeader = '"SamAccountName","DisplayName","ObjectClass","LastLogon","PasswordLastSet","WhenCreated","Enabled","AdminCount","OU","DistinguishedName"'

    function New-PrivRow { param($Sam, $Group) '"{0}","{0}","{1}","Direct","Direct","1","user","True","1","CN={0},DC=t,DC=local"' -f $Sam, $Group }
    function New-PneRow  { param($Sam, $AdminCount = '') '"{0}","{0}","user","True","2026-01-01 00:00:00","300","{1}","DC=t,DC=local","CN={0},DC=t,DC=local"' -f $Sam, $AdminCount }
    function New-KerbRow { param($Sam, $Enc) '"Low","{0}","{0}","HTTP/{0}.t.local","{1}","","300","2026-01-01 00:00:00","","True","DC=t,DC=local","CN={0},DC=t,DC=local"' -f $Sam, $Enc }
    function New-InacRow { param($Sam, $AdminCount = '') '"{0}","{0}","user","Never","2026-01-01 00:00:00","2025-01-01 00:00:00","True","{1}","DC=t,DC=local","CN={0},DC=t,DC=local"' -f $Sam, $AdminCount }

    # Writes the four CSVs into a fresh folder and returns their paths. Pass $null
    # for a file to leave it absent.
    function New-Fixture {
        param([string]$Name, [string[]]$Priv = @(), [string[]]$Pne = @(), [string[]]$Kerb = @(), [string[]]$Inac = @(),
              [switch]$NoPriv, [switch]$NoPne, [switch]$NoKerb, [switch]$NoInac)
        $dir = Join-Path $TestDrive $Name
        New-Item -ItemType Directory -Path $dir -Force | Out-Null
        $p = @{
            PrivilegedCsv     = Join-Path $dir 'privileged-users.csv'
            PneCsv            = Join-Path $dir 'password-never-expires.csv'
            KerberoastableCsv = Join-Path $dir 'kerberoastable-accounts.csv'
            InactiveCsv       = Join-Path $dir 'inactive-users.csv'
            OutputPath        = Join-Path $dir 'correlated.csv'
        }
        if (-not $NoPriv) { Set-Content -LiteralPath $p.PrivilegedCsv     -Value (@($PrivHeader) + $Priv) }
        if (-not $NoPne)  { Set-Content -LiteralPath $p.PneCsv            -Value (@($PneHeader)  + $Pne) }
        if (-not $NoKerb) { Set-Content -LiteralPath $p.KerberoastableCsv -Value (@($KerbHeader) + $Kerb) }
        if (-not $NoInac) { Set-Content -LiteralPath $p.InactiveCsv       -Value (@($InacHeader) + $Inac) }
        return $p
    }

    function Invoke-Sut {
        param([hashtable]$Params)
        $warnings = $null
        $rows = @(& $script:Sut @Params -WarningVariable warnings -WarningAction SilentlyContinue 6>$null)
        return @{ Rows = $rows; Warnings = @($warnings | ForEach-Object { [string]$_ }) }
    }
}

Describe 'Lab sample results (outputs/sample-results/)' {
    It 'produces the 19 expected rows with the expected rules' {
        $out = Join-Path $TestDrive 'lab.csv'
        $r = Invoke-Sut @{ TotalEnabledAccounts = 36; OutputPath = $out }
        # 19 rows since the kerberoastable sample of 2-Jan-2027 (-DcRc4Posture
        # Protected, 7 rows): svc-rc4aes and svc-nocipher added, svc-default and
        # svc-mixed moved from R6 to R7.
        $r.Rows.Count | Should -Be 19
        $map = @{}
        foreach ($row in $r.Rows) { $map[$row.SamAccountName] = '{0}|{1}' -f $row.Severity, $row.RulesTriggered }
        $map['svc-backup']      | Should -Be 'Critical|R1; R2'
        $map['svc-legacy']      | Should -Be 'Critical|R2'
        $map['svc-sql']         | Should -Be 'Critical|R2'
        $map['sysadmin-legacy'] | Should -Be 'Critical|R2'
        $map['aceo']            | Should -Be 'Medium|R5'
        foreach ($samR6 in 'svc-web', 'svc-rc4aes') { $map[$samR6] | Should -Be 'Medium|R6' }
        foreach ($samR7 in 'svc-default', 'svc-mixed', 'svc-modern', 'svc-nocipher') { $map[$samR7] | Should -Be 'Low|R7' }
        foreach ($s in 'alopez', 'ccfo', 'pkim', 'rmills', 'svc-monitor') { $map[$s] | Should -Be 'Low|R8' }
        foreach ($s in 'jadams', 'mlefevre', 'labadmin') { $map[$s] | Should -Be 'Info|R10' }
        # Sample results: 35 inactive rows, 36 enabled user accounts.
        ($r.Warnings -join "`n") | Should -Match 'Inactivity criterion ignored: it covers 97\.2 %'
        ($r.Warnings -join "`n") | Should -Not -Match 'do not describe the same scope'
        # privileged-users.csv regenerated on 3-Dec-2026 with GroupSid: classification
        # by SID, same rows and rules as by name (the fallback is tested below).
        ($r.Warnings -join "`n") | Should -Not -Match 'GroupSid column missing'
        ($r.Warnings -join "`n") | Should -Not -Match 'not in the privilege table'
    }
}

Describe 'PrivilegeLevel by GroupSid' {
    BeforeAll {
        $script:PrivSidHeader = '"SamAccountName","MemberSid","DisplayName","GroupName","GroupSid","MembershipType","MembershipPaths","PathCount","ObjectClass","Enabled","AdminCount","DistinguishedName"'
        function New-PrivSidRow { param($Sam, $Group, $Sid) '"{0}","S-1-5-21-9-9-9-1001","{0}","{1}","{2}","Direct","Direct","1","user","True","1","CN={0},DC=t,DC=local"' -f $Sam, $Group, $Sid }
        # Fixture with the v1.5 privileged-users.csv header (GroupSid present).
        function New-SidFixture {
            param([string]$Name, [string[]]$Priv)
            $f = New-Fixture -Name $Name
            Set-Content -LiteralPath $f.PrivilegedCsv -Value (@($PrivSidHeader) + $Priv)
            return $f
        }
    }

    It 'maps <Sid> to <Tier> whatever the group name' -ForEach @(
        @{ Sid = 'S-1-5-32-544';            Tier = 'DomainEquivalent' }   # Administrators
        @{ Sid = 'S-1-5-32-548';            Tier = 'Operator' }           # Account Operators
        @{ Sid = 'S-1-5-32-549';            Tier = 'DomainEquivalent' }   # Server Operators
        @{ Sid = 'S-1-5-32-550';            Tier = 'DomainEquivalent' }   # Print Operators
        @{ Sid = 'S-1-5-32-551';            Tier = 'DomainEquivalent' }   # Backup Operators
        @{ Sid = 'S-1-5-21-11-22-33-512';   Tier = 'DomainEquivalent' }   # Domain Admins
        @{ Sid = 'S-1-5-21-11-22-33-517';   Tier = 'Operator' }           # Cert Publishers
        @{ Sid = 'S-1-5-21-11-22-33-518';   Tier = 'DomainEquivalent' }   # Schema Admins
        @{ Sid = 'S-1-5-21-11-22-33-519';   Tier = 'DomainEquivalent' }   # Enterprise Admins
        @{ Sid = 'S-1-5-21-11-22-33-520';   Tier = 'Operator' }           # Group Policy Creator Owners
        @{ Sid = 'S-1-5-21-11-22-33-526';   Tier = 'DomainEquivalent' }   # Key Admins
        @{ Sid = 'S-1-5-21-11-22-33-527';   Tier = 'DomainEquivalent' }   # Enterprise Key Admins
    ) {
        $f = New-SidFixture -Name ('sid' + ($Sid -replace '\W', '')) -Priv (New-PrivSidRow 'acct' 'Groupe localise' $Sid)
        $r = Invoke-Sut ($f + @{ TotalEnabledAccounts = 100 })
        $r.Rows.Count | Should -Be 1
        $r.Rows[0].PrivilegeLevel | Should -Be $Tier
        $all = $r.Warnings -join "`n"
        $all | Should -Not -Match 'GroupSid column missing'
        $all | Should -Not -Match 'not in the privilege table'
    }

    It 'grades localised names by SID: Admins du domaine (512) DomainEquivalent, Operateurs de sauvegarde (551) R2, accent kept' {
        # Real French names: e acute built with [char]0xE9 (this file stays ASCII), and
        # an apostrophe, which must survive CSV quoting.
        $bo = 'Op{0}rateurs de sauvegarde' -f [char]0xE9
        $ea = 'Administrateurs de l{0}entreprise' -f [char]0x27
        $f = New-SidFixture -Name 'localised' -Priv @(
            (New-PrivSidRow 'jadams'  'Admins du domaine' 'S-1-5-21-1-2-3-512'),
            (New-PrivSidRow 'svc-sql' $bo                 'S-1-5-32-551'),
            (New-PrivSidRow 'labadmin' $ea                'S-1-5-21-1-2-3-519'))
        Set-Content -LiteralPath $f.PneCsv -Value @($PneHeader, (New-PneRow 'svc-sql' '1'))
        $r = Invoke-Sut ($f + @{ TotalEnabledAccounts = 100 })
        $map = @{}
        foreach ($row in $r.Rows) { $map[$row.SamAccountName] = $row }
        $map['jadams'].PrivilegeLevel    | Should -Be 'DomainEquivalent'
        $map['jadams'].RulesTriggered    | Should -Be 'R10'
        $map['jadams'].PrivilegedGroups  | Should -BeExactly 'Admins du domaine'
        $map['svc-sql'].RulesTriggered   | Should -Be 'R2'
        $map['svc-sql'].Severity         | Should -Be 'Critical'
        $map['svc-sql'].PrivilegedGroups | Should -BeExactly $bo
        $map['labadmin'].PrivilegeLevel  | Should -Be 'DomainEquivalent'
        $map['labadmin'].PrivilegedGroups | Should -BeExactly $ea
        ($r.Warnings -join "`n") | Should -Not -Match 'not in the privilege table'
    }

    It 'classifies DnsAdmins by name: it has no fixed RID' {
        $f = New-SidFixture -Name 'dnsadmins' -Priv (New-PrivSidRow 'dnsop' 'DnsAdmins' 'S-1-5-21-1-2-3-1101')
        $r = Invoke-Sut ($f + @{ TotalEnabledAccounts = 100 })
        $r.Rows[0].PrivilegeLevel | Should -Be 'DomainEquivalent'
        ($r.Warnings -join "`n") | Should -Not -Match 'not in the privilege table'
    }

    It 'does not trust an English name carried by an unknown SID: Operator, with a warning' {
        $f = New-SidFixture -Name 'fakeda' -Priv (New-PrivSidRow 'x' 'Domain Admins' 'S-1-5-21-1-2-3-1500')
        $r = Invoke-Sut ($f + @{ TotalEnabledAccounts = 100 })
        $r.Rows[0].PrivilegeLevel | Should -Be 'Operator'
        ($r.Warnings -join "`n") | Should -Match "group 'Domain Admins \(S-1-5-21-1-2-3-1500\)' is not in the privilege table"
    }

    It 'keeps reading the rows that follow an unknown group (regression: loop variable overwritten)' {
        # Before the fix, the unknown-group label overwrote $label, the loop
        # variable of the input being read: every later row of privileged-users.csv
        # was skipped, and a Domain Admin read Low R9 with ReportCount 0.
        $f = New-SidFixture -Name 'unknownfirst' -Priv @(
            (New-PrivSidRow 'aaa' 'Weird' 'S-1-5-21-9-9-9-7777'),
            (New-PrivSidRow 'bbb' 'Domain Admins' 'S-1-5-21-9-9-9-512'))
        $r = Invoke-Sut ($f + @{ TotalEnabledAccounts = 100 })
        $bbb = @($r.Rows | Where-Object SamAccountName -eq 'bbb')[0]
        $bbb.PrivilegeLevel | Should -Be 'DomainEquivalent'
        $bbb.ReportCount    | Should -Be 1
        $bbb.RulesTriggered | Should -Be 'R10'
    }

    It 'falls back on the name, with a warning, for a row whose GroupSid is empty' {
        $f = New-SidFixture -Name 'emptysid' -Priv (New-PrivSidRow 'jadams' 'Domain Admins' '')
        $r = Invoke-Sut ($f + @{ TotalEnabledAccounts = 100 })
        $r.Rows[0].PrivilegeLevel | Should -Be 'DomainEquivalent'
        ($r.Warnings -join "`n") | Should -Match "empty GroupSid on group 'Domain Admins' - classified by name"
    }
}

Describe 'PrivilegeLevel without the GroupSid column (CSV of v1.4.1 and earlier)' {
    It 'classifies by GroupName and warns once' {
        $f = New-Fixture -Name 'oldcsv' -Priv @((New-PrivRow 'jadams' 'Domain Admins'), (New-PrivRow 'aceo' 'Account Operators'))
        $r = Invoke-Sut ($f + @{ TotalEnabledAccounts = 100 })
        $map = @{}
        foreach ($row in $r.Rows) { $map[$row.SamAccountName] = $row.PrivilegeLevel }
        $map['jadams'] | Should -Be 'DomainEquivalent'
        $map['aceo']   | Should -Be 'Operator'
        $hits = @($r.Warnings | Where-Object { $_ -match 'GroupSid column missing: classification by name, unreliable on non-English domains' })
        $hits.Count | Should -Be 1
    }

    It 'shows why it is unreliable: a localised name falls to the unknown-group default' {
        $f = New-Fixture -Name 'oldcsv-fr' -Priv (New-PrivRow 'jadams' 'Admins du domaine')
        $r = Invoke-Sut ($f + @{ TotalEnabledAccounts = 100 })
        $r.Rows[0].PrivilegeLevel | Should -Be 'Operator'
        ($r.Warnings -join "`n") | Should -Match "group 'Admins du domaine' is not in the privilege table"
    }

    It 'does not warn about GroupSid on a header-only privileged CSV (nothing to classify)' {
        $f = New-Fixture -Name 'oldcsv-empty' -Kerb (New-KerbRow 'svc-x' 'RC4')
        $r = Invoke-Sut ($f + @{ TotalEnabledAccounts = 100 })
        ($r.Warnings -join "`n") | Should -Not -Match 'GroupSid column missing'
    }
}

Describe 'R3 - discriminating inactivity' {
    BeforeAll {
        $script:R3 = New-Fixture -Name 'r3' -Priv (New-PrivRow 'dormant-da' 'Domain Admins') -Inac (New-InacRow 'dormant-da' '1')
    }

    It 'applies R3 (High) when the inactive share is below the threshold' {
        $r = Invoke-Sut ($R3 + @{ TotalEnabledAccounts = 10 })
        $r.Rows.Count | Should -Be 1
        $r.Rows[0].Severity       | Should -Be 'High'
        $r.Rows[0].RulesTriggered | Should -Be 'R3'
        $r.Rows[0].Inactive       | Should -Be 'True'
    }

    It 'ignores inactivity (R10 only) when the share reaches the threshold' {
        $r = Invoke-Sut ($R3 + @{ TotalEnabledAccounts = 1 })
        $r.Rows[0].Severity       | Should -Be 'Info'
        $r.Rows[0].RulesTriggered | Should -Be 'R10'
        ($r.Warnings -join "`n")  | Should -Match 'ignored: it covers 100\.0 %'
    }

    It 'honours -InactivityThresholdPercent' {
        # 1 / 10 = 10 %: discriminating at 80 %, not at 10 %.
        $r = Invoke-Sut ($R3 + @{ TotalEnabledAccounts = 10; InactivityThresholdPercent = 10 })
        $r.Rows[0].RulesTriggered | Should -Be 'R10'
    }
}

Describe 'R4 - privileged account, AES-only SPN' {
    It 'grades a DomainEquivalent AES-only kerberoastable account High (R4), not Info' {
        $f = New-Fixture -Name 'r4' -Priv (New-PrivRow 'svc-aes-da' 'Backup Operators') -Kerb (New-KerbRow 'svc-aes-da' 'AES')
        $r = Invoke-Sut ($f + @{ TotalEnabledAccounts = 100 })
        $r.Rows.Count | Should -Be 1
        $r.Rows[0].Severity       | Should -Be 'High'
        $r.Rows[0].RulesTriggered | Should -Be 'R4'
        $r.Rows[0].Kerberoast     | Should -Be 'AESOnly'
    }
}

Describe 'Kerberoast signal - Rc4Exposure first, EncryptionType as a fallback' {
    BeforeAll {
        # Header of Get-KerberoastableAccounts.ps1 after the rc4-wip change.
        $script:KerbRc4Header = '"Severity","SamAccountName","DisplayName","ServicePrincipalName","EncryptionType","SupportedEncryptionTypesRaw","Rc4Exposure","Rc4Basis","PasswordAge","PasswordLastSet","AdminCount","Enabled","OU","DistinguishedName"'
        function New-KerbRc4Row { param($Sam, $Enc, $Exposure, $Basis) '"Low","{0}","{0}","HTTP/{0}.t.local","{1}","","{2}","{3}","300","2026-01-01 00:00:00","","True","DC=t,DC=local","CN={0},DC=t,DC=local"' -f $Sam, $Enc, $Exposure, $Basis }
        function New-Rc4Fixture {
            param([string]$Name, [string[]]$Kerb, [string[]]$Priv = @())
            $f = New-Fixture -Name $Name -Priv $Priv
            Set-Content -LiteralPath $f.KerberoastableCsv -Value (@($KerbRc4Header) + $Kerb)
            return $f
        }
        function Get-KerbMap {
            param($Rows)
            $map = @{}
            foreach ($row in $Rows) { $map[$row.SamAccountName] = '{0}|{1}|{2}' -f $row.Severity, $row.RulesTriggered, $row.Kerberoast }
            return $map
        }
    }

    It 'reads Rc4Exposure: NotConfigured under a protected posture is AESOnly (R7), no fallback warning' {
        $f = New-Rc4Fixture -Name 'rc4col' -Kerb @(
            (New-KerbRc4Row 'svc-default' 'NotConfigured' 'NotExposed' 'DcPosture:Protected'),
            (New-KerbRc4Row 'svc-mixed'   'RC4+AES'       'Exposed'    'Attribute'),
            (New-KerbRc4Row 'svc-nocipher' 'NoTicketCipher' 'Exposed'  'Attribute'))
        $r = Invoke-Sut ($f + @{ TotalEnabledAccounts = 100 })
        $map = Get-KerbMap $r.Rows
        $map['svc-default']  | Should -Be 'Low|R7|AESOnly'
        $map['svc-mixed']    | Should -Be 'Medium|R6|RC4Exposed'
        $map['svc-nocipher'] | Should -Be 'Medium|R6|RC4Exposed'
        ($r.Warnings -join "`n") | Should -Not -Match 'Rc4Exposure'
        ($r.Warnings -join "`n") | Should -Not -Match 'unrecognised EncryptionType'
    }

    It 'follows Rc4Exposure over EncryptionType: NotConfigured graded Exposed stays RC4Exposed' {
        $f = New-Rc4Fixture -Name 'rc4unknown' -Kerb (New-KerbRc4Row 'svc-default' 'NotConfigured' 'Exposed' 'DcPosture:Unknown')
        $r = Invoke-Sut ($f + @{ TotalEnabledAccounts = 100 })
        (Get-KerbMap $r.Rows)['svc-default'] | Should -Be 'Medium|R6|RC4Exposed'
    }

    It 'grades a privileged NotExposed account R4 (High), an Exposed one R1 (Critical)' {
        $f = New-Rc4Fixture -Name 'rc4priv' `
            -Priv @((New-PrivRow 'svc-a' 'Domain Admins'), (New-PrivRow 'svc-b' 'Domain Admins')) `
            -Kerb @((New-KerbRc4Row 'svc-a' 'NotConfigured' 'NotExposed' 'DcPosture:Protected'),
                    (New-KerbRc4Row 'svc-b' 'NotConfigured' 'Exposed' 'DcPosture:Exposed'))
        $r = Invoke-Sut ($f + @{ TotalEnabledAccounts = 100 })
        $map = Get-KerbMap $r.Rows
        $map['svc-a'] | Should -Be 'High|R4|AESOnly'
        $map['svc-b'] | Should -Be 'Critical|R1|RC4Exposed'
    }

    It 'falls back on EncryptionType for an empty or unrecognised Rc4Exposure cell, naming the account' {
        $f = New-Rc4Fixture -Name 'rc4cell' -Kerb @(
            (New-KerbRc4Row 'svc-empty' 'AES' '' ''),
            (New-KerbRc4Row 'svc-odd'   'NotConfigured' 'Maybe' ''))
        $r = Invoke-Sut ($f + @{ TotalEnabledAccounts = 100 })
        $map = Get-KerbMap $r.Rows
        $map['svc-empty'] | Should -Be 'Low|R7|AESOnly'
        $map['svc-odd']   | Should -Be 'Medium|R6|RC4Exposed'
        ($r.Warnings -join "`n") | Should -Match "Rc4Exposure '' on 'svc-empty' not recognised - graded from EncryptionType"
        ($r.Warnings -join "`n") | Should -Match "Rc4Exposure 'Maybe' on 'svc-odd' not recognised"
    }

    It 'falls back on EncryptionType, with one warning, for a CSV without the column (v1.5.0 and earlier)' {
        $f = New-Fixture -Name 'rc4old' -Kerb @((New-KerbRow 'svc-default' 'NotConfigured'), (New-KerbRow 'svc-modern' 'AES'), (New-KerbRow 'svc-nc' 'NoTicketCipher'))
        $r = Invoke-Sut ($f + @{ TotalEnabledAccounts = 100 })
        $map = Get-KerbMap $r.Rows
        $map['svc-default'] | Should -Be 'Medium|R6|RC4Exposed'
        $map['svc-modern']  | Should -Be 'Low|R7|AESOnly'
        $map['svc-nc']      | Should -Be 'Medium|R6|RC4Exposed'
        @($r.Warnings | Where-Object { $_ -match 'Rc4Exposure column missing: graded from EncryptionType' }).Count | Should -Be 1
        ($r.Warnings -join "`n") | Should -Not -Match 'unrecognised EncryptionType'
    }

    It 'does not warn about the column on a header-only kerberoastable CSV' {
        $f = New-Fixture -Name 'rc4oldempty' -Priv (New-PrivRow 'jadams' 'Domain Admins')
        $r = Invoke-Sut ($f + @{ TotalEnabledAccounts = 100 })
        ($r.Warnings -join "`n") | Should -Not -Match 'Rc4Exposure column missing'
    }
}

Describe 'R9 - adminCount orphan' {
    It 'flags AdminCount = 1 on an account absent from privileged-users' {
        $f = New-Fixture -Name 'r9' -Priv (New-PrivRow 'still-da' 'Domain Admins') `
            -Inac @((New-InacRow 'ex-admin' '1'), (New-InacRow 'still-da' '1'))
        $r = Invoke-Sut ($f + @{ TotalEnabledAccounts = 100 })
        $orphan = @($r.Rows | Where-Object SamAccountName -eq 'ex-admin')
        $orphan.Count | Should -Be 1
        $orphan[0].Severity         | Should -Be 'Low'
        $orphan[0].RulesTriggered   | Should -Be 'R9'
        $orphan[0].AdminCountOrphan | Should -Be 'True'
        $orphan[0].PrivilegeLevel   | Should -Be 'None'
        # A current member with AdminCount = 1 is not an orphan.
        ($r.Rows | Where-Object SamAccountName -eq 'still-da').AdminCountOrphan | Should -Be 'False'
    }
}

Describe 'Missing input CSV' {
    It 'warns, grades the signal Unknown, and keeps evaluating the other rules' {
        $f = New-Fixture -Name 'nokerb' -NoKerb -Priv (New-PrivRow 'svc-da' 'Domain Admins') -Pne (New-PneRow 'svc-da' '1')
        $r = Invoke-Sut ($f + @{ TotalEnabledAccounts = 100 })
        $r.Rows.Count | Should -Be 1
        $r.Rows[0].RulesTriggered | Should -Be 'R2'
        $r.Rows[0].Kerberoast     | Should -Be 'Unknown'
        $all = $r.Warnings -join "`n"
        $all | Should -Match 'kerberoastable-accounts: file not found'
        $all | Should -Match 'Rules not evaluated \(missing input\): R1, R4, R6, R7\.'
    }

    It 'lists nothing when privileged-users is missing (no privilege level, no None either)' {
        $f = New-Fixture -Name 'nopriv' -NoPriv -Pne (New-PneRow 'someone') -Kerb (New-KerbRow 'svc-x' 'RC4')
        $r = Invoke-Sut ($f + @{ TotalEnabledAccounts = 100 })
        $r.Rows.Count | Should -Be 0
        ($r.Warnings -join "`n") | Should -Match 'privileged-users: file not found'
    }

    It 'reads a header-only CSV as zero findings, not as Unknown' {
        $f = New-Fixture -Name 'emptykerb' -Priv (New-PrivRow 'svc-da' 'Domain Admins')
        $r = Invoke-Sut ($f + @{ TotalEnabledAccounts = 100 })
        $r.Rows[0].Kerberoast | Should -Be 'None'
        ($r.Warnings -join "`n") | Should -Not -Match 'file not found'
    }

    It 'throws on a file that lacks a required column' {
        $f = New-Fixture -Name 'badcol' -Priv (New-PrivRow 'svc-da' 'Domain Admins')
        Set-Content -LiteralPath $f.KerberoastableCsv -Value @('"SamAccountName","Foo"', '"svc-da","bar"')
        { & $script:Sut @f -TotalEnabledAccounts 100 -WarningAction SilentlyContinue 6>$null } | Should -Throw '*lacks the column(s) EncryptionType*'
    }
}

Describe 'Header-only inputs (zero findings) versus missing inputs' {
    # The detection scripts write a header-only CSV when they find nothing. Such a
    # file is "read" with 0 rows - signals False / None - while Unknown stays
    # reserved for an absent file. Get-CorrelatedRisks.ps1 sets StrictMode 2.0
    # itself, so these runs go through strict mode; what pwsh 7 cannot reproduce is
    # the 5.1-specific .Count failure on $null / scalars (lab check).

    It 'reads four header-only CSVs: no row, no Unknown, every input "read" with 0 rows' {
        $f = New-Fixture -Name 'allempty'
        $md = Join-Path $TestDrive 'allempty.md'
        $r = Invoke-Sut ($f + @{ TotalEnabledAccounts = 36; SummaryPath = $md })
        $r.Rows.Count | Should -Be 0
        $all = $r.Warnings -join "`n"
        $all | Should -Not -Match 'file not found'
        $all | Should -Not -Match 'Rules not evaluated'
        $text = Get-Content -LiteralPath $md -Raw
        foreach ($k in 'privileged-users', 'password-never-expires', 'kerberoastable-accounts', 'inactive-users') {
            $text | Should -Match ('\| `{0}` \| read \| 0 \|' -f [regex]::Escape($k))
        }
        $text | Should -Not -Match 'missing - signals Unknown'
    }

    It 'grades the signals of header-only inputs False / None, not Unknown' {
        $f = New-Fixture -Name 'emptysignals' -Priv (New-PrivRow 'da-only' 'Domain Admins')
        $r = Invoke-Sut ($f + @{ TotalEnabledAccounts = 36 })
        $r.Rows.Count | Should -Be 1
        $r.Rows[0].PasswordNeverExpires | Should -Be 'False'
        $r.Rows[0].Inactive             | Should -Be 'False'
        $r.Rows[0].Kerberoast           | Should -Be 'None'
        $r.Rows[0].AdminCountOrphan     | Should -Be 'False'
        $r.Rows[0].RulesTriggered       | Should -Be 'R10'
    }

    It 'grades a header-only privileged-users CSV as PrivilegeLevel None, not Unknown' {
        $f = New-Fixture -Name 'emptypriv' -Kerb (New-KerbRow 'svc-x' 'RC4')
        $r = Invoke-Sut ($f + @{ TotalEnabledAccounts = 36 })
        $r.Rows.Count | Should -Be 1
        $r.Rows[0].PrivilegeLevel | Should -Be 'None'
        $r.Rows[0].RulesTriggered | Should -Be 'R6'
    }

    It 'still grades an absent file Unknown, next to header-only ones' {
        $f = New-Fixture -Name 'noinac' -NoInac -Priv (New-PrivRow 'da-only' 'Domain Admins')
        $md = Join-Path $TestDrive 'noinac.md'
        $r = Invoke-Sut ($f + @{ TotalEnabledAccounts = 36; SummaryPath = $md })
        $r.Rows[0].Inactive             | Should -Be 'Unknown'
        $r.Rows[0].PasswordNeverExpires | Should -Be 'False'
        $all = $r.Warnings -join "`n"
        $all | Should -Match 'inactive-users: file not found'
        $all | Should -Match 'Rules not evaluated \(missing input\): R3\.'
        $text = Get-Content -LiteralPath $md -Raw
        $text | Should -Match '\| `inactive-users` \| missing - signals Unknown \| 0 \|'
        $text | Should -Match '\| `password-never-expires` \| read \| 0 \|'
    }

    It 'computes the inactivity ratio at 0.0 % on a header-only inactive CSV and applies the criterion' {
        $f = New-Fixture -Name 'inac0' -Priv (New-PrivRow 'da-only' 'Domain Admins')
        $md = Join-Path $TestDrive 'inac0.md'
        $all = @(& $script:Sut @f -TotalEnabledAccounts 36 -SummaryPath $md -WarningAction SilentlyContinue 6>&1 |
            Where-Object { $_ -is [System.Management.Automation.InformationRecord] } | ForEach-Object { [string]$_.MessageData })
        ($all -join "`n") | Should -Match 'Inactivity criterion applied: it covers 0\.0 % of enabled accounts'
        $text = Get-Content -LiteralPath $md -Raw
        $text | Should -Match 'Measured ratio: 0 inactive row\(s\) / 36 enabled account\(s\) = 0\.0 %'
        $text | Should -Match 'Status: \*\*Applied\*\*'
    }

    It 'reads a zero-byte file as zero rows as well' {
        $f = New-Fixture -Name 'zerobyte' -Priv (New-PrivRow 'da-only' 'Domain Admins')
        Set-Content -LiteralPath $f.PneCsv -Value $null -NoNewline
        $r = Invoke-Sut ($f + @{ TotalEnabledAccounts = 36 })
        $r.Rows[0].PasswordNeverExpires | Should -Be 'False'
    }
}

Describe 'Output CSV - header-only when no account triggers a rule' {
    BeforeAll {
        $script:SampleHeader = ([string](Get-Content -LiteralPath ([System.IO.Path]::Combine($PSScriptRoot, '..', 'outputs', 'sample-results', 'correlated-risks.csv')) -TotalCount 1)).TrimStart([char]0xFEFF)
        function Invoke-SutWithHost {
            param([hashtable]$Params)
            $all  = @(& $script:Sut @Params -WarningAction SilentlyContinue 6>&1)
            $info = @($all | Where-Object { $_ -is [System.Management.Automation.InformationRecord] } | ForEach-Object { [string]$_.MessageData })
            $rows = @($all | Where-Object { $_ -isnot [System.Management.Automation.InformationRecord] })
            @{ Rows = $rows; Info = $info }
        }
    }

    It 'writes the header line only, with the columns of the lab report, and says so' {
        $f = New-Fixture -Name 'norule'
        $r = Invoke-SutWithHost ($f + @{ TotalEnabledAccounts = 36 })
        $r.Rows.Count | Should -Be 0
        Test-Path -LiteralPath $f.OutputPath | Should -BeTrue
        $lines = @(Get-Content -LiteralPath $f.OutputPath | Where-Object { $_ -ne '' })
        $lines.Count | Should -Be 1
        $lines[0].TrimStart([char]0xFEFF) | Should -BeExactly $SampleHeader
        @(Import-Csv -LiteralPath $f.OutputPath).Count | Should -Be 0
        ($r.Info -join "`n") | Should -Match ('0 result\(s\): no account triggered a rule\. Header-only CSV written to: ' + [regex]::Escape($f.OutputPath))
    }

    It 'also writes it when accounts are present but none triggers a rule' {
        # A non-privileged account that is only inactive triggers nothing.
        $f = New-Fixture -Name 'norule-inac' -Inac (New-InacRow 'someone')
        $r = Invoke-SutWithHost ($f + @{ TotalEnabledAccounts = 36 })
        $r.Rows.Count | Should -Be 0
        @(Get-Content -LiteralPath $f.OutputPath | Where-Object { $_ -ne '' }).Count | Should -Be 1
        ($r.Info -join "`n") | Should -Match '1 account\(s\) present in the inputs triggered no rule'
    }

    It 'writes the same header on one row, and every emitted property is a column' {
        $f = New-Fixture -Name 'onerule' -Priv (New-PrivRow 'svc-da' 'Domain Admins') -Pne (New-PneRow 'svc-da' '1')
        $r = Invoke-SutWithHost ($f + @{ TotalEnabledAccounts = 36 })
        $r.Rows.Count | Should -Be 1
        $header = ([string](Get-Content -LiteralPath $f.OutputPath -TotalCount 1)).TrimStart([char]0xFEFF)
        $header | Should -BeExactly $SampleHeader
        ('"' + (@($r.Rows[0].PSObject.Properties.Name) -join '","') + '"') | Should -BeExactly $header
    }
}

Describe 'TotalEnabledAccounts omitted' {
    It 'keeps inactivity as context only and says so' {
        $f = New-Fixture -Name 'nototal' -Priv (New-PrivRow 'dormant-da' 'Domain Admins') -Inac (New-InacRow 'dormant-da' '1')
        $r = Invoke-Sut $f
        $r.Rows[0].RulesTriggered | Should -Be 'R10'
        $r.Rows[0].Inactive       | Should -Be 'True'
        ($r.Warnings -join "`n")  | Should -Match '-TotalEnabledAccounts not given'
    }

    It 'still writes the measured status in the summary' {
        $f = New-Fixture -Name 'nototal-md' -Priv (New-PrivRow 'dormant-da' 'Domain Admins') -Inac (New-InacRow 'dormant-da')
        $md = Join-Path $TestDrive 'nototal.md'
        $null = Invoke-Sut ($f + @{ SummaryPath = $md })
        $text = Get-Content -LiteralPath $md -Raw
        $text | Should -Match 'Measured ratio: not computable\.'
        $text | Should -Match 'Status: \*\*Undetermined\*\*'
    }
}

Describe 'Account matching' {
    It 'joins SamAccountName case-insensitively' {
        $f = New-Fixture -Name 'case' -Priv (New-PrivRow 'SVC-Case' 'Domain Admins') -Pne (New-PneRow 'svc-case' '1')
        $r = Invoke-Sut ($f + @{ TotalEnabledAccounts = 100 })
        $r.Rows.Count | Should -Be 1
        $r.Rows[0].RulesTriggered | Should -Be 'R2'
        $r.Rows[0].ReportCount    | Should -Be 2
    }
}
