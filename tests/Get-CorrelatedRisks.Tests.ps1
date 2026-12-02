<#
.SYNOPSIS
    Pester tests for scripts/powershell/Get-CorrelatedRisks.ps1.

.DESCRIPTION
    Covers, on small synthetic CSVs, the cases the lab sample results do not
    exercise: R3 (discriminating inactivity), R4 (privileged AES-only SPN), R9
    (adminCount orphan), a missing input CSV, header-only inputs (zero findings,
    read as False / None, never Unknown), the inactivity ratio at 0 rows,
    TotalEnabledAccounts omitted, plus case-insensitive account matching. The lab case itself (17 rows) is checked
    against outputs/sample-results/.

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
    It 'produces the 17 expected rows with the expected rules' {
        $out = Join-Path $TestDrive 'lab.csv'
        $r = Invoke-Sut @{ TotalEnabledAccounts = 36; OutputPath = $out }
        $r.Rows.Count | Should -Be 17
        $map = @{}
        foreach ($row in $r.Rows) { $map[$row.SamAccountName] = '{0}|{1}' -f $row.Severity, $row.RulesTriggered }
        $map['svc-backup']      | Should -Be 'Critical|R1; R2'
        $map['svc-legacy']      | Should -Be 'Critical|R2'
        $map['svc-sql']         | Should -Be 'Critical|R2'
        $map['sysadmin-legacy'] | Should -Be 'Critical|R2'
        $map['aceo']            | Should -Be 'Medium|R5'
        foreach ($s in 'svc-default', 'svc-mixed', 'svc-web') { $map[$s] | Should -Be 'Medium|R6' }
        $map['svc-modern']      | Should -Be 'Low|R7'
        foreach ($s in 'alopez', 'ccfo', 'pkim', 'rmills', 'svc-monitor') { $map[$s] | Should -Be 'Low|R8' }
        foreach ($s in 'jadams', 'mlefevre', 'labadmin') { $map[$s] | Should -Be 'Info|R10' }
        # Sample results of 29-Nov-2026: 35 inactive rows, 36 enabled user accounts.
        ($r.Warnings -join "`n") | Should -Match 'Inactivity criterion ignored: it covers 97\.2 %'
        ($r.Warnings -join "`n") | Should -Not -Match 'do not describe the same scope'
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
