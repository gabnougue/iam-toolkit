# Lab session — validation of the RC4 grading decisions (DC only, ~20 min)

Validates on `lab.local` the decisions of 31-Dec-2026 taken from the RC4 session
([2026-12-rc4-5b.md](2026-12-rc4-5b.md)), on branch `rc4-wip`:

- `Get-KerberoastableAccounts.ps1`: `RC4+AES` (0x1C) and `NoTicketCipher` (0x20)
  are graded from the DC posture, like `NotConfigured` (point 7 of the script's
  Validation status, VERIFY-ON-FIRST-RUN);
- `Get-CorrelatedRisks.ps1` on the new report under the three postures;
- regeneration of `outputs/sample-results/kerberoastable-accounts.csv` (posture
  `Protected`) and of `correlated-risks.csv`, which turns the two Kerberoastable
  cases of `tests/Detectors.EmptyResult.Tests.ps1` green.

**Status: written before the session. Every value below is expected, not measured.**

Only the DC is needed. SRV01 stays deallocated. `kerb-tester` stays disabled. **No
update is installed during the session.**

Conventions (rules of the 3-Dec-2026 session):

- Outputs go to `C:\lab-rc4-validation\` on the DC, outside the clone. Read-only Git
  on the DC: nothing is committed from it.
- No one-letter loop variable; no two variables that differ only by case.
- `$( ... )` around any `foreach` whose output is piped.
- A `'---'` line before every `Compare-Object`: an empty result is then visible.
- Text checks are anchored on the exact line format.
- DC blocks: elevated Windows PowerShell 5.1, as `LAB\labadmin`. Mac blocks: pwsh 7,
  from the root of the clone.

---

## 0. Start, build, clone (DC)

```powershell
New-Item -ItemType Directory -Path C:\lab-rc4-validation\sample -Force | Out-Null
Start-Transcript -Path C:\lab-rc4-validation\session.log -Append
$Out = 'C:\lab-rc4-validation'
$StartNt = Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
'{0}: CurrentBuild.UBR = {1}.{2}' -f $env:COMPUTERNAME, $StartNt.CurrentBuild, $StartNt.UBR
git -C C:\iam-toolkit fetch origin
git -C C:\iam-toolkit checkout rc4-wip
git -C C:\iam-toolkit pull --ff-only
git -C C:\iam-toolkit log --oneline -1
Set-Location C:\iam-toolkit
```

Expected: `DC01: CurrentBuild.UBR = 20348.5873` (the build the posture `Protected` was
established on, 12-Dec-2026). If it differs, record it: a later cumulative does not
weaken the posture (still after July 2026), but the report must quote the build of
the run. `log -1`: the last commit of `rc4-wip` given in the hand-over message.

## 1. Seed unchanged, test account disabled (DC)

```powershell
.\lab\seed-test-users.ps1 *> "$Out\seed-run.txt"
'--- seed'
Select-String -Path "$Out\seed-run.txt" -Pattern '^(UsersCreated|UsersUpdated|UsersExistingUnchanged|KerberosConfigUpdated|KerberosConfigUnchanged|AclUpdated)\s*:', '^No warnings\.$', '^Warnings \(' | ForEach-Object { $_.Line }
'--- kerb-tester enabled: {0}' -f (Get-ADUser -Identity 'kerb-tester').Enabled
$EnabledUsers = @(Get-ADUser -Filter 'Enabled -eq $true').Count
'--- enabled users: {0}' -f $EnabledUsers
```

Expected: `UsersCreated 0`, `UsersUpdated 0`, `UsersExistingUnchanged 40`,
`KerberosConfigUpdated 0`, `KerberosConfigUnchanged 7`, `AclUpdated 0`,
`No warnings.`; `kerb-tester enabled: False`; `enabled users: 38`.

## 2. Kerberoastable report under the three postures (DC)

```powershell
.\scripts\powershell\Get-KerberoastableAccounts.ps1 -OutputPath "$Out\kerb-unknown.csv" | Out-Null
.\scripts\powershell\Get-KerberoastableAccounts.ps1 -DcRc4Posture Exposed   -OutputPath "$Out\kerb-exposed.csv" | Out-Null
.\scripts\powershell\Get-KerberoastableAccounts.ps1 -DcRc4Posture Protected -OutputPath "$Out\kerb-protected.csv" | Out-Null

# Expected grade per posture: Severity|Rc4Exposure|Rc4Basis
$PostureAccounts = @('svc-default', 'svc-mixed', 'svc-nocipher')
$ExpectedGrades = @{}
foreach ($postureName in 'Unknown', 'Exposed', 'Protected') {
    $gradeTable = @{
        'svc-backup' = 'Critical|Exposed|Attribute'
        'svc-web'    = 'Medium|Exposed|Attribute'
        'svc-rc4aes' = 'Medium|Exposed|Attribute'
        'svc-modern' = 'Low|NotExposed|Attribute'
    }
    foreach ($postureAccount in $PostureAccounts) {
        $gradeTable[$postureAccount] = if ($postureName -eq 'Protected') { 'Low|NotExposed|DcPosture:Protected' } else { "Medium|Exposed|DcPosture:$postureName" }
    }
    $ExpectedGrades[$postureName] = $gradeTable
}

foreach ($postureName in 'Unknown', 'Exposed', 'Protected') {
    "--- kerb-$postureName"
    $kerbRows = Import-Csv ("$Out\kerb-{0}.csv" -f $postureName.ToLower())
    $(foreach ($kerbRow in $kerbRows) {
        $measuredGrade = '{0}|{1}|{2}' -f $kerbRow.Severity, $kerbRow.Rc4Exposure, $kerbRow.Rc4Basis
        [pscustomobject]@{
            Account  = $kerbRow.SamAccountName
            Enc      = $kerbRow.EncryptionType
            Raw      = $kerbRow.SupportedEncryptionTypesRaw
            Measured = $measuredGrade
            Match    = ($ExpectedGrades[$postureName][$kerbRow.SamAccountName] -eq $measuredGrade)
        }
    }) | Format-Table -AutoSize | Out-String -Width 200
}
```

Expected console lines for each run: `Found 7 kerberoastable user account(s)...` and
`DC RC4 posture: declared <X>, effective <X> (1 DC(s) read from the directory).`,
**no warning**. `Match True` on the 21 lines.

| Account | Raw | EncryptionType | Unknown | Exposed | Protected |
|---|---|---|---|---|---|
| svc-backup | 4 | RC4 | Critical / Exposed / Attribute | same | same |
| svc-web | 4 | RC4 | Medium / Exposed / Attribute | same | same |
| svc-rc4aes | 36 | RC4 | Medium / Exposed / Attribute | same | same |
| svc-default | | NotConfigured | Medium / Exposed / DcPosture:Unknown | Medium / Exposed / DcPosture:Exposed | Low / NotExposed / DcPosture:Protected |
| **svc-mixed** | 28 | RC4+AES | Medium / Exposed / **DcPosture:Unknown** | Medium / Exposed / **DcPosture:Exposed** | **Low / NotExposed / DcPosture:Protected** |
| **svc-nocipher** | 32 | NoTicketCipher | Medium / Exposed / **DcPosture:Unknown** | Medium / Exposed / **DcPosture:Exposed** | **Low / NotExposed / DcPosture:Protected** |
| svc-modern | 24 | AES | Low / NotExposed / Attribute | same | same |

In bold: what changes from the session of 12/14-Dec-2026 (svc-mixed and svc-nocipher
were `Attribute` under every posture, and Medium under Protected).

Expected order under `Protected`: svc-backup; svc-web, svc-rc4aes (Medium, older
password first); svc-default, svc-mixed, svc-modern, svc-nocipher (Low: the three
27-Nov accounts by name, then the 12-Dec one).

Non-regression on the five historical accounts, against the sample of 29-Nov-2026
(before it is regenerated at step 4):

```powershell
$ReferenceKerb = Import-Csv .\outputs\sample-results\kerberoastable-accounts.csv
$CurrentKerb   = Import-Csv "$Out\kerb-unknown.csv" | Where-Object { $ReferenceKerb.SamAccountName -contains $_.SamAccountName }
'Reference rows: {0} / current rows: {1}' -f @($ReferenceKerb).Count, @($CurrentKerb).Count
'---'
Compare-Object $ReferenceKerb $CurrentKerb -Property Severity, SamAccountName, EncryptionType, SupportedEncryptionTypesRaw, AdminCount
```

Expected: `Reference rows: 5 / current rows: 5`, nothing after `---` (under `Unknown`
the grades are unchanged; only `Rc4Basis` of svc-mixed moves, and it is not compared).

## 3. Correlation (DC)

```powershell
.\scripts\powershell\Get-InactiveUsers.ps1        -IncludeNewlyCreated -OutputPath "$Out\inactive.csv" | Out-Null
.\scripts\powershell\Get-PrivilegedUsers.ps1      -OutputPath "$Out\privileged.csv" | Out-Null
.\scripts\powershell\Get-PasswordNeverExpires.ps1 -OutputPath "$Out\pne.csv" | Out-Null
'--- counts'
'inactive {0} / privileged {1} / pne {2} / enabled users {3}' -f @(Import-Csv "$Out\inactive.csv").Count, @(Import-Csv "$Out\privileged.csv").Count, @(Import-Csv "$Out\pne.csv").Count, $EnabledUsers

$CorrInputs = @{ PrivilegedCsv = "$Out\privileged.csv"; PneCsv = "$Out\pne.csv"; InactiveCsv = "$Out\inactive.csv"; TotalEnabledAccounts = $EnabledUsers }
foreach ($postureName in 'unknown', 'protected') {
    "--- correlation, kerb-$postureName"
    .\scripts\powershell\Get-CorrelatedRisks.ps1 @CorrInputs -KerberoastableCsv "$Out\kerb-$postureName.csv" -OutputPath "$Out\corr-$postureName.csv" | Out-Null
    Import-Csv "$Out\corr-$postureName.csv" | Group-Object Severity | Select-Object Name, Count | Format-Table -AutoSize
    Import-Csv "$Out\corr-$postureName.csv" | Where-Object { @('svc-default', 'svc-mixed', 'svc-nocipher', 'svc-rc4aes') -contains $_.SamAccountName } |
        Select-Object SamAccountName, Severity, RulesTriggered, Kerberoast | Format-Table -AutoSize
}

$ReferenceCorr = Import-Csv .\outputs\sample-results\correlated-risks.csv
$CurrentCorr   = Import-Csv "$Out\corr-unknown.csv" | Where-Object { $ReferenceCorr.SamAccountName -contains $_.SamAccountName }
'Reference rows: {0} / current rows: {1}' -f @($ReferenceCorr).Count, @($CurrentCorr).Count
'---'
Compare-Object $ReferenceCorr $CurrentCorr -Property SamAccountName, Severity, RulesTriggered, Kerberoast
```

Expected: `inactive 37 / privileged 16 / pne 9 / enabled users 38`.

| Run | Rows | Critical / High / Medium / Low / Info | The four accounts |
|---|---|---|---|
| kerb-unknown | 19 | 4 / 0 / 6 / 6 / 3 (unchanged) | default, mixed, nocipher, rc4aes: `Medium`, `R6`, `RC4Exposed` |
| kerb-protected | 19 | **4 / 0 / 3 / 9 / 3** (was 4 / 0 / 5 / 7 / 3) | default, **mixed**, **nocipher**: `Low`, `R7`, `AESOnly`; rc4aes: `Medium`, `R6`, `RC4Exposed` |

Warnings expected: the inactivity criterion ignored (97.4 %, 37 / 38), nothing about
`Rc4Exposure`. Non-regression: `Reference rows: 17 / current rows: 17`, nothing
after `---`.

## 4. Regenerate the samples

On the DC:

```powershell
.\scripts\powershell\Get-KerberoastableAccounts.ps1 -DcRc4Posture Protected -OutputPath "$Out\sample\kerberoastable-accounts.csv" | Out-Null
$SampleKerb = Import-Csv "$Out\sample\kerberoastable-accounts.csv"
'--- sample rows: {0}' -f @($SampleKerb).Count
'---'
Compare-Object (Import-Csv "$Out\kerb-protected.csv") $SampleKerb -Property Severity, SamAccountName, EncryptionType, Rc4Exposure, Rc4Basis
$SampleHead = [System.IO.File]::ReadAllBytes("$Out\sample\kerberoastable-accounts.csv")[0..2]
'BOM: {0}' -f (($SampleHead[0] -eq 0xEF) -and ($SampleHead[1] -eq 0xBB) -and ($SampleHead[2] -eq 0xBF))
Stop-Transcript
```

Expected: `sample rows: 7`, nothing after `---`, `BOM: True`. Then copy
`C:\lab-rc4-validation\` to the Mac (`~/Documents/lab-rc4-validation/`) and
**deallocate the DC**.

On the Mac, from the root of the clone (pwsh 7). `correlated-risks.csv` is derived
from the four sample files with `-TotalEnabledAccounts 36`, as on 3-Dec-2026, so the
published set stays reproducible:

```powershell
Copy-Item ~/Documents/lab-rc4-validation/sample/kerberoastable-accounts.csv ./outputs/sample-results/kerberoastable-accounts.csv
Push-Location ./outputs/sample-results
../../scripts/powershell/Get-CorrelatedRisks.ps1 -PrivilegedCsv privileged-users.csv -PneCsv password-never-expires.csv -InactiveCsv inactive-users.csv -KerberoastableCsv kerberoastable-accounts.csv -TotalEnabledAccounts 36 -OutputPath correlated-risks.csv | Out-Null
$PreviousCorr = git show HEAD:outputs/sample-results/correlated-risks.csv | ConvertFrom-Csv
$RegeneratedCorr = Import-Csv correlated-risks.csv
'rows: {0}' -f @($RegeneratedCorr).Count
'---'
Compare-Object $PreviousCorr $RegeneratedCorr -Property SamAccountName, Severity, RulesTriggered, Kerberoast
Pop-Location
```

Expected (simulated on the Mac, 31-Dec-2026, with a hand-built copy of the expected
`Protected` report): `19 account(s) listed (4 Critical, 0 High, 3 Medium, 9 Low,
3 Info)`, `rows: 19`, and after `---` exactly six lines:

| SamAccountName | Severity | RulesTriggered | Kerberoast | Side |
|---|---|---|---|---|
| svc-rc4aes | Medium | R6 | RC4Exposed | `=>` (new) |
| svc-nocipher | Low | R7 | AESOnly | `=>` (new) |
| svc-default | Low | R7 | AESOnly | `=>` |
| svc-mixed | Low | R7 | AESOnly | `=>` |
| svc-default | Medium | R6 | RC4Exposed | `<=` |
| svc-mixed | Medium | R6 | RC4Exposed | `<=` |

Then the full Pester suite:

```powershell
$PesterConfig = New-PesterConfiguration
$PesterConfig.Run.Path = 'tests'
$PesterConfig.Run.PassThru = $true
$PesterRun = Invoke-Pester -Configuration $PesterConfig
'Passed {0} Failed {1}' -f $PesterRun.PassedCount, $PesterRun.FailedCount
```

Expected: `Passed 175 Failed 0` - the two Kerberoastable cases of
`Detectors.EmptyResult` compare against the header of the regenerated sample, which
now carries `Rc4Exposure` and `Rc4Basis`.

---

## After the session (not before)

- Measured values replace the expected ones in this file, and point 7 of the
  Validation status of `Get-KerberoastableAccounts.ps1` loses its VERIFY tag (with
  the inline `VERIFY-ON-FIRST-RUN` comment of `Invoke-Main`).
- `outputs/sample-results/README.md`: kerberoastable row count (7), date and posture
  of the file, the paragraph on svc-mixed (no longer "conservative": measured AES
  ticket), correlated row count (19).
- lab-scenarios.md (scenario 15 and the expected counts), lab-setup.md Step 11.
- The sample report (F-01, F-05, section 5), from the text prepared on 31-Dec-2026.
