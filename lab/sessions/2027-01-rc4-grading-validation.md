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

**Status: run on 2 January 2027 on DC01 (UBR 20348.5873), commit `658f29f`. Every
expected value was met (blocks "Measured 2-Jan-2027" under each step). One incident
at step 4: the Mac block was run on the DC (see there).**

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

**Measured 2-Jan-2027**: `DC01: CurrentBuild.UBR = 20348.5873`; `log -1` = `658f29f`.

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

**Measured 2-Jan-2027**: no change, 40 unchanged, no warning; `kerb-tester enabled:
False`; `enabled users: 38`.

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

**Measured 2-Jan-2027**: `Match True` on the 21 lines - svc-mixed and svc-nocipher
`Low|NotExposed|DcPosture:Protected` under Protected, `Medium|Exposed|DcPosture:<X>`
otherwise. Console `declared X, effective X (1 DC(s) read from the directory).` for
the three postures, no warning. Non-regression 5 / 5, nothing after `---`.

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

**Measured 2-Jan-2027**: `inactive 37 / privileged 16 / pne 9 / enabled users 38`;
kerb-unknown 19 rows (4 / 0 / 6 / 6 / 3); kerb-protected 19 rows (4 / 0 / 3 / 9 / 3):
svc-rc4aes Medium R6 RC4Exposed, svc-default, svc-mixed and svc-nocipher Low R7
AESOnly. Non-regression 17 / 17, nothing after `---`.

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

**Measured 2-Jan-2027**: `sample rows: 7`, nothing after `---`, `BOM: True`.

### ON THE MAC ONLY - never on the DC

**Incident of 2-Jan-2027:** this block was pasted on the DC. The copy failed and the
DC's clone was left modified; it was reset with `git checkout`. The DC clone is
read-only by rule: nothing is regenerated in it. The block now stops by itself
outside pwsh 7 on macOS / Linux.

From the root of the clone on the Mac (pwsh 7). `correlated-risks.csv` is derived
from the four sample files with `-TotalEnabledAccounts 36`, as on 3-Dec-2026, so the
published set stays reproducible:

```powershell
if ($PSVersionTable.PSEdition -ne 'Core' -or $IsWindows) { throw 'Mac block: run it in pwsh on the Mac, never on the DC.' }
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

**Measured 2-Jan-2027, on the Mac**: the sample file copied from the DC (transcript
and file kept in `~/Documents/lab-rc4-validation/`); correlation `19 account(s)
listed (4 Critical, 0 High, 3 Medium, 9 Low, 3 Info)`, `rows: 19`, exactly the six
expected lines after `---`. Pester, after the sample and report update: `Passed 175
Failed 0` (the sample test of `Get-CorrelatedRisks.Tests.ps1` updated from 17 to 19
rows).

---

## After the session (not before)

- Measured values replace the expected ones in this file, and point 7 of the
  Validation status of `Get-KerberoastableAccounts.ps1` loses its VERIFY tag (with
  the inline `VERIFY-ON-FIRST-RUN` comment of `Invoke-Main`).
- `outputs/sample-results/README.md`: kerberoastable row count (7), date and posture
  of the file, the paragraph on svc-mixed (no longer "conservative": measured AES
  ticket), correlated row count (19).
- lab-scenarios.md (scenario 15 and the expected counts), lab-setup.md Step 11.
- `docs/audit-methodology.md`, section "État RC4 des contrôleurs de domaine": it
  still describes the posture as deciding NotConfigured rows only; add RC4+AES and
  NoTicketCipher, with the measured basis.
- The sample report (sections 2 and 5, F-01, F-05): the texts of the appendix below,
  **approved on 31-Dec-2026**, written in only after this session, with the measured
  figures. The CSV excerpt of F-05 is taken from the regenerated sample.

---

## Appendix - approved report texts (French, not yet in the report)

Approved by the author on 31-Dec-2026, with three adjustments applied (F-01 point 2
marked as not observed; posture dated and to be re-checked at every audit; the
rest unchanged). They are kept here, outside the report, because the report is
not touched before the measurements of this session.

### Section 2 (méthode) - sentence to add

> La posture RC4 des contrôleurs a été vérifiée le 12 décembre 2026 et déclarée
> protégée (`-DcRc4Posture Protected`). Le domaine ne compte qu'un contrôleur, DC01,
> au build 20348.5873 : cumulative de novembre 2026, postérieure à l'application
> définitive de juillet 2026. Il n'a aucune valeur `DefaultDomainSupportedEncTypes`,
> et aucun événement KDCSVC 205 depuis le dernier démarrage. Son journal Système
> couvre ce démarrage : le plus ancien événement date du 12 novembre 2026. Une
> posture est un état à une date : une mise à jour, un contrôleur ajouté ou une
> valeur forcée la modifie. Elle est à revérifier à chaque audit. Limite : un seul
> contrôleur a été mesuré ; dans un domaine qui en compte plusieurs, chacun doit
> être vérifié, car un seul contrôleur exposé suffit.

### F-05 - replaces the whole finding

> ### F-05 — Comptes de service non privilégiés exposés au Kerberoasting (Moyen)
>
> Six comptes de service sans appartenance à un groupe d'administration portent un
> SPN. N'importe quel utilisateur du domaine peut demander leur ticket de service et
> tenter de casser leur mot de passe hors ligne (mécanisme décrit en F-01). Le coût
> de l'attaque dépend du chiffrement du ticket délivré par le contrôleur. Deux
> comptes reçoivent un ticket RC4 et sont classés Moyen. Les quatre autres reçoivent
> un ticket AES, ou un refus, y compris face à un client qui ne demande que RC4 : ils
> sont classés Faible.
>
> | SamAccountName | SPN | Attribut | Client RC4 seul (mesuré) | Sévérité |
> |---|---|---|---|---|
> | `svc-web` | `HTTP/intranet.lab.local` | RC4 seul (`0x04`) | ticket RC4 | Moyen |
> | `svc-rc4aes` | `HTTP/keytab-app.lab.local` | RC4, clés de session AES (`0x24`) | ticket RC4 | Moyen |
> | `svc-mixed` | `MSSQLSvc/app-sql01.lab.local:1433` | RC4 et AES (`0x1C`) | ticket AES256, clé de session RC4 | Faible |
> | `svc-nocipher` | `HTTP/session-only.lab.local` | `0x20` seul | refus (traité comme attribut absent) | Faible |
> | `svc-default` | `HTTP/legacy-app.lab.local` | non configuré | refus | Faible |
> | `svc-modern` | `HTTP/portal.lab.local` | AES seul (`0x18`) | refus | Faible |
>
> *(CSV excerpt: from the regenerated sample)*
>
> - **`svc-web`** n'accepte que RC4 : c'est le cas le plus rapide à casser, décrit en
>   F-01.
> - **`svc-rc4aes`** porte la valeur `0x24`, documentée pour garder RC4 tout en
>   utilisant des clés de session AES. Le ticket, c'est-à-dire la partie que
>   l'attaquant casse, reste RC4 : mesuré avec un client standard comme avec un
>   client RC4 seul. Ce compte reste kerberoastable sur un domaine entièrement à jour.
> - **`svc-mixed`** accepte RC4 et AES : AES a été ajouté sans que RC4 soit retiré, la
>   marque d'une migration inachevée. Un client qui ne demande que RC4 a reçu un
>   ticket AES256, avec une clé de session RC4 : sur ce contrôleur, le chiffrement du
>   ticket suit le compte de service, et la demande du client ne fixe que la clé de
>   session. Le compte n'est donc pas exposé au cassage RC4 sur ce contrôleur.
>   Retirer RC4 (`0x18`) reste nécessaire pour clore la migration, et pour ne plus
>   dépendre du comportement de chaque contrôleur.
> - **`svc-nocipher`** porte `0x20` seul, un bit de clé de session sans aucun
>   chiffrement de ticket : l'attribut est mal renseigné. Le contrôleur le traite
>   comme absent (ticket AES256 avec un client standard, refus avec un client RC4
>   seul). À corriger en `0x18`.
> - **`svc-default`** n'a pas l'attribut renseigné : le contrôleur applique sa valeur
>   par défaut. Sur ce contrôleur, à jour et sans valeur forcée, c'est AES seul, et un
>   client RC4 seul est refusé. Ce classement repose sur la posture déclarée des
>   contrôleurs (section 2). Sur un contrôleur non à jour, ou dont la valeur par
>   défaut a été forcée, le compte redevient exposé.
> - **`svc-modern`** n'accepte qu'AES et refuse un client RC4 seul. Le ticket AES reste
>   obtenable : seule la robustesse du mot de passe est en jeu.
>
> *(paragraph on adminCount: unchanged)*
>
> **Remédiation.** Points 1 et 2 inchangés. Point 3 : passer `svc-web`, `svc-rc4aes`,
> `svc-mixed` et `svc-nocipher` à `msDS-SupportedEncryptionTypes = 0x18`, puis
> réinitialiser le mot de passe (valeur aléatoire de 25 caractères au moins) pour
> générer les clés AES, après avoir testé l'application.

### F-01 - replaces the passage from "Cette bascule rend aussi l'attaque détectable" to "(voir section 5)."

> Cette bascule rend aussi l'attaque détectable. Une fois le compte en AES seul, le
> contrôleur refuse toute demande de ticket limitée à RC4. Quatre signaux sont
> exploitables par le SIEM, tous observés sur le laboratoire :
>
> 1. **Événement 4769 en échec, code `0xE`** (`KDC_ERR_ETYPE_NOTSUPP`), dans le
>    journal Sécurité. Il n'existe que si l'audit des échecs est activé sur la
>    sous-catégorie « Opérations de ticket du service Kerberos ». Un contrôleur
>    Windows Server 2022 laissé par défaut n'audite que les succès, et un refus n'y
>    laisse aucun 4769. Recommandation : activer l'audit des échecs sur cette
>    sous-catégorie et sur « Service d'authentification Kerberos », par la stratégie
>    des contrôleurs de domaine.
> 2. **Événements KDCSVC 203** (compte sans attribut) **et 208** (compte en AES seul),
>    niveau Erreur, journal Système, source
>    `Microsoft-Windows-Kerberos-Key-Distribution-Center`. Ils relèvent du journal
>    Système et non de la stratégie d'audit : ils devraient donc apparaître même sans
>    l'audit des échecs, et rester le signal disponible dans ce cas. Ce point n'a pas
>    été observé : l'audit des échecs était activé pendant les mesures.
> 3. **Événement 4769 réussi dont le champ `ClientAdvertizedEncryptionTypes` ne
>    contient que des types RC4.** Il signale une demande qui cherche à forcer RC4,
>    même quand le contrôleur répond par un ticket AES (cas de `svc-mixed`, F-05).
>    Une alerte sur le seul type de chiffrement du ticket (`0x17`) ne le voit pas.
>    Une application ancienne réellement limitée à RC4 produit le même signal : la
>    première occurrence se qualifie, puis l'application s'exclut nommément.
> 4. **Événement KDCSVC 205, niveau Avertissement, sur tout contrôleur.** Il signale
>    qu'une valeur `DefaultDomainSupportedEncTypes` autorisant autre chose qu'AES a
>    été forcée, ce qui rouvre RC4 pour tous les comptes sans attribut. Il est à
>    investiguer systématiquement, avec une gravité qui dépend de la valeur forcée.
>    Mesuré avec `0x1C` : les refus sont levés et la clé de session repasse en RC4,
>    mais le ticket reste AES pour un compte doté de clés AES. Une valeur sans AES
>    n'a pas été testée et doit être traitée comme critique.
>
> L'alerte sur un ticket délivré en `0x17` garde un rôle de garde-fou après la
> bascule, contre un retour de RC4 dans l'attribut. Avant la bascule, elle se
> déclencherait sur chaque accès légitime. Ces signaux ne détectent que les
> tentatives de forcer RC4. Un attaquant qui demande un ticket avec la liste de
> chiffrement standard reçoit un ticket AES, sans aucune trace d'échec. Contre ce cas,
> seule la robustesse du mot de passe protège : d'où la réinitialisation avec une
> valeur aléatoire longue.

### Section 5 - replaces the paragraph "L'exposition RC4 de `svc-mixed` et `svc-default` n'est que partiellement mesurée"

> **L'exposition RC4 des comptes de service est mesurée sur un seul contrôleur.** Des
> tickets ont été demandés pour les sept comptes depuis un serveur membre, d'abord
> avec un client Windows standard, puis avec un client restreint à RC4 par la
> stratégie locale. Les résultats ont été recoupés avec les événements 4769 et
> KDCSVC du contrôleur. Le contrôleur est au niveau de la cumulative de novembre
> 2026 (20348.5873), le client à celui de décembre 2026 (20348.6019). Les classements
> en Faible de `svc-default`, `svc-mixed` et `svc-nocipher` reposent sur ce
> comportement et sur la posture déclarée (section 2) : sur un contrôleur non à jour
> ou forcé, ils redeviennent exposés. Une valeur `DefaultDomainSupportedEncTypes`
> sans AES n'a pas été testée, car elle s'appliquerait aussi au compte `krbtgt`.
>
> **Un compte `RC4+AES` sans clés AES reste exposé.** Un compte dont le mot de passe
> précède le passage du domaine au niveau fonctionnel Windows Server 2008 n'a pas de
> clé AES : le contrôleur ne peut lui délivrer qu'un ticket RC4, malgré son
> attribut. Ces clés ne sont pas lisibles par LDAP, si bien qu'un tel compte apparaît
> classé Faible. L'âge du mot de passe, exporté par l'outillage, est le seul indice :
> tout compte de service dont le mot de passe précède cette date est à réinitialiser.
>
> **Observation d'hygiène.** Le compte de DC01 porte
> `msDS-SupportedEncryptionTypes = 0x1F`, qui inclut DES. C'est sans effet sur le
> Kerberoasting, puisque le mot de passe machine est aléatoire. La valeur est à
> revoir dans le cadre du retrait de RC4 et de DES, après vérification des
> dépendances.
