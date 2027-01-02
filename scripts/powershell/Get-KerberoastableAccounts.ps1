<#
.SYNOPSIS
    Detects user accounts exposed to Kerberoasting: enabled user objects that carry a
    Service Principal Name (SPN), graded by privilege and by whether the KDC can
    still issue them an RC4-encrypted service ticket.

.DESCRIPTION
    Read-only audit. Queries the directory for user objects (never computers) whose
    servicePrincipalName attribute is populated, using a server-side LDAP filter, and
    reports each match with what an auditor needs to prioritise remediation:
    privilege (AdminCount), the encryption types the account declares for service
    tickets (decoded from msDS-SupportedEncryptionTypes), the resulting RC4 exposure,
    and the age of its password.

    The script changes nothing in the directory and requests no Kerberos ticket. It
    identifies the configuration that makes an account crackable offline so that the
    configuration can be corrected before anyone exploits it.

    Computer accounts are excluded on purpose: they carry many legitimate SPNs, and
    their passwords are 120-character random values rotated automatically every
    30 days, which puts them out of reach of offline cracking. Group / standalone
    Managed Service Accounts are excluded for the same reason (random, rotated
    passwords) - they are not user objects in the LDAP filter used here.

    RC4 exposure of an account without the attribute (NotConfigured) depends on the
    domain controllers, not on the account: since the CVE-2026-20833 updates
    (KB5073381) an up-to-date DC applies AES-SHA1 only to such accounts, an
    out-of-date DC or one forced by DefaultDomainSupportedEncTypes still serves RC4.
    Two attribute values are graded the same way, from measurements on lab.local:
    RC4+AES (0x1C), which got an AES ticket even for a client advertising RC4 only,
    and NoTicketCipher (0x20 alone), which the KDC handled like an absent attribute.
    The script cannot read the DCs' registry or event logs (that would need
    administrative rights on every DC). The auditor states the DCs' posture with
    -DcRc4Posture; the script reads the DCs' operating system from the directory
    and can only make that posture stricter (see .NOTES).

    Each row is assigned a fixed Severity value:
      Critical  - privileged (AdminCount = 1) AND Rc4Exposure = Exposed
      High      - privileged AND Rc4Exposure = NotExposed
      Medium    - not privileged AND Rc4Exposure = Exposed
      Low       - not privileged AND Rc4Exposure = NotExposed
    Password age breaks ties inside a tier (oldest first).

.PARAMETER DcRc4Posture
    RC4 posture of the domain's DCs (RODCs included), as established by the auditor
    outside this script - see "DC RC4 posture" in .NOTES for the procedure.
      Unknown   (default) - not established. Treated as Exposed.
      Exposed   - at least one DC still serves RC4 to accounts without the
                  attribute (out of date, or DefaultDomainSupportedEncTypes set with
                  RC4).
      Protected - every DC is up to date (July 2026 or later) and none has a
                  DefaultDomainSupportedEncTypes value that includes RC4.
    Only affects NotConfigured, NoTicketCipher and RC4+AES rows. The operating
    systems read from the directory
    can turn Unknown or Protected into Exposed, never the other way round; a
    Protected declaration they contradict raises a warning.

.PARAMETER IncludeDisabled
    Include disabled accounts. By default only enabled accounts are returned: the
    KDC does not issue service tickets for a disabled service principal, so a
    disabled account with an SPN is hygiene, not exposure.

.PARAMETER SearchBase
    Distinguished name of an OU to scope the account search. If omitted, the whole
    domain is scanned. The DC listing always covers the whole domain.

.PARAMETER Server
    Specific domain controller to query. If omitted, the nearest available DC is used.

.PARAMETER OutputPath
    Path of the CSV file to write. Defaults to
    .\KerberoastableAccounts_<yyyyMMdd_HHmmss>.csv in the current directory.

.EXAMPLE
    .\Get-KerberoastableAccounts.ps1
    Reports enabled user accounts that carry an SPN, Critical tier first. DC posture
    Unknown: accounts without the attribute are graded RC4-exposed.

.EXAMPLE
    .\Get-KerberoastableAccounts.ps1 -DcRc4Posture Protected -OutputPath .\outputs\kerberoastable.csv
    The auditor has checked every DC (patch level, DefaultDomainSupportedEncTypes):
    accounts without the attribute are graded on AES, unless a DC's operating
    system contradicts the declaration.

.EXAMPLE
    .\Get-KerberoastableAccounts.ps1 -SearchBase "OU=Service Accounts,DC=lab,DC=local"
    Restricts the audit to the service accounts OU.

.NOTES
    Threat model (why an SPN on a user account is a finding):

      Starting position: any authenticated domain account, no privilege
        Requesting a service ticket (TGS) for an SPN is ordinary Kerberos behaviour:
        every domain user is allowed to do it, for any SPN in the forest. An attacker
        who holds a single low-privilege account - a phished helpdesk laptop, a
        contractor login - is therefore already in position. No elevation, no
        exploit, no foothold on a server is required. That is what makes this
        exposure serious: the bar to start is the lowest one in the domain.

      Mechanism
        Part of the service ticket the KDC returns is encrypted with a key derived
        from the service account's password. The attacker takes that ticket offline
        and runs a password-guessing attack against it, with no further contact with
        the domain. Every successful guess yields the account's cleartext password.
        For a computer account the password is random and the attack is pointless;
        for a user account the password was chosen by a human, so it is guessable.

      Role of the encryption type
        RC4-HMAC: the key is an unsalted MD4 hash of the password. Commodity GPU
        hardware tests billions of candidates per second; a typical human-chosen
        service account password falls in hours.
        AES128 / AES256: the key derivation is salted and iterated (PBKDF2, 4096
        rounds), orders of magnitude slower to attack. AES REDUCES the risk, it does
        not REMOVE it: a weak or reused password under AES is still recovered, just
        later. That is why an AES-only account with an old password stays in the
        report (Low or High tier) rather than disappearing from it.
        The attacker chooses the encryption types the request advertises, and
        chooses the DC it sends the request to. Measured on lab.local (KDC at the
        November 2026 level, 29-Dec-2026): the advertised list decides the session
        key only; the KDC picks the ticket cipher from the service account. An
        RC4-only request against an RC4+AES account got an AES256 ticket with an
        RC4 session key. What counts is therefore what the account declares and
        what the weakest DC does with it, not what a standard client receives.

      Why detect the configuration rather than the attack
        The ticket request is a legitimate operation. On the domain controller it
        produces an ordinary event 4769 indistinguishable, in volume and form, from
        normal service access - unless the environment specifically alerts on RC4
        tickets (encryption type 0x17), on refused RC4 requests, or on honey SPNs.
        The cracking itself happens on the attacker's machine and leaves no trace
        in the domain at all. In practice the attack is silent. The defensible move
        is to find and fix the exposed configuration upstream: this script.
        An alert on 4769 with encryption type 0x17 (RC4) is noisy for RC4-only
        accounts: every legitimate ticket they receive is 0x17 (observed on
        lab.local, 27-Nov-2026). It only becomes discriminating once the account
        is moved to AES - from then on an RC4 request for it is an anomaly, and an
        up-to-date DC refuses it and logs it (KDCSVC 208 in the System log, see
        below). The remediation is therefore what makes the detection possible.

      Worst case - tie-in to finding F-01 of the sample audit report
        An account that is both kerberoastable AND privileged turns "any domain
        user" into "Domain Admin" in one offline step. F-01 of
        reports/sample-audit-report.md describes privileged service accounts with
        PasswordNeverExpires (svc-backup, svc-legacy, svc-sql, sysadmin-legacy).
        Add an SPN to any of them and the password never rotates, so a password
        cracked once stays valid indefinitely. That combination is why
        privileged + RC4 is the Critical tier, and why this report should always be
        read next to password-never-expires.csv.

    msDS-SupportedEncryptionTypes decoding:
      The attribute is a bit mask (MS-KILE 2.2.7). Cipher-family bits:
        0x01  DES-CBC-CRC                (legacy, disabled by default since 2008 R2)
        0x02  DES-CBC-MD5                (legacy, idem)
        0x04  RC4-HMAC
        0x08  AES128-CTS-HMAC-SHA1-96
        0x10  AES256-CTS-HMAC-SHA1-96
      Bits that do NOT select the cipher of the service ticket, and are ignored by
      the EncryptionType column:
        0x20     AES256-CTS-HMAC-SHA1-96-SK (AES session key only). 0x24 =
                 RC4 ticket with an AES session key: the ticket - the part the
                 attacker cracks - is still RC4, so 0x24 decodes as RC4.
        0x10000+ feature flags (FAST, compound identity, claims, resource SID
                 compression)
      The raw integer is exported in SupportedEncryptionTypesRaw so the decoding can
      be checked by hand.

      EncryptionType values (fixed strings):
        AES            - only AES bits among the cipher bits.
        RC4            - RC4 set, no AES (0x04, 0x24, ...).
        RC4+AES        - both set (0x1C, 0x3C, ...). The account declares RC4 as
                         accepted, but the ticket follows the strongest cipher of
                         the account: AES256 for a standard client (27-Nov-2026)
                         AND for a client advertising RC4 only (29-Dec-2026, RC4
                         session key), on a KDC at the November 2026 level. Graded
                         from the DC posture (see below), not from the attribute.
                         Remediation unchanged: 0x18, to close the migration.
        DES / DES+...  - legacy DES bits present. Graded RC4-exposed (worse).
        NoTicketCipher - attribute set to a non-zero value with no cipher bit (0x20
                         alone, a feature flag alone). Not documented in KB5073381.
                         Measured on lab.local for 0x20 alone: AES256 ticket for a
                         standard client (14-Dec-2026), refused with KDCSVC 203 for
                         an RC4-only client (29-Dec-2026) - the KDC handles it like
                         an absent attribute. Graded exactly like NotConfigured; the
                         label is kept because the remediation differs (a value was
                         set, wrongly). A feature flag alone was not measured.
        NotConfigured  - attribute absent, or 0 (krbtgt carries 0). That 0 is read
                         by the KDC like an absent attribute is assumed, not
                         documented in KB5073381. See below.

    RC4 exposure and the DCs - CVE-2026-20833, KB5073381:
      An account without the attribute (NotConfigured) gets the cipher list of the
      DC that issues its ticket: the DefaultDomainSupportedEncTypes value of that
      DC, or the DC's built-in default when the value is absent.
        - Registry (Microsoft Learn, "Detect and remediate RC4 usage in Kerberos"):
          HKEY_LOCAL_MACHINE\System\CurrentControlSet\services\KDC,
          value DefaultDomainSupportedEncTypes, REG_DWORD.
        - Before the CVE-2026-20833 updates, the built-in default allowed RC4.
        - Updates of 13-Jan-2026: audit events KDCSVC 201-209 (System log) and the
          temporary RC4DefaultDisablementPhase value (HKLM\SOFTWARE\Microsoft\
          Windows\CurrentVersion\Policies\System\Kerberos\Parameters).
        - Updates of 14-Apr-2026: the built-in default becomes AES-SHA1 only (0x18)
          for accounts without the attribute; rollback still possible through
          RC4DefaultDisablementPhase.
        - Updates of July 2026 and later: RC4DefaultDisablementPhase is no longer
          read; enforcement cannot be rolled back.
        - An explicit DefaultDomainSupportedEncTypes is honoured on every patch
          level. A value that includes anything other than AES-SHA1 keeps RC4 open
          for every account without the attribute, and the DC logs KDCSVC 205 when
          the KDC service starts ("will NEVER turn into an error").
        - Accounts whose attribute includes RC4 (0x04, 0x1C, 0x24) are not
          affected: KDCSVC 201-204 require the attribute to be absent, 206-209
          require it to be AES-SHA1 only. Deduced from the event conditions; the
          KB does not say it in one sentence.
      Not documented by Microsoft, stated here as reasoning: the DC that issues the
      ticket applies its own configuration. One DC that is out of date or forced
      is enough to reopen RC4 for every account without the attribute, because the
      attacker picks the DC.
      Relevant KDCSVC events (System log of the DCs), as listed in KB5073381:
        203  client advertises RC4 only, account without the attribute, no
             explicit DefaultDomainSupportedEncTypes: refused.
        204  account without the attribute and without AES keys: refused.
        205  explicit DefaultDomainSupportedEncTypes outside AES-SHA1 (at KDC start).
        208  client advertises RC4 only, account (or explicit
             DefaultDomainSupportedEncTypes) AES-SHA1 only: refused.
        209  account AES-SHA1 only but without AES keys: refused.
      The KB lists every one of them as Warning in its table and calls 203 / 208
      errors in its comments. Measured on lab.local (29/31-Dec-2026): provider
      Microsoft-Windows-Kerberos-Key-Distribution-Center; 203 and 208 at level
      Error, 205 at level Warning. A refusal also leaves a failed 4769 with Status
      0xE (KDC_ERR_ETYPE_NOTSUPP) - not stated by the KB, and only when failure
      auditing is enabled on "Kerberos Service Ticket Operations" (the default of
      a Server 2022 DC is Success only, measured 12-Dec-2026).
      DefaultDomainSupportedEncTypes forced to 0x1C (lab.local, 31-Dec-2026): the
      RC4-only request for svc-default was no longer refused and got an AES256
      ticket with an RC4 session key - the same effect as an 0x1C attribute.
      A DefaultDomainSupportedEncTypes without any AES bit (0x4) was not tested.

    DC RC4 posture (-DcRc4Posture), and how the auditor establishes it:
      Rc4Exposure of a NotConfigured, NoTicketCipher or RC4+AES row follows the
      effective posture:
        Protected -> NotExposed; Exposed or Unknown -> Exposed.
      Every other row is graded from its attribute alone (Rc4Basis = Attribute):
        AES -> NotExposed; RC4 (0x04, 0x24), DES... -> Exposed.
      RC4+AES follows the posture because its AES ticket was measured on one KDC
      only, at the November 2026 level (20348.5873), with an RC4-only client and
      with DefaultDomainSupportedEncTypes forced to 0x1C. Whether every KDC, at
      every patch level, picks the ticket cipher from the account the same way is
      not established here: Unknown and Exposed keep the conservative grade.
      What the script reads itself (LDAP, no privilege): operatingSystem and
      operatingSystemVersion of every DC of the domain, RODCs included
      (userAccountControl SERVER_TRUST_ACCOUNT or PARTIAL_SECRETS_ACCOUNT). A DC
      running an OS outside the "Applies To" list of KB5073381 (before Windows
      Server 2012), or a non-Windows DC, receives no CVE-2026-20833 update: the
      effective posture becomes Exposed. Windows Server 2012 / 2012 R2 are covered
      only with ESU, which the directory does not show: a warning, no change.
      What the script cannot read, and the auditor must establish with
      administrative rights on each DC (docs/audit-methodology.md):
        - the patch level (UBR, installed updates): operatingSystemVersion gives
          the build, not the update level;
        - DefaultDomainSupportedEncTypes (registry, path above): an absent value
          proves nothing without the patch level;
        - KDCSVC 205 in the System log since the last KDC start: its presence
          proves an explicit RC4-enabling value, its absence proves nothing (log
          rotation, DC never updated).
      Rc4Basis records which source decided each row: Attribute,
      DcPosture:Protected, DcPosture:Exposed or DcPosture:Unknown.

    AES keys may not exist even when the attribute says AES:
      An account only holds AES keys if its password was last set after the domain
      functional level reached Windows Server 2008. A service account whose password
      predates that raise has no AES keys: an up-to-date DC then refuses AES-only
      requests for it (KDCSVC 204 / 209) - an outage, not an exposure. A very old
      PasswordAge on an AES or NotConfigured row is the cue: reset the password and
      the AES keys are generated.
      Limit of the grading: an RC4+AES account without AES keys can only get an
      RC4 ticket (its only key) despite its attribute - expected from the
      documentation, not measured. The keys are not readable over LDAP: under
      -DcRc4Posture Protected such an account is graded NotExposed although it is
      exposed. PasswordAge is the only cue the script exports.

    Privilege is read from adminCount - it can be wrong in both directions:
      Under-grading: adminCount is set by SDProp, which runs every 60 minutes of
      PDC uptime. A principal added to a protected group very recently can still
      read AdminCount = null and be graded one tier too low.
      Over-grading: SDProp never clears adminCount. An account removed from a
      protected group keeps adminCount = 1 indefinitely (orphaned adminCount,
      common in production) and surfaces as Critical / High although it no longer
      holds that privilege.
      Scope limit: adminCount only reflects membership of the AdminSDHolder
      protected groups. An account privileged by other means - local admin on
      servers, DCSync rights granted through ACLs, delegated rights on OUs - reads
      as non-privileged and is graded Medium / Low.
      Cross-check with Get-PrivilegedUsers.ps1, whose membership walk is
      authoritative for protected-group membership.

    Exclusions:
      - Computer objects (objectCategory = computer): out of scope, see DESCRIPTION.
      - Managed service accounts: not matched by objectCategory = person.
      - krbtgt (RID 502) and RODC krbtgt_<n> accounts: they carry an SPN
        (kadmin/changepw) and are disabled, so they would surface under
        -IncludeDisabled. Their keys are random and system-managed; they are not a
        Kerberoasting target and are always excluded.

    Observation - computer accounts (lab.local, 12/14-Dec-2026, one machine):
      A Windows Server 2022 member server (November 2026 cumulative), once joined
      to the domain, wrote msDS-SupportedEncryptionTypes = 28 (0x1C, RC4 + AES128 +
      AES256) on its own computer object, with the default client policy and
      before any restriction. A computer account therefore declares RC4
      explicitly and falls outside the protection the CVE-2026-20833 updates give
      to accounts without the attribute. Not a Kerberoasting finding (random
      machine password, see Threat model) and out of scope of this script;
      recorded because RC4 service tickets for computer services remain possible
      on a fully patched domain.

    Remediation, in order of preference:
      1. Remove the SPN if nothing uses it (stale SPNs from decommissioned services
         are common).
      2. Migrate the service to a gMSA: random 120-character password, automatic
         rotation, the attack becomes irrelevant.
      3. If the account must stay a user account: set msDS-SupportedEncryptionTypes
         to AES only (0x18), reset the password to a long random value (25+
         characters) so AES keys are regenerated, and remove privileged group
         membership in favour of narrowly delegated rights.
      The CVE-2026-20833 updates protect accounts without the attribute only. An
      account at 0x24 (RC4 ticket, AES session keys) stays exposed on a fully
      patched domain and needs step 3 - RC4 ticket measured on lab.local. An
      account at 0x1C got AES tickets on the measured KDC, but still needs step 3
      to close the migration and to stop depending on each DC's behaviour.

    Validation status - first run against lab.local on 27-Nov-2026:
      The lab was rebuilt on Azure for Students (single DC) from
      lab/lab-setup.md and seeded with five kerberoastable service accounts.
      The script returned the five expected rows, in the expected order and with
      the expected severities (lab/lab-scenarios.md, scenario 15).
      Verified:
        1. msDS-SupportedEncryptionTypes retrieval and decoding: the hyphenated
           name is accepted by -Properties; an absent attribute comes back as
           $null (NotConfigured), a set one as an integer (4, 24, 28 decoded as
           RC4, AES, RC4+AES). krbtgt carries the attribute with the value 0, not
           absent - decoded as NotConfigured, and excluded anyway (point 3).
        2. Enabled and PasswordLastSet are populated when requested by name.
        3. krbtgt is excluded by RID 502, including under -IncludeDisabled. The
           krbtgt_<n> clause was not exercised: the lab has no RODC.
        5. Ticket encryption actually issued, tested defensively on 27-Nov-2026:
           service tickets requested with klist get (standard Windows client, on
           the DC) and cross-checked against the 4769 events. svc-backup and
           svc-web (0x04) -> RC4 (0x17); svc-mixed (0x1C), svc-default (absent)
           and svc-modern (0x18) -> AES256 (0x12). klist and 4769 agree. The AES256
           ticket of svc-default is what the KB5073381 default (0x18) predicts on
           an up-to-date DC.
      Verified in the session of 12-31 Dec 2026 (lab/sessions/2026-12-rc4-5b.md;
      KDC DC01 20348.5873, client SRV01 20348.6019):
        5b. Member server restricted to RC4 only (client policy 0x4), ticket
           requested by an unprivileged account for each fixture: svc-web,
           svc-backup (0x04) and svc-rc4aes (0x24) -> RC4 ticket (0x17);
           svc-mixed (0x1C) -> AES256 ticket (0x12), RC4 session key;
           svc-modern (0x18) -> refused, KDCSVC 208 (Error), 4769 failure 0xE;
           svc-default (absent) and svc-nocipher (0x20) -> refused, KDCSVC 203
           (Error), 4769 failure 0xE.
        6. The DC listing: 'Windows Server 2022 Datacenter' / '10.0 (20348)' on
           the lab DC (12-Dec-2026), Covered, no warning. The RODC clause
           (PARTIAL_SECRETS_ACCOUNT) and the other builds cannot be exercised on
           the lab (single writable DC, Server 2022).
      Verified on 2-Jan-2027 (lab/sessions/2027-01-rc4-grading-validation.md;
      DC01 20348.5873, Windows PowerShell 5.1):
        7. Rc4Exposure / Rc4Basis on the seven seeded fixtures under the three
           postures, with RC4+AES and NoTicketCipher graded from the posture
           (decision of 31-Dec-2026): 21 rows as expected. svc-mixed and
           svc-nocipher read Medium / Exposed / DcPosture:<X> under Unknown and
           Exposed, Low / NotExposed / DcPosture:Protected under Protected.
           Console "declared X, effective X (1 DC(s) read from the directory)",
           no warning. The five historical rows unchanged against the 29-Nov
           sample. The sample outputs/sample-results/kerberoastable-accounts.csv
           is the Protected report of that run.
      Covered by Pester (tests/Get-KerberoastableAccounts.Tests.ps1, pwsh 7):
      the decoding of every mask listed above, the OS assessment, the posture
      resolution and the grading.
      (Point 4 of the pre-run checklist - zero rows against the unextended seed -
      no longer applies: the seed now carries the SPN fixtures.)

    Zero results - header-only CSV:
      The CSV is always written. With no finding it holds the header line only,
      with the same columns ($COLUMNS) and the same encoding as a populated report.
      A run that found nothing can therefore be told apart from a run that never
      happened: Get-CorrelatedRisks.ps1 reads a missing file as Unknown and a
      header-only file as zero findings.
      Measured on lab.local, 3-Dec-2026, Windows PowerShell 5.1.20348:
      -SearchBase 'OU=HR,DC=lab,DC=local'
      -> "0 result(s). Header-only CSV written to: ...", no warning; the file
      holds one line, with a BOM, and its header is identical (-ceq) to the
      populated report of the same session. Measured before the Rc4Exposure and
      Rc4Basis columns were added; the mechanism is unchanged.

    Requires the ActiveDirectory PowerShell module (RSAT-AD-PowerShell) and read
    access to the directory. No privilege beyond an ordinary domain account is
    needed: everything read here is readable by Authenticated Users by default.
#>

[CmdletBinding()]
param(
    [Parameter()]
    [ValidateSet('Unknown', 'Exposed', 'Protected')]
    [string]$DcRc4Posture = 'Unknown',

    [Parameter()]
    [switch]$IncludeDisabled,

    [Parameter()]
    [string]$SearchBase,

    [Parameter()]
    [string]$Server,

    [Parameter()]
    [string]$OutputPath = ".\KerberoastableAccounts_$(Get-Date -Format 'yyyyMMdd_HHmmss').csv"
)

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

# Output columns, defined once: used for a populated report and for the
# header-only file written when there is no result.
$COLUMNS = @(
    'Severity'
    'SamAccountName'
    'DisplayName'
    'ServicePrincipalName'
    'EncryptionType'
    'SupportedEncryptionTypesRaw'
    'Rc4Exposure'
    'Rc4Basis'
    'PasswordAge'
    'PasswordLastSet'
    'AdminCount'
    'Enabled'
    'OU'
    'DistinguishedName'
)

# UAC bits used by the LDAP bitwise filters
$ACCOUNTDISABLE          = 0x2
$SERVER_TRUST_ACCOUNT    = 0x2000       # writable DC
$PARTIAL_SECRETS_ACCOUNT = 0x04000000   # RODC

# msDS-SupportedEncryptionTypes cipher-family bits (MS-KILE 2.2.7). Higher bits
# (0x20 AES session key, 0x10000+ feature flags) do not select the ticket cipher.
$ETYPE_DES_CBC_CRC = 0x01
$ETYPE_DES_CBC_MD5 = 0x02
$ETYPE_RC4_HMAC    = 0x04
$ETYPE_AES128      = 0x08
$ETYPE_AES256      = 0x10

$ETYPE_DES_MASK = $ETYPE_DES_CBC_CRC -bor $ETYPE_DES_CBC_MD5
$ETYPE_AES_MASK = $ETYPE_AES128 -bor $ETYPE_AES256

$ENCTYPES_ATTR = 'msDS-SupportedEncryptionTypes'

# Builds named in the "Applies To" list of KB5073381 (CVE-2026-20833), read as
# operatingSystemVersion "10.0 (<build>)". 2012 / 2012 R2 (6.2 / 6.3) are listed
# with ESU only and handled apart.
$KB5073381_COVERED_BUILDS = @{
    14393 = 'Windows Server 2016'
    17763 = 'Windows Server 2019'
    20348 = 'Windows Server 2022'
    25398 = 'Windows Server, version 23H2'
    26100 = 'Windows Server 2025'
}
$KB5073381_LAST_KNOWN_BUILD = 26100

$SEVERITY_RANK = @{ 'Critical' = 0; 'High' = 1; 'Medium' = 2; 'Low' = 3 }

# ---------------------------------------------------------------------------
# Pure functions - no directory access, tested by
# tests/Get-KerberoastableAccounts.Tests.ps1
# ---------------------------------------------------------------------------

function ConvertTo-EncryptionTypeLabel {
    # msDS-SupportedEncryptionTypes -> fixed label (see .NOTES).
    param([AllowNull()]$RawValue)

    # Verified on lab.local, 27-Nov-2026: the AD module returns $null when the
    # attribute is absent and an [int] when it is set.
    if ($null -eq $RawValue) { return 'NotConfigured' }

    $mask = [int64]$RawValue
    # 0 (krbtgt) is read like an absent attribute - assumed, see .NOTES.
    if ($mask -eq 0) { return 'NotConfigured' }

    $families = New-Object System.Collections.Generic.List[string]
    if ($mask -band $ETYPE_DES_MASK) { $families.Add('DES') }
    if ($mask -band $ETYPE_RC4_HMAC) { $families.Add('RC4') }
    if ($mask -band $ETYPE_AES_MASK) { $families.Add('AES') }

    # Set, non-zero, but no cipher bit: 0x20 alone, a feature flag alone.
    if ($families.Count -eq 0) { return 'NoTicketCipher' }
    return ($families.ToArray() -join '+')
}

function Get-DcOsAssessment {
    # Reads one DC's operatingSystem / operatingSystemVersion against the
    # "Applies To" list of KB5073381. Hardens = $true when the DC cannot have
    # received the CVE-2026-20833 updates. Never says "protected": the patch level
    # is not in the directory.
    param(
        [AllowNull()][AllowEmptyString()][string]$OperatingSystem,
        [AllowNull()][AllowEmptyString()][string]$OperatingSystemVersion
    )

    $os  = if ($null -eq $OperatingSystem) { '' } else { $OperatingSystem.Trim() }
    $ver = if ($null -eq $OperatingSystemVersion) { '' } else { $OperatingSystemVersion.Trim() }

    if ($os -eq '') {
        return [pscustomobject]@{ Status = 'Unreadable'; Hardens = $false; Detail = 'operatingSystem empty' }
    }
    if ($os -notmatch '^Windows') {
        return [pscustomobject]@{ Status = 'NonWindows'; Hardens = $true; Detail = "non-Windows KDC ($os): no CVE-2026-20833 update" }
    }
    if ($ver -notmatch '^(\d+)\.(\d+)\s*\((\d+)\)') {
        return [pscustomobject]@{ Status = 'Unreadable'; Hardens = $false; Detail = "operatingSystemVersion '$ver' not parsed" }
    }
    $major = [int]$Matches[1]
    $minor = [int]$Matches[2]
    $build = [int]$Matches[3]

    if ($major -lt 6 -or ($major -eq 6 -and $minor -lt 2)) {
        return [pscustomobject]@{ Status = 'OutOfSupport'; Hardens = $true; Detail = "$os $ver is outside the Applies To list of KB5073381" }
    }
    if ($major -eq 6) {
        return [pscustomobject]@{ Status = 'EsuOnly'; Hardens = $false; Detail = "$os $ver is covered by KB5073381 only with ESU, which the directory does not show" }
    }
    if ($KB5073381_COVERED_BUILDS.ContainsKey($build)) {
        return [pscustomobject]@{ Status = 'Covered'; Hardens = $false; Detail = "$($KB5073381_COVERED_BUILDS[$build]) (build $build): updatable, patch level not readable from the directory" }
    }
    if ($build -gt $KB5073381_LAST_KNOWN_BUILD) {
        return [pscustomobject]@{ Status = 'NewerBuild'; Hardens = $false; Detail = "build $build is newer than the KB5073381 list" }
    }
    return [pscustomobject]@{ Status = 'OutOfSupport'; Hardens = $true; Detail = "$os $ver (build $build) is not in the Applies To list of KB5073381" }
}

function Resolve-DcRc4Posture {
    # Declared posture + DC listing -> effective posture. The directory can only
    # make the posture stricter. Messages are warnings for the caller to emit.
    param(
        [Parameter(Mandatory)][ValidateSet('Unknown', 'Exposed', 'Protected')][string]$Declared,
        [AllowNull()][object[]]$DomainControllers,
        [bool]$ListingFailed = $false
    )

    $assessments = New-Object System.Collections.Generic.List[object]
    $messages    = New-Object System.Collections.Generic.List[string]
    $hardening   = New-Object System.Collections.Generic.List[string]

    foreach ($dc in $DomainControllers) {
        if ($null -eq $dc) { continue }
        $a = Get-DcOsAssessment -OperatingSystem $dc.OperatingSystem -OperatingSystemVersion $dc.OperatingSystemVersion
        $assessments.Add([pscustomobject]@{
            Name       = $dc.Name
            IsReadOnly = [bool]$dc.IsReadOnly
            Status     = $a.Status
            Hardens    = $a.Hardens
            Detail     = $a.Detail
        })
        if ($a.Hardens) { $hardening.Add(('{0}: {1}' -f $dc.Name, $a.Detail)) }
        elseif ($a.Status -eq 'EsuOnly' -or $a.Status -eq 'Unreadable') {
            $messages.Add(('DC {0}: {1}. Confirm its RC4 posture by hand.' -f $dc.Name, $a.Detail))
        }
    }

    if ($ListingFailed -or $assessments.Count -eq 0) {
        $messages.Add('DC operating systems could not be read: the declared RC4 posture is neither confirmed nor contradicted by the directory.')
    }

    $effective = $Declared
    if ($Declared -ne 'Exposed' -and $hardening.Count -gt 0) {
        $effective = 'Exposed'
        if ($Declared -eq 'Protected') {
            $messages.Add(('-DcRc4Posture Protected is contradicted by the directory - graded Exposed: {0}' -f ($hardening.ToArray() -join '; ')))
        }
        else {
            $messages.Add(('DC RC4 posture Unknown hardened to Exposed by the directory: {0}' -f ($hardening.ToArray() -join '; ')))
        }
    }

    return [pscustomobject]@{
        Declared    = $Declared
        Effective   = $effective
        DcCount     = $assessments.Count
        Assessments = $assessments.ToArray()
        Messages    = $messages.ToArray()
    }
}

# Labels whose RC4 exposure is decided by the DC posture, not by the attribute
# (see "DC RC4 posture" in .NOTES):
#   NotConfigured  - the DC applies its own default (KB5073381).
#   NoTicketCipher - handled by the KDC like an absent attribute (KDCSVC 203,
#                    lab.local 29-Dec-2026).
#   RC4+AES        - AES ticket measured even for an RC4-only client, on a KDC at
#                    the November 2026 level (lab.local 29/31-Dec-2026).
$POSTURE_GRADED_LABELS = @('NotConfigured', 'NoTicketCipher', 'RC4+AES')

function Get-Rc4Exposure {
    # EncryptionType label + effective DC posture -> conclusion and its basis.
    param(
        [Parameter(Mandatory)][string]$EncryptionType,
        [Parameter(Mandatory)][ValidateSet('Unknown', 'Exposed', 'Protected')][string]$DcPosture
    )
    if ($POSTURE_GRADED_LABELS -contains $EncryptionType) {
        $exposure = if ($DcPosture -eq 'Protected') { 'NotExposed' } else { 'Exposed' }
        return [pscustomobject]@{ Exposure = $exposure; Basis = "DcPosture:$DcPosture" }
    }
    $exposure = if ($EncryptionType -eq 'AES') { 'NotExposed' } else { 'Exposed' }
    return [pscustomobject]@{ Exposure = $exposure; Basis = 'Attribute' }
}

function Get-KerberoastSeverity {
    param([bool]$Privileged, [bool]$Rc4Exposed)
    if ($Privileged -and $Rc4Exposed) { return 'Critical' }
    if ($Privileged)                  { return 'High' }
    if ($Rc4Exposed)                  { return 'Medium' }
    return 'Low'
}

# ---------------------------------------------------------------------------
# Directory access - everything below needs the ActiveDirectory module.
# Skipped when the script is dot-sourced (tests load the functions above only).
# ---------------------------------------------------------------------------

function Invoke-Main {
    if (-not (Get-Module -ListAvailable -Name ActiveDirectory)) {
        throw "The ActiveDirectory module is not installed. Install RSAT (RSAT-AD-PowerShell) and re-run."
    }
    Import-Module ActiveDirectory -ErrorAction Stop

    # objectCategory=person excludes computers (whose objectClass also contains
    # 'user') and managed service accounts. 1.2.840.113556.1.4.803 =
    # LDAP_MATCHING_RULE_BIT_AND.
    $ldapClauses = @(
        '(objectCategory=person)'
        '(objectClass=user)'
        '(servicePrincipalName=*)'
    )
    if (-not $IncludeDisabled) {
        $ldapClauses += "(!(userAccountControl:1.2.840.113556.1.4.803:=$ACCOUNTDISABLE))"
    }
    $ldapFilter = '(&' + ($ldapClauses -join '') + ')'
    Write-Verbose "LDAP filter: $ldapFilter"

    $dcParams = @{ ErrorAction = 'Stop' }
    if ($Server) { $dcParams.Server = $Server }
    $adParams = $dcParams.Clone()
    if ($SearchBase) { $adParams.SearchBase = $SearchBase }

    # Calculated properties are requested by name: the AD module does not derive
    # PasswordLastSet from pwdLastSet on its own (26-Aug-2026 lab run).
    # Verified on lab.local, 27-Nov-2026: the hyphenated attribute name is accepted
    # by -Properties and readable with $u.'msDS-SupportedEncryptionTypes'.
    $queryProps = @(
        'DisplayName', 'servicePrincipalName', $ENCTYPES_ATTR,
        'PasswordLastSet', 'adminCount', 'Enabled'
    )

    try {
        $users = Get-ADUser -LDAPFilter $ldapFilter -Properties $queryProps @adParams
    }
    catch {
        throw "Failed to query Active Directory: $($_.Exception.Message)"
    }
    Write-Verbose "Retrieved $(@($users).Count) user account(s) with an SPN"

    # DC listing, whole domain (never -SearchBase): writable DCs and RODCs.
    # Point 6 of the Validation status, measured on lab.local 12-Dec-2026: the lab
    # DC reads 'Windows Server 2022 Datacenter' / '10.0 (20348)'. The RODC clause
    # cannot be exercised on the lab (no RODC).
    $dcFilter = '(|(userAccountControl:1.2.840.113556.1.4.803:={0})(userAccountControl:1.2.840.113556.1.4.803:={1}))' -f $SERVER_TRUST_ACCOUNT, $PARTIAL_SECRETS_ACCOUNT
    $dcList = New-Object System.Collections.Generic.List[object]
    $listingFailed = $false
    try {
        $dcObjects = Get-ADComputer -LDAPFilter $dcFilter -Properties 'operatingSystem', 'operatingSystemVersion', 'userAccountControl' @dcParams
        foreach ($dcObject in $dcObjects) {
            if ($null -eq $dcObject) { continue }
            $dcList.Add([pscustomobject]@{
                Name                   = $dcObject.Name
                OperatingSystem        = [string]$dcObject.operatingSystem
                OperatingSystemVersion = [string]$dcObject.operatingSystemVersion
                IsReadOnly             = (([int64]$dcObject.userAccountControl -band $PARTIAL_SECRETS_ACCOUNT) -ne 0)
            })
        }
    }
    catch {
        $listingFailed = $true
        Write-Warning "Failed to list the domain controllers: $($_.Exception.Message)"
    }

    $posture = Resolve-DcRc4Posture -Declared $DcRc4Posture -DomainControllers $dcList.ToArray() -ListingFailed $listingFailed
    foreach ($message in $posture.Messages) { Write-Warning $message }
    foreach ($assessment in $posture.Assessments) {
        Write-Verbose ('DC {0} (RODC: {1}): {2} - {3}' -f $assessment.Name, $assessment.IsReadOnly, $assessment.Status, $assessment.Detail)
    }

    $now = Get-Date
    $rawRows = New-Object System.Collections.Generic.List[object]

    foreach ($u in $users) {
        if ($null -eq $u) { continue }
        # krbtgt (RID 502) and RODC krbtgt_<n>: system-managed random keys, not a
        # target. RID 502 exclusion verified on lab.local, 27-Nov-2026
        # (-IncludeDisabled). The krbtgt_<n> clause has not been exercised: the lab
        # has no RODC.
        if ($u.SID -and $u.SID.Value -match '-502$') { continue }
        if ($u.SamAccountName -like 'krbtgt_*')     { continue }

        $rawEnc   = $u.$ENCTYPES_ATTR
        $encLabel = ConvertTo-EncryptionTypeLabel -RawValue $rawEnc

        # Point 7 of the Validation status, verified on lab.local 2-Jan-2027:
        # RC4+AES (0x1C) and NoTicketCipher (0x20) graded from the DC posture, like
        # NotConfigured; 0x24 stays Exposed on its attribute (RC4 ticket measured).
        $rc4 = Get-Rc4Exposure -EncryptionType $encLabel -DcPosture $posture.Effective
        $privileged = ($u.adminCount -eq 1)
        $severity   = Get-KerberoastSeverity -Privileged $privileged -Rc4Exposed ($rc4.Exposure -eq 'Exposed')

        $passwordAge = if ($u.PasswordLastSet) { [int]($now - $u.PasswordLastSet).TotalDays } else { $null }

        # Strip the leading CN=... component, handling escaped commas inside the CN
        $ou = ($u.DistinguishedName -split '(?<!\\),', 2)[1]

        $rawRows.Add([PSCustomObject]@{
            Severity                    = $severity
            SamAccountName              = $u.SamAccountName
            DisplayName                 = $u.DisplayName
            ServicePrincipalName        = (@($u.servicePrincipalName) | Sort-Object) -join '; '
            EncryptionType              = $encLabel
            SupportedEncryptionTypesRaw = $rawEnc
            Rc4Exposure                 = $rc4.Exposure
            Rc4Basis                    = $rc4.Basis
            PasswordAge                 = $passwordAge
            PasswordLastSetDt           = $u.PasswordLastSet
            AdminCount                  = $u.adminCount
            Enabled                     = $u.Enabled
            OU                          = $ou
            DistinguishedName           = $u.DistinguishedName
        })
    }

    # Severity tier first, then oldest password (unknown age last), then SAM.
    # @() makes $results an array in every case (0, 1 or n rows): .Count is used below.
    $results = @($rawRows |
        Sort-Object `
            @{Expression = { $SEVERITY_RANK[$_.Severity] } }, `
            @{Expression = { if ($null -ne $_.PasswordAge) { 0 } else { 1 } } }, `
            @{Expression = 'PasswordAge'; Descending = $true }, `
            SamAccountName |
        ForEach-Object {
            [PSCustomObject]@{
                Severity                    = $_.Severity
                SamAccountName              = $_.SamAccountName
                DisplayName                 = $_.DisplayName
                ServicePrincipalName        = $_.ServicePrincipalName
                EncryptionType              = $_.EncryptionType
                SupportedEncryptionTypesRaw = $_.SupportedEncryptionTypesRaw
                Rc4Exposure                 = $_.Rc4Exposure
                Rc4Basis                    = $_.Rc4Basis
                PasswordAge                 = $_.PasswordAge
                PasswordLastSet             = if ($_.PasswordLastSetDt) { $_.PasswordLastSetDt.ToString('yyyy-MM-dd HH:mm:ss') } else { $null }
                AdminCount                  = $_.AdminCount
                Enabled                     = $_.Enabled
                OU                          = $_.OU
                DistinguishedName           = $_.DistinguishedName
            }
        })

    # Always write a file: the header line only when there is no result, so that
    # "ran, found nothing" cannot be mistaken for "not run" (see .NOTES).
    try {
        if ($results.Count -eq 0) {
            # Measured on lab.local, 3-Dec-2026, Windows PowerShell 5.1.20348: one
            # line, BOM, header identical to the populated report. Also covered by
            # tests/Detectors.EmptyResult.Tests.ps1 (pwsh 7).
            $header = ($COLUMNS | ForEach-Object { '"{0}"' -f $_ }) -join ','
            Set-Content -LiteralPath $OutputPath -Value $header -Encoding UTF8
        }
        else {
            # -NoTypeInformation is required on 5.1 and obsolete (warns) on 7.
            $exportParams = @{ LiteralPath = $OutputPath; Encoding = 'UTF8' }
            if ($PSVersionTable.PSVersion.Major -lt 6) { $exportParams.NoTypeInformation = $true }
            $results | Select-Object $COLUMNS | Export-Csv @exportParams
        }
    }
    catch {
        throw "Failed to write CSV to '$OutputPath': $($_.Exception.Message)"
    }

    if ($results.Count -eq 0) {
        Write-Host "0 result(s). Header-only CSV written to: $OutputPath"
    }
    else {
        Write-Host "Found $($results.Count) kerberoastable user account(s). Report written to: $OutputPath"
    }
    Write-Host ('DC RC4 posture: declared {0}, effective {1} ({2} DC(s) read from the directory).' -f $posture.Declared, $posture.Effective, $posture.DcCount)

    $results
}

if ($MyInvocation.InvocationName -ne '.') {
    Invoke-Main
}
