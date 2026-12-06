<#
    Test double for the ActiveDirectory module - used by the Pester tests only,
    never shipped, never run against a domain controller.

    The detection scripts start with Get-Module -ListAvailable ActiveDirectory and
    Import-Module ActiveDirectory. A test puts tests/helpers first on PSModulePath
    and imports this file: the scripts then run end to end, on macOS or Linux,
    against an in-memory directory.

    Two ways to feed it:
      - Set-AdStubDirectory: a list of objects (users, groups, ...). Get-ADGroup
        and Get-ADObject look them up by -Identity (DN, SID, sAMAccountName or
        Name, case-insensitive), and Get-ADGroup answers the simple LDAP filter
        (sAMAccountName=<name>).
      - Set-AdStubHandler: a scriptblock that replaces one cmdlet. It receives
        the bound parameters as a hashtable.
    Get-ADDomain and Get-ADForest answer a single-domain forest 't.local'
    (domain SID S-1-5-21-1-2-3) unless a handler replaces them.
#>

$script:Directory = @()
$script:Handlers  = @{}

function New-AdStubSid {
    # Stand-in for System.Security.Principal.SecurityIdentifier, which throws
    # PlatformNotSupported outside Windows. The scripts only read .Value.
    param([Parameter(Mandatory)][string]$Value)
    $o = [pscustomobject]@{ Value = $Value }
    $o | Add-Member -MemberType ScriptMethod -Name ToString -Value { $this.Value } -Force
    $o
}

function Reset-AdStub {
    $script:Directory = @()
    $script:Handlers  = @{}
}

function Set-AdStubDirectory {
    param([object[]]$Objects)
    $script:Directory = @($Objects)
}

function Set-AdStubHandler {
    param([Parameter(Mandatory)][string]$Command, [Parameter(Mandatory)][scriptblock]$Handler)
    $script:Handlers[$Command] = $Handler
}

function Find-AdStubObject {
    param([string]$Identity, [string]$ObjectClass)
    foreach ($o in $script:Directory) {
        if ($ObjectClass -and $o.ObjectClass -ne $ObjectClass) { continue }
        $keys = @($o.DistinguishedName, $o.SamAccountName, $o.Name)
        if ($o.PSObject.Properties['ObjectGUID'] -and $o.ObjectGUID) { $keys += [string]$o.ObjectGUID }
        if ($o.PSObject.Properties['SID'] -and $o.SID) { $keys += $o.SID.Value }
        if ($o.PSObject.Properties['objectSid'] -and $o.objectSid) { $keys += $o.objectSid.Value }
        foreach ($k in $keys) {
            if ($k -and [string]::Equals([string]$k, $Identity, [System.StringComparison]::OrdinalIgnoreCase)) { return $o }
        }
    }
    throw "Cannot find an object with identity: '$Identity' under: 'DC=t,DC=local'."
}

function Invoke-AdStub {
    param([string]$Command, [hashtable]$Bound, [scriptblock]$Default)
    if ($script:Handlers.ContainsKey($Command)) { return & $script:Handlers[$Command] $Bound }
    if ($Default) { return & $Default $Bound }
}

function Get-ADUser {
    [CmdletBinding()]
    param($Identity, [string]$Filter, [string]$LDAPFilter, $Properties, [string]$SearchBase, [string]$Server, $SearchScope)
    Invoke-AdStub 'Get-ADUser' $PSBoundParameters
}

function Get-ADServiceAccount {
    [CmdletBinding()]
    param($Identity, [string]$Filter, [string]$LDAPFilter, $Properties, [string]$SearchBase, [string]$Server)
    Invoke-AdStub 'Get-ADServiceAccount' $PSBoundParameters
}

function Get-ADComputer {
    [CmdletBinding()]
    param($Identity, [string]$Filter, [string]$LDAPFilter, $Properties, [string]$SearchBase, [string]$Server, $SearchScope)
    Invoke-AdStub 'Get-ADComputer' $PSBoundParameters
}

function Get-ADDomainController {
    [CmdletBinding()]
    param($Identity, [string]$Filter, [string]$Server)
    Invoke-AdStub 'Get-ADDomainController' $PSBoundParameters
}

function Get-ADObject {
    [CmdletBinding()]
    param($Identity, [string]$Filter, [string]$LDAPFilter, $Properties, [string]$SearchBase, [string]$Server, $SearchScope)
    Invoke-AdStub 'Get-ADObject' $PSBoundParameters {
        param($b)
        if ($b.ContainsKey('Identity')) { Find-AdStubObject -Identity ([string]$b.Identity) }
    }
}

function Get-ADGroup {
    [CmdletBinding()]
    param($Identity, [string]$Filter, [string]$LDAPFilter, $Properties, [string]$SearchBase, [string]$Server, $SearchScope)
    Invoke-AdStub 'Get-ADGroup' $PSBoundParameters {
        param($b)
        if ($b.ContainsKey('Identity')) { return Find-AdStubObject -Identity ([string]$b.Identity) -ObjectClass 'group' }
        if ($b.ContainsKey('LDAPFilter') -and $b.LDAPFilter -match '^\(sAMAccountName=([^)]+)\)$') {
            $name = $Matches[1]
            return @($script:Directory | Where-Object {
                $_.ObjectClass -eq 'group' -and [string]::Equals([string]$_.SamAccountName, $name, [System.StringComparison]::OrdinalIgnoreCase)
            })
        }
        throw "AD stub: unsupported Get-ADGroup call ($(@($b.Keys) -join ', '))."
    }
}

function Set-ADGroup {
    # Only -SamAccountName is supported (lab/Set-LabLocalizedGroupNames.ps1).
    [CmdletBinding(SupportsShouldProcess)]
    param($Identity, [string]$SamAccountName, [string]$Server)
    Invoke-AdStub 'Set-ADGroup' $PSBoundParameters {
        param($b)
        $o = Find-AdStubObject -Identity ([string]$b.Identity) -ObjectClass 'group'
        if ($b.ContainsKey('SamAccountName')) { $o.SamAccountName = $b.SamAccountName }
    }
}

function Rename-ADObject {
    # Renames the CN (Name and first RDN of the DN). Refuses, as a DC does, an
    # object whose systemFlags carry FLAG_DOMAIN_DISALLOW_RENAME (0x08000000).
    [CmdletBinding(SupportsShouldProcess)]
    param($Identity, [string]$NewName, [string]$Server)
    Invoke-AdStub 'Rename-ADObject' $PSBoundParameters {
        param($b)
        $o = Find-AdStubObject -Identity ([string]$b.Identity)
        if ($o.PSObject.Properties['systemFlags'] -and ([int64]$o.systemFlags -band 0x08000000)) {
            throw 'A system flag has been set on the object and does not allow the object to be moved or renamed.'
        }
        $parent = ([string]$o.DistinguishedName) -replace '^CN=(\\,|[^,])*,', ''
        $o.Name = $b.NewName
        $o.DistinguishedName = 'CN={0},{1}' -f $b.NewName, $parent
    }
}

function Get-ADDomain {
    [CmdletBinding()]
    param($Identity, [string]$Server)
    Invoke-AdStub 'Get-ADDomain' $PSBoundParameters {
        param($b)
        [pscustomobject]@{
            DNSRoot           = 't.local'
            NetBIOSName       = 'T'
            Forest            = 't.local'
            DistinguishedName = 'DC=t,DC=local'
            DomainSID         = New-AdStubSid 'S-1-5-21-1-2-3'
        }
    }
}

function Get-ADForest {
    [CmdletBinding()]
    param($Identity, [string]$Server)
    Invoke-AdStub 'Get-ADForest' $PSBoundParameters {
        param($b)
        [pscustomobject]@{ Name = 't.local'; RootDomain = 't.local'; Domains = @('t.local') }
    }
}

Export-ModuleMember -Function *
