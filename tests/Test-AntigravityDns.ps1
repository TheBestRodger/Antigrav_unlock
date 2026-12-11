# Run in a fresh PowerShell process. All DNS rules below live in memory.
[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot '../windows/DnsEncryption.ps1')
. (Join-Path $PSScriptRoot '../windows/DnsRoute.ps1')

# Common parameters such as -ErrorAction and -Confirm work as on the real cmdlets.
function Assert-Admin {}
function Assert-ClearClient {}
function Get-Process { [CmdletBinding()] param([string] $Name) }
function Assert-Resolver {
    param([string] $Server)
    if ($script:ResolverFails) { throw 'Fixture: resolver unavailable.' }
}
function Assert-WindowsResolution {
    if ($script:LookupFails) { throw 'Simulated Windows DNS failure.' }
}
function Enter-DohMapping([string] $Server) { $script:DohMarkers[$Server] = $true }
function Remove-OwnedDohEntry([string] $Address) {
    if (-not $script:ResolverNames.Contains($Address)) { throw "Wrong resolver cleanup: $Address" }
    if ($Address -eq $script:FailedDohCleanup) { throw "Fixture: access denied" }
    $script:DohMarkers.Remove($Address)
}
function Get-DohOwnership([string] $Address) { $script:DohMarkers[$Address] }
function Get-DohEntry([string] $Address) { $script:DohMarkers[$Address] }
function Test-DohEntry($Entry) { $Entry -eq $true }
function Clear-DnsClientCache { [CmdletBinding()] param() }

# Fail closed if a future version puts an adapter/encryption change directly
# in the orchestration code instead of its mocked DoH helper.
function Add-DnsClientDohServerAddress { throw 'A real DNS operation escaped its test double.' }
function Set-DnsClientDohServerAddress { throw 'A real DNS operation escaped its test double.' }
function Remove-DnsClientDohServerAddress { throw 'A real DNS operation escaped its test double.' }
function Set-DnsClientNrptRule { throw 'Enable must not rewrite existing rules.' }
function Set-DnsClientServerAddress { throw 'Enable must not modify adapter settings.' }

function Get-DnsClientNrptRule {
    [CmdletBinding()]
    param([string[]] $Name)
    foreach ($rule in $script:FakeRules.Values) {
        if ($Name -and $Name -contains $rule.Name) {
            $script:NamedReads++
            if ($script:ChangeBeforeRemoval) { $rule.NameServers = @('203.0.113.99') }
        }
        if (-not $Name -or $Name -contains $rule.Name) { $rule }
    }
}

function Get-DnsClientNrptPolicy {
    [CmdletBinding()]
    param([switch] $Effective)
    if ($script:PolicyReadFails) { throw 'Fixture: CIM access denied' }
    if ($script:PolicyVisible) {
        foreach ($rule in $script:FakeRules.Values) { $rule }
        foreach ($policy in $script:ExtraPolicies) { $policy }
    }
}

function Add-DnsClientNrptRule {
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [string[]] $Namespace,
        [string[]] $NameServers,
        [string] $DisplayName,
        [string] $Comment,
        [switch] $PassThru
    )
    $rule = [pscustomobject]@{
        Name        = [guid]::NewGuid().ToString('B')
        Namespace   = $Namespace
        NameServers = $NameServers
        DisplayName = $DisplayName
        Comment     = $Comment
    }
    $script:FakeRules.Add($rule.Name, $rule)
    $script:Added++
    if ($PassThru) { $rule }
}

function Remove-DnsClientNrptRule {
    [CmdletBinding(SupportsShouldProcess)]
    param([string[]] $Name, [switch] $Force)
    foreach ($id in $Name) {
        if (-not $script:FakeRules.ContainsKey($id)) { throw "Unexpected rule deletion: $id" }
        $script:FakeRules.Remove($id)
        $script:Removed++
    }
}

function Get-ScheduledTask {
    [CmdletBinding()]
    param([string] $TaskName, [string] $TaskPath)
    if ($script:TaskReadFails) { throw 'Fixture: scheduled tasks unavailable.' }
    foreach ($task in $script:LegacyTasks) {
        if ($TaskPath -and $TaskPath -ne $task.TaskPath) { continue }
        if (-not $TaskName -or $task.TaskName -eq $TaskName) { $task }
    }
}

function Disable-ScheduledTask {
    [CmdletBinding()]
    param([string] $TaskName, [string] $TaskPath)
    foreach ($task in $script:LegacyTasks) {
        if ($task.TaskName -eq $TaskName -and $task.TaskPath -eq $TaskPath) {
            $task.State = 'Disabled'
            $script:DisabledTasks++
            return
        }
    }
    throw "Unexpected task disable: $TaskName"
}

function Reset-FakeDns {
    $script:FakeRules = @{}
    $script:Added = 0
    $script:Removed = 0
    $script:PolicyVisible = $true
    $script:PolicyReadFails = $false
    $script:FailedDohCleanup = ''
    $script:LookupFails = $false
    $script:ResolverFails = $false
    $script:TaskReadFails = $false
    $script:ExtraPolicies = @()
    $script:DohMarkers = @{}
    $script:NamedReads = 0
    $script:ChangeBeforeRemoval = $false
    $script:LegacyTasks = @()
    $script:DisabledTasks = 0
}

function Assert-True([bool] $Condition, [string] $Message) {
    if (-not $Condition) { throw $Message }
}

function Assert-Fails([scriptblock] $Action, [string] $Message) {
    try { & $Action | Out-Null }
    catch { return }
    throw $Message
}

$resolver = $script:Server
$otherResolver = '203.0.113.2'

Reset-FakeDns
$foreign = Add-DnsClientNrptRule -Namespace 'example.test' -NameServers $otherResolver -Comment 'Other application' -PassThru
Enable-AntigravityDns -Server $resolver | Out-Null
Assert-True ((Show-RouteStatus) -eq 'on') 'Effective, encrypted rule must be reported as on.'
Assert-True ($script:FakeRules.Count -eq 2) 'Enable must create exactly one rule.'
$owned = @(Get-DnsClientNrptRule | Where-Object Comment -eq $script:OwnerTag)
Assert-True ($owned.Count -eq 1) 'Missing owner tag on the new rule.'
Assert-True ($owned[0].NameServers -contains $resolver) 'Unexpected resolver address.'
$expected = @('cloudcode-pa.googleapis.com', 'daily-cloudcode-pa.googleapis.com', 'aicode.googleapis.com')
Assert-True (@(Compare-Object $expected $owned[0].Namespace).Count -eq 0) 'The rule must affect only the three exact hostnames.'
Enable-AntigravityDns -Server $resolver | Out-Null
Assert-True ($script:Added -eq 2 -and $script:Removed -eq 0) 'Repeated Enable changed an existing rule.'
Assert-Fails { Enable-AntigravityDns -Server $otherResolver } 'Changing resolver on an active rule must require an explicit removal.'
Assert-True ($script:Added -eq 2 -and $script:Removed -eq 0) 'A conflicting Enable altered the existing rules.'
Disable-AntigravityDns | Out-Null
Disable-AntigravityDns | Out-Null
Assert-True ($script:NamedReads -ge 1) 'Remove did not recheck the rule by name.'
Assert-True ((Show-RouteStatus) -eq 'off') 'After rollback no active rule should remain.'
Assert-True ($script:FakeRules.Count -eq 1 -and $script:FakeRules.ContainsKey($foreign.Name) -and $script:Removed -eq 1) 'Remove did not preserve the foreign rule or was not idempotent.'

Reset-FakeDns
$foreign = Add-DnsClientNrptRule -Namespace $expected[0] -NameServers $otherResolver -Comment 'Existing VPN policy' -PassThru
Assert-Fails { Enable-AntigravityDns -Server $resolver } 'A conflicting foreign DNS rule must block Enable.'
Assert-True ($script:FakeRules.ContainsKey($foreign.Name) -and $script:Added -eq 1 -and $script:Removed -eq 0) 'Conflict handling modified DNS rules.'

Reset-FakeDns
$script:ExtraPolicies = @([pscustomobject]@{Namespace = '.googleapis.com'; NameServers = $otherResolver})
Assert-Fails { Enable-AntigravityDns -Server $resolver } 'An overlapping suffix policy present only in effective policy must block Enable.'
Assert-True ($script:Added -eq 0 -and $script:Removed -eq 0) 'Enable wrote a rule despite an overlapping effective policy.'

Reset-FakeDns
$foreign = Add-DnsClientNrptRule -Namespace 'example.test' -NameServers $otherResolver -Comment 'Existing VPN policy' -PassThru
$script:PolicyVisible = $false
Assert-Fails { Enable-AntigravityDns -Server $resolver } 'A newly created rule missing from effective policy must fail Enable.'
Assert-True ($script:Added -eq 2 -and $script:Removed -eq 1) 'Failed Enable did not roll back its own write.'
Assert-True ($script:FakeRules.Count -eq 1 -and $script:FakeRules.ContainsKey($foreign.Name)) 'Rollback affected another application.'

Reset-FakeDns
$script:LookupFails = $true
Assert-Fails { Enable-AntigravityDns -Server $resolver } 'A failed native DNS lookup must prevent setup.'
Assert-True ($script:Added -eq 1 -and $script:Removed -eq 1 -and $script:FakeRules.Count -eq 0) 'A DNS failure left a partial installation.'
Assert-True ($script:DohMarkers.Count -eq 0) 'Failed enable retained a newly created DoH marker.'

Reset-FakeDns
$script:DohMarkers[$resolver] = $true
$script:LookupFails = $true
Assert-Fails { Enable-AntigravityDns -Server $resolver } 'The failing lookup must abort setup.'
Assert-True ($script:DohMarkers.ContainsKey($resolver) -and $script:FakeRules.Count -eq 0) 'Rollback removed a pre-existing DoH marker.'

Reset-FakeDns
Enable-AntigravityDns -Server $resolver | Out-Null
$script:ChangeBeforeRemoval = $true
Assert-Fails { Disable-AntigravityDns } 'A rule altered between reads must be kept.'
Assert-True ($script:Removed -eq 0 -and $script:NamedReads -eq 1) 'Concurrent modification was not preserved.'

Reset-FakeDns
$script:DohMarkers[$resolver] = $true
$script:DohMarkers[$otherResolver] = $true
Assert-True ((Show-RouteStatus) -like 'partial *') 'An orphaned DoH marker must be visible.'
Disable-AntigravityDns | Out-Null
Assert-True (!$script:DohMarkers.ContainsKey($resolver) -and $script:DohMarkers.ContainsKey($otherResolver)) 'Cleanup must target only the configured resolver.'

$legacy = '194.87.196.13'
Reset-FakeDns
$script:DohMarkers[$legacy] = $true
Assert-True ((Show-RouteStatus) -like "partial *$legacy*dns off*") 'Old DoH marker must identify its address and cleanup command.'
Disable-AntigravityDns | Out-Null
Assert-True ($script:DohMarkers.Count -eq 0) 'Old orphaned DoH marker was not removed.'

Reset-FakeDns
$owned = Add-DnsClientNrptRule -Namespace $expected -NameServers $legacy -DisplayName $script:RuleTitle -Comment $script:OwnerTag -PassThru
$foreign = Add-DnsClientNrptRule -Namespace 'vpn.test' -NameServers $legacy -Comment 'Foreign' -PassThru
$script:DohMarkers[$legacy] = $true
Assert-True ((Show-RouteStatus) -like "partial *$legacy*") 'Legacy NRPT rule must report the actual resolver.'
$script:FailedDohCleanup = $legacy
$details = [Collections.Generic.List[string]]::new()
try { Disable-AntigravityDns | ForEach-Object { $details.Add($_) } }
catch { $details.Add($_.Exception.Message) }
Assert-True (($details -join ' ') -like "*$($owned.Name)*$legacy*access denied*") 'Partial cleanup lost its successful change or failure details.'
Assert-True ($script:DohMarkers.ContainsKey($legacy) -and $script:FakeRules.ContainsKey($foreign.Name)) 'Failed cleanup lost ownership or removed a foreign rule.'
$script:FailedDohCleanup = ''
Disable-AntigravityDns | Out-Null
Assert-True ($script:FakeRules.Count -eq 1 -and $script:DohMarkers.Count -eq 0) 'Failed to complete the old resolver cleanup.'

Reset-FakeDns
Enable-AntigravityDns -Server $resolver | Out-Null
$script:PolicyReadFails = $true
Assert-Fails { Show-RouteStatus } 'A CIM read error was reported as a successful partial status.'

$legacyTask = {
    @([pscustomobject]@{
        TaskName = 'AG Unlocker DNS'
        TaskPath = '\'
        State    = 'Ready'
        Actions  = @([pscustomobject]@{ Execute = Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) 'AGUnlocker\ag_dns.exe' })
    })
}

Reset-FakeDns
$legacyRule = Add-DnsClientNrptRule -Namespace $expected -NameServers '127.0.0.53' -Comment 'AG_UNLOCKER_NRPT_V2' -PassThru
$script:LegacyTasks = & $legacyTask
$status = Show-RouteStatus
Assert-True ($status -like "partial *$($legacyRule.Name)*AG Unlocker DNS*dns off*") 'Legacy configuration must be visible in status with a cleanup hint.'
Enable-AntigravityDns -Server $resolver | Out-Null
Assert-True (-not $script:FakeRules.ContainsKey($legacyRule.Name)) 'Enable did not remove the legacy rule.'
Assert-True ($script:DisabledTasks -eq 1) 'Enable did not disable the legacy task.'
Assert-True ((Show-RouteStatus) -eq 'on') 'The new route must be active after migration.'
Disable-AntigravityDns | Out-Null
Assert-True ($script:FakeRules.Count -eq 0) 'Rollback left a rule behind.'

Reset-FakeDns
$edited = Add-DnsClientNrptRule -Namespace $expected -NameServers $otherResolver -Comment 'AG_UNLOCKER_NRPT_V2' -PassThru
$script:LegacyTasks = & $legacyTask
Assert-Fails { Enable-AntigravityDns -Server $resolver } 'A modified legacy rule must block Enable.'
Assert-True ($script:FakeRules.ContainsKey($edited.Name) -and $script:Added -eq 1 -and $script:Removed -eq 0) 'A modified legacy rule was removed or a new rule was written.'
Assert-Fails { Disable-AntigravityDns } 'An edited rule must stop cleanup before it changes the task.'
Assert-True ($script:DisabledTasks -eq 0) 'An edited legacy rule left its task disabled.'

Reset-FakeDns
$script:LegacyTasks = & $legacyTask
$script:LegacyTasks.TaskPath = '\OtherProduct\'
Disable-AntigravityDns | Out-Null
Assert-True ($script:DisabledTasks -eq 0) 'A task outside the legacy task folder was disabled.'

Reset-FakeDns
$script:LegacyTasks = & $legacyTask
$script:LegacyTasks.Actions += [pscustomobject]@{ ClassId = 'OtherAction' }
Assert-Fails { Disable-AntigravityDns } 'A task with an unrelated action must be kept.'
$script:LegacyTasks.Actions = @([pscustomobject]@{ Execute = 'C:\OtherProduct\ag_dns.exe' })
Assert-Fails { Disable-AntigravityDns } 'A task running a different program with the same filename must be kept.'
Assert-True ($script:DisabledTasks -eq 0) 'An edited legacy task was disabled.'

Reset-FakeDns
$script:TaskReadFails = $true
Assert-Fails { Show-RouteStatus } 'Task inventory failure must not look like clean DNS settings.'

Reset-FakeDns
$legacyRule = Add-DnsClientNrptRule -Namespace $expected -NameServers '127.0.0.53' -Comment 'AG_UNLOCKER_NRPT_V2' -PassThru
$script:LegacyTasks = & $legacyTask
$script:ResolverFails = $true
Assert-Fails { Enable-AntigravityDns -Server $resolver } 'Failed resolver check must block legacy migration.'
Assert-True ($script:DisabledTasks -eq 0 -and $script:Removed -eq 0) 'Failed network preflight changed existing settings.'
$script:ResolverFails = $false
$script:PolicyReadFails = $true
Assert-Fails { Enable-AntigravityDns -Server $resolver } 'A policy read failure must stop setup.'
Assert-True ($script:DisabledTasks -eq 0 -and $script:Removed -eq 0) 'Failed policy read changed existing settings.'

Reset-FakeDns
$legacyRule = Add-DnsClientNrptRule -Namespace $expected -NameServers '127.0.0.53' -Comment 'AG_UNLOCKER_NRPT_V2' -PassThru
$script:LegacyTasks = & $legacyTask
Disable-AntigravityDns | Out-Null
Assert-True (-not $script:FakeRules.ContainsKey($legacyRule.Name) -and $script:DisabledTasks -eq 1) 'dns off did not clean the legacy setup.'

Write-Output 'PASS: scoped DNS changes, migration, legacy cleanup, partial cleanup, read errors, conflicts, concurrent change, and rollback (all mocked).'
