# Offline tests. No cmdlet below reads or changes real network settings or HKLM.
[CmdletBinding()]
param()
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot '../windows/DnsEncryption.ps1')

$address = '217.144.190.216'
$script:Markers = @{}
$script:Entries = @{}
$script:AdapterAddresses = @()
$script:PolicyAddresses = @()
$script:DirectAccessAddresses = @()
$script:FailAfterAdd = $false
$script:FailRemove = $false
$script:Adds = 0
$script:Removes = 0

function Get-DohOwnership([string] $Address) { $script:Markers[$Address] }
function Set-DohOwnership([string] $Address, [string] $State) {
    if ($State) { $script:Markers[$Address] = $State } else { $script:Markers.Remove($Address) }
}
function Get-DnsClientDohServerAddress { [CmdletBinding()] param() $script:Entries.Values }
function Get-DnsClientServerAddress {
    [CmdletBinding()] param([string] $AddressFamily)
    [pscustomobject]@{ ServerAddresses = $script:AdapterAddresses }
}
function Get-DnsClientNrptRule { [CmdletBinding()] param() }
function Get-DnsClientNrptPolicy {
    [CmdletBinding()] param([switch] $Effective)
    [pscustomobject]@{ NameServers = $script:PolicyAddresses; DirectAccessDnsServers = $script:DirectAccessAddresses }
}
function Add-DnsClientDohServerAddress {
    [CmdletBinding(SupportsShouldProcess)]
    param($ServerAddress, $DohTemplate, [bool] $AutoUpgrade, [bool] $AllowFallbackToUdp)
    if ($script:Entries.ContainsKey($ServerAddress)) { throw 'Overwriting an existing mapping' }
    $script:Entries[$ServerAddress] = [pscustomobject]@{
        ServerAddress = $ServerAddress; DohTemplate = $DohTemplate
        AutoUpgrade = $AutoUpgrade; AllowFallbackToUdp = $AllowFallbackToUdp
    }
    $script:Adds++
    if ($script:FailAfterAdd) { throw 'Simulated failure after the DNS change' }
}
function Remove-DnsClientDohServerAddress {
    [CmdletBinding(SupportsShouldProcess)] param($ServerAddress)
    if ($script:FailRemove) { throw 'Simulated removal failure' }
    $script:Entries.Remove($ServerAddress)
    $script:Removes++
}
function Assert-True([bool] $Value, [string] $Reason) { if (-not $Value) { throw $Reason } }
function Assert-Fails([scriptblock] $Action) {
    try { & $Action } catch { return }
    throw 'Expected failure'
}

Enter-DohMapping $address
Enter-DohMapping $address
Assert-True ($script:Adds -eq 1 -and $script:Markers.Count -eq 1) 'Missing idempotency or ownership.'
Assert-True (Test-DohEntry $script:Entries[$address]) 'Expected strict encryption configuration.'
Assert-Fails { Enter-DohMapping '194.87.196.13' }
Remove-OwnedDohEntry $address
Remove-OwnedDohEntry $address
Assert-True ($script:Removes -eq 1 -and $script:Markers.Count -eq 0) 'Repeat removal failed.'

$script:AdapterAddresses = @($address)
Assert-Fails { Enter-DohMapping $address }
Assert-True ($script:Entries.Count -eq 0 -and $script:Markers.Count -eq 0) 'Modified a shared adapter resolver.'
Add-DnsClientDohServerAddress $address 'https://dns.magicdns.ru/dns-query' $true $false
Enter-DohMapping $address
Remove-OwnedDohEntry $address
Assert-True ($script:Markers.Count -eq 0 -and $script:Entries.Count -eq 1) 'Removed a borrowed mapping.'
$script:Entries[$address].AllowFallbackToUdp = $true
Assert-Fails { Enter-DohMapping $address }
Assert-True ($script:Entries[$address].AllowFallbackToUdp -and $script:Markers.Count -eq 0) 'Modified a conflicting mapping.'
$script:Entries.Clear()
$script:AdapterAddresses = @()

$script:FailAfterAdd = $true
Assert-Fails { Enter-DohMapping $address }
Assert-True ($script:Entries.Count -eq 0 -and $script:Markers.Count -eq 0) 'Interrupted add failed to roll back.'
$script:FailAfterAdd = $false
$script:Markers[$address] = 'owned-v1'
Enter-DohMapping $address
Assert-True ($script:Entries.Count -eq 1) 'A retry failed to recover the interrupted setup.'
$script:FailRemove = $true
Assert-Fails { Remove-OwnedDohEntry $address }
Assert-True ($script:Entries.Count -eq 1 -and $script:Markers.Count -eq 1) 'Failed removal lost ownership.'
$script:FailRemove = $false
$script:PolicyAddresses = @($address)
Remove-OwnedDohEntry $address
Assert-True ($script:Markers.Count -eq 0 -and $script:Entries.Count -eq 1) 'Removed a mapping now in use by another policy.'
$script:PolicyAddresses = @()
$script:Entries.Clear()
Enter-DohMapping $address
$script:DirectAccessAddresses = "203.0.113.12;$address"
Remove-OwnedDohEntry $address
Assert-True ($script:Markers.Count -eq 0 -and $script:Entries.Count -eq 1) 'Removed a mapping shared with a DirectAccess policy.'
$script:DirectAccessAddresses = @()
$script:Entries.Clear()
Enter-DohMapping $address
$script:Entries[$address].DohTemplate = 'https://dns.example.test/query'
Remove-OwnedDohEntry $address
Assert-True ($script:Markers.Count -eq 0 -and $script:Entries.Count -eq 1) 'Removed an externally changed mapping.'
Write-Output 'PASS: DoH ownership, borrowing, conflicts, interruption, retry and shared-use rollback including DirectAccess (mocked).'
