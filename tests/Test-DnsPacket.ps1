# Synthetic DNS messages. No network connections, credentials or system changes.
# Offsets 0x0c and 0x0e hold the question name and its "test" label, respectively.
#requires -Version 5.1
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot '../windows/TestDnsRoute.ps1')

function ConvertFrom-HexBytes([string] $Hex) {
    return ,([byte[]]@(foreach ($pair in ($Hex.Trim() -split '\s+')) {
        [Convert]::ToByte($pair, 16)
    }))
}

function Assert-Rejected([string] $Case, [byte[]] $Wire) {
    try { Read-RouteDnsAnswer $Wire 'a.test' | Out-Null }
    catch { return }
    throw "Unexpected acceptance of $Case"
}

$single = '00 00 81 80 00 01 00 01 00 00 00 00'
$pair   = '00 00 81 80 00 01 00 02 00 00 00 00'
$empty  = '00 00 81 80 00 01 00 00 00 00 00 00'
$question = '01 61 04 74 65 73 74 00 00 01 00 01'
$aFields = '00 01 00 01 00 00 00 3c 00 04'
$cnameFields = '00 05 00 01 00 00 00 3c 00 04'
$aOwner = 'c0 0c'
$bOwner = '01 62 c0 0e'
$ip = '5d b8 d8 22'
$answer = "$aOwner $aFields $ip"
$alias = "$aOwner $cnameFields $bOwner"

$direct = @(Read-RouteDnsAnswer (ConvertFrom-HexBytes "$single $question $answer") 'a.test')
if ($direct.Count -ne 1 -or $direct[0] -ne '93.184.216.34') { throw 'Wrong direct IPv4 answer.' }
$viaAlias = @(Read-RouteDnsAnswer (ConvertFrom-HexBytes "$pair $question $bOwner $aFields $ip $alias") 'a.test')
if ($viaAlias.Count -ne 1 -or $viaAlias[0] -ne $direct[0]) { throw 'Wrong CNAME-chain result.' }

Assert-Rejected 'private destination' (ConvertFrom-HexBytes "$single $question $aOwner $aFields c0 a8 01 01")
Assert-Rejected 'empty answer section' (ConvertFrom-HexBytes "$empty $question")
Assert-Rejected 'unresolved alias' (ConvertFrom-HexBytes "$single $question $alias")
Assert-Rejected 'address for a different hostname' (ConvertFrom-HexBytes "$single $question $bOwner $aFields $ip")
Assert-Rejected 'address only in additional section' (ConvertFrom-HexBytes "00 00 81 80 00 01 00 00 00 00 00 01 $question $answer")
Assert-Rejected 'truncated RDATA' (ConvertFrom-HexBytes "$single $question $aOwner $aFields 5d b8 d8")
Assert-Rejected 'invalid name pointer' (ConvertFrom-HexBytes "$single $question c0 ff $aFields $ip")
Assert-Rejected 'extra trailing byte' (ConvertFrom-HexBytes "$single $question $answer 00")
Write-Output 'PASS: synthetic DNS A, compressed CNAME, address filtering and malformed replies.'
