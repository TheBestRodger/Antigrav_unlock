# DoH and the HTTPS reachability check use WinHTTP with HTTP/2 enabled,
# pinned destination addresses and normal TLS certificate verification.
function New-RouteDnsQuery {
    param([string] $DnsName)
    $wire = [Collections.Generic.List[byte]]::new()
    # RFC 8484 recommends ID zero. One recursive IN/A question.
    $wire.AddRange([byte[]](0,0,1,0,0,1,0,0,0,0,0,0))
    foreach ($label in $DnsName.Split('.')) {
        if ($label -notmatch '^[a-zA-Z0-9-]{1,63}$') { throw 'Invalid DNS name.' }
        $wire.Add([byte]$label.Length)
        $wire.AddRange([Text.Encoding]::ASCII.GetBytes($label))
    }
    $wire.AddRange([byte[]](0,0,1,0,1))
    return [Convert]::ToBase64String($wire.ToArray()).TrimEnd('=').Replace('+','-').Replace('/','_')
}

function Get-RouteDnsWord {
    param([byte[]] $Wire, [int] $Offset)
    if ($Offset -lt 0 -or $Offset + 2 -gt $Wire.Length) { throw 'Truncated DNS packet.' }
    return (256 * $Wire[$Offset] + $Wire[$Offset + 1])
}

function Read-RouteDnsName {
    param([byte[]] $Wire, [ref] $Offset)
    $labels = [Collections.Generic.List[string]]::new()
    $seen = [Collections.Generic.HashSet[int]]::new()
    $pos = [int]$Offset.Value
    $jumped = $false
    $expanded = 1
    while ($pos -lt $Wire.Length -and $seen.Add($pos)) {
        $size = [int]$Wire[$pos]
        if ($size -ge 192) {
            $target = (Get-RouteDnsWord $Wire $pos) -band 0x3fff
            if ($target -lt 12 -or $target -ge $pos) { throw 'Invalid DNS name pointer.' }
            if (-not $jumped) { $Offset.Value = $pos + 2; $jumped = $true }
            $pos = $target
            continue
        }
        $pos++
        if ($size -eq 0) {
            if (-not $jumped) { $Offset.Value = $pos }
            return ($labels -join '.')
        }
        $expanded += $size + 1
        if ($size -gt 63 -or $expanded -gt 255 -or $pos + $size -gt $Wire.Length) {
            throw 'Invalid DNS label.'
        }
        $label = [Text.Encoding]::ASCII.GetString($Wire,$pos,$size)
        if ($label -notmatch '^[a-zA-Z0-9_-]+$') { throw 'Unexpected character in DNS name.' }
        $labels.Add($label)
        $pos += $size
    }
    throw 'Unterminated DNS name.'
}

function Test-RoutePublicAddress {
    param([Net.IPAddress] $Address)
    $b = $Address.GetAddressBytes()
    if ($b.Length -ne 4) { return $false }
    # Never direct a public-service probe at a loopback, LAN, documentation,
    # carrier NAT, benchmark, link-local or multicast destination.
    return -not (
        $b[0] -in 0,10,127 -or $b[0] -ge 224 -or
        ($b[0] -eq 100 -and $b[1] -ge 64 -and $b[1] -le 127) -or
        ($b[0] -eq 169 -and $b[1] -eq 254) -or
        ($b[0] -eq 172 -and $b[1] -ge 16 -and $b[1] -le 31) -or
        ($b[0] -eq 192 -and ($b[1] -eq 168 -or
            ($b[1] -eq 0 -and $b[2] -in 0,2) -or ($b[1] -eq 88 -and $b[2] -eq 99))) -or
        ($b[0] -eq 198 -and ($b[1] -in 18,19 -or ($b[1] -eq 51 -and $b[2] -eq 100))) -or
        ($b[0] -eq 203 -and $b[1] -eq 0 -and $b[2] -eq 113)
    )
}

function Read-RouteDnsAnswer {
    param([byte[]] $Wire, [string] $DnsName)
    if ($Wire.Length -lt 12 -or $Wire.Length -gt 65535 -or (Get-RouteDnsWord $Wire 0) -ne 0) {
        throw 'Unexpected DNS message length or ID.'
    }
    $flags = Get-RouteDnsWord $Wire 2
    if (($flags -band 0xfa0f) -ne 0x8000 -or (Get-RouteDnsWord $Wire 4) -ne 1) {
        throw 'DNS response was an error, truncated, or did not contain one question.'
    }
    $answers = Get-RouteDnsWord $Wire 6
    $count = $answers + (Get-RouteDnsWord $Wire 8) + (Get-RouteDnsWord $Wire 10)
    $pos = 12
    $question = Read-RouteDnsName $Wire ([ref]$pos)
    if ($question -ne $DnsName -or (Get-RouteDnsWord $Wire $pos) -ne 1 -or
        (Get-RouteDnsWord $Wire ($pos + 2)) -ne 1) { throw 'DNS question does not match.' }
    $pos += 4
    $aliases = @{}
    $addresses = @{}
    for ($i = 0; $i -lt $count; $i++) {
        $owner = Read-RouteDnsName $Wire ([ref]$pos)
        $kind = Get-RouteDnsWord $Wire $pos
        $class = Get-RouteDnsWord $Wire ($pos + 2)
        $length = Get-RouteDnsWord $Wire ($pos + 8)
        $pos += 10
        $end = $pos + $length
        if ($end -gt $Wire.Length) { throw 'Truncated DNS record.' }
        if ($i -lt $answers -and $class -eq 1) {
            if ($kind -eq 1) {
                if ($length -ne 4) { throw 'Malformed DNS A record.' }
                $address = [Net.IPAddress]::new([byte[]]$Wire[$pos..($end - 1)])
                if (-not (Test-RoutePublicAddress $address)) { throw 'DNS returned a non-public IPv4 address.' }
                if (-not $addresses.ContainsKey($owner)) { $addresses[$owner] = [Collections.Generic.List[string]]::new() }
                $addresses[$owner].Add($address.ToString())
            } elseif ($kind -eq 5) {
                $alias = Read-RouteDnsName $Wire ([ref]$pos)
                if ($pos -ne $end -or $aliases.ContainsKey($owner)) { throw 'Malformed DNS CNAME record.' }
                $aliases[$owner] = $alias
            }
        }
        $pos = $end
    }
    if ($pos -ne $Wire.Length) { throw 'Unexpected trailing DNS data.' }
    $name = $question
    $visited = @{}
    while ($aliases.ContainsKey($name)) {
        if ($visited.ContainsKey($name) -or $addresses.ContainsKey($name)) { throw 'Inconsistent DNS aliases.' }
        $visited[$name] = $true
        $name = $aliases[$name]
    }
    if (-not $addresses.ContainsKey($name)) { throw 'No public IPv4 answer for the requested name.' }
    $addresses[$name] | Select-Object -Unique
}

function Assert-Resolver {
    param([Parameter(Mandatory)][string] $Server)
    if (-not $script:ResolverNames.Contains($Server)) { throw "Неизвестный DNS-сервер: $Server" }
    $resolverName = $script:ResolverNames[$Server]
    Write-Host "Проверяется $resolverName ($Server)."
    if (-not ('AntigravityDns.WindowsDoh' -as [type])) {
        Add-Type -TypeDefinition $DohSource -ErrorAction Stop
    }
    $unavailable = [Collections.Generic.List[string]]::new()
    foreach ($dnsName in $script:Domains) {
        $query = New-RouteDnsQuery $dnsName
        try {
            $wire = [AntigravityDns.WindowsDoh]::Query($resolverName,$Server,$query)
            $addrs = @(Read-RouteDnsAnswer $wire $dnsName)
        } catch {
            Write-Warning "$resolverName ($Server) не вернул пригодный ответ для ${dnsName}: $($_.Exception.Message)"
            $unavailable.Add($dnsName)
            continue
        }
        $failures = [Collections.Generic.List[string]]::new()
        foreach ($ip in ($addrs | Select-Object -First 3)) {
            # HEAD without cookies or credentials. Even an HTTP 401/403/404
            # confirms a TLS session for this Google hostname and address.
            try {
                $code = [AntigravityDns.WindowsDoh]::CheckHttps($dnsName,$ip)
                Write-Host "$dnsName — DNS и TLS работают (HTTP $code)."
                break
            } catch {
                $cause = $_.Exception.InnerException
                if (-not $cause) { $cause = $_.Exception }
                $failures.Add("${ip}: $($cause.Message)")
            }
        }
        if ($failures.Count -eq [Math]::Min(3,$addrs.Count)) {
            Write-Warning "$dnsName — DNS ответил, но по полученным адресам не удалось установить HTTPS-соединение: $($failures -join '; ')"
            $unavailable.Add($dnsName)
        }
    }
    if ($unavailable.Count) {
        throw "Проверка маршрута через $Server не прошла для: $($unavailable -join ', ')."
    }
}
