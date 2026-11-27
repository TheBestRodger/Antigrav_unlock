# The caller holds the same machine-wide lock across the DoH and NRPT changes.
$script:ResolverNames = [ordered]@{
    '217.144.190.216' = 'dns.magicdns.ru'
    '109.120.187.249' = 'dns.magicdns.ru'
    '194.87.196.13' = 'dns.dns-ai.ru'
    '45.151.102.219' = 'dns.dns-ai.ru'
}
$script:DohOwnershipKey = 'HKLM:\SOFTWARE\AntigravityDnsRoute'

function Get-DohEntry([string] $Address) {
    # Filtering the full list distinguishes an absent entry from a failed CIM read.
    Get-DnsClientDohServerAddress -ErrorAction Stop | Where-Object ServerAddress -eq $Address
}

function Test-DohEntry($Entry) {
    $null -ne $Entry -and $script:ResolverNames.Contains($Entry.ServerAddress) -and
        $Entry.DohTemplate -ceq "https://$($script:ResolverNames[$Entry.ServerAddress])/dns-query" -and
        $Entry.AutoUpgrade -eq $true -and $Entry.AllowFallbackToUdp -eq $false
}

function Get-DohOwnership([string] $Address) {
    if ([Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess) {
        throw 'Откройте 64-разрядную PowerShell. В ней доступна общая запись о настройке DNS на этом компьютере.'
    }
    if (Test-Path -LiteralPath $script:DohOwnershipKey -ErrorAction Stop) {
        $properties = Get-ItemProperty -LiteralPath $script:DohOwnershipKey -ErrorAction Stop
        $marker = $properties.PSObject.Properties["Doh-$Address"]
        if ($null -ne $marker) {
            if ($marker.Value -ne 'owned-v1') {
                throw "У записи утилиты для $Address неизвестный формат. Требуется ручная проверка."
            }
            return $marker.Value
        }
    }
}

function Set-DohOwnership([string] $Address, [string] $State) {
    if ($State) {
        if (-not (Test-Path -LiteralPath $script:DohOwnershipKey -ErrorAction Stop)) {
            New-Item -Path $script:DohOwnershipKey -ErrorAction Stop | Out-Null
        }
        New-ItemProperty -LiteralPath $script:DohOwnershipKey -Name "Doh-$Address" -Value $State -PropertyType String -Force -ErrorAction Stop | Out-Null
    } else {
        # Leave other product values and subkeys intact.
        Remove-ItemProperty -LiteralPath $script:DohOwnershipKey -Name "Doh-$Address" -ErrorAction Stop
    }
}

function Test-DohServerInUse([string] $Address) {
    foreach ($adapter in Get-DnsClientServerAddress -AddressFamily IPv4 -ErrorAction Stop) {
        if ($adapter.ServerAddresses -contains $Address) { return $true }
    }
    $rules = @(Get-DnsClientNrptRule -ErrorAction Stop)
    $rules += @(Get-DnsClientNrptPolicy -Effective -ErrorAction Stop)
    foreach ($rule in $rules) {
        foreach ($servers in 'NameServers', 'DirectAccessDnsServers') {
            $addresses = ($rule.$servers -join ' ') -split '[\s,;]+'
            if ($addresses -contains $Address) { return $true }
        }
    }
    return $false
}

function Remove-OwnedDohEntry([string] $Address) {
    $state = Get-DohOwnership $Address
    if (-not $state) { return }
    $current = Get-DohEntry $Address
    if ($null -ne $current) {
        if (-not (Test-DohEntry $current)) {
            Write-Warning "Настройки зашифрованного DNS для $Address были изменены после установки и сохранены при откате."
        } elseif (Test-DohServerInUse $Address) {
            Write-Warning "Зашифрованный DNS для $Address оставлен в системе. Этот адрес используется другой настройкой Windows."
        } else {
            Remove-DnsClientDohServerAddress -ServerAddress $Address -Confirm:$false -ErrorAction Stop
            "Удалена запись DNS через HTTPS для $Address."
        }
    }
    Set-DohOwnership $Address ''
    "Снята метка DoH для $Address."
}

function Enter-DohMapping {
    param([Parameter(Mandatory)][ValidateNotNullOrEmpty()][string] $Server)
    if (-not $script:ResolverNames.Contains($Server)) { throw "Неподдерживаемый адрес DNS-сервера: $Server" }
    foreach ($other in $script:ResolverNames.Keys) {
        if ($other -ne $Server -and (Get-DohOwnership $other)) {
            throw "Перед сменой DNS-сервера отключите предыдущий маршрут через $other командой dns off."
        }
    }
    $owned = Get-DohOwnership $Server
    $current = Get-DohEntry $Server
    if ($null -ne $current) {
        if (-not (Test-DohEntry $current)) {
            throw "В Windows уже задана другая конфигурация зашифрованного DNS для $Server."
        }
        # A pre-existing compatible entry is borrowed without writing a marker.
        return
    }
    if (Test-DohServerInUse $Server) {
        throw "Адрес $Server уже используется в других настройках DNS Windows. Изменение режима шифрования затронуло бы и их."
    }
    # Write intent only after establishing absence. A crash before or after Add
    # leaves enough information to repeat setup or clean up on the next Remove.
    if (-not $owned) {
        Set-DohOwnership $Server 'owned-v1'
        "Добавлена метка DoH для $Server."
    }
    try {
        $template = "https://$($script:ResolverNames[$Server])/dns-query"
        Add-DnsClientDohServerAddress -ServerAddress $Server -DohTemplate $template -AutoUpgrade $true -AllowFallbackToUdp $false -Confirm:$false -ErrorAction Stop | Out-Null
        "Добавлена запись DNS через HTTPS для $Server."
        if (-not (Test-DohEntry (Get-DohEntry $Server))) {
            throw "Windows не подтвердила настройку DNS через HTTPS для $Server с запретом перехода на открытый DNS."
        }
    } catch {
        $failure = $_.Exception.Message
        try { Remove-OwnedDohEntry $Server }
        catch { throw "DoH ${Server}: $failure Ошибка отката: $($_.Exception.Message)" }
        throw "DoH ${Server}: $failure Откат завершён."
    }
}

function Exit-DohMapping {
    foreach ($address in $script:ResolverNames.Keys) { Remove-OwnedDohEntry $address }
}
