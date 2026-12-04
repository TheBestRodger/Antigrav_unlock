param([ValidateSet('Status', 'Enable', 'Disable')][string] $Action)

$Server = '217.144.190.216'
$script:Domains = @('cloudcode-pa.googleapis.com', 'daily-cloudcode-pa.googleapis.com', 'aicode.googleapis.com')
$script:OwnerTag = 'AntigravityDnsRoute/v1'
$script:RuleTitle = 'Antigravity DNS route'
# The predecessor ("Antigravity Configurator") left its own NRPT rules and a
# logon task behind. Its forwarder is gone, so those rules black-hole DNS for
# exactly the domains below. They are recognised by this tag and cleaned up.
$script:LegacyRuleComment = 'AG_UNLOCKER_NRPT_V2'
$script:LegacyTaskNames = @('AG Unlocker DNS', 'AG Unlocker Watchdog')

function Assert-Admin {
    $user = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = [Security.Principal.WindowsPrincipal]::new($user)
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw 'Для изменения правил откройте PowerShell от имени администратора.'
    }
}

function Get-ClientConflicts {
    foreach ($scope in 'Process', 'User', 'Machine') {
        if ([Environment]::GetEnvironmentVariable('AG_LS_PROXY', $scope)) {
            "Старая настройка AG_LS_PROXY активна ($scope)."
        }
    }
    if (Get-Process -Name ag_dns -ErrorAction SilentlyContinue) {
        'Работает процесс старого анлокера ag_dns.exe.'
    }
    $jobs = Get-ScheduledTask -TaskPath '\' -ErrorAction Stop
    foreach ($job in $jobs) {
        if ($job.TaskName -in 'AG Unlocker DNS', 'AG Unlocker Watchdog' -and $job.State -ne 'Disabled') {
            "Включена задача старого анлокера: $($job.TaskName)."
        }
    }
    $hostsFile = Join-Path ([Environment]::SystemDirectory) 'drivers\etc\hosts'
    if (Test-Path -LiteralPath $hostsFile -PathType Leaf -ErrorAction Stop) {
        foreach ($line in (Get-Content -LiteralPath $hostsFile -ErrorAction Stop)) {
            $fields = @((($line -split '#', 2)[0]).Trim() -split '\s+')
            foreach ($alias in ($fields | Select-Object -Skip 1)) {
                if ($script:Domains -contains $alias.TrimEnd('.')) {
                    "В файле hosts уже указан адрес для $alias."
                }
            }
        }
    }
}

function Assert-ClearClient {
    $issues = @(Get-ClientConflicts)
    if ($issues.Count) { throw ($issues -join [Environment]::NewLine) }
}

function Get-Namespaces($Rule) {
    foreach ($item in $Rule.Namespace) {
        foreach ($name in ($item -split '[,;\s]+')) {
            if ($name -eq '.') { '.' }
            elseif ($name) { $name.TrimEnd('.').ToLowerInvariant() }
        }
    }
}

function Get-MatchedDomains($Rule) {
    $names = @(Get-Namespaces $Rule)
    foreach ($domain in $script:Domains) {
        foreach ($name in $names) {
            if ($name -eq '.' -or $domain -eq $name -or
                ($name.StartsWith('.') -and $domain.EndsWith($name)) -or
                ($name.StartsWith('*.') -and $domain.EndsWith($name.Substring(1)))) {
                $domain
                break
            }
        }
    }
}

function Get-LegacyRules {
    @(Get-DnsClientNrptRule -ErrorAction Stop | Where-Object Comment -ceq $script:LegacyRuleComment)
}

# Only what the predecessor actually wrote is removed: our exact domains
# redirected to a loopback forwarder. A modified rule is reported, never guessed at.
function Test-LegacyRule($Rule) {
    $names = @(Get-Namespaces $Rule)
    if (-not $names.Count -or @($names | Where-Object { $script:Domains -notcontains $_ }).Count) {
        return $false
    }
    $servers = @(($Rule.NameServers -join ',') -split '[,;\s]+' | Where-Object { $_ })
    return ($servers.Count -ge 1 -and
        @($servers | Where-Object { $_ -notmatch '^127(\.|$)' }).Count -eq 0)
}

function Get-LegacyTasks {
    foreach ($name in $script:LegacyTaskNames) {
        Get-ScheduledTask -TaskName $name -ErrorAction SilentlyContinue
    }
}

function Test-LegacyTask($Task) {
    $paths = @($Task.Actions | ForEach-Object { $_.Execute } | Where-Object { $_ })
    return ($paths.Count -ge 1 -and
        @($paths | Where-Object { $_ -notmatch '(?i)(^|\\)ag_dns\.exe$' }).Count -eq 0)
}

# Disable the predecessor's background task and remove its dead DNS rules.
# Both are recognisable by tag/action, so nothing else is touched.
function Remove-LegacyConfig {
    $cacheChanged = $false
    foreach ($task in @(Get-LegacyTasks)) {
        if (-not (Test-LegacyTask $task)) {
            throw "Задача $($task.TaskName) не похожа на компонент прежней версии анлокера. Она сохранена."
        }
        if ($task.State -ne 'Disabled') {
            Disable-ScheduledTask -TaskName $task.TaskName -TaskPath $task.TaskPath -ErrorAction Stop | Out-Null
            "Отключена задача прежней версии: $($task.TaskName)."
        }
    }
    foreach ($rule in @(Get-LegacyRules)) {
        # Re-read by name before deleting, exactly as rollback does.
        $current = @(Get-DnsClientNrptRule -Name $rule.Name -ErrorAction Stop)
        if ($current.Count -ne 1 -or $current[0].Comment -cne $script:LegacyRuleComment -or
            -not (Test-LegacyRule $current[0])) {
            throw "Правило прежней версии $($rule.Name) изменено ($($rule.NameServers -join ', ')). Оно сохранено."
        }
        Remove-DnsClientNrptRule -Name $rule.Name -Force -ErrorAction Stop
        "Удалено правило прежней версии NRPT $($rule.Name)."
        $cacheChanged = $true
    }
    if ($cacheChanged) { Clear-DnsClientCache -ErrorAction Stop }
}

function Test-ManagedRule($Rule, [string] $Server) {
    if ($Rule.Comment -cne $script:OwnerTag -or $Rule.DisplayName -cne $script:RuleTitle) { return $false }
    $id = [guid]::Empty
    if (-not [guid]::TryParse([string]$Rule.Name, [ref]$id) -or -not (Test-SingleServer $Rule $Server)) { return $false }
    if ($Rule.DirectAccessEnabled -or $Rule.DnsSecEnabled -or $Rule.DnsSecValidationRequired -or
        $Rule.DnsSecQueryIPsecRequired -or $Rule.DirectAccessQueryIPsecRequired -or
        $Rule.IPsecCARestriction -or $Rule.DirectAccessDnsServers -or $Rule.DirectAccessProxyName -or
        $Rule.DirectAccessProxyType -or [string]$Rule.NameEncoding -notin '', 'Disable' -or
        [string]$Rule.DnsSecQueryIPsecEncryption -notin '', 'None' -or
        [string]$Rule.DirectAccessQueryIPsecEncryption -notin '', 'None') {
        return $false
    }
    $names = @(Get-Namespaces $Rule)
    return ($names.Count -eq $script:Domains.Count -and
        @(Compare-Object -ReferenceObject $script:Domains -DifferenceObject $names).Count -eq 0)
}

function Test-SingleServer($Rule, [string] $Server) {
    $servers = @(($Rule.NameServers -join ',') -split '[,;\s]+' | Where-Object { $_ })
    return ($servers.Count -eq 1 -and $servers[0] -eq $Server)
}

function Assert-EffectiveRoute([string] $Server, [object[]] $Policies = @(Get-DnsClientNrptPolicy -Effective -ErrorAction Stop)) {
    foreach ($domain in $script:Domains) {
        $records = @($policies | Where-Object { @(Get-Namespaces $_) -contains $domain })
        if ($records.Count -ne 1 -or -not (Test-SingleServer $records[0] $Server)) {
            throw "Windows не применила правило для $domain. Проверьте групповые политики и VPN."
        }
    }
}

function Assert-WindowsResolution {
    foreach ($domain in $script:Domains) {
        $records = @(Resolve-DnsName -Name $domain -Type A -DnsOnly -NoHostsFile -QuickTimeout -ErrorAction Stop)
        $addresses = @($records | Where-Object { $_.Type -eq 'A' } | ForEach-Object { [Net.IPAddress]::Parse($_.IPAddress) })
        if (-not $addresses.Count) { throw "Системный DNS не вернул IPv4 для $domain." }
        foreach ($address in $addresses) {
            if (-not (Test-RoutePublicAddress $address)) { throw "Системный DNS вернул локальный или служебный адрес для $domain." }
        }
    }
}

function Enable-AntigravityDns([string] $Server) {
    Assert-Admin
    Remove-LegacyConfig
    Assert-ClearClient
    $local = @(Get-DnsClientNrptRule -ErrorAction Stop)
    $ours = @($local | Where-Object Comment -eq $script:OwnerTag)
    foreach ($rule in $local) {
        if ($rule.Comment -ne $script:OwnerTag -and @(Get-MatchedDomains $rule).Count) {
            throw "Для доменов Antigravity уже действует локальное DNS-правило $($rule.Name)."
        }
    }
    if ($ours.Count -gt 0) {
        if ($ours.Count -ne 1 -or -not (Test-ManagedRule $ours[0] $Server)) {
            throw "Найдено другое или изменённое правило этой утилиты ($($ours.NameServers -join ', ')). Проверьте dns status перед сменой конфигурации."
        }
        Assert-EffectiveRoute $Server
        Assert-Resolver -Server $Server
        Enter-DohMapping -Server $Server
        Assert-WindowsResolution
        'Правило уже включено.'
        return
    }
    foreach ($policy in (Get-DnsClientNrptPolicy -Effective -ErrorAction Stop)) {
        if (@(Get-MatchedDomains $policy).Count) {
            throw "Есть действующая DNS-политика для $($policy.Namespace -join ', '). Она имеет приоритет при настройке сети."
        }
    }
    Assert-Resolver -Server $Server
    Enter-DohMapping -Server $Server
    try {
        $created = Add-DnsClientNrptRule -Namespace $script:Domains -NameServers $Server -DisplayName $script:RuleTitle -Comment $script:OwnerTag -PassThru -ErrorAction Stop
        if (-not $created.Name) { throw 'Windows не вернула идентификатор нового правила.' }
        "Добавлено правило NRPT $($created.Name) для $Server."
        Clear-DnsClientCache -ErrorAction Stop
        Assert-EffectiveRoute $Server
        Assert-WindowsResolution
    } catch {
        $cause = $_.Exception.Message
        try { Disable-AntigravityDns -Addresses @($Server) }
        catch { throw "Настройка прервалась: $cause Откат требует проверки: $($_.Exception.Message)" }
        throw "Правило не включено: $cause Откат завершён."
    }
    'DNS-маршрут включён. Полностью перезапустите Antigravity.'
}

function Get-ManagedRuleAddress($Rule, [string[]] $Addresses) {
    foreach ($address in $Addresses) {
        if (Test-ManagedRule $Rule $address) { return $address }
    }
}

function Disable-AntigravityDns([string[]] $Addresses = @($script:ResolverNames.Keys)) {
    Assert-Admin
    Remove-LegacyConfig
    $tagged = @(Get-DnsClientNrptRule -ErrorAction Stop | Where-Object Comment -eq $script:OwnerTag)
    $kept = @()
    $removed = 0
    foreach ($rule in $tagged) {
        $address = Get-ManagedRuleAddress $rule $Addresses
        if (-not $address) {
            $kept += "$($rule.Name) ($($rule.NameServers -join ', '))"
            continue
        }
        $current = @(Get-DnsClientNrptRule -Name $rule.Name -ErrorAction Stop)
        if ($current.Count -ne 1 -or -not (Test-ManagedRule $current[0] $address)) {
            throw "Правило $($rule.Name) изменилось во время проверки. Оно сохранено."
        }
        try { Remove-DnsClientNrptRule -Name $rule.Name -Force -ErrorAction Stop }
        catch { throw "Не удалось удалить правило $($rule.Name) для ${address}: $($_.Exception.Message)" }
        "Удалено правило NRPT $($rule.Name) для $address."
        $removed++
    }
    if ($removed) {
        try { Clear-DnsClientCache -ErrorAction Stop }
        catch { throw "Не удалось очистить кэш DNS: $($_.Exception.Message)" }
    }
    foreach ($address in $Addresses) {
        if (Get-DohOwnership $address) {
            try { Remove-OwnedDohEntry $address }
            catch { throw "Не удалось снять запись DoH для ${address}: $($_.Exception.Message)" }
        }
    }
    if ($kept.Count) {
        throw "Сохранены изменённые правила: $($kept -join ', '). Проверьте их в настройках Windows."
    }
    'Правила этой утилиты отключены.'
}

function Show-RouteStatus {
    # Leftovers of the predecessor take precedence over our own state: while
    # they exist, DNS for the client does not work even though our rule is absent.
    $legacyItems = [Collections.Generic.List[string]]::new()
    foreach ($rule in @(Get-LegacyRules)) {
        $legacyItems.Add("правило NRPT $($rule.Name) -> $($rule.NameServers -join ', ')")
    }
    foreach ($task in @(Get-LegacyTasks | Where-Object { $_.State -ne 'Disabled' })) {
        $legacyItems.Add("задача $($task.TaskName)")
    }
    if (Get-Process -Name ag_dns -ErrorAction SilentlyContinue) {
        $legacyItems.Add('процесс ag_dns.exe')
    }
    if ($legacyItems.Count) {
        "partial Обнаружены настройки прежней версии анлокера: $($legacyItems -join '; '). Команда dns off удалит их."
        return
    }
    $tagged = @(Get-DnsClientNrptRule -ErrorAction Stop | Where-Object Comment -eq $script:OwnerTag)
    $markers = @($script:ResolverNames.Keys | Where-Object { Get-DohOwnership $_ })
    $legacy = @($markers | Where-Object { $_ -ne $Server })
    foreach ($rule in $tagged) {
        $address = Get-ManagedRuleAddress $rule $script:ResolverNames.Keys
        if ($address -and $address -ne $Server -and $legacy -notcontains $address) {
            $legacy += $address
        }
    }
    if ($legacy.Count) {
        "partial Осталась настройка прежнего DNS-сервера ($($legacy -join ', ')). Команда dns off снимает правила и метки утилиты."
        return
    }
    $owned = @($tagged | Where-Object { Test-ManagedRule $_ $Server })
    if (-not $owned.Count) {
        if ($markers.Count) {
            "partial Осталась метка DoH для $Server. Её можно снять командой dns off."
        } elseif ($tagged.Count) {
            "partial Правило с меткой утилиты изменено ($($tagged.NameServers -join ', ')). Требуется проверка настроек DNS Windows."
        } else { 'off' }
        return
    }
    if ($tagged.Count -ne 1) {
        'partial Найдено несколько правил. Выключение снимет только подходящие правила этой утилиты.'
        return
    }
    $policies = @(Get-DnsClientNrptPolicy -Effective -ErrorAction Stop)
    $entry = Get-DohEntry $Server
    try {
        Assert-EffectiveRoute $Server $policies
    } catch {
        "partial Правило утилиты можно отключить. Не удалось подтвердить маршрут Windows: $($_.Exception.Message)"
        return
    }
    if (-not (Test-DohEntry $entry)) {
        'partial Правило установлено, но обязательный DNS через HTTPS не подтверждён. Правило можно отключить.'
        return
    }
    'on'
}

# Tests import function definitions without dispatching a command.
if ($MyInvocation.InvocationName -eq '.') { return }

$ErrorActionPreference = 'Stop'
try {
    if ($Action -notin 'Status', 'Enable', 'Disable') {
        throw 'DNS: явно укажите Status, Enable или Disable.'
    }
    if (-not (Get-Command Remove-OwnedDohEntry -CommandType Function -ErrorAction SilentlyContinue)) {
        throw 'Для настройки DNS используйте приложение с комплектными функциями DNS через HTTPS.'
    }
    if ([Environment]::OSVersion.Platform -ne 'Win32NT' -or [Environment]::OSVersion.Version.Build -lt 22000) {
        throw 'Требуется Windows 11 со встроенной поддержкой DNS через HTTPS.'
    }
    switch ($Action) {
        'Status' { Show-RouteStatus }
        { $_ -in 'Enable', 'Disable' } {
            Assert-Admin
            $mutex = [Threading.Mutex]::new($false, 'Global\AntigravityDnsRoute.Config.v1')
            $locked = $false
            try {
                try { $locked = $mutex.WaitOne(0) }
                catch [Threading.AbandonedMutexException] { $locked = $true }
                if (-not $locked) { throw 'В другом окне уже выполняется изменение настроек.' }
                if ($Action -eq 'Enable') { Enable-AntigravityDns -Server $Server }
                elseif ($Action -eq 'Disable') { Disable-AntigravityDns }
            } finally {
                if ($locked) { $mutex.ReleaseMutex() }
                $mutex.Dispose()
            }
        }
    }
} catch {
    [Console]::Error.WriteLine($_.Exception.Message)
    exit 1
}
