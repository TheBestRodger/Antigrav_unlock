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
    foreach ($job in @(Get-LegacyTasks)) {
        if ($job.State -ne 'Disabled' -and -not (Test-LegacyTask $job)) {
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
    if ($Rule.Comment -cne $script:LegacyRuleComment -or -not (Test-PlainRule $Rule)) { return $false }
    $names = @(Get-Namespaces $Rule)
    if (-not $names.Count -or @($names | Where-Object { $script:Domains -notcontains $_ }).Count) {
        return $false
    }
    $servers = @(($Rule.NameServers -join ',') -split '[,;\s]+' | Where-Object { $_ })
    foreach ($server in $servers) {
        $ip = $null
        if ($server -notmatch '^127(\.[0-9]{1,3}){3}$' -or
            -not [Net.IPAddress]::TryParse($server, [ref]$ip) -or
            -not [Net.IPAddress]::IsLoopback($ip)) { return $false }
    }
    return ($servers.Count -gt 0)
}

function Get-LegacyTasks {
    Get-ScheduledTask -ErrorAction Stop | Where-Object {
        $_.TaskPath -eq '\' -and $_.TaskName -in $script:LegacyTaskNames
    }
}

function Test-LegacyTask($Task) {
    $actions = @($Task.Actions)
    $expected = Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) 'AGUnlocker\ag_dns.exe'
    return ($Task.TaskPath -eq '\' -and $Task.TaskName -in $script:LegacyTaskNames -and
        $actions.Count -eq 1 -and $actions[0].Execute -eq $expected)
}

# Disable the predecessor's background task and remove its dead DNS rules.
# Both are recognisable by tag/action, so nothing else is touched.
function Remove-LegacyConfig {
    # Validate the entire legacy set before disabling a working task or
    # removing a rule. A later conflict must not leave the set half removed.
    $tasks = @(Get-LegacyTasks)
    $rules = @(Get-LegacyRules)
    foreach ($rule in $rules) {
        if (-not (Test-LegacyRule $rule)) {
            throw "Правило прежней версии $($rule.Name) изменено. Оно сохранено."
        }
    }
    $cacheChanged = $false
    foreach ($task in $tasks) {
        if (-not (Test-LegacyTask $task)) {
            throw "Задача $($task.TaskName) не похожа на компонент прежней версии анлокера. Она сохранена."
        }
    }
    foreach ($task in $tasks) {
        if ($task.State -ne 'Disabled') {
            $current = @(Get-ScheduledTask -TaskName $task.TaskName -TaskPath $task.TaskPath -ErrorAction Stop)
            if ($current.Count -ne 1 -or -not (Test-LegacyTask $current[0])) {
                throw "Задача $($task.TaskName) изменилась во время проверки. Она сохранена."
            }
            Disable-ScheduledTask -TaskName $task.TaskName -TaskPath $task.TaskPath -ErrorAction Stop | Out-Null
            "Отключена задача прежней версии: $($task.TaskName)."
        }
    }
    foreach ($rule in $rules) {
        # Re-read by name before deleting, exactly as rollback does.
        $current = @(Get-DnsClientNrptRule -Name $rule.Name -ErrorAction Stop)
        if ($current.Count -ne 1 -or -not (Test-LegacyRule $current[0])) {
            throw "Правило прежней версии $($rule.Name) изменено ($($rule.NameServers -join ', ')). Оно сохранено."
        }
        Remove-DnsClientNrptRule -Name $rule.Name -Force -ErrorAction Stop
        "Удалено правило прежней версии NRPT $($rule.Name)."
        $cacheChanged = $true
    }
    if ($cacheChanged) { Clear-DnsClientCache -ErrorAction Stop }
}

function Test-PlainRule($Rule) {
    $id = [guid]::Empty
    if (-not [guid]::TryParse([string]$Rule.Name, [ref]$id)) { return $false }
    if ($Rule.DirectAccessEnabled -or $Rule.DnsSecEnabled -or $Rule.DnsSecValidationRequired -or
        $Rule.DnsSecQueryIPsecRequired -or $Rule.DirectAccessQueryIPsecRequired -or
        $Rule.IPsecCARestriction -or $Rule.DirectAccessDnsServers -or $Rule.DirectAccessProxyName -or
        $Rule.DirectAccessProxyType -or [string]$Rule.NameEncoding -notin '', 'Disable' -or
        [string]$Rule.DnsSecQueryIPsecEncryption -notin '', 'None' -or
        [string]$Rule.DirectAccessQueryIPsecEncryption -notin '', 'None') {
        return $false
    }
    return $true
}

function Test-ManagedRule($Rule, [string] $Server) {
    if ($Rule.Comment -cne $script:OwnerTag -or $Rule.DisplayName -cne $script:RuleTitle) { return $false }
    if (-not (Test-PlainRule $Rule) -or -not (Test-SingleServer $Rule $Server)) { return $false }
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

function Assert-NoRouteConflict([object[]] $Legacy = @()) {
    foreach ($policy in (Get-DnsClientNrptPolicy -Effective -ErrorAction Stop)) {
        if (-not @(Get-MatchedDomains $policy).Count) { continue }
        # Windows can expose the namespaces of a single local rule as
        # separate effective policies. Ignore only verified legacy entries.
        $names = @(Get-Namespaces $policy)
        $migrating = $false
        foreach ($rule in $Legacy) {
            $oldNames = @(Get-Namespaces $rule)
            if (($policy.NameServers -join ',') -eq ($rule.NameServers -join ',') -and
                -not @($names | Where-Object { $_ -notin $oldNames }).Count) {
                $migrating = $true
                break
            }
        }
        if (-not $migrating) {
            throw "Есть действующая DNS-политика для $($policy.Namespace -join ', '). Она имеет приоритет при настройке сети."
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
    Assert-ClearClient
    $local = @(Get-DnsClientNrptRule -ErrorAction Stop)
    $ours = @($local | Where-Object Comment -eq $script:OwnerTag)
    $legacy = @($local | Where-Object { Test-LegacyRule $_ })
    foreach ($rule in $local) {
        if ($rule -in $legacy) { continue }
        if ($rule.Comment -ne $script:OwnerTag -and @(Get-MatchedDomains $rule).Count) {
            throw "Для доменов Antigravity уже действует локальное DNS-правило $($rule.Name)."
        }
    }
    if ($ours.Count -gt 0) {
        if ($ours.Count -ne 1 -or -not (Test-ManagedRule $ours[0] $Server)) {
            throw "Найдено другое или изменённое правило этой утилиты ($($ours.NameServers -join ', ')). Проверьте dns status перед сменой конфигурации."
        }
        Assert-EffectiveRoute $Server
    } else {
        Assert-NoRouteConflict $legacy
    }
    Assert-Resolver -Server $Server
    Remove-LegacyConfig
    if ($ours.Count) {
        Assert-EffectiveRoute $Server
        Enter-DohMapping -Server $Server
        Assert-WindowsResolution
        'Правило уже включено.'
        return
    }
    Assert-NoRouteConflict
    $previousDoh = Get-DohOwnership $Server
    $created = $null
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
        # A failed enable may undo only the objects created in this attempt.
        # The general disable operation also touches earlier installations.
        try {
            if ($created.Name) {
                Remove-ManagedRule $created.Name $Server
                Clear-DnsClientCache -ErrorAction Stop
            } elseif (@(Get-DnsClientNrptRule -ErrorAction Stop | Where-Object Comment -eq $script:OwnerTag).Count) {
                throw 'Не удалось подтвердить идентификатор нового правила. Проверьте dns status.'
            }
            if (-not $previousDoh) { Remove-OwnedDohEntry $Server }
        }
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

function Remove-ManagedRule([string] $Name, [string] $Address) {
    $current = @(Get-DnsClientNrptRule -Name $Name -ErrorAction Stop)
    if ($current.Count -ne 1 -or $current[0].Name -ne $Name -or -not (Test-ManagedRule $current[0] $Address)) {
        throw "Правило $Name изменилось во время проверки. Оно сохранено."
    }
    try { Remove-DnsClientNrptRule -Name $Name -Force -ErrorAction Stop }
    catch { throw "Не удалось удалить правило $Name для ${Address}: $($_.Exception.Message)" }
    "Удалено правило NRPT $Name для $Address."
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
        Remove-ManagedRule $rule.Name $address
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
        "partial Обнаружены компоненты прежней версии: $($legacyItems -join '; '). Команда dns off удаляет проверенные правила и отключает распознанные задачи. Работающий процесс нужно закрыть отдельно."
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
