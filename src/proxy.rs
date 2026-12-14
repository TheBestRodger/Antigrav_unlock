//! NO_PROXY exceptions for the same HTTPS hosts as the DNS route.

use crate::user_env::{Change, State, Variable};
use std::process::Command;

pub(crate) const NO_PROXY: Variable = Variable {
    name: "NO_PROXY",
    prefix: "NoProxy",
    off_command: "proxy off",
    inherit_machine: true,
};

pub const DOMAINS: [&str; 3] = [
    "daily-cloudcode-pa.googleapis.com",
    "cloudcode-pa.googleapis.com",
    "aicode.googleapis.com",
];

const RESTART: &str =
    "Полностью перезапустите Herdr, Antigravity и терминал, из которого запускаете agy.";

fn covered(list: &str, host: &str) -> bool {
    list.split(',').any(|entry| {
        let entry = entry.trim().to_ascii_lowercase();
        if entry == "*" {
            return true;
        }
        let pattern = entry.strip_suffix(":443").unwrap_or(&entry);
        // A leading dot or "*." matches subdomains only. Bare names
        // match the host itself and its subdomains on a label boundary.
        if let Some(suffix) = pattern
            .strip_prefix("*.")
            .or_else(|| pattern.strip_prefix('.'))
        {
            host.ends_with(&format!(".{suffix}"))
        } else {
            host == pattern || host.ends_with(&format!(".{pattern}"))
        }
    })
}

pub(crate) fn merge(list: &str) -> Option<String> {
    let mut result = list.to_owned();
    for domain in DOMAINS {
        if !covered(list, domain) {
            let end = result.trim_end();
            if !end.is_empty() && !end.ends_with(',') {
                result.push(',');
            }
            result.push_str(domain);
        }
    }
    (result != list).then_some(result)
}

fn describe(state: &State) -> String {
    let count = DOMAINS
        .iter()
        .filter(|host| covered(&state.current, host))
        .count();
    let detail = match (state.owned, state.unchanged, count) {
        (true, false, _) => "значение изменено, резервная копия сохранена",
        (true, true, _) => "настроено анлокером",
        (false, _, 0) => "исключений нет",
        (false, _, _) => "настроено вне анлокера",
    };
    // The rest of NO_PROXY can contain private hostnames.
    format!(
        "NO_PROXY для Antigravity: {count} из {} доменов ({detail})",
        DOMAINS.len()
    )
}

pub fn status() -> Result<String, String> {
    NO_PROXY.status().map(|state| describe(&state))
}

pub fn set_enabled(enabled: bool) -> Result<String, String> {
    if enabled {
        match NO_PROXY.apply(merge)? {
            Change::Applied(_) => Ok(format!(
                "В NO_PROXY текущего пользователя добавлены недостающие исключения для Antigravity.\n{RESTART}"
            )),
            Change::AlreadyApplied => Ok(format!("Исключения NO_PROXY уже включены.\n{RESTART}")),
            Change::External => Ok("Все домены уже исключены из прокси. Настройки не изменены.".into()),
        }
    } else if NO_PROXY.revert()? {
        Ok(format!(
            "Исходное значение NO_PROXY восстановлено.\n{RESTART}"
        ))
    } else {
        Ok("Анлокер не менял NO_PROXY. Текущие исключения сохранены.".into())
    }
}

/// A terminal opened before 'proxy on' may already have its own list.
/// Add only the managed exceptions to it, and only while our record matches.
fn for_child(inherited: Option<&str>, state: &State) -> Option<String> {
    match inherited {
        Some(list) if state.unchanged => merge(list),
        None if !state.current.is_empty() => Some(state.current.clone()),
        _ => None,
    }
}

pub fn configure_child(command: &mut Command) {
    let Ok(state) = NO_PROXY.status() else { return };
    let inherited = match std::env::var(NO_PROXY.name) {
        Ok(list) => Some(list),
        Err(std::env::VarError::NotPresent) => None,
        Err(std::env::VarError::NotUnicode(_)) => return,
    };
    if let Some(value) = for_child(inherited.as_deref(), &state) {
        command.env(NO_PROXY.name, value);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_three_dns_hosts_are_added_and_existing_entries_are_preserved() {
        let domains = DOMAINS.join(",");
        assert_eq!(merge("").unwrap(), domains);
        assert_eq!(merge(&domains), None);
        let current = "localhost,127.0.0.1, AICODE.GoogleApis.Com ,corp.example,";
        let wanted = format!("{current}{},{}", DOMAINS[0], DOMAINS[1]);
        assert_eq!(merge(current).unwrap(), wanted);
        assert_eq!(merge(&wanted), None);
        let dns = include_str!("../windows/DnsRoute.ps1");
        let hosts = dns
            .lines()
            .find(|line| line.starts_with("$script:Domains ="))
            .unwrap();
        let mut dns_hosts = hosts.split('\'').skip(1).step_by(2).collect::<Vec<_>>();
        let mut expected = DOMAINS;
        dns_hosts.sort_unstable();
        expected.sort_unstable();
        assert_eq!(dns_hosts, expected);
    }

    #[test]
    fn manual_exceptions_cover_https_hosts_only_on_label_boundaries() {
        for list in [
            "*",
            "googleapis.com",
            ".googleapis.com",
            "*.GOOGLEAPIS.com:443",
        ] {
            assert_eq!(merge(list), None);
        }
        let host = DOMAINS[1];
        assert!(covered("localhost,cloudcode-pa.googleapis.com:443", host));
        for pattern in [
            "pa.googleapis.com",
            "*.cloudcode-pa.googleapis.com",
            "cloudcode-pa.googleapis.com:8443",
            "cloudcode-pa.googleapis.com.invalid",
            "notgoogleapis.com",
            "localhost",
        ] {
            assert!(!covered(pattern, host), "{pattern}");
        }
    }

    #[test]
    fn checks_keep_terminal_exceptions_and_respect_external_changes() {
        let mut state = State {
            current: merge("profile.internal").unwrap(),
            owned: true,
            unchanged: true,
        };
        assert_eq!(for_child(None, &state).as_ref(), Some(&state.current));
        assert_eq!(
            for_child(Some("local.internal"), &state),
            merge("local.internal")
        );
        assert_eq!(for_child(Some("*"), &state), None);
        assert!(!describe(&state).contains("profile.internal"));
        state.unchanged = false;
        assert_eq!(for_child(Some("local.internal"), &state), None);
        assert!(describe(&state).contains("изменено"));
        state.owned = false;
        state.current.clear();
        assert_eq!(for_child(None, &state), None);
        assert_eq!(for_child(Some("local.internal"), &state), None);
    }

    #[test]
    fn preview_denies_proxy_writes_before_opening_the_registry() {
        crate::effects::read_only(|| {
            for enabled in [true, false] {
                assert!(set_enabled(enabled).unwrap_err().contains("запрещено"));
            }
        });
    }
}
