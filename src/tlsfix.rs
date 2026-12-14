//! The GODEBUG workaround for the TLS drops Antigravity clients report on long
//! streaming replies.
//!
//! Go's TLS and HTTP compatibility settings can help diagnose connection
//! failures. Neither EOF nor a record MAC error establishes the root cause.
//!
//! The value lives in `HKCU\Environment`, so every Antigravity process started
//! afterwards inherits it. The previous value is recorded under
//! `HKCU\Software\AntigravityUnlocker` and restored by [`revert`]; a value that
//! changed after we wrote it is never overwritten.

use crate::user_env::{Change, Variable};

/// Settings this tool owns in GODEBUG.
const SETTINGS: &[(&str, &str)] = &[
    ("tlsmlkem", "0"),
    ("tlssecpmlkem", "0"),
    ("http2client", "0"),
];

pub(crate) const GODEBUG: Variable = Variable {
    name: "GODEBUG",
    prefix: "Godebug",
    off_command: "fix off",
    inherit_machine: false,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Status {
    /// The current user-wide GODEBUG value (may be empty).
    pub current: String,
    /// All settings this tool needs are present in the current value.
    pub active: bool,
    /// This tool wrote the value and kept a record to restore it.
    pub owned: bool,
    /// The current value is still exactly what this tool wrote.
    pub unchanged: bool,
}

impl Status {
    pub fn label(&self) -> &'static str {
        match (self.active, self.owned, self.unchanged) {
            (true, false, _) => "включено (GODEBUG задан вручную)",
            (true, true, true) => "включено",
            (true, true, false) => "включено (GODEBUG изменён после включения)",
            (false, true, _) => "выключено (сохранена запись для отката GODEBUG)",
            (false, false, _) => "выключено",
        }
    }
}

pub fn status() -> Result<Status, String> {
    let state = GODEBUG.status()?;
    Ok(Status {
        active: has_settings(&state.current),
        owned: state.owned,
        unchanged: state.unchanged,
        current: state.current,
    })
}

pub fn apply() -> Result<String, String> {
    match GODEBUG.apply(|text| (!has_settings(text)).then(|| merge(text, SETTINGS)))? {
        Change::Applied(merged) => Ok(format!(
            "Исправление обрывов TLS включено: {merged}\n\
             Полностью закройте Antigravity (включая языковой сервер) и запустите снова."
        )),
        Change::AlreadyApplied => Ok("Исправление обрывов TLS уже включено.".into()),
        Change::External => {
            Ok("Исправление обрывов TLS уже включено (GODEBUG задан вручную).".into())
        }
    }
}

pub fn revert() -> Result<String, String> {
    if GODEBUG.revert()? {
        Ok("Исправление обрывов TLS снято. Перезапустите Antigravity.".into())
    } else {
        Err("Исправление обрывов TLS не включалось этой утилитой.".into())
    }
}

#[cfg(test)]
fn active_settings() -> String {
    SETTINGS
        .iter()
        .map(|(key, value)| format!("{key}={value}"))
        .collect::<Vec<_>>()
        .join(",")
}

/// Join two GODEBUG values, replacing only the keys this tool owns.
fn merge(current: &str, settings: &[(&str, &str)]) -> String {
    let mut parts: Vec<String> = current
        .split(',')
        .filter(|part| !part.trim().is_empty())
        .filter(|part| {
            let key = part.split('=').next().unwrap_or(part).trim();
            !settings.iter().any(|(owned, _)| *owned == key)
        })
        .map(str::to_owned)
        .collect();
    parts.extend(settings.iter().map(|(key, value)| format!("{key}={value}")));
    parts.join(",")
}

fn has_settings(current: &str) -> bool {
    // Go's internal/godebug scans right to left without trimming names.
    SETTINGS.iter().all(|&(key, expected)| {
        current
            .rsplit(',')
            .filter_map(|pair| pair.split_once('='))
            .find(|(name, _)| *name == key)
            .is_some_and(|(_, value)| value == expected)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn merge_replaces_owned_keys_and_keeps_everything_else() {
        assert_eq!(
            merge("gctrace=1,tlsmlkem=1", SETTINGS),
            "gctrace=1,tlsmlkem=0,tlssecpmlkem=0,http2client=0"
        );
        assert_eq!(merge("", SETTINGS), active_settings());
        assert_eq!(
            merge(" tlsmlkem=0 , ", SETTINGS),
            "tlsmlkem=0,tlssecpmlkem=0,http2client=0"
        );
        assert_eq!(
            merge("http2client=1,foo=bar", SETTINGS),
            "foo=bar,tlsmlkem=0,tlssecpmlkem=0,http2client=0"
        );
    }

    #[test]
    fn only_the_exact_required_pairs_count_as_active() {
        assert!(has_settings(&active_settings()));
        assert!(has_settings(
            "gctrace=1,tlsmlkem=0,tlssecpmlkem=0,http2client=0"
        ));
        assert!(!has_settings("tlsmlkem=0"));
        assert!(!has_settings("tlsmlkem=1,tlssecpmlkem=0,http2client=0"));
        assert!(!has_settings(""));
        assert!(!has_settings("tlsmlkem=00,tlssecpmlkem=0,http2client=0"));
        assert!(!has_settings("tlsmlkem=0,tlssecpmlkem=0, http2client=0"));
        assert!(!has_settings(&format!(
            "{},http2client=1",
            active_settings()
        )));
        assert!(has_settings(&format!(
            "http2client=1,{}",
            active_settings()
        )));
    }

    #[test]
    fn preview_blocks_tls_writes_before_opening_the_registry() {
        crate::effects::read_only(|| {
            assert!(apply().unwrap_err().contains("запрещено"));
            assert!(revert().unwrap_err().contains("запрещено"));
        });
    }

    #[test]
    fn the_display_string_names_every_owned_key() {
        let text = active_settings();
        assert_eq!(text, "tlsmlkem=0,tlssecpmlkem=0,http2client=0");
        assert!(has_settings(&text));
    }
}
