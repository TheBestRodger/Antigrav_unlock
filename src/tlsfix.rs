//! The GODEBUG workaround for the TLS drops Antigravity clients report on long
//! streaming replies.
//!
//! The language server and the CLI are Go programs. Go 1.24+ offers hybrid
//! post-quantum key exchange (X25519MLKEM768) by default, which grows its
//! ClientHello from roughly 300 bytes to about 1.5 KB. DNS relays, TUN/VPN
//! drivers, DPI boxes and some antivirus filters split or mangle that first
//! flight; the client then reports `local error: tls: bad record MAC` or `EOF`
//! on `streamGenerateContent` and restarts the turn. Google's forum carries the
//! same signature and recommends `GODEBUG=tlsmlkem=0`. `tlssecpmlkem=0` does
//! the same for the second post-quantum curve, and `http2client=0` avoids the
//! long-lived multiplexed connection that amplifies a single corrupted record
//! into a whole failed turn.
//!
//! The value lives in `HKCU\Environment`, so every Antigravity process started
//! afterwards inherits it. The previous value is recorded under
//! `HKCU\Software\AntigravityUnlocker` and restored by [`revert`]; a value that
//! changed after we wrote it is never overwritten.

use std::ffi::c_void;
use std::path::Path;

use crate::effects;

/// Settings this tool owns in GODEBUG.
const SETTINGS: &[(&str, &str)] = &[
    ("tlsmlkem", "0"),
    ("tlssecpmlkem", "0"),
    ("http2client", "0"),
];

const ENV_KEY: &str = "Environment";
const BACKUP_KEY: &str = r"Software\AntigravityUnlocker";
const VALUE: &str = "GODEBUG";
const PREVIOUS: &str = "GodebugPrevious";
const PREVIOUS_TYPE: &str = "GodebugPreviousType";
const PREVIOUS_ABSENT: &str = "GodebugPreviousAbsent";
const APPLIED: &str = "GodebugApplied";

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

pub fn status() -> Result<Status, String> {
    let env = Key::open(ENV_KEY, KEY_READ)?;
    let current = read_string(&env, VALUE)?.map_or_else(String::new, |(_, text)| text);
    let applied = Key::open(BACKUP_KEY, KEY_READ)
        .ok()
        .and_then(|key| read_string(&key, APPLIED).ok().flatten())
        .map(|(_, text)| text);
    Ok(Status {
        active: has_settings(&current),
        owned: applied.is_some(),
        unchanged: applied.as_ref().is_some_and(|applied| *applied == current),
        current,
    })
}

/// Merge the settings into the user-wide GODEBUG value.
pub fn apply() -> Result<String, String> {
    effects::check("GODEBUG", Path::new(r"HKCU\Environment")).map_err(|e| e.to_string())?;
    let env = Key::open(ENV_KEY, KEY_READ | KEY_WRITE)?;
    let current = read_string(&env, VALUE)?.map_or_else(String::new, |(_, text)| text);
    let backup = Key::open(BACKUP_KEY, KEY_READ | KEY_WRITE).ok();
    let recorded = backup
        .as_ref()
        .and_then(|key| read_string(key, APPLIED).ok().flatten())
        .map(|(_, text)| text);

    if has_settings(&current) && recorded.is_none() {
        // The user already set this by hand. Leave it alone: claiming
        // ownership would make `tls off` delete a value we never wrote.
        return Ok("Исправление обрывов TLS уже включено (GODEBUG задан вручную).".into());
    }
    if let Some(recorded) = &recorded {
        if *recorded != current {
            return Err(format!(
                "GODEBUG изменён после включения исправления (ожидалось {recorded}). \
                 Ничего не изменено; верните значение вручную или удалите служебные \
                 значения в HKCU\\Software\\AntigravityUnlocker."
            ));
        }
        if has_settings(&current) {
            return Ok(format!("Исправление обрывов TLS уже включено: {current}"));
        }
    }

    let merged = merge(&current, SETTINGS);
    let backup = match backup {
        Some(key) => key,
        None => Key::create(BACKUP_KEY)?,
    };
    if recorded.is_none() {
        // A previous attempt may have written the restore record and then
        // failed before writing APPLIED. Keep that original record.
        let has_previous = read_string(&backup, PREVIOUS)?.is_some()
            || read_dword(&backup, PREVIOUS_ABSENT)?.is_some();
        if !has_previous {
            match read_string(&env, VALUE)? {
                Some((kind, text)) => {
                    write_string(&backup, PREVIOUS, REG_SZ, &text)?;
                    write_dword(&backup, PREVIOUS_TYPE, kind)?;
                }
                None => write_dword(&backup, PREVIOUS_ABSENT, 1)?,
            }
        }
    }
    // Keep a user's expandable string expandable; otherwise write a plain one.
    let kind = read_string(&env, VALUE)?.map_or(REG_SZ, |(kind, _)| kind);
    write_string(&env, VALUE, kind, &merged)?;
    write_string(&backup, APPLIED, REG_SZ, &merged)?;
    broadcast_environment_change();
    let note = if merged == current {
        format!("Исправление обрывов TLS уже включено: {merged}")
    } else {
        format!(
            "Исправление обрывов TLS включено: {merged}\n\
             Полностью закройте Antigravity (включая языковой сервер) и запустите снова."
        )
    };
    Ok(note)
}

/// Restore the GODEBUG value that existed before [`apply`].
pub fn revert() -> Result<String, String> {
    effects::check("GODEBUG", Path::new(r"HKCU\Environment")).map_err(|e| e.to_string())?;
    let env = Key::open(ENV_KEY, KEY_READ | KEY_WRITE)?;
    let backup = Key::open(BACKUP_KEY, KEY_READ | KEY_WRITE)
        .map_err(|_| "Исправление обрывов TLS не включалось этой утилитой.".to_string())?;
    let Some((_, applied)) = read_string(&backup, APPLIED)? else {
        return Err("Исправление обрывов TLS не включалось этой утилитой.".into());
    };
    let current = read_string(&env, VALUE)?.map_or_else(String::new, |(_, text)| text);
    if current != applied {
        return Err(format!(
            "GODEBUG изменён после включения исправления (ожидалось {applied}); ничего не \
             изменено. Верните значение вручную или удалите служебные значения в \
             HKCU\\Software\\AntigravityUnlocker."
        ));
    }
    let absent = read_dword(&backup, PREVIOUS_ABSENT)?.is_some_and(|value| value != 0);
    if absent {
        delete_value(&env, VALUE)?;
    } else {
        let (_, previous) = read_string(&backup, PREVIOUS)?
            .ok_or_else(|| "Запись о прежнем значении GODEBUG повреждена.".to_string())?;
        let kind = read_dword(&backup, PREVIOUS_TYPE)?.unwrap_or(REG_SZ);
        write_string(&env, VALUE, kind, &previous)?;
    }
    for name in [PREVIOUS, PREVIOUS_TYPE, PREVIOUS_ABSENT, APPLIED] {
        delete_value(&backup, name)?;
    }
    broadcast_environment_change();
    Ok("Исправление обрывов TLS снято. Перезапустите Antigravity.".into())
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
        .map(str::trim)
        .filter(|part| !part.is_empty())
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
    let parts: Vec<&str> = current
        .split(',')
        .map(str::trim)
        .filter(|part| !part.is_empty())
        .collect();
    SETTINGS.iter().all(|required| {
        let wanted = format!("{}={}", required.0, required.1);
        parts.iter().any(|part| *part == wanted)
    })
}

// --- Windows registry and environment notification -------------------------

const HKEY_CURRENT_USER: isize = 0x8000_0001u32 as i32 as isize;
const KEY_READ: u32 = 0x20019;
const KEY_WRITE: u32 = 0x20006;
const REG_SZ: u32 = 1;
const REG_EXPAND_SZ: u32 = 2;
const REG_DWORD: u32 = 4;
const ERROR_SUCCESS: i32 = 0;
const ERROR_FILE_NOT_FOUND: i32 = 2;
const HWND_BROADCAST: isize = 0xffff;
const WM_SETTINGCHANGE: u32 = 0x001a;
const SMTO_ABORTIFHUNG: u32 = 0x0002;

#[link(name = "advapi32")]
extern "system" {
    fn RegOpenKeyExW(
        hkey: isize,
        sub_key: *const u16,
        options: u32,
        access: u32,
        key: *mut isize,
    ) -> i32;
    fn RegCreateKeyExW(
        hkey: isize,
        sub_key: *const u16,
        reserved: u32,
        class: *const u16,
        options: u32,
        access: u32,
        security: *const c_void,
        key: *mut isize,
        disposition: *mut u32,
    ) -> i32;
    fn RegQueryValueExW(
        key: isize,
        name: *const u16,
        reserved: *mut u32,
        kind: *mut u32,
        data: *mut u8,
        length: *mut u32,
    ) -> i32;
    fn RegSetValueExW(
        key: isize,
        name: *const u16,
        reserved: u32,
        kind: u32,
        data: *const u8,
        length: u32,
    ) -> i32;
    fn RegDeleteValueW(key: isize, name: *const u16) -> i32;
    fn RegCloseKey(key: isize) -> i32;
}

#[link(name = "user32")]
extern "system" {
    fn SendMessageTimeoutW(
        window: isize,
        message: u32,
        wparam: usize,
        lparam: isize,
        flags: u32,
        timeout: u32,
        result: *mut usize,
    ) -> isize;
}

struct Key(isize);

impl Key {
    fn open(sub_key: &str, access: u32) -> Result<Self, String> {
        let name = wide(sub_key);
        let mut key = 0isize;
        let code = unsafe { RegOpenKeyExW(HKEY_CURRENT_USER, name.as_ptr(), 0, access, &mut key) };
        if code == ERROR_SUCCESS {
            Ok(Self(key))
        } else {
            Err(format!(
                "Открытие HKEY_CURRENT_USER\\{sub_key}: Windows {code}."
            ))
        }
    }

    fn create(sub_key: &str) -> Result<Self, String> {
        let name = wide(sub_key);
        let mut key = 0isize;
        let mut disposition = 0u32;
        let code = unsafe {
            RegCreateKeyExW(
                HKEY_CURRENT_USER,
                name.as_ptr(),
                0,
                std::ptr::null(),
                0,
                KEY_READ | KEY_WRITE,
                std::ptr::null(),
                &mut key,
                &mut disposition,
            )
        };
        if code == ERROR_SUCCESS {
            Ok(Self(key))
        } else {
            Err(format!(
                "Создание HKEY_CURRENT_USER\\{sub_key}: Windows {code}."
            ))
        }
    }
}

impl Drop for Key {
    fn drop(&mut self) {
        unsafe {
            RegCloseKey(self.0);
        }
    }
}

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(Some(0)).collect()
}

fn read_string(key: &Key, name: &str) -> Result<Option<(u32, String)>, String> {
    let name = wide(name);
    let mut kind = 0u32;
    let mut length = 0u32;
    let code = unsafe {
        RegQueryValueExW(
            key.0,
            name.as_ptr(),
            std::ptr::null_mut(),
            &mut kind,
            std::ptr::null_mut(),
            &mut length,
        )
    };
    if code == ERROR_FILE_NOT_FOUND {
        return Ok(None);
    }
    if code != ERROR_SUCCESS {
        return Err(format!("Чтение значения реестра: Windows {code}."));
    }
    let mut data = vec![0u8; length as usize];
    let mut read = length;
    let code = unsafe {
        RegQueryValueExW(
            key.0,
            name.as_ptr(),
            std::ptr::null_mut(),
            &mut kind,
            data.as_mut_ptr(),
            &mut read,
        )
    };
    if code != ERROR_SUCCESS {
        return Err(format!("Чтение значения реестра: Windows {code}."));
    }
    data.truncate(read as usize);
    if kind != REG_SZ && kind != REG_EXPAND_SZ {
        return Err("Значение GODEBUG в реестре имеет неожиданный тип.".into());
    }
    let units: Vec<u16> = data
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| u16::from_le_bytes(*pair))
        .collect();
    let text = String::from_utf16_lossy(&units);
    Ok(Some((kind, text.trim_end_matches('\0').to_string())))
}

fn read_dword(key: &Key, name: &str) -> Result<Option<u32>, String> {
    let name = wide(name);
    let mut kind = 0u32;
    let mut value = 0u32;
    let mut length = 4u32;
    let code = unsafe {
        RegQueryValueExW(
            key.0,
            name.as_ptr(),
            std::ptr::null_mut(),
            &mut kind,
            &mut value as *mut u32 as *mut u8,
            &mut length,
        )
    };
    if code == ERROR_FILE_NOT_FOUND {
        return Ok(None);
    }
    if code != ERROR_SUCCESS {
        return Err(format!("Чтение значения реестра: Windows {code}."));
    }
    if kind != REG_DWORD || length != 4 {
        return Err("Служебное значение реестра имеет неожиданный тип.".into());
    }
    Ok(Some(value))
}

fn write_string(key: &Key, name: &str, kind: u32, value: &str) -> Result<(), String> {
    let name = wide(name);
    let units: Vec<u16> = value.encode_utf16().chain(Some(0)).collect();
    let bytes: Vec<u8> = units.iter().flat_map(|unit| unit.to_le_bytes()).collect();
    let code = unsafe {
        RegSetValueExW(
            key.0,
            name.as_ptr(),
            0,
            kind,
            bytes.as_ptr(),
            bytes.len() as u32,
        )
    };
    if code == ERROR_SUCCESS {
        Ok(())
    } else {
        Err(format!("Запись значения реестра: Windows {code}."))
    }
}

fn write_dword(key: &Key, name: &str, value: u32) -> Result<(), String> {
    let name = wide(name);
    let code = unsafe {
        RegSetValueExW(
            key.0,
            name.as_ptr(),
            0,
            REG_DWORD,
            &value as *const u32 as *const u8,
            4,
        )
    };
    if code == ERROR_SUCCESS {
        Ok(())
    } else {
        Err(format!("Запись значения реестра: Windows {code}."))
    }
}

fn delete_value(key: &Key, name: &str) -> Result<(), String> {
    let name = wide(name);
    let code = unsafe { RegDeleteValueW(key.0, name.as_ptr()) };
    if code == ERROR_SUCCESS || code == ERROR_FILE_NOT_FOUND {
        Ok(())
    } else {
        Err(format!("Удаление значения реестра: Windows {code}."))
    }
}

/// Tell Explorer and new processes that the user environment changed.
fn broadcast_environment_change() {
    let environment = wide("Environment");
    let mut result = 0usize;
    unsafe {
        SendMessageTimeoutW(
            HWND_BROADCAST,
            WM_SETTINGCHANGE,
            0,
            environment.as_ptr() as isize,
            SMTO_ABORTIFHUNG,
            5000,
            &mut result,
        );
    }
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
    }

    #[test]
    fn the_display_string_names_every_owned_key() {
        let text = active_settings();
        assert_eq!(text, "tlsmlkem=0,tlssecpmlkem=0,http2client=0");
        assert!(has_settings(&text));
    }
}
