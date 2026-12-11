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

use std::ffi::c_void;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::Path;

use windows_sys::Win32::Foundation::{WAIT_ABANDONED, WAIT_OBJECT_0, WAIT_TIMEOUT};
use windows_sys::Win32::System::Threading::{CreateMutexW, ReleaseMutex, WaitForSingleObject};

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

type EnvValue = Option<(u32, String)>;

struct Record {
    previous: EnvValue,
    applied: String,
}

impl Record {
    fn load(key: &Key) -> Result<Option<Self>, String> {
        // With no ownership marker, leftover fields from an interrupted
        // operation must never become the next restore point.
        let Some((kind, applied)) = read_string(key, APPLIED)? else {
            return Ok(None);
        };
        if kind != REG_SZ || applied.is_empty() {
            return Err("Служебное значение GodebugApplied повреждено.".into());
        }
        let previous = previous_value(
            read_string(key, PREVIOUS)?,
            read_dword(key, PREVIOUS_TYPE)?,
            read_dword(key, PREVIOUS_ABSENT)?,
        )?;
        Ok(Some(Self { previous, applied }))
    }

    fn matches(&self, current: &EnvValue) -> bool {
        let kind = self.previous.as_ref().map_or(REG_SZ, |v| v.0);
        current
            .as_ref()
            .is_some_and(|(k, s)| *k == kind && *s == self.applied)
    }

    fn require_match(&self, current: &EnvValue) -> Result<(), String> {
        if self.matches(current) {
            return Ok(());
        }
        if *current == self.previous {
            return Err(
                "GODEBUG уже вернулся к исходному значению. Завершите откат командой fix off."
                    .into(),
            );
        }
        Err("GODEBUG изменён после включения исправления. Текущее значение и резервная копия сохранены.".into())
    }
}

fn previous_value(
    previous: EnvValue,
    kind: Option<u32>,
    absent: Option<u32>,
) -> Result<EnvValue, String> {
    match (previous, kind, absent) {
        (None, None, Some(1)) => Ok(None),
        (Some((REG_SZ, text)), Some(kind @ (REG_SZ | REG_EXPAND_SZ)), None) => {
            Ok(Some((kind, text)))
        }
        _ => Err("Запись о прежнем значении GODEBUG повреждена.".into()),
    }
}

fn save_previous(key: &Key, current: &EnvValue) -> Result<(), String> {
    if let Some((kind, text)) = current {
        delete_value(key, PREVIOUS_ABSENT)?;
        write_string(key, PREVIOUS, REG_SZ, text)?;
        write_dword(key, PREVIOUS_TYPE, *kind)
    } else {
        delete_value(key, PREVIOUS)?;
        delete_value(key, PREVIOUS_TYPE)?;
        write_dword(key, PREVIOUS_ABSENT, 1)
    }
}

pub fn status() -> Result<Status, String> {
    let env = Key::open(ENV_KEY, KEY_READ)?;
    let value = read_string(&env, VALUE)?;
    let record = match Key::open_optional(BACKUP_KEY, KEY_READ)? {
        Some(key) => Record::load(&key)?,
        None => None,
    };
    let unchanged = record.as_ref().is_some_and(|r| r.matches(&value));
    let current = value.map_or_else(String::new, |(_, text)| text);
    Ok(Status {
        active: has_settings(&current),
        owned: record.is_some(),
        unchanged,
        current,
    })
}

/// Merge the settings into the user-wide GODEBUG value.
pub fn apply() -> Result<String, String> {
    let lock = ConfigLock::acquire()?;
    let env = Key::open(ENV_KEY, KEY_READ | KEY_WRITE)?;
    let current = read_string(&env, VALUE)?;
    let text = current.as_ref().map_or("", |v| v.1.as_str());
    let backup = Key::open_optional(BACKUP_KEY, KEY_READ | KEY_WRITE)?;
    let recorded = match &backup {
        Some(key) => Record::load(key)?,
        None => None,
    };
    if let Some(record) = &recorded {
        record.require_match(&current)?;
        if has_settings(text) {
            return Ok(format!("Исправление обрывов TLS уже включено: {text}"));
        }
    } else if has_settings(text) {
        return Ok("Исправление обрывов TLS уже включено (GODEBUG задан вручную).".into());
    }

    let merged = merge(text, SETTINGS);
    let kind = current.as_ref().map_or(REG_SZ, |v| v.0);
    let backup = match backup {
        Some(key) => key,
        None => Key::create(BACKUP_KEY)?,
    };
    if recorded.is_none() {
        save_previous(&backup, &current)?;
    }
    // Commit the restore information first. If interrupted here, fix off
    // can finish cleanup without writing over a changed environment value.
    write_string(&backup, APPLIED, REG_SZ, &merged)?;
    let result = read_string(&env, VALUE).and_then(|latest| {
        if latest != current {
            return Err("GODEBUG изменён во время настройки. Новое значение сохранено.".into());
        }
        write_string(&env, VALUE, kind, &merged)
    });
    if let Err(error) = result {
        let rollback = match recorded {
            Some(record) => write_string(&backup, APPLIED, REG_SZ, &record.applied),
            None => delete_value(&backup, APPLIED),
        };
        rollback.map_err(|e| format!("{error} Ошибка отката служебной записи: {e}"))?;
        return Err(error);
    }
    drop(lock);
    std::env::set_var(VALUE, &merged);
    broadcast_environment_change();
    Ok(format!(
        "Исправление обрывов TLS включено: {merged}\n\
         Полностью закройте Antigravity (включая языковой сервер) и запустите снова."
    ))
}

/// Restore the GODEBUG value that existed before apply.
pub fn revert() -> Result<String, String> {
    let lock = ConfigLock::acquire()?;
    let env = Key::open(ENV_KEY, KEY_READ | KEY_WRITE)?;
    let unowned = "Исправление обрывов TLS не включалось этой утилитой.";
    let backup = Key::open_optional(BACKUP_KEY, KEY_READ | KEY_WRITE)?.ok_or(unowned)?;
    let record = Record::load(&backup)?.ok_or(unowned)?;
    let current = read_string(&env, VALUE)?;
    if current != record.previous {
        record.require_match(&current)?;
        match &record.previous {
            Some((kind, text)) => write_string(&env, VALUE, *kind, text)?,
            None => delete_value(&env, VALUE)?,
        }
    }
    // A retry after a cleanup failure must never see a committed marker
    // alongside half-deleted restore data.
    let cleanup = [APPLIED, PREVIOUS, PREVIOUS_TYPE, PREVIOUS_ABSENT]
        .into_iter()
        .try_for_each(|name| delete_value(&backup, name));
    drop(lock);
    match record.previous {
        Some((_, text)) => std::env::set_var(VALUE, text),
        None => std::env::remove_var(VALUE),
    }
    broadcast_environment_change();
    cleanup.map_err(|e| format!("GODEBUG восстановлен. Ошибка очистки служебных значений: {e}"))?;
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

// --- Windows registry and environment notification -------------------------

// Serialize writers across copies of the console. The environment and its
// ownership marker occupy separate registry keys.
struct ConfigLock(OwnedHandle);

impl ConfigLock {
    fn acquire() -> Result<Self, String> {
        effects::check("GODEBUG", Path::new(r"HKCU\Environment")).map_err(|e| e.to_string())?;
        let name = wide(r"Global\AntigravityUnlocker.Godebug.v1");
        let raw = unsafe { CreateMutexW(std::ptr::null(), 0, name.as_ptr()) };
        if raw.is_null() {
            return Err(std::io::Error::last_os_error().to_string());
        }
        // CreateMutexW transfers ownership of this valid handle to the caller.
        let handle = unsafe { OwnedHandle::from_raw_handle(raw) };
        match unsafe { WaitForSingleObject(raw, 0) } {
            WAIT_OBJECT_0 | WAIT_ABANDONED => Ok(Self(handle)),
            WAIT_TIMEOUT => Err("Другое окно уже изменяет GODEBUG.".into()),
            _ => Err(std::io::Error::last_os_error().to_string()),
        }
    }
}

impl Drop for ConfigLock {
    fn drop(&mut self) {
        unsafe { ReleaseMutex(self.0.as_raw_handle()) };
    }
}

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
        Self::open_optional(sub_key, access)?
            .ok_or_else(|| format!("Раздел HKEY_CURRENT_USER\\{sub_key} отсутствует."))
    }

    fn open_optional(sub_key: &str, access: u32) -> Result<Option<Self>, String> {
        let name = wide(sub_key);
        let mut key = 0isize;
        let code = unsafe { RegOpenKeyExW(HKEY_CURRENT_USER, name.as_ptr(), 0, access, &mut key) };
        if code == ERROR_SUCCESS {
            Ok(Some(Self(key)))
        } else if code == ERROR_FILE_NOT_FOUND {
            Ok(None)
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
    let (pairs, remainder) = data.as_chunks::<2>();
    let malformed = "Повреждённая строка UTF-16 в реестре GODEBUG.";
    if !remainder.is_empty() {
        return Err(malformed.into());
    }
    let units: Vec<u16> = pairs.iter().map(|pair| u16::from_le_bytes(*pair)).collect();
    let units = units.strip_suffix(&[0]).unwrap_or(&units);
    if units.contains(&0) {
        return Err(malformed.into());
    }
    Ok(Some((
        kind,
        String::from_utf16(units).map_err(|_| malformed)?,
    )))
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
    fn invalid_or_contradictory_restore_values_are_rejected() {
        let empty = Some((REG_SZ, String::new()));
        assert_eq!(previous_value(None, None, Some(1)).unwrap(), None);
        assert_eq!(
            previous_value(empty.clone(), Some(REG_EXPAND_SZ), None).unwrap(),
            Some((REG_EXPAND_SZ, String::new()))
        );
        assert!(previous_value(None, None, None).is_err());
        assert!(previous_value(None, None, Some(0)).is_err());
        assert!(previous_value(empty.clone(), Some(REG_DWORD), None).is_err());
        assert!(previous_value(empty.clone(), None, None).is_err());
        assert!(previous_value(empty, Some(REG_SZ), Some(1)).is_err());
    }

    #[test]
    fn the_restore_guard_checks_presence_text_and_registry_type() {
        let record = Record {
            previous: Some((REG_EXPAND_SZ, "gctrace=1".into())),
            applied: format!("gctrace=1,{}", active_settings()),
        };
        assert!(record
            .require_match(&Some((REG_EXPAND_SZ, record.applied.clone())))
            .is_ok());
        assert!(record
            .require_match(&Some((REG_SZ, record.applied.clone())))
            .is_err());
        assert!(record
            .require_match(&Some((REG_EXPAND_SZ, "new".into())))
            .is_err());
        assert!(record.require_match(&None).is_err());
        assert!(record
            .require_match(&record.previous)
            .unwrap_err()
            .contains("fix off"));
    }

    #[test]
    fn preview_blocks_tls_writes_before_opening_the_registry() {
        effects::read_only(|| {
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
