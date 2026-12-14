//! Reversible changes to the current user's environment. Keep the Godebug*
//! registry names and mutex compatible with earlier releases. Each setting
//! has its own restore record and can be reverted independently.

use std::ffi::c_void;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::Path;

use windows_sys::Win32::Foundation::{WAIT_ABANDONED, WAIT_OBJECT_0, WAIT_TIMEOUT};
use windows_sys::Win32::System::Threading::{CreateMutexW, ReleaseMutex, WaitForSingleObject};

use crate::effects;

const ENV_KEY: &str = "Environment";
const BACKUP_KEY: &str = r"Software\AntigravityUnlocker";
const MACHINE_ENV: &str = r"SYSTEM\CurrentControlSet\Control\Session Manager\Environment";

pub struct Variable {
    pub name: &'static str,
    pub prefix: &'static str,
    pub off_command: &'static str,
    /// When no user value exists, preserve the machine's exclusion list.
    pub inherit_machine: bool,
}

pub struct State {
    pub current: String,
    pub owned: bool,
    pub unchanged: bool,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Change {
    Applied(String),
    AlreadyApplied,
    External,
}

type EnvValue = Option<(u32, String)>;

struct Record {
    previous: EnvValue,
    applied: String,
}

impl Record {
    fn load(key: &Key, var: &Variable) -> Result<Option<Self>, String> {
        // With no ownership marker, leftover fields from an interrupted
        // operation must never become the next restore point.
        let Some((kind, applied)) = read_string(key, &var.field("Applied"))? else {
            return Ok(None);
        };
        if kind != REG_SZ || applied.is_empty() {
            return Err(format!("Повреждена служебная запись для {}.", var.name));
        }
        let previous = previous_value(
            read_string(key, &var.field("Previous"))?,
            read_dword(key, &var.field("PreviousType"))?,
            read_dword(key, &var.field("PreviousAbsent"))?,
        )?;
        Ok(Some(Self { previous, applied }))
    }

    fn matches(&self, current: &EnvValue) -> bool {
        let kind = self.previous.as_ref().map_or(REG_SZ, |v| v.0);
        current
            .as_ref()
            .is_some_and(|(k, s)| *k == kind && *s == self.applied)
    }

    fn require_match(&self, current: &EnvValue, var: &Variable) -> Result<(), String> {
        if self.matches(current) {
            return Ok(());
        }
        if *current == self.previous {
            return Err(format!(
                "Исходное значение {} уже восстановлено. Завершите откат командой {}.",
                var.name, var.off_command
            ));
        }
        Err(format!(
            "После включения значение {} изменилось. Текущее значение и резервная копия сохранены.",
            var.name
        ))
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
        _ => Err("Запись о прежнем значении переменной повреждена.".into()),
    }
}

fn save_previous(key: &Key, current: &EnvValue, var: &Variable) -> Result<(), String> {
    if let Some((kind, text)) = current {
        delete_value(key, &var.field("PreviousAbsent"))?;
        write_string(key, &var.field("Previous"), REG_SZ, text)?;
        write_dword(key, &var.field("PreviousType"), *kind)
    } else {
        delete_value(key, &var.field("Previous"))?;
        delete_value(key, &var.field("PreviousType"))?;
        write_dword(key, &var.field("PreviousAbsent"), 1)
    }
}

impl Variable {
    fn field(&self, suffix: &str) -> String {
        format!("{}{suffix}", self.prefix)
    }

    // Keep GODEBUG literal, as before. In particular, never expand a reference
    // to another variable into the TLS command's console output.
    fn effective(&self, kind: u32, text: &str) -> Result<String, String> {
        let value = if self.inherit_machine && kind == REG_EXPAND_SZ && text.contains('%') {
            expand(text)?
        } else {
            text.to_owned()
        };
        if value.encode_utf16().count() >= 32_767 {
            return Err(format!(
                "Слишком длинное значение {} для Windows.",
                self.name
            ));
        }
        Ok(value)
    }

    fn inherited(&self) -> Result<Option<String>, String> {
        if !self.inherit_machine {
            return Ok(None);
        }
        let Some(key) = Key::open_in(HKEY_LOCAL_MACHINE, MACHINE_ENV, KEY_READ)? else {
            return Ok(None);
        };
        read_string(&key, self.name)?
            .map(|(kind, text)| self.effective(kind, &text))
            .transpose()
    }

    pub fn status(&self) -> Result<State, String> {
        let env = Key::open(ENV_KEY, KEY_READ)?;
        let value = read_string(&env, self.name)?;
        let record = match Key::open_optional(BACKUP_KEY, KEY_READ)? {
            Some(key) => Record::load(&key, self)?,
            None => None,
        };
        let unchanged = record.as_ref().is_some_and(|r| r.matches(&value));
        let current = match value {
            Some((kind, text)) => self.effective(kind, &text)?,
            None => self.inherited()?.unwrap_or_default(),
        };
        Ok(State {
            current,
            owned: record.is_some(),
            unchanged,
        })
    }

    /// The callback returns None if the desired settings are already present.
    pub fn apply(&self, merge: fn(&str) -> Option<String>) -> Result<Change, String> {
        let lock = ConfigLock::acquire(self)?;
        let env = Key::open(ENV_KEY, KEY_READ | KEY_WRITE)?;
        let backup = Key::open_optional(BACKUP_KEY, KEY_READ | KEY_WRITE)?;
        let change = self.apply_to(&env, backup, merge)?;
        drop(lock);
        if let Change::Applied(text) = &change {
            std::env::set_var(self.name, text);
            broadcast_environment_change();
        }
        Ok(change)
    }

    fn apply_to(
        &self,
        env: &Key,
        backup: Option<Key>,
        merge: fn(&str) -> Option<String>,
    ) -> Result<Change, String> {
        let current = read_string(env, self.name)?;
        let recorded = match &backup {
            Some(key) => Record::load(key, self)?,
            None => None,
        };
        if let Some(record) = &recorded {
            record.require_match(&current, self)?;
        }

        // Never persist process-local overrides. In the absence of an HKCU
        // value, seed NO_PROXY from HKLM, but still record HKCU as absent.
        let (kind, text) = match &current {
            Some((kind, text)) => (*kind, text.clone()),
            None => (REG_SZ, self.inherited()?.unwrap_or_default()),
        };
        let Some(merged) = merge(&text) else {
            return Ok(if recorded.is_some() {
                Change::AlreadyApplied
            } else {
                Change::External
            });
        };
        let effective = self.effective(kind, &merged)?;
        let backup = match backup {
            Some(key) => key,
            None => Key::create(BACKUP_KEY)?.0,
        };
        if recorded.is_none() {
            save_previous(&backup, &current, self)?;
        }
        // Commit the restore information first. After an interruption,
        // the off command can clean up without overwriting a manual edit.
        let applied = self.field("Applied");
        write_string(&backup, &applied, REG_SZ, &merged)?;
        let result = read_string(env, self.name).and_then(|latest| {
            if latest != current {
                return Err(format!(
                    "Значение {} изменилось во время настройки. Новое значение сохранено.",
                    self.name
                ));
            }
            write_string(env, self.name, kind, &merged)
        });
        if let Err(error) = result {
            let rollback = match recorded {
                Some(record) => write_string(&backup, &applied, REG_SZ, &record.applied),
                None => delete_value(&backup, &applied),
            };
            rollback.map_err(|e| format!("{error} Ошибка отката служебной записи: {e}"))?;
            return Err(error);
        }
        Ok(Change::Applied(effective))
    }

    pub fn revert(&self) -> Result<bool, String> {
        let lock = ConfigLock::acquire(self)?;
        let env = Key::open(ENV_KEY, KEY_READ | KEY_WRITE)?;
        let Some(backup) = Key::open_optional(BACKUP_KEY, KEY_READ | KEY_WRITE)? else {
            return Ok(false);
        };
        let Some(record) = Record::load(&backup, self)? else {
            return Ok(false);
        };
        let effective = match &record.previous {
            Some((kind, text)) => Some(self.effective(*kind, text)?),
            None => self.inherited()?,
        };
        self.restore(&env, &record)?;
        let cleanup = self.cleanup(&backup);
        drop(lock);
        match effective {
            Some(text) => std::env::set_var(self.name, text),
            None => std::env::remove_var(self.name),
        }
        broadcast_environment_change();
        cleanup.map_err(|e| {
            format!(
                "Значение {} восстановлено. Ошибка очистки служебных записей: {e}",
                self.name
            )
        })?;
        Ok(true)
    }

    fn restore(&self, env: &Key, record: &Record) -> Result<(), String> {
        let current = read_string(env, self.name)?;
        if current == record.previous {
            return Ok(());
        }
        record.require_match(&current, self)?;
        match &record.previous {
            Some((kind, text)) => write_string(env, self.name, *kind, text),
            None => delete_value(env, self.name),
        }
    }

    fn cleanup(&self, backup: &Key) -> Result<(), String> {
        // Remove the marker first, so a failed cleanup never exposes
        // half-deleted restore data as a valid backup.
        ["Applied", "Previous", "PreviousType", "PreviousAbsent"]
            .into_iter()
            .try_for_each(|suffix| delete_value(backup, &self.field(suffix)))
    }
}

fn expand(text: &str) -> Result<String, String> {
    use windows_sys::Win32::System::Environment::ExpandEnvironmentStringsW;
    let input = wide(text);
    let mut buffer = vec![0u16; 32_768];
    let len = unsafe {
        ExpandEnvironmentStringsW(input.as_ptr(), buffer.as_mut_ptr(), buffer.len() as u32)
    } as usize;
    if len == 0 || len > buffer.len() {
        return Err("Не удалось раскрыть ссылки в переменной окружения.".into());
    }
    String::from_utf16(&buffer[..len - 1]).map_err(|e| e.to_string())
}

// --- Windows registry and environment notification -------------------------

// Serialize writers across copies of the console. The environment and its
// ownership marker occupy separate registry keys.
struct ConfigLock(OwnedHandle);

impl ConfigLock {
    fn acquire(var: &Variable) -> Result<Self, String> {
        effects::check(var.name, Path::new(r"HKCU\Environment")).map_err(|e| e.to_string())?;
        let name = wide(&format!(r"Global\AntigravityUnlocker.{}.v1", var.prefix));
        let raw = unsafe { CreateMutexW(std::ptr::null(), 0, name.as_ptr()) };
        if raw.is_null() {
            return Err(std::io::Error::last_os_error().to_string());
        }
        // CreateMutexW transfers ownership of this valid handle to the caller.
        let handle = unsafe { OwnedHandle::from_raw_handle(raw) };
        match unsafe { WaitForSingleObject(raw, 0) } {
            WAIT_OBJECT_0 | WAIT_ABANDONED => Ok(Self(handle)),
            WAIT_TIMEOUT => Err(format!("Другое окно уже изменяет {}.", var.name)),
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
const HKEY_LOCAL_MACHINE: isize = 0x8000_0002u32 as i32 as isize;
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
        Self::open_in(HKEY_CURRENT_USER, sub_key, access)
    }

    fn open_in(root: isize, sub_key: &str, access: u32) -> Result<Option<Self>, String> {
        let name = wide(sub_key);
        let mut key = 0isize;
        let code = unsafe { RegOpenKeyExW(root, name.as_ptr(), 0, access, &mut key) };
        if code == ERROR_SUCCESS {
            Ok(Some(Self(key)))
        } else if code == ERROR_FILE_NOT_FOUND {
            Ok(None)
        } else {
            Err(format!("Открытие раздела {sub_key}: Windows {code}."))
        }
    }

    fn create(sub_key: &str) -> Result<(Self, bool), String> {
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
            Ok((Self(key), disposition == 1)) // REG_CREATED_NEW_KEY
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
        return Err("Переменная в реестре имеет неожиданный тип.".into());
    }
    let (pairs, remainder) = data.as_chunks::<2>();
    let malformed = "Повреждённая строка UTF-16 в реестре.";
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
    fn only_expandable_proxy_values_are_expanded_for_the_child_process() {
        let name = "%SystemRoot%";
        let proxy = crate::proxy::NO_PROXY;
        assert_eq!(proxy.effective(REG_SZ, name).unwrap(), name);
        assert_eq!(
            proxy.effective(REG_EXPAND_SZ, name).unwrap(),
            std::env::var("SystemRoot").unwrap()
        );
        assert_eq!(
            crate::tlsfix::GODEBUG
                .effective(REG_EXPAND_SZ, name)
                .unwrap(),
            name
        );
        assert!(proxy.effective(REG_SZ, &"a".repeat(32_767)).is_err());
    }

    // Use one temporary key for both sides of the transaction. The test
    // never opens HKCU\Environment or broadcasts a change to the desktop.
    struct ScratchKey(String);

    impl Drop for ScratchKey {
        fn drop(&mut self) {
            #[link(name = "advapi32")]
            extern "system" {
                fn RegDeleteKeyW(root: isize, sub_key: *const u16) -> i32;
            }
            let result = unsafe { RegDeleteKeyW(HKEY_CURRENT_USER, wide(&self.0).as_ptr()) };
            assert_eq!(result, ERROR_SUCCESS);
        }
    }

    #[test]
    fn proxy_round_trip_preserves_user_edits_and_the_legacy_tls_record() {
        use crate::proxy::{merge, NO_PROXY};
        let path = format!(r"Software\AntigravityUnlocker.Test.{}", std::process::id());
        let (key, fresh) = Key::create(&path).unwrap();
        assert!(fresh);
        let scratch = ScratchKey(path);
        let var = Variable {
            inherit_machine: false,
            ..NO_PROXY
        };
        let apply = || {
            let backup = Key::open(&scratch.0, KEY_READ | KEY_WRITE).unwrap();
            var.apply_to(&key, Some(backup), merge)
        };
        write_dword(&key, "GodebugPreviousAbsent", 1).unwrap();
        write_string(&key, "GodebugApplied", REG_SZ, "http2client=0").unwrap();

        for original in [
            None,
            Some((REG_SZ, "")),
            Some((REG_SZ, "localhost,127.0.0.1,AICODE.googleapis.com")),
            Some((REG_EXPAND_SZ, "%COMPUTERNAME%,example.org")),
        ] {
            if let Some((kind, text)) = original {
                write_string(&key, var.name, kind, text).unwrap();
            }
            let before = read_string(&key, var.name).unwrap();
            assert!(matches!(apply().unwrap(), Change::Applied(_)));
            let enabled = read_string(&key, var.name).unwrap();
            let (kind, text) = enabled.as_ref().unwrap();
            assert_eq!(*kind, original.map_or(REG_SZ, |(k, _)| k));
            assert_eq!(text, &merge(original.map_or("", |(_, s)| s)).unwrap());
            assert_eq!(apply().unwrap(), Change::AlreadyApplied);
            let record = Record::load(&key, &var).unwrap().unwrap();
            assert_eq!(record.previous, before);
            assert!(record.matches(&enabled));

            write_string(&key, var.name, REG_SZ, "hand-edited").unwrap();
            assert!(apply().is_err());
            assert!(var.restore(&key, &record).is_err());
            assert_eq!(
                read_string(&key, var.name).unwrap().unwrap().1,
                "hand-edited"
            );
            write_string(&key, var.name, *kind, text).unwrap();
            var.restore(&key, &record).unwrap();
            assert_eq!(read_string(&key, var.name).unwrap(), before);
            assert!(apply().unwrap_err().contains("proxy off"));
            var.restore(&key, &record).unwrap();
            var.cleanup(&key).unwrap();
            assert!(Record::load(&key, &var).unwrap().is_none());
        }
        write_string(&key, var.name, REG_SZ, "*").unwrap();
        assert_eq!(apply().unwrap(), Change::External);
        assert!(Record::load(&key, &var).unwrap().is_none());
        let tls = Record::load(&key, &crate::tlsfix::GODEBUG)
            .unwrap()
            .unwrap();
        assert_eq!(tls.previous, None);
        assert_eq!(tls.applied, "http2client=0");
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
        let var = &crate::tlsfix::GODEBUG;
        let record = Record {
            previous: Some((REG_EXPAND_SZ, "gctrace=1".into())),
            applied: "gctrace=1,http2client=0".into(),
        };
        assert!(record
            .require_match(&Some((REG_EXPAND_SZ, record.applied.clone())), var)
            .is_ok());
        assert!(record
            .require_match(&Some((REG_SZ, record.applied.clone())), var)
            .is_err());
        assert!(record
            .require_match(&Some((REG_EXPAND_SZ, "new".into())), var)
            .is_err());
        assert!(record.require_match(&None, var).is_err());
        assert!(record
            .require_match(&record.previous, var)
            .unwrap_err()
            .contains("fix off"));
    }
}
