//! Verified, create-once recovery record shared by both file formats.
use crate::{effects, installations::check_target};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
use std::os::windows::io::AsRawHandle;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

const MAGIC: &[u8] = b"AG-RECOVERY-v1\0";
const HASH_LEN: usize = 32;
static NEXT_STAGE: AtomicU64 = AtomicU64::new(0);

const OPEN_REPARSE_POINT: u32 = 0x0020_0000;
const BACKUP_SEMANTICS: u32 = 0x0200_0000;
const REPARSE_POINT: u32 = 0x400;
const DELETE: u32 = 0x0001_0000;
const READ_DELETE: u32 = 0x8000_0000 | DELETE;
const WRITE_DELETE: u32 = 0x4000_0000 | DELETE;

// Hold the directories without FILE_SHARE_DELETE in parent-first order. An
// updater cannot substitute a junction between validation and a path operation.
fn hold_parents(root: &Path, target: &Path) -> io::Result<Vec<File>> {
    check_target(root, target)?;
    let mut parents: Vec<_> = target
        .ancestors()
        .skip(1)
        .filter(|p| p.parent().is_some())
        .collect();
    parents.reverse();
    let mut guards = Vec::with_capacity(parents.len());
    for parent in parents {
        let f = OpenOptions::new()
            .access_mode(0x81) // FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES
            .share_mode(3) // read and write
            .custom_flags(OPEN_REPARSE_POINT | BACKUP_SEMANTICS)
            .open(parent)
            .map_err(|e| crate::installations::path_error(parent, e))?;
        let meta = f.metadata()?;
        if !meta.is_dir() || meta.file_attributes() & REPARSE_POINT != 0 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "{}: каталог был заменён или содержит ссылку",
                    parent.display()
                ),
            ));
        }
        guards.push(f);
    }
    Ok(guards)
}

pub fn backup_path(target: &Path) -> PathBuf {
    let mut name = target.as_os_str().to_owned();
    name.push(".ag_backup");
    PathBuf::from(name)
}

fn sha256(bytes: &[u8]) -> io::Result<[u8; HASH_LEN]> {
    #[link(name = "crypt32")]
    extern "system" {
        fn CryptHashCertificate2(
            algorithm: *const u16,
            flags: u32,
            reserved: *mut (),
            input: *const u8,
            length: u32,
            digest: *mut u8,
            digest_len: *mut u32,
        ) -> i32;
    }
    let length = u32::try_from(bytes.len()).map_err(|_| io::Error::other("файл больше 4 ГБ"))?;
    let algorithm = [83u16, 72, 65, 50, 53, 54, 0]; // L"SHA256"
    let mut digest = [0; HASH_LEN];
    let mut digest_len = HASH_LEN as u32;
    // Pointers refer to live slices of the sizes passed to the Windows API.
    let ok = unsafe {
        CryptHashCertificate2(
            algorithm.as_ptr(),
            0,
            std::ptr::null_mut(),
            bytes.as_ptr(),
            length,
            digest.as_mut_ptr(),
            &mut digest_len,
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    if digest_len != HASH_LEN as u32 {
        return Err(io::Error::other("неполный SHA-256"));
    }
    Ok(digest)
}

struct Record<'a> {
    original: &'a [u8],
    result_hash: &'a [u8],
}

fn conflict(path: &Path, detail: &str) -> String {
    format!(
        "{}: конфликт восстановления ({detail}). Файл и резервная копия сохранены.",
        path.display()
    )
}

fn parse<'a>(path: &Path, data: &'a [u8]) -> Result<Record<'a>, String> {
    let header_len = MAGIC.len() + HASH_LEN * 2;
    if !data.starts_with(MAGIC) || data.len() < header_len {
        return Err(conflict(path, "устаревшая или неполная резервная копия"));
    }
    let (header, original) = data.split_at(header_len);
    let (original_hash, result_hash) = header[MAGIC.len()..].split_at(HASH_LEN);
    if sha256(original).map_err(|e| format!("SHA-256 {}: {e}", path.display()))? != original_hash {
        return Err(conflict(path, "SHA-256 резервной копии не совпал"));
    }
    Ok(Record {
        original,
        result_hash,
    })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RecordState {
    /// `current` is the recorded original or the recorded patch result.
    Matching,
    /// An intact record that belongs to other file contents, such as after a
    /// client update replaced the patched file.
    Stale,
}

/// Pure with respect to files and system state; also used by read-only preview.
pub fn record_state(path: &Path, current: &[u8], backup: &[u8]) -> Result<RecordState, String> {
    let record = parse(path, backup)?;
    if current == record.original {
        return Ok(RecordState::Matching);
    }
    if sha256(current).map_err(|e| format!("SHA-256 {}: {e}", path.display()))?
        == record.result_hash
    {
        return Ok(RecordState::Matching);
    }
    Ok(RecordState::Stale)
}

pub fn check_backup(path: &Path, current: &[u8], backup: &[u8]) -> Result<(), String> {
    match record_state(path, current, backup)? {
        RecordState::Matching => Ok(()),
        RecordState::Stale => Err(conflict(path, "текущее содержимое изменилось после записи")),
    }
}

/// Remove a verified but out-of-date recovery record so the current file can
/// receive a fresh one. Exactly one record per target is kept: the one that
/// describes the file actually on disk. A record that cannot be verified is
/// left untouched and still blocks the patch.
pub fn discard_stale(root: &Path, path: &Path, current: &[u8]) -> Result<bool, String> {
    let bak = backup_path(path);
    let _parents =
        hold_parents(root, path).map_err(|e| format!("проверка {}: {e}", path.display()))?;
    check_target(root, &bak).map_err(|e| format!("проверка {}: {e}", bak.display()))?;
    effects::check("open for removal", &bak)
        .map_err(|e| format!("открытие {}: {e}", bak.display()))?;
    let mut f = match OpenOptions::new()
        .access_mode(READ_DELETE)
        .share_mode(0)
        .custom_flags(OPEN_REPARSE_POINT)
        .open(&bak)
    {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(format!("открытие {}: {e}", bak.display())),
    };
    let bytes = read_record(&mut f, &bak)?;
    if record_state(&bak, current, &bytes)? != RecordState::Stale {
        return Ok(false);
    }
    // The updater may have replaced the file again since the caller read it.
    // The record may now be the only way to restore the file on disk.
    let _current = verified_target(path, current)
        .map_err(|e| format!("проверка {}: {e}. Копия сохранена.", path.display()))?;
    retire(&f, &bak).map_err(|e| format!("удаление устаревшей копии {}: {e}", bak.display()))?;
    Ok(true)
}

pub fn validate_existing(root: &Path, path: &Path, current: &[u8]) -> Result<(), String> {
    let bak = backup_path(path);
    check_target(root, &bak).map_err(|e| format!("проверка {}: {e}", bak.display()))?;
    match fs::read(&bak) {
        Ok(bytes) => check_backup(path, current, &bytes),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(format!("чтение {}: {e}", bak.display())),
    }
}

// Hold a read handle denying writers and renames during comparison. The
// publication rename itself requires closing that handle on Windows.
fn verified_target(path: &Path, expected: &[u8]) -> io::Result<File> {
    let mut file = OpenOptions::new()
        .read(true)
        .share_mode(1)
        .custom_flags(OPEN_REPARSE_POINT)
        .open(path)?;
    let metadata = file.metadata()?;
    if metadata.file_attributes() & REPARSE_POINT != 0 || !metadata.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "вместо цели обнаружена ссылка или каталог",
        ));
    }
    let changed =
        || io::Error::other("конфликт: файл изменился перед заменой или завершением отката");
    if metadata.len() != expected.len() as u64 {
        return Err(changed());
    }
    let mut buf = vec![0; 64 * 1024];
    for part in expected.chunks(buf.len()) {
        file.read_exact(&mut buf[..part.len()])?;
        if &buf[..part.len()] != part {
            return Err(changed());
        }
    }
    Ok(file)
}

// The caller owns this newly created file. Only this successful open allows
// it to remove the stage after an error. A colliding existing file is untouched.
fn write_stage(
    root: &Path,
    path: &Path,
    expected: &[u8],
    write: impl FnOnce(&mut File, &Path) -> io::Result<()>,
) -> io::Result<()> {
    let mut name = path.as_os_str().to_owned();
    name.push(format!(
        ".{}.{}.agtmp",
        std::process::id(),
        NEXT_STAGE.fetch_add(1, Ordering::Relaxed)
    ));
    let stage = PathBuf::from(name);
    check_target(root, &stage)?;
    let mut f = effects::create_new(&stage, OpenOptions::new().write(true).share_mode(0))?;
    let written = write(&mut f, &stage).and_then(|()| {
        effects::check("sync", &stage)?;
        f.sync_all()
    });
    drop(f);
    let committed = written.and_then(|()| {
        check_target(root, path)?;
        let current = verified_target(path, expected)?;
        check_target(root, &stage)?;
        effects::check("rename", path)?;
        drop(current);
        fs::rename(&stage, path)
    });
    if let Err(cause) = committed {
        let cleanup = check_target(root, &stage).and_then(|()| effects::remove_file(&stage));
        if let Err(e) = cleanup {
            return Err(io::Error::new(
                cause.kind(),
                format!("{cause}; удалить {}: {e}", stage.display()),
            ));
        }
        return Err(cause);
    }
    Ok(())
}

fn replace(root: &Path, path: &Path, expected: &[u8], next: &[u8]) -> Result<(), String> {
    write_stage(root, path, expected, |f, stage| {
        effects::check("write", stage)?;
        f.write_all(next)
    })
    .map_err(|e| format!("замена {}: {e}. Резервная копия сохранена.", path.display()))
}

fn read_record(file: &mut File, path: &Path) -> Result<Vec<u8>, String> {
    let meta = file
        .metadata()
        .map_err(|e| format!("проверка {}: {e}", path.display()))?;
    if !meta.is_file() || meta.file_attributes() & REPARSE_POINT != 0 {
        return Err(conflict(
            path,
            "вместо обычной копии обнаружена ссылка или каталог",
        ));
    }
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes)
        .map_err(|e| format!("чтение {}: {e}", path.display()))?;
    Ok(bytes)
}

// Only a file created by this call may be retired on write or flush failure.
// Never remove a colliding record by path, even if it is unreadable.
fn create_record(path: &Path, write: impl FnOnce(&mut File) -> io::Result<()>) -> io::Result<File> {
    let mut file = effects::create_new(
        path,
        OpenOptions::new().access_mode(WRITE_DELETE).share_mode(0),
    )?;
    let written = write(&mut file).and_then(|()| {
        effects::check("sync", path)?;
        file.sync_all()
    });
    if let Err(cause) = written {
        retire(&file, path).map_err(|e| {
            io::Error::other(format!("{cause}. Не удалось удалить неполную копию: {e}"))
        })?;
        return Err(cause);
    }
    Ok(file)
}

pub fn apply(root: &Path, path: &Path, original: &[u8], result: &[u8]) -> Result<(), String> {
    let bak = backup_path(path);
    let _parents =
        hold_parents(root, path).map_err(|e| format!("проверка {}: {e}", path.display()))?;
    check_target(root, &bak).map_err(|e| format!("проверка {}: {e}", bak.display()))?;
    let result_hash = sha256(result).map_err(|e| format!("SHA-256 {}: {e}", path.display()))?;
    let _locked_record = match create_record(&bak, |f| {
        let original_hash = sha256(original)?;
        for part in [MAGIC, &original_hash, &result_hash, original] {
            effects::check("write", &bak)?;
            f.write_all(part)?;
        }
        Ok(())
    }) {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
            let mut f = OpenOptions::new()
                .read(true)
                .share_mode(0)
                .custom_flags(OPEN_REPARSE_POINT)
                .open(&bak)
                .map_err(|e| format!("чтение {}: {e}", bak.display()))?;
            let bytes = read_record(&mut f, &bak)?;
            let record = parse(&bak, &bytes)?;
            if record.original != original || record.result_hash != result_hash {
                return Err(conflict(
                    path,
                    "существующая копия относится к другому содержимому",
                ));
            }
            f
        }
        Err(e) => return Err(format!("создание {}: {e}", bak.display())),
    };
    replace(root, path, original, result)
}

// Mark this exact, still exclusively open recovery record for deletion on close.
fn retire(file: &File, path: &Path) -> io::Result<()> {
    #[link(name = "kernel32")]
    extern "system" {
        fn SetFileInformationByHandle(
            handle: *mut std::ffi::c_void,
            class: i32,
            data: *const u8,
            size: u32,
        ) -> i32;
    }
    effects::check("remove", path)?;
    let delete = 1u8;
    let ok = unsafe { SetFileInformationByHandle(file.as_raw_handle(), 4, &delete, 1) };
    if ok == 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

/// True when a verified record was restored or an interrupted write finalized.
pub fn restore(root: &Path, path: &Path, current: &[u8]) -> Result<bool, String> {
    let bak = backup_path(path);
    let _parents =
        hold_parents(root, path).map_err(|e| format!("проверка {}: {e}", path.display()))?;
    check_target(root, &bak).map_err(|e| format!("проверка {}: {e}", bak.display()))?;
    effects::check("open for removal", &bak)
        .map_err(|e| format!("открытие {}: {e}", bak.display()))?;
    let mut f = match OpenOptions::new()
        .access_mode(READ_DELETE)
        .share_mode(0)
        .custom_flags(OPEN_REPARSE_POINT)
        .open(&bak)
    {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(format!("открытие {} для отката: {e}", bak.display())),
    };
    let bytes = read_record(&mut f, &bak)?;
    let record = parse(&bak, &bytes)?;
    if current != record.original {
        if sha256(current).map_err(|e| format!("SHA-256 {}: {e}", path.display()))?
            != record.result_hash
        {
            return Err(conflict(
                path,
                "файл обновлён, SHA-256 результата не совпал",
            ));
        }
        replace(root, path, current, record.original)?;
    }
    // Keep the restored file pinned until its recovery record is retired.
    let _current = verified_target(path, record.original).map_err(|e| {
        format!(
            "завершение отката {}: {e}. Копия сохранена.",
            path.display()
        )
    })?;
    retire(&f, &bak).map_err(|e| {
        format!(
            "{} восстановлен; удалить {}: {e}",
            path.display(),
            bak.display()
        )
    })?;
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Fixture(PathBuf);
    impl Fixture {
        fn new() -> Self {
            let id = NEXT_STAGE.fetch_add(1, Ordering::Relaxed);
            let path =
                std::env::temp_dir().join(format!("ag-recovery-{}-{id}", std::process::id()));
            fs::create_dir(&path).unwrap();
            Self(path)
        }
    }
    impl Drop for Fixture {
        fn drop(&mut self) {
            // Only the directory successfully created by this fixture is owned.
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn sha256_known_vector() {
        let digest = sha256(b"abc").unwrap();
        let hex = digest
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>();
        assert_eq!(
            hex,
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn mixed_binary_roundtrip_checks_exact_hash_and_keeps_first_backup() {
        let fixture = Fixture::new();
        let target = fixture.0.join("agy.exe");
        let original = b"\xff\0inexigible\x80ineligible\x00";
        fs::write(&target, original).unwrap();
        let report = crate::binpatch::patch_install(&fixture.0);
        assert_eq!((report.patched, report.failed), (1, 0));
        let backup = fs::read(backup_path(&target)).unwrap();
        let report = crate::binpatch::patch_install(&fixture.0);
        assert_eq!((report.already, report.failed), (1, 0));
        assert_eq!(fs::read(backup_path(&target)).unwrap(), backup);
        let report = crate::binpatch::unpatch_install(&fixture.0);
        assert_eq!(
            (report.patched, report.failed),
            (1, 0),
            "{:?}",
            report.lines.first().map(|l| &l.note)
        );
        let actual = fs::read(&target).unwrap();
        assert_eq!(sha256(&actual).unwrap(), sha256(original).unwrap());
        assert_eq!(actual, original);
        assert!(!backup_path(&target).exists());
    }

    #[test]
    fn client_update_replaces_stale_record_and_patches_new_build() {
        let fixture = Fixture::new();
        let target = fixture.0.join("agy.exe");
        fs::write(&target, b"\xff\0ineligible\0ineligible\x80").unwrap();
        let report = crate::binpatch::patch_install(&fixture.0);
        assert_eq!((report.patched, report.failed), (1, 0));

        // An updater replaces the patched file with a larger, still-unpatched
        // build, leaving the previous version's record behind.
        let updated = b"\xff\0ineligible\0ineligible\0ineligible\x80";
        fs::write(&target, updated).unwrap();
        let report = crate::binpatch::patch_install(&fixture.0);
        assert_eq!(
            (report.patched, report.failed),
            (1, 0),
            "{:?}",
            report.lines.first().map(|l| &l.note)
        );
        assert!(report.lines[0].note.contains("устаревшая копия"));

        // Exactly one backup remains: the record for the build just patched.
        let entries: Vec<_> = fs::read_dir(&fixture.0)
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .collect();
        assert_eq!(entries.len(), 2, "{entries:?}");
        let new_backup = fs::read(backup_path(&target)).unwrap();
        assert_eq!(
            parse(&backup_path(&target), &new_backup).unwrap().original,
            updated
        );

        // Rollback targets the build that was actually patched.
        let report = crate::binpatch::unpatch_install(&fixture.0);
        assert_eq!(
            (report.patched, report.failed),
            (1, 0),
            "{:?}",
            report.lines.first().map(|l| &l.note)
        );
        assert_eq!(fs::read(&target).unwrap(), updated);
        assert!(!backup_path(&target).exists());
        assert_eq!(fs::read_dir(&fixture.0).unwrap().count(), 1);
    }

    #[test]
    fn server_logs_are_never_patched_but_old_records_can_still_be_restored() {
        let fixture = Fixture::new();
        let dir = fixture.0.join("resources/bin");
        fs::create_dir_all(&dir).unwrap();
        let log = dir.join("language_server.log");
        let original = b"log message: ineligible";
        fs::write(&log, original).unwrap();
        assert!(crate::binpatch::binary_targets(&fixture.0)
            .unwrap()
            .is_empty());
        assert_eq!(crate::binpatch::patch_install(&fixture.0).total(), 0);
        assert_eq!(fs::read(&log).unwrap(), original);
        assert!(!backup_path(&log).exists());

        apply(&fixture.0, &log, original, b"old edit").unwrap();
        assert_eq!(crate::binpatch::unpatch_install(&fixture.0).patched, 1);
        assert_eq!(fs::read(&log).unwrap(), original);
        assert!(!backup_path(&log).exists());
    }

    #[test]
    fn stale_snapshot_cannot_discard_the_live_recovery_record() {
        let fixture = Fixture::new();
        let target = fixture.0.join("test.bin");
        fs::write(&target, b"initial").unwrap();
        apply(&fixture.0, &target, b"initial", b"patched").unwrap();
        let bak = backup_path(&target);
        let record = fs::read(&bak).unwrap();
        assert!(discard_stale(&fixture.0, &target, b"updated").is_err());
        assert_eq!(fs::read(&bak).unwrap(), record);
        assert!(restore(&fixture.0, &target, b"patched").unwrap());
        assert_eq!(fs::read(&target).unwrap(), b"initial");
    }

    #[test]
    fn failed_record_write_allows_retry_and_preserves_a_collision() {
        let fixture = Fixture::new();
        let bak = fixture.0.join("test.bin.ag_backup");
        let fail = |file: &mut File| {
            file.write_all(b"partial")?;
            Err(io::Error::other("disk full"))
        };
        assert_eq!(
            create_record(&bak, fail).unwrap_err().to_string(),
            "disk full"
        );
        assert!(!bak.exists());
        drop(create_record(&bak, |file| file.write_all(b"intact")).unwrap());
        assert_eq!(
            create_record(&bak, fail).unwrap_err().kind(),
            io::ErrorKind::AlreadyExists
        );
        assert_eq!(fs::read(bak).unwrap(), b"intact");
    }

    #[test]
    fn already_patched_build_with_stale_record_is_not_a_failure() {
        let fixture = Fixture::new();
        let target = fixture.0.join("agy.exe");
        fs::write(&target, b"old ineligible").unwrap();
        let report = crate::binpatch::patch_install(&fixture.0);
        assert_eq!((report.patched, report.failed), (1, 0));

        // A newer build that is already patched elsewhere: only the renamed
        // signature remains, so there is nothing to write.
        fs::write(&target, b"new build inexigible").unwrap();
        let report = crate::binpatch::patch_install(&fixture.0);
        assert_eq!((report.patched, report.already, report.failed), (0, 1, 0));
        assert_eq!(fs::read(&target).unwrap(), b"new build inexigible");
    }

    #[test]
    fn corrupt_record_after_update_is_preserved_and_blocks_patch() {
        let fixture = Fixture::new();
        let target = fixture.0.join("agy.exe");
        fs::write(&target, b"old ineligible").unwrap();
        let report = crate::binpatch::patch_install(&fixture.0);
        assert_eq!((report.patched, report.failed), (1, 0));

        fs::write(&target, b"new build with ineligible").unwrap();
        let bak = backup_path(&target);
        let complete = fs::read(&bak).unwrap();
        let truncated = complete[..MAGIC.len()].to_vec();
        fs::write(&bak, &truncated).unwrap();

        let report = crate::binpatch::patch_install(&fixture.0);
        assert_eq!(report.failed, 1);
        assert_eq!(fs::read(&target).unwrap(), b"new build with ineligible");
        assert_eq!(fs::read(&bak).unwrap(), truncated);
        assert!(!fs::read_dir(&fixture.0).unwrap().any(|entry| entry
            .unwrap()
            .file_name()
            .to_string_lossy()
            .contains(".stale-")));
    }

    #[test]
    fn js_update_preserves_current_file_and_original() {
        let fixture = Fixture::new();
        let target = fixture.0.join("resources/app/out/main.js");
        fs::create_dir_all(target.parent().unwrap()).unwrap();
        fs::write(&target, b"original").unwrap();
        apply(&fixture.0, &target, b"original", b"changed").unwrap();
        let backup = fs::read(backup_path(&target)).unwrap();
        fs::write(&target, b"updated").unwrap();
        let report = crate::idepatch::unpatch_install(&fixture.0);
        assert_eq!(report.failed, 1);
        assert!(report.lines[0].note.contains("SHA-256"));
        assert_eq!(fs::read(&target).unwrap(), b"updated");
        assert_eq!(fs::read(backup_path(&target)).unwrap(), backup);
        assert!(apply(&fixture.0, &target, b"updated", b"new proposal").is_err());
        assert_eq!(fs::read(backup_path(&target)).unwrap(), backup);
    }

    #[test]
    fn truncated_and_legacy_backups_are_preserved_on_apply_and_restore() {
        let fixture = Fixture::new();
        let target = fixture.0.join("test.bin");
        fs::write(&target, b"abc").unwrap();
        apply(&fixture.0, &target, b"abc", b"def").unwrap();
        let bak = backup_path(&target);
        let complete = fs::read(&bak).unwrap();
        for incomplete in [
            b"legacy original".as_slice(),
            &complete[..MAGIC.len()],
            &complete[..complete.len() - 1],
        ] {
            fs::write(&bak, incomplete).unwrap();
            assert!(restore(&fixture.0, &target, b"def").is_err());
            assert!(apply(&fixture.0, &target, b"def", b"ghi").is_err());
            assert_eq!(fs::read(&target).unwrap(), b"def");
            assert_eq!(fs::read(&bak).unwrap(), incomplete);
        }
    }

    #[test]
    fn interruption_before_rename_keeps_original_and_allows_recovery() {
        let fixture = Fixture::new();
        let target = fixture.0.join("test.bin");
        fs::write(&target, b"original").unwrap();
        let locked = OpenOptions::new()
            .read(true)
            .share_mode(1)
            .open(&target)
            .unwrap();
        let error = apply(&fixture.0, &target, b"original", b"result").unwrap_err();
        assert!(error.contains(&target.display().to_string()), "{error}");
        assert!(error.contains("32") || error.contains("5"), "{error}");
        assert_eq!(fs::read(&target).unwrap(), b"original");
        assert_eq!(fs::read_dir(&fixture.0).unwrap().count(), 2);
        drop(locked);
        assert!(restore(&fixture.0, &target, b"original").unwrap());
        assert_eq!(fs::read_dir(&fixture.0).unwrap().count(), 1);
        assert_eq!(fs::read(&target).unwrap(), b"original");
    }

    #[test]
    fn updated_during_staging_is_preserved() {
        let fixture = Fixture::new();
        let target = fixture.0.join("test.bin");
        fs::write(&target, b"prior").unwrap();
        let result = write_stage(&fixture.0, &target, b"prior", |file, _| {
            file.write_all(b"proposed")?;
            // Simulate a client update after the earlier read.
            fs::write(&target, b"client update")
        });
        assert!(result.unwrap_err().to_string().contains("конфликт"));
        assert_eq!(fs::read(&target).unwrap(), b"client update");
        assert_eq!(fs::read_dir(&fixture.0).unwrap().count(), 1);
    }

    #[test]
    fn parent_cannot_be_swapped_while_recovery_uses_child_paths() {
        let fixture = Fixture::new();
        let parent = fixture.0.join("installation");
        let moved = fixture.0.join("moved");
        fs::create_dir(&parent).unwrap();
        let guards = hold_parents(&fixture.0, &parent.join("client.bin")).unwrap();
        assert!(fs::rename(&parent, &moved).is_err());
        assert!(parent.is_dir());
        drop(guards);
        fs::rename(&parent, &moved).unwrap();
    }

    #[test]
    fn failed_partial_stage_is_never_published() {
        let fixture = Fixture::new();
        let target = fixture.0.join("test.bin");
        fs::write(&target, b"prior").unwrap();
        let result = write_stage(&fixture.0, &target, b"prior", |file, _| {
            file.write_all(b"partial")?;
            Err(io::Error::other("simulated interruption"))
        });
        assert!(result.is_err());
        assert_eq!(fs::read(&target).unwrap(), b"prior");
        assert_eq!(fs::read_dir(&fixture.0).unwrap().count(), 1);
    }
}
