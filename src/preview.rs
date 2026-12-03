use std::io::{self, Read, Write};
use std::path::Path;

use crate::{binpatch, idepatch, installations, recovery};
use installations::{checked_kind, EntryKind, FsRead};

fn bytes(fs: &impl FsRead, path: &Path) -> io::Result<Vec<u8>> {
    let mut data = Vec::new();
    fs.open(path)?.read_to_end(&mut data)?;
    Ok(data)
}

fn planned(fs: &impl FsRead, root: &Path, path: &Path, js: bool) -> Result<bool, String> {
    let backup = recovery::backup_path(path);
    let backup_kind = checked_kind(fs, root, &backup).map_err(|e| e.to_string())?;
    let state = if js || backup_kind.is_some() {
        let current = bytes(fs, path).map_err(|e| e.to_string())?;
        if let Some(kind) = backup_kind {
            if kind != EntryKind::File {
                return Err(format!("{}: ожидался файл копии", backup.display()));
            }
            let record = bytes(fs, &backup).map_err(|e| format!("{}: {e}", backup.display()))?;
            // A stale but intact record is moved aside by the patch itself, so
            // only an unreadable or corrupt record stops the preview.
            recovery::record_state(&backup, &current, &record)?;
        }
        if js {
            return idepatch::preview(
                path,
                std::str::from_utf8(&current).map_err(|e| e.to_string())?,
            );
        }
        binpatch::inspect_reader(current.as_slice())
    } else {
        fs.open(path).and_then(binpatch::inspect_reader)
    };
    match state.map_err(|e| e.to_string())? {
        binpatch::State::Patched => Ok(false),
        binpatch::State::Unpatched | binpatch::State::Mixed => Ok(true),
        binpatch::State::Missing => Err("сигнатура не найдена".into()),
    }
}

pub fn run(fs: &impl FsRead, out: &mut impl Write, err: &mut impl Write) -> io::Result<u8> {
    let installs = installations::discover_with(fs)?;
    if installs.is_empty() {
        writeln!(
            err,
            "Предварительный просмотр: {}",
            installations::missing_installations(fs)
        )?;
        return Ok(1);
    }
    let mut changes = 0;
    let mut failed = false;
    for inst in installs {
        for (js, targets) in [
            (false, binpatch::binary_targets_with(fs, &inst.path)),
            (true, installations::js_targets_with(fs, &inst.path)),
        ] {
            let targets = match targets {
                Ok(files) => files,
                Err(e) => {
                    writeln!(err, "Поиск целей {}: {e}", inst.path.display())?;
                    failed = true;
                    continue;
                }
            };
            if !js && targets.is_empty() {
                writeln!(err, "{}: бинарники клиента не найдены", inst.path.display())?;
                failed = true;
            }
            for path in targets {
                match planned(fs, &inst.path, &path, js) {
                    Ok(true) => {
                        changes += 1;
                        writeln!(out, "ИЗМЕНИТЬ {}", path.display())?;
                    }
                    Ok(false) => writeln!(out, "ПРОПУСТИТЬ {}", path.display())?,
                    Err(e) => {
                        writeln!(err, "Предварительный просмотр {}: {e}", path.display())?;
                        failed = true;
                    }
                }
            }
        }
    }
    writeln!(
        out,
        "Предварительный просмотр: запланировано изменений файлов: {changes}."
    )?;
    Ok(u8::from(failed))
}
