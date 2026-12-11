//! Native-binary patch: the language server gates the account on a protobuf
//! field called `ineligible`. Renaming that field inside the binary to a word of
//! the same length leaves every offset, relocation and PE header untouched, so
//! the client no longer recognises the refusal and keeps working, and rollback
//! uses a verified copy of the exact original bytes.
//!
//! The same edit is applied to every `language_server*` and `agy` executable of
//! each installation, because a build may ship several.

use crate::installations::{checked_kind, path_error, target_present, EntryKind, FsRead, NativeFs};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

const ORIGINAL: &[u8] = b"ineligible";
const PATCHED: &[u8] = b"inexigible";
const INSPECT_CHUNK: usize = 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    Patched,
    Unpatched,
    Mixed,
    Missing,
}

impl State {
    pub fn label(self) -> &'static str {
        match self {
            State::Patched => "пропатчен",
            State::Unpatched => "не пропатчен",
            State::Mixed => "неоднозначный (обе сигнатуры)",
            State::Missing => "сигнатура не найдена",
        }
    }
}

enum Change {
    Applied {
        replacements: usize,
        stale_removed: bool,
    },
    AlreadyTarget,
}

pub struct Line {
    pub name: String,
    pub ok: bool,
    pub note: String,
}

#[derive(Default)]
pub struct Report {
    pub lines: Vec<Line>,
    pub patched: usize,
    pub already: usize,
    pub failed: usize,
}

impl Report {
    pub fn total(&self) -> usize {
        self.lines.len()
    }

    pub fn succeeded(&self) -> usize {
        self.patched + self.already
    }
}

fn replace_all(data: &mut [u8], from: &[u8], to: &[u8]) -> usize {
    debug_assert_eq!(from.len(), to.len());
    if data.len() < from.len() {
        return 0;
    }
    let mut count = 0;
    let mut i = 0;
    while i + from.len() <= data.len() {
        if &data[i..i + from.len()] == from {
            data[i..i + to.len()].copy_from_slice(to);
            count += 1;
            i += from.len();
        } else {
            i += 1;
        }
    }
    count
}

fn contains(data: &[u8], needle: &[u8]) -> bool {
    data.len() >= needle.len() && data.windows(needle.len()).any(|w| w == needle)
}

pub fn binary_targets_with(fs: &impl FsRead, root: &Path) -> io::Result<Vec<PathBuf>> {
    collect_targets(fs, root, false)
}

fn collect_targets(fs: &impl FsRead, root: &Path, restore: bool) -> io::Result<Vec<PathBuf>> {
    let mut targets = Vec::new();
    for name in ["agy.exe", "agy"] {
        let p = root.join(name);
        if target_present(fs, root, &p)? {
            targets.push(p);
        }
    }
    for rel in ["resources/bin", "resources/app/extensions/antigravity/bin"] {
        let dir = root.join(rel);
        if checked_kind(fs, root, &dir)? != Some(EntryKind::Dir) {
            continue;
        }
        for path in fs.entries(&dir).map_err(|e| path_error(&dir, e))? {
            let Some(name) = path.file_name() else {
                continue;
            };
            let name = name.to_string_lossy();
            if !name.starts_with("language_server") {
                continue;
            }
            if let Some(original) = name.strip_suffix(".ag_backup") {
                target_present(fs, root, &dir.join(original))?;
                continue;
            }
            let lower = name.to_ascii_lowercase();
            if lower.ends_with(".ag_backup") || lower.ends_with(".agtmp") {
                continue;
            }
            // A shared prefix also matches logs, manifests and debug files.
            // Keep rollback available for files touched by older versions.
            let executable = path.extension().is_none() || lower.ends_with(".exe");
            if !executable
                && (!restore
                    || checked_kind(fs, root, &crate::recovery::backup_path(&path))?.is_none())
            {
                continue;
            }
            if checked_kind(fs, root, &path)? == Some(EntryKind::File) {
                targets.push(path);
            }
        }
    }
    targets.sort();
    Ok(targets)
}

pub fn binary_targets(root: &Path) -> io::Result<Vec<PathBuf>> {
    binary_targets_with(&NativeFs, root)
}

fn apply(inst: &Path, path: &Path, revert: bool) -> Result<Change, String> {
    crate::installations::check_target(inst, path)
        .map_err(|e| format!("проверка {}: {e}", path.display()))?;
    let original = fs::read(path).map_err(|e| format!("чтение {}: {e}", path.display()))?;
    if revert {
        if crate::recovery::restore(inst, path, &original)? {
            return Ok(Change::Applied {
                replacements: 0,
                stale_removed: false,
            });
        }
        if contains(&original, PATCHED) {
            return Err(format!(
                "откат {}: нет проверяемой резервной копии",
                path.display()
            ));
        }
        return Ok(Change::AlreadyTarget);
    }

    let mut data = original.clone();
    let replacements = replace_all(&mut data, ORIGINAL, PATCHED);
    if replacements == 0 {
        if contains(&data, PATCHED) {
            return Ok(Change::AlreadyTarget);
        }
        return Err("сигнатура не найдена — вероятно, вышла новая версия Antigravity".into());
    }
    // A client update replaces the patched file and leaves the record of the
    // previous version behind. That record cannot roll back the new file, so
    // it is removed and replaced by one for this build: only a single backup
    // per target is kept.
    let stale_removed = match crate::recovery::validate_existing(inst, path, &original) {
        Ok(()) => false,
        Err(conflict) => match crate::recovery::discard_stale(inst, path, &original) {
            Ok(true) => true,
            Ok(false) => return Err(conflict),
            Err(e) => return Err(format!("{conflict}; {e}")),
        },
    };
    crate::recovery::apply(inst, path, &original, &data)?;
    Ok(Change::Applied {
        replacements,
        stale_removed,
    })
}

fn run(inst: &Path, revert: bool) -> Report {
    let mut report = Report::default();
    let targets = match collect_targets(&NativeFs, inst, revert) {
        Ok(targets) => targets,
        Err(e) => {
            report.failed += 1;
            report.lines.push(Line {
                name: inst.display().to_string(),
                ok: false,
                note: e.to_string(),
            });
            return report;
        }
    };
    for bin in targets {
        let name = bin.display().to_string();
        match apply(inst, &bin, revert) {
            Ok(Change::Applied {
                replacements,
                stale_removed,
            }) => {
                report.patched += 1;
                report.lines.push(Line {
                    name,
                    ok: true,
                    note: if revert {
                        "восстановлен из проверенной копии".into()
                    } else if stale_removed {
                        format!(
                            "патч применён, замен: {replacements}; устаревшая копия предыдущей версии удалена"
                        )
                    } else {
                        format!("патч применён, замен: {replacements}")
                    },
                });
            }
            Ok(Change::AlreadyTarget) => {
                report.already += 1;
                report.lines.push(Line {
                    name,
                    ok: true,
                    note: if revert {
                        "патча нет".to_string()
                    } else {
                        "уже пропатчен".to_string()
                    },
                });
            }
            Err(e) => {
                report.failed += 1;
                report.lines.push(Line {
                    name,
                    ok: false,
                    note: e,
                });
            }
        }
    }
    report
}

pub fn patch_install(inst: &Path) -> Report {
    run(inst, false)
}

pub fn unpatch_install(inst: &Path) -> Report {
    run(inst, true)
}

/// Streaming signature check, so a 130 MB language server is never loaded just
/// to show its state.
pub fn inspect(path: &Path) -> io::Result<State> {
    inspect_reader(fs::File::open(path)?)
}

pub fn inspect_reader(mut file: impl io::Read) -> io::Result<State> {
    let mut buf = vec![0u8; INSPECT_CHUNK];
    let mut carry: Vec<u8> = Vec::new();
    let mut original = false;
    let mut patched = false;
    loop {
        let read = match file.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) => return Err(e),
        };
        let mut window = Vec::with_capacity(carry.len() + read);
        window.extend_from_slice(&carry);
        window.extend_from_slice(&buf[..read]);
        original |= contains(&window, ORIGINAL);
        patched |= contains(&window, PATCHED);
        if original && patched {
            return Ok(State::Mixed);
        }
        let keep = window.len().min(ORIGINAL.len() - 1);
        carry = window[window.len() - keep..].to_vec();
    }
    Ok(match (original, patched) {
        (true, _) => State::Unpatched,
        (_, true) => State::Patched,
        _ => State::Missing,
    })
}
