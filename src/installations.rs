use std::ffi::OsString;
use std::io::{self, Read};
use std::os::windows::fs::MetadataExt;
use std::path::{Component, Path, PathBuf, Prefix};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EntryKind {
    File,
    Dir,
    Reparse,
    Other,
}

/// The inventory and preview only receive these read capabilities.
pub trait FsRead {
    fn env(&self, name: &str) -> Option<OsString>;
    fn kind(&self, path: &Path) -> io::Result<EntryKind>;
    fn entries(&self, dir: &Path) -> io::Result<Vec<PathBuf>>;
    fn open(&self, path: &Path) -> io::Result<Box<dyn Read>>;
}

pub struct NativeFs;

impl FsRead for NativeFs {
    fn env(&self, name: &str) -> Option<OsString> {
        std::env::var_os(name)
    }
    fn kind(&self, path: &Path) -> io::Result<EntryKind> {
        let meta = std::fs::symlink_metadata(path)?;
        Ok(if meta.file_attributes() & 0x400 != 0 {
            EntryKind::Reparse
        } else if meta.is_dir() {
            EntryKind::Dir
        } else if meta.is_file() {
            EntryKind::File
        } else {
            EntryKind::Other
        })
    }
    fn entries(&self, dir: &Path) -> io::Result<Vec<PathBuf>> {
        std::fs::read_dir(dir)?
            .map(|e| e.map(|e| e.path()))
            .collect()
    }
    fn open(&self, path: &Path) -> io::Result<Box<dyn Read>> {
        Ok(Box::new(std::fs::File::open(path)?))
    }
}

pub fn path_error(path: &Path, err: io::Error) -> io::Error {
    io::Error::new(err.kind(), format!("{}: {err}", path.display()))
}

fn local(path: &Path) -> bool {
    path.is_absolute()
        && matches!(path.components().next(),
        Some(Component::Prefix(p)) if matches!(p.kind(), Prefix::Disk(_) | Prefix::VerbatimDisk(_)))
}

/// Inspect each ancestor without following a reparse point, including for a
/// sibling that may not exist yet. Refuse ambiguous Win32 path components.
pub fn checked_kind(fs: &impl FsRead, root: &Path, path: &Path) -> io::Result<Option<EntryKind>> {
    let denied = |at: &Path| {
        io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "{}: недопустимый путь или ссылка {} в пути установки {}",
                path.display(),
                at.display(),
                root.display()
            ),
        )
    };
    if !local(root)
        || !path.starts_with(root)
        || path.components().any(|c| match c {
            Component::ParentDir => true,
            Component::Normal(name) => {
                let s = name.to_string_lossy();
                s.ends_with(['.', ' ']) || s.contains(':')
            }
            _ => false,
        })
    {
        return Err(denied(path));
    }

    let mut prefix = PathBuf::new();
    let mut kind = Some(EntryKind::Dir);
    for component in path.components() {
        prefix.push(component.as_os_str());
        if !matches!(component, Component::Normal(_)) {
            continue;
        }
        match fs.kind(&prefix) {
            Ok(EntryKind::Reparse) => return Err(denied(&prefix)),
            Ok(value) => kind = Some(value),
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(path_error(&prefix, e)),
        }
    }
    Ok(kind)
}

pub fn check_target(root: &Path, path: &Path) -> io::Result<()> {
    checked_kind(&NativeFs, root, path).map(|_| ())
}

/// Losing a target after a client update must not turn rollback into a silent success.
pub fn target_present(fs: &impl FsRead, root: &Path, target: &Path) -> io::Result<bool> {
    let kind = checked_kind(fs, root, target)?;
    if kind == Some(EntryKind::File) {
        return Ok(true);
    }
    let backup = crate::recovery::backup_path(target);
    if checked_kind(fs, root, &backup)?.is_some() {
        return Err(io::Error::other(format!(
            "{}: цель отсутствует или заменена; резервная копия {} сохранена",
            target.display(),
            backup.display()
        )));
    }
    Ok(false)
}

pub fn js_targets_with(fs: &impl FsRead, root: &Path) -> io::Result<Vec<PathBuf>> {
    let mut targets = Vec::new();
    for rel in ["resources/app/out/main.js", "resources/app/dist/main.js"] {
        let p = root.join(rel);
        if target_present(fs, root, &p)? {
            targets.push(p);
        }
    }
    Ok(targets)
}

pub fn js_targets(root: &Path) -> io::Result<Vec<PathBuf>> {
    js_targets_with(&NativeFs, root)
}

pub struct Install {
    pub path: PathBuf,
    pub label: &'static str,
}

fn identify(fs: &impl FsRead, root: &Path, only: bool) -> io::Result<Option<&'static str>> {
    if checked_kind(fs, root, root)? != Some(EntryKind::Dir) {
        return Ok(None);
    }
    let kind = |rel: &str| checked_kind(fs, root, &root.join(rel));
    if kind("Antigravity IDE.exe")? == Some(EntryKind::File) {
        return Ok(Some("Antigravity IDE"));
    }
    if kind("Antigravity.exe")? == Some(EntryKind::File) {
        return Ok(Some(
            if kind("resources/app/out")? == Some(EntryKind::Dir) {
                "Antigravity IDE"
            } else {
                "Antigravity 2.0"
            },
        ));
    }
    // A standalone CLI can lose its only installation marker in an update.
    // Surface its orphaned record even if another installation is still valid.
    if target_present(fs, root, &root.join("agy.exe"))? {
        if !only && root.ends_with(".gemini/bin") {
            if let Some(home) = fs.env("USERPROFILE").map(PathBuf::from) {
                for editor in [
                    ".vscode",
                    ".vscode-insiders",
                    ".vscode-oss",
                    ".cursor",
                    ".windsurf",
                ] {
                    let dir = home.join(editor).join("extensions");
                    if checked_kind(fs, &home, &dir)? == Some(EntryKind::Dir)
                        && fs
                            .entries(&dir)
                            .map_err(|e| path_error(&dir, e))?
                            .iter()
                            .any(|p| {
                                p.file_name().is_some_and(|n| {
                                    n.to_string_lossy()
                                        .to_ascii_lowercase()
                                        .starts_with("google.google-antigravity-")
                                })
                            })
                    {
                        return Ok(Some("Antigravity для VS Code"));
                    }
                }
            }
        }
        return Ok(Some("Antigravity CLI"));
    }
    Ok(None)
}

pub fn discover_with(fs: &impl FsRead) -> io::Result<Vec<Install>> {
    let only = fs
        .env("AG_UNLOCK_ONLY")
        .is_some_and(|v| !v.is_empty() && v != "0");
    let mut found: Vec<Install> = Vec::new();
    let mut add = |path: &Path| -> io::Result<bool> {
        if let Some(label) = identify(fs, path, only)? {
            if !found.iter().any(|i| i.path == path) {
                found.push(Install {
                    path: path.into(),
                    label,
                });
            }
            return Ok(true);
        }
        Ok(false)
    };
    if let Some(extra) = fs.env("AG_UNLOCK_DIR") {
        for part in std::env::split_paths(&extra).filter(|p| !p.as_os_str().is_empty()) {
            let part = match part.to_str() {
                Some(text) => PathBuf::from(text.trim()),
                None => part,
            };
            if add(&part)? {
                continue;
            }
            let kind = checked_kind(fs, &part, &part)?;
            if !only && kind.is_some() {
                let mut matched = false;
                for parent in part.ancestors().skip(1).take(4) {
                    if add(parent)? {
                        matched = true;
                        break;
                    }
                }
                if matched {
                    continue;
                }
            }
            if kind == Some(EntryKind::Dir) {
                for sub in [
                    "Antigravity IDE",
                    "Antigravity",
                    "agy/bin",
                    "Programs/Antigravity IDE",
                    "Programs/Antigravity",
                ] {
                    if add(&part.join(sub))? {
                        break;
                    }
                }
            }
        }
    }
    if !only {
        for (key, paths) in [
            (
                "LOCALAPPDATA",
                &[
                    "Programs/Antigravity",
                    "Programs/Antigravity IDE",
                    "Antigravity",
                    "Antigravity IDE",
                    "agy/bin",
                    "agy",
                ][..],
            ),
            ("ProgramFiles", &["Antigravity", "Antigravity IDE"]),
            ("ProgramFiles(x86)", &["Antigravity", "Antigravity IDE"]),
            ("USERPROFILE", &[".gemini/bin"]),
        ] {
            if let Some(base) = fs.env(key).map(PathBuf::from) {
                for rel in paths {
                    add(&base.join(rel))?;
                }
            }
        }
    }
    Ok(found)
}

pub fn missing_installations(fs: &impl FsRead) -> String {
    match fs.env("AG_UNLOCK_DIR").filter(|v| !v.is_empty()) {
        Some(paths) => format!(
            "Установки Antigravity не найдены. Указано в AG_UNLOCK_DIR: {}",
            paths.to_string_lossy()
        ),
        None => {
            "Установки Antigravity не найдены. Проверьте каталоги установки и AG_UNLOCK_DIR.".into()
        }
    }
}

pub fn discover() -> io::Result<Vec<Install>> {
    discover_with(&NativeFs)
}
