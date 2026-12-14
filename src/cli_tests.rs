use crate::effects::{self, observer::observe};
use crate::installations::{EntryKind, FsRead};
use std::collections::BTreeMap;
use std::ffi::OsString;
use std::io::{self, Cursor, Read};
use std::path::{Path, PathBuf};

const ROOT: &str = r"C:\fixture";
const TARGET: &str = r"C:\fixture\agy.exe";

struct Fixture {
    nodes: BTreeMap<PathBuf, EntryKind>,
    locked: bool,
}

impl Fixture {
    fn new() -> Self {
        Self {
            nodes: [
                (ROOT.into(), EntryKind::Dir),
                (TARGET.into(), EntryKind::File),
            ]
            .into(),
            locked: false,
        }
    }
}

impl FsRead for Fixture {
    fn env(&self, key: &str) -> Option<OsString> {
        match key {
            "AG_UNLOCK_DIR" => Some(ROOT.into()),
            "AG_UNLOCK_ONLY" => Some("1".into()),
            _ => panic!("unexpected profile/installation lookup: {key}"),
        }
    }
    fn kind(&self, p: &Path) -> io::Result<EntryKind> {
        self.nodes
            .get(p)
            .copied()
            .ok_or_else(|| io::ErrorKind::NotFound.into())
    }
    fn entries(&self, dir: &Path) -> io::Result<Vec<PathBuf>> {
        Ok(self
            .nodes
            .keys()
            .filter(|p| p.parent() == Some(dir))
            .cloned()
            .collect())
    }
    fn open(&self, p: &Path) -> io::Result<Box<dyn Read>> {
        assert_eq!(p, Path::new(TARGET));
        if self.locked {
            return Err(io::Error::from_raw_os_error(32));
        }
        Ok(Box::new(Cursor::new(b"synthetic ineligible bytes")))
    }
}

fn dispatch(fs: &Fixture, args: &str, expected: u8) -> (String, String) {
    let mut out = Vec::new();
    let mut err = Vec::new();
    let args: Vec<_> = args.split_whitespace().map(str::to_string).collect();
    let (code, attempts) = observe(true, || {
        crate::cli::run(&args, true, fs, &mut out, &mut err, |action| {
            panic!("Unexpected system handler {action:?}")
        })
        .unwrap()
    });
    assert!(attempts.is_empty(), "Blocked attempts: {attempts:?}");
    assert_eq!(code, expected, "{args:?}");
    (
        String::from_utf8(out).unwrap(),
        String::from_utf8(err).unwrap(),
    )
}

#[test]
fn preview_plans_a_file_with_zero_effect_attempts() {
    let (out, err) = dispatch(&Fixture::new(), "patch --dry-run", 0);
    assert_eq!(
        out.lines()
            .filter(|l| l.starts_with("ИЗМЕНИТЬ "))
            .collect::<Vec<_>>(),
        [format!("ИЗМЕНИТЬ {TARGET}")]
    );
    assert!(err.is_empty());
    println!("Planned targets: 1. Recorded side-effect attempts: 0.");
}

#[test]
fn locked_and_missing_preview_are_read_only() {
    let mut fs = Fixture::new();
    fs.locked = true;
    let (_, err) = dispatch(&fs, "patch --dry-run", 1);
    assert!(err.contains(TARGET) && err.contains("32"));
    fs.nodes.clear();
    assert!(dispatch(&fs, "patch --dry-run", 1).1.contains("не найдены"));
}

#[test]
fn missing_standalone_client_reports_its_remaining_backup() {
    let mut fs = Fixture::new();
    fs.nodes.remove(Path::new(TARGET));
    let backup = crate::recovery::backup_path(Path::new(TARGET));
    fs.nodes.insert(backup.clone(), EntryKind::File);
    let error = crate::modelcheck::find_agy(&fs).unwrap_err();
    assert!(error.contains(backup.to_str().unwrap()), "{error}");
}

#[test]
fn check_respects_the_installation_scope_and_rejects_linked_clients() {
    let mut fs = Fixture::new();
    assert_eq!(crate::modelcheck::find_agy(&fs).unwrap(), Path::new(TARGET));
    fs.nodes.remove(Path::new(TARGET));
    assert!(crate::modelcheck::find_agy(&fs).is_err());
    // An IDE marker identifies the installation before discovery sees agy.exe.
    fs.nodes
        .insert(Path::new(ROOT).join("Antigravity.exe"), EntryKind::File);
    fs.nodes.insert(TARGET.into(), EntryKind::Reparse);
    let error = crate::modelcheck::find_agy(&fs).unwrap_err();
    assert!(error.contains(TARGET), "{error}");
}

#[test]
fn unlock_stops_before_unavailable_or_failed_steps_can_cause_more_changes() {
    use crate::cli::Command::{DnsOn, FixOn, Patch, ProxyOn};
    assert_eq!(crate::unlock_cmd(false, |_| panic!("unexpected change")), 1);
    for (failure, expected) in [
        (Some(Patch), vec![Patch]),
        (Some(DnsOn), vec![Patch, DnsOn]),
        (Some(FixOn), vec![Patch, DnsOn, FixOn]),
        (Some(ProxyOn), vec![Patch, DnsOn, FixOn, ProxyOn]),
        (None, vec![Patch, DnsOn, FixOn, ProxyOn]),
    ] {
        let mut steps = vec![];
        let code = crate::unlock_cmd(true, |step| {
            steps.push(step);
            u8::from(Some(step) == failure)
        });
        assert_eq!(steps, expected);
        assert_eq!(code, u8::from(failure.is_some()));
    }
}

#[test]
fn proxy_commands_are_explicit_and_default_to_read_only_status() {
    use crate::cli::Command::{ProxyOff, ProxyOn, ProxyStatus};
    for (args, expected) in [
        ("proxy", ProxyStatus),
        ("proxy status", ProxyStatus),
        ("proxy on", ProxyOn),
        ("proxy off", ProxyOff),
    ] {
        let args: Vec<_> = args.split_whitespace().map(String::from).collect();
        let code = crate::cli::run(
            &args,
            false,
            &Fixture::new(),
            &mut Vec::new(),
            &mut Vec::new(),
            |cmd| {
                assert_eq!(cmd, expected);
                42
            },
        )
        .unwrap();
        assert_eq!(code, 42);
    }
}

#[test]
fn invalid_arguments_and_help_never_enter_a_system_handler() {
    for cmd in [
        "unpatch",
        "revert",
        "unlock",
        "dns on",
        "dns off",
        "elevate",
        "status",
        "proxy on",
        "proxy off",
    ] {
        assert!(dispatch(&Fixture::new(), &format!("{cmd} --dry-run"), 2)
            .1
            .contains("--dry-run"));
    }
    for cmd in [
        "patch --dry-rnu",
        "patch --unknown",
        "patch --dry-run extra",
        "dns off --help bad",
        "proxy enable",
        "proxy on extra",
    ] {
        assert!(!dispatch(&Fixture::new(), cmd, 2).1.is_empty());
    }
    for cmd in [
        "dns off --help",
        "proxy on --help",
        "patch --help",
        "--help patch",
        "unlock -h",
        "patch --dry-run --help",
    ] {
        let (out, err) = dispatch(&Fixture::new(), cmd, 0);
        assert!(out.contains("Использование") && err.is_empty());
    }
}

#[test]
fn observer_records_transient_create_and_delete_even_when_errors_are_swallowed() {
    let dir = std::env::temp_dir().join(format!("ag-effect-test-{}", std::process::id()));
    std::fs::create_dir(&dir).unwrap();
    let path = dir.join("transient");
    // Both the recovery writer and this probe use the same guarded OS operations.
    for deny in [false, true] {
        let ((created, removed), attempts) = observe(deny, || {
            let created =
                effects::create_new(&path, std::fs::OpenOptions::new().write(true)).is_ok();
            let removed = effects::remove_file(&path).is_ok();
            (created, removed)
        });
        assert_eq!((created, removed), (!deny, !deny));
        assert!(!path.exists());
        assert_eq!(
            attempts,
            [("create", path.clone()), ("remove", path.clone())]
        );
    }
    std::fs::remove_dir(dir).unwrap();
}

#[test]
fn configuration_state_and_dns_read_failure_have_distinct_output_and_exit_codes() {
    use crate::dns_route::RouteState;
    for (state, code, message) in [
        (Ok(RouteState::Off), 0, "выключен"),
        (Ok(RouteState::On), 0, "включён"),
        (
            Ok(RouteState::Incomplete("old address".into())),
            0,
            "old address",
        ),
        (Err("access denied (5)".into()), 1, "access denied (5)"),
    ] {
        let mut out = Vec::new();
        let mut err = Vec::new();
        assert_eq!(
            crate::status_summary(
                Ok(()),
                state,
                Ok(crate::tlsfix::Status {
                    current: String::new(),
                    active: false,
                    owned: false,
                    unchanged: false,
                }),
                Some(Ok("NO_PROXY для Antigravity".to_owned())),
                &mut out,
                &mut err
            )
            .unwrap(),
            code
        );
        let expected = if code == 0 { &out } else { &err };
        assert!(String::from_utf8_lossy(&out).contains("NO_PROXY"));
        assert!(String::from_utf8(expected.clone())
            .unwrap()
            .contains(message));
        if code == 0 {
            assert!(err.is_empty());
        } else {
            // The TLS line is still printed on the other stream.
            assert!(String::from_utf8(out)
                .unwrap()
                .contains("Исправление обрывов TLS"));
        }
    }
}
