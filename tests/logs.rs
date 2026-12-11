#![cfg(windows)]

use std::fs;
use std::os::windows::fs::OpenOptionsExt;
use std::path::PathBuf;
use std::process::Command;
use std::time::SystemTime;

#[test]
fn logs_omits_verification_secrets_and_reports_locked_file() {
    struct Profile(PathBuf);
    impl Drop for Profile {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    let id = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let root = std::env::temp_dir().join(format!("ag-log-report-{}-{id}", std::process::id()));
    fs::create_dir(&root).unwrap();
    let profile = Profile(root);
    let dir = profile.0.join("Antigravity").join("logs");
    fs::create_dir_all(&dir).unwrap();
    let log = dir.join("language_server.log");
    #[link(name = "kernel32")]
    extern "system" {
        fn GetLocalTime(time: *mut [u16; 8]);
    }
    let mut time = [0u16; 8];
    unsafe { GetLocalTime(&mut time) };
    let stamp = format!(
        "E{:02}{:02} {:02}:{:02}:{:02}.000000",
        time[1], time[3], time[4], time[5], time[6]
    );
    let body = r#"{"reason":"VALIDATION_REQUIRED","validation_url":"https://accounts.google.com/verify?token=PRIVATE-TEST-TOKEN"}"#;
    let reason = r#""reason": "UNSUPPORTED_LOCATION""#;
    let compact = r#"{"reason":"UNSUPPORTED_LOCATION"}"#;
    fs::write(
        &log,
        format!(
            "{reason}\n\
             {stamp} 1 fixture.go:1] {body}\n\
             {stamp} 1 fixture.go:2] PERMISSION_DENIED (code 403): {{\n  {reason}\n}}\n\
             {stamp} 1 fixture.go:3] {compact}\n"
        ),
    )
    .unwrap();

    let mut cli = Command::new(env!("CARGO_BIN_EXE_antigravity-unlock"));
    cli.env("APPDATA", &profile.0)
        .env("USERPROFILE", &profile.0)
        .arg("logs");
    let result = cli.output().unwrap();
    assert!(result.status.success());
    assert!(result.stderr.is_empty());
    let text = String::from_utf8(result.stdout).unwrap();
    assert!(text.contains("Запрос проверки аккаунта"));
    // Both windows count the two stamped entries. The orphaned first line
    // has no timestamp and must not be attributed to either one.
    assert_eq!(text.matches("региональный отказ — 2,").count(), 2, "{text}");
    assert!(!text.contains("https://") && !text.contains("PRIVATE-TEST-TOKEN"));

    let _locked = fs::OpenOptions::new()
        .read(true)
        .share_mode(0)
        .open(&log)
        .unwrap();
    let result = cli.output().unwrap();
    assert_eq!(result.status.code(), Some(1));
    let error = String::from_utf8(result.stderr).unwrap();
    assert!(
        error.contains(log.to_str().unwrap()) && error.contains("os error 32"),
        "{error}"
    );
}
