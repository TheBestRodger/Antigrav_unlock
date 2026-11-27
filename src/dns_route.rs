//! Windows DNS policy. Only the three fixed operations below reach PowerShell.
use std::ffi::OsString;
use std::io::{self, Write};
use std::os::windows::ffi::OsStringExt;
use std::os::windows::process::CommandExt;
use std::path::PathBuf;
use std::process::{Command, Stdio};

const ENCRYPTION: &str = include_str!("../windows/DnsEncryption.ps1");
const CHECK: &str = include_str!("../windows/TestDnsRoute.ps1");
const ROUTE: &str = include_str!("../windows/DnsRoute.ps1");
const WINHTTP: &str = include_str!("../windows/WindowsDoh.cs");

enum Action {
    Status,
    Enable,
    Disable,
}

pub enum RouteState {
    On,
    Off,
    Incomplete(String),
}

pub fn status() -> Result<RouteState, String> {
    match run(Action::Status)?.trim() {
        "on" => Ok(RouteState::On),
        "off" => Ok(RouteState::Off),
        message => match message
            .strip_prefix("partial ")
            .filter(|reason| !reason.trim().is_empty())
        {
            Some(reason) => Ok(RouteState::Incomplete(reason.to_owned())),
            None => Err("Windows вернула неизвестное состояние DNS.".into()),
        },
    }
}

pub fn set_enabled(enabled: bool) -> Result<String, String> {
    if !crate::utils::is_admin() {
        return Err("Для изменения DNS откройте программу от имени администратора.".into());
    }
    run(if enabled {
        Action::Enable
    } else {
        Action::Disable
    })
}

fn system_directory() -> io::Result<PathBuf> {
    #[link(name = "kernel32")]
    extern "system" {
        fn GetSystemDirectoryW(buf: *mut u16, size: u32) -> u32;
    }
    let mut buf = vec![0u16; 32_768];
    let len = unsafe { GetSystemDirectoryW(buf.as_mut_ptr(), buf.len() as u32) } as usize;
    if len == 0 || len >= buf.len() {
        return Err(io::Error::last_os_error());
    }
    Ok(PathBuf::from(OsString::from_wide(&buf[..len])))
}

fn run(action: Action) -> Result<String, String> {
    let action = match action {
        Action::Status => "Status",
        Action::Enable => "Enable",
        Action::Disable => "Disable",
    };
    let dir = system_directory().map_err(|e| e.to_string())?;
    let ps = dir.join(r"WindowsPowerShell\v1.0");
    crate::effects::check("PowerShell DNS", &ps.join("powershell.exe"))
        .map_err(|e| e.to_string())?;
    // Only these embedded sources are sent to stdin. No paths, GUI fields,
    // settings or log contents are interpolated into a PowerShell command.
    let source = format!(
        "$DohSource = @'\n{WINHTTP}\n'@\n{}\n{}\n& {{\n{}\n}} -Action '{action}'",
        ENCRYPTION.trim_start_matches('\u{feff}'),
        CHECK.trim_start_matches('\u{feff}'),
        ROUTE.trim_start_matches('\u{feff}')
    );
    let read_source = concat!(
        "$ErrorActionPreference='Stop'; ",
        "[Console]::OutputEncoding=[Text.UTF8Encoding]::new($false); ",
        "$PSModuleAutoLoadingPreference='All'; ",
        "$reader=[IO.StreamReader]::new([Console]::OpenStandardInput(),[Text.Encoding]::UTF8); ",
        "& ([scriptblock]::Create($reader.ReadToEnd()))"
    );
    let mut command = Command::new(ps.join("powershell.exe"));
    command
        .current_dir(&dir)
        .env("PSModulePath", ps.join("Modules"))
        .args([
            "-NoLogo",
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            read_source,
        ])
        .creation_flags(0x08000000); // CREATE_NO_WINDOW
    run_script(&mut command, source.as_bytes(), action)
}

fn run_script(command: &mut Command, source: &[u8], action: &str) -> Result<String, String> {
    let mut child = command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("Не удалось открыть Windows PowerShell: {e}"))?;
    let mut input = child
        .stdin
        .take()
        .ok_or_else(|| "PowerShell: stdin недоступен".to_owned())?;
    let sent = input.write_all(source);
    drop(input);
    let result = child.wait_with_output().map_err(|e| e.to_string())?;
    if !result.status.success() {
        let mut message = format!("DNS {action}: Windows PowerShell ({})", result.status);
        // The Windows PowerShell host renders warnings and progress on stdout.
        for stream in [&result.stdout, &result.stderr] {
            let detail = String::from_utf8_lossy(stream);
            if !detail.trim().is_empty() {
                message.push('\n');
                message.push_str(detail.trim());
            }
        }
        return Err(message);
    }
    sent.map_err(|e| e.to_string())?;
    Ok(String::from_utf8_lossy(&result.stdout).into_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn failed_child_preserves_domain_warning_and_summary() {
        let ps = system_directory()
            .unwrap()
            .join(r"WindowsPowerShell\v1.0\powershell.exe");
        let mut child = Command::new(ps);
        child.args(["-NoProfile", "-NonInteractive", "-Command",
            "[Console]::Out.WriteLine('test.example: TLS timeout'); [Console]::Error.WriteLine('probe failed'); exit 7"]);
        let failure = run_script(&mut child, b"", "Status").unwrap_err();
        for detail in ["test.example: TLS timeout", "probe failed", "7", "Status"] {
            assert!(failure.contains(detail), "{failure}");
        }
    }
}
