//! Active model check: ask the installed Antigravity CLI which models the
//! account can see, then run one tiny generation on the selected model (or on
//! every model) and read the transport/server errors the check produced.
//!
//! The CLI is the same Go client the IDE and the language server use, so this
//! exercises the real DNS route and TLS path instead of a synthetic probe.

use std::collections::BTreeMap;
use std::fs::File;
use std::io::{self, IsTerminal, Read, Seek, SeekFrom};
use std::os::windows::io::{AsRawHandle, RawHandle};
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use serde_json::Value;
use windows_sys::Win32::Foundation::{
    SetHandleInformation, HANDLE_FLAG_INHERIT, INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::System::Pipes::PeekNamedPipe;

use crate::{effects, installations, ls_log};

const PROMPT: &str = "Reply with exactly: OK";
const STRESS_PROMPT: &str =
    "Write a detailed technical article of about 900 words about TCP and TLS. \
     Output only the article and do not use any tools.";
const LIST_TIMEOUT: Duration = Duration::from_secs(90);
const MODEL_TIMEOUT: Duration = Duration::from_secs(90);
const STRESS_TIMEOUT: Duration = Duration::from_secs(300);
const CLI_TIME_LIMIT: &str = "60s";
const STRESS_CLI_TIME_LIMIT: &str = "240s";
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

#[derive(Debug, Clone, PartialEq, Eq)]
struct Model {
    id: String,
    label: String,
}

struct Output {
    status: ExitStatus,
    stdout: String,
    stderr: String,
}

pub fn run(all: bool, stress: bool) -> u8 {
    let agy = match find_agy(&installations::NativeFs) {
        Ok(path) => path,
        Err(error) => {
            eprintln!("Проверка моделей: {error}");
            return 1;
        }
    };
    if let Err(error) = effects::check("запуск agy", &agy) {
        eprintln!("Проверка моделей: {error}");
        return 1;
    }

    println!("Проверка моделей Antigravity");
    println!("  Клиент: {}", agy.display());

    let started = Instant::now();
    let before = log_sizes();
    let models = match list_models(&agy) {
        Ok(models) if !models.is_empty() => models,
        Ok(_) => {
            eprintln!("  [!!] CLI не вернул ни одной модели.");
            return 1;
        }
        Err(error) => {
            eprintln!("  [!!] Список моделей: {error}");
            report_log_errors(&before, started.elapsed());
            return 1;
        }
    };
    println!("  Доступно моделей: {}", models.len());

    let selected = selected_model(&models);
    let targets: Vec<&Model> = if all {
        models.iter().collect()
    } else {
        match selected.as_ref() {
            Some(model) => {
                println!("  Текущая модель: {}", model.label);
                vec![model]
            }
            None => {
                println!("  Текущая модель не определена; проверяется первая из списка.");
                models.first().into_iter().collect()
            }
        }
    };

    if all && targets.len() > 1 {
        println!("  Проверяются все модели; это может занять несколько минут.");
    }
    if stress {
        println!("  Проверяется длинный поток; ответ может идти до 4 минут.");
    }

    let prompt = if stress { STRESS_PROMPT } else { PROMPT };
    let limit = if stress {
        STRESS_TIMEOUT
    } else {
        MODEL_TIMEOUT
    };
    let cli_limit = if stress {
        STRESS_CLI_TIME_LIMIT
    } else {
        CLI_TIME_LIMIT
    };

    let mut failed = 0usize;
    let mut passed = 0usize;
    for model in &targets {
        print!("  {} ... ", model.label);
        let _ = std::io::Write::flush(&mut std::io::stdout());
        match check_model(&agy, model, prompt, cli_limit, limit) {
            Ok((elapsed, chars)) if !stress || chars >= 200 => {
                passed += 1;
                if stress {
                    println!(
                        "[OK] {:.1} с, ответ {chars} символов",
                        elapsed.as_secs_f64()
                    );
                } else {
                    println!("[OK] {:.1} с", elapsed.as_secs_f64());
                }
            }
            Ok((elapsed, chars)) => {
                failed += 1;
                println!(
                    "[!!] ответ слишком короткий ({chars} символов за {:.1} с) — \
                     длинный поток не проверен",
                    elapsed.as_secs_f64()
                );
            }
            Err(error) => {
                failed += 1;
                println!("[!!] {error}");
            }
        }
    }

    if !all {
        println!(
            "  Всего доступно: {} (проверить все: check --all).",
            models.len()
        );
    }

    let (transport, capacity) = report_log_errors(&before, started.elapsed());
    println!();
    println!(
        "Итог: успешно {passed}, с ошибкой {failed}; обрывов TLS/HTTP — {transport}, \
         перегрузка или лимит — {capacity}."
    );
    if transport > 0 {
        println!(
            "Проверьте соединение, исключения прокси (proxy status) и настройки TLS (fix status)."
        );
    }
    if capacity > 0 {
        println!("Перегрузка: выберите другую модель или повторите проверку позже.");
    }
    if failed == 0 && transport == 0 && capacity == 0 {
        println!("Все проверенные модели ответили.");
    }
    u8::from(failed > 0 || transport > 0)
}

/// Locate `agy.exe` from the same installations the file patcher uses.
pub(crate) fn find_agy(fs: &impl installations::FsRead) -> Result<PathBuf, String> {
    let mut installs = installations::discover_with(fs).map_err(|e| e.to_string())?;
    // Discovery already includes LOCALAPPDATA\agy\bin when permitted.
    // Keep the explicit search scope and the reparse-point checks on launch.
    installs.sort_by_key(|install| install.label != "Antigravity CLI");
    for install in installs {
        let path = install.path.join("agy.exe");
        if installations::checked_kind(fs, &install.path, &path).map_err(|e| e.to_string())?
            == Some(installations::EntryKind::File)
        {
            return Ok(path);
        }
    }
    Err("agy.exe не найден. Установите Antigravity CLI или задайте AG_UNLOCK_DIR.".into())
}

fn list_models(agy: &Path) -> Result<Vec<Model>, String> {
    let mut command = agy_command(agy);
    command.arg("models");
    let output = run_with_timeout(command, LIST_TIMEOUT)?;
    if !output.status.success() {
        return Err(model_list_error(&output));
    }
    let text = if output.stdout.trim().is_empty() {
        output.stderr.trim().to_string()
    } else {
        output.stdout
    };
    let models = parse_models(&text);
    if models.is_empty() {
        return Err(format!(
            "не удалось разобрать ответ CLI: {}",
            one_line(&text)
        ));
    }
    Ok(models)
}

fn model_list_error(output: &Output) -> String {
    // agy can print progress to stdout and the eligibility error to stderr.
    let mut lines = output.stderr.lines().chain(output.stdout.lines());
    if lines
        .clone()
        .any(|line| line.contains("loadCodeAssist") && line.contains("EOF"))
    {
        return "Обрыв соединения с loadCodeAssist (EOF). Проверьте исключения прокси командой proxy status.".into();
    }
    let detail = lines
        .find(|line| !line.trim().is_empty() && !line.trim_start().starts_with("Fetching"))
        .unwrap_or("нет описания ошибки");
    format!(
        "CLI завершился с ошибкой ({}): {}",
        output.status,
        explain(detail)
    )
}

fn parse_models(text: &str) -> Vec<Model> {
    text.lines()
        .filter_map(|line| {
            let (id, label) = line.split_once('\t')?;
            let id = id.trim();
            let label = label.trim();
            if id.is_empty()
                || label.is_empty()
                || id.contains(char::is_whitespace)
                || id.starts_with("Fetching")
            {
                return None;
            }
            Some(Model {
                id: id.to_owned(),
                label: label.to_owned(),
            })
        })
        .collect()
}

/// The model selected in `settings.json`, by label or by id.
fn selected_model(models: &[Model]) -> Option<&Model> {
    let home = std::env::var_os("USERPROFILE")?;
    let path = PathBuf::from(home)
        .join(".gemini")
        .join("antigravity-cli")
        .join("settings.json");
    let text = std::fs::read_to_string(path).ok()?;
    let settings: Value = serde_json::from_str(text.trim_start_matches('\u{feff}')).ok()?;
    let wanted = settings.get("model")?.as_str()?;
    models
        .iter()
        .find(|model| model.label == wanted || model.id == wanted)
}

fn check_model(
    agy: &Path,
    model: &Model,
    prompt: &str,
    cli_limit: &str,
    limit: Duration,
) -> Result<(Duration, usize), String> {
    let mut command = agy_command(agy);
    command.args([
        "--model",
        &model.id,
        &format!("--print={prompt}"),
        "--output-format",
        "json",
        &format!("--print-timeout={cli_limit}"),
    ]);
    let started = Instant::now();
    let output = run_with_timeout(command, limit)?;
    response_length(&output).map(|chars| (started.elapsed(), chars))
}

fn response_length(output: &Output) -> Result<usize, String> {
    let result = result_object(&output.stdout).or_else(|| result_object(&output.stderr));
    let field = |key: &str| result.as_ref()?.get(key)?.as_str();
    match field("status") {
        Some("ERROR") => {
            let error = field("error")
                .filter(|s| !s.trim().is_empty())
                .or_else(|| result.as_ref()?.pointer("/error/message")?.as_str())
                .or_else(|| field("message"))
                .filter(|s| !s.trim().is_empty())
                .unwrap_or("CLI сообщил об ошибке модели.");
            Err(explain(error))
        }
        _ if !output.status.success() => {
            let detail = one_line(&output.stderr);
            if detail.is_empty() || detail.starts_with('{') {
                Err(format!("CLI завершился с ошибкой ({})", output.status))
            } else {
                Err(explain(&detail))
            }
        }
        Some("SUCCESS") => field("response")
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| s.chars().count())
            .ok_or_else(|| "Модель не вернула текст ответа.".to_owned()),
        _ => Err("CLI не вернул ожидаемый JSON с результатом проверки.".into()),
    }
}

/// Progress messages can surround the final, one-line JSON result.
fn result_object(text: &str) -> Option<Value> {
    let text = text.trim_start_matches('\u{feff}').trim();
    let parse = |s: &str| {
        let value: Value = serde_json::from_str(s).ok()?;
        value.get("status")?;
        Some(value)
    };
    parse(text).or_else(|| text.lines().rev().map(str::trim).find_map(parse))
}

/// Both model discovery and generation can run from a stale terminal.
fn agy_command(agy: &Path) -> Command {
    let mut command = Command::new(agy);
    crate::proxy::configure_child(&mut command);
    if std::env::var_os("GODEBUG").is_none() {
        if let Ok(status) = crate::tlsfix::status() {
            if !status.current.is_empty() {
                command.env("GODEBUG", status.current);
            }
        }
    }
    command
}

/// Turn the transport errors users actually see into one short phrase.
fn explain(text: &str) -> String {
    let lower = text.to_ascii_lowercase();
    if lower.contains("bad record mac") {
        return "обрыв TLS (bad record MAC)".into();
    }
    if lower.contains("unexpected eof") || lower.contains(": eof") {
        return "обрыв соединения (EOF)".into();
    }
    if lower.contains("broken pipe") || lower.contains("connection reset") {
        return "соединение разорвано".into();
    }
    if lower.contains("no capacity available") || lower.contains("unavailable (code 503)") {
        return "нет ёмкости (503)".into();
    }
    if lower.contains("resource_exhausted (code 429)") {
        return "лимит запросов (429)".into();
    }
    if lower.contains("not logged into") || lower.contains("unauthenticated (code 401)") {
        return "нет входа в аккаунт".into();
    }
    if lower.contains("user location is not supported") || lower.contains("unsupported_location") {
        return "регион не поддерживается (400/403)".into();
    }
    let line = one_line(text);
    if line.chars().count() > 160 {
        format!("{}…", line.chars().take(160).collect::<String>())
    } else {
        line
    }
}

fn one_line(text: &str) -> String {
    text.lines()
        .map(str::trim)
        .find(|line| !line.is_empty())
        .unwrap_or("")
        .to_string()
}

// Redirecting agy's streams alone can still pass a second copy of the
// caller's pipes to its descendants. That blocks the shell waiting for EOF.
fn prevent_inheritance(handle: RawHandle) -> io::Result<()> {
    if handle.is_null() || handle == INVALID_HANDLE_VALUE {
        return Ok(());
    }
    // Change just the inheritance flag of this process's handle.
    if unsafe { SetHandleInformation(handle, HANDLE_FLAG_INHERIT, 0) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn run_with_timeout(mut command: Command, limit: Duration) -> Result<Output, String> {
    for (handle, terminal) in [
        (io::stdin().as_raw_handle(), io::stdin().is_terminal()),
        (io::stdout().as_raw_handle(), io::stdout().is_terminal()),
        (io::stderr().as_raw_handle(), io::stderr().is_terminal()),
    ] {
        if !terminal {
            prevent_inheritance(handle).map_err(|e| format!("настройка потоков CLI: {e}"))?;
        }
    }
    command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .creation_flags(CREATE_NO_WINDOW);
    let mut child = command.spawn().map_err(|error| {
        format!(
            "запуск {}: {error}",
            command.get_program().to_string_lossy()
        )
    })?;
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let started = Instant::now();
    let result = (|| loop {
        let status = child.try_wait().map_err(|e| format!("ожидание CLI: {e}"))?;
        let out = read_available(child.stdout.as_mut().unwrap(), &mut stdout)
            .map_err(|e| format!("чтение stdout CLI: {e}"))?;
        let err = read_available(child.stderr.as_mut().unwrap(), &mut stderr)
            .map_err(|e| format!("чтение stderr CLI: {e}"))?;
        if let Some(status) = status {
            return Ok(Output {
                status,
                stdout: String::from_utf8_lossy(&stdout).into_owned(),
                stderr: String::from_utf8_lossy(&stderr).into_owned(),
            });
        }
        if started.elapsed() >= limit {
            return Err(format!("таймаут {} с", limit.as_secs()));
        }
        if out + err == 0 {
            thread::sleep(Duration::from_millis(20));
        }
    })();
    if result.is_err() && child.kill().is_ok() {
        let _ = child.wait();
    }
    result
}

// A language server may inherit both write handles and outlive the CLI. Read
// only bytes already buffered, even on the final pass after the CLI has exited.
fn read_available(pipe: &mut (impl Read + AsRawHandle), bytes: &mut Vec<u8>) -> io::Result<usize> {
    use std::ptr::null_mut;
    const MAX_OUTPUT: usize = 4 * 1024 * 1024;
    let mut available = 0;
    // The pipe stays open for this call and this function is its only reader.
    let ok = unsafe {
        PeekNamedPipe(
            pipe.as_raw_handle(),
            null_mut(),
            0,
            null_mut(),
            &mut available,
            null_mut(),
        )
    };
    if ok == 0 {
        let error = io::Error::last_os_error();
        if error.kind() == io::ErrorKind::BrokenPipe {
            return Ok(0);
        }
        return Err(error);
    }
    if bytes.len() + available as usize > MAX_OUTPUT {
        return Err(io::Error::other("вывод CLI превышает 4 МиБ"));
    }
    pipe.take(u64::from(available)).read_to_end(bytes)
}

// --- Log delta -------------------------------------------------------------

/// Every log the check may append to. `candidate_logs` returns only the
/// newest CLI session, but each `agy --print` starts a new session file, so
/// the whole directory is listed here and compared by size afterwards.
fn log_sizes() -> BTreeMap<PathBuf, u64> {
    let mut paths = ls_log::candidate_logs().0;
    if let Some(home) = std::env::var_os("USERPROFILE") {
        for product in ["antigravity-cli", "antigravity"] {
            let dir = Path::new(&home).join(".gemini").join(product).join("log");
            let Ok(entries) = std::fs::read_dir(dir) else {
                continue;
            };
            for entry in entries.flatten() {
                let path = entry.path();
                let name = entry.file_name();
                let name = name.to_string_lossy();
                if name.starts_with("cli-") && name.ends_with(".log") {
                    paths.push(path);
                }
            }
        }
    }
    paths.sort();
    paths.dedup();
    paths
        .into_iter()
        .filter_map(|path| {
            let meta = std::fs::metadata(&path).ok()?;
            meta.is_file().then_some((path, meta.len()))
        })
        .collect()
}

fn report_log_errors(before: &BTreeMap<PathBuf, u64>, elapsed: Duration) -> (usize, usize) {
    let mut transport = 0usize;
    let mut capacity = 0usize;
    // Clock rounding and the few seconds before the CLI opens its log are
    // harmless; the hard link is what makes old lines look new.
    let window = elapsed.saturating_add(Duration::from_secs(10));
    for (path, length) in log_sizes() {
        let previous = before.get(&path).copied().unwrap_or(0);
        let Some(text) = new_bytes(&path, previous, length) else {
            continue;
        };
        for line in text.lines() {
            if !ls_log::line_within(line, window) {
                continue;
            }
            if ls_log::is_transport_error(line.as_bytes()) {
                transport += 1;
            }
            let lower = line.to_ascii_lowercase();
            if lower.contains("no capacity available")
                || lower.contains("unavailable (code 503)")
                || lower.contains("resource_exhausted (code 429)")
                || lower.contains("experiencing high traffic")
            {
                capacity += 1;
            }
        }
    }
    (transport, capacity)
}

fn new_bytes(path: &Path, previous: u64, length: u64) -> Option<String> {
    if length == previous || length == 0 {
        return None;
    }
    // A shorter file was rotated or truncated. Only then restart at byte zero.
    let offset = if previous > length { 0 } else { previous };
    let mut file = File::open(path).ok()?;
    file.seek(SeekFrom::Start(offset)).ok()?;
    let mut bytes = Vec::new();
    file.take(length - offset).read_to_end(&mut bytes).ok()?;
    Some(String::from_utf8_lossy(&bytes).into_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn eligibility_eof_is_reported_instead_of_progress_text() {
        use std::os::windows::process::ExitStatusExt;
        let error = "Error: Eligibility check failed: Post \"https://daily-cloudcode-pa.googleapis.com/v1internal:loadCodeAssist\": EOF";
        for split in [true, false] {
            let mut output = Output {
                status: ExitStatus::from_raw(1),
                stdout: "Fetching available models...\n".into(),
                stderr: String::new(),
            };
            if split {
                output.stderr.push_str(error);
            } else {
                output.stdout.push_str(error);
            }
            let detail = model_list_error(&output);
            assert!(detail.contains("EOF") && detail.contains("proxy status"));
        }
    }

    #[test]
    fn model_list_is_read_from_tab_separated_lines() {
        let text = "Fetching available models...\n\
                    gemini-4-neon-high\tGemini 4 Neon (High)\n\
                    claude-opus-5-5-low\tClaude Opus 5.5 (Low)\n";
        assert_eq!(
            parse_models(text),
            [
                Model {
                    id: "gemini-4-neon-high".into(),
                    label: "Gemini 4 Neon (High)".into()
                },
                Model {
                    id: "claude-opus-5-5-low".into(),
                    label: "Claude Opus 5.5 (Low)".into()
                }
            ]
        );
        assert!(parse_models("Fetching available models...\n").is_empty());
    }

    #[test]
    fn model_check_requires_a_real_response_and_successful_exit() {
        use std::os::windows::process::ExitStatusExt;
        let check = |code, stdout: &str| {
            response_length(&Output {
                status: ExitStatus::from_raw(code),
                stdout: stdout.into(),
                stderr: r#"{"level":"debug"}"#.into(),
            })
        };
        let success =
            r#"{"status":"SUCCESS","response":"OK\uD83D\uDE80","meta":{"status":"ERROR"}}"#;
        assert_eq!(check(0, &format!("Fetching...\n{success}\ndone")), Ok(3));
        assert!(check(1, success).is_err());
        for invalid in [
            "Fetching...",
            r#"{"status":"SUCCESS","response":" \n"}"#,
            r#"{"status":"SUCCESS"}"#,
            r#"{"status":"UNKNOWN","response":"OK"}"#,
            r#"{"meta":{"status":"SUCCESS","response":"OK"}}"#,
            r#"{"status":"SUCCESS","response":"OK""#,
        ] {
            assert!(check(0, invalid).is_err(), "{invalid}");
        }
        let failure = r#"{"status":"ERROR","error":"first\nsecond \"quoted\"","response":""}"#;
        assert_eq!(check(0, failure), Err("first".into()));
        assert_eq!(check(1, failure), Err("first".into()));
        let nested = r#"{"status":"ERROR","error":{"message":"unexpected EOF"}}"#;
        assert_eq!(check(0, nested), Err("обрыв соединения (EOF)".into()));
    }

    #[test]
    fn caller_pipe_is_not_inherited_by_the_cli() {
        use windows_sys::Win32::Foundation::GetHandleInformation;
        let (_reader, writer) = io::pipe().unwrap();
        let handle = writer.as_raw_handle();
        let mut flags = 0;
        // The writer owns this test pipe throughout the flag changes.
        unsafe {
            assert_ne!(
                SetHandleInformation(handle, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT),
                0
            );
            assert_ne!(GetHandleInformation(handle, &mut flags), 0);
        }
        assert_ne!(flags & HANDLE_FLAG_INHERIT, 0);
        prevent_inheritance(handle).unwrap();
        assert_ne!(unsafe { GetHandleInformation(handle, &mut flags) }, 0);
        assert_eq!(flags & HANDLE_FLAG_INHERIT, 0);
    }

    #[test]
    fn read_available_does_not_wait_for_an_inherited_writer_to_close() {
        use std::io::Write;
        let (mut reader, mut writer) = io::pipe().unwrap();
        let mut bytes = vec![];
        writer.write_all(b"result").unwrap();
        assert_eq!(read_available(&mut reader, &mut bytes).unwrap(), 6);
        assert_eq!(read_available(&mut reader, &mut bytes).unwrap(), 0);
        drop(writer);
        assert_eq!(read_available(&mut reader, &mut bytes).unwrap(), 0);
        assert_eq!(bytes, b"result");
    }

    #[test]
    fn unchanged_logs_are_skipped_and_only_truncation_resets_the_offset() {
        use std::fs;
        let path = std::env::temp_dir().join(format!("ag-log-delta-{}.log", std::process::id()));
        use std::io::Write;
        File::create_new(&path)
            .unwrap()
            .write_all(b"old\nnew\n")
            .unwrap();
        assert_eq!(new_bytes(&path, 8, 8), None);
        assert_eq!(new_bytes(&path, 4, 8).as_deref(), Some("new\n"));
        assert_eq!(new_bytes(&path, 0, 8).as_deref(), Some("old\nnew\n"));
        fs::write(&path, "next\n").unwrap();
        assert_eq!(new_bytes(&path, 8, 5).as_deref(), Some("next\n"));
        fs::remove_file(path).unwrap();
    }

    #[test]
    fn transport_errors_become_short_reasons() {
        assert_eq!(
            explain("Post \"https://x\": local error: tls: bad record MAC"),
            "обрыв TLS (bad record MAC)"
        );
        assert_eq!(explain("Post \"https://x\": EOF"), "обрыв соединения (EOF)");
        assert_eq!(
            explain("UNAVAILABLE (code 503): No capacity available for model x"),
            "нет ёмкости (503)"
        );
        assert_eq!(
            explain("FAILED_PRECONDITION (code 400): User location is not supported"),
            "регион не поддерживается (400/403)"
        );
    }
}
