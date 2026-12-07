//! Active model check: ask the installed Antigravity CLI which models the
//! account can see, then run one tiny generation on the selected model (or on
//! every model) and read the transport/server errors the check produced.
//!
//! The CLI is the same Go client the IDE and the language server use, so this
//! exercises the real DNS route and TLS path instead of a synthetic probe.

use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus, Stdio};
use std::thread;
use std::time::{Duration, Instant};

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
    let agy = match find_agy() {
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
            "Обрывы TLS/HTTP: примените исправление TLS (fix) и полностью перезапустите Antigravity."
        );
    }
    if capacity > 0 {
        println!("Перегрузка: выберите другую модель или повторите проверку позже.");
    }
    if failed == 0 && transport == 0 {
        println!("Модели отвечают стабильно.");
    }
    u8::from(failed > 0 || transport > 0)
}

/// Locate `agy.exe` from the same installations the file patcher uses.
fn find_agy() -> Result<PathBuf, String> {
    if let Ok(installs) = installations::discover() {
        for install in &installs {
            if install.label == "Antigravity CLI" {
                let path = install.path.join("agy.exe");
                if path.is_file() {
                    return Ok(path);
                }
            }
        }
        for install in &installs {
            let path = install.path.join("agy.exe");
            if path.is_file() {
                return Ok(path);
            }
        }
    }
    if let Some(local) = std::env::var_os("LOCALAPPDATA") {
        let path = PathBuf::from(local).join("agy").join("bin").join("agy.exe");
        if path.is_file() {
            return Ok(path);
        }
    }
    Err("agy.exe не найден. Установите Antigravity CLI или задайте AG_UNLOCK_DIR.".into())
}

fn list_models(agy: &Path) -> Result<Vec<Model>, String> {
    let mut command = Command::new(agy);
    command.arg("models");
    use_user_godebug(&mut command);
    let output = run_with_timeout(command, LIST_TIMEOUT)?;
    let text = if output.stdout.trim().is_empty() {
        output.stderr.trim().to_string()
    } else {
        output.stdout
    };
    if !output.status.success() {
        return Err(format!(
            "CLI завершился с ошибкой ({}): {}",
            output.status,
            one_line(&text)
        ));
    }
    let models = parse_models(&text);
    if models.is_empty() {
        return Err(format!(
            "не удалось разобрать ответ CLI: {}",
            one_line(&text)
        ));
    }
    Ok(models)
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
    let wanted = json_string(&text, "model")?;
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
    let mut command = Command::new(agy);
    command.args([
        "--model",
        &model.id,
        &format!("--print={prompt}"),
        "--output-format",
        "json",
        &format!("--print-timeout={cli_limit}"),
    ]);
    use_user_godebug(&mut command);
    let started = Instant::now();
    let output = run_with_timeout(command, limit)?;
    let elapsed = started.elapsed();
    let text = format!("{}\n{}", output.stdout, output.stderr);
    let json = result_line(&text);
    let chars = json_string(json, "response").map_or(0, |response| response.chars().count());
    match json_string(json, "status").as_deref() {
        Some("SUCCESS") => Ok((elapsed, chars)),
        Some("ERROR") => {
            let error = json_string(json, "error")
                .or_else(|| json_string(json, "message"))
                .unwrap_or_else(|| one_line(&text));
            Err(explain(&error))
        }
        _ if output.status.success() && !output.stdout.trim().is_empty() => Ok((elapsed, chars)),
        _ => Err(explain(&one_line(&text))),
    }
}

/// The CLI writes its one-line result object after any progress output. Read
/// the last such line so a `"status"` inside the model's answer cannot be
/// mistaken for the result field.
fn result_line(text: &str) -> &str {
    text.lines()
        .rev()
        .find(|line| line.trim_start().starts_with('{'))
        .unwrap_or(text)
}

/// A check run from a stale shell must still see the user-wide fix that
/// Antigravity itself inherits. Only fill the variable when the shell has none.
fn use_user_godebug(command: &mut Command) {
    if std::env::var_os("GODEBUG").is_some() {
        return;
    }
    if let Ok(status) = crate::tlsfix::status() {
        if !status.current.is_empty() {
            command.env("GODEBUG", status.current);
        }
    }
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

fn run_with_timeout(mut command: Command, limit: Duration) -> Result<Output, String> {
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
    let stdout = child.stdout.take();
    let stderr = child.stderr.take();
    let stdout_reader = thread::spawn(move || read_all(stdout));
    let stderr_reader = thread::spawn(move || read_all(stderr));
    let started = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                let stdout = stdout_reader.join().unwrap_or_default();
                let stderr = stderr_reader.join().unwrap_or_default();
                return Ok(Output {
                    status,
                    stdout,
                    stderr,
                });
            }
            Ok(None) => {
                if started.elapsed() >= limit {
                    let _ = child.kill();
                    let _ = child.wait();
                    // A killed CLI can leave a language-server child holding
                    // the pipes. Do not join readers that may never see EOF;
                    // the threads die with this process, and a timeout is
                    // already a failed check.
                    return Err(format!("таймаут {} с", limit.as_secs()));
                }
                thread::sleep(Duration::from_millis(40));
            }
            Err(error) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("ожидание CLI: {error}"));
            }
        }
    }
}

fn read_all(pipe: Option<impl Read>) -> String {
    let mut bytes = Vec::new();
    if let Some(mut pipe) = pipe {
        let _ = pipe.read_to_end(&mut bytes);
    }
    String::from_utf8_lossy(&bytes).into_owned()
}

/// A JSON string value, enough for the CLI's one-line result. The last
/// occurrence wins, because progress output may precede the result object.
fn json_string(text: &str, key: &str) -> Option<String> {
    let marker = format!("\"{key}\"");
    let at = text.rfind(&marker)?;
    let bytes = text.as_bytes();
    let mut index = at + marker.len();
    while index < bytes.len() && bytes[index] != b':' {
        index += 1;
    }
    index += 1;
    while bytes.get(index).is_some_and(u8::is_ascii_whitespace) {
        index += 1;
    }
    if bytes.get(index) != Some(&b'"') {
        return None;
    }
    index += 1;
    let mut out = Vec::new();
    while index < bytes.len() {
        match bytes[index] {
            b'"' => return Some(String::from_utf8_lossy(&out).into_owned()),
            b'\\' => {
                index += 1;
                match bytes.get(index).copied()? {
                    b'"' => out.push(b'"'),
                    b'\\' => out.push(b'\\'),
                    b'/' => out.push(b'/'),
                    b'b' => out.push(0x08),
                    b'f' => out.push(0x0c),
                    b'n' => out.push(b'\n'),
                    b'r' => out.push(b'\r'),
                    b't' => out.push(b'\t'),
                    b'u' => {
                        let hex = text.get(index + 1..index + 5)?;
                        let code = u16::from_str_radix(hex, 16).ok()?;
                        let ch = char::from_u32(u32::from(code))?;
                        let mut encoded = [0u8; 4];
                        out.extend_from_slice(ch.encode_utf8(&mut encoded).as_bytes());
                        index += 4;
                    }
                    _ => return None,
                }
            }
            byte => out.push(byte),
        }
        index += 1;
    }
    None
}

// --- Log delta -------------------------------------------------------------

/// Every log the check may append to. `candidate_logs` returns only the
/// newest CLI session, but each `agy --print` starts a new session file, so
/// the whole directory is listed here and compared by size afterwards.
fn log_sizes() -> Vec<(PathBuf, u64)> {
    let mut paths = ls_log::candidate_logs().0;
    if let Some(home) = std::env::var_os("USERPROFILE") {
        let dir = PathBuf::from(home)
            .join(".gemini")
            .join("antigravity-cli")
            .join("log");
        if let Ok(entries) = std::fs::read_dir(dir) {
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
        .filter_map(|path| std::fs::metadata(&path).ok().map(|meta| (path, meta.len())))
        .collect()
}

fn report_log_errors(before: &[(PathBuf, u64)], elapsed: Duration) -> (usize, usize) {
    let mut transport = 0usize;
    let mut capacity = 0usize;
    // Clock rounding and the few seconds before the CLI opens its log are
    // harmless; the hard link is what makes old lines look new.
    let window = elapsed.saturating_add(Duration::from_secs(10));
    for (path, length) in log_sizes() {
        let old = before
            .iter()
            .find(|(known, _)| *known == path)
            .map_or(0, |(_, length)| *length);
        // A smaller file was rotated or truncated; read it from the start.
        let old = if length > old {
            old
        } else if old > 0 {
            0
        } else {
            continue;
        };
        let Some(text) = new_bytes(&path, old) else {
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

fn new_bytes(path: &Path, offset: u64) -> Option<String> {
    let mut file = File::open(path).ok()?;
    let length = file.metadata().ok()?.len();
    if length <= offset {
        return None;
    }
    file.seek(SeekFrom::Start(offset)).ok()?;
    let mut bytes = Vec::new();
    file.take(length - offset).read_to_end(&mut bytes).ok()?;
    Some(String::from_utf8_lossy(&bytes).into_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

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
    fn json_fields_survive_escapes_and_trailing_output() {
        let text = r#"{"status":"ERROR","error":"first\nsecond \"quoted\"","response":""}"#;
        assert_eq!(json_string(text, "status").as_deref(), Some("ERROR"));
        assert_eq!(
            json_string(text, "error").as_deref(),
            Some("first\nsecond \"quoted\"")
        );
        assert_eq!(json_string(text, "missing"), None);
        let with_prefix = format!("Fetching...\n{}", r#"{"status":"SUCCESS"}"#);
        assert_eq!(
            json_string(&with_prefix, "status").as_deref(),
            Some("SUCCESS")
        );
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
