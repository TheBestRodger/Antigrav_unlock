//! Windows console entry point. Parse all arguments before selecting an operation.

#![cfg_attr(not(windows), allow(dead_code))]

#[cfg(windows)]
mod binpatch;
#[cfg(windows)]
mod dns_route;
#[cfg(windows)]
mod idepatch;
#[cfg(windows)]
mod installations;
#[cfg(windows)]
mod utils;

#[cfg(windows)]
mod cli;
#[cfg(all(test, windows))]
mod cli_tests;
#[cfg(windows)]
mod effects;
#[cfg(windows)]
mod log_report;
#[cfg(windows)]
mod ls_log;
#[cfg(windows)]
mod modelcheck;
#[cfg(windows)]
mod preview;
#[cfg(windows)]
mod proxy;
#[cfg(windows)]
mod recovery;
#[cfg(windows)]
mod tlsfix;
#[cfg(windows)]
mod user_env;

use std::io::{self, IsTerminal, Write};
use std::process::ExitCode;

const VERSION: &str = env!("CARGO_PKG_VERSION");

#[cfg(not(windows))]
fn main() -> ExitCode {
    eprintln!("Эта сборка поддерживает только Windows.");
    ExitCode::from(1)
}

#[cfg(windows)]
fn main() -> ExitCode {
    let args: Result<Vec<String>, _> = std::env::args_os()
        .skip(1)
        .map(|a| a.into_string())
        .collect();
    let Ok(args) = args else {
        eprintln!("Аргумент содержит недопустимый текст.");
        return ExitCode::from(2);
    };
    let interactive = io::stdin().is_terminal() && io::stdout().is_terminal();
    let code = match cli::run(
        &args,
        interactive,
        &installations::NativeFs,
        &mut io::stdout(),
        &mut io::stderr(),
        execute,
    ) {
        Ok(code) => code,
        Err(e) => {
            eprintln!("Не удалось выполнить команду: {e}");
            1
        }
    };
    ExitCode::from(code)
}

#[cfg(windows)]
fn execute(command: cli::Command) -> u8 {
    use cli::Command::*;
    match command {
        Menu => menu(),
        Status => status_cmd(true),
        Logs => log_report::print(),
        Patch => patch_cmd(),
        Restore => unpatch_cmd(),
        Unlock => unlock_cmd(utils::is_admin(), execute),
        DnsStatus => status_cmd(false),
        DnsOn => dns_change(true),
        DnsOff => dns_change(false),
        Elevate => elevate_cmd(),
        Check { all, stress } => modelcheck::run(all, stress),
        FixStatus => fix_status_cmd(),
        FixOn => tls_change(true),
        FixOff => tls_change(false),
        ProxyStatus => proxy_result(proxy::status()),
        ProxyOn => proxy_result(proxy::set_enabled(true)),
        ProxyOff => proxy_result(proxy::set_enabled(false)),
        Help | Version | Preview => unreachable!("handled by CLI"),
    }
}

#[cfg(windows)]
fn press_enter() {
    utils::press_enter();
}

#[cfg(windows)]
fn menu() -> u8 {
    loop {
        println!();
        println!("Antigravity Unlocker {VERSION}");
        println!("  1. Разблокировать Antigravity (патч клиента)");
        println!("  2. Включить DNS-маршрут для РФ (нужен администратор)");
        println!(
            "  3. Разблокировать полностью (клиент + DNS + TLS + NO_PROXY, нужен администратор)"
        );
        println!("  4. Проверить состояние");
        println!("  5. Откатить патч клиента");
        println!("  6. Выключить DNS-маршрут");
        println!("  7. Перезапустить от имени администратора");
        println!("  8. Диагностика локального журнала");
        println!("  9. Предварительный просмотр изменений");
        println!(" 10. Проверить модели (быстро)");
        println!(" 11. Проверить длинный поток на текущей модели");
        println!(" 12. Включить исправление обрывов TLS (GODEBUG)");
        println!(" 13. Снять исправление TLS");
        println!(" 14. Добавить домены Antigravity в исключения прокси (NO_PROXY)");
        println!(" 15. Восстановить прежние исключения прокси (NO_PROXY)");
        println!("  0. Выход");
        print!("Выбор: ");
        let _ = io::stdout().flush();

        let mut line = String::new();
        match io::stdin().read_line(&mut line) {
            Ok(0) => return 0,
            Err(e) => {
                eprintln!("Чтение выбора: {e}");
                return 1;
            }
            Ok(_) => {}
        }
        match line.trim() {
            "1" => {
                patch_cmd();
                press_enter();
            }
            "2" => {
                dns_change(true);
                press_enter();
            }
            "3" => {
                execute(cli::Command::Unlock);
                press_enter();
            }
            "4" => {
                status_cmd(true);
                press_enter();
            }
            "5" => {
                unpatch_cmd();
                press_enter();
            }
            "6" => {
                dns_change(false);
                press_enter();
            }
            "7" => {
                return elevate_cmd();
            }
            "8" => {
                log_report::print();
                press_enter();
            }
            "9" => {
                if let Err(e) = effects::read_only(|| {
                    preview::run(
                        &installations::NativeFs,
                        &mut io::stdout(),
                        &mut io::stderr(),
                    )
                }) {
                    eprintln!("Предварительный просмотр: {e}");
                }
                press_enter();
            }
            "10" => {
                modelcheck::run(false, false);
                press_enter();
            }
            "11" => {
                modelcheck::run(false, true);
                press_enter();
            }
            "12" => {
                tls_change(true);
                press_enter();
            }
            "13" => {
                tls_change(false);
                press_enter();
            }
            "14" | "15" => {
                proxy_result(proxy::set_enabled(line.trim() == "14"));
                press_enter();
            }
            "0" | "q" | "exit" => {
                println!("Выход.");
                return 0;
            }
            "" => {}
            other => eprintln!("Неизвестный пункт: {other}"),
        }
    }
}

#[cfg(windows)]
fn print_installs(installs: &[installations::Install]) -> io::Result<()> {
    if installs.is_empty() {
        println!("Установки Antigravity не найдены.");
    }
    for inst in installs {
        println!("{} — {}", inst.label, inst.path.display());
        let targets = binpatch::binary_targets(&inst.path)?;
        if targets.is_empty() {
            println!("  бинарники клиента не найдены");
        }
        for target in targets {
            let state =
                binpatch::inspect(&target).map_err(|e| installations::path_error(&target, e))?;
            println!("  {}: {}", target.display(), state.label());
        }
        for js in installations::js_targets(&inst.path)? {
            let content =
                std::fs::read_to_string(&js).map_err(|e| installations::path_error(&js, e))?;
            let state = if content.trim_end().ends_with("// AG_UNLOCKER_PATCHED") {
                "пропатчен"
            } else {
                "не пропатчен"
            };
            println!("  {}: {state}", js.display());
        }
    }
    Ok(())
}

#[cfg(windows)]
fn status_cmd(with_installs: bool) -> u8 {
    let local = if with_installs {
        println!("Antigravity Unlocker {VERSION}");
        installations::discover().and_then(|installs| print_installs(&installs))
    } else {
        Ok(())
    };
    status_summary(
        local,
        dns_route::status(),
        tlsfix::status(),
        with_installs.then(proxy::status),
        &mut io::stdout(),
        &mut io::stderr(),
    )
    .unwrap_or_else(|e| {
        eprintln!("Вывод состояния: {e}");
        1
    })
}

#[cfg(windows)]
fn status_summary(
    local: io::Result<()>,
    dns: Result<dns_route::RouteState, String>,
    tls: Result<tlsfix::Status, String>,
    proxy: Option<Result<String, String>>,
    out: &mut impl Write,
    err: &mut impl Write,
) -> io::Result<u8> {
    let mut code = 0;
    if let Err(e) = local {
        writeln!(err, "Чтение установок: {e}")?;
        code = 1;
    }
    match dns {
        Ok(dns_route::RouteState::On) => writeln!(out, "DNS-маршрут: включён")?,
        Ok(dns_route::RouteState::Off) => writeln!(out, "DNS-маршрут: выключен")?,
        Ok(dns_route::RouteState::Incomplete(reason)) => {
            writeln!(out, "DNS-маршрут: частичная конфигурация — {reason}")?
        }
        Err(e) => {
            writeln!(err, "Не удалось проверить DNS-маршрут: {e}")?;
            code = 1;
        }
    }
    match tls {
        Ok(status) => {
            writeln!(out, "Исправление обрывов TLS: {}", status.label())?;
            if status.active {
                writeln!(out, "  GODEBUG={}", status.current)?;
            }
        }
        Err(e) => {
            writeln!(err, "Не удалось проверить исправление TLS: {e}")?;
            code = 1;
        }
    }
    match proxy {
        Some(Ok(message)) => writeln!(out, "{message}")?,
        Some(Err(e)) => {
            writeln!(err, "Не удалось проверить NO_PROXY: {e}")?;
            code = 1;
        }
        None => {}
    }
    Ok(code)
}

#[cfg(windows)]
fn result_line(ok: bool, name: &str, note: &str) {
    if ok {
        println!("  [OK] {name} — {note}");
    } else {
        eprintln!("  [!!] {name} — {note}");
    }
}

#[cfg(windows)]
fn patch_cmd() -> u8 {
    let installs = match installations::discover() {
        Ok(found) => found,
        Err(e) => {
            eprintln!("Поиск установок: {e}");
            return 1;
        }
    };
    if installs.is_empty() {
        eprintln!(
            "{}",
            installations::missing_installations(&installations::NativeFs)
        );
        return 1;
    }

    let mut failed = 0u32;
    let mut changed = 0u32;

    for inst in &installs {
        println!();
        println!("{}: {}", inst.label, inst.path.display());

        let binary = binpatch::patch_install(&inst.path);
        if binary.total() == 0 {
            eprintln!("{}: бинарники клиента не найдены", inst.path.display());
            failed += 1;
        }
        for line in &binary.lines {
            result_line(line.ok, &line.name, &line.note);
        }
        changed += binary.patched as u32;
        if binary.failed > 0 || (binary.total() > 0 && binary.succeeded() == 0) {
            failed += 1;
        }

        let js = idepatch::patch_install(&inst.path);
        for line in &js.lines {
            result_line(line.ok, &line.name, &line.note);
        }
        changed += js.patched as u32;
        if js.failed > 0 {
            failed += 1;
        }
    }

    println!();
    if failed == 0 {
        println!("Готово: клиент пропатчен (изменено файлов: {changed}).");
        println!("Полностью перезапустите Antigravity.");
        0
    } else {
        eprintln!("Патч завершён с ошибками: {failed}. Изменено файлов: {changed}.");
        1
    }
}

#[cfg(windows)]
fn unpatch_cmd() -> u8 {
    let installs = match installations::discover() {
        Ok(found) => found,
        Err(e) => {
            eprintln!("Поиск установок: {e}");
            return 1;
        }
    };
    if installs.is_empty() {
        eprintln!(
            "{}",
            installations::missing_installations(&installations::NativeFs)
        );
        return 1;
    }

    let mut failed = 0u32;
    let mut restored = 0usize;
    for inst in &installs {
        println!();
        println!("{}: {}", inst.label, inst.path.display());
        let binary = binpatch::unpatch_install(&inst.path);
        for line in &binary.lines {
            result_line(line.ok, &line.name, &line.note);
        }
        let js = idepatch::unpatch_install(&inst.path);
        for line in &js.lines {
            result_line(line.ok, &line.name, &line.note);
        }
        restored += js.patched + binary.patched;
        failed += js.failed as u32 + binary.failed as u32;
    }

    println!();
    if failed == 0 {
        println!("Откат завершён. Обработано записей восстановления: {restored}.");
        0
    } else {
        eprintln!(
            "Откат завершён с ошибками: {failed}. Обработано записей восстановления: {restored}."
        );
        1
    }
}

#[cfg(windows)]
fn unlock_cmd(admin: bool, mut run: impl FnMut(cli::Command) -> u8) -> u8 {
    if !admin {
        eprintln!("Для unlock нужны права администратора из-за настройки DNS. Ничего не изменено.");
        return 1;
    }
    if run(cli::Command::Patch) != 0 {
        eprintln!("Ошибка изменения файлов клиента. Настройка DNS, GODEBUG и NO_PROXY пропущена.");
        return 1;
    }
    if run(cli::Command::DnsOn) != 0 {
        eprintln!(
            "Ошибка настройки DNS. Изменения клиента сохранены. Настройка GODEBUG и NO_PROXY пропущена."
        );
        return 1;
    }
    if run(cli::Command::FixOn) != 0 {
        eprintln!("Ошибка настройки GODEBUG. Изменения клиента и DNS сохранены. Настройка NO_PROXY пропущена.");
        return 1;
    }
    if run(cli::Command::ProxyOn) != 0 {
        eprintln!("Ошибка настройки NO_PROXY. Изменения клиента, DNS и GODEBUG сохранены.");
        return 1;
    }
    println!("Настройка клиента, DNS, GODEBUG и NO_PROXY завершена.");
    0
}

#[cfg(windows)]
fn proxy_result(result: Result<String, String>) -> u8 {
    match result {
        Ok(note) => {
            println!("{note}");
            println!("  Домены Antigravity: {}", proxy::DOMAINS.join(", "));
            0
        }
        Err(e) => {
            eprintln!("Исключения NO_PROXY: {e}");
            1
        }
    }
}

#[cfg(windows)]
fn tls_change(enabled: bool) -> u8 {
    let result = if enabled {
        tlsfix::apply()
    } else {
        tlsfix::revert()
    };
    match result {
        Ok(note) => {
            println!("{note}");
            0
        }
        Err(e) => {
            eprintln!("Исправление обрывов TLS: {e}");
            1
        }
    }
}

#[cfg(windows)]
fn fix_status_cmd() -> u8 {
    match tlsfix::status() {
        Ok(status) => {
            println!("Исправление обрывов TLS: {}", status.label());
            if status.current.is_empty() {
                println!("  GODEBUG не задан");
            } else {
                println!("  GODEBUG={}", status.current);
            }
            0
        }
        Err(e) => {
            eprintln!("Не удалось прочитать исправление TLS: {e}");
            1
        }
    }
}

#[cfg(windows)]
fn dns_change(enabled: bool) -> u8 {
    let action = if enabled {
        "включение"
    } else {
        "отключение"
    };
    match dns_route::set_enabled(enabled) {
        Ok(report) => {
            if !report.trim().is_empty() {
                println!("{}", report.trim_end());
            }
            println!("DNS: {action} завершено.");
            0
        }
        Err(e) => {
            eprintln!("DNS: {action} завершилось с ошибкой: {e}");
            1
        }
    }
}

#[cfg(windows)]
fn elevate_cmd() -> u8 {
    if utils::is_admin() {
        println!("Программа уже запущена с правами администратора.");
        return 0;
    }
    match utils::run_as_admin(&[]) {
        Ok(()) => {
            println!("Открыто новое окно с правами администратора.");
            0
        }
        Err(e) => {
            eprintln!("{e}");
            1
        }
    }
}
