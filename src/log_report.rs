use crate::ls_log::{self, Sighting};
use std::time::Duration;

const RECENT: Duration = Duration::from_secs(10 * 60);
const HISTORY: Duration = Duration::from_secs(12 * 60 * 60);

/// Report counts and timestamps only. Log lines can contain request identifiers
/// and verification links with account-specific query parameters.
pub fn print() -> u8 {
    let (paths, errors) = ls_log::candidate_logs();
    let mut failed = !errors.is_empty();
    for error in errors {
        eprintln!("{error}");
    }
    if paths.is_empty() {
        println!("Локальные журналы Antigravity не обнаружены.");
    }
    for path in paths {
        match ls_log::history(std::slice::from_ref(&path), RECENT, HISTORY) {
            Err(error) => {
                eprintln!("Чтение журнала {}: {error}", path.display());
                failed = true;
            }
            Ok(history) => {
                println!("Журнал {}", path.display());
                println!("  За 12 часов:");
                print_count("начало ответа модели", history.answered);
                print_count("региональный отказ", history.refused);
                print_count("ошибка сервера или перегрузка", history.server_errors);
                print_count("обрыв TLS/HTTP-соединения", history.transport);
                if let Some(v) = history.verify {
                    println!(
                        "    Запрос проверки аккаунта — {} мин назад",
                        v.ago.as_secs() / 60
                    );
                }
                println!("  За 10 минут:");
                print_count("отказ авторизации (401)", history.unauthorized);
                print_count("региональный отказ", history.refused_recent);
                print_count("обрыв TLS/HTTP-соединения", history.transport_recent);
                print_count(
                    "перегрузка",
                    history.overloaded.map(|o| Sighting {
                        ago: o.ago,
                        count: o.count,
                    }),
                );
            }
        }
    }
    u8::from(failed)
}

fn print_count(label: &str, observation: Option<Sighting>) {
    if let Some(event) = observation {
        println!(
            "    {label} — {}, последнее событие {} мин назад",
            event.count,
            event.ago.as_secs() / 60
        );
    } else {
        println!("    {label} — 0");
    }
}
