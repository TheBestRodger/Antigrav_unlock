use crate::{effects, installations::FsRead, preview};
use std::io::{self, Write};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Command {
    Help,
    Version,
    Menu,
    Status,
    Logs,
    Preview,
    Patch,
    Restore,
    Unlock,
    DnsStatus,
    DnsOn,
    DnsOff,
    Elevate,
}

fn parse(args: &[String], interactive: bool) -> Result<Command, String> {
    let mut words = Vec::new();
    let mut help = false;
    for arg in args {
        match arg.as_str() {
            "-h" | "--help" => help = true,
            arg => words.push(arg),
        }
    }
    use Command::*;
    let action = match words.as_slice() {
        [] | ["menu" | "--tui" | "tui"] => {
            if interactive {
                Menu
            } else {
                Help
            }
        }
        ["help"] => Help,
        ["version" | "-V" | "--version"] => Version,
        ["status"] => Status,
        ["logs"] => Logs,
        ["patch", "--dry-run"] => Preview,
        ["patch"] => Patch,
        ["unpatch" | "revert"] => Restore,
        ["unlock"] => Unlock,
        ["dns"] | ["dns", "status"] => DnsStatus,
        ["dns", "on"] => DnsOn,
        ["dns", "off"] => DnsOff,
        ["elevate"] => Elevate,
        _ => {
            return Err(format!(
                "Неизвестная команда или аргумент: {}. См. --help.",
                args.join(" ")
            ))
        }
    };
    Ok(if help { Help } else { action })
}

const HELP: &str = "\
Использование: antigravity-unlock.exe [команда]

  menu              открыть меню в текущем терминале
  status            показать найденные установки и состояние DNS
  logs              диагностика локального журнала
  patch --dry-run   показать предполагаемые изменения файлов
  patch             применить изменения клиента
  unpatch, revert   восстановить файлы из проверенных копий
  unlock            применить изменения клиента и включить DNS
  dns status        прочитать состояние маршрута
  dns on, dns off   изменить маршрут (нужен администратор)
  elevate           запросить повышение прав для нового окна
  --version         вывести версию
  --help            показать справку

AG_UNLOCK_DIR задаёт установку (несколько путей через ';').
AG_UNLOCK_ONLY=1 ограничивает поиск указанными копиями.";

pub fn run(
    args: &[String],
    interactive: bool,
    fs: &impl FsRead,
    out: &mut impl Write,
    err: &mut impl Write,
    execute: impl FnOnce(Command) -> u8,
) -> io::Result<u8> {
    let command = match parse(args, interactive) {
        Ok(c) => c,
        Err(e) => {
            writeln!(err, "{e}")?;
            return Ok(2);
        }
    };
    match command {
        Command::Help => {
            writeln!(out, "Antigravity Unlocker {}\n\n{HELP}", crate::VERSION)?;
            Ok(0)
        }
        Command::Version => {
            writeln!(out, "Antigravity Unlocker {}", crate::VERSION)?;
            Ok(0)
        }
        Command::Preview => effects::read_only(|| preview::run(fs, out, err)),
        command => Ok(execute(command)),
    }
}
