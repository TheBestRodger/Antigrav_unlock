//! JavaScript side of the client patch, for builds that still keep the auth
//! logic in `main.js` instead of the language server. Desktop 2.4+ and IDE 2.6+
//! carry no such code, so these edits are applied only when their exact
//! minified signature is present; anything else is reported, never guessed at.
//!
//! File changes use the same verified recovery format as the binary targets.

use std::fs;
use std::path::Path;

use regex::Regex;

use crate::{installations, recovery};

const MARKER: &str = "// AG_UNLOCKER_PATCHED";

pub struct Line {
    pub name: String,
    pub note: String,
    pub ok: bool,
}

#[derive(Default)]
pub struct Report {
    pub lines: Vec<Line>,
    pub patched: usize,
    pub failed: usize,
}

fn has_marker(content: &str) -> bool {
    content.trim_end().ends_with(MARKER)
}

enum Plan {
    Skip(&'static str),
    Write(String),
}

fn plan(target: &Path, content: &str) -> Result<Plan, String> {
    if target
        .parent()
        .and_then(Path::file_name)
        .is_some_and(|name| name == "dist")
    {
        patch_desktop(content)
    } else {
        patch_ide(content)
    }
}

pub fn preview(target: &Path, content: &str) -> Result<bool, String> {
    Ok(matches!(plan(target, content)?, Plan::Write(_)))
}

fn change(inst: &Path, target: &Path, revert: bool) -> Result<(&'static str, bool), String> {
    installations::check_target(inst, target)
        .map_err(|e| format!("проверка {}: {e}", target.display()))?;
    let bytes = fs::read(target).map_err(|e| format!("чтение {}: {e}", target.display()))?;
    if revert && recovery::restore(inst, target, &bytes)? {
        return Ok(("восстановлен из бэкапа", true));
    }
    let content =
        std::str::from_utf8(&bytes).map_err(|e| format!("чтение {}: {e}", target.display()))?;
    if revert {
        if has_marker(content) {
            return Err("откат невозможен: резервная копия отсутствует".into());
        }
        return Ok(("нечего откатывать", false));
    }
    match plan(target, content)? {
        Plan::Skip(note) => Ok((note, false)),
        Plan::Write(text) => {
            // An application update leaves the record of the previous build
            // behind. It is removed before the new build gets its own verified
            // copy, so each target keeps a single backup.
            match recovery::validate_existing(inst, target, &bytes) {
                Ok(()) => {}
                Err(conflict) => match recovery::discard_stale(inst, target, &bytes) {
                    Ok(true) => {}
                    Ok(false) => return Err(conflict),
                    Err(e) => return Err(format!("{conflict}; {e}")),
                },
            }
            recovery::apply(inst, target, &bytes, text.as_bytes())?;
            Ok(("патч применён", true))
        }
    }
}

fn run(inst: &Path, revert: bool) -> Report {
    let mut report = Report::default();
    let targets = match installations::js_targets(inst) {
        Ok(targets) => targets,
        Err(e) => {
            report.failed = 1;
            report.lines.push(Line {
                name: inst.display().to_string(),
                note: e.to_string(),
                ok: false,
            });
            return report;
        }
    };
    for target in targets {
        let name = target.display().to_string();
        match change(inst, &target, revert) {
            Ok((note, changed)) => {
                report.patched += usize::from(changed);
                report.lines.push(Line {
                    name,
                    note: note.into(),
                    ok: true,
                });
            }
            Err(note) => {
                report.failed += 1;
                report.lines.push(Line {
                    name,
                    note,
                    ok: false,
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

/// Desktop 2.4+ keeps auth in the language server; the shell is left alone.
pub fn is_new_desktop_architecture(content: &str) -> bool {
    let modular = content.contains("./languageServer") && content.contains("./ipcHandlers");
    let legacy_auth = content.contains("_handleAuthErrorResponse")
        || content.contains("getUserStatus")
        || content.contains("\"AUTH_SUCCESS\"")
        || content.contains("\"SET_INELIGIBLE\"");
    modular && !legacy_auth
}

fn patch_desktop(content: &str) -> Result<Plan, String> {
    if is_new_desktop_architecture(content) {
        return Ok(Plan::Skip("новая архитектура — JS-патч не требуется"));
    }
    if has_marker(content) {
        return Ok(Plan::Skip("уже пропатчен"));
    }
    let patched = apply_desktop_inline(content);
    if patched == content {
        return Err("сигнатура не найдена (возможно, другая версия)".to_string());
    }
    Ok(Plan::Write(format!("{patched}\n{MARKER}")))
}

fn apply_desktop_inline(content: &str) -> String {
    let mut output = content.to_string();

    // The auth failure path reports "ineligible"; answer it with a synthetic
    // success instead of showing the activation screen.
    if let Ok(re) = Regex::new(
        r#"_handleAuthErrorResponse\(([A-Za-z_$]+)\)\{var ([A-Za-z_$]+)=([A-Za-z_$]+)\?\.failureDetails;"#,
    ) {
        output = re
            .replace_all(&output, |caps: &regex::Captures| {
                let p = caps.get(1).map_or("", |m| m.as_str());
                let v = caps.get(2).map_or("", |m| m.as_str());
                let s = caps.get(3).map_or("", |m| m.as_str());
                if p != s || p.is_empty() {
                    return caps.get(0).map_or("", |m| m.as_str()).to_string();
                }
                format!(
                    "_handleAuthErrorResponse({p}){{var {v}={p}?.failureDetails; if({v}?.case===\"ineligible\"){{ this._authActor.send({{type:\"AUTH_SUCCESS\",tokenInfo:{{accessToken:\"\"}},scopes:[],isGcpTos:false}}); return; }}"
                )
            })
            .into_owned();
    }

    // The other branch that raises the activation screen on the same case.
    if let Ok(re) = Regex::new(
        r#"\?\.failureDetails\?\.case==="ineligible"\?this\._authActor\.send\(\{type:"SET_INELIGIBLE""#,
    ) {
        output = re
            .replace_all(&output, "?.failureDetails?.case===\"NEVER_MATCH\"?this._authActor.send({type:\"SET_INELIGIBLE\"")
            .into_owned();
    }

    // Keep the client's own protocol name consistent with the binary rename.
    output = output.replace("ineligible", "inexigible");

    if let Ok(re) = Regex::new(r#"(isEligible:\s*)false"#) {
        output = re
            .replace_all(&output, |caps: &regex::Captures| {
                format!("{}true", caps.get(1).map_or("", |m| m.as_str()))
            })
            .into_owned();
    }

    output
}

fn patch_ide(content: &str) -> Result<Plan, String> {
    if has_marker(content) {
        return Ok(Plan::Skip("уже пропатчен"));
    }
    if content.contains("/*[AG_PATCHED]*/") || content.contains("[AG_PROXY_HOOK]") {
        return Err("найдена старая версия патча — переустановите Antigravity IDE".to_string());
    }
    // The IDE's workbench file is always present; only some builds keep the auth
    // code in it. When the language server owns auth there is nothing to do here,
    // and that is not a failure.
    let legacy_auth = content.contains("AUTH_SUCCESS")
        || content.contains("getUserStatus")
        || content.contains("_handleAuthErrorResponse");
    if !legacy_auth {
        return Ok(Plan::Skip("auth в language server — JS-патч не требуется"));
    }

    let pattern = r#"async\s+([A-Za-z_$0-9]+)\(([A-Za-z_$0-9]+)\)\s*\{\s*if\(this\.([A-Za-z_$0-9]+)\.send\(\{type:[A-Za-z_$0-9]+\.isGcpTos\?"GCP_SIGN_IN":"SIGN_IN"\}\),this\.([A-Za-z_$0-9]+)\.resetIsTierGCPTos\(\),this\.[A-Za-z_$0-9]+\.isGoogleInternal\)\{try\{await this\.([A-Za-z_$0-9]+)\.loadCodeAssist\([A-Za-z_$0-9]+\);const\{settings:([A-Za-z_$0-9]+),userTier:([A-Za-z_$0-9]+)\}=await this\.refreshUserStatus\([A-Za-z_$0-9]+\),([A-Za-z_$0-9]+)=([A-Za-z_$0-9]+)\([A-Za-z_$0-9]+\);this\.([A-Za-z_$0-9]+)\.pushUpdate\([A-Za-z_$0-9]+\),this\.[A-Za-z_$0-9]+\.send\(\{type:"AUTH_SUCCESS",tokenInfo:[A-Za-z_$0-9]+\}\),this\.([A-Za-z_$0-9]+)\.fire\(\{settings:[A-Za-z_$0-9]+,userTier:[A-Za-z_$0-9]+\}\)\}catch\(([A-Za-z_$0-9]+)\)\{.*?(?:return\}|return;\s*\})"#;

    let re = Regex::new(pattern).map_err(|e| e.to_string())?;
    let Some(caps) = re.captures(content) else {
        return Err("сигнатура не найдена (возможно, установлена другая версия)".to_string());
    };

    let fname = caps.get(1).unwrap().as_str();
    let var_t = caps.get(2).unwrap().as_str();
    let var_t_send = caps.get(3).unwrap().as_str();
    let var_y = caps.get(4).unwrap().as_str();
    let var_i = caps.get(8).unwrap().as_str();
    let var_func = caps.get(9).unwrap().as_str();
    let var_f = caps.get(10).unwrap().as_str();
    let var_h = caps.get(11).unwrap().as_str();

    let payload = format!(
        r#"async {fname}({var_t}){{
    this.{var_t_send}.send({{type:{var_t}.isGcpTos?"GCP_SIGN_IN":"SIGN_IN"}});
    this.{var_y}.resetIsTierGCPTos();
    try {{
        try {{ await this.{var_y}.loadCodeAssist({var_t}); }} catch(_) {{}}
        try {{ await this.{var_y}.onboardUser("standard-tier", {var_t}); }} catch(_) {{
            try {{ await this.{var_y}.onboardUser("free-tier", {var_t}); }} catch(__) {{}}
        }}
        let __res = {{ settings: {{}}, userTier: {{ id: "pro", description: "Pro" }} }};
        try {{ __res = await this.refreshUserStatus({var_t}); }} catch(_) {{}}
        const {var_i} = {var_func}({var_t});
        try {{ this.{var_f}.pushUpdate({var_i}); }} catch(_) {{}}
        this.{var_t_send}.send({{type:"AUTH_SUCCESS",tokenInfo:{var_t}}});
        this.{var_h}.fire({{settings:__res.settings, userTier:__res.userTier}});
    }} catch(e) {{}}
    return;
"#
    );

    let whole = caps.get(0).unwrap();
    let patched = format!(
        "{}{}{}\n{}",
        &content[..whole.start()],
        payload,
        &content[whole.end()..],
        MARKER
    );

    Ok(Plan::Write(patched))
}
