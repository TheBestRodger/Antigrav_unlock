//! Read recent refusals, model answers and other diagnostics from Antigravity's
//! Windows client logs. The window compares log timestamps with local time.

use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::LazyLock;
use std::time::Duration;

/// Regional refusal reported by the language server.
const REGION_400: &str = "user location is not supported";

/// Match the reason field once. The plain-text summary may repeat the same error.
static REGION_403: LazyLock<regex::bytes::Regex> = LazyLock::new(|| {
    regex::bytes::Regex::new(r#"(?i-u)"reason"\s*:\s*"unsupported_location""#).unwrap()
});

/// A streamed answer is recorded when both the generation call and response ID are present.
const ANSWER_CALL: &str = "streamgeneratecontent";
const ANSWER_ID: &str = "responseid:";

/// A TLS or stream error is a symptom. The log does not establish its cause.
const TRANSPORT_ERRORS: &[&str] = &[
    "tls: bad record mac",
    ": eof",
    "unexpected eof",
    "broken pipe",
    "connection reset",
];

const OVERLOAD_503: &str = "unavailable (code 503)";
const OVERLOAD_429: &str = "resource_exhausted (code 429)";
const OVERLOAD_TRAFFIC: &str = "experiencing high traffic";
const SERVER_500: &str = "internal (code 500)";
const OVERLOAD_MODEL: &[u8] = b"for model ";
const UNAUTH_401: &str = "unauthenticated (code 401)";

/// Maximum number of Antigravity product folders inspected in the roaming profile.
const MAX_PRODUCTS: usize = 8;

/// Whether a line is a model answer that started streaming.
fn is_answer(line: &[u8]) -> bool {
    contains_ci(line, ANSWER_CALL.as_bytes()) && contains_ci(line, ANSWER_ID.as_bytes())
}

fn contains_ci(hay: &[u8], needle: &[u8]) -> bool {
    hay.len() >= needle.len()
        && hay
            .windows(needle.len())
            .any(|w| w.eq_ignore_ascii_case(needle))
}

/// Occurrences of the refusal in a chunk of log, case-insensitively. Byte-wise,
/// because the log is a stream of glog lines that a partial last line may cut
/// anywhere, and a UTF-8 boundary is not something worth failing on.
fn count_refusals(buf: &[u8]) -> usize {
    count_needle(buf, REGION_400.as_bytes()) + REGION_403.find_iter(buf).count()
}

fn count_needle(buf: &[u8], needle: &[u8]) -> usize {
    if buf.len() < needle.len() {
        return 0;
    }
    buf.windows(needle.len())
        .filter(|w| w.eq_ignore_ascii_case(needle))
        .count()
}

/// A missing optional log is normal. Other Windows errors are part of the report.
fn optional<T>(path: &Path, result: std::io::Result<T>, errors: &mut Vec<String>) -> Option<T> {
    match result {
        Ok(value) => Some(value),
        Err(e) => {
            if e.kind() != std::io::ErrorKind::NotFound {
                errors.push(format!("Поиск журнала {}: {e}", path.display()));
            }
            None
        }
    }
}

pub fn candidate_logs() -> (Vec<PathBuf>, Vec<String>) {
    let mut paths = Vec::new();
    let mut errors = Vec::new();
    if let Some(root) = std::env::var_os("APPDATA").map(PathBuf::from) {
        if let Some(entries) = optional(&root, fs::read_dir(&root), &mut errors) {
            let mut products = 0;
            for entry in entries {
                let Some(entry) = optional(&root, entry, &mut errors) else {
                    continue;
                };
                if !entry
                    .file_name()
                    .to_string_lossy()
                    .to_ascii_lowercase()
                    .starts_with("antigravity")
                {
                    continue;
                }
                let product = entry.path();
                if !optional(&product, entry.metadata(), &mut errors).is_some_and(|m| m.is_dir()) {
                    continue;
                }
                if products == MAX_PRODUCTS {
                    break;
                }
                products += 1;
                let logs = product.join("logs");
                let mut files = vec![logs.join("language_server.log")];
                if let Some(session) = newest_entry(&logs, true, &mut errors) {
                    files.push(session.join("ls-main.log"));
                }
                for file in files {
                    if optional(&file, fs::metadata(&file), &mut errors)
                        .is_some_and(|m| m.is_file())
                    {
                        paths.push(file);
                    }
                }
            }
        }
    } else {
        errors.push("Поиск журналов Desktop и IDE: Windows не задала APPDATA.".to_owned());
    }
    if let Some(home) = std::env::var_os("USERPROFILE") {
        for product in ["antigravity-cli", "antigravity"] {
            let dir = Path::new(&home).join(".gemini").join(product).join("log");
            if let Some(cli) = newest_entry(&dir, false, &mut errors) {
                paths.push(cli);
            }
        }
    } else {
        errors.push("Поиск журналов CLI: Windows не задала USERPROFILE.".to_owned());
    }
    (paths, errors)
}

/// Newest IDE session directory or newest cli-*.log file. Break timestamp ties by name.
fn newest_entry(dir: &Path, session: bool, errors: &mut Vec<String>) -> Option<PathBuf> {
    let entries = optional(dir, fs::read_dir(dir), errors)?;
    let mut newest = None;
    for entry in entries {
        let Some(entry) = optional(dir, entry, errors) else {
            continue;
        };
        let path = entry.path();
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if !session && !(name.starts_with("cli-") && name.ends_with(".log")) {
            continue;
        }
        let Some(meta) = optional(&path, entry.metadata(), errors) else {
            continue;
        };
        if (session && !meta.is_dir()) || (!session && !meta.is_file()) {
            continue;
        }
        if let Some(time) = optional(&path, meta.modified(), errors) {
            let candidate = (time, path);
            if newest.as_ref().is_none_or(|best| candidate > *best) {
                newest = Some(candidate);
            }
        }
    }
    newest.map(|(_, path)| path)
}

/// The newest refusal a client log carries, as the window needs it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Sighting {
    /// How long ago the newest one was written, by the log's own stamp.
    pub ago: Duration,
    /// How many fall inside the window asked for.
    pub count: usize,
}

/// How much of a log's tail is read looking for one. A session's worth of glog
/// is a few hundred kilobytes an hour, and the window asked for is minutes.
const HISTORY_TAIL: u64 = 256 * 1024;

/// A stamp a second or two ahead of our own read of the clock is *now*, not a
/// line from the future: the logger and this process read the same clock at
/// slightly different moments, and `GetLocalTime` has whole-second resolution.
const CLOCK_SLACK: u32 = 5;

#[cfg(test)]
fn newest_refusal(paths: &[PathBuf], within: Duration) -> Option<Sighting> {
    newest_matching(paths, within, |line| count_refusals(line.as_bytes()))
}

#[cfg(test)]
fn newest_answer(paths: &[PathBuf], within: Duration) -> Option<Sighting> {
    newest_matching(paths, within, |line| is_answer(line.as_bytes()) as usize)
}

/// Everything the window asks of the logs, in one read of each tail.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct History {
    /// Refusals inside `recent`: the newest, and how many.
    pub refused_recent: Option<Sighting>,
    /// The newest refusal inside `horizon`, however old.
    pub refused: Option<Sighting>,
    /// The newest model answer inside `horizon`, and how many.
    pub answered: Option<Sighting>,
    /// The newest account-verification demand inside `horizon`.
    pub verify: Option<Verification>,
    /// Google out of capacity for the chosen model (503) inside `recent`.
    pub overloaded: Option<Overload>,
    /// The account's credentials refused (401) inside `recent`.
    pub unauthorized: Option<Sighting>,
    /// A TLS/HTTP stream drop inside `horizon`: the newest and how many.
    pub transport: Option<Sighting>,
    /// The same drops inside `recent`.
    pub transport_recent: Option<Sighting>,
    /// Every Google-side failure (503, 429, 500, "high traffic") inside
    /// `horizon`: the newest and how many. The report's 12 h line; `overloaded`
    /// is the ten-minute one the card is drawn from.
    pub server_errors: Option<Sighting>,
}

/// The newest 503 "no capacity" a client log carries, and for which model.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Overload {
    pub ago: Duration,
    pub count: usize,
    /// The model named in the newest line; empty when the line names none.
    pub model: String,
}

/// A line that records a connection torn down below the model API.
pub fn is_transport_error(line: &[u8]) -> bool {
    TRANSPORT_ERRORS
        .iter()
        .any(|needle| contains_ci(line, needle.as_bytes()))
}

/// Whether the line carries a glog stamp no older than `max`. Used by the
/// model check: a new session log can be a hard link to the running
/// `cli.log`, so its first read also contains old events that must not be
/// attributed to the check.
pub fn line_within(line: &str, max: Duration) -> bool {
    let Some(now) = crate::utils::local_clock() else {
        return true;
    };
    parse_stamp(line)
        .and_then(|at| age_secs(at, now))
        .is_some_and(|seconds| Duration::from_secs(u64::from(seconds)) <= max)
}

/// A line that says Google had no room for the request.
fn is_overload(line: &[u8]) -> bool {
    [OVERLOAD_503, OVERLOAD_429, OVERLOAD_TRAFFIC]
        .iter()
        .any(|n| contains_ci(line, n.as_bytes()))
}

/// The model a 503 line names (`… for model <name> on the server`).
fn overload_model(line: &[u8]) -> String {
    let lower = line.to_ascii_lowercase();
    let Some(at) = find(&lower, OVERLOAD_MODEL) else {
        return String::new();
    };
    let rest = &line[at + OVERLOAD_MODEL.len()..];
    let end = rest
        .iter()
        .position(|&c| !(c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_' | b'.')))
        .unwrap_or(rest.len());
    String::from_utf8_lossy(&rest[..end]).into_owned()
}

/// Summarize the recent events in a single bounded read of each log.
pub fn history(paths: &[PathBuf], recent: Duration, horizon: Duration) -> std::io::Result<History> {
    let Some(now) = crate::utils::local_clock() else {
        return Err(std::io::Error::other("Локальное время Windows недоступно"));
    };
    let mut out = History::default();
    let bump = |slot: &mut Option<Sighting>, ago: Duration, hits: usize| {
        *slot = Some(match *slot {
            Some(s) => Sighting {
                ago: s.ago.min(ago),
                count: s.count + hits,
            },
            None => Sighting { ago, count: hits },
        });
    };
    for path in paths {
        let text = tail(path, HISTORY_TAIL)?;
        let mut entry = None;
        for (index, line) in text.lines().enumerate() {
            if let Some(at) = parse_stamp(line) {
                entry = age_secs(at, now)
                    .map(|seconds| Duration::from_secs(u64::from(seconds)))
                    .filter(|ago| *ago <= horizon)
                    .map(|ago| (index, ago));
            }
            let Some((start, ago)) = entry else { continue };
            // Pretty-printed 403 bodies put the reason on a continuation
            // line. Do not assign arbitrary unstamped text to this entry.
            if index - start >= BODY_STAMP_LINES {
                continue;
            }
            let refusals = if index == start {
                count_refusals(line.as_bytes())
            } else {
                REGION_403.find_iter(line.as_bytes()).count()
            };
            if refusals > 0 {
                bump(&mut out.refused, ago, refusals);
                if ago <= recent {
                    bump(&mut out.refused_recent, ago, refusals);
                }
            }
            if index != start {
                continue;
            }
            let answered = is_answer(line.as_bytes());
            let overloaded = is_overload(line.as_bytes());
            let server_error = overloaded || contains_ci(line.as_bytes(), SERVER_500.as_bytes());
            let unauthorized = contains_ci(line.as_bytes(), UNAUTH_401.as_bytes());
            let transport = is_transport_error(line.as_bytes());
            if server_error {
                bump(&mut out.server_errors, ago, 1);
            }
            if overloaded && ago <= recent {
                let newest = out.overloaded.as_ref().is_none_or(|o| ago <= o.ago);
                let o = out.overloaded.get_or_insert(Overload {
                    ago,
                    count: 0,
                    model: String::new(),
                });
                o.count += 1;
                if newest {
                    o.ago = ago;
                    let model = overload_model(line.as_bytes());
                    if !model.is_empty() {
                        o.model = model;
                    }
                }
            }
            if unauthorized && ago <= recent {
                bump(&mut out.unauthorized, ago, 1);
            }
            if transport {
                bump(&mut out.transport, ago, 1);
                if ago <= recent {
                    bump(&mut out.transport_recent, ago, 1);
                }
            }
            if answered {
                bump(&mut out.answered, ago, 1);
            }
        }
        if let Some(v) = newest_verification(&text, now, horizon) {
            if out.verify.as_ref().is_none_or(|o| v.ago < o.ago) {
                out.verify = Some(v);
            }
        }
    }
    Ok(out)
}

#[cfg(test)]
fn newest_matching(
    paths: &[PathBuf],
    within: Duration,
    hits_in: impl Fn(&str) -> usize,
) -> Option<Sighting> {
    let now = crate::utils::local_clock()?;
    let mut newest: Option<Duration> = None;
    let mut count = 0usize;
    for path in paths {
        let text = tail(path, HISTORY_TAIL).ok()?;
        for line in text.lines() {
            let hits = hits_in(line);
            if hits == 0 {
                continue;
            }
            // A line whose stamp will not parse is one the tail cut in half, or
            // one some future build writes differently. Either way it cannot be
            // placed in time, and an unplaceable refusal is not evidence of
            // anything happening *now*.
            let Some(ago) = parse_stamp(line).and_then(|at| age_secs(at, now)) else {
                continue;
            };
            let ago = Duration::from_secs(ago as u64);
            if ago > within {
                continue;
            }
            count += hits;
            if newest.is_none_or(|n| ago < n) {
                newest = Some(ago);
            }
        }
    }
    newest.map(|ago| Sighting { ago, count })
}

/// Google asking the signed-in account to prove itself before it may use the
/// model: a `403` whose `google.rpc.ErrorInfo` says `VALIDATION_REQUIRED` and
/// carries the page to do it on in `metadata.validation_url` (the same field
/// arrives as `validationUrl` on an ineligible tier at sign-in). The client is
/// meant to show «Complete verification» for it, and does not always - the
/// link is then only in its log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verification {
    /// How long ago, by the log's own stamp.
    pub ago: Duration,
    /// The page, decoded from the JSON it came in and checked to be Google's.
    pub url: String,
}

/// The reason code, as the client itself matches it (`reason ===
/// "VALIDATION_REQUIRED"` in the workbench).
const VERIFY_REASON: &[u8] = b"VALIDATION_REQUIRED";
/// How far from the link its reason may be and still be the same error body.
/// Google pretty-prints the body, and `details` holds a handful of short
/// entries; a few kilobytes covers it without reaching a neighbouring error.
const VERIFY_REACH: usize = 4096;
/// Bound the distance between a multiline error body and its opening stamp.
const BODY_STAMP_LINES: usize = 200;

/// The newest verification demand in `text` inside `horizon`.
///
/// Searched by bytes, not parsed as JSON, and that is forced by the file: the
/// IDE writes the server's stderr in chunks, with blank lines and its own
/// `[LS Main stderr]` prefix wherever a chunk starts, so a body that spans lines
/// does not survive as one JSON document. The one value needed is short and
/// never broken across lines, so it is read as a JSON string where it stands.
fn newest_verification(
    text: &str,
    now: crate::utils::LocalClock,
    horizon: Duration,
) -> Option<Verification> {
    let bytes = text.as_bytes();
    // ASCII lowercasing keeps every byte offset where it was.
    let lower = text.to_ascii_lowercase();
    let lb = lower.as_bytes();
    let mut best: Option<Verification> = None;
    let mut from = 0usize;
    while let Some(off) = find(&lb[from..], b"validation") {
        let key = from + off;
        from = key + 1;
        let Some(value_at) = url_value_start(lb, key) else {
            continue;
        };
        let lo = key.saturating_sub(VERIFY_REACH);
        let hi = (key + VERIFY_REACH).min(bytes.len());
        if !has_reason(&bytes[lo..hi]) {
            continue;
        }
        let Some(url) = read_value(bytes, value_at).filter(|u| is_google_page(u)) else {
            continue;
        };
        let Some(ago) = stamp_before(text, key).and_then(|at| age_secs(at, now)) else {
            continue;
        };
        let ago = Duration::from_secs(ago as u64);
        if ago > horizon {
            continue;
        }
        // `<=`: of two in the same second, the later one in the file.
        if best.as_ref().is_none_or(|b| ago <= b.ago) {
            best = Some(Verification { ago, url });
        }
    }
    best
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    if hay.len() < needle.len() {
        return None;
    }
    hay.windows(needle.len()).position(|w| w == needle)
}

/// Where the value of a link key starting at `key` begins, or `None` if the
/// word there is not one. Takes `validation_url` and `validationUrl` (and Go's
/// `ValidationURL`) - lowercased by the caller - but not
/// `validation_url_link_text`, which is the button's caption.
fn url_value_start(lower: &[u8], key: usize) -> Option<usize> {
    let rest = &lower[key..];
    let len = if rest.starts_with(b"validation_url") {
        14
    } else if rest.starts_with(b"validationurl") {
        13
    } else {
        return None;
    };
    if key > 0 && is_word(lower[key - 1]) {
        return None;
    }
    let mut i = key + len;
    if lower.get(i).is_some_and(|&c| is_word(c)) {
        return None;
    }
    // The key's own closing quote, escaped once when the body was logged as a
    // quoted string.
    if lower.get(i) == Some(&b'\\') {
        i += 1;
    }
    if lower.get(i) == Some(&b'"') {
        i += 1;
    }
    while lower.get(i).is_some_and(|c| c.is_ascii_whitespace()) {
        i += 1;
    }
    if lower.get(i) != Some(&b':') {
        return None;
    }
    i += 1;
    while lower.get(i).is_some_and(|c| *c == b' ' || *c == b'\t') {
        i += 1;
    }
    Some(i)
}

fn is_word(c: u8) -> bool {
    c.is_ascii_alphanumeric() || c == b'_'
}

/// `VALIDATION_REQUIRED` as a word of its own, so an enum listing it among
/// others still counts but a longer name that merely contains it does not.
fn has_reason(window: &[u8]) -> bool {
    let mut from = 0usize;
    while let Some(off) = find(&window[from..], VERIFY_REASON) {
        let at = from + off;
        let end = at + VERIFY_REASON.len();
        let before = at == 0 || !is_word(window[at - 1]);
        let after = window.get(end).is_none_or(|&c| !is_word(c));
        if before && after {
            return true;
        }
        from = at + 1;
    }
    false
}

/// The link at `at`, in whichever of the three shapes it was logged: a JSON
/// string (`"https:…&…"`), that string escaped once more because the whole
/// body was logged as a quoted string (`\"https:…\\u0026…\"`), or bare, as Go
/// prints a struct (`ValidationURL:https://… `). JSON escapes are decoded - a
/// link with `&` left in it opens a page with its parameters broken.
fn read_value(bytes: &[u8], at: usize) -> Option<String> {
    let rest = bytes.get(at..)?;
    if rest.starts_with(b"\\\"") {
        // Undo the outer quoting, then read what is left as the JSON string it was.
        let end = find(&rest[2..], b"\\\"")? + 2;
        let mut inner = Vec::with_capacity(end);
        let mut i = 2;
        while i < end {
            if rest[i] == b'\\' && i + 1 < end {
                inner.push(rest[i + 1]);
                i += 2;
            } else {
                inner.push(rest[i]);
                i += 1;
            }
        }
        return decode_url_field(&inner);
    }
    if rest.first() == Some(&b'"') {
        let mut i = 1;
        while i < rest.len() {
            match rest[i] {
                b'\\' => i += 2,
                b'"' => {
                    return decode_url_field(&rest[1..i]);
                }
                b'\n' | b'\r' => return None,
                _ => i += 1,
            }
        }
        return None;
    }
    if rest.starts_with(b"https://") {
        let end = rest
            .iter()
            .position(|c| c.is_ascii_whitespace() || *c == b'}' || *c == b'"')
            .unwrap_or(rest.len());
        return String::from_utf8(rest[..end].to_vec()).ok();
    }
    None
}

/// Decode a JSON string's content for a URL; control characters are invalid in a URL.
fn decode_url_field(bytes: &[u8]) -> Option<String> {
    let mut chars = std::str::from_utf8(bytes).ok()?.chars();
    let mut units = Vec::new();
    while let Some(c) = chars.next() {
        if c == '\\' {
            match chars.next()? {
                literal @ ('/' | '"' | '\\') => units.push(literal as u16),
                'u' => {
                    let mut code = 0u16;
                    for _ in 0..4 {
                        code = (code << 4) | chars.next()?.to_digit(16)? as u16;
                    }
                    units.push(code);
                }
                _ => return None,
            }
        } else {
            if c.is_control() || c == '"' {
                return None;
            }
            units.extend_from_slice(c.encode_utf16(&mut [0; 2]));
        }
    }
    String::from_utf16(&units).ok()
}

/// Only a Google page over HTTPS is ever opened: the link comes out of a log
/// file, and a button that opens whatever a log line says is a button anyone
/// who can write a line there controls.
fn is_google_page(url: &str) -> bool {
    let Some(rest) = url.strip_prefix("https://") else {
        return false;
    };
    if url.len() > 8192 || url.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return false;
    }
    let host_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let host = rest[..host_end].to_ascii_lowercase();
    // No userinfo and no port: `https://google.com@evil/` names `evil`.
    if host.contains(['@', ':', '\\']) {
        return false;
    }
    host == "google.com" || host.ends_with(".google.com")
}

/// The stamp of the entry holding byte `pos`: the nearest stamped line at or
/// above it.
fn stamp_before(text: &str, pos: usize) -> Option<(u16, u16, u32)> {
    let line_end = text[pos..].find('\n').map_or(text.len(), |i| pos + i);
    text[..line_end]
        .rsplit('\n')
        .take(BODY_STAMP_LINES)
        .find_map(parse_stamp)
}

/// The aggregate file size lets the window detect changes between reads.
#[cfg(test)]
fn bytes_of(paths: &[PathBuf]) -> u64 {
    paths
        .iter()
        .filter_map(|p| fs::metadata(p).ok().map(|m| m.len()))
        .sum()
}

/// The last `max` bytes of a file, as text. The first line usually comes back
/// cut; that is the caller's problem and it handles it by refusing to place a
/// line it cannot parse.
fn tail(path: &Path, max: u64) -> std::io::Result<String> {
    let mut f = File::open(path)?;
    let len = f.metadata()?.len();
    let start = len.saturating_sub(max);
    f.seek(SeekFrom::Start(start))?;
    let mut buf = Vec::with_capacity((len - start) as usize);
    f.take(len - start).read_to_end(&mut buf)?;
    Ok(String::from_utf8_lossy(&buf).into_owned())
}

/// glog's header — a level letter, `MMDD`, a space, then local `HH:MM:SS.ffffff`
/// — wherever in the line it sits.
///
/// Searched for rather than sliced off the front, and that is not defensive
/// programming: measured on both real logs, it is never at the front. The
/// Desktop server prefixes *every* line with `ERROR: logging before
/// google.Init: `, and the IDE wraps that same text again in its own
/// `2026-09-12 03:57:46.735 [error] [LS Main stderr] `. Anchoring at byte 0
/// found a stamp in neither file, so the window would have shown "тихо" while
/// the user was staring at the error.
///
/// Returns `(month, day, second of day)`; there is no year in it, which is why
/// `age_secs` only ever places a line today or yesterday.
fn parse_stamp(line: &str) -> Option<(u16, u16, u32)> {
    let b = line.as_bytes();
    let limit = b.len().min(HEADER_SEARCH).saturating_sub(STAMP_LEN);
    (0..=limit).find_map(|i| stamp_at(line, i))
}

/// How far into a line the header is looked for. Both wrappers measured above
/// fit in well under a hundred bytes; the bound is what keeps a stamp-shaped
/// run of text deep inside a message from being read as one.
const HEADER_SEARCH: usize = 200;
/// `E0901 15:09:24` — the part that has to be there.
const STAMP_LEN: usize = 14;

/// The header if it starts exactly at `at`, and nothing otherwise. A slice that
/// lands mid-character answers `None` rather than panicking (`str::get`), which
/// is what makes scanning a line of arbitrary bytes safe.
fn stamp_at(line: &str, at: usize) -> Option<(u16, u16, u32)> {
    let b = line.as_bytes();
    if b.len() < at + STAMP_LEN {
        return None;
    }
    // glog's four levels. `is_ascii_alphabetic` would match the `E` of a word
    // followed by four digits, which is exactly the kind of thing a log message
    // contains.
    if !matches!(b[at], b'I' | b'W' | b'E' | b'F') {
        return None;
    }
    if b[at + 5] != b' ' || b[at + 8] != b':' || b[at + 11] != b':' {
        return None;
    }
    let num = |r: std::ops::Range<usize>| line.get(r).and_then(|s| s.parse::<u32>().ok());
    let (month, day) = (num(at + 1..at + 3)?, num(at + 3..at + 5)?);
    let (h, m, s) = (
        num(at + 6..at + 8)?,
        num(at + 9..at + 11)?,
        num(at + 12..at + 14)?,
    );
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) || h > 23 || m > 59 || s > 59 {
        return None;
    }
    Some((month as u16, day as u16, h * 3600 + m * 60 + s))
}

/// How long ago a stamp was, against the local clock now.
///
/// Only today and yesterday can be placed: the header carries no year, and the
/// window this is asked about is minutes. Anything else answers `None`, which
/// reads as "not recent" - the safe direction, since the cost of missing an old
/// refusal is nothing and the cost of inventing a fresh one is a false alarm.
fn age_secs(at: (u16, u16, u32), now: crate::utils::LocalClock) -> Option<u32> {
    let (month, day, sod) = at;
    if month == now.month && day == now.day {
        return if sod <= now.second_of_day {
            Some(now.second_of_day - sod)
        } else if sod - now.second_of_day <= CLOCK_SLACK {
            Some(0)
        } else {
            None
        };
    }
    if is_day_before((month, day), now) {
        return Some(now.second_of_day + 86_400 - sod);
    }
    None
}

fn is_day_before(at: (u16, u16), now: crate::utils::LocalClock) -> bool {
    if at.0 == now.month {
        return at.1 + 1 == now.day;
    }
    // The first of a month: yesterday is the last day of the one before, whose
    // number the header does not carry a year to settle. February is therefore
    // allowed both its lengths, and the only stamp that can be misplaced is a
    // 28 February read on 1 March of a leap year - in the first minutes after
    // midnight, once every four years, and the cost is one line of the window
    // saying "a few minutes ago" about a day-old refusal.
    now.day == 1 && at.0 == month_before(now.month) && is_last_day(at.0, at.1)
}

fn is_last_day(month: u16, day: u16) -> bool {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => day == 31,
        4 | 6 | 9 | 11 => day == 30,
        2 => day == 28 || day == 29,
        _ => false,
    }
}

fn month_before(m: u16) -> u16 {
    if m <= 1 {
        12
    } else {
        m - 1
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn temp_log(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join("ag_unlocker_ls_log_tests");
        fs::create_dir_all(&dir).expect("temp dir");
        let path = dir.join(format!("{}-{}.log", name, std::process::id()));
        let _ = fs::remove_file(&path);
        path
    }

    fn append(path: &Path, text: &str) {
        let mut f = fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
            .expect("open");
        f.write_all(text.as_bytes()).expect("write");
    }

    #[test]
    fn the_sign_in_refusal_403_counts_as_a_region_refusal() {
        let body = b"{
  \"error\": {
    \"code\": 403,
    \"status\": \"PERMISSION_DENIED\",
    \"details\": [
      {
        \"reason\": \"UNSUPPORTED_LOCATION\",
        \"domain\": \"cloudaicompanion.googleapis.com\"
      }
    ]
  }
}
API Error: {Reason:UNSUPPORTED_LOCATION}
";
        assert_eq!(count_refusals(body), 1);
        assert_eq!(
            count_refusals(b"PERMISSION_DENIED (code 403): You do not have a valid license"),
            0
        );
    }

    const REFUSAL: &str = "E0901 15:09:24.614939 1 stream_handler.go:101] FAILED_PRECONDITION (code 400): User location is not supported for the API use.\n";
    const NOISE: &str = "I0901 15:09:24.639090 1 server.go:427] Setting GOMAXPROCS to 4\n";

    /// The two shapes the real logs are actually written in, copied off this
    /// machine. Neither starts with the glog header: the Desktop server prefixes
    /// every line, and the IDE wraps the prefixed line again.
    const DESKTOP_LINE: &str = "ERROR: logging before google.Init: E0901 15:09:24.614939       1 stream_handler.go:101] FAILED_PRECONDITION (code 400): User location is not supported for the API use.";
    const IDE_LINE: &str = "2026-09-12 03:57:46.735 [error] [LS Main stderr] ERROR: logging before google.Init: E0901 15:09:24.614939       1 stream_handler.go:101] FAILED_PRECONDITION (code 400): User location is not supported for the API use.";

    #[test]
    fn counts_the_refusal_case_insensitively_and_nothing_else() {
        assert_eq!(count_refusals(REFUSAL.as_bytes()), 1);
        assert_eq!(count_refusals(NOISE.as_bytes()), 0);
        assert_eq!(
            count_refusals(b"USER LOCATION IS NOT SUPPORTED x user location is not supported"),
            2
        );
        assert_eq!(
            count_refusals(b"FAILED_PRECONDITION (code 400): something else"),
            0,
            "the status alone is not the region gate"
        );
        assert_eq!(count_refusals(b""), 0);
    }

    /// The two real success lines, copied off this machine (Desktop wraps glog in
    /// its own prefix; the CLI writes bare glog). The refused turn in the IDE log
    /// of 2026-09-12 had no such line at all, and the calls that are logged on a
    /// refused session too must not count.
    #[test]
    fn a_model_answer_is_the_generation_call_with_a_response_id() {
        const DESKTOP_OK: &str = "ERROR: logging before google.Init: I0918 17:07:13.969105    1230 http_helpers.go:296] URL: https://daily-cloudcode-pa.googleapis.com/v1internal:streamGenerateContent?alt=sse Trace: 0xbf323913e34d92f8 ResponseID: kUWtatHf";
        const CLI_OK: &str = "I0918 18:56:33.939879     359 http_helpers.go:299] URL: https://daily-cloudcode-pa.googleapis.com/v1internal:streamGenerateContent?alt=sse Trace: 0x26e77a0ae05c274c ResponseID: MV-taof4GP2TvdIPieiCmQs";
        const LOAD: &str = "I0918 17:12:08.722720    2138 http_helpers.go:296] URL: https://daily-cloudcode-pa.googleapis.com/v1internal:loadCodeAssist Trace: 0x65704d0ab55a0ef7";
        assert!(is_answer(DESKTOP_OK.as_bytes()));
        assert!(is_answer(CLI_OK.as_bytes()));
        assert!(!is_answer(LOAD.as_bytes()));
        assert!(!is_answer(REFUSAL.as_bytes()));
        // The stamp of a success line is placed like a refusal's.
        assert!(parse_stamp(DESKTOP_OK).is_some());
        assert!(parse_stamp(CLI_OK).is_some());
    }

    fn clock(month: u16, day: u16, h: u32, m: u32, s: u32) -> crate::utils::LocalClock {
        crate::utils::LocalClock {
            month,
            day,
            second_of_day: h * 3600 + m * 60 + s,
        }
    }

    /// The window's reader, end to end: tail, stamp, age, count. Written with
    /// the machine's own clock so the stamps are the shape the language server
    /// would have written a moment ago.
    #[test]
    fn a_refusal_is_found_by_its_own_stamp_and_an_old_one_is_not() {
        let Some(now) = crate::utils::local_clock() else {
            return; // no local clock (non-Windows): the reader answers None by design
        };
        // Not within the first hour after midnight: the stamps below are built
        // by subtracting from the clock, and "yesterday" is a different test.
        if now.second_of_day < 3600 {
            return;
        }
        // Written the way the real Desktop log writes it, prefix and all, so
        // this exercises the search rather than a shape only a test produces.
        let stamp = |back: u32| {
            let sod = now.second_of_day - back;
            format!(
                "ERROR: logging before google.Init: E{:02}{:02} {:02}:{:02}:{:02}.123456       1 stream_handler.go:101] ",
                now.month,
                now.day,
                sod / 3600,
                (sod / 60) % 60,
                sod % 60
            )
        };
        let path = temp_log("recent");
        append(&path, &format!("{}Setting GOMAXPROCS to 4\n", stamp(30)));
        append(&path, &format!("{}FAILED_PRECONDITION (code 400): User location is not supported for the API use.\n", stamp(1500)));
        append(&path, &format!("{}FAILED_PRECONDITION (code 400): User location is not supported for the API use.\n", stamp(300)));
        append(&path, &format!("{}FAILED_PRECONDITION (code 400): User location is not supported for the API use.\n", stamp(120)));

        let files = [path.clone()];
        let seen = newest_refusal(&files, Duration::from_secs(600)).expect("two are in the window");
        assert_eq!(seen.count, 2, "the 25-minute-old one is outside it");
        assert!(
            (115..=135).contains(&seen.ago.as_secs()),
            "newest was two minutes ago, got {:?}",
            seen.ago
        );
        // A window narrower than the newest refusal finds nothing at all.
        assert_eq!(newest_refusal(&files, Duration::from_secs(60)), None);
        // And a log with nothing in it says so rather than guessing.
        let quiet = temp_log("quiet");
        append(&quiet, &format!("{}Setting GOMAXPROCS to 4\n", stamp(10)));
        assert_eq!(
            newest_refusal(std::slice::from_ref(&quiet), Duration::from_secs(600)),
            None
        );
        assert!(bytes_of(&files) > 0);
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(&quiet);
    }

    /// The window's one-pass reader must agree with the two single-question ones
    /// it replaced, window by window.
    #[test]
    fn one_pass_history_matches_the_single_questions() {
        let Some(now) = crate::utils::local_clock() else {
            return;
        };
        if now.second_of_day < 3600 {
            return;
        }
        let stamp = |back: u32, level: char| {
            let sod = now.second_of_day - back;
            format!(
                "{}{:02}{:02} {:02}:{:02}:{:02}.123456       1 x.go:1] ",
                level,
                now.month,
                now.day,
                sod / 3600,
                (sod / 60) % 60,
                sod % 60
            )
        };
        let path = temp_log("history");
        let refusal =
            "FAILED_PRECONDITION (code 400): User location is not supported for the API use.";
        let answer = "URL: https://daily-cloudcode-pa.googleapis.com/v1internal:streamGenerateContent?alt=sse Trace: 0x1 ResponseID: abc";
        append(
            &path,
            &format!(
                "{}{}
",
                stamp(1800, 'E'),
                refusal
            ),
        );
        append(
            &path,
            &format!(
                "{}{}
",
                stamp(900, 'I'),
                answer
            ),
        );
        append(
            &path,
            &format!(
                "{}{}
",
                stamp(120, 'E'),
                refusal
            ),
        );
        append(
            &path,
            &format!(
                "{}{}
",
                stamp(60, 'E'),
                refusal
            ),
        );
        let files = [path.clone()];
        let h = history(&files, Duration::from_secs(600), Duration::from_secs(3600)).unwrap();
        assert_eq!(
            h.refused_recent,
            newest_refusal(&files, Duration::from_secs(600))
        );
        assert_eq!(h.refused, newest_refusal(&files, Duration::from_secs(3600)));
        assert_eq!(h.answered, newest_answer(&files, Duration::from_secs(3600)));
        assert_eq!(h.refused_recent.map(|s| s.count), Some(2));
        assert_eq!(h.refused.map(|s| s.count), Some(3));
        assert_eq!(h.answered.map(|s| s.count), Some(1));
        let _ = fs::remove_file(&path);
    }

    /// What the machine has right now. Reads, never asserts: the point is that
    /// the paths and the parse work against a real client log.
    #[test]
    #[ignore = "reads the real Antigravity logs on this machine; run with --ignored"]
    fn reads_what_the_client_actually_logged() {
        let (logs, _) = candidate_logs();
        println!("логов: {}, байт: {}", logs.len(), bytes_of(&logs));
        for path in &logs {
            println!("  {}", path.display());
        }
        println!(
            "последняя region-400 за сутки: {:?}",
            newest_refusal(&logs, Duration::from_secs(24 * 3600))
        );
    }

    /// The regression this parser was rewritten for: measured on the machine's
    /// own logs, the header is never at the start of the line. Anchored at byte
    /// 0 it matched neither real file, and the window would have reported
    /// silence while the user watched the error.
    #[test]
    fn the_header_is_found_under_both_wrappers_the_real_logs_use() {
        let expected = Some((9, 1, 15 * 3600 + 9 * 60 + 24));
        assert_eq!(parse_stamp(DESKTOP_LINE), expected);
        assert_eq!(parse_stamp(IDE_LINE), expected);
        // The IDE's own `2026-09-12 03:57:46.735` must not be mistaken for it:
        // what is read is the language server's stamp, inside the wrapper.
        assert_eq!(
            parse_stamp("2026-09-12 03:57:46.735 [info] [LS Main] Args"),
            None
        );
        // And a stamp-shaped run deep inside a message is out of reach.
        let deep = format!("{}E0102 03:04:05.000000 x", "y".repeat(HEADER_SEARCH));
        assert_eq!(parse_stamp(&deep), None);
    }

    #[test]
    fn a_glog_header_is_read_and_anything_else_refused() {
        assert_eq!(parse_stamp(REFUSAL), Some((9, 1, 15 * 3600 + 9 * 60 + 24)));
        assert_eq!(parse_stamp(NOISE), Some((9, 1, 15 * 3600 + 9 * 60 + 24)));
        // The tail cuts the first line anywhere, and half a header is not one.
        assert_eq!(parse_stamp("24.614939 1 stream_handler.go:101] blah"), None);
        assert_eq!(parse_stamp(""), None);
        assert_eq!(parse_stamp("E0901 15:09"), None);
        // Not a date and not a time.
        assert_eq!(parse_stamp("E1301 15:09:24.1 x"), None, "month 13");
        assert_eq!(parse_stamp("E0932 15:09:24.1 x"), None, "day 32");
        assert_eq!(parse_stamp("E0901 25:09:24.1 x"), None, "hour 25");
        // A Cyrillic first byte must not panic the slicing.
        assert_eq!(parse_stamp("Э0901 15:09:24.614939 x"), None);
    }

    /// The header carries no year, so only today and yesterday can be placed -
    /// and "yesterday" is what makes a refusal at 23:58 still readable at 00:02.
    #[test]
    fn a_stamp_is_placed_against_the_local_clock() {
        let now = clock(9, 1, 15, 10, 0);
        assert_eq!(age_secs((9, 1, 15 * 3600 + 9 * 60), now), Some(60));
        assert_eq!(age_secs((9, 1, 15 * 3600 + 10 * 60), now), Some(0));
        // A stamp a second ahead of our own read of the clock is now.
        assert_eq!(age_secs((9, 1, 15 * 3600 + 10 * 60 + 2), now), Some(0));
        // Further ahead than that is not a line about now.
        assert_eq!(age_secs((9, 1, 15 * 3600 + 20 * 60), now), None);
        // Another day, and not the one before: unplaceable.
        assert_eq!(age_secs((8, 20, 0), now), None);
        // Just after midnight, looking back over it.
        let midnight = clock(9, 2, 0, 2, 0);
        assert_eq!(age_secs((9, 1, 23 * 3600 + 58 * 60), midnight), Some(240));
        // And over the end of a month.
        let first = clock(9, 1, 0, 1, 0);
        assert_eq!(age_secs((8, 31, 23 * 3600 + 59 * 60), first), Some(120));
        // Not the last day of August, so not the day before 1 September.
        assert_eq!(age_secs((8, 30, 23 * 3600 + 59 * 60), first), None);
        // February is allowed both its lengths.
        assert!(is_last_day(2, 28) && is_last_day(2, 29) && !is_last_day(2, 27));
    }

    #[test]
    fn the_newest_session_folder_wins() {
        let dir = std::env::temp_dir().join(format!("ag_unlocker_sessions_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let old = dir.join("20260101T000000");
        let new = dir.join("20260901T191103");
        fs::create_dir_all(&old).unwrap();
        // A pause, so the two folders cannot share a timestamp; and the names
        // sort the same way, which is the tie-break either way.
        std::thread::sleep(std::time::Duration::from_millis(40));
        fs::create_dir_all(&new).unwrap();
        assert_eq!(newest_entry(&dir, true, &mut Vec::new()), Some(new));
        let _ = fs::remove_dir_all(&dir);
    }

    const NOW: (u16, u16, u32, u32, u32) = (9, 25, 12, 0, 0);

    fn verify_in(text: &str) -> Option<Verification> {
        let (mo, d, h, mi, s) = NOW;
        newest_verification(text, clock(mo, d, h, mi, s), Duration::from_secs(3600))
    }

    /// Google's own shape: a pretty-printed body, `&` escaped as `\u0026`, in
    /// the IDE's framing with a blank line in the middle of it.
    #[test]
    fn a_verification_link_is_read_from_a_pretty_printed_body() {
        let log = concat!(
            "2026-09-25 11:58:00.100 [error] [LS Main stderr] ERROR: logging before google.Init: E0925 11:58:00.100000 1 http_helpers.go:88] URL: https://daily-cloudcode-pa.googleapis.com/v1internal:streamGenerateContent Status: 403 Body: {\n",
            "  \"error\": {\n",
            "    \"code\": 403,\n",
            "    \"message\": \"Verify your account to continue.\",\n",
            "    \"status\": \"PERMISSION_DENIED\",\n",
            "\n",
            "    \"details\": [\n",
            "      {\n",
            "        \"@type\": \"type.googleapis.com/google.rpc.ErrorInfo\",\n",
            "        \"reason\": \"VALIDATION_REQUIRED\",\n",
            "        \"metadata\": {\n",
            "          \"validation_url_link_text\": \"Verify\",\n",
            "          \"validation_url\": \"https://accounts.google.com/signin/continue?sarp=1\\u0026continue=https%3A%2F%2Fx\\u0026plt=AKgn\"\n",
            "        }\n",
            "      }\n",
            "    ]\n",
            "  }\n",
            "}\n",
            "I0925 11:58:01.000000 1 server.go:1] after\n",
        );
        let v = verify_in(log).expect("found");
        assert_eq!(
            v.url,
            "https://accounts.google.com/signin/continue?sarp=1&continue=https%3A%2F%2Fx&plt=AKgn"
        );
        assert_eq!(v.ago, Duration::from_secs(120));
    }

    /// The body logged as one quoted string, and Go's struct printing.
    #[test]
    fn a_verification_link_is_read_escaped_once_more_and_bare() {
        let quoted = "E0925 11:59:00.000000 1 x.go:1] details: \"{\\\"error\\\":{\\\"details\\\":[{\\\"reason\\\":\\\"VALIDATION_REQUIRED\\\",\\\"metadata\\\":{\\\"validation_url\\\":\\\"https://accounts.google.com/v?a=1\\\\u0026b=2\\\"}}]}}\"\n";
        assert_eq!(
            verify_in(quoted).map(|v| v.url).as_deref(),
            Some("https://accounts.google.com/v?a=1&b=2")
        );
        let bare = "E0925 11:59:30.000000 1 x.go:1] {Reason:VALIDATION_REQUIRED Metadata:{ValidationURL:https://accounts.google.com/v?a=1&b=2 UIMessage:}}\n";
        let v = verify_in(bare).expect("found");
        assert_eq!(v.url, "https://accounts.google.com/v?a=1&b=2");
        assert_eq!(v.ago, Duration::from_secs(30));
    }

    /// The camelCase field of an ineligible tier at sign-in, newest wins.
    #[test]
    fn the_newest_verification_link_wins() {
        let log = concat!(
            "E0925 11:10:00.000000 1 x.go:1] {\"reasonCode\": \"VALIDATION_REQUIRED\", \"validationUrl\": \"https://accounts.google.com/old\"}\n",
            "E0925 11:50:00.000000 1 x.go:1] {\"reasonCode\": \"VALIDATION_REQUIRED\", \"validationUrl\": \"https://accounts.google.com/new\"}\n",
        );
        assert_eq!(
            verify_in(log).map(|v| v.url).as_deref(),
            Some("https://accounts.google.com/new")
        );
    }

    /// Only a Google page, only next to its reason, only a page that can be
    /// placed in time.
    #[test]
    fn a_link_that_is_not_a_verification_demand_is_ignored() {
        let foreign = "E0925 11:58:00.000000 1 x.go:1] {\"reason\": \"VALIDATION_REQUIRED\", \"validation_url\": \"https://accounts.google.com.evil.example/x\"}\n";
        assert_eq!(verify_in(foreign), None);
        let userinfo = "E0925 11:58:00.000000 1 x.go:1] {\"reason\": \"VALIDATION_REQUIRED\", \"validation_url\": \"https://accounts.google.com@evil.example/x\"}\n";
        assert_eq!(verify_in(userinfo), None);
        let plain = "E0925 11:58:00.000000 1 x.go:1] {\"reason\": \"VALIDATION_REQUIRED\", \"validation_url\": \"http://accounts.google.com/x\"}\n";
        assert_eq!(verify_in(plain), None);
        let other_reason = "E0925 11:58:00.000000 1 x.go:1] {\"reason\": \"VALIDATION_REQUIRED_SOON\", \"validation_url\": \"https://accounts.google.com/x\"}\n";
        assert_eq!(verify_in(other_reason), None);
        let unstamped = "{\"reason\": \"VALIDATION_REQUIRED\", \"validation_url\": \"https://accounts.google.com/x\"}\n";
        assert_eq!(verify_in(unstamped), None);
        let old = "E0925 09:00:00.000000 1 x.go:1] {\"reason\": \"VALIDATION_REQUIRED\", \"validation_url\": \"https://accounts.google.com/x\"}\n";
        assert_eq!(verify_in(old), None);
    }

    /// A 503 and a 401 are read out with the newest 503's model, and only
    /// inside the recent window.
    #[test]
    fn history_reads_overload_and_unauthorized() {
        let Some(now) = crate::utils::local_clock() else {
            return;
        };
        if now.second_of_day < 3600 {
            return;
        }
        let stamp = |back: u32| {
            let sod = now.second_of_day - back;
            format!(
                "ERROR: logging before google.Init: I{:02}{:02} {:02}:{:02}:{:02}.368290    4601 run.go:395] ",
                now.month,
                now.day,
                sod / 3600,
                (sod / 60) % 60,
                sod % 60
            )
        };
        let path = temp_log("overload");
        let busy = |m: &str| {
            format!("Run: attempt 1 failed (UNAVAILABLE (code 503): No capacity available for model {m} on the server), retrying in 4s\n")
        };
        append(&path, &format!("{}{}", stamp(1500), busy("old-model")));
        append(
            &path,
            &format!("{}{}", stamp(200), busy("gemini-3.6-flash-high")),
        );
        append(
            &path,
            &format!("{}{}", stamp(100), busy("gemini-3.8-flash-high")),
        );
        append(
            &path,
            &format!(
                "{}UNAUTHENTICATED (code 401): Request had invalid authentication credentials.\n",
                stamp(50)
            ),
        );
        append(
            &path,
            &format!(
                "{}UNAUTHENTICATED (code 401): Request had invalid authentication credentials.\n",
                stamp(40)
            ),
        );

        let h = history(
            std::slice::from_ref(&path),
            Duration::from_secs(600),
            Duration::from_secs(3600),
        )
        .unwrap();
        let o = h.overloaded.expect("two 503s inside the window");
        assert_eq!(o.count, 2, "the 25-minute-old one is outside it");
        assert_eq!(o.model, "gemini-3.8-flash-high");
        assert!((95..=115).contains(&o.ago.as_secs()), "{:?}", o.ago);
        let u = h.unauthorized.expect("two 401s");
        assert_eq!(u.count, 2);
        assert!(h.refused.is_none() && h.answered.is_none());
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn tls_drops_are_recognised_but_ordinary_answers_are_not() {
        assert!(is_transport_error(
            b"Run: attempt 1 failed (stream reading error: local error: tls: bad record MAC)"
        ));
        assert!(is_transport_error(
            b"Run: attempt 2 failed (request failed: Post \"https://x\": EOF)"
        ));
        assert!(is_transport_error(
            b"Run: attempt 3 failed (write: broken pipe)"
        ));
        assert!(is_transport_error(b"read: connection reset by peer"));
        assert!(!is_transport_error(
            b"URL: https://daily-cloudcode-pa.googleapis.com/v1internal:streamGenerateContent?alt=sse Trace: 0x1 ResponseID: abc"
        ));
        assert!(!is_transport_error(
            b"UNAVAILABLE (code 503): No capacity available"
        ));
    }

    #[test]
    fn only_stamped_lines_inside_the_window_are_counted() {
        let Some(now) = crate::utils::local_clock() else {
            return;
        };
        if now.second_of_day < 60 {
            return;
        }
        let sod = now.second_of_day - 30;
        let stamp = format!(
            "I{:02}{:02} {:02}:{:02}:{:02}.123456       1 x.go:1] ",
            now.month,
            now.day,
            sod / 3600,
            (sod / 60) % 60,
            sod % 60
        );
        let line = format!("{}tls: bad record MAC", stamp);
        assert!(line_within(&line, Duration::from_secs(600)));
        assert!(!line_within(&line, Duration::from_secs(10)));
        assert!(!line_within(
            "no stamp on this line",
            Duration::from_secs(600)
        ));
    }

    #[test]
    fn history_reads_transport_drops_in_both_windows() {
        let Some(now) = crate::utils::local_clock() else {
            return;
        };
        if now.second_of_day < 3600 {
            return;
        }
        let stamp = |back: u32| {
            let sod = now.second_of_day - back;
            format!(
                "I{:02}{:02} {:02}:{:02}:{:02}.123456       1 machine_generate.go:596] ",
                now.month,
                now.day,
                sod / 3600,
                (sod / 60) % 60,
                sod % 60
            )
        };
        let path = temp_log("transport");
        append(
            &path,
            &format!(
                "{}Run: attempt 1 failed (stream reading error: local error: tls: bad record MAC), retrying in 4s\n",
                stamp(1500)
            ),
        );
        append(
            &path,
            &format!(
                "{}Run: attempt 1 failed (request failed: Post \"https://x\": EOF), retrying in 4s\n",
                stamp(120)
            ),
        );
        let h = history(
            std::slice::from_ref(&path),
            Duration::from_secs(600),
            Duration::from_secs(3600),
        )
        .unwrap();
        assert_eq!(h.transport.expect("two drops in the horizon").count, 2);
        assert_eq!(h.transport_recent.expect("one drop in recent").count, 1);
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn overload_names_and_server_errors() {
        assert!(is_overload(
            b"Run: attempt 2 failed (RESOURCE_EXHAUSTED (code 429): quota)"
        ));
        assert!(is_overload(
            b"Error Our servers are experiencing high traffic right now"
        ));
        assert!(!is_overload(
            b"Run: attempt 1 failed (INTERNAL (code 500): Internal error encountered.)"
        ));
        assert!(contains_ci(
            b"attempt 1 failed (INTERNAL (code 500): x",
            SERVER_500.as_bytes()
        ));
    }

    #[test]
    fn overload_model_is_read_up_to_the_name_end() {
        assert_eq!(
            overload_model(b"(UNAVAILABLE (code 503): No capacity available for model gemini-3.8-flash-low on the server"),
            "gemini-3.8-flash-low"
        );
        assert_eq!(
            overload_model(b"UNAVAILABLE (code 503): The service is currently unavailable."),
            ""
        );
    }
}
