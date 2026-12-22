//! Persistent error/crash logging, log redaction, diagnostic report export,
//! and pre-filled GitHub Issue reporting.

use anyhow::{Context, Result};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::PathBuf;
use std::sync::{Mutex, Once};
use std::time::{SystemTime, UNIX_EPOCH};

pub const GITHUB_REPO: &str = "abbasfarahani4846/EasyRust";
const MAX_LOG_BYTES: u64 = 256 * 1024;
const MAX_GITHUB_BODY_CHARS: usize = 3500;

static LOG_LOCK: Mutex<()> = Mutex::new(());
static PANIC_HOOK_ONCE: Once = Once::new();

#[derive(Debug, Clone, Default)]
pub struct DiagnosticContext {
    pub app_version: String,
    pub core: String,
    pub mode: String,
    pub routing: String,
    pub privacy_summary: String,
    pub last_error: String,
    pub recent_logs: Vec<String>,
}

pub fn logs_dir() -> PathBuf {
    let dir = crate::store::data_dir().join("logs");
    let _ = fs::create_dir_all(&dir);
    dir
}

pub fn log_file_path() -> PathBuf {
    logs_dir().join("easyvpn.log")
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Appends a sanitized, timestamped line to the rotating persistent log file.
pub fn append_log(level: &str, category: &str, message: &str) {
    let clean = sanitize_text(message).replace(['\r', '\n'], " ");
    let clean = clean.trim();
    if clean.is_empty() {
        return;
    }
    let line = format!("[{}][{}][{}] {}\n", now_secs(), level, category, clean);
    let _guard = LOG_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let path = log_file_path();
    if let Ok(meta) = fs::metadata(&path) {
        if meta.len() >= MAX_LOG_BYTES {
            let prev = logs_dir().join("easyvpn.prev.log");
            let _ = fs::remove_file(&prev);
            let _ = fs::rename(&path, &prev);
        }
    }
    if let Ok(mut file) = OpenOptions::new().create(true).append(true).open(&path) {
        let _ = file.write_all(line.as_bytes());
    }
}

/// Reads the last `max_lines` lines from the persistent log file.
pub fn read_persisted_tail(max_lines: usize) -> Vec<String> {
    let _guard = LOG_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let Ok(text) = fs::read_to_string(log_file_path()) else {
        return Vec::new();
    };
    let lines: Vec<String> = text.lines().map(ToOwned::to_owned).collect();
    if lines.len() <= max_lines {
        lines
    } else {
        lines[lines.len() - max_lines..].to_vec()
    }
}

/// Installs a global panic hook that records crash reports to `logs/crash-<ts>.log`
/// and appends a fatal entry to `easyvpn.log`. Safe to call multiple times.
pub fn install_panic_hook() {
    PANIC_HOOK_ONCE.call_once(|| {
        let previous = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            let ts = now_secs();
            let payload = if let Some(s) = info.payload().downcast_ref::<&str>() {
                (*s).to_owned()
            } else if let Some(s) = info.payload().downcast_ref::<String>() {
                s.clone()
            } else {
                "non-string panic payload".to_owned()
            };
            let location = info
                .location()
                .map(|l| format!("{}:{}:{}", l.file(), l.line(), l.column()))
                .unwrap_or_else(|| "unknown location".to_owned());
            let backtrace = std::backtrace::Backtrace::force_capture();
            let report = format!(
                "EasyVpn Crash Report\nVersion: {}\nOS: {} ({})\nTimestamp: {}\nLocation: {}\nMessage: {}\n\nBacktrace:\n{}\n",
                env!("CARGO_PKG_VERSION"),
                std::env::consts::OS,
                std::env::consts::ARCH,
                ts,
                location,
                sanitize_text(&payload),
                backtrace
            );
            let crash_path = logs_dir().join(format!("crash-{ts}.log"));
            let _ = fs::write(&crash_path, &report);
            append_log("FATAL", "panic", &format!("{payload} at {location}"));
            previous(info);
        }));
    });
}

/// Lists saved crash report files, newest first.
pub fn recent_crash_reports() -> Vec<PathBuf> {
    let Ok(entries) = fs::read_dir(logs_dir()) else {
        return Vec::new();
    };
    let mut crashes: Vec<PathBuf> = entries
        .filter_map(|e| e.ok().map(|entry| entry.path()))
        .filter(|path| {
            path.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|name| name.starts_with("crash-") && name.ends_with(".log"))
        })
        .collect();
    crashes.sort();
    crashes.reverse();
    crashes
}

/// Returns `(path, first_lines)` for the most recent crash report, if any.
pub fn latest_crash_summary() -> Option<(PathBuf, String)> {
    let path = recent_crash_reports().into_iter().next()?;
    let text = fs::read_to_string(&path).ok()?;
    let summary: String = text
        .lines()
        .take(8)
        .collect::<Vec<_>>()
        .join("\n");
    Some((path, sanitize_text(&summary)))
}

/// Strips ANSI escape codes, share links, UUIDs, and sensitive credentials/tokens
/// before writing logs to disk or sharing reports externally.
pub fn sanitize_text(input: &str) -> String {
    let stripped = strip_ansi(input);
    let mut out = redact_share_links(&stripped);
    out = redact_uuids(&out);
    out = redact_sensitive_kv(&out);
    out = redact_subscription_urls(&out);
    out
}

fn strip_ansi(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let bytes = input.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == 0x1b && i + 1 < bytes.len() && bytes[i + 1] == b'[' {
            i += 2;
            while i < bytes.len() && !(bytes[i] >= 0x40 && bytes[i] <= 0x7e) {
                i += 1;
            }
            if i < bytes.len() {
                i += 1;
            }
        } else {
            let ch = input[i..].chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    out
}

fn redact_share_links(input: &str) -> String {
    const SCHEMES: &[&str] = &[
        "vless://",
        "vmess://",
        "trojan://",
        "ss://",
        "ssr://",
        "hy2://",
        "hysteria2://",
        "hysteria://",
        "tuic://",
        "anytls://",
        "wireguard://",
        "wg://",
        "ssh://",
    ];
    let mut current = input.to_owned();
    for scheme in SCHEMES {
        let mut rebuilt = String::with_capacity(current.len());
        let mut rest = current.as_str();
        while let Some(pos) = find_ascii_case_insensitive(rest, scheme) {
            rebuilt.push_str(&rest[..pos]);
            rebuilt.push_str(scheme);
            rebuilt.push_str("<redacted>");
            let after = &rest[pos + scheme.len()..];
            let end = after
                .find(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | ')' | ']' | '>'))
                .unwrap_or(after.len());
            rest = &after[end..];
        }
        rebuilt.push_str(rest);
        current = rebuilt;
    }
    current
}

fn redact_uuids(input: &str) -> String {
    let bytes = input.as_bytes();
    if bytes.len() < 36 {
        return input.to_owned();
    }
    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    while i < bytes.len() {
        if i + 36 <= bytes.len() && is_uuid(&bytes[i..i + 36]) {
            out.push_str("<redacted-uuid>");
            i += 36;
        } else {
            let ch = input[i..].chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    out
}

fn is_uuid(b: &[u8]) -> bool {
    if b.len() != 36 {
        return false;
    }
    for (idx, &c) in b.iter().enumerate() {
        if matches!(idx, 8 | 13 | 18 | 23) {
            if c != b'-' {
                return false;
            }
        } else if !c.is_ascii_hexdigit() {
            return false;
        }
    }
    true
}

fn redact_sensitive_kv(input: &str) -> String {
    const KEYS: &[&str] = &[
        "password",
        "passwd",
        "private_key",
        "privateKey",
        "public_key",
        "publicKey",
        "pre_shared_key",
        "preSharedKey",
        "mldsa65Verify",
        "short_id",
        "shortId",
        "encryption",
        "token",
        "secret",
        "pbk",
        "pqv",
        "sid",
        "spx",
    ];
    let mut current = input.to_owned();
    for key in KEYS {
        let mut rebuilt = String::with_capacity(current.len());
        let mut rest = current.as_str();
        while let Some(pos) = find_ascii_case_insensitive(rest, key) {
            // Require a boundary before the key so words like "keyboard" are not matched.
            let prev_ok = pos == 0
                || !rest[..pos]
                    .chars()
                    .next_back()
                    .is_some_and(|c| c.is_ascii_alphanumeric() || c == '_');
            let after_key = &rest[pos + key.len()..];
            // Match `key=value`, `"key":"value"`, `key: value`
            let sep_len = if after_key.starts_with('=') {
                Some(1)
            } else if after_key.starts_with("\":\"") {
                Some(3)
            } else if after_key.starts_with("\": \"") {
                Some(4)
            } else if after_key.starts_with(": ") {
                Some(2)
            } else {
                None
            };
            if prev_ok {
                if let Some(sl) = sep_len {
                    rebuilt.push_str(&rest[..pos + key.len() + sl]);
                    rebuilt.push_str("<redacted>");
                    let val_start = &after_key[sl..];
                    let val_end = val_start
                        .find(|c: char| {
                            c.is_whitespace() || matches!(c, '&' | '"' | '\'' | ',' | '}' | ')' | ']')
                        })
                        .unwrap_or(val_start.len());
                    rest = &val_start[val_end..];
                    continue;
                }
            }
            rebuilt.push_str(&rest[..pos + key.len()]);
            rest = after_key;
        }
        rebuilt.push_str(rest);
        current = rebuilt;
    }
    current
}

fn redact_subscription_urls(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(pos) = rest.find("http://").or_else(|| rest.find("https://")) {
        out.push_str(&rest[..pos]);
        let after = &rest[pos..];
        let end = after
            .find(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | ')' | ']' | '>'))
            .unwrap_or(after.len());
        let url_str = &after[..end];
        let is_public_safe = url_str.contains("github.com")
            || url_str.contains("1.1.1.1")
            || url_str.contains("1.0.0.1")
            || url_str.contains("8.8.8.8")
            || url_str.contains("gstatic.com")
            || url_str.contains("cloudflare.com");
        if is_public_safe {
            out.push_str(url_str);
        } else if let Ok(parsed) = url::Url::parse(url_str) {
            let has_secret_path = parsed.query().is_some()
                || parsed.path().len() > 12
                || parsed.path().contains("/sub/");
            if has_secret_path {
                let host = parsed.host_str().unwrap_or("host");
                out.push_str(&format!("{}://{}/<redacted>", parsed.scheme(), host));
            } else {
                out.push_str(url_str);
            }
        } else {
            out.push_str(url_str);
        }
        rest = &after[end..];
    }
    out.push_str(rest);
    out
}

fn find_ascii_case_insensitive(haystack: &str, needle: &str) -> Option<usize> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return None;
    }
    let h = haystack.as_bytes();
    let n = needle.as_bytes();
    for i in 0..=h.len() - n.len() {
        if h[i..i + n.len()].eq_ignore_ascii_case(n) {
            return Some(i);
        }
    }
    None
}

/// Builds a Markdown diagnostic report suitable for local export or GitHub Issues.
pub fn build_report(ctx: &DiagnosticContext) -> String {
    let mut report = String::new();
    report.push_str("## Environment\n");
    report.push_str(&format!(
        "- **EasyVpn version:** `{}`\n",
        if ctx.app_version.is_empty() {
            env!("CARGO_PKG_VERSION")
        } else {
            ctx.app_version.as_str()
        }
    ));
    report.push_str(&format!(
        "- **OS / Arch:** `{}` / `{}`\n",
        std::env::consts::OS,
        std::env::consts::ARCH
    ));
    if !ctx.core.is_empty() {
        report.push_str(&format!("- **Core:** `{}`\n", ctx.core));
    }
    if !ctx.mode.is_empty() {
        report.push_str(&format!("- **Mode:** `{}`\n", ctx.mode));
    }
    if !ctx.routing.is_empty() {
        report.push_str(&format!("- **Routing:** `{}`\n", ctx.routing));
    }
    if !ctx.privacy_summary.is_empty() {
        report.push_str(&format!("- **Privacy:** {}\n", ctx.privacy_summary));
    }

    if !ctx.last_error.trim().is_empty() {
        report.push_str("\n## Last Error\n```\n");
        report.push_str(&sanitize_text(ctx.last_error.trim()));
        report.push_str("\n```\n");
    }

    if let Some((path, summary)) = latest_crash_summary() {
        report.push_str(&format!(
            "\n## Latest Crash (`{}`)\n```\n{}\n```\n",
            path.file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("crash.log"),
            summary
        ));
    }

    let mut lines: Vec<String> = ctx
        .recent_logs
        .iter()
        .rev()
        .take(40)
        .rev()
        .map(|l| sanitize_text(l))
        .collect();
    if lines.is_empty() {
        lines = read_persisted_tail(40);
    }
    if !lines.is_empty() {
        report.push_str("\n## Recent Logs (sanitized)\n```\n");
        for line in &lines {
            report.push_str(line);
            report.push('\n');
        }
        report.push_str("```\n");
    }
    report
}

/// Writes a full sanitized diagnostic report to `logs/report-<timestamp>.md`.
pub fn export_report(ctx: &DiagnosticContext) -> Result<PathBuf> {
    let mut full = build_report(ctx);
    let persisted = read_persisted_tail(120);
    if !persisted.is_empty() {
        full.push_str("\n## Persistent App Log Tail\n```\n");
        for line in persisted {
            full.push_str(&line);
            full.push('\n');
        }
        full.push_str("```\n");
    }
    let path = logs_dir().join(format!("report-{}.md", now_secs()));
    fs::write(&path, full).with_context(|| format!("writing {}", path.display()))?;
    Ok(path)
}

/// Builds a pre-filled GitHub Issue URL for `abbasfarahani4846/EasyRust`.
/// The body is safely truncated to stay within browser/GitHub URL length limits.
pub fn github_issue_url(title: &str, report_markdown: &str) -> String {
    let mut body = String::from(
        "### What happened?\n<!-- Briefly describe the issue or steps to reproduce -->\n\n",
    );
    let remaining = MAX_GITHUB_BODY_CHARS.saturating_sub(body.len());
    if report_markdown.chars().count() <= remaining {
        body.push_str(report_markdown);
    } else {
        let truncated: String = report_markdown.chars().take(remaining.saturating_sub(48)).collect();
        body.push_str(&truncated);
        body.push_str("\n```\n*(truncated — full report copied to clipboard)*\n");
    }
    let query: String = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("title", title)
        .append_pair("labels", "bug")
        .append_pair("body", &body)
        .finish();
    format!("https://github.com/{GITHUB_REPO}/issues/new?{query}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_secrets_uuids_ansi_and_links() {
        let raw = "\x1b[31mERROR\x1b[0m vless://11111111-2222-4333-8444-555555555555@sub.example.com:443?pbk=SECRET_PUB&sid=abcd1234&encryption=mlkem768.secret\n\
                   user id 11111111-2222-4333-8444-555555555555 password=my_pass \"publicKey\":\"PUBKEY123\"\n\
                   fetching https://panel.example.ir/sub/supersecrettoken123456789?flag=1\n\
                   dns https://1.1.1.1/dns-query failed";
        let clean = sanitize_text(raw);
        assert!(!clean.contains('\x1b'));
        assert!(!clean.contains("11111111-2222-4333-8444-555555555555"));
        assert!(!clean.contains("SECRET_PUB"));
        assert!(!clean.contains("my_pass"));
        assert!(!clean.contains("PUBKEY123"));
        assert!(!clean.contains("supersecrettoken123456789"));
        assert!(clean.contains("vless://<redacted>"));
        assert!(clean.contains("<redacted-uuid>"));
        assert!(clean.contains("https://panel.example.ir/<redacted>"));
        // Public diagnostic endpoints stay readable.
        assert!(clean.contains("https://1.1.1.1/dns-query"));
    }

    #[test]
    fn builds_bounded_github_issue_url() {
        let ctx = DiagnosticContext {
            app_version: "0.1.5".into(),
            core: "xray".into(),
            mode: "tun".into(),
            routing: "bypass-iran".into(),
            privacy_summary: "tz=on, gps=on, webrtc=on".into(),
            last_error: "dns: exchange failed for example.com: EOF".into(),
            recent_logs: vec!["ERROR sample line".into(); 100],
        };
        let report = build_report(&ctx);
        assert!(report.contains("0.1.5"));
        assert!(report.contains("dns: exchange failed"));
        let url = github_issue_url("Connection failure on TUN", &report);
        assert!(url.starts_with("https://github.com/abbasfarahani4846/EasyRust/issues/new?"));
        assert!(url.len() < 8000);
    }
}
