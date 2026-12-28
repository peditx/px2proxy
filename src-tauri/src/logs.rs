//! In-memory log buffer + broadcast, with a `log` crate adapter.
use crate::models::{now_time, LogEntry, LogLevel};
use std::sync::OnceLock;
use tokio::sync::broadcast;

static LOG_TX: OnceLock<broadcast::Sender<LogEntry>> = OnceLock::new();
static BUFFER: OnceLock<std::sync::Mutex<Vec<LogEntry>>> = OnceLock::new();

const MAX_LOGS: usize = 500;

pub fn init(tx: broadcast::Sender<LogEntry>) {
    let _ = LOG_TX.set(tx);
    let _ = BUFFER.set(std::sync::Mutex::new(Vec::new()));
}

fn buffer() -> &'static std::sync::Mutex<Vec<LogEntry>> {
    BUFFER.get_or_init(|| std::sync::Mutex::new(Vec::new()))
}

/// Record a log entry (buffer + broadcast to the UI).
pub fn record(level: LogLevel, module: &str, message: impl Into<String>) {
    let entry = LogEntry {
        id: format!(
            "log-{}-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_millis())
                .unwrap_or(0),
            uuid::Uuid::new_v4()
        ),
        timestamp: now_time(),
        level,
        module: module.to_string(),
        message: message.into(),
    };
    if let Ok(mut buf) = buffer().lock() {
        if buf.len() >= MAX_LOGS {
            buf.remove(0);
        }
        buf.push(entry.clone());
    }
    if let Some(tx) = LOG_TX.get() {
        let _ = tx.send(entry);
    }
}

pub fn snapshot() -> Vec<LogEntry> {
    buffer().lock().map(|b| b.clone()).unwrap_or_default()
}

pub fn clear() {
    if let Ok(mut buf) = buffer().lock() {
        buf.clear();
    }
}

/// Bridge the `log` facade into `record`.
struct LogFacade;

impl log::Log for LogFacade {
    fn enabled(&self, metadata: &log::Metadata) -> bool {
        // reqwest/hyper debug spam ("starting new connection",
        // "proxy intercepts") flooded the log UI dozens of lines per
        // second during DoH pre-warm; keep only their warnings/errors.
        let target = metadata.target();
        if metadata.level() > log::Level::Info
            && (target.starts_with("reqwest")
                || target.starts_with("hyper")
                || target.starts_with("h2")
                || target.starts_with("rustls"))
        {
            return false;
        }
        true
    }
    fn log(&self, record: &log::Record) {
        let level = match record.level() {
            log::Level::Error => LogLevel::Error,
            log::Level::Warn => LogLevel::Warn,
            log::Level::Info => LogLevel::Info,
            _ => LogLevel::Debug,
        };
        let module = record
            .module_path()
            .and_then(|m| m.split("::").nth(1))
            .unwrap_or("app");
        crate::logs::record(level, module, record.args().to_string());
    }
    fn flush(&self) {}
}

pub fn install_logger() {
    static LOGGER: LogFacade = LogFacade;
    if log::set_logger(&LOGGER).is_ok() {
        log::set_max_level(log::LevelFilter::Debug);
    }
}
/// Placeholder substituted for every secret [`redact`] finds.
pub const REDACTED: &str = "[redacted]";

/// Best-effort secret scrubbing for text that leaves the app (diagnostics
/// bundle / copy-paste). Removes, in order: proxy share links
/// (`vless://…`, `ss://…`, …) wholesale, URL userinfo
/// (`https://user:pass@host`), `Bearer`/`Basic` credentials,
/// `key=value` / `key: value` / `"key": "value"` pairs for
/// password/token/secret/key/uuid/… names, bare UUIDs, and long
/// hex/base64 tokens (WireGuard/Reality keys, subscription tokens).
///
/// This is a safety net, not a proof: a secret in an unrecognised shape
/// can survive, which is why the bundle also never includes node URIs or
/// manual fields in the first place. Normal diagnostics content (IPs,
/// hostnames, ports, versions, error text) is preserved.
pub fn redact(input: &str) -> String {
    let s = redact_proxy_links(input);
    let s = redact_url_userinfo(&s);
    let s = redact_bearer(&s);
    let s = redact_key_values(&s);
    let s = redact_uuids(&s);
    redact_long_tokens(&s)
}

/// Share-link schemes whose whole URI is a credential.
const PROXY_SCHEMES: &[&str] = &[
    "vless",
    "vmess",
    "trojan",
    "ss",
    "ssr",
    "hysteria2",
    "hysteria",
    "hy2",
    "wireguard",
    "wg",
    "socks5",
    "socks",
    "tuic",
    "anytls",
    "naive",
    "shadowtls",
    "juicity",
];

fn is_token_end(c: char) -> bool {
    c.is_whitespace() || matches!(c, '"' | '\'' | '<' | '>' | '`')
}

/// Case-insensitive `needle` (ASCII) at byte offset `at` in `hay`.
fn starts_with_ci(hay: &str, at: usize, needle: &str) -> bool {
    hay.get(at..at + needle.len())
        .is_some_and(|s| s.eq_ignore_ascii_case(needle))
}

fn redact_proxy_links(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    while i < input.len() {
        let mut replaced = false;
        // Only at a word boundary, so "https" never matches "ss" etc.
        let boundary = i == 0
            || !input[..i]
                .chars()
                .next_back()
                .is_some_and(|c| c.is_ascii_alphanumeric());
        if boundary {
            for scheme in PROXY_SCHEMES {
                if starts_with_ci(input, i, scheme) && input[i + scheme.len()..].starts_with("://")
                {
                    let mut end = i + scheme.len() + 3;
                    while end < input.len() {
                        let c = input[end..].chars().next().unwrap();
                        if is_token_end(c) {
                            break;
                        }
                        end += c.len_utf8();
                    }
                    out.push_str(&input[i..i + scheme.len()]);
                    out.push_str("://");
                    out.push_str(REDACTED);
                    i = end;
                    replaced = true;
                    break;
                }
            }
        }
        if !replaced {
            let c = input[i..].chars().next().unwrap();
            out.push(c);
            i += c.len_utf8();
        }
    }
    out
}

fn redact_url_userinfo(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(pos) = rest.find("://") {
        let authority_start = pos + 3;
        let authority = &rest[authority_start..];
        let authority_end = authority
            .find(|c: char| {
                matches!(c, '/' | '?' | '#') || c.is_whitespace() || c == '"' || c == '\''
            })
            .unwrap_or(authority.len());
        let authority = &authority[..authority_end];
        match authority.rfind('@') {
            Some(at) if at > 0 => {
                out.push_str(&rest[..authority_start]);
                out.push_str(REDACTED);
                out.push('@');
                rest = &rest[authority_start + at + 1..];
            }
            _ => {
                out.push_str(&rest[..authority_start]);
                rest = &rest[authority_start..];
            }
        }
    }
    out.push_str(rest);
    out
}

fn redact_bearer(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    while i < input.len() {
        let mut replaced = false;
        for word in ["Bearer", "Basic"] {
            if starts_with_ci(input, i, word)
                && input[i + word.len()..].starts_with(|c: char| c.is_whitespace())
            {
                let mut end = i + word.len();
                while end < input.len() && input[end..].starts_with(|c: char| c.is_whitespace()) {
                    end += 1;
                }
                let value_start = end;
                while end < input.len() {
                    let c = input[end..].chars().next().unwrap();
                    if is_token_end(c) || matches!(c, ',' | ';' | ')' | ']' | '}') {
                        break;
                    }
                    end += c.len_utf8();
                }
                if end > value_start {
                    out.push_str(&input[i..value_start]);
                    out.push_str(REDACTED);
                    i = end;
                    replaced = true;
                }
                break;
            }
        }
        if !replaced {
            let c = input[i..].chars().next().unwrap();
            out.push(c);
            i += c.len_utf8();
        }
    }
    out
}

/// Field names whose value is a secret. Longest first so `obfs_password`
/// wins over `password`/`key` when both could match at one position.
const SECRET_KEYS: &[&str] = &[
    "obfs_password",
    "obfs-password",
    "preshared_key",
    "presharedkey",
    "private_key",
    "privatekey",
    "public_key",
    "publickey",
    "peer_public_key",
    "access_token",
    "refresh_token",
    "client_secret",
    "authorization",
    "credentials",
    "credential",
    "password",
    "passwd",
    "api_key",
    "api-key",
    "apikey",
    "secret",
    "token",
    "username",
    "short_id",
    "shortid",
    "uuid",
    "auth",
    "psk",
    "pwd",
    "pass",
    "user",
    "key",
];

fn redact_key_values(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    while i < input.len() {
        // Word boundary before the key name (so `monkey=` / `keyboard`
        // are untouched), where `_`/`-` count as part of a name.
        let boundary = i == 0
            || !input[..i]
                .chars()
                .next_back()
                .is_some_and(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-');
        let mut replaced = false;
        if boundary {
            for key in SECRET_KEYS {
                if !starts_with_ci(input, i, key) {
                    continue;
                }
                let after_key = i + key.len();
                // The key must end here (not `passwords`, `tokenize`).
                if input[after_key..]
                    .chars()
                    .next()
                    .is_some_and(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
                {
                    continue;
                }
                // Optional closing quote (JSON), spaces, then `=` or `:`.
                let mut j = after_key;
                if input[j..].starts_with('"') || input[j..].starts_with('\'') {
                    j += 1;
                }
                while input[j..].starts_with(' ') || input[j..].starts_with('\t') {
                    j += 1;
                }
                if !(input[j..].starts_with('=') || input[j..].starts_with(':')) {
                    continue;
                }
                j += 1;
                while input[j..].starts_with(' ') || input[j..].starts_with('\t') {
                    j += 1;
                }
                // Optional opening quote around the value.
                let quote = input[j..]
                    .chars()
                    .next()
                    .filter(|c| *c == '"' || *c == '\'');
                if quote.is_some() {
                    j += 1;
                }
                let value_start = j;
                while j < input.len() {
                    let c = input[j..].chars().next().unwrap();
                    if is_token_end(c) || matches!(c, ',' | ';' | '&' | ')' | ']' | '}') {
                        break;
                    }
                    j += c.len_utf8();
                }
                if j == value_start || input[value_start..].starts_with(REDACTED) {
                    continue;
                }
                // `Authorization: Bearer <token>`: the scheme word is not
                // the secret, the token after it is — consume both so the
                // result is one placeholder, not `Bearer [redacted]` with
                // the scheme left or a doubled placeholder.
                if input[value_start..j].eq_ignore_ascii_case("bearer")
                    || input[value_start..j].eq_ignore_ascii_case("basic")
                {
                    let mut k = j;
                    while input[k..].starts_with(' ') || input[k..].starts_with('\t') {
                        k += 1;
                    }
                    let token_start = k;
                    if input[k..].starts_with(REDACTED) {
                        // Already scrubbed by the Bearer pass; consume the
                        // whole placeholder (its `]` is a value delimiter).
                        k += REDACTED.len();
                    } else {
                        while k < input.len() {
                            let c = input[k..].chars().next().unwrap();
                            if is_token_end(c) || matches!(c, ',' | ';' | '&' | ')' | ']' | '}') {
                                break;
                            }
                            k += c.len_utf8();
                        }
                    }
                    if k > token_start {
                        j = k;
                    }
                }
                out.push_str(&input[i..value_start]);
                out.push_str(REDACTED);
                i = j;
                replaced = true;
                break;
            }
        }
        if !replaced {
            let c = input[i..].chars().next().unwrap();
            out.push(c);
            i += c.len_utf8();
        }
    }
    out
}

fn is_uuid_at(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() >= 36
        && [8usize, 13, 18, 23].iter().all(|&p| b[p] == b'-')
        && b[..36]
            .iter()
            .enumerate()
            .all(|(p, &c)| [8, 13, 18, 23].contains(&p) || c.is_ascii_hexdigit())
}

fn redact_uuids(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    while i < input.len() {
        if is_uuid_at(&input[i..]) {
            out.push_str(REDACTED);
            i += 36;
        } else {
            let c = input[i..].chars().next().unwrap();
            out.push(c);
            i += c.len_utf8();
        }
    }
    out
}

/// Long hex (>=32) and long base64-ish (>=40, mixed case/digit or with
/// `+`/`/`/`=`) runs: WireGuard/Reality keys, tokens in URL paths, etc.
/// Ordinary words, hostnames and IPs stay.
fn redact_long_tokens(input: &str) -> String {
    fn is_token_char(c: char) -> bool {
        c.is_ascii_alphanumeric() || matches!(c, '+' | '/' | '=' | '_' | '-')
    }
    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    while i < input.len() {
        let c = input[i..].chars().next().unwrap();
        if !is_token_char(c) {
            out.push(c);
            i += c.len_utf8();
            continue;
        }
        let start = i;
        while i < input.len() {
            let c = input[i..].chars().next().unwrap();
            if !is_token_char(c) {
                break;
            }
            i += c.len_utf8();
        }
        let token = &input[start..i];
        let hex_secret = token.len() >= 32 && token.chars().all(|c| c.is_ascii_hexdigit());
        let b64_secret = token.len() >= 40
            && token.chars().any(|c| c.is_ascii_digit())
            && (token.chars().any(|c| matches!(c, '+' | '/' | '='))
                || (token.chars().any(|c| c.is_ascii_uppercase())
                    && token.chars().any(|c| c.is_ascii_lowercase())));
        if hex_secret || b64_secret {
            out.push_str(REDACTED);
        } else {
            out.push_str(token);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_share_links_wholesale() {
        let s = redact("node failed vless://11111111-2222-3333-4444-555555555555@host.example:443?security=reality&pbk=abc#name retry");
        assert_eq!(s, "node failed vless://[redacted] retry");
        assert_eq!(
            redact("ss://YWVzLTI1Ni1nY206cGFzc3dvcmQ=@1.2.3.4:8388#x"),
            "ss://[redacted]"
        );
        assert_eq!(
            redact("hysteria2://s3cret@host:443/?insecure=1"),
            "hysteria2://[redacted]"
        );
    }

    #[test]
    fn redacts_url_userinfo_but_keeps_host() {
        assert_eq!(
            redact("GET https://user:p4ss@sub.example.com/path?x=1 failed"),
            "GET https://[redacted]@sub.example.com/path?x=1 failed"
        );
        assert_eq!(
            redact("https://8.8.8.8/dns-query"),
            "https://8.8.8.8/dns-query"
        );
    }

    #[test]
    fn redacts_key_values_and_json() {
        assert_eq!(
            redact("password=hunter2 host=1.2.3.4"),
            "password=[redacted] host=1.2.3.4"
        );
        assert_eq!(
            redact(
                r#"{"uuid": "11111111-2222-3333-4444-555555555555", "token":"abc123", "port": 443}"#
            ),
            r#"{"uuid": "[redacted]", "token":"[redacted]", "port": 443}"#
        );
        assert_eq!(
            redact("Authorization: Bearer abc.def.ghi"),
            "Authorization: [redacted]"
        );
        assert_eq!(redact("key=abc123&other=keep"), "key=[redacted]&other=keep");
        // Lookalikes are not secrets.
        assert_eq!(
            redact("monkey=banana keyboard layout"),
            "monkey=banana keyboard layout"
        );
    }

    #[test]
    fn redacts_uuids_and_long_keys() {
        assert_eq!(
            redact("id 11111111-2222-3333-4444-555555555555 gone"),
            "id [redacted] gone"
        );
        // WireGuard-shaped key (44-char base64).
        assert_eq!(
            redact("wg YAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk= ok"),
            "wg [redacted] ok"
        );
        // Long hex (e.g. a Reality public key in hex form / a token).
        assert_eq!(
            redact("pbk 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"),
            "pbk [redacted]"
        );
    }

    #[test]
    fn keeps_ordinary_diagnostics_text() {
        let s = "connected node Finland exit 203.0.113.7:443 via 127.0.0.1:2280 \
                 dns https://8.8.8.8/dns-query direct 1.1.1.1 version 0.3.26 \
                 www.google.com latency 42ms";
        assert_eq!(redact(s), s);
    }
}
