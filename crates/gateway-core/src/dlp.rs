//! Zeroizing [`SecretString`] container and DLP secret redaction scrubber.
//!
//! Security invariants:
//! - [`SecretString`] intentionally does NOT implement [`fmt::Display`] or [`serde::Serialize`],
//!   making accidental printing or JSON serialization a compile-time error.
//! - [`SecretString`] zeroes its heap bytes via volatile writes + memory fence on `Drop`.
//! - [`redact_secrets`] scrubs explicit secrets (longest-first) AND structured patterns
//!   (Alpaca `APCA-API-*` headers, `PK*`/`AK*` keys, OAuth/Bearer tokens, Robinhood tokens,
//!   query secrets, URI credentials, JWTs, PEM private keys, and sensitive JSON fields).

use regex::Regex;
use serde::{Deserialize, Deserializer};
use std::collections::HashSet;
use std::fmt;
use std::ptr;
use std::sync::atomic::{compiler_fence, Ordering};
use std::sync::OnceLock;

/// Maximum length of sanitized broker error body snippets surfaced in API errors.
pub const MAX_ERROR_BODY_CHARS: usize = 320;

const RUNTIME_SECRET_ENV_KEYS: &[&str] = &[
    "ALPACA_PAPER_API_KEY",
    "ALPACA_PAPER_SECRET_KEY",
    "ALPACA_LIVE_API_KEY",
    "ALPACA_LIVE_SECRET_KEY",
    "ALPACA_API_KEY",
    "ALPACA_SECRET_KEY",
    "APCA_API_KEY_ID",
    "APCA_API_SECRET_KEY",
    "ROBINHOOD_ACCESS_TOKEN",
    "ROBINHOOD_API_KEY",
    "ROBINHOOD_PRIVATE_KEY_B64",
    "TRADE_GATEWAY_AUTH_TOKEN",
    "QUANT_GATEWAY_AUTH_TOKEN",
    "QUANT_GATEWAY_VAULT_KEY",
    "QUANT_GATEWAY_VAULT_KEY_PREV",
    "QUANT_BROKER_VAULT_KEY",
    "QUANT_BROKER_VAULT_KEY_PREV",
];

/// Zeroizing secret string container that prevents accidental serialization or display.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct SecretString {
    inner: String,
}

impl SecretString {
    pub fn new(value: impl Into<String>) -> Self {
        Self {
            inner: value.into(),
        }
    }

    /// Borrow the raw secret strictly for authorized broker wire headers or encryption.
    #[inline]
    pub fn expose_secret(&self) -> &str {
        &self.inner
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.inner.is_empty()
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.inner.len()
    }
}

impl From<String> for SecretString {
    fn from(value: String) -> Self {
        Self::new(value)
    }
}

impl From<&str> for SecretString {
    fn from(value: &str) -> Self {
        Self::new(value.to_owned())
    }
}

impl fmt::Debug for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.inner.is_empty() {
            f.write_str("SecretString(<empty>)")
        } else {
            f.write_str("SecretString([REDACTED])")
        }
    }
}

impl<'de> Deserialize<'de> for SecretString {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        String::deserialize(deserializer).map(SecretString::new)
    }
}

impl Drop for SecretString {
    fn drop(&mut self) {
        // SAFETY: `self.inner.as_mut_vec()` provides exclusive mutable access to valid initialized bytes.
        unsafe {
            let bytes = self.inner.as_mut_vec();
            for b in bytes.iter_mut() {
                ptr::write_volatile(b, 0);
            }
            bytes.clear();
        }
        compiler_fence(Ordering::SeqCst);
    }
}

struct RedactionRule {
    re: Regex,
    replacement: &'static str,
}

fn redaction_rules() -> &'static [RedactionRule] {
    static RULES: OnceLock<Vec<RedactionRule>> = OnceLock::new();
    RULES.get_or_init(|| {
        vec![
            // PEM private keys
            RedactionRule {
                re: Regex::new(
                    r"(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
                )
                .unwrap(),
                replacement: "[REDACTED:private_key]",
            },
            // HTTP Authorization headers (Bearer / Basic / Token)
            RedactionRule {
                re: Regex::new(r"(?i)(authorization\s*[:=]\s*(?:bearer|basic|token)\s+)([^\s,;]+)")
                    .unwrap(),
                replacement: "${1}[REDACTED]",
            },
            // Broker API key headers (Alpaca, Robinhood, generic x-api-key)
            RedactionRule {
                re: Regex::new(
                    r"(?i)((?:apca-api-key-id|apca-api-secret-key|x-api-key|x-signature|x-quant-gateway-token)\s*[:=]\s*)([^\s,;]+)",
                )
                .unwrap(),
                replacement: "${1}[REDACTED]",
            },
            // URL embedded userinfo credentials (https://user:pass@host, wss://user:pass@host)
            RedactionRule {
                re: Regex::new(r"((?:https?|wss?)://)([^/\s@:]+):([^/\s@]+)@").unwrap(),
                replacement: "${1}[REDACTED]@",
            },
            // Sensitive URL query parameters
            RedactionRule {
                re: Regex::new(
                    r"(?i)([?&](?:api_key|apikey|secret|api_secret|token|access_token|refresh_token|client_secret|password|private_key)=)([^&#\s]+)",
                )
                .unwrap(),
                replacement: "${1}[REDACTED]",
            },
            // Sensitive JSON/quoted header key-value pairs (e.g. "api_key": "...", "apca-api-secret-key": "...")
            RedactionRule {
                re: Regex::new(
                    r#"(?i)("(?:api_key|api_secret|secret_key|access_token|refresh_token|private_key|private_key_b64|password|passphrase|client_secret|authorization|token|auth_token|webhook_secret|vault_key|apca-api-key-id|apca-api-secret-key|x-api-key|x-signature|x-quant-gateway-token)"\s*:\s*")([^"]*)(")"#,
                )
                .unwrap(),
                replacement: "${1}[REDACTED]${3}",
            },
            // Alpaca paper/live keys (PK... / AK... >= 16 alnum chars)
            RedactionRule {
                re: Regex::new(r"\b(?:PK|AK)[A-Z0-9]{14,48}\b").unwrap(),
                replacement: "[REDACTED:alpaca_key]",
            },
            // Robinhood API key prefix (`rh-api-...`)
            RedactionRule {
                re: Regex::new(r"\brh-api-[A-Za-z0-9_-]{8,128}\b").unwrap(),
                replacement: "[REDACTED:robinhood_key]",
            },
            // JWTs (header.payload.signature)
            RedactionRule {
                re: Regex::new(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")
                    .unwrap(),
                replacement: "[REDACTED:jwt]",
            },
            // OpenAI-style / sk- tokens
            RedactionRule {
                re: Regex::new(r"\bsk-[A-Za-z0-9_-]{16,}\b").unwrap(),
                replacement: "[REDACTED:token]",
            },
        ]
    })
}

/// Scrub explicit caller-supplied secrets, process environment secrets, and structured secret patterns.
pub fn redact_secrets(input: &str, extra_secrets: &[&str]) -> String {
    if input.is_empty() {
        return String::new();
    }

    let mut explicit: Vec<String> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    for s in extra_secrets {
        let trimmed = s.trim();
        if trimmed.len() >= 4 && seen.insert(trimmed.to_string()) {
            explicit.push(trimmed.to_string());
        }
    }
    for &env_key in RUNTIME_SECRET_ENV_KEYS {
        if let Ok(val) = std::env::var(env_key) {
            let trimmed = val.trim();
            if trimmed.len() >= 4 && seen.insert(trimmed.to_string()) {
                explicit.push(trimmed.to_string());
            }
        }
    }
    // Scrub longest secrets first to avoid leaving fragments of overlapping strings.
    explicit.sort_by_key(|b| std::cmp::Reverse(b.len()));

    let mut out = input.to_string();
    for secret in &explicit {
        if out.contains(secret.as_str()) {
            out = out.replace(secret.as_str(), "[REDACTED]");
        }
    }

    for rule in redaction_rules() {
        out = rule.re.replace_all(&out, rule.replacement).into_owned();
    }

    out
}

/// Sanitize and truncate an upstream error response body so no secret or oversized text escapes.
pub fn sanitize_error_body(body: &str, extra_secrets: &[&str]) -> String {
    let scrubbed = redact_secrets(body, extra_secrets);
    let compact = scrubbed.split_whitespace().collect::<Vec<_>>().join(" ");
    if compact.chars().count() <= MAX_ERROR_BODY_CHARS {
        compact
    } else {
        let prefix: String = compact.chars().take(MAX_ERROR_BODY_CHARS).collect();
        format!("{prefix}...")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secret_string_redacts_debug() {
        let s = SecretString::new("SUPER_SECRET_CANARY_987654");
        let dbg = format!("{s:?}");
        assert!(!dbg.contains("SUPER_SECRET_CANARY_987654"));
        assert!(dbg.contains("[REDACTED]"));
    }

    #[test]
    fn redacts_explicit_and_structured_secrets() {
        let raw = "APCA-API-KEY-ID: PKTEST1234567890ABCD \
                   APCA-API-SECRET-KEY: my-super-secret-value \
                   Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3OCJ9.SignatureHere9999 \
                   https://alice:hunter2@broker.example/v1?access_token=rh_tok_secret_999 \
                   key=rh-api-deadbeef12345678";
        let scrubbed = redact_secrets(raw, &["my-super-secret-value"]);
        assert!(!scrubbed.contains("PKTEST1234567890ABCD"));
        assert!(!scrubbed.contains("my-super-secret-value"));
        assert!(!scrubbed.contains("SignatureHere9999"));
        assert!(!scrubbed.contains("alice:hunter2"));
        assert!(!scrubbed.contains("rh_tok_secret_999"));
        assert!(!scrubbed.contains("rh-api-deadbeef12345678"));
    }
}
