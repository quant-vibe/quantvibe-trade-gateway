//! Alpaca environment isolation, credential key-prefix enforcement, and strict SSRF endpoint pinning.

use gateway_core::{
    redact_secrets, ExecutionEnvironment, GatewayError, LiveSafetyLocks, SecretString,
};
use std::collections::HashMap;
use std::fmt;
use std::time::Duration;
use url::{Host, Url};

pub const ALPACA_PAPER_BASE_URL: &str = "https://paper-api.alpaca.markets";
pub const ALPACA_LIVE_BASE_URL: &str = "https://api.alpaca.markets";

const DEFAULT_CONNECT_TIMEOUT_SECS: u64 = 5;
const DEFAULT_REQUEST_TIMEOUT_SECS: u64 = 15;

fn env_lookup(key: &str, env_override: Option<&HashMap<String, String>>) -> String {
    match env_override {
        Some(map) => map.get(key).cloned().unwrap_or_default(),
        None => std::env::var(key).unwrap_or_default(),
    }
    .trim()
    .to_string()
}

fn is_strict_loopback(url: &Url) -> bool {
    match url.host() {
        Some(Host::Ipv4(ip)) => ip.is_loopback(),
        Some(Host::Ipv6(ip)) => ip.is_loopback(),
        Some(Host::Domain(d)) => d.eq_ignore_ascii_case("localhost"),
        None => false,
    }
}

/// Strictly enforce `PK*` (paper) vs `AK*` (live) Alpaca key prefix partitioning.
pub fn validate_alpaca_key_prefix(
    api_key: &str,
    environment: ExecutionEnvironment,
) -> Result<(), GatewayError> {
    let trimmed = api_key.trim();
    if trimmed.is_empty() {
        return Err(GatewayError::Auth("Alpaca API key is empty".to_string()));
    }
    let upper = trimmed.to_ascii_uppercase();
    if environment.is_paper() && upper.starts_with("AK") {
        return Err(GatewayError::Auth(
            "refusing live Alpaca key (AK...) in paper mode".to_string(),
        ));
    }
    if environment.is_live() && upper.starts_with("PK") {
        return Err(GatewayError::Auth(
            "refusing paper Alpaca key (PK...) in live mode".to_string(),
        ));
    }
    Ok(())
}

/// Strictly validate an Alpaca Trading v2 base URL against SSRF and paper/live cross-routing.
pub fn validate_alpaca_base_url(
    raw_url: &str,
    environment: ExecutionEnvironment,
    allow_loopback_http: bool,
) -> Result<String, GatewayError> {
    let clean = raw_url.trim().trim_end_matches('/');
    let parsed = Url::parse(clean).map_err(|e| {
        GatewayError::InvalidEndpoint(format!(
            "malformed Alpaca base URL: {}",
            redact_secrets(&e.to_string(), &[])
        ))
    })?;

    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(GatewayError::InvalidEndpoint(
            "Alpaca base URL must not contain userinfo credentials".to_string(),
        ));
    }
    if parsed.query().is_some() || parsed.fragment().is_some() {
        return Err(GatewayError::InvalidEndpoint(
            "Alpaca base URL must not contain query or fragment".to_string(),
        ));
    }
    let path = parsed.path().trim_end_matches('/');
    if !path.is_empty() {
        return Err(GatewayError::InvalidEndpoint(format!(
            "Alpaca base URL must not include a custom path prefix ({path:?})"
        )));
    }
    let host = parsed
        .host_str()
        .ok_or_else(|| GatewayError::InvalidEndpoint("Alpaca base URL missing host".to_string()))?;
    let host_lower = host.to_ascii_lowercase();
    if host_lower.ends_with('.') {
        return Err(GatewayError::InvalidEndpoint(
            "Alpaca base URL host must not end with a trailing dot".to_string(),
        ));
    }

    let expected_host = if environment.is_live() {
        "api.alpaca.markets"
    } else {
        "paper-api.alpaca.markets"
    };

    match parsed.scheme() {
        "https" if host_lower == expected_host => {
            if let Some(port) = parsed.port() {
                if port != 443 {
                    return Err(GatewayError::InvalidEndpoint(format!(
                        "unexpected port {port} on Alpaca HTTPS host"
                    )));
                }
            }
            Ok(format!("https://{expected_host}"))
        }
        "http" if allow_loopback_http && is_strict_loopback(&parsed) => Ok(clean.to_string()),
        other => Err(GatewayError::InvalidEndpoint(format!(
            "untrusted or mismatched Alpaca URL for {} mode (scheme={other:?}, host={host_lower:?}; expected https://{expected_host})",
            environment.as_str()
        ))),
    }
}

/// Zeroizing, prefix-validated Alpaca API credentials with redacted `Debug`.
#[derive(Clone, PartialEq, Eq)]
pub struct AlpacaCredentials {
    api_key: SecretString,
    api_secret: SecretString,
}

impl fmt::Debug for AlpacaCredentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AlpacaCredentials")
            .field("api_key", &self.api_key)
            .field("api_secret", &self.api_secret)
            .finish()
    }
}

impl AlpacaCredentials {
    pub fn new(
        environment: ExecutionEnvironment,
        api_key: impl Into<String>,
        api_secret: impl Into<String>,
    ) -> Result<Self, GatewayError> {
        let key_clean = api_key.into().trim().to_string();
        let sec_clean = api_secret.into().trim().to_string();
        if key_clean.is_empty() || sec_clean.is_empty() {
            return Err(GatewayError::Auth(format!(
                "missing Alpaca api_key or api_secret for {} mode",
                environment.as_str()
            )));
        }
        validate_alpaca_key_prefix(&key_clean, environment)?;
        Ok(Self {
            api_key: SecretString::new(key_clean),
            api_secret: SecretString::new(sec_clean),
        })
    }

    /// Load isolated Alpaca credentials from env (`ALPACA_PAPER_*` vs `ALPACA_LIVE_*`) and check live locks.
    pub fn from_env(
        environment: ExecutionEnvironment,
        env_override: Option<&HashMap<String, String>>,
    ) -> Result<(Self, LiveSafetyLocks), GatewayError> {
        let locks = LiveSafetyLocks {
            allow_live_execution: env_lookup("QUANT_ALLOW_LIVE_EXECUTION", env_override) == "1",
            confirm_live_execution: env_lookup("QUANT_CONFIRM_LIVE_EXECUTION", env_override)
                .eq_ignore_ascii_case("true"),
        };
        locks.validate(environment, environment)?;

        let (key_var, sec_var) = if environment.is_paper() {
            ("ALPACA_PAPER_API_KEY", "ALPACA_PAPER_SECRET_KEY")
        } else {
            ("ALPACA_LIVE_API_KEY", "ALPACA_LIVE_SECRET_KEY")
        };

        let key = env_lookup(key_var, env_override);
        let secret = env_lookup(sec_var, env_override);
        if key.is_empty() || secret.is_empty() {
            return Err(GatewayError::Auth(format!(
                "missing {key_var} and {sec_var} for Alpaca {} mode",
                environment.as_str()
            )));
        }
        let creds = Self::new(environment, key, secret)?;
        Ok((creds, locks))
    }

    #[inline]
    pub fn api_key(&self) -> &str {
        self.api_key.expose_secret()
    }

    #[inline]
    pub fn api_secret(&self) -> &str {
        self.api_secret.expose_secret()
    }
}

/// Complete configuration for [`crate::AlpacaPlugin`].
#[derive(Clone)]
pub struct AlpacaPluginConfig {
    pub plugin_id: String,
    pub environment: ExecutionEnvironment,
    pub credentials: AlpacaCredentials,
    pub base_url: String,
    pub live_locks: LiveSafetyLocks,
    pub allow_loopback_http: bool,
    pub connect_timeout: Duration,
    pub request_timeout: Duration,
}

impl fmt::Debug for AlpacaPluginConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AlpacaPluginConfig")
            .field("plugin_id", &self.plugin_id)
            .field("environment", &self.environment)
            .field("credentials", &self.credentials)
            .field("base_url", &redact_secrets(&self.base_url, &[]))
            .field("live_locks", &self.live_locks)
            .field("allow_loopback_http", &self.allow_loopback_http)
            .finish()
    }
}

impl AlpacaPluginConfig {
    pub fn new(
        environment: ExecutionEnvironment,
        credentials: AlpacaCredentials,
        live_locks: LiveSafetyLocks,
    ) -> Self {
        let base_url = if environment.is_live() {
            ALPACA_LIVE_BASE_URL.to_string()
        } else {
            ALPACA_PAPER_BASE_URL.to_string()
        };
        Self {
            plugin_id: "alpaca".to_string(),
            environment,
            credentials,
            base_url,
            live_locks,
            allow_loopback_http: false,
            connect_timeout: Duration::from_secs(DEFAULT_CONNECT_TIMEOUT_SECS),
            request_timeout: Duration::from_secs(DEFAULT_REQUEST_TIMEOUT_SECS),
        }
    }

    pub fn from_env(
        environment: ExecutionEnvironment,
        env_override: Option<&HashMap<String, String>>,
    ) -> Result<Self, GatewayError> {
        let (credentials, live_locks) = AlpacaCredentials::from_env(environment, env_override)?;
        let cfg = Self::new(environment, credentials, live_locks);
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn with_plugin_id(mut self, plugin_id: impl Into<String>) -> Self {
        self.plugin_id = plugin_id.into();
        self
    }

    /// Override base URL strictly for loopback mock-HTTP testing (`http://127.0.0.1:<port>`).
    pub fn with_loopback_url(mut self, base_url: impl Into<String>) -> Self {
        self.base_url = base_url.into();
        self.allow_loopback_http = true;
        self
    }

    /// Fail-closed validation of live locks, key prefix, timeouts, and SSRF endpoint rules.
    pub fn validate(&self) -> Result<String, GatewayError> {
        self.live_locks.validate(self.environment, self.environment)?;
        validate_alpaca_key_prefix(self.credentials.api_key(), self.environment)?;
        if self.connect_timeout.is_zero() || self.request_timeout.is_zero() {
            return Err(GatewayError::Validation(
                "connect_timeout and request_timeout must be non-zero".to_string(),
            ));
        }
        validate_alpaca_base_url(&self.base_url, self.environment, self.allow_loopback_http)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enforces_pk_vs_ak_key_isolation_and_live_dual_locks() {
        assert!(AlpacaCredentials::new(
            ExecutionEnvironment::Paper,
            "AKLIVEKEY1234567890",
            "secret"
        )
        .is_err());
        assert!(AlpacaCredentials::new(
            ExecutionEnvironment::Live,
            "PKPAPERKEY1234567890",
            "secret"
        )
        .is_err());

        let live_creds = AlpacaCredentials::new(
            ExecutionEnvironment::Live,
            "AKLIVEKEY1234567890",
            "secret",
        )
        .unwrap();

        // Missing lock 1 or lock 2 fails closed.
        let cfg_locked = AlpacaPluginConfig::new(
            ExecutionEnvironment::Live,
            live_creds.clone(),
            LiveSafetyLocks {
                allow_live_execution: true,
                confirm_live_execution: false,
            },
        );
        assert!(matches!(
            cfg_locked.validate(),
            Err(GatewayError::LiveExecutionLocked(_))
        ));

        // Paper endpoint rejected in Live mode.
        let mut cfg_wrong_host = AlpacaPluginConfig::new(
            ExecutionEnvironment::Live,
            live_creds,
            LiveSafetyLocks {
                allow_live_execution: true,
                confirm_live_execution: true,
            },
        );
        cfg_wrong_host.base_url = ALPACA_PAPER_BASE_URL.to_string();
        assert!(matches!(
            cfg_wrong_host.validate(),
            Err(GatewayError::InvalidEndpoint(_))
        ));
    }
}
