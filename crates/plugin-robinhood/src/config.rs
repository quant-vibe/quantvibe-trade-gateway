//! Robinhood plugin configuration, write-only credentials, SSRF host allowlist, and live safety locks.

use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine;
use ed25519_dalek::{Signer, SigningKey};
use gateway_core::{
    redact_secrets, ExecutionEnvironment, GatewayError, LiveSafetyLocks, SecretString,
};
use std::fmt;
use std::time::Duration;
use url::{Host, Url};

pub const ROBINHOOD_EQUITIES_BASE_URL: &str = "https://api.robinhood.com";
pub const ROBINHOOD_CRYPTO_BASE_URL: &str = "https://trading.robinhood.com";

const ALLOWED_ROBINHOOD_HOSTS: &[&str] = &["api.robinhood.com", "trading.robinhood.com"];

fn is_strict_loopback(url: &Url) -> bool {
    match url.host() {
        Some(Host::Ipv4(ip)) => ip.is_loopback(),
        Some(Host::Ipv6(ip)) => ip.is_loopback(),
        Some(Host::Domain(d)) => d.eq_ignore_ascii_case("localhost"),
        None => false,
    }
}

/// Strictly validate Robinhood API base URL against SSRF rules.
pub fn validate_robinhood_base_url(
    raw_url: &str,
    allow_loopback_http: bool,
) -> Result<String, GatewayError> {
    let clean = raw_url.trim().trim_end_matches('/');
    let parsed = Url::parse(clean).map_err(|e| {
        GatewayError::InvalidEndpoint(format!(
            "malformed Robinhood base URL: {}",
            redact_secrets(&e.to_string(), &[])
        ))
    })?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(GatewayError::InvalidEndpoint(
            "Robinhood base URL must not embed userinfo credentials".to_string(),
        ));
    }
    if parsed.query().is_some() || parsed.fragment().is_some() {
        return Err(GatewayError::InvalidEndpoint(
            "Robinhood base URL must not contain query or fragment".to_string(),
        ));
    }
    let path = parsed.path().trim_end_matches('/');
    if !path.is_empty() {
        return Err(GatewayError::InvalidEndpoint(format!(
            "Robinhood base URL must not include a custom path prefix ({path:?})"
        )));
    }
    let host = parsed
        .host_str()
        .ok_or_else(|| GatewayError::InvalidEndpoint("Robinhood URL missing host".to_string()))?;
    let host_lower = host.to_ascii_lowercase();
    if host_lower.ends_with('.') {
        return Err(GatewayError::InvalidEndpoint(
            "Robinhood host must not end with trailing dot".to_string(),
        ));
    }

    match parsed.scheme() {
        "https" if ALLOWED_ROBINHOOD_HOSTS.contains(&host_lower.as_str()) => {
            if let Some(port) = parsed.port() {
                if port != 443 {
                    return Err(GatewayError::InvalidEndpoint(format!(
                        "unexpected port {port} on Robinhood HTTPS endpoint"
                    )));
                }
            }
            Ok(format!("https://{host_lower}"))
        }
        "http" if allow_loopback_http && is_strict_loopback(&parsed) => Ok(clean.to_string()),
        other => Err(GatewayError::InvalidEndpoint(format!(
            "untrusted Robinhood endpoint (scheme={other:?}, host={host_lower:?})"
        ))),
    }
}

/// Write-only Robinhood authentication material (redacted `Debug`, zeroize-on-drop).
#[derive(Clone, PartialEq, Eq)]
pub enum RobinhoodAuth {
    /// OAuth2 Bearer access token for Robinhood brokerage endpoints.
    OAuthBearer { access_token: SecretString },
    /// Official Robinhood API Key + base64 signing key credential pair.
    ApiKeyPair {
        api_key: SecretString,
        private_key_b64: SecretString,
    },
}

impl fmt::Debug for RobinhoodAuth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::OAuthBearer { .. } => f
                .debug_struct("RobinhoodAuth::OAuthBearer")
                .field("access_token", &"[REDACTED]")
                .finish(),
            Self::ApiKeyPair { .. } => f
                .debug_struct("RobinhoodAuth::ApiKeyPair")
                .field("api_key", &"[REDACTED]")
                .field("private_key_b64", &"[REDACTED]")
                .finish(),
        }
    }
}

impl RobinhoodAuth {
    pub fn oauth(token: impl Into<String>) -> Result<Self, GatewayError> {
        let clean = token.into().trim().to_string();
        if clean.is_empty() {
            return Err(GatewayError::Auth(
                "Robinhood OAuth access_token must not be empty".to_string(),
            ));
        }
        Ok(Self::OAuthBearer {
            access_token: SecretString::new(clean),
        })
    }

    pub fn api_key_pair(
        api_key: impl Into<String>,
        private_key_b64: impl Into<String>,
    ) -> Result<Self, GatewayError> {
        let key = api_key.into().trim().to_string();
        let priv_k = private_key_b64.into().trim().to_string();
        if key.is_empty() || priv_k.is_empty() {
            return Err(GatewayError::Auth(
                "Robinhood api_key and private_key_b64 must both be non-empty".to_string(),
            ));
        }
        // Fail-closed validation: verify `private_key_b64` decodes to a valid 32-byte Ed25519 seed
        // (or 64-byte expanded keypair whose first 32 bytes are the seed).
        let _ = Self::decode_signing_key(&priv_k)?;
        Ok(Self::ApiKeyPair {
            api_key: SecretString::new(key),
            private_key_b64: SecretString::new(priv_k),
        })
    }

    fn decode_signing_key(private_key_b64: &str) -> Result<SigningKey, GatewayError> {
        let decoded = BASE64_STANDARD
            .decode(private_key_b64.trim().as_bytes())
            .map_err(|_| {
                GatewayError::Auth(
                    "Robinhood private_key_b64 is not valid standard base64".to_string(),
                )
            })?;
        let seed: [u8; 32] = match decoded.len() {
            32 => decoded
                .as_slice()
                .try_into()
                .map_err(|_| GatewayError::Auth("invalid Ed25519 seed length".to_string()))?,
            64 => decoded[..32]
                .try_into()
                .map_err(|_| GatewayError::Auth("invalid Ed25519 keypair length".to_string()))?,
            n => {
                return Err(GatewayError::Auth(format!(
                    "Robinhood private_key_b64 must decode to 32-byte Ed25519 seed (got {n} bytes)"
                )));
            }
        };
        Ok(SigningKey::from_bytes(&seed))
    }

    /// Compute Robinhood Ed25519 request signature (`x-signature`) over
    /// `"{api_key}{timestamp}{path}{method}{body}"` for [`RobinhoodAuth::ApiKeyPair`].
    pub fn sign_api_key_request(
        &self,
        timestamp_secs: u64,
        path_and_query: &str,
        method: &str,
        body: &str,
    ) -> Result<Option<(String, String, String)>, GatewayError> {
        let Self::ApiKeyPair {
            api_key,
            private_key_b64,
        } = self
        else {
            return Ok(None);
        };
        let signing_key = Self::decode_signing_key(private_key_b64.expose_secret())?;
        let ts_str = timestamp_secs.to_string();
        let message = format!(
            "{}{}{}{}{}",
            api_key.expose_secret(),
            ts_str,
            path_and_query,
            method.to_ascii_uppercase(),
            body
        );
        let sig = signing_key.sign(message.as_bytes());
        Ok(Some((
            api_key.expose_secret().to_string(),
            ts_str,
            BASE64_STANDARD.encode(sig.to_bytes()),
        )))
    }

    pub fn secret_slices(&self) -> Vec<&str> {
        match self {
            Self::OAuthBearer { access_token } => vec![access_token.expose_secret()],
            Self::ApiKeyPair {
                api_key,
                private_key_b64,
            } => vec![api_key.expose_secret(), private_key_b64.expose_secret()],
        }
    }
}

/// Complete configuration for [`crate::RobinhoodPlugin`].
#[derive(Clone)]
pub struct RobinhoodPluginConfig {
    pub plugin_id: String,
    pub environment: ExecutionEnvironment,
    pub auth: RobinhoodAuth,
    pub base_url: String,
    pub account_number: Option<String>,
    pub live_locks: LiveSafetyLocks,
    pub allow_loopback_http: bool,
    pub connect_timeout: Duration,
    pub request_timeout: Duration,
}

impl fmt::Debug for RobinhoodPluginConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RobinhoodPluginConfig")
            .field("plugin_id", &self.plugin_id)
            .field("environment", &self.environment)
            .field("auth", &self.auth)
            .field("base_url", &redact_secrets(&self.base_url, &[]))
            .field("has_account_number", &self.account_number.is_some())
            .field("live_locks", &self.live_locks)
            .field("allow_loopback_http", &self.allow_loopback_http)
            .finish()
    }
}

impl RobinhoodPluginConfig {
    /// Create a conservative fail-closed live Robinhood configuration.
    pub fn new(
        environment: ExecutionEnvironment,
        auth: RobinhoodAuth,
        live_locks: LiveSafetyLocks,
    ) -> Self {
        Self {
            plugin_id: "robinhood".to_string(),
            environment,
            auth,
            base_url: ROBINHOOD_EQUITIES_BASE_URL.to_string(),
            account_number: None,
            live_locks,
            allow_loopback_http: false,
            connect_timeout: Duration::from_secs(5),
            request_timeout: Duration::from_secs(15),
        }
    }

    pub fn with_plugin_id(mut self, plugin_id: impl Into<String>) -> Self {
        self.plugin_id = plugin_id.into();
        self
    }

    pub fn with_account_number(mut self, account_number: impl Into<String>) -> Self {
        let clean = account_number.into().trim().to_string();
        if !clean.is_empty() {
            self.account_number = Some(clean);
        }
        self
    }

    /// Override base URL strictly for loopback mock-HTTP integration tests.
    pub fn with_loopback_url(mut self, base_url: impl Into<String>) -> Self {
        self.base_url = base_url.into();
        self.allow_loopback_http = true;
        self
    }

    /// Fail-closed validation of live locks, auth material, and SSRF endpoint rules.
    pub fn validate(&self) -> Result<String, GatewayError> {
        self.live_locks
            .validate(self.environment, self.environment)?;
        if self.connect_timeout.is_zero() || self.request_timeout.is_zero() {
            return Err(GatewayError::Validation(
                "connect_timeout and request_timeout must be non-zero".to_string(),
            ));
        }
        validate_robinhood_base_url(&self.base_url, self.allow_loopback_http)
    }
}
