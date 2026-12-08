//! Thread-safe [`PluginRegistry`] managing built-in, stdio Protobuf, HTTP Protobuf, and
//! Cloudflare Worker broker plugins.

use crate::contract::{BrokerPlugin, PluginMetadata};
#[cfg(feature = "native")]
use crate::contract::{PluginManifest, PluginTransport};
#[cfg(feature = "native")]
use crate::http_proto::HttpProtobufPlugin;
#[cfg(feature = "native")]
use crate::stdio_proto::StdioProtobufPlugin;
use gateway_core::GatewayError;
#[cfg(feature = "native")]
use gateway_core::SecretString;
use std::collections::BTreeMap;
use std::sync::{Arc, RwLock};

/// Central registry of all active built-in and out-of-process broker plugins.
pub struct PluginRegistry {
    default_plugin_id: RwLock<String>,
    plugins: RwLock<BTreeMap<String, Arc<dyn BrokerPlugin>>>,
}

impl Default for PluginRegistry {
    fn default() -> Self {
        Self::new("papersim")
    }
}

impl PluginRegistry {
    pub fn new(default_plugin_id: impl Into<String>) -> Self {
        Self {
            default_plugin_id: RwLock::new(default_plugin_id.into().trim().to_ascii_lowercase()),
            plugins: RwLock::new(BTreeMap::new()),
        }
    }

    /// Register any [`BrokerPlugin`] implementation.
    pub fn register(&self, plugin: Arc<dyn BrokerPlugin>) -> Result<(), GatewayError> {
        let id = plugin.metadata().id.trim().to_ascii_lowercase();
        if id.is_empty() {
            return Err(GatewayError::PluginProtocol(
                "plugin id must not be empty".to_string(),
            ));
        }
        let mut guard = self
            .plugins
            .write()
            .map_err(|_| GatewayError::PluginProtocol("plugin registry lock poisoned".to_string()))?;
        guard.insert(id, plugin);
        Ok(())
    }

    /// Instantiate and register an external Protobuf plugin directly from a `plugin.json` manifest.
    #[cfg(feature = "native")]
    pub fn register_from_manifest(
        &self,
        manifest: &PluginManifest,
        http_bearer_token: Option<SecretString>,
    ) -> Result<(), GatewayError> {
        manifest.validate()?;
        let plugin: Arc<dyn BrokerPlugin> = match manifest.transport {
            PluginTransport::StdioProtobuf => {
                Arc::new(StdioProtobufPlugin::from_manifest(manifest)?)
            }
            PluginTransport::HttpProtobuf | PluginTransport::CloudflareWorker => {
                Arc::new(HttpProtobufPlugin::from_manifest(manifest, http_bearer_token)?)
            }
            PluginTransport::Builtin => {
                return Err(GatewayError::PluginProtocol(
                    "builtin plugins must be registered directly via `register()`".to_string(),
                ));
            }
        };
        self.register(plugin)
    }

    pub fn set_default_plugin(&self, plugin_id: &str) -> Result<(), GatewayError> {
        let clean = plugin_id.trim().to_ascii_lowercase();
        {
            let guard = self.plugins.read().map_err(|_| {
                GatewayError::PluginProtocol("plugin registry lock poisoned".to_string())
            })?;
            if !guard.contains_key(&clean) {
                return Err(GatewayError::NotFound(format!(
                    "plugin {clean:?} is not registered"
                )));
            }
        }
        let mut def = self.default_plugin_id.write().map_err(|_| {
            GatewayError::PluginProtocol("default plugin lock poisoned".to_string())
        })?;
        *def = clean;
        Ok(())
    }

    pub fn default_plugin_id(&self) -> String {
        self.default_plugin_id
            .read()
            .map(|g| g.clone())
            .unwrap_or_else(|_| "papersim".to_string())
    }

    /// Resolve a specific plugin ID, or fall back to the default active plugin.
    pub fn resolve(&self, requested: Option<&str>) -> Result<Arc<dyn BrokerPlugin>, GatewayError> {
        let target = match requested.map(str::trim).filter(|s| !s.is_empty()) {
            Some(id) => id.to_ascii_lowercase(),
            None => self.default_plugin_id(),
        };
        let guard = self.plugins.read().map_err(|_| {
            GatewayError::PluginProtocol("plugin registry lock poisoned".to_string())
        })?;
        guard.get(&target).cloned().ok_or_else(|| {
            GatewayError::NotFound(format!("broker plugin {target:?} is not registered"))
        })
    }

    /// Return safe, non-secret metadata for every registered plugin.
    pub fn list_metadata(&self) -> Vec<PluginMetadata> {
        let Ok(guard) = self.plugins.read() else {
            return Vec::new();
        };
        guard.values().map(|p| p.metadata()).collect()
    }

    /// Return handles to all registered broker plugins (for background fill watching).
    pub fn list_plugins(&self) -> Vec<Arc<dyn BrokerPlugin>> {
        let Ok(guard) = self.plugins.read() else {
            return Vec::new();
        };
        guard.values().cloned().collect()
    }
}
