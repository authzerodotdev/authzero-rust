use http::Method;
use serde::de::DeserializeOwned;
use serde_json::Value;

use crate::credential::Credential;
use crate::error::{Error, Result};
use crate::mcp_servers::McpServers;
use crate::service::{Service, ServiceConfig};

pub const CONSOLE: &str = "https://console.authzero.dev";

pub struct Management {
    service: Service,
    base: String,
}

opaque!(Management);

impl Management {
    pub fn new(credential: Credential) -> Result<Self> {
        Self::with(ServiceConfig::new(CONSOLE, credential))
    }

    pub fn with(config: ServiceConfig) -> Result<Self> {
        let base = format!("{}/api", config.issuer);
        let config = ServiceConfig {
            dpop: true,
            ..config.or(base.clone(), "op:manage")
        };
        Ok(Self {
            service: Service::new(config)?,
            base: format!("{base}/v1"),
        })
    }

    pub async fn call<T: DeserializeOwned>(
        &self,
        method: Method,
        path: &str,
        body: Option<&Value>,
    ) -> Result<T> {
        if !path.starts_with('/') {
            return Err(Error::Misuse(
                "the path has to begin with a slash, such as /applications".into(),
            ));
        }
        let named = path.split(['?', '#']).next().unwrap_or_default();
        if named[1..].split(['/', '\\']).any(hollow) {
            return Err(Error::Misuse(
                "a part of the path cannot be empty or only dots".into(),
            ));
        }
        let address = format!("{}{path}", self.base);
        self.service.call(method, &address, body).await
    }

    pub fn mcp_servers(&self, application: impl Into<String>) -> McpServers<'_> {
        McpServers::new(self, application.into())
    }
}

fn hollow(part: &str) -> bool {
    let part = part.to_ascii_lowercase().replace("%2e", ".");
    matches!(part.as_str(), "" | "." | "..")
}
