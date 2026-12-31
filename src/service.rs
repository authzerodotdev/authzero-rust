use std::fmt;
use std::time::{Duration, SystemTime};

use http::header::{AUTHORIZATION, CONTENT_TYPE};
use http::{HeaderMap, HeaderValue, Method, StatusCode};
use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_json::Value;
use tokio::sync::Mutex;

use crate::clock::{Clock, LATEST, MINUTE, SECOND, moment};
use crate::credential::{Credential, sensitive};
use crate::error::{Error, Result};
use crate::issuer::Issuer;
use crate::keys::ProofKey;
use crate::token::words;
use crate::transport::parse_url;

const REFRESH_BEFORE: i64 = MINUTE;

pub struct ServiceConfig {
    pub issuer: String,
    pub credential: Credential,
    pub resource: Option<String>,
    pub scopes: Vec<String>,
    pub dpop: bool,
    pub http_client: Option<reqwest::Client>,
    pub now: Option<Clock>,
}

impl ServiceConfig {
    pub fn new(issuer: impl Into<String>, credential: Credential) -> Self {
        Self {
            issuer: issuer.into(),
            credential,
            resource: None,
            scopes: Vec::new(),
            dpop: false,
            http_client: None,
            now: None,
        }
    }

    pub(crate) fn or(mut self, resource: String, scope: &str) -> Self {
        self.resource.get_or_insert(resource);
        if self.scopes.is_empty() {
            self.scopes.push(scope.to_owned());
        }
        self
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Scheme {
    Bearer,
    Dpop,
}

impl Scheme {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Bearer => "Bearer",
            Self::Dpop => "DPoP",
        }
    }
}

impl fmt::Display for Scheme {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Clone)]
#[non_exhaustive]
pub struct AccessToken {
    pub value: String,
    pub scheme: Scheme,
    pub scopes: Vec<String>,
    pub expires_at: SystemTime,
}

struct Kept {
    token: AccessToken,
    until: i64,
}

pub struct Service {
    issuer: Issuer,
    credential: Credential,
    resource: Option<String>,
    scopes: Vec<String>,
    key: Option<ProofKey>,
    kept: Mutex<Option<Kept>>,
}

opaque!(ServiceConfig, AccessToken, Service);

#[derive(Deserialize)]
struct Granted {
    access_token: String,
    token_type: String,
    expires_in: f64,
    scope: Option<String>,
}

impl Service {
    pub fn new(config: ServiceConfig) -> Result<Self> {
        Ok(Self {
            issuer: Issuer::new(config.issuer, config.http_client, config.now)?,
            credential: config.credential,
            resource: config.resource,
            scopes: config.scopes,
            key: config.dpop.then(ProofKey::fresh).transpose()?,
            kept: Mutex::default(),
        })
    }

    pub async fn token(&self) -> Result<AccessToken> {
        self.get(None).await
    }

    async fn get(&self, refused: Option<&str>) -> Result<AccessToken> {
        let mut kept = self.kept.lock().await;
        let now = self.issuer.millis();
        let usable = |k: &&Kept| now < k.until && Some(k.token.value.as_str()) != refused;
        if let Some(kept) = kept.as_ref().filter(usable) {
            return Ok(kept.token.clone());
        }
        *kept = None;
        let fresh = self.ask().await?;
        Ok(kept.insert(fresh).token.clone())
    }

    async fn ask(&self) -> Result<Kept> {
        let address = self.issuer.endpoint("token_endpoint").await?;
        let scope = self.scopes.join(" ");
        let mut form = vec![("grant_type", "client_credentials")];
        if let Some(resource) = &self.resource {
            form.push(("resource", resource));
        }
        if !scope.is_empty() {
            form.push(("scope", &scope));
        }
        let now = self.issuer.millis();
        let mut headers = HeaderMap::new();
        self.prove(&mut headers, &Method::POST, &address, None)?;
        let reply = self
            .credential
            .post(&self.issuer, &address, &form, headers)
            .await?;
        reply
            .json()
            .and_then(|granted| self.usable(granted, now))
            .ok_or_else(|| {
                Error::Unavailable("the token endpoint answered without a usable token".into())
            })
    }

    fn usable(&self, granted: Granted, now: i64) -> Option<Kept> {
        let scheme = match self.key {
            Some(_) => Scheme::Dpop,
            None => Scheme::Bearer,
        };
        let good = !granted.access_token.is_empty()
            && HeaderValue::from_str(&granted.access_token).is_ok()
            && granted.token_type.eq_ignore_ascii_case(scheme.as_str())
            && (0.0..LATEST).contains(&granted.expires_in);
        if !good {
            return None;
        }
        let lifetime = granted.expires_in as i64 * SECOND;
        let begins = moment(now / SECOND)? + Duration::from_millis((now % SECOND) as u64);
        Some(Kept {
            token: AccessToken {
                value: granted.access_token,
                scheme,
                scopes: words(granted.scope.as_deref().unwrap_or_default()),
                expires_at: begins.checked_add(Duration::from_millis(lifetime as u64))?,
            },
            until: now + lifetime - REFRESH_BEFORE.min(lifetime / 5),
        })
    }

    fn prove(
        &self,
        headers: &mut HeaderMap,
        method: &Method,
        address: &str,
        token: Option<&str>,
    ) -> Result<()> {
        if let Some(key) = &self.key {
            let address = parse_url(address)?;
            let proof = key.prove(method.as_str(), &address, token, self.issuer.seconds())?;
            headers.insert("dpop", sensitive(&proof)?);
        }
        Ok(())
    }

    pub async fn headers(&self, method: &Method, address: &str) -> Result<HeaderMap> {
        self.authorize(method, address, None)
            .await
            .map(|(headers, _)| headers)
    }

    async fn authorize(
        &self,
        method: &Method,
        address: &str,
        refused: Option<&str>,
    ) -> Result<(HeaderMap, String)> {
        let token = self.get(refused).await?;
        let mut headers = HeaderMap::new();
        let value = format!("{} {}", token.scheme, token.value);
        headers.insert(AUTHORIZATION, sensitive(&value)?);
        self.prove(&mut headers, method, address, Some(&token.value))?;
        Ok((headers, token.value))
    }

    pub async fn call<T: DeserializeOwned>(
        &self,
        method: Method,
        address: &str,
        body: Option<&Value>,
    ) -> Result<T> {
        let body = body.map(Value::to_string);
        let send = async |refused: Option<&str>| {
            let (mut headers, token) = self.authorize(&method, address, refused).await?;
            if body.is_some() {
                headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
            }
            let sent = self
                .issuer
                .transport
                .send(method.clone(), address, headers, body.clone());
            Ok::<_, Error>((sent.await?, token))
        };
        let (mut reply, token) = send(None).await?;
        if reply.status == StatusCode::UNAUTHORIZED {
            (reply, _) = send(Some(&token)).await?;
        }
        if !reply.status.is_success() {
            return Err(Error::from(&reply));
        }
        let read = if reply.body.is_empty() {
            serde_json::from_value(Value::Null).ok()
        } else {
            reply.json()
        };
        read.ok_or_else(|| Error::Unavailable("the answer is not the expected JSON".into()))
    }
}
