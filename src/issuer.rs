use std::sync::Arc;

use http::StatusCode;
use serde_json::{Map, Value};
use tokio::sync::Mutex;
use url::Url;

use crate::clock::{Clock, MINUTE, SECOND, clock_or_system, millis};
use crate::error::{Error, Result};
use crate::keys::Jwk;
use crate::transport::{Transport, parse_address};

const METADATA_FRESH: i64 = 60 * MINUTE;
const KEYS_FRESH: i64 = 5 * MINUTE;
const KEYS_USABLE: i64 = 60 * MINUTE;
const KEYS_INTERVAL: i64 = MINUTE;
const KEYS_RETRY: i64 = 5 * SECOND;
const MAX_KEYS: usize = 100;

struct Metadata {
    members: Map<String, Value>,
    loaded: i64,
}

pub(crate) struct Issuer {
    pub name: String,
    pub transport: Transport,
    url: Url,
    now: Clock,
    metadata: Mutex<Option<Metadata>>,
}

impl Issuer {
    pub fn new(name: String, client: Option<reqwest::Client>, now: Option<Clock>) -> Result<Self> {
        let url = parse_address("the issuer", &name)?;
        if url.query().is_some() || name.ends_with('/') {
            return Err(Error::Misuse(
                "the issuer is the address of the application without a slash at the end".into(),
            ));
        }
        Ok(Self {
            name,
            url,
            transport: Transport::new(client)?,
            now: clock_or_system(now),
            metadata: Mutex::new(None),
        })
    }

    pub fn clock(&self) -> Clock {
        self.now.clone()
    }

    pub fn millis(&self) -> i64 {
        millis((self.now)())
    }

    pub fn seconds(&self) -> i64 {
        self.millis() / SECOND
    }

    pub async fn endpoint(&self, member: &str) -> Result<String> {
        let mut kept = self.metadata.lock().await;
        let metadata = match kept.take() {
            Some(m) if self.millis() - m.loaded < METADATA_FRESH => kept.insert(m),
            _ => kept.insert(self.load().await?),
        };
        endpoint_of(&metadata.members, member, &self.url)
    }

    async fn load(&self) -> Result<Metadata> {
        let origin = self.url.origin().ascii_serialization();
        let path = self.url.path().trim_end_matches('/');
        let address = format!("{origin}/.well-known/oauth-authorization-server{path}");
        let mut reply = self.transport.get(&address).await?;
        if reply.status == StatusCode::NOT_FOUND {
            let address = format!("{}/.well-known/openid-configuration", self.name);
            reply = self.transport.get(&address).await?;
        }
        let members = reply.json::<Map<String, Value>>();
        let Some(members) = members.filter(|_| reply.status == StatusCode::OK) else {
            return Err(Error::Unavailable(format!(
                "{} answered {} and no metadata",
                self.name,
                reply.status.as_u16()
            )));
        };
        if members.get("issuer").and_then(Value::as_str) != Some(&self.name) {
            return Err(Error::Unavailable(format!(
                "the metadata at {} belongs to another issuer",
                self.name
            )));
        }
        Ok(Metadata {
            members,
            loaded: self.millis(),
        })
    }
}

fn endpoint_of(metadata: &Map<String, Value>, member: &str, issuer: &Url) -> Result<String> {
    let address = metadata.get(member).and_then(Value::as_str);
    parse_address("the address", address.unwrap_or_default())
        .ok()
        .filter(|url| url.scheme() == "https" || issuer.scheme() != "https")
        .map(String::from)
        .ok_or_else(|| {
            Error::Unavailable(format!("{member} of the issuer has to be an https address"))
        })
}

pub(crate) enum KeySource {
    Issuer(Arc<Issuer>),
    Address(String),
}

#[derive(Default)]
struct Kept {
    keys: Option<Vec<Jwk>>,
    loaded: i64,
    tried: Option<i64>,
    failure: Option<Error>,
}

pub(crate) struct KeySet {
    source: KeySource,
    transport: Transport,
    now: Clock,
    kept: Mutex<Kept>,
}

impl KeySet {
    pub fn new(source: KeySource, transport: Transport, now: Clock) -> Self {
        Self {
            source,
            transport,
            now,
            kept: Mutex::default(),
        }
    }

    pub async fn find<T>(&self, matches: impl Fn(&[Jwk]) -> Option<T>) -> Result<Option<T>> {
        let mut kept = self.kept.lock().await;
        let now = millis((self.now)());
        let fresh = kept
            .keys
            .as_deref()
            .filter(|_| now - kept.loaded < KEYS_FRESH);
        if let Some(found) = fresh.and_then(&matches) {
            return Ok(Some(found));
        }
        let wait = if fresh.is_some() {
            KEYS_INTERVAL
        } else {
            KEYS_RETRY
        };
        if kept.tried.is_none_or(|tried| now - tried >= wait) {
            let loaded = self.load().await;
            kept.tried = Some(now);
            match loaded {
                Ok(keys) => {
                    kept.keys = Some(keys);
                    kept.loaded = now;
                    kept.failure = None;
                }
                Err(e) => kept.failure = Some(e),
            }
        }
        match &kept.keys {
            Some(keys) if now - kept.loaded < KEYS_USABLE => Ok(matches(keys)),
            _ => Err(kept
                .failure
                .clone()
                .unwrap_or_else(|| Error::Unavailable("the keys are too old".into()))),
        }
    }

    async fn load(&self) -> Result<Vec<Jwk>> {
        let address = match &self.source {
            KeySource::Issuer(issuer) => issuer.endpoint("jwks_uri").await?,
            KeySource::Address(address) => address.clone(),
        };
        let reply = self.transport.get(&address).await?;
        let mut body = reply.json::<Map<String, Value>>().unwrap_or_default();
        match body.remove("keys") {
            Some(Value::Array(keys))
                if reply.status == StatusCode::OK && keys.len() <= MAX_KEYS =>
            {
                Ok(keys
                    .into_iter()
                    .filter_map(|key| serde_json::from_value(key).ok())
                    .collect())
            }
            _ => Err(Error::Unavailable(format!(
                "{address} answered {} and no key set",
                reply.status.as_u16()
            ))),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn endpoints_are_as_safe_as_the_issuer() {
        let metadata = |address: &str| Map::from_iter([("jwks_uri".to_owned(), address.into())]);
        for (issuer, address, good) in [
            ("https://a.example", "https://keys.example/k", true),
            ("https://a.example", "http://keys.example/k", false),
            ("https://a.example", "http://127.0.0.1/k", false),
            ("https://a.example", "https://b:c@keys.example/k", false),
            ("https://a.example", "", false),
            ("http://localhost", "http://127.0.0.1/k", true),
        ] {
            let found = endpoint_of(&metadata(address), "jwks_uri", &Url::parse(issuer).unwrap());
            assert_eq!(found.is_ok(), good, "{issuer} {address}");
        }
    }
}
