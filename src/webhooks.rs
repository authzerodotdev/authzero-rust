use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use http::header::ALLOW;
use http::{HeaderMap, Method, StatusCode};
use ring::hmac;
use ring::signature::{ED25519, UnparsedPublicKey};
use serde::Deserialize;
use serde_json::Value;
use tokio::runtime::Handle;

use crate::answer::Answer;
use crate::clock::{Clock, SECOND, clock_or_system, millis};
use crate::encoding::from_base64;
use crate::error::{Code, Error, Result, refuse};
use crate::issuer::{KeySet, KeySource};
use crate::keys::{Algorithm, Jwk};
use crate::store::{MemoryStore, SeenStore};
use crate::transport::{Transport, only, parse_address};

const TOLERANCE: i64 = 300;
const REMEMBERED: Duration = Duration::from_secs(73 * 3600);
const MAX_DELIVERY: usize = 1 << 20;
const MIN_SECRET: usize = 16;

#[derive(Default)]
pub struct WebhooksConfig {
    pub keys: Vec<String>,
    pub key_set: Option<String>,
    pub seen: Option<Arc<dyn SeenStore>>,
    pub http_client: Option<reqwest::Client>,
    pub now: Option<Clock>,
}

#[derive(Clone, Debug, Deserialize)]
#[non_exhaustive]
pub struct Event {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub source: String,
    #[serde(default, rename = "type")]
    pub kind: String,
    pub subject: Option<String>,
    #[serde(default)]
    pub time: String,
    #[serde(rename = "applicationid")]
    pub application: Option<String>,
    #[serde(rename = "orgid")]
    pub tenant: Option<String>,
    pub sequence: Option<i64>,
    #[serde(default)]
    pub data: Value,
}

enum Key {
    Secret(hmac::Key),
    Public(Vec<u8>),
}

impl Key {
    fn read(text: &str) -> Option<Self> {
        if let Some(encoded) = text.strip_prefix("whsec_") {
            let bytes = from_base64(encoded).filter(|b| b.len() >= MIN_SECRET)?;
            return Some(Self::Secret(hmac::Key::new(hmac::HMAC_SHA256, &bytes)));
        }
        from_base64(text.strip_prefix("whpk_")?)
            .filter(|b| b.len() == 32)
            .map(Self::Public)
    }

    fn fits(&self, message: &[u8], signature: &Signature) -> bool {
        match (self, signature) {
            (Self::Secret(key), Signature::Shared(tag)) => hmac::verify(key, message, tag).is_ok(),
            (Self::Public(key), Signature::Public(signature)) => {
                UnparsedPublicKey::new(&ED25519, key)
                    .verify(message, signature)
                    .is_ok()
            }
            _ => false,
        }
    }
}

enum Signature {
    Shared(Vec<u8>),
    Public(Vec<u8>),
}

impl Signature {
    fn read(text: &str) -> Option<Self> {
        let (version, encoded) = text.split_once(',')?;
        let bytes = from_base64(encoded)?;
        match version {
            "v1" => Some(Self::Shared(bytes)),
            "v1a" => Some(Self::Public(bytes)),
            _ => None,
        }
    }
}

pub struct Webhooks {
    keys: Vec<Key>,
    published: Option<KeySet>,
    seen: Arc<dyn SeenStore>,
    now: Clock,
}

opaque!(WebhooksConfig, Webhooks);

impl Webhooks {
    pub fn new(config: WebhooksConfig) -> Result<Self> {
        let now = clock_or_system(config.now);
        let keys: Option<Vec<_>> = config.keys.iter().map(|k| Key::read(k)).collect();
        let keys = keys.ok_or_else(|| {
            Error::Misuse("the key of a webhook begins with whsec_ or whpk_".into())
        })?;
        if keys.is_empty() && config.key_set.is_none() {
            return Err(Error::Misuse(
                "webhooks need a key or the address of a key set".into(),
            ));
        }
        let published = match config.key_set {
            Some(address) => {
                parse_address("the key set", &address)?;
                let transport = Transport::new(config.http_client)?;
                let source = KeySource::Address(address);
                Some(KeySet::new(source, transport, now.clone()))
            }
            None => None,
        };
        Ok(Self {
            keys,
            published,
            seen: config
                .seen
                .unwrap_or_else(|| Arc::new(MemoryStore::new(Some(now.clone())))),
            now,
        })
    }

    pub async fn verify(&self, headers: &HeaderMap, body: &[u8]) -> Result<()> {
        self.claim(headers, body).await.map(Claimed::keep)
    }

    async fn claim(&self, headers: &HeaderMap, body: &[u8]) -> Result<Claimed> {
        let id = only(headers, "webhook-id").unwrap_or_default();
        let timestamp = only(headers, "webhook-timestamp").unwrap_or_default();
        let digits =
            (1..=12).contains(&timestamp.len()) && timestamp.bytes().all(|b| b.is_ascii_digit());
        let sent = timestamp.parse::<i64>().ok().filter(|_| digits);
        let Some(sent) = sent.filter(|_| !id.is_empty()) else {
            return Err(refuse(Code::BadSignature, "a header is missing"));
        };
        let now = (self.now)();
        let seconds = millis(now) / SECOND;
        if sent < seconds - TOLERANCE {
            let reason = "it was signed more than 5 minutes ago";
            return Err(refuse(Code::TimestampTooOld, reason));
        }
        if sent > seconds + TOLERANCE {
            let reason = "it was signed in the future";
            return Err(refuse(Code::TimestampTooNew, reason));
        }
        let message = [format!("{id}.{timestamp}.").as_bytes(), body].concat();
        let signature = only(headers, "webhook-signature").unwrap_or_default();
        if !self.signed(&message, signature).await? {
            return Err(refuse(Code::BadSignature, "no signature fits a key"));
        }
        let id = format!("webhook:{id}");
        match self.seen.add(&id, now + REMEMBERED).await {
            Ok(true) => Ok(Claimed {
                seen: self.seen.clone(),
                id: Some(id),
            }),
            Ok(false) => Err(refuse(Code::DuplicateId, "it arrived before")),
            Err(e) => Err(Error::Unavailable(format!(
                "the store of events failed: {e}"
            ))),
        }
    }

    async fn signed(&self, message: &[u8], sent: &str) -> Result<bool> {
        let signatures: Vec<_> = sent.split(' ').filter_map(Signature::read).collect();
        let fits = |key: &Key| signatures.iter().any(|s| key.fits(message, s));
        if self.keys.iter().any(fits) {
            return Ok(true);
        }
        let public: Vec<_> = signatures
            .iter()
            .filter_map(|s| match s {
                Signature::Public(bytes) => Some(bytes),
                Signature::Shared(_) => None,
            })
            .collect();
        let Some(published) = self.published.as_ref().filter(|_| !public.is_empty()) else {
            return Ok(false);
        };
        let fits = |key: &Jwk| {
            let signed = |s: &&Vec<u8>| key.verifies(Algorithm::EdDsa, message, s);
            key.signs() && public.iter().any(signed)
        };
        let found = published
            .find(|keys| keys.iter().any(fits).then_some(()))
            .await?;
        Ok(found.is_some())
    }

    pub async fn receive<F, E>(
        &self,
        method: &Method,
        headers: &HeaderMap,
        body: &[u8],
        handle: impl FnOnce(Event) -> F,
    ) -> Answer
    where
        F: Future<Output = Result<(), E>>,
    {
        if method != Method::POST {
            return Answer::empty(StatusCode::METHOD_NOT_ALLOWED).with(ALLOW, "POST");
        }
        if body.len() > MAX_DELIVERY {
            return Answer::empty(StatusCode::BAD_REQUEST);
        }
        let claimed = match self.claim(headers, body).await {
            Ok(claimed) => claimed,
            Err(Error::Refusal(r)) if r.code == Code::DuplicateId => {
                return Answer::empty(StatusCode::NO_CONTENT);
            }
            Err(Error::Refusal(_)) => return Answer::empty(StatusCode::UNAUTHORIZED),
            Err(_) => return Answer::empty(StatusCode::SERVICE_UNAVAILABLE),
        };
        let done = match serde_json::from_slice(body) {
            Ok(event) => handle(event).await.is_ok(),
            Err(_) => false,
        };
        if done {
            claimed.keep();
            return Answer::empty(StatusCode::NO_CONTENT);
        }
        claimed.forget().await;
        Answer::empty(StatusCode::INTERNAL_SERVER_ERROR)
    }
}

struct Claimed {
    seen: Arc<dyn SeenStore>,
    id: Option<String>,
}

impl Claimed {
    fn keep(mut self) {
        self.id = None;
    }

    async fn forget(mut self) {
        if let Some(id) = &self.id {
            let _ = self.seen.remove(id).await;
        }
        self.id = None;
    }
}

impl Drop for Claimed {
    fn drop(&mut self) {
        if let (Some(id), Ok(runtime)) = (self.id.take(), Handle::try_current()) {
            let seen = self.seen.clone();
            runtime.spawn(async move { seen.remove(&id).await });
        }
    }
}
