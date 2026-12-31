use std::sync::Arc;

use http::header::{AUTHORIZATION, CONTENT_TYPE};
use http::{HeaderMap, HeaderValue, Method, StatusCode};
use serde_json::json;
use url::form_urlencoded::Serializer;

use crate::encoding::{form, to_base64, unique};
use crate::error::{Error, Result};
use crate::issuer::Issuer;
use crate::keys::SigningKey;
use crate::transport::Reply;

const ASSERTION_TYPE: &str = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";
const ASSERTION_LIFETIME: i64 = 60;

#[derive(Clone)]
enum Proof {
    Secret(String),
    Key(Arc<SigningKey>),
}

#[derive(Clone)]
pub struct Credential {
    client_id: String,
    proof: Proof,
}

opaque!(Credential);

impl Credential {
    pub fn secret(client_id: impl Into<String>, secret: impl Into<String>) -> Result<Self> {
        let secret = secret.into();
        if secret.is_empty() {
            return Err(Error::Misuse("the secret of the client is empty".into()));
        }
        Self::new(client_id.into(), Proof::Secret(secret))
    }

    pub fn private_key(client_id: impl Into<String>, key: impl AsRef<str>) -> Result<Self> {
        let key = SigningKey::read(key.as_ref())?;
        Self::new(client_id.into(), Proof::Key(Arc::new(key)))
    }

    fn new(client_id: String, proof: Proof) -> Result<Self> {
        if client_id.is_empty() {
            return Err(Error::Misuse("a credential needs its client ID".into()));
        }
        Ok(Self { client_id, proof })
    }

    pub(crate) async fn post(
        &self,
        issuer: &Issuer,
        address: &str,
        values: &[(&str, &str)],
        mut headers: HeaderMap,
    ) -> Result<Reply> {
        let form = HeaderValue::from_static("application/x-www-form-urlencoded");
        headers.insert(CONTENT_TYPE, form);
        let body = self.authenticate(issuer, values, &mut headers)?;
        let reply = issuer
            .transport
            .send(Method::POST, address, headers, Some(body))
            .await?;
        if reply.status != StatusCode::OK {
            return Err(Error::from(&reply));
        }
        Ok(reply)
    }

    fn authenticate(
        &self,
        issuer: &Issuer,
        values: &[(&str, &str)],
        headers: &mut HeaderMap,
    ) -> Result<String> {
        let mut body = Serializer::new(String::new());
        body.extend_pairs(values);
        match &self.proof {
            Proof::Secret(secret) => {
                let pair = format!("{}:{}", form(&self.client_id), form(secret));
                let value = format!("Basic {}", to_base64(pair));
                headers.insert(AUTHORIZATION, sensitive(&value)?);
            }
            Proof::Key(key) => {
                body.extend_pairs([
                    ("client_id", self.client_id.as_str()),
                    ("client_assertion_type", ASSERTION_TYPE),
                    ("client_assertion", &self.assertion(key, issuer)?),
                ]);
            }
        }
        Ok(body.finish())
    }

    fn assertion(&self, key: &SigningKey, issuer: &Issuer) -> Result<String> {
        let now = issuer.seconds();
        key.sign_assertion(&json!({
            "iss": self.client_id,
            "sub": self.client_id,
            "aud": issuer.name,
            "jti": unique()?,
            "iat": now,
            "exp": now + ASSERTION_LIFETIME,
        }))
    }
}

pub(crate) fn sensitive(value: &str) -> Result<HeaderValue> {
    let mut value = HeaderValue::from_str(value)
        .map_err(|_| Error::Unavailable("a credential does not fit into a header".into()))?;
    value.set_sensitive(true);
    Ok(value)
}
