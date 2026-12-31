#![allow(dead_code)]

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use authzero::http::Uri;
use authzero::{Clock, Error, Verifier, VerifierConfig};
use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use ring::digest::{SHA256, digest};
use ring::rand::SystemRandom;
use ring::signature::{
    ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, Ed25519KeyPair, KeyPair, RSA_PKCS1_SHA256,
    RSA_PSS_SHA256, RsaKeyPair,
};
use serde_json::{Map, Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

pub const API: &str = "https://api.example.com/v1";
pub const START: u64 = 1_800_000_000;
pub const RSA: &[u8] = include_bytes!("../keys/rsa-2048.der");

pub fn base64(bytes: impl AsRef<[u8]>) -> String {
    STANDARD.encode(bytes)
}

pub fn base64_url(bytes: impl AsRef<[u8]>) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

pub fn hash(text: &str) -> String {
    base64_url(digest(&SHA256, text.as_bytes()))
}

pub fn code<T>(result: Result<T, Error>) -> String {
    match result {
        Ok(_) => String::new(),
        Err(e) => e.code().unwrap_or("another error").to_owned(),
    }
}

enum Pair {
    Ecdsa(Vec<u8>, EcdsaKeyPair),
    Edwards(Ed25519KeyPair),
    Rsa(RsaKeyPair),
}

pub struct Key {
    pair: Pair,
    pub id: &'static str,
    pub algorithm: &'static str,
    pub jwk: Value,
}

pub fn point(pair: &impl KeyPair, curve: &str) -> Value {
    let bytes = &pair.public_key().as_ref()[1..];
    let (x, y) = bytes.split_at(bytes.len() / 2);
    json!({"kty": "EC", "crv": curve, "x": base64_url(x), "y": base64_url(y)})
}

impl Key {
    pub fn new(id: &'static str) -> Self {
        let (by, rng) = (&ECDSA_P256_SHA256_FIXED_SIGNING, SystemRandom::new());
        let der = EcdsaKeyPair::generate_pkcs8(by, &rng).unwrap();
        let pair = EcdsaKeyPair::from_pkcs8(by, der.as_ref(), &rng).unwrap();
        Self {
            jwk: point(&pair, "P-256"),
            pair: Pair::Ecdsa(der.as_ref().to_vec(), pair),
            algorithm: "ES256",
            id,
        }
    }

    pub fn edwards(id: &'static str) -> Self {
        let der = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
        let pair = Ed25519KeyPair::from_pkcs8(der.as_ref()).unwrap();
        let x = base64_url(pair.public_key());
        Self {
            jwk: json!({"kty": "OKP", "crv": "Ed25519", "x": x}),
            pair: Pair::Edwards(pair),
            algorithm: "EdDSA",
            id,
        }
    }

    pub fn rsa(id: &'static str, algorithm: &'static str) -> Self {
        let pair = RsaKeyPair::from_pkcs8(RSA).unwrap();
        let public = ring::rsa::PublicKeyComponents::<Vec<u8>>::from(pair.public());
        Self {
            jwk: json!({"kty": "RSA", "n": base64_url(public.n), "e": base64_url(public.e)}),
            pair: Pair::Rsa(pair),
            algorithm,
            id,
        }
    }

    pub fn pem(&self) -> String {
        match &self.pair {
            Pair::Ecdsa(der, _) => pem(der),
            _ => unreachable!(),
        }
    }

    pub fn thumbprint(&self) -> String {
        let j = &self.jwk;
        hash(&format!(
            r#"{{"crv":{},"kty":{},"x":{},"y":{}}}"#,
            j["crv"], j["kty"], j["x"], j["y"]
        ))
    }

    pub fn published(&self) -> Value {
        with(
            &self.jwk,
            json!({"kid": self.id, "use": "sig", "alg": self.algorithm}),
        )
    }

    pub fn sign(&self, header: Value, claims: &Value) -> String {
        let header = with(&json!({"alg": self.algorithm}), header);
        let message = format!(
            "{}.{}",
            base64_url(header.to_string()),
            base64_url(claims.to_string())
        );
        let (bytes, rng) = (message.as_bytes(), SystemRandom::new());
        let signature = match &self.pair {
            Pair::Ecdsa(_, pair) => pair.sign(&rng, bytes).unwrap().as_ref().to_vec(),
            Pair::Edwards(pair) => pair.sign(bytes).as_ref().to_vec(),
            Pair::Rsa(pair) => {
                let mut out = vec![0; pair.public().modulus_len()];
                let padding: &dyn ring::signature::RsaEncoding = match self.algorithm {
                    "PS256" => &RSA_PSS_SHA256,
                    _ => &RSA_PKCS1_SHA256,
                };
                pair.sign(padding, &rng, bytes, &mut out).unwrap();
                out
            }
        };
        format!("{message}.{}", base64_url(signature))
    }

    pub fn prove(&self, token: &str, at: u64, header: Value, claims: Value) -> String {
        let header = with(&json!({"typ": "dpop+jwt", "jwk": self.jwk}), header);
        let base = json!({
            "htm": "GET", "htu": format!("{API}/invoices"), "jti": unique(), "iat": at, "ath": hash(token),
        });
        self.sign(header, &with(&base, claims))
    }
}

pub fn pem(der: &[u8]) -> String {
    let kind = "PRIVATE KEY";
    let body = base64(der);
    let lines: Vec<_> = body
        .as_bytes()
        .chunks(64)
        .map(String::from_utf8_lossy)
        .collect();
    format!(
        "-----BEGIN {kind}-----\n{}\n-----END {kind}-----\n",
        lines.join("\n")
    )
}

pub fn unique() -> String {
    let id: ring::rand::Random<[u8; 16]> = ring::rand::generate(&SystemRandom::new()).unwrap();
    base64_url(id.expose())
}

pub fn with(base: &Value, change: Value) -> Value {
    let mut out = base.as_object().unwrap().clone();
    for (name, value) in change.as_object().unwrap() {
        match value {
            Value::Null => out.remove(name),
            value => out.insert(name.clone(), value.clone()),
        };
    }
    Value::Object(out)
}

pub fn decode(part: &str) -> Map<String, Value> {
    serde_json::from_slice(&URL_SAFE_NO_PAD.decode(part).unwrap()).unwrap()
}

#[derive(Clone, Default)]
pub struct Received {
    pub method: String,
    pub address: String,
    pub path: String,
    pub headers: HashMap<String, String>,
    pub body: String,
}

impl Received {
    pub fn form(&self) -> HashMap<String, String> {
        url::form_urlencoded::parse(self.body.as_bytes())
            .into_owned()
            .collect()
    }

    pub fn json(&self) -> Value {
        serde_json::from_str(&self.body).unwrap_or_default()
    }

    pub fn basic(&self) -> String {
        let sent = self.headers["authorization"].strip_prefix("Basic ");
        String::from_utf8(STANDARD.decode(sent.unwrap()).unwrap()).unwrap()
    }
}

pub type Reply = (u16, Value);
type Respond = Box<dyn FnMut(&Received) -> Reply + Send>;

pub struct State {
    pub at: Duration,
    pub hits: HashMap<String, usize>,
    pub down: bool,
    pub keys: Vec<Value>,
    pub metadata: Value,
    pub reply: Reply,
    pub respond: Option<Respond>,
    pub last: Received,
    pub location: Option<String>,
}

pub struct FakeIssuer {
    pub url: String,
    pub key: Key,
    pub state: Arc<Mutex<State>>,
}

impl FakeIssuer {
    pub async fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let key = Key::new("one");
        let state = Arc::new(Mutex::new(State {
            at: Duration::from_secs(START),
            hits: HashMap::new(),
            down: false,
            keys: vec![key.published()],
            metadata: json!({
                "issuer": url, "jwks_uri": format!("{url}/keys"), "token_endpoint": format!("{url}/token"),
                "introspection_endpoint": format!("{url}/introspect"),
            }),
            reply: (200, json!({})),
            respond: None,
            last: Received::default(),
            location: None,
        }));
        let shared = state.clone();
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                tokio::spawn(serve(stream, shared.clone()));
            }
        });
        Self { url, key, state }
    }

    pub fn set<T>(&self, change: impl FnOnce(&mut State) -> T) -> T {
        change(&mut self.state.lock().unwrap())
    }

    pub fn pass(&self, seconds: u64) {
        self.set(|s| s.at += Duration::from_secs(seconds));
    }

    pub fn seconds(&self) -> u64 {
        self.set(|s| s.at.as_secs())
    }

    pub fn hits(&self, path: &str) -> usize {
        self.set(|s| s.hits.get(path).copied().unwrap_or_default())
    }

    pub fn last(&self) -> Received {
        self.set(|s| s.last.clone())
    }

    pub fn clock(&self) -> Clock {
        let state = self.state.clone();
        Arc::new(move || UNIX_EPOCH + state.lock().unwrap().at)
    }

    pub fn now(&self) -> SystemTime {
        (self.clock())()
    }

    pub fn claims(&self, change: Value) -> Value {
        let now = self.seconds();
        let claims = json!({
            "iss": self.url, "sub": "user-1", "aud": API, "client_id": "web-app",
            "scope": "invoices:read invoices:write", "jti": "token-1", "iat": now, "exp": now + 3600,
        });
        with(&claims, change)
    }

    pub fn signed(&self, key: &Key, header: Value, change: Value) -> String {
        key.sign(header, &self.claims(change))
    }

    pub fn token(&self, change: Value) -> String {
        self.signed(&self.key, json!({"typ": "at+jwt", "kid": "one"}), change)
    }

    pub fn config(&self) -> VerifierConfig {
        VerifierConfig {
            now: Some(self.clock()),
            ..VerifierConfig::new(&self.url, API)
        }
    }

    pub fn verifier(&self) -> Verifier {
        Verifier::new(self.config()).unwrap()
    }
}

async fn serve(mut stream: TcpStream, state: Arc<Mutex<State>>) {
    let Some(request) = read(&mut stream).await else {
        return;
    };
    let (status, body, location) = {
        let mut s = state.lock().unwrap();
        *s.hits.entry(request.path.clone()).or_default() += 1;
        let (status, body) = answer(&mut s, request);
        (status, body, s.location.clone())
    };
    let body = if body.is_null() {
        String::new()
    } else {
        body.to_string()
    };
    let location = location.map_or(String::new(), |to| format!("location: {to}\r\n"));
    let head = format!(
        "HTTP/1.1 {status} X\r\ncontent-length: {}\r\nretry-after: 7\r\n{location}connection: close\r\n\r\n",
        body.len()
    );
    let _ = stream.write_all((head + &body).as_bytes()).await;
}

fn answer(s: &mut State, request: Received) -> Reply {
    if s.down {
        return (502, Value::Null);
    }
    match request.path.as_str() {
        "/.well-known/oauth-authorization-server" => (200, s.metadata.clone()),
        "/keys" => (200, json!({"keys": s.keys})),
        _ => {
            s.last = request.clone();
            match &mut s.respond {
                Some(respond) => respond(&request),
                None => s.reply.clone(),
            }
        }
    }
}

async fn read(stream: &mut TcpStream) -> Option<Received> {
    let mut raw = Vec::new();
    let end = loop {
        if let Some(at) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
            break at;
        }
        if stream.read_buf(&mut raw).await.ok()? == 0 {
            return None;
        }
    };
    let head = String::from_utf8(raw[..end].to_vec()).ok()?;
    let mut lines = head.split("\r\n");
    let mut first = lines.next()?.split(' ');
    let (method, address) = (first.next()?.to_owned(), first.next()?.to_owned());
    let headers: HashMap<_, _> = lines
        .filter_map(|line| line.split_once(": "))
        .map(|(name, value)| (name.to_lowercase(), value.to_owned()))
        .collect();
    let length: usize = headers
        .get("content-length")
        .map_or(0, |n| n.parse().unwrap());
    while raw.len() < end + 4 + length {
        if stream.read_buf(&mut raw).await.ok()? == 0 {
            return None;
        }
    }
    Some(Received {
        path: address.parse::<Uri>().ok()?.path().to_owned(),
        body: String::from_utf8(raw[end + 4..].to_vec()).ok()?,
        method,
        address,
        headers,
    })
}
