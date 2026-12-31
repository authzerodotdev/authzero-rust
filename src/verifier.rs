use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use http::header::{ACCESS_CONTROL_ALLOW_ORIGIN, ALLOW, AUTHORIZATION, WWW_AUTHENTICATE};
use http::uri::Uri;
use http::{HeaderMap, HeaderValue, Method, StatusCode};
use serde_json::{Map, Value, json};
use url::Url;

use crate::answer::Answer;
use crate::clock::{Clock, SECOND, millis, moment};
use crate::credential::Credential;
use crate::encoding::hash;
use crate::error::{Code, Error, Refusal, Result, refuse};
use crate::issuer::{Issuer, KeySet, KeySource};
use crate::keys::{Algorithm, Jwk, Jwt, MAX_TOKEN};
use crate::store::{MemoryStore, SeenStore, locked};
use crate::token::{Claims, Expected, Token, invalid};
use crate::transport::{only, parse_address};

const ANSWER_KEPT: i64 = 10 * SECOND;
const MAX_ANSWERS: usize = 10_000;
const PROOF_MAX_AGE: i64 = 60;
const PROOF_MAX_ID: usize = 200;
const DPOP: &str = "dpop";

pub struct VerifierConfig {
    pub issuer: String,
    pub audience: String,
    pub scopes: Vec<String>,
    pub algorithms: Vec<Algorithm>,
    pub require_dpop: bool,
    pub credential: Option<Credential>,
    pub proofs: Option<Arc<dyn SeenStore>>,
    pub http_client: Option<reqwest::Client>,
    pub now: Option<Clock>,
}

impl VerifierConfig {
    pub fn new(issuer: impl Into<String>, audience: impl Into<String>) -> Self {
        Self {
            issuer: issuer.into(),
            audience: audience.into(),
            scopes: Vec::new(),
            algorithms: vec![Algorithm::Es256, Algorithm::Rs256],
            require_dpop: false,
            credential: None,
            proofs: None,
            http_client: None,
            now: None,
        }
    }
}

struct Introspected {
    token: Option<Token>,
    until: i64,
}

pub struct Verifier {
    issuer: Arc<Issuer>,
    keys: KeySet,
    audience: String,
    origin: Url,
    metadata_path: String,
    scopes: Vec<String>,
    algorithms: Vec<Algorithm>,
    require_dpop: bool,
    credential: Option<Credential>,
    proofs: Arc<dyn SeenStore>,
    answers: Mutex<HashMap<String, Introspected>>,
}

opaque!(VerifierConfig, Verifier);

impl Verifier {
    pub fn new(config: VerifierConfig) -> Result<Self> {
        let issuer = Arc::new(Issuer::new(config.issuer, config.http_client, config.now)?);
        let origin = parse_address("the audience", &config.audience)?;
        if config.algorithms.is_empty() {
            return Err(Error::Misuse(
                "a verifier needs at least one algorithm".into(),
            ));
        }
        let path = origin.path();
        let path = path.strip_suffix('/').unwrap_or(path);
        Ok(Self {
            keys: KeySet::new(
                KeySource::Issuer(issuer.clone()),
                issuer.transport.clone(),
                issuer.clock(),
            ),
            proofs: config
                .proofs
                .unwrap_or_else(|| Arc::new(MemoryStore::new(Some(issuer.clock())))),
            metadata_path: format!("/.well-known/oauth-protected-resource{path}"),
            audience: config.audience,
            scopes: config.scopes,
            algorithms: config.algorithms,
            require_dpop: config.require_dpop,
            credential: config.credential,
            answers: Mutex::default(),
            issuer,
            origin,
        })
    }

    pub fn audience(&self) -> &str {
        &self.audience
    }

    pub fn metadata_path(&self) -> &str {
        &self.metadata_path
    }

    pub async fn verify(&self, token: &str, scopes: &[&str]) -> Result<Token> {
        self.check(token, scopes)
            .await
            .map_err(|e| needing(e, scopes, false))
    }

    async fn check(&self, token: &str, scopes: &[&str]) -> Result<Token> {
        let read = self.read(token).await?;
        if read.key_thumbprint.is_some() || self.require_dpop {
            return Err(unproved(
                "the token needs a proof, so the whole request has to be checked",
            ));
        }
        allowed(read, scopes)
    }

    pub async fn verify_request(
        &self,
        method: &Method,
        address: &Uri,
        headers: &HeaderMap,
        scopes: &[&str],
    ) -> Result<Token> {
        self.check_request(method, address, headers, scopes)
            .await
            .map_err(|e| needing(e, scopes, names_dpop(headers)))
    }

    async fn check_request(
        &self,
        method: &Method,
        address: &Uri,
        headers: &HeaderMap,
        scopes: &[&str],
    ) -> Result<Token> {
        let (dpop, token) = presented(headers)?;
        let read = self.read(token).await?;
        if read.key_thumbprint.is_some() != dpop {
            return Err(invalid("the scheme does not fit the token"));
        }
        match &read.key_thumbprint {
            Some(bound) => {
                self.prove(method, address, headers, token, bound).await?;
            }
            None if self.require_dpop => {
                return Err(invalid("the token is not bound to a key"));
            }
            None => {}
        }
        allowed(read, scopes)
    }

    pub fn refusal(&self, error: &Error) -> Answer {
        let answer = |status, code: &str| {
            Answer::json(status, "no-store", json!({ "error": code }).to_string())
        };
        let Error::Refusal(refusal) = error else {
            return answer(StatusCode::SERVICE_UNAVAILABLE, "temporarily_unavailable");
        };
        let status = match refusal.code {
            Code::InsufficientScope => StatusCode::FORBIDDEN,
            _ => StatusCode::UNAUTHORIZED,
        };
        let mut answer = answer(status, refusal.code.as_str());
        if let Ok(challenge) = HeaderValue::from_str(&self.challenge(refusal)) {
            answer.headers.insert(WWW_AUTHENTICATE, challenge);
        }
        answer
    }

    fn challenge(&self, refusal: &Refusal) -> String {
        let dpop = self.require_dpop || refusal.dpop || refusal.code == Code::InvalidDpopProof;
        let mut params = Vec::new();
        if dpop {
            params.push(format!("algs=\"{}\"", Algorithm::names().join(" ")));
        }
        if refusal.code != Code::MissingToken {
            params.push(format!("error=\"{}\"", refusal.code));
        }
        let scopes: Vec<_> = refusal.scopes.iter().map(String::as_str).collect();
        if !scopes.is_empty() && scopes.iter().all(|s| is_scope(s)) {
            params.push(format!("scope=\"{}\"", scopes.join(" ")));
        }
        let origin = self.origin.origin().ascii_serialization();
        params.push(format!(
            "resource_metadata=\"{origin}{}\"",
            self.metadata_path
        ));
        let scheme = if dpop { "DPoP" } else { "Bearer" };
        format!("{scheme} {}", params.join(", "))
    }

    pub fn metadata(&self) -> Value {
        let mut document = json!({
            "resource": self.audience,
            "authorization_servers": [self.issuer.name],
            "bearer_methods_supported": ["header"],
            "dpop_signing_alg_values_supported": Algorithm::names(),
        });
        if !self.scopes.is_empty() {
            document["scopes_supported"] = json!(self.scopes);
        }
        if self.require_dpop {
            document["dpop_bound_access_tokens_required"] = true.into();
        }
        document
    }

    pub fn serve_metadata(&self, method: &Method) -> Answer {
        let body = match *method {
            Method::GET => self.metadata().to_string(),
            Method::HEAD => String::new(),
            _ => return Answer::empty(StatusCode::METHOD_NOT_ALLOWED).with(ALLOW, "GET, HEAD"),
        };
        Answer::json(StatusCode::OK, "max-age=300", body).with(ACCESS_CONTROL_ALLOW_ORIGIN, "*")
    }

    async fn read(&self, token: &str) -> Result<Token> {
        if token.is_empty() {
            return Err(invalid("it is not a signed JWT"));
        }
        if !Jwt::looks_like(token) {
            return self.introspect(token).await;
        }
        let jwt = Jwt::parse(token).ok_or_else(|| invalid("it is not a signed JWT"))?;
        if !jwt.is("at+jwt") {
            return Err(invalid("it is not an access token"));
        }
        let algorithm = jwt
            .algorithm()
            .filter(|a| self.algorithms.contains(a))
            .ok_or_else(|| invalid("the algorithm is not allowed"))?;
        let id = jwt.header.get("kid").and_then(Value::as_str);
        let id = id
            .filter(|id| !id.is_empty())
            .ok_or_else(|| invalid("the token names no key"))?;
        let named = |k: &&Jwk| k.kid.as_deref() == Some(id) && k.signs();
        let key = self
            .keys
            .find(|keys| keys.iter().find(named).cloned())
            .await?
            .ok_or_else(|| invalid("the key of the token is unknown"))?;
        let fits = key.alg.as_deref().is_none_or(|a| a == algorithm.as_str());
        if !fits || !jwt.signed_by(&key) {
            return Err(invalid("the signature is not valid"));
        }
        self.expected(true).check(jwt.claims)
    }

    fn expected(&self, signed: bool) -> Expected<'_> {
        Expected {
            issuer: &self.issuer.name,
            audience: &self.audience,
            now: self.issuer.millis(),
            signed,
        }
    }

    async fn introspect(&self, token: &str) -> Result<Token> {
        let inactive = || invalid("it is not active");
        let credential = self
            .credential
            .as_ref()
            .filter(|_| token.len() <= MAX_TOKEN)
            .ok_or_else(|| invalid("it is not a signed JWT"))?;
        let now = self.issuer.millis();
        let id = hash(token);
        if let Some(kept) = locked(&self.answers).get(&id).filter(|a| now < a.until) {
            return kept.token.clone().ok_or_else(inactive);
        }
        let address = self.issuer.endpoint("introspection_endpoint").await?;
        let form = [("token", token), ("token_type_hint", "access_token")];
        let reply = credential
            .post(&self.issuer, &address, &form, HeaderMap::new())
            .await?;
        let said = reply.json::<Map<String, Value>>().unwrap_or_default();
        let answer = match said.get("active").and_then(Value::as_bool) {
            Some(true) => Some(self.expected(false).check(said)?),
            Some(false) => None,
            None => {
                return Err(Error::Unavailable(
                    "the token could not be introspected".into(),
                ));
            }
        };
        let ends = answer.as_ref().map_or(i64::MAX, |t| millis(t.expires_at));
        self.keep(id, answer.clone(), now, ends.min(now + ANSWER_KEPT));
        answer.ok_or_else(inactive)
    }

    fn keep(&self, id: String, token: Option<Token>, now: i64, until: i64) {
        let mut answers = locked(&self.answers);
        if answers.len() >= MAX_ANSWERS {
            answers.retain(|_, old| now < old.until);
        }
        if answers.len() >= MAX_ANSWERS {
            answers.clear();
        }
        answers.insert(id, Introspected { token, until });
    }

    async fn prove(
        &self,
        method: &Method,
        address: &Uri,
        headers: &HeaderMap,
        token: &str,
        bound: &str,
    ) -> Result<()> {
        let sent = only(headers, DPOP)
            .filter(|proof| !proof.contains(','))
            .ok_or_else(|| unproved("the request needs exactly one proof"))?;
        let proof = Jwt::parse(sent).ok_or_else(|| unproved("it is not a signed JWT"))?;
        let key = public_key(&proof)
            .filter(|_| proof.is("dpop+jwt"))
            .ok_or_else(|| unproved("it is not a proof with a public key"))?;
        if !proof.signed_by(&key) {
            return Err(unproved("the signature is not valid"));
        }
        if key.thumbprint() != bound {
            return Err(unproved("the token is bound to another key"));
        }
        let text = |name| proof.claims.get(name).and_then(Value::as_str);
        if text("htm") != Some(method.as_str()) {
            return Err(unproved("the proof is for another method"));
        }
        if !text("htu").is_some_and(|proved| self.is_here(proved, address)) {
            return Err(unproved("the proof is for another address"));
        }
        let now = self.issuer.millis();
        let at = Claims(&proof.claims)
            .seconds("iat")
            .filter(|at| (now - at * SECOND).abs() <= PROOF_MAX_AGE * SECOND);
        let Some(until) = at.and_then(|at| moment(at + PROOF_MAX_AGE + 1)) else {
            return Err(unproved("the proof is too old or too new"));
        };
        if text("ath") != Some(&hash(token)) {
            return Err(unproved("the proof is for another token"));
        }
        let id = text("jti")
            .filter(|id| !id.is_empty() && id.len() <= PROOF_MAX_ID)
            .ok_or_else(|| unproved("the proof has no usable ID"))?;
        let seen = format!("proof:{}", hash(&format!("{bound} {id}")));
        let fresh = self.proofs.add(&seen, until).await;
        match fresh {
            Ok(true) => Ok(()),
            Ok(false) => Err(unproved("the proof was used before")),
            Err(e) => Err(Error::Unavailable(format!(
                "the store of proofs failed: {e}"
            ))),
        }
    }

    fn is_here(&self, proved: &str, address: &Uri) -> bool {
        let Ok(proved) = proved.parse::<Uri>() else {
            return false;
        };
        let (Some(scheme), Some(authority)) = (proved.scheme_str(), proved.authority()) else {
            return false;
        };
        let origin = format!("{scheme}://{authority}").to_ascii_lowercase();
        let port = match scheme {
            "https" => ":443",
            "http" => ":80",
            _ => return false,
        };
        origin.strip_suffix(port).unwrap_or(&origin) == self.origin.origin().ascii_serialization()
            && proved.path() == address.path()
    }
}

fn unproved(reason: &str) -> Error {
    refuse(Code::InvalidDpopProof, reason)
}

fn needing(error: Error, scopes: &[&str], dpop: bool) -> Error {
    match error {
        Error::Refusal(refusal) => Error::Refusal(Refusal {
            scopes: scopes.iter().map(ToString::to_string).collect(),
            dpop,
            ..refusal
        }),
        other => other,
    }
}

fn allowed(token: Token, scopes: &[&str]) -> Result<Token> {
    match scopes.iter().find(|s| !token.has(s)) {
        Some(missing) => Err(refuse(
            Code::InsufficientScope,
            format!("the token does not have the scope {missing}"),
        )),
        None => Ok(token),
    }
}

fn names_dpop(headers: &HeaderMap) -> bool {
    headers
        .get(AUTHORIZATION)
        .and_then(|value| value.to_str().ok()?.split_once(' '))
        .is_some_and(|(scheme, _)| scheme.eq_ignore_ascii_case(DPOP))
}

fn presented(headers: &HeaderMap) -> Result<(bool, &str)> {
    if headers.get(AUTHORIZATION).is_none_or(HeaderValue::is_empty) {
        return Err(refuse(Code::MissingToken, "there is no token"));
    }
    only(headers, AUTHORIZATION.as_str())
        .and_then(|sent| {
            let (scheme, token) = sent.split_once(' ')?;
            let token = token.trim_start_matches(' ');
            let dpop = scheme.eq_ignore_ascii_case(DPOP);
            let known = dpop || scheme.eq_ignore_ascii_case("bearer");
            let clean = !token.is_empty() && !token.contains([' ', '\t', ',']);
            (known && clean).then_some((dpop, token))
        })
        .ok_or_else(|| invalid("the Authorization header holds no token"))
}

fn public_key(proof: &Jwt) -> Option<Jwk> {
    let key = proof.header.get("jwk")?.as_object()?;
    let private = ["d", "k", "p", "q"].iter().any(|n| key.contains_key(*n));
    serde_json::from_value(Value::Object(key.clone()))
        .ok()
        .filter(|_| !private)
}

fn is_scope(text: &str) -> bool {
    !text.is_empty()
        && text
            .bytes()
            .all(|b| b.is_ascii_graphic() && b != b'"' && b != b'\\')
}
