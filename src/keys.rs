use std::fmt;

use ring::rand::SystemRandom;
use ring::rsa::{KeyPairComponents, PublicKeyComponents, RsaParameters};
use ring::signature::{
    ECDSA_P256_SHA256_FIXED, ECDSA_P256_SHA256_FIXED_SIGNING, ECDSA_P384_SHA384_FIXED,
    ECDSA_P384_SHA384_FIXED_SIGNING, ED25519, EcdsaKeyPair, EcdsaSigningAlgorithm, Ed25519KeyPair,
    KeyPair, RSA_PKCS1_2048_8192_SHA256, RSA_PKCS1_SHA256, RSA_PSS_2048_8192_SHA256, RsaKeyPair,
    UnparsedPublicKey, VerificationAlgorithm,
};
use serde::Deserialize;
use serde_json::{Map, Value, json};

use crate::encoding::{from_base64, from_base64_url, hash, to_base64_url, unique};
use crate::error::{Error, Result};

pub(crate) const MAX_TOKEN: usize = 16 << 10;
const MIN_RSA_BYTES: usize = 256;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Algorithm {
    Es256,
    Es384,
    Rs256,
    Ps256,
    EdDsa,
}

impl Algorithm {
    pub(crate) const ALL: [Self; 5] = [
        Self::Es256,
        Self::Es384,
        Self::Rs256,
        Self::Ps256,
        Self::EdDsa,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Es256 => "ES256",
            Self::Es384 => "ES384",
            Self::Rs256 => "RS256",
            Self::Ps256 => "PS256",
            Self::EdDsa => "EdDSA",
        }
    }

    pub(crate) fn names() -> [&'static str; 5] {
        Self::ALL.map(Self::as_str)
    }
}

impl fmt::Display for Algorithm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Clone, Deserialize)]
pub(crate) struct Jwk {
    kty: String,
    crv: Option<String>,
    x: Option<String>,
    y: Option<String>,
    n: Option<String>,
    e: Option<String>,
    pub kid: Option<String>,
    #[serde(rename = "use")]
    usage: Option<String>,
    pub alg: Option<String>,
}

impl Jwk {
    pub fn signs(&self) -> bool {
        self.usage.as_deref().is_none_or(|usage| usage == "sig")
    }

    pub fn thumbprint(&self) -> String {
        let members = match self.kty.as_str() {
            "EC" => json!({"crv": self.crv, "kty": self.kty, "x": self.x, "y": self.y}),
            "OKP" => json!({"crv": self.crv, "kty": self.kty, "x": self.x}),
            _ => json!({"e": self.e, "kty": self.kty, "n": self.n}),
        };
        hash(&members.to_string())
    }

    pub fn verifies(&self, algorithm: Algorithm, message: &[u8], signature: &[u8]) -> bool {
        self.verified(algorithm, message, signature).is_some()
    }

    fn verified(&self, algorithm: Algorithm, message: &[u8], signature: &[u8]) -> Option<()> {
        let plain = |by: &'static dyn VerificationAlgorithm, key: Vec<u8>| {
            UnparsedPublicKey::new(by, key)
                .verify(message, signature)
                .ok()
        };
        let rsa = |by: &'static RsaParameters| self.rsa()?.verify(by, message, signature).ok();
        match algorithm {
            Algorithm::Es256 => plain(&ECDSA_P256_SHA256_FIXED, self.point("P-256", 32)?),
            Algorithm::Es384 => plain(&ECDSA_P384_SHA384_FIXED, self.point("P-384", 48)?),
            Algorithm::Rs256 => rsa(&RSA_PKCS1_2048_8192_SHA256),
            Algorithm::Ps256 => rsa(&RSA_PSS_2048_8192_SHA256),
            Algorithm::EdDsa => plain(&ED25519, self.edwards()?),
        }
    }

    fn point(&self, curve: &str, size: usize) -> Option<Vec<u8>> {
        let (x, y) = (part(&self.x)?, part(&self.y)?);
        let fits = self.is("EC", curve) && x.len() == size && y.len() == size;
        fits.then(|| [&[4], x.as_slice(), &y].concat())
    }

    fn edwards(&self) -> Option<Vec<u8>> {
        let x = part(&self.x)?;
        (self.is("OKP", "Ed25519") && x.len() == 32).then_some(x)
    }

    fn rsa(&self) -> Option<PublicKeyComponents<Vec<u8>>> {
        let (n, e) = (part(&self.n)?, part(&self.e)?);
        let strong = n.len() >= MIN_RSA_BYTES && n[0] >= 0x80;
        (self.kty == "RSA" && strong).then_some(PublicKeyComponents { n, e })
    }

    fn is(&self, kty: &str, curve: &str) -> bool {
        self.kty == kty && self.crv.as_deref() == Some(curve)
    }
}

fn part(encoded: &Option<String>) -> Option<Vec<u8>> {
    from_base64_url(encoded.as_deref()?)
}

pub(crate) struct Jwt {
    pub header: Map<String, Value>,
    pub claims: Map<String, Value>,
    signature: Vec<u8>,
    message: String,
}

impl Jwt {
    pub fn looks_like(token: &str) -> bool {
        token.split('.').count() == 3
    }

    pub fn parse(token: &str) -> Option<Self> {
        if token.len() > MAX_TOKEN || !Self::looks_like(token) {
            return None;
        }
        let (message, signature) = token.rsplit_once('.')?;
        let (header, claims) = message.split_once('.')?;
        let object = |part| serde_json::from_slice(&from_base64_url(part)?).ok();
        let header: Map<String, Value> = object(header)?;
        if header.contains_key("crit") {
            return None;
        }
        Some(Self {
            claims: object(claims)?,
            signature: from_base64_url(signature)?,
            message: message.to_owned(),
            header,
        })
    }

    pub fn is(&self, kind: &str) -> bool {
        self.header
            .get("typ")
            .and_then(Value::as_str)
            .map(str::to_ascii_lowercase)
            .is_some_and(|typ| typ.strip_prefix("application/").unwrap_or(&typ) == kind)
    }

    pub fn algorithm(&self) -> Option<Algorithm> {
        let name = self.header.get("alg")?.as_str()?;
        Algorithm::ALL.into_iter().find(|a| a.as_str() == name)
    }

    pub fn signed_by(&self, key: &Jwk) -> bool {
        self.algorithm()
            .is_some_and(|a| key.verifies(a, self.message.as_bytes(), &self.signature))
    }
}

enum Pair {
    Ecdsa(EcdsaKeyPair),
    Edwards(Ed25519KeyPair),
    Rsa(RsaKeyPair),
}

pub(crate) struct SigningKey {
    pair: Pair,
    algorithm: Algorithm,
    id: Option<String>,
}

#[derive(Deserialize)]
struct PrivateJwk {
    #[serde(flatten)]
    public: Jwk,
    d: Option<String>,
    p: Option<String>,
    q: Option<String>,
    dp: Option<String>,
    dq: Option<String>,
    qi: Option<String>,
}

const CURVES: [(Algorithm, &EcdsaSigningAlgorithm); 2] = [
    (Algorithm::Es256, &ECDSA_P256_SHA256_FIXED_SIGNING),
    (Algorithm::Es384, &ECDSA_P384_SHA384_FIXED_SIGNING),
];

impl SigningKey {
    pub fn read(given: &str) -> Result<Self> {
        let key = match pem(given) {
            Some(der) => Self::from_pkcs8(&der),
            None => serde_json::from_str(given).ok().and_then(Self::from_jwk),
        };
        key.ok_or_else(|| {
            Error::Misuse(
                "the private key has to be PKCS #8 PEM or a JWK with an EC P-256 or P-384, \
                 Ed25519 or RSA key of at least 2048 bits"
                    .into(),
            )
        })
    }

    fn from_pkcs8(der: &[u8]) -> Option<Self> {
        let made = |pair, algorithm| Self {
            pair,
            algorithm,
            id: None,
        };
        let rng = SystemRandom::new();
        let ecdsa = CURVES.into_iter().find_map(|(algorithm, by)| {
            let pair = EcdsaKeyPair::from_pkcs8(by, der, &rng).ok()?;
            Some(made(Pair::Ecdsa(pair), algorithm))
        });
        ecdsa
            .or_else(|| {
                let pair = Ed25519KeyPair::from_pkcs8_maybe_unchecked(der).ok()?;
                Some(made(Pair::Edwards(pair), Algorithm::EdDsa))
            })
            .or_else(|| {
                let pair = RsaKeyPair::from_pkcs8(der).ok()?;
                Some(made(Pair::Rsa(pair), Algorithm::Rs256))
            })
    }

    fn from_jwk(jwk: PrivateJwk) -> Option<Self> {
        let d = part(&jwk.d)?;
        let public = &jwk.public;
        let ecdsa = |curve, size, algorithm, by| {
            let point = public.point(curve, size)?;
            let rng = SystemRandom::new();
            let pair = EcdsaKeyPair::from_private_key_and_public_key(by, &d, &point, &rng).ok()?;
            Some((Pair::Ecdsa(pair), algorithm))
        };
        let (pair, algorithm) = match (public.kty.as_str(), public.crv.as_deref()) {
            ("EC", Some("P-256")) => ecdsa("P-256", 32, CURVES[0].0, CURVES[0].1)?,
            ("EC", Some("P-384")) => ecdsa("P-384", 48, CURVES[1].0, CURVES[1].1)?,
            ("OKP", _) => {
                let x = public.edwards()?;
                let pair = Ed25519KeyPair::from_seed_and_public_key(&d, &x).ok()?;
                (Pair::Edwards(pair), Algorithm::EdDsa)
            }
            ("RSA", _) => {
                let parts = KeyPairComponents {
                    public_key: public.rsa()?,
                    p: part(&jwk.p)?,
                    q: part(&jwk.q)?,
                    dP: part(&jwk.dp)?,
                    dQ: part(&jwk.dq)?,
                    qInv: part(&jwk.qi)?,
                    d,
                };
                let pair = RsaKeyPair::from_components(&parts).ok()?;
                (Pair::Rsa(pair), Algorithm::Rs256)
            }
            _ => return None,
        };
        Some(Self {
            pair,
            algorithm,
            id: jwk.public.kid,
        })
    }

    pub fn sign_assertion(&self, claims: &Value) -> Result<String> {
        let mut header = Map::from_iter([("typ".to_owned(), "JWT".into())]);
        if let Some(id) = &self.id {
            header.insert("kid".into(), id.as_str().into());
        }
        self.sign(header, claims)
    }

    fn sign(&self, mut header: Map<String, Value>, claims: &Value) -> Result<String> {
        header.insert("alg".into(), self.algorithm.as_str().into());
        let message = format!(
            "{}.{}",
            to_base64_url(Value::Object(header).to_string()),
            to_base64_url(claims.to_string())
        );
        let signature = self
            .signature(message.as_bytes())
            .map_err(|_| Error::Unavailable("the private key could not sign".into()))?;
        Ok(format!("{message}.{}", to_base64_url(signature)))
    }

    fn signature(&self, message: &[u8]) -> Result<Vec<u8>, ring::error::Unspecified> {
        let rng = SystemRandom::new();
        match &self.pair {
            Pair::Ecdsa(pair) => pair.sign(&rng, message).map(|s| s.as_ref().to_vec()),
            Pair::Edwards(pair) => Ok(pair.sign(message).as_ref().to_vec()),
            Pair::Rsa(pair) => {
                let mut signature = vec![0; pair.public().modulus_len()];
                pair.sign(&RSA_PKCS1_SHA256, &rng, message, &mut signature)?;
                Ok(signature)
            }
        }
    }
}

fn pem(text: &str) -> Option<Vec<u8>> {
    let (_, rest) = text.split_once("-----BEGIN PRIVATE KEY-----")?;
    let (body, _) = rest.split_once("-----END PRIVATE KEY-----")?;
    from_base64(&body.split_whitespace().collect::<String>())
}

pub(crate) struct ProofKey {
    key: SigningKey,
    public: Value,
}

impl ProofKey {
    pub fn fresh() -> Result<Self> {
        let (algorithm, by) = CURVES[0];
        let rng = SystemRandom::new();
        let pair = EcdsaKeyPair::generate_pkcs8(by, &rng)
            .ok()
            .and_then(|der| EcdsaKeyPair::from_pkcs8(by, der.as_ref(), &rng).ok())
            .ok_or_else(|| Error::Unavailable("a new key could not be made".into()))?;
        let (x, y) = pair.public_key().as_ref()[1..].split_at(32);
        let public =
            json!({"crv": "P-256", "kty": "EC", "x": to_base64_url(x), "y": to_base64_url(y)});
        let key = SigningKey {
            pair: Pair::Ecdsa(pair),
            algorithm,
            id: None,
        };
        Ok(Self { key, public })
    }

    pub fn prove(
        &self,
        method: &str,
        address: &url::Url,
        token: Option<&str>,
        now: i64,
    ) -> Result<String> {
        let origin = address.origin().ascii_serialization();
        let mut claims = json!({
            "htm": method,
            "htu": format!("{origin}{}", address.path()),
            "jti": unique()?,
            "iat": now,
        });
        if let Some(token) = token {
            claims["ath"] = hash(token).into();
        }
        let header = Map::from_iter([
            ("typ".to_owned(), "dpop+jwt".into()),
            ("jwk".to_owned(), self.public.clone()),
        ]);
        self.key.sign(header, &claims)
    }
}
