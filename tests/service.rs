mod support;

use std::sync::{Arc, Mutex};
use std::time::Duration;

use authzero::http::Method;
use authzero::{
    Action, Credential, Decisions, Entity, Error, Management, MemoryStore, Question, Scheme,
    SeenStore, Service, ServiceConfig,
};
use ring::rand::SystemRandom;
use ring::signature::{
    ECDSA_P256_SHA256_FIXED, ECDSA_P256_SHA256_FIXED_SIGNING, ECDSA_P384_SHA384_FIXED_SIGNING,
    EcdsaKeyPair, EcdsaSigningAlgorithm, Ed25519KeyPair, KeyPair, UnparsedPublicKey,
};
use serde_json::{Map, Value, json};
use support::{API, FakeIssuer, Key, base64_url, decode, hash, pem};

fn bearer(value: &str) -> Value {
    json!({"access_token": value, "token_type": "Bearer", "expires_in": 300, "scope": "a b"})
}

fn secret() -> Credential {
    Credential::secret("reports", "pa55word").unwrap()
}

fn config(f: &FakeIssuer, credential: Credential) -> ServiceConfig {
    ServiceConfig {
        now: Some(f.clock()),
        ..ServiceConfig::new(&f.url, credential)
    }
}

fn read(token: &str, jwk: &Value) -> (Map<String, Value>, Map<String, Value>) {
    use base64::Engine;
    let bytes = |part: &str| {
        base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(part)
            .unwrap()
    };
    let (message, signature) = token.rsplit_once('.').unwrap();
    let part = |name: &str| bytes(jwk[name].as_str().unwrap());
    let point = [vec![4], part("x"), part("y")].concat();
    UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, point)
        .verify(message.as_bytes(), &bytes(signature))
        .unwrap();
    let (header, claims) = message.split_once('.').unwrap();
    (decode(header), decode(claims))
}

#[tokio::test]
async fn a_service_gets_a_token_and_keeps_it() {
    let f = FakeIssuer::start().await;
    f.set(|s| s.reply = (200, bearer("first")));
    let s = Service::new(ServiceConfig {
        resource: Some(API.into()),
        scopes: vec!["a".into(), "b".into()],
        ..config(&f, secret())
    });
    let s = Arc::new(s.unwrap());
    let all: Vec<_> = (0..50)
        .map(|_| {
            let s = s.clone();
            tokio::spawn(async move { s.token().await.unwrap().value })
        })
        .collect();
    for one in all {
        assert_eq!(one.await.unwrap(), "first");
    }
    assert_eq!(f.hits("/token"), 1);
    assert_eq!(f.last().basic(), "reports:pa55word");
    let form = f.last().form();
    assert_eq!(form.len(), 3);
    assert_eq!(form["grant_type"], "client_credentials");
    assert_eq!(
        (form["resource"].as_str(), form["scope"].as_str()),
        (API, "a b")
    );
    f.set(|s| s.reply = (200, bearer("second")));
    f.pass(239);
    assert_eq!(s.token().await.unwrap().value, "first");
    f.pass(1);
    let next = s.token().await.unwrap();
    assert_eq!(
        (next.value.as_str(), next.scheme),
        ("second", Scheme::Bearer)
    );
    assert_eq!(next.scopes, ["a", "b"]);
    assert_eq!(next.expires_at, f.now() + Duration::from_secs(300));
}

#[tokio::test]
async fn a_service_signs_with_its_key() {
    let f = FakeIssuer::start().await;
    let key = Key::new("");
    let credential = Credential::private_key("reports", key.pem()).unwrap();
    f.set(|s| {
        s.reply = (
            200,
            json!({"access_token": "bound", "token_type": "DPoP", "expires_in": 300}),
        )
    });
    let s = Service::new(ServiceConfig {
        dpop: true,
        ..config(&f, credential)
    })
    .unwrap();
    let headers = s
        .headers(&Method::PUT, &format!("{API}/a%20b?x=1"))
        .await
        .unwrap();
    let sent = f.last();
    let (header, claims) = read(&sent.form()["client_assertion"], &key.jwk);
    assert_eq!(
        (header["typ"].as_str(), header.get("kid")),
        (Some("JWT"), None)
    );
    assert!(claims["jti"].as_str().unwrap().len() > 20);
    let now = f.seconds();
    assert_eq!(
        support::with(&Value::Object(claims), json!({"jti": null})),
        json!({"iss": "reports", "sub": "reports", "aud": f.url, "iat": now, "exp": now + 60})
    );
    assert_eq!(sent.form()["client_id"], "reports");
    assert!(!sent.headers.contains_key("authorization"));
    let proof = &sent.headers["dpop"];
    let jwk = decode(proof.split('.').next().unwrap())["jwk"].clone();
    assert_eq!(jwk.as_object().unwrap().len(), 4);
    let (_, first) = read(proof, &jwk);
    assert_eq!(
        (&first["htm"], first["htu"].as_str()),
        (&json!("POST"), Some(format!("{}/token", f.url).as_str()))
    );
    assert_eq!(first.get("ath"), None);
    let (_, second) = read(headers["dpop"].to_str().unwrap(), &jwk);
    assert_eq!(headers["authorization"], "DPoP bound");
    assert_eq!(second["htm"], "PUT");
    assert_eq!(second["htu"], format!("{API}/a%20b"));
    assert_eq!(second["ath"], hash("bound"));
    let shown = format!("{headers:?} {s:?} {:?}", s.token().await.unwrap());
    assert!(!shown.contains("bound"), "{shown}");
}

#[tokio::test]
async fn no_token_is_an_error() {
    let f = FakeIssuer::start().await;
    let s = Service::new(config(&f, secret())).unwrap();
    let said = json!({"error": "invalid_client", "error_description": "No."});
    f.set(|s| s.reply = (401, said));
    let Err(Error::Problem(p)) = s.token().await else {
        panic!("a refused client is no problem");
    };
    assert_eq!(
        (p.status, p.code.as_str(), p.detail.as_str()),
        (401, "invalid_client", "No.")
    );
    for change in [
        json!({"token_type": "DPoP"}),
        json!({"access_token": null}),
        json!({"access_token": ""}),
        json!({"access_token": "a\nb"}),
        json!({"expires_in": null}),
        json!({"expires_in": -1}),
        json!({"expires_in": 1e300}),
    ] {
        f.set(|s| s.reply = (200, support::with(&bearer("hidden"), change.clone())));
        let error = s.token().await.unwrap_err().to_string();
        assert_eq!(
            error, "the token endpoint answered without a usable token",
            "{change}"
        );
    }
    assert!(Credential::secret("", "x").is_err());
    assert!(Credential::secret("reports", "").is_err());
    assert!(Credential::private_key("reports", "x").is_err());
    let open = ServiceConfig::new("http://north.example.com", secret());
    assert!(Service::new(open).is_err());
    assert!(!format!("{:?}", secret()).contains("pa55word"));
}

fn integers(der: &[u8]) -> Vec<Vec<u8>> {
    let start = der.windows(3).rposition(|w| w == [2, 1, 0]).unwrap();
    let (mut rest, mut out) = (&der[start..], Vec::new());
    while let [2, size, tail @ ..] = rest {
        let (long, size) = match size {
            0x81 => (1, tail[0].into()),
            0x82 => (2, usize::from(tail[0]) << 8 | usize::from(tail[1])),
            size => (0, usize::from(*size)),
        };
        let number = &tail[long..long + size];
        let zeros = number.iter().take_while(|b| **b == 0).count();
        out.push(number[zeros..].to_vec());
        rest = &tail[long + size..];
    }
    out
}

fn ec_jwk(by: &'static EcdsaSigningAlgorithm, curve: &str, size: u8) -> Value {
    let rng = SystemRandom::new();
    let der = EcdsaKeyPair::generate_pkcs8(by, &rng).unwrap();
    let pair = EcdsaKeyPair::from_pkcs8(by, der.as_ref(), &rng).unwrap();
    let mark = [2, 1, 1, 4, size];
    let start = der.as_ref().windows(5).position(|w| w == mark).unwrap() + 5;
    let d = base64_url(&der.as_ref()[start..start + usize::from(size)]);
    support::with(
        &support::point(&pair, curve),
        json!({"d": d, "kid": "key-1"}),
    )
}

fn rsa_jwk() -> Value {
    let numbers = integers(support::RSA);
    let names = ["n", "e", "d", "p", "q", "dp", "dq", "qi"];
    let mut jwk = json!({"kty": "RSA", "kid": "key-1"});
    for (name, number) in names.iter().zip(&numbers[1..]) {
        jwk[*name] = base64_url(number).into();
    }
    jwk
}

#[tokio::test]
async fn private_keys() {
    let f = FakeIssuer::start().await;
    f.set(|s| s.reply = (200, bearer("first")));
    let rng = SystemRandom::new();
    let p384 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P384_SHA384_FIXED_SIGNING, &rng).unwrap();
    let seed: [u8; 32] = ring::rand::generate(&rng).unwrap().expose();
    let edwards = Ed25519KeyPair::from_seed_unchecked(&seed).unwrap();
    let short = [
        b"\x30\x2e\x02\x01\x00\x30\x05\x06\x03\x2b\x65\x70\x04\x22\x04\x20".as_slice(),
        &seed,
    ]
    .concat();
    let x = base64_url(edwards.public_key());
    let okp =
        json!({"kty": "OKP", "crv": "Ed25519", "x": x, "d": base64_url(seed), "kid": "key-1"});
    let p256 = ec_jwk(&ECDSA_P256_SHA256_FIXED_SIGNING, "P-256", 32);
    for (want, id, given) in [
        ("ES256", None, Key::new("").pem()),
        ("ES384", None, pem(p384.as_ref())),
        ("RS256", None, pem(support::RSA)),
        (
            "EdDSA",
            None,
            pem(Ed25519KeyPair::generate_pkcs8(&rng).unwrap().as_ref()),
        ),
        ("EdDSA", None, pem(&short)),
        ("EdDSA", Some("key-1"), okp.to_string()),
        ("RS256", Some("key-1"), rsa_jwk().to_string()),
        ("ES256", Some("key-1"), p256.to_string()),
        (
            "ES384",
            Some("key-1"),
            ec_jwk(&ECDSA_P384_SHA384_FIXED_SIGNING, "P-384", 48).to_string(),
        ),
    ] {
        let credential = Credential::private_key("reports", given).unwrap();
        let s = Service::new(config(&f, credential)).unwrap();
        s.token().await.unwrap();
        let assertion = &f.last().form()["client_assertion"];
        let header = decode(assertion.split('.').next().unwrap());
        assert_eq!(header["alg"], want);
        assert_eq!(header.get("kid").and_then(Value::as_str), id);
    }
    let without_d = support::with(&okp, json!({"d": null}));
    let other = support::with(&okp, json!({"x": base64_url([7; 32])}));
    for given in [
        String::new(),
        "{}".into(),
        without_d.to_string(),
        other.to_string(),
        support::with(&p256, json!({"d": base64_url([7; 32])})).to_string(),
        pem(include_bytes!("keys/rsa-1024.der")),
        pem(include_bytes!("keys/p-521.der")),
    ] {
        let refused = Credential::private_key("reports", &given);
        assert!(matches!(refused, Err(Error::Misuse(_))));
    }
}

fn ask(action: &str) -> Question {
    let (person, document) = (Entity::new("user", "user-1"), Entity::new("document", "a"));
    Question::new(person, Action::new(action), document)
}

#[tokio::test]
async fn decisions() {
    let f = FakeIssuer::start().await;
    f.set(|s| {
        s.respond = Some(Box::new(|request| {
            if request.path == "/token" {
                return (200, bearer("first"));
            }
            assert_eq!(request.headers["authorization"], "Bearer first");
            let yes = json!({"decision": true, "context": {"reason": "role_grants_action"}});
            let body = request.json();
            if body.get("evaluations").is_some() {
                return (200, json!({"evaluations": [yes, {"decision": false}]}));
            }
            match body["action"]["name"].as_str().unwrap() {
                "view" => (200, yes),
                "edit" => (200, json!({"decision": false})),
                "text" => (200, json!({"decision": "true"})),
                "broken" => (500, json!({"decision": true})),
                _ => (200, json!({})),
            }
        }));
    });
    let d = Decisions::new(config(&f, secret())).unwrap();
    let yes = d.evaluate(&ask("view")).await.unwrap();
    assert!(yes.allowed);
    assert_eq!(yes.context["reason"], "role_grants_action");
    let question = ask("edit").with("tenant", "tenant-1");
    let no = d.evaluate(&question).await.unwrap();
    assert!(!no.allowed && no.context.is_empty());
    assert_eq!(
        f.last().json(),
        json!({
            "subject": {"type": "user", "id": "user-1"},
            "action": {"name": "edit"},
            "resource": {"type": "document", "id": "a"},
            "context": {"tenant": "tenant-1"},
        })
    );
    for name in ["text", "nothing", "broken"] {
        assert!(d.evaluate(&ask(name)).await.is_err(), "{name}");
    }
    let both = d.evaluate_all(&[ask("view"), ask("edit")]).await.unwrap();
    assert_eq!([both[0].allowed, both[1].allowed], [true, false]);
    let short = d
        .evaluate_all(&[ask("view"), ask("edit"), ask("view")])
        .await;
    assert_eq!(
        short.unwrap_err().to_string(),
        "the answer holds no decision"
    );
    let was = f.hits("/access/v1/evaluations");
    assert!(d.evaluate_all(&[]).await.unwrap().is_empty());
    assert_eq!(f.hits("/access/v1/evaluations"), was);
}

#[tokio::test]
async fn the_management_api() {
    let f = FakeIssuer::start().await;
    let counts = Arc::new(Mutex::new((0, 0)));
    let shared = counts.clone();
    f.set(|s| {
        s.respond = Some(Box::new(move |request| {
            let mut counts = shared.lock().unwrap();
            if request.path == "/token" {
                counts.0 += 1;
                let value = format!("token-{}", counts.0);
                return (200, json!({"access_token": value, "token_type": "DPoP", "expires_in": 300}));
            }
            if !request.headers.contains_key("dpop") || request.headers["authorization"] == "DPoP token-1" {
                counts.1 += 1;
                return (401, Value::Null);
            }
            if request.path == "/api/v1/missing" {
                return (404, json!({"title": "Not Found", "status": 404, "code": "not_found", "detail": "There is no such application."}));
            }
            if request.method == "DELETE" {
                return (204, Value::Null);
            }
            (200, json!({"name": request.json()["name"]}))
        }));
    });
    let m = Management::with(config(&f, secret())).unwrap();
    let body = json!({"name": "north"});
    let made: Value = m
        .call(Method::POST, "/applications?limit=2", Some(&body))
        .await
        .unwrap();
    assert_eq!(made, body);
    assert_eq!(f.last().address, "/api/v1/applications?limit=2");
    assert_eq!(*counts.lock().unwrap(), (2, 1));
    let missing = m.call::<Value>(Method::GET, "/missing", None).await;
    let error = missing.unwrap_err();
    assert_eq!(
        error.to_string(),
        "404 not_found: There is no such application."
    );
    let Error::Problem(p) = error else {
        panic!("a missing application is no problem");
    };
    assert_eq!(
        (p.status, p.retry_after),
        (404, Some(Duration::from_secs(7)))
    );
    m.call::<()>(Method::DELETE, "/applications/north", None)
        .await
        .unwrap();
    let asked = f.last().address;
    for path in [
        "applications",
        "/",
        "/applications/",
        "/applications//mcp",
        "/applications/..",
        "/applications/%2E%2e/x",
        "/applications/.?a=b",
        "/applications/\\../x",
    ] {
        let refused = m.call::<Value>(Method::GET, path, None).await;
        assert!(matches!(refused, Err(Error::Misuse(_))), "{path}");
    }
    for application in ["", "..", "."] {
        let refused = m.mcp_servers(application).list().await;
        assert!(matches!(refused, Err(Error::Misuse(_))), "{application}");
    }
    assert_eq!(f.last().address, asked);
    m.mcp_servers("north").delete("a b/c+d").await.unwrap();
    assert_eq!(
        f.last().address,
        "/api/v1/applications/north/relay/mcp-servers/a%20b%2Fc%2Bd"
    );
    assert!(Management::new(secret()).is_ok());
}

#[tokio::test]
async fn a_token_that_stays_refused_is_asked_for_only_twice() {
    let f = FakeIssuer::start().await;
    f.set(|s| {
        s.respond = Some(Box::new(|request| match request.path.as_str() {
            "/token" => (200, bearer("first")),
            _ => (401, Value::Null),
        }));
    });
    let s = Service::new(config(&f, secret())).unwrap();
    let refused = s
        .call::<Value>(Method::GET, &format!("{}/api", f.url), None)
        .await;
    let Err(Error::Problem(p)) = refused else {
        panic!("a refused call is no problem");
    };
    assert_eq!((p.status, p.code.as_str()), (401, "unknown"));
    assert_eq!((f.hits("/token"), f.hits("/api")), (2, 2));
}

#[tokio::test]
async fn the_memory_store_forgets() {
    let f = FakeIssuer::start().await;
    let s = MemoryStore::new(Some(f.clock()));
    let end = f.now() + Duration::from_secs(60);
    assert!(s.add("a", end).await.unwrap());
    assert!(!s.add("a", end).await.unwrap());
    assert!(s.add("b", end).await.unwrap());
    s.remove("a").await.unwrap();
    assert!(s.add("a", end).await.unwrap());
    f.pass(60);
    assert!(s.add("a", end + Duration::from_secs(60)).await.unwrap());
}
