mod support;

use std::sync::Arc;
use std::time::Duration;

use authzero::http::{HeaderMap, HeaderValue, Method, Response, Uri};
use authzero::{Algorithm, Credential, Error, Verifier, VerifierConfig};
use serde_json::{Value, json};
use support::{API, FakeIssuer, Key, base64_url, code};

fn here() -> Uri {
    Uri::from_static("https://10.0.0.1/v1/invoices?page=2")
}

fn at() -> Value {
    json!({"typ": "at+jwt", "kid": "one"})
}

#[tokio::test]
async fn a_verified_token_says_who_calls() {
    let f = FakeIssuer::start().await;
    let token = f.token(json!({
        "tenant_id": "tenant-1",
        "entitlements": ["invoices:read"],
        "aud": ["https://other.example.com", API],
        "act": {"sub": "agent-1", "act": {"sub": "agent-2"}},
        "authorization_details": [{"type": "payment", "amount": 12.5}],
    }));
    let got = f.verifier().verify(&token, &["invoices:read"]).await;
    let got = got.unwrap();
    assert_eq!(got.claims["jti"], "token-1");
    assert_eq!(
        (got.id.as_str(), got.subject.as_str()),
        ("token-1", "user-1")
    );
    assert_eq!(got.client_id, "web-app");
    assert_eq!(got.tenant.as_deref(), Some("tenant-1"));
    assert_eq!(got.scopes, ["invoices:read", "invoices:write"]);
    assert_eq!(got.entitlements, ["invoices:read"]);
    assert_eq!(got.actors, ["agent-1", "agent-2"]);
    assert_eq!(
        json!(got.authorization_details),
        json!([{"type": "payment", "amount": 12.5}])
    );
    assert_eq!(got.issued_at, Some(f.now()));
    assert_eq!(got.expires_at, f.now() + Duration::from_secs(3600));
    assert_eq!(got.key_thumbprint, None);
}

#[tokio::test]
async fn refused_tokens() {
    let f = FakeIssuer::start().await;
    let now = f.seconds();
    let (stranger, edwards) = (Key::new("one"), Key::edwards("ed"));
    f.set(|s| s.keys.push(edwards.published()));
    let good = f.token(json!({}));
    let parts: Vec<_> = good.split('.').collect();
    let none = base64_url(r#"{"alg":"none","typ":"at+jwt","kid":"one"}"#);
    let raw = |claim: &str| {
        let claims = f.claims(json!({})).to_string();
        let claims = format!("{},{claim}}}", claims.strip_suffix('}').unwrap());
        serde_json::from_str(&claims).unwrap()
    };
    let null = |claim: &str| f.key.sign(at(), &raw(claim));
    let v = f.verifier();
    for (name, token) in [
        ("expired", f.token(json!({"exp": now - 60}))),
        (
            "at the end of the tolerance",
            f.token(json!({"exp": now - 30})),
        ),
        ("without an end", f.token(json!({"exp": null}))),
        (
            "from another issuer",
            f.token(json!({"iss": "https://other.example.com"})),
        ),
        ("without an issuer", f.token(json!({"iss": null}))),
        (
            "for another audience",
            f.token(json!({"aud": "https://api.example.com"})),
        ),
        ("without an audience", f.token(json!({"aud": null}))),
        (
            "with an audience that is no text",
            f.token(json!({"aud": [API, 7]})),
        ),
        ("issued in the future", f.token(json!({"iat": now + 60}))),
        ("without the time of issue", f.token(json!({"iat": null}))),
        ("not valid yet", f.token(json!({"nbf": now + 60}))),
        ("with a start as text", f.token(json!({"nbf": "now"}))),
        ("without a subject", f.token(json!({"sub": null}))),
        ("without a client", f.token(json!({"client_id": null}))),
        ("without an ID", f.token(json!({"jti": null}))),
        ("with a subject that is no text", f.token(json!({"sub": 7}))),
        (
            "with scopes that are no text",
            f.token(json!({"scope": ["admin"]})),
        ),
        (
            "with an actor that is no object",
            f.token(json!({"act": "agent"})),
        ),
        (
            "bound to a certificate",
            f.token(json!({"cnf": {"x5t#S256": "abc"}})),
        ),
        (
            "bound in two ways",
            f.token(json!({"cnf": {"jkt": "abc", "x5t#S256": "abc"}})),
        ),
        ("bound to nothing", null(r#""cnf":null"#)),
        ("bound to an empty object", f.token(json!({"cnf": {}}))),
        ("with an end as text", f.token(json!({"exp": "tomorrow"}))),
        ("with an end far too large", f.token(json!({"exp": 1e300}))),
        ("with an end before 1970", f.token(json!({"exp": -5}))),
        (
            "an ID token",
            f.signed(&f.key, json!({"typ": "JWT", "kid": "one"}), json!({})),
        ),
        (
            "without a type",
            f.signed(&f.key, json!({"kid": "one"}), json!({})),
        ),
        (
            "without the ID of the key",
            f.signed(&f.key, json!({"typ": "at+jwt"}), json!({})),
        ),
        (
            "with an unknown key",
            f.signed(&stranger, json!({"typ": "at+jwt", "kid": "two"}), json!({})),
        ),
        ("signed by a stranger", f.signed(&stranger, at(), json!({}))),
        (
            "with an algorithm not listed",
            f.signed(&edwards, json!({"typ": "at+jwt", "kid": "ed"}), json!({})),
        ),
        (
            "with a critical header",
            f.signed(
                &f.key,
                json!({"typ": "at+jwt", "kid": "one", "crit": ["b64"]}),
                json!({}),
            ),
        ),
        ("without a signature", format!("{}.{}.", parts[0], parts[1])),
        ("with the algorithm none", format!("{none}.{}.", parts[1])),
        (
            "with other claims",
            format!(
                "{}.{}.{}",
                parts[0],
                f.token(json!({"scope": "admin"}))
                    .split('.')
                    .nth(1)
                    .unwrap(),
                parts[2]
            ),
        ),
        ("not a JWT", "abc".into()),
        ("empty", String::new()),
        ("three empty parts", "..".into()),
        ("far too long", format!("{good}{}", "A".repeat(20_000))),
        ("with padding", format!("{good}==")),
    ] {
        let error = v.verify(&token, &[]).await.expect_err(name);
        assert_eq!(error.code(), Some("invalid_token"), "{name}: {error}");
        assert!(
            token.len() < 6 || !format!("{error} {error:?}").contains(&token),
            "{name}"
        );
    }
    v.verify(&good, &[]).await.unwrap();
    assert_eq!(
        code(v.verify(&good, &["invoices:read", "admin"]).await),
        "insufficient_scope"
    );
    let close = f.token(json!({"exp": now - 20, "iat": now + 20, "nbf": now + 20}));
    v.verify(&close, &[]).await.unwrap();
}

#[tokio::test]
async fn algorithms() {
    let f = FakeIssuer::start().await;
    for key in [
        Key::rsa("RS256", "RS256"),
        Key::rsa("PS256", "PS256"),
        Key::edwards("EdDSA"),
    ] {
        f.set(|s| s.keys = vec![key.published()]);
        let token = f.signed(
            &key,
            json!({"typ": "application/at+jwt", "kid": key.id}),
            json!({}),
        );
        let only = |algorithm| {
            Verifier::new(VerifierConfig {
                algorithms: vec![algorithm],
                ..f.config()
            })
            .unwrap()
        };
        let want = if key.id == "RS256" {
            ""
        } else {
            "invalid_token"
        };
        assert_eq!(
            code(f.verifier().verify(&token, &[]).await),
            want,
            "{}",
            key.id
        );
        assert_eq!(
            code(only(Algorithm::Es256).verify(&token, &[]).await),
            "invalid_token"
        );
        let algorithm = [Algorithm::Rs256, Algorithm::Ps256, Algorithm::EdDsa]
            .into_iter()
            .find(|a| a.as_str() == key.id)
            .unwrap();
        assert_eq!(
            code(only(algorithm).verify(&token, &[]).await),
            "",
            "{}",
            key.id
        );
        f.set(|s| s.keys[0]["alg"] = "ES256".into());
        assert_eq!(
            code(only(algorithm).verify(&token, &[]).await),
            "invalid_token"
        );
        f.set(|s| s.keys[0] = support::with(&key.published(), json!({"use": "enc"})));
        assert_eq!(
            code(only(algorithm).verify(&token, &[]).await),
            "invalid_token"
        );
    }
    assert!(
        Verifier::new(VerifierConfig {
            algorithms: vec![],
            ..f.config()
        })
        .is_err()
    );
}

#[tokio::test]
async fn keys_are_kept_and_loaded_again() {
    let f = FakeIssuer::start().await;
    let v = Arc::new(f.verifier());
    let many: Vec<_> = (0..50)
        .map(|_| {
            let (v, token) = (v.clone(), f.token(json!({})));
            tokio::spawn(async move { v.verify(&token, &[]).await.map(drop) })
        })
        .collect();
    for one in many {
        one.await.unwrap().unwrap();
    }
    assert_eq!(f.hits("/keys"), 1);
    let check = async |token: String, want: &str, loads: usize| {
        assert_eq!(code(v.verify(&token, &[]).await), want);
        assert_eq!(f.hits("/keys"), loads);
    };
    let next = Key::new("two");
    let rotated = |kid: &str| f.signed(&next, json!({"typ": "at+jwt", "kid": kid}), json!({}));
    check(rotated("two"), "invalid_token", 1).await;
    f.set(|s| s.keys = vec![next.published(), f.key.published()]);
    f.pass(60);
    check(rotated("two"), "", 2).await;
    for _ in 0..3 {
        check(rotated("three"), "invalid_token", 2).await;
    }
    f.set(|s| s.keys = vec![next.published()]);
    f.pass(300);
    check(f.token(json!({})), "invalid_token", 3).await;
    f.set(|s| s.down = true);
    f.pass(300);
    check(rotated("two"), "", 4).await;
    check(rotated("two"), "", 4).await;
    f.pass(3600);
    assert_eq!(code(v.verify(&rotated("two"), &[]).await), "another error");
    f.set(|s| s.down = false);
    f.pass(5);
    check(rotated("two"), "", f.hits("/keys") + 1).await;
}

#[tokio::test]
async fn an_abandoned_request_does_not_block_the_keys() {
    let f = FakeIssuer::start().await;
    let (v, token) = (f.verifier(), f.token(json!({})));
    let gone = tokio::time::timeout(Duration::ZERO, v.verify(&token, &[])).await;
    assert!(gone.is_err());
    v.verify(&token, &[]).await.unwrap();
}

#[tokio::test]
async fn the_issuer_has_to_be_the_right_one() {
    for change in [
        json!({"issuer": "https://other.example.com"}),
        json!({"jwks_uri": null}),
        json!({"jwks_uri": "http://keys.example.com/"}),
    ] {
        let f = FakeIssuer::start().await;
        f.set(|s| s.metadata = support::with(&s.metadata, change.clone()));
        let refused = f.verifier().verify(&f.token(json!({})), &[]).await;
        assert_eq!(code(refused), "another error", "{change}");
    }
    let name = "https://north.example.com";
    assert!(Verifier::new(VerifierConfig::new(name, API)).is_ok());
    for name in [
        "",
        "north.example.com",
        "http://north.example.com",
        "https:north.example.com",
        " https://north.example.com",
        "https://north.example.com/",
        "https://a:b@north.example.com",
        "https://north.example.com?x=1",
        "https://north.example.com#x",
    ] {
        let refused = Verifier::new(VerifierConfig::new(name, API));
        assert!(matches!(refused, Err(Error::Misuse(_))), "{name}");
    }
    let refused = Verifier::new(VerifierConfig::new(name, "http://api.example.com"));
    assert!(refused.is_err());
}

#[tokio::test]
async fn an_answer_from_another_address_is_not_used() {
    let (f, other) = (FakeIssuer::start().await, FakeIssuer::start().await);
    f.set(|s| {
        s.metadata["jwks_uri"] = format!("{}/moved", f.url).into();
        s.reply = (302, Value::Null);
        s.location = Some(format!("{}/keys", other.url));
    });
    let token = f.signed(&other.key, at(), json!({}));
    assert_eq!(
        code(f.verifier().verify(&token, &[]).await),
        "another error"
    );
    assert_eq!(other.hits("/keys"), 0);
    let follows = VerifierConfig {
        http_client: Some(authzero::reqwest::Client::new()),
        ..f.config()
    };
    let refused = Verifier::new(follows).unwrap().verify(&token, &[]).await;
    assert_eq!(code(refused), "another error");
    assert_eq!(other.hits("/keys"), 1);
}

#[tokio::test]
async fn opaque_tokens_are_introspected() {
    let f = FakeIssuer::start().await;
    let said = |change| {
        support::with(
            &f.claims(change),
            json!({"active": true, "token_type": "Bearer"}),
        )
    };
    assert_eq!(
        code(f.verifier().verify("opaque", &[]).await),
        "invalid_token"
    );
    assert_eq!(f.hits("/introspect"), 0);
    let credential = Some(Credential::secret("my api", "a:b c").unwrap());
    let v = Verifier::new(VerifierConfig {
        credential,
        ..f.config()
    })
    .unwrap();
    let active = said(json!({}));
    f.set(|s| s.reply = (200, active));
    for _ in 0..3 {
        let got = v.verify("opaque", &["invoices:read"]).await.unwrap();
        assert_eq!(got.subject, "user-1");
    }
    assert_eq!(f.hits("/introspect"), 1);
    assert_eq!(f.last().form()["token"], "opaque");
    assert_eq!(f.last().basic(), "my+api:a%3Ab+c");
    f.set(|s| s.reply = (200, json!({"active": false})));
    f.pass(10);
    for _ in 0..2 {
        assert_eq!(code(v.verify("opaque", &[]).await), "invalid_token");
    }
    assert_eq!(f.hits("/introspect"), 2);
    let short = said(json!({"exp": f.seconds() + 4}));
    f.set(|s| s.reply = (200, short));
    v.verify("short", &[]).await.unwrap();
    f.pass(4);
    assert_eq!(code(v.verify("short", &[]).await), "invalid_token");
    assert_eq!(f.hits("/introspect"), 4);
    for change in [
        json!({"aud": "https://other.example.com"}),
        json!({"aud": null}),
        json!({"iss": "https://other.example.com"}),
        json!({"iss": ""}),
        json!({"exp": null}),
        json!({"iat": 0}),
        json!({"cnf": {"x5t#S256": "a"}}),
    ] {
        let reply = said(change.clone());
        f.set(|s| s.reply = (200, reply));
        let refused = v.verify(&change.to_string(), &[]).await;
        assert_eq!(code(refused), "invalid_token", "{change}");
    }
    let bare = json!({"active": true, "aud": API, "exp": f.seconds() + 60});
    f.set(|s| s.reply = (200, bare));
    assert_eq!(v.verify("bare", &[]).await.unwrap().subject, "");
    f.set(|s| s.reply = (200, json!({"active": "true"})));
    assert_eq!(code(v.verify("unclear", &[]).await), "another error");
    f.set(|s| s.reply = (401, json!({"error": "invalid_client"})));
    let Err(Error::Problem(problem)) = v.verify("failed", &[]).await else {
        panic!("a failed introspection is no problem");
    };
    assert_eq!(
        (problem.status, problem.code.as_str()),
        (401, "invalid_client")
    );
    let asked = f.hits("/introspect");
    assert_eq!(
        code(v.verify(&"a".repeat(20_000), &[]).await),
        "invalid_token"
    );
    assert_eq!(code(v.verify("", &[]).await), "invalid_token");
    assert_eq!(f.hits("/introspect"), asked);
}

fn headers(authorization: &str, proofs: &[&str]) -> HeaderMap {
    let mut headers = HeaderMap::new();
    if !authorization.is_empty() {
        headers.insert("authorization", authorization.parse().unwrap());
    }
    for proof in proofs {
        headers.append("dpop", proof.parse().unwrap());
    }
    headers
}

#[tokio::test]
async fn proofs() {
    let f = FakeIssuer::start().await;
    let (device, other) = (Key::new(""), Key::new(""));
    let now = f.seconds();
    let token = f.token(json!({"cnf": {"jkt": device.thumbprint()}}));
    let plain = f.token(json!({}));
    let v = f.verifier();
    let check = async |v: &Verifier, sent: String, proofs: &[&str]| {
        let headers = headers(&sent, proofs);
        code(v.verify_request(&Method::GET, &here(), &headers, &[]).await)
    };
    let prove = |claims: Value| device.prove(&token, now, json!({}), claims);
    let good = || prove(json!({}));
    let private = support::with(&device.jwk, json!({"d": "AAAA"}));
    let bad = "invalid_dpop_proof";
    let bound = format!("DPoP {token}");
    let at_address = |address: &str| vec![prove(json!({"htu": address}))];
    for (name, want, sent, proofs) in [
        ("good", "", bound.clone(), vec![good()]),
        ("small letters", "", format!("dpop {token}"), vec![good()]),
        (
            "another writing of the host",
            "",
            bound.clone(),
            at_address("HTTPS://API.example.com:443/v1/invoices?a=b"),
        ),
        ("no proof", bad, bound.clone(), vec![]),
        ("two proofs", bad, bound.clone(), vec![good(), good()]),
        (
            "as a Bearer token",
            "invalid_token",
            format!("Bearer {token}"),
            vec![good()],
        ),
        (
            "an unbound token as DPoP",
            "invalid_token",
            format!("DPoP {plain}"),
            vec![good()],
        ),
        (
            "another key",
            bad,
            bound.clone(),
            vec![other.prove(&token, now, json!({}), json!({}))],
        ),
        (
            "another method",
            bad,
            bound.clone(),
            vec![prove(json!({"htm": "POST"}))],
        ),
        (
            "another path",
            bad,
            bound.clone(),
            at_address("https://api.example.com/v1/users"),
        ),
        (
            "a way around to the path",
            bad,
            bound.clone(),
            at_address("https://api.example.com/v1/users/../invoices"),
        ),
        (
            "another host",
            bad,
            bound.clone(),
            at_address("https://10.0.0.1/v1/invoices"),
        ),
        (
            "another port",
            bad,
            bound.clone(),
            at_address("https://api.example.com:80/v1/invoices"),
        ),
        (
            "another scheme",
            bad,
            bound.clone(),
            at_address("http://api.example.com/v1/invoices"),
        ),
        (
            "a user in the address",
            bad,
            bound.clone(),
            at_address("https://a@api.example.com/v1/invoices"),
        ),
        (
            "a path only",
            bad,
            bound.clone(),
            at_address("/v1/invoices"),
        ),
        (
            "another token",
            bad,
            bound.clone(),
            vec![device.prove("other", now, json!({}), json!({}))],
        ),
        (
            "no token",
            bad,
            bound.clone(),
            vec![prove(json!({"ath": null}))],
        ),
        (
            "too old",
            bad,
            bound.clone(),
            vec![prove(json!({"iat": now - 61}))],
        ),
        (
            "too new",
            bad,
            bound.clone(),
            vec![prove(json!({"iat": now + 61}))],
        ),
        ("no ID", bad, bound.clone(), vec![prove(json!({"jti": ""}))]),
        (
            "a long ID",
            bad,
            bound.clone(),
            vec![prove(json!({"jti": "a".repeat(201)}))],
        ),
        (
            "another type",
            bad,
            bound.clone(),
            vec![device.prove(&token, now, json!({"typ": "JWT"}), json!({}))],
        ),
        (
            "a private key",
            bad,
            bound.clone(),
            vec![device.prove(&token, now, json!({"jwk": private}), json!({}))],
        ),
        (
            "the token as its own proof",
            bad,
            bound.clone(),
            vec![token.clone()],
        ),
        (
            "no token at all",
            "invalid_token",
            "DPoP ".into(),
            vec![good()],
        ),
        ("an empty header", "missing_token", String::new(), vec![]),
        (
            "two tokens in one header",
            "invalid_token",
            format!("Bearer {plain}, Bearer x"),
            vec![],
        ),
        (
            "a user name and password",
            "invalid_token",
            "Basic YTpi".into(),
            vec![],
        ),
        (
            "an unbound token as a bearer",
            "",
            format!("Bearer {plain}"),
            vec![],
        ),
    ] {
        let proofs: Vec<_> = proofs.iter().map(String::as_str).collect();
        assert_eq!(check(&v, sent, &proofs).await, want, "{name}");
    }
    let mut twice = headers(&format!("Bearer {plain}"), &[]);
    twice.append("authorization", HeaderValue::from_static("Bearer x"));
    let refused = v.verify_request(&Method::GET, &here(), &twice, &[]).await;
    assert_eq!(code(refused), "invalid_token");
    let once = good();
    assert_eq!(check(&v, bound.clone(), &[&once]).await, "");
    assert_eq!(check(&v, bound.clone(), &[&once]).await, bad);
    assert_eq!(code(v.verify(&token, &[]).await), bad);
    let strict = Verifier::new(VerifierConfig {
        require_dpop: true,
        ..f.config()
    })
    .unwrap();
    assert_eq!(
        check(&strict, format!("Bearer {plain}"), &[]).await,
        "invalid_token"
    );
    assert_eq!(check(&strict, bound.clone(), &[&good()]).await, "");
    assert_eq!(code(strict.verify(&plain, &[]).await), bad);
}

#[tokio::test]
async fn proofs_of_every_kind() {
    let f = FakeIssuer::start().await;
    let v = f.verifier();
    for (key, members) in [
        (Key::rsa("", "RS256"), ["e", "kty", "n"]),
        (Key::rsa("", "PS256"), ["e", "kty", "n"]),
        (Key::edwards(""), ["crv", "kty", "x"]),
    ] {
        let parts = members.map(|m| format!("\"{m}\":{}", key.jwk[m]));
        let thumbprint = support::hash(&format!("{{{}}}", parts.join(",")));
        let token = f.token(json!({"cnf": {"jkt": thumbprint}}));
        let proof = key.prove(&token, f.seconds(), json!({}), json!({}));
        let headers = headers(&format!("DPoP {token}"), &[&proof]);
        let got = v.verify_request(&Method::GET, &here(), &headers, &[]).await;
        assert_eq!(
            got.unwrap().key_thumbprint,
            Some(thumbprint),
            "{}",
            key.algorithm
        );
    }
}

#[tokio::test]
async fn answers_of_a_protected_api() {
    let f = FakeIssuer::start().await;
    let scopes = vec!["invoices:read".to_owned()];
    let v = Verifier::new(VerifierConfig {
        scopes,
        ..f.config()
    })
    .unwrap();
    let handle = async |v: &Verifier, authorization: String| -> Response<String> {
        let headers = headers(&authorization, &[]);
        match v
            .verify_request(&Method::GET, &here(), &headers, &["invoices:read"])
            .await
        {
            Ok(token) => Response::new(token.subject),
            Err(error) => v.refusal(&error).into(),
        }
    };
    let metadata =
        "resource_metadata=\"https://api.example.com/.well-known/oauth-protected-resource/v1\"";
    let scope = "scope=\"invoices:read\"";
    for (name, authorization, status, challenge, body) in [
        (
            "a good token",
            format!("Bearer {}", f.token(json!({}))),
            200,
            None,
            "user-1",
        ),
        (
            "no token",
            String::new(),
            401,
            Some(format!("Bearer {scope}, {metadata}")),
            r#"{"error":"missing_token"}"#,
        ),
        (
            "a bad token",
            "Bearer abc".into(),
            401,
            Some(format!(
                "Bearer error=\"invalid_token\", {scope}, {metadata}"
            )),
            r#"{"error":"invalid_token"}"#,
        ),
        (
            "a bad token with DPoP",
            "DPoP abc".into(),
            401,
            Some(format!(
                "DPoP algs=\"ES256 ES384 RS256 PS256 EdDSA\", error=\"invalid_token\", {scope}, {metadata}"
            )),
            r#"{"error":"invalid_token"}"#,
        ),
        (
            "too few scopes",
            format!("Bearer {}", f.token(json!({"scope": "openid"}))),
            403,
            Some(format!(
                "Bearer error=\"insufficient_scope\", {scope}, {metadata}"
            )),
            r#"{"error":"insufficient_scope"}"#,
        ),
        (
            "no proof",
            format!("DPoP {}", f.token(json!({"cnf": {"jkt": "a"}}))),
            401,
            Some(format!(
                "DPoP algs=\"ES256 ES384 RS256 PS256 EdDSA\", error=\"invalid_dpop_proof\", {scope}, {metadata}"
            )),
            r#"{"error":"invalid_dpop_proof"}"#,
        ),
    ] {
        let response = handle(&v, authorization).await;
        let sent = response.headers().get("www-authenticate");
        let sent = sent.map(|value| value.to_str().unwrap().to_owned());
        assert_eq!(
            (response.status().as_u16(), sent, response.body().as_str()),
            (status, challenge, body),
            "{name}"
        );
    }
    assert_eq!(
        v.metadata_path(),
        "/.well-known/oauth-protected-resource/v1"
    );
    let served = v.serve_metadata(&Method::GET);
    assert_eq!(
        serde_json::from_str::<Value>(&served.body).unwrap(),
        json!({
            "resource": API,
            "authorization_servers": [f.url],
            "scopes_supported": ["invoices:read"],
            "bearer_methods_supported": ["header"],
            "dpop_signing_alg_values_supported": ["ES256", "ES384", "RS256", "PS256", "EdDSA"],
        })
    );
    assert_eq!(served.headers["access-control-allow-origin"], "*");
    assert_eq!(v.serve_metadata(&Method::HEAD).body, "");
    assert_eq!(v.serve_metadata(&Method::POST).status, 405);
    f.set(|s| s.down = true);
    let down = handle(&f.verifier(), format!("Bearer {}", f.token(json!({})))).await;
    assert_eq!(down.status(), 503);
    assert!(down.headers().get("www-authenticate").is_none());
}
