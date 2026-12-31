mod support;

use std::sync::{Arc, Mutex};
use std::time::{Duration, UNIX_EPOCH};

use authzero::http::{HeaderMap, Method};
use authzero::{Event, Webhooks, WebhooksConfig};
use ring::hmac;
use ring::rand::SystemRandom;
use ring::signature::{Ed25519KeyPair, KeyPair};
use serde_json::{Value, json};
use support::{FakeIssuer, START, base64, base64_url, code};

const DELIVERED: &str = r#"{"id":"e1","type":"io.authzero.user.created.v1","subject":"user-1","data":{"email":"person@example.com"}}"#;

struct Sender {
    secret: [u8; 32],
    pair: Ed25519KeyPair,
}

impl Sender {
    fn new() -> Self {
        let rng = SystemRandom::new();
        let der = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        Self {
            secret: ring::rand::generate(&rng).unwrap().expose(),
            pair: Ed25519KeyPair::from_pkcs8(der.as_ref()).unwrap(),
        }
    }

    fn secret(&self) -> String {
        format!("whsec_{}", base64(self.secret))
    }

    fn public(&self) -> String {
        format!("whpk_{}", base64(self.pair.public_key()))
    }

    fn jwk(&self) -> Value {
        json!({"kty": "OKP", "crv": "Ed25519", "use": "sig", "x": base64_url(self.pair.public_key())})
    }

    fn delivery(&self, id: &str, at: u64) -> HeaderMap {
        let message = format!("{id}.{at}.{DELIVERED}");
        let key = hmac::Key::new(hmac::HMAC_SHA256, &self.secret);
        let mac = base64(hmac::sign(&key, message.as_bytes()));
        let signature = base64(self.pair.sign(message.as_bytes()));
        let mut headers = HeaderMap::new();
        headers.insert("webhook-id", id.parse().unwrap());
        headers.insert("webhook-timestamp", at.into());
        let signature = format!("v2,AAAA v1,{mac} v1a,{signature}");
        headers.insert("webhook-signature", signature.parse().unwrap());
        headers
    }
}

fn webhooks(keys: Vec<String>) -> Webhooks {
    let now = Arc::new(|| UNIX_EPOCH + Duration::from_secs(START));
    let config = WebhooksConfig {
        keys,
        now: Some(now),
        ..Default::default()
    };
    Webhooks::new(config).unwrap()
}

#[tokio::test]
async fn deliveries_are_verified() {
    let (s, stranger) = (Sender::new(), Sender::new());
    let change = |mut headers: HeaderMap, name: &'static str, value: &str| {
        headers.insert(name, value.parse().unwrap());
        headers
    };
    for key in [s.secret(), s.public()] {
        let w = webhooks(vec![stranger.secret(), stranger.public(), key.clone()]);
        let other = webhooks(vec![stranger.secret(), stranger.public()]);
        let changed = format!("{DELIVERED} ");
        let mut unsigned = s.delivery("e2", START);
        unsigned.remove("webhook-signature");
        let mut twice = s.delivery("e2", START);
        twice.append("webhook-id", "e3".parse().unwrap());
        for (name, want, by, headers, body) in [
            (
                "a changed body",
                "bad_signature",
                &w,
                s.delivery("e1", START),
                changed.as_str(),
            ),
            (
                "another ID",
                "bad_signature",
                &w,
                change(s.delivery("e2", START), "webhook-id", "e3"),
                DELIVERED,
            ),
            ("two IDs", "bad_signature", &w, twice, DELIVERED),
            ("no signature", "bad_signature", &w, unsigned, DELIVERED),
            (
                "no headers",
                "bad_signature",
                &w,
                HeaderMap::new(),
                DELIVERED,
            ),
            (
                "a time with a sign",
                "bad_signature",
                &w,
                change(s.delivery("e2", START), "webhook-timestamp", "+1800000000"),
                DELIVERED,
            ),
            (
                "another key",
                "bad_signature",
                &other,
                s.delivery("e1", START),
                DELIVERED,
            ),
            (
                "too old",
                "timestamp_too_old",
                &w,
                s.delivery("e1", START - 301),
                DELIVERED,
            ),
            (
                "too new",
                "timestamp_too_new",
                &w,
                s.delivery("e1", START + 301),
                DELIVERED,
            ),
            ("good", "", &w, s.delivery("e1", START - 300), DELIVERED),
            (
                "again",
                "duplicate_id",
                &w,
                s.delivery("e1", START),
                DELIVERED,
            ),
            ("the next one", "", &w, s.delivery("e2", START), DELIVERED),
        ] {
            let got = code(by.verify(&headers, body.as_bytes()).await);
            assert_eq!(got, want, "{}, {name}", &key[..5]);
        }
    }
    let bare = s.public()[5..].to_owned();
    for key in ["", "whsec_", "whsec_YWJj", "whsk_AAAA", "whpk_AAAA", &bare] {
        let config = WebhooksConfig {
            keys: vec![key.to_owned()],
            ..Default::default()
        };
        assert!(Webhooks::new(config).is_err(), "{key}");
    }
    assert!(Webhooks::new(WebhooksConfig::default()).is_err());
    let config = WebhooksConfig {
        key_set: Some("http://example.com/keys".into()),
        ..Default::default()
    };
    assert!(Webhooks::new(config).is_err());
}

#[tokio::test]
async fn published_keys_need_no_change_after_a_rotation() {
    let f = FakeIssuer::start().await;
    let (first, second) = (Sender::new(), Sender::new());
    f.set(|s| s.keys = vec![first.jwk()]);
    let config = WebhooksConfig {
        key_set: Some(format!("{}/keys", f.url)),
        now: Some(f.clock()),
        ..Default::default()
    };
    let w = Webhooks::new(config).unwrap();
    let check = async |s: &Sender, want: &str, loads: usize| {
        let headers = s.delivery(&support::unique(), f.seconds());
        assert_eq!(code(w.verify(&headers, DELIVERED.as_bytes()).await), want);
        assert_eq!(f.hits("/keys"), loads);
    };
    check(&first, "", 1).await;
    check(&first, "", 1).await;
    f.set(|s| s.keys = vec![second.jwk(), first.jwk()]);
    f.pass(60);
    check(&second, "", 2).await;
    check(&first, "", 2).await;
    check(&Sender::new(), "bad_signature", 2).await;
    f.set(|s| s.down = true);
    f.pass(300);
    check(&second, "", 3).await;
    f.pass(3600);
    check(&second, "another error", 4).await;
}

#[tokio::test]
async fn received_deliveries() {
    let s = Sender::new();
    let w = webhooks(vec![s.public()]);
    let got = Mutex::new(Vec::<Event>::new());
    let send = async |id: &str, body: &str, fails: bool| {
        let handle = async |event| {
            if fails {
                return Err("the database is away");
            }
            got.lock().unwrap().push(event);
            Ok(())
        };
        let headers = s.delivery(id, START);
        let answer = w
            .receive(&Method::POST, &headers, body.as_bytes(), handle)
            .await;
        answer.status.as_u16()
    };
    assert_eq!(send("e1", DELIVERED, true).await, 500);
    assert_eq!(send("e1", DELIVERED, false).await, 204);
    assert_eq!(send("e1", DELIVERED, false).await, 204);
    assert_eq!(got.lock().unwrap().len(), 1);
    assert_eq!(got.lock().unwrap()[0].kind, "io.authzero.user.created.v1");
    assert_eq!(got.lock().unwrap()[0].data["email"], "person@example.com");
    assert_eq!(send("e2", &format!("{DELIVERED} "), false).await, 401);
    assert_eq!(send("e3", &" ".repeat((1 << 20) + 1), false).await, 400);
    let nothing = async |_| Ok::<_, ()>(());
    let answer = w
        .receive(&Method::GET, &HeaderMap::new(), b"", nothing)
        .await;
    assert_eq!(
        (answer.status.as_u16(), &answer.headers["allow"]),
        (405, &"POST".parse().unwrap())
    );
}

#[tokio::test]
async fn an_abandoned_delivery_can_come_again() {
    let s = Sender::new();
    let w = Arc::new(webhooks(vec![s.secret()]));
    let headers = s.delivery("e1", START);
    let endless = async |_| std::future::pending::<Result<(), ()>>().await;
    let receive = w.receive(&Method::POST, &headers, DELIVERED.as_bytes(), endless);
    let gone = tokio::time::timeout(Duration::from_millis(20), receive).await;
    assert!(gone.is_err());
    tokio::task::yield_now().await;
    let (again, sent) = (w.clone(), headers.clone());
    let answer = tokio::spawn(async move {
        let handle = |_| async { Ok::<_, ()>(()) };
        again
            .receive(&Method::POST, &sent, DELIVERED.as_bytes(), handle)
            .await
            .status
    });
    assert_eq!(answer.await.unwrap(), 204);
    assert_eq!(
        code(w.verify(&headers, DELIVERED.as_bytes()).await),
        "duplicate_id"
    );
}
