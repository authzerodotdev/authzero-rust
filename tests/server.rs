mod support;

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, UNIX_EPOCH};

use authzero::http::{HeaderMap, HeaderName, Method, Uri};
use authzero::reqwest::Client;
use authzero::reqwest::dns::{Addrs, Name, Resolve, Resolving};
use authzero::reqwest::redirect::Policy;
use authzero::{
    Credential, Decisions, Error, Management, McpPlanUse, McpServerChanges, NewMcpServer, Question,
    Service, ServiceConfig, Verifier, VerifierConfig, Webhooks, WebhooksConfig,
};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, ring, verify_tls12_signature, verify_tls13_signature};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{CertificateError, ClientConfig, DigitallySignedStruct, SignatureScheme};
use serde_json::{Value, json};
use support::code;

const VARIABLE: &str = "AUTHZERO_TEST_SERVER";
const READ: &str = "invoices:read";

#[derive(Debug)]
struct Pinned {
    certificate: CertificateDer<'static>,
    provider: Arc<CryptoProvider>,
}

impl ServerCertVerifier for Pinned {
    fn verify_server_cert(
        &self,
        sent: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        if *sent == self.certificate {
            return Ok(ServerCertVerified::assertion());
        }
        Err(CertificateError::UnknownIssuer.into())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        sent: &CertificateDer<'_>,
        signed: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        let known = &self.provider.signature_verification_algorithms;
        verify_tls12_signature(message, sent, signed, known)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        sent: &CertificateDer<'_>,
        signed: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        let known = &self.provider.signature_verification_algorithms;
        verify_tls13_signature(message, sent, signed, known)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        let known = &self.provider.signature_verification_algorithms;
        known.supported_schemes()
    }
}

struct Everywhere {
    address: SocketAddr,
    connections: Arc<AtomicUsize>,
}

impl Resolve for Everywhere {
    fn resolve(&self, _: Name) -> Resolving {
        self.connections.fetch_add(1, Ordering::SeqCst);
        let all: Addrs = Box::new([self.address].into_iter());
        Box::pin(std::future::ready(Ok(all)))
    }
}

struct Server {
    said: Value,
    issuer: String,
}

impl Server {
    fn text(&self, path: &str) -> &str {
        let found = self.said.pointer(path).and_then(Value::as_str);
        found.unwrap_or_else(|| panic!("{path} is missing"))
    }

    fn client(&self) -> Client {
        self.counted(Arc::default())
    }

    #[allow(deprecated)]
    fn counted(&self, connections: Arc<AtomicUsize>) -> Client {
        let pem = self.text("/certificate");
        let body: String = pem.lines().filter(|l| !l.starts_with("-----")).collect();
        let provider = Arc::new(ring::default_provider());
        let pinned = Pinned {
            certificate: STANDARD.decode(body).unwrap().into(),
            provider: provider.clone(),
        };
        let tls = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(pinned))
            .with_no_client_auth();
        let address = self.text("/address").parse().unwrap();
        Client::builder()
            .use_preconfigured_tls(tls)
            .dns_resolver(Arc::new(Everywhere {
                address,
                connections,
            }))
            .redirect(Policy::none())
            .pool_max_idle_per_host(0)
            .no_proxy()
            .build()
            .unwrap()
    }

    fn secret(&self, who: &str) -> Credential {
        let part = |name| self.text(&format!("/{who}/{name}"));
        Credential::secret(part("client_id"), part("client_secret")).unwrap()
    }

    fn key(&self, who: &str) -> Credential {
        let part = |name| self.text(&format!("/{who}/{name}"));
        Credential::private_key(part("client_id"), part("private_key")).unwrap()
    }

    fn service(&self, credential: Credential, resource: &str) -> ServiceConfig {
        ServiceConfig {
            resource: Some(self.text(resource).into()),
            scopes: vec![READ.into()],
            http_client: Some(self.client()),
            ..ServiceConfig::new(&self.issuer, credential)
        }
    }

    fn verifier(&self, audience: &str) -> VerifierConfig {
        VerifierConfig {
            http_client: Some(self.client()),
            ..VerifierConfig::new(&self.issuer, self.text(audience))
        }
    }

    fn management(&self) -> Management {
        let issuer = self.text("/console/issuer");
        Management::with(ServiceConfig {
            http_client: Some(self.client()),
            ..ServiceConfig::new(issuer, self.key("console"))
        })
        .unwrap()
    }
}

#[tokio::test]
async fn a_real_server() {
    let Ok(file) = std::env::var(VARIABLE) else {
        println!("{VARIABLE} is not set");
        return;
    };
    let said: Value = serde_json::from_slice(&std::fs::read(file).unwrap()).unwrap();
    let issuer = said["issuer"].as_str().unwrap().to_owned();
    let s = Server { said, issuer };
    tokens(&s).await;
    println!("tokens: ok");
    opaque_tokens(&s).await;
    println!("opaque tokens: ok");
    decisions(&s).await;
    println!("decisions: ok");
    management(&s).await;
    println!("management: ok");
    mcp_servers(&s).await;
    println!("MCP servers: ok");
    webhooks(&s).await;
    println!("webhooks: ok");
}

async fn tokens(s: &Server) {
    let bound = ServiceConfig {
        dpop: true,
        ..s.service(s.key("with_key"), "/strict_audience")
    };
    for (name, config, audience, client, scope, want) in [
        (
            "with a secret",
            s.service(s.secret("with_secret"), "/audience"),
            "/audience",
            "with_secret",
            READ,
            200,
        ),
        (
            "with a key",
            s.service(s.key("with_key"), "/audience"),
            "/audience",
            "with_key",
            READ,
            200,
        ),
        ("bound", bound, "/strict_audience", "with_key", READ, 200),
        (
            "without the scope",
            s.service(s.secret("with_secret"), "/audience"),
            "/audience",
            "with_secret",
            "invoices:write",
            403,
        ),
    ] {
        let strict = config.dpop;
        let v = Verifier::new(VerifierConfig {
            require_dpop: strict,
            ..s.verifier(audience)
        })
        .unwrap();
        let address = format!("{}/invoices?page=2", s.text(audience));
        let service = Service::new(config).unwrap();
        let headers = service.headers(&Method::GET, &address).await.unwrap();
        let address: Uri = address.parse().unwrap();
        let got = v
            .verify_request(&Method::GET, &address, &headers, &[scope])
            .await;
        match got {
            Ok(token) => {
                assert_eq!(want, 200, "{name}");
                assert_eq!(
                    token.client_id,
                    s.text(&format!("/{client}/client_id")),
                    "{name}"
                );
                assert_eq!(token.key_thumbprint.is_some(), strict, "{name}");
            }
            Err(e) => assert_eq!(v.refusal(&e).status.as_u16(), want, "{name}: {e}"),
        }
    }
    let wrong = Credential::secret(s.text("/with_secret/client_id"), "wrong").unwrap();
    let refused = Service::new(s.service(wrong, "/audience"))
        .unwrap()
        .token()
        .await;
    let Err(Error::Problem(p)) = refused else {
        panic!("a wrong secret is no problem");
    };
    assert_eq!((p.status, p.code.as_str()), (401, "invalid_client"));
}

async fn opaque_tokens(s: &Server) {
    let service = Service::new(s.service(s.secret("with_secret"), "/opaque_audience")).unwrap();
    let token = service.token().await.unwrap().value;
    assert!(!token.contains('.'));
    let asked = Arc::new(AtomicUsize::new(0));
    let v = Verifier::new(VerifierConfig {
        credential: Some(s.secret("reader")),
        http_client: Some(s.counted(asked.clone())),
        ..s.verifier("/opaque_audience")
    })
    .unwrap();
    let got = v.verify(&token, &[READ]).await.unwrap();
    assert_eq!(got.client_id, s.text("/with_secret/client_id"));
    let once = asked.load(Ordering::SeqCst);
    v.verify(&token, &[READ]).await.unwrap();
    assert_eq!((once, asked.load(Ordering::SeqCst)), (2, 2));
    assert_eq!(
        code(v.verify(&format!("{token}x"), &[]).await),
        "invalid_token"
    );
    assert_eq!(asked.load(Ordering::SeqCst), 3);
    let without = Verifier::new(s.verifier("/opaque_audience")).unwrap();
    assert_eq!(code(without.verify(&token, &[]).await), "invalid_token");
}

async fn decisions(s: &Server) {
    let d = Decisions::new(ServiceConfig {
        http_client: Some(s.client()),
        ..ServiceConfig::new(&s.issuer, s.secret("with_secret"))
    })
    .unwrap();
    let question = |name: &str| serde_json::from_value::<Question>(s.said[name].clone()).unwrap();
    let (allowed, denied) = (question("allowed"), question("denied"));
    assert!(d.evaluate(&allowed).await.unwrap().allowed);
    assert!(!d.evaluate(&denied).await.unwrap().allowed);
    let both = d.evaluate_all(&[denied, allowed]).await.unwrap();
    assert_eq!([both[0].allowed, both[1].allowed], [false, true]);
    assert!(d.evaluate(&Question::default()).await.is_err());
}

async fn management(s: &Server) {
    let m = s.management();
    let path = format!("/applications/{}/tenants", s.text("/console/application"));
    let body = json!({"name": "from-the-rust-sdk"});
    let made: Value = m.call(Method::POST, &path, Some(&body)).await.unwrap();
    let one = format!("{path}/{}", made["id"].as_str().unwrap());
    let found: Value = m.call(Method::GET, &one, None).await.unwrap();
    assert_eq!(found["name"], "from-the-rust-sdk");
    m.call::<Value>(Method::DELETE, &one, None).await.unwrap();
    let Err(Error::Problem(p)) = m.call::<Value>(Method::GET, &one, None).await else {
        panic!("a deleted tenant is no problem");
    };
    assert_eq!((p.status, p.code.as_str()), (404, "tenant_not_found"));
}

async fn mcp_servers(s: &Server) {
    let (m, application) = (s.management(), s.text("/console/application"));
    let servers = m.mcp_servers(application);
    let route = json!({
        "key": "rust-orders",
        "server": "https://orders.example",
        "token": {"api": s.text("/audience"), "scopes": [READ]},
    });
    let path = format!("/applications/{application}/relay/routes");
    m.call::<Value>(Method::POST, &path, Some(&route))
        .await
        .unwrap();
    let described = servers
        .describe_api("rust-orders", s.text("/openapi"))
        .await
        .unwrap();
    let tools: Vec<_> = described
        .operations
        .iter()
        .map(|o| o.tool.as_deref())
        .collect();
    assert_eq!(tools, [Some("get_order")]);
    let new = NewMcpServer {
        key: "rust-support".into(),
        name: Some("Support".into()),
        plans: vec![McpPlanUse {
            route: "rust-orders".into(),
            operations: vec!["getOrder".into()],
        }],
        ..Default::default()
    };
    let made = servers.create(&new).await.unwrap();
    assert_eq!(made.url, format!("{}/mcp/rust-support", s.issuer));
    let source = servers.draft("rust-orders", "getOrder").await.unwrap();
    let checked = servers.check("rust-orders", &source).await.unwrap();
    assert!(checked.problems.is_empty(), "{checked:?}");
    let mut better = source.clone();
    better["says"] = "One order with its state. Use it when the number is known.".into();
    for (next, version) in [(&source, 1), (&better, 2), (&better, 2)] {
        let tool = servers
            .publish("rust-support", "rust-orders", next)
            .await
            .unwrap();
        assert_eq!(
            (tool.published_version, tool.latest_version),
            (Some(version), version)
        );
        assert_eq!(next["says"], tool.says);
    }
    let first = servers
        .version("rust-support", "get_order", 1)
        .await
        .unwrap();
    assert_eq!(first["says"], source["says"]);
    let incomplete = json!({"name": "get_order"});
    let refused = servers
        .publish("rust-support", "rust-orders", &incomplete)
        .await;
    let Err(Error::Problem(p)) = refused else {
        panic!("an incomplete tool is no problem");
    };
    assert_eq!(p.code, "invalid_tool");
    assert!(p.detail.starts_with("/language: "), "{}", p.detail);
    let unnamed = servers
        .publish("rust-support", "rust-orders", &json!({}))
        .await;
    assert!(matches!(unnamed, Err(Error::Misuse(_))));
    servers
        .allow("rust-support", "rust-orders", &["read"])
        .await
        .unwrap();
    let changes = McpServerChanges {
        paused: Some(true),
        plans: Some(vec![]),
        ..Default::default()
    };
    let changed = servers.change("rust-support", &changes).await.unwrap();
    assert!(changed.paused && changed.plans.is_empty());
    assert_eq!(
        (changed.name.as_str(), changed.routes.len()),
        ("Support", 1)
    );
    assert_eq!(changed.tools[0].state, "open");
    assert!(servers.plans("rust-support").await.unwrap().is_empty());
    let forgotten = servers.forget_plan("rust-support", "a/b").await;
    assert_eq!(code(forgotten), "mcp_plan_not_found");
    servers
        .disallow("rust-support", "rust-orders")
        .await
        .unwrap();
    servers
        .unpublish("rust-support", "get_order")
        .await
        .unwrap();
    servers
        .delete_tool("rust-support", "get_order")
        .await
        .unwrap();
    assert!(servers.get("rust-support").await.unwrap().tools.is_empty());
    servers.delete("rust-support").await.unwrap();
    let left = servers.list().await.unwrap();
    assert!(left.iter().all(|server| server.key != "rust-support"));
}

async fn webhooks(s: &Server) {
    let all = s.said["deliveries"].as_array().unwrap();
    assert!(!all.is_empty());
    for d in all {
        let name = d["name"].as_str().unwrap();
        let keys = d["keys"].as_array().into_iter().flatten();
        let now = Duration::from_secs(d["now"].as_u64().unwrap());
        let w = Webhooks::new(WebhooksConfig {
            keys: keys.map(|k| k.as_str().unwrap().to_owned()).collect(),
            key_set: d["key_set"].as_str().map(str::to_owned),
            http_client: Some(s.client()),
            now: Some(Arc::new(move || UNIX_EPOCH + now)),
            ..Default::default()
        })
        .unwrap();
        let mut headers = HeaderMap::new();
        for (name, value) in d["headers"].as_object().unwrap() {
            let name: HeaderName = name.parse().unwrap();
            headers.insert(name, value.as_str().unwrap().parse().unwrap());
        }
        let body = d["body"].as_str().unwrap().as_bytes();
        for _ in 1..d["times"].as_u64().unwrap() {
            w.verify(&headers, body).await.unwrap();
        }
        let got = w.verify(&headers, body).await;
        assert_eq!(code(got), d["want"].as_str().unwrap(), "{name}");
    }
}
