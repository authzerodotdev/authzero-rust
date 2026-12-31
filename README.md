<a href="https://authzero.dev"><picture><source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/authzerodotdev/authzerodotdev/main/logo-light.png"><img src="https://raw.githubusercontent.com/authzerodotdev/authzerodotdev/main/logo-dark.png" alt="AuthZero" width="228"></picture></a>

# AuthZero for Rust

This library connects a Rust program to [AuthZero](https://authzero.dev). It has six parts, and each works alone. It is async, contains no unsafe code and depends on no web framework.

| Part | What it does |
| --- | --- |
| `Verifier` | Checks the access tokens your API receives, with scopes, DPoP and the metadata that MCP clients look for |
| `Webhooks` | Checks deliveries with a secret, a public key or the published keys of the endpoint |
| `Service` | Gets access tokens for a service with a secret or a private key, and keeps them until shortly before they end |
| `Decisions` | Asks whether somebody may do something, with AuthZEN |
| `Management` | Calls the management API and turns its problems into errors |
| `McpServers` | Turns the operations of an API into tools of an MCP server, reached with `Management::mcp_servers` |

```sh
cargo add authzero
```

## Protect an API

`verify_request` takes the method, the address and the headers of a request. `refusal` turns an error into the status, the headers and the body of the answer. With axum:

```rust
use std::sync::Arc;

use authzero::{Verifier, VerifierConfig};
use axum::Router;
use axum::extract::{OriginalUri, Request, State};
use axum::http::Method;
use axum::response::{IntoResponse, Response};
use axum::routing::get;

async fn invoices(State(verifier): State<Arc<Verifier>>, OriginalUri(address): OriginalUri, request: Request) -> Response {
    match verifier.verify_request(request.method(), &address, request.headers(), &["invoices:read"]).await {
        Ok(token) => format!("read by {}", token.subject).into_response(),
        Err(error) => verifier.refusal(&error).into(),
    }
}

async fn metadata(State(verifier): State<Arc<Verifier>>, method: Method) -> Response {
    verifier.serve_metadata(&method).into()
}

fn api() -> authzero::Result<Router> {
    let verifier = Arc::new(Verifier::new(VerifierConfig {
        scopes: vec!["invoices:read".into()],
        ..VerifierConfig::new("https://YOUR-APPLICATION.authzero.dev", "https://api.example.com")
    })?);
    let path = verifier.metadata_path().to_owned();
    Ok(Router::new().route("/invoices", get(invoices)).route(&path, get(metadata)).with_state(verifier))
}
```

An `Answer` becomes a `http::Response` with `into()`. If your framework has its own types, copy `status`, `headers` and `body`.

The other parts are shown in the [documentation](https://developers.authzero.dev/sdks).

## What it checks

- The token has the type `at+jwt`, so an ID token is refused. It is signed with `ES256` or `RS256` by a key that the issuer publishes. `algorithms` changes the list.
- The issuer and the audience are exactly the ones you named. The token has not ended. Clocks may differ by 30 seconds.
- A token that is bound to a key comes with a proof for this request, and the proof was not used before. `require_dpop` refuses all other tokens.
- A token that is not a JWT is sent to the introspection endpoint if you gave a `credential`. Otherwise it is refused.

The address in a proof is compared with the origin of `audience` and the path of the request. If a proxy in front of your API or a nested router changes the path, proofs do not fit. Give `verify_request` the path that the caller used.

## Errors

`Error::Refusal` means that a token or a delivery is not good. Its `code` is stable. `Error::Problem` is an answer of AuthZero with an error, with `status`, `code` and, after a `429`, `retry_after`. `Error::Misuse` means that a setting or an argument is not usable. `Error::Unavailable` means that AuthZero could not be asked or gave no usable answer. No error contains a token or a secret, and secrets are left out of `Debug`.

A decision with an error is never a yes: `evaluate` returns `Err`.

## Webhooks need the unchanged body

Give `verify` or `receive` the body as it arrived, as bytes. `receive` also runs your function once for each event and says how to answer. If your function fails, or the request is dropped before it ends, the event can come again. Limit the size of the body when you read it: more than 1 MiB is refused.

## More than one process

Used proofs and the IDs of webhooks are kept in memory. If your service runs more than once, implement `SeenStore` with something that all of them share, and set `proofs` and `seen`. `add` has to check and remember in one step.

## Your own HTTP client

Every part takes a `reqwest::Client` in `http_client`. Build it with `redirect(Policy::none())`: an answer that came after a redirect is refused, but only your client can keep the request from being sent on. The crate exports the `http` and `reqwest` it uses, so the versions fit.

## Requirements

Rust 1.88 or later and a Tokio runtime. Private keys are PKCS #8 PEM or JWK: EC P-256 or P-384 with the public key inside, Ed25519, or RSA with 2048 to 4096 bits. Addresses have to use HTTPS, except on your own computer.

Questions and security reports: [isroil@authzero.dev](mailto:isroil@authzero.dev). The license is [Apache 2.0](LICENSE).
