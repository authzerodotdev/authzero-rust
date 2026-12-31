use std::error::Error as _;
use std::time::Duration;

use http::header::{ACCEPT, USER_AGENT};
use http::{HeaderMap, HeaderValue, Method, StatusCode};
use reqwest::redirect::Policy;
use serde::de::DeserializeOwned;
use url::{Host, Url};

use crate::error::{Error, Result};

const TIMEOUT: Duration = Duration::from_secs(10);
const MAX_ANSWER: usize = 4 << 20;

pub(crate) fn parse_address(name: &str, address: &str) -> Result<Url> {
    let refused = || Error::Misuse(format!("{name} has to be an https address"));
    let odd = |c: char| c.is_whitespace() || c.is_control() || c == '\\';
    let url = Url::parse(address).map_err(|_| refused())?;
    let written = address
        .get(url.scheme().len()..)
        .is_some_and(|rest| rest.starts_with("://"));
    let safe = match url.scheme() {
        "https" => true,
        "http" => local(&url),
        _ => false,
    };
    let bare = url.username().is_empty() && url.password().is_none() && url.fragment().is_none();
    if !safe || !bare || !written || address.contains(odd) {
        return Err(refused());
    }
    Ok(url)
}

fn local(url: &Url) -> bool {
    match url.host() {
        Some(Host::Domain(name)) => name == "localhost",
        Some(Host::Ipv4(ip)) => ip.is_loopback(),
        Some(Host::Ipv6(ip)) => ip.is_loopback(),
        None => false,
    }
}

pub(crate) struct Reply {
    pub status: StatusCode,
    pub headers: HeaderMap,
    pub body: Vec<u8>,
}

impl Reply {
    pub fn json<T: DeserializeOwned>(&self) -> Option<T> {
        serde_json::from_slice(&self.body).ok()
    }
}

#[derive(Clone)]
pub(crate) struct Transport(reqwest::Client);

impl Transport {
    pub fn new(given: Option<reqwest::Client>) -> Result<Self> {
        let made = || reqwest::Client::builder().redirect(Policy::none()).build();
        given
            .map_or_else(made, Ok)
            .map(Self)
            .map_err(|e| Error::Unavailable(format!("there is no HTTP client: {}", chain(e))))
    }

    pub async fn get(&self, address: &str) -> Result<Reply> {
        self.send(Method::GET, address, HeaderMap::new(), None)
            .await
    }

    pub async fn send(
        &self,
        method: Method,
        address: &str,
        mut headers: HeaderMap,
        body: Option<String>,
    ) -> Result<Reply> {
        let url = parse_url(address)?;
        let host = url.host_str().unwrap_or_default().to_owned();
        let failed = |e| Error::Unavailable(format!("{host} did not answer: {}", chain(e)));
        headers.insert(ACCEPT, HeaderValue::from_static("application/json"));
        headers.insert(USER_AGENT, HeaderValue::from_static("authzero-rust"));
        let mut request = self
            .0
            .request(method, url.clone())
            .timeout(TIMEOUT)
            .headers(headers);
        if let Some(body) = body {
            request = request.body(body);
        }
        let mut response = request.send().await.map_err(failed)?;
        if response.url() != &url {
            return Err(Error::Unavailable(format!(
                "{host} sent the request to another address"
            )));
        }
        let mut raw = Vec::new();
        while let Some(part) = response.chunk().await.map_err(failed)? {
            if raw.len() + part.len() > MAX_ANSWER {
                return Err(Error::Unavailable(format!(
                    "the answer of {host} is too long"
                )));
            }
            raw.extend_from_slice(&part);
        }
        Ok(Reply {
            status: response.status(),
            headers: std::mem::take(response.headers_mut()),
            body: raw,
        })
    }
}

pub(crate) fn parse_url(address: &str) -> Result<Url> {
    Url::parse(address)
        .ok()
        .filter(Url::has_host)
        .ok_or_else(|| Error::Misuse("the address of the request is not valid".into()))
}

fn chain(error: reqwest::Error) -> String {
    let error = error.without_url();
    let mut text = error.to_string();
    let mut source = error.source();
    while let Some(cause) = source {
        text = format!("{text}: {cause}");
        source = cause.source();
    }
    text
}

pub(crate) fn only<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    let mut all = headers.get_all(name).iter();
    all.next()
        .filter(|_| all.next().is_none())
        .and_then(|value| value.to_str().ok())
}
