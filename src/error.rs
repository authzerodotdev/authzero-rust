use std::fmt;
use std::time::Duration;

use http::header::RETRY_AFTER;
use serde_json::{Map, Value};

use crate::transport::Reply;

pub type Result<T, E = Error> = std::result::Result<T, E>;

#[derive(Clone, Debug)]
#[non_exhaustive]
pub enum Error {
    Refusal(Refusal),
    Problem(Box<Problem>),
    Misuse(String),
    Unavailable(String),
}

impl Error {
    pub fn code(&self) -> Option<&str> {
        match self {
            Self::Refusal(refusal) => Some(refusal.code.as_str()),
            Self::Problem(problem) => Some(&problem.code),
            Self::Misuse(_) | Self::Unavailable(_) => None,
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Refusal(refusal) => refusal.fmt(f),
            Self::Problem(problem) => problem.fmt(f),
            Self::Misuse(reason) | Self::Unavailable(reason) => f.write_str(reason),
        }
    }
}

impl std::error::Error for Error {}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Code {
    MissingToken,
    InvalidToken,
    InvalidDpopProof,
    InsufficientScope,
    TimestampTooOld,
    TimestampTooNew,
    BadSignature,
    DuplicateId,
}

impl Code {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::MissingToken => "missing_token",
            Self::InvalidToken => "invalid_token",
            Self::InvalidDpopProof => "invalid_dpop_proof",
            Self::InsufficientScope => "insufficient_scope",
            Self::TimestampTooOld => "timestamp_too_old",
            Self::TimestampTooNew => "timestamp_too_new",
            Self::BadSignature => "bad_signature",
            Self::DuplicateId => "duplicate_id",
        }
    }
}

impl fmt::Display for Code {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Clone, Debug)]
pub struct Refusal {
    pub code: Code,
    pub reason: String,
    pub(crate) scopes: Vec<String>,
    pub(crate) dpop: bool,
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code, self.reason)
    }
}

impl std::error::Error for Refusal {}

pub(crate) fn refuse(code: Code, reason: impl Into<String>) -> Error {
    Error::Refusal(Refusal {
        code,
        reason: reason.into(),
        scopes: Vec::new(),
        dpop: false,
    })
}

#[derive(Clone)]
#[non_exhaustive]
pub struct Problem {
    pub status: u16,
    pub code: String,
    pub title: String,
    pub detail: String,
    pub retry_after: Option<Duration>,
    pub body: Option<Map<String, Value>>,
}

impl fmt::Display for Problem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} {}", self.status, self.code)?;
        match (self.detail.as_str(), self.title.as_str()) {
            ("", "") => Ok(()),
            ("", said) | (said, _) => write!(f, ": {said}"),
        }
    }
}

impl fmt::Debug for Problem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Problem({self})")
    }
}

impl std::error::Error for Problem {}

impl From<&Reply> for Error {
    fn from(reply: &Reply) -> Self {
        Self::Problem(Box::new(Problem::from(reply)))
    }
}

impl From<&Reply> for Problem {
    fn from(reply: &Reply) -> Self {
        let body = reply.json::<Map<String, Value>>();
        let said = |name: &str| body.as_ref()?.get(name)?.as_str().map(str::to_owned);
        let retry_after = reply.headers.get(RETRY_AFTER);
        Self {
            status: reply.status.as_u16(),
            code: said("code")
                .or_else(|| said("error"))
                .unwrap_or_else(|| "unknown".into()),
            title: said("title").unwrap_or_default(),
            detail: said("detail")
                .or_else(|| said("error_description"))
                .unwrap_or_else(|| problems(body.as_ref())),
            retry_after: retry_after
                .and_then(|v| v.to_str().ok()?.parse().ok())
                .filter(|seconds| *seconds > 0)
                .map(Duration::from_secs),
            body,
        }
    }
}

fn problems(body: Option<&Map<String, Value>>) -> String {
    let all = body.and_then(|b| b.get("problems")?.as_array());
    let one = |p: &Value| {
        let part = |name| p.get(name).and_then(Value::as_str).unwrap_or_default();
        format!("{}: {}", part("at"), part("message"))
    };
    all.map(|all| all.iter().map(one).collect::<Vec<_>>().join("; "))
        .unwrap_or_default()
}
