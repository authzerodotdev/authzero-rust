use std::time::SystemTime;

use serde_json::{Map, Value};

use crate::clock::{LATEST, SECOND, moment};
use crate::error::{Code, Error, Result, refuse};

const LEEWAY: i64 = 30;

#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct Token {
    pub id: String,
    pub subject: String,
    pub client_id: String,
    pub tenant: Option<String>,
    pub scopes: Vec<String>,
    pub entitlements: Vec<String>,
    pub actors: Vec<String>,
    pub authorization_details: Vec<Map<String, Value>>,
    pub issued_at: Option<SystemTime>,
    pub expires_at: SystemTime,
    pub key_thumbprint: Option<String>,
    pub claims: Map<String, Value>,
}

impl Token {
    pub fn has(&self, scope: &str) -> bool {
        self.scopes.iter().any(|s| s == scope)
    }
}

pub(crate) fn invalid(reason: &str) -> Error {
    refuse(Code::InvalidToken, reason)
}

pub(crate) struct Expected<'a> {
    pub issuer: &'a str,
    pub audience: &'a str,
    pub now: i64,
    pub signed: bool,
}

impl Expected<'_> {
    pub fn check(&self, claims: Map<String, Value>) -> Result<Token> {
        let c = Claims(&claims);
        let signed = self.signed;
        let latest_start = self.now + LEEWAY * SECOND;
        if c.0.get("iss").map_or(signed, |iss| iss != self.issuer) {
            return Err(invalid("it is from another issuer"));
        }
        if !c.audiences()?.contains(&self.audience) {
            return Err(invalid("it is for another audience"));
        }
        let leeway = if signed { LEEWAY } else { 0 };
        let expires = c
            .seconds("exp")
            .filter(|exp| self.now < (exp + leeway) * SECOND);
        let Some(expires_at) = expires.and_then(moment) else {
            return Err(invalid("it has expired"));
        };
        let issued = c.seconds("iat").filter(|iat| iat * SECOND <= latest_start);
        if issued.is_none() && (signed || c.0.contains_key("iat")) {
            return Err(invalid("it was not issued yet"));
        }
        let begins = c.seconds("nbf").filter(|nbf| nbf * SECOND <= latest_start);
        if begins.is_none() && !c.without("nbf") {
            return Err(invalid("it is not valid yet"));
        }
        let (id, subject, client_id) = (c.text("jti")?, c.text("sub")?, c.text("client_id")?);
        if signed && [&id, &subject, &client_id].iter().any(|s| s.is_empty()) {
            return Err(invalid("a claim is missing"));
        }
        let tenant = Some(c.text("tenant_id")?).filter(|id| !id.is_empty());
        let scope = c.text("scope")?;
        Ok(Token {
            id,
            subject,
            client_id,
            tenant,
            scopes: words(&scope),
            entitlements: c.list("entitlements", |v| v.as_str().map(str::to_owned))?,
            actors: c.actors()?,
            authorization_details: c.list("authorization_details", |v| v.as_object().cloned())?,
            issued_at: issued.and_then(moment),
            expires_at,
            key_thumbprint: c.thumbprint()?,
            claims,
        })
    }
}

pub(crate) fn words(text: &str) -> Vec<String> {
    text.split(' ')
        .filter(|word| !word.is_empty())
        .map(str::to_owned)
        .collect()
}

pub(crate) struct Claims<'a>(pub &'a Map<String, Value>);

impl Claims<'_> {
    pub fn seconds(&self, name: &str) -> Option<i64> {
        let value = self.0.get(name)?.as_f64()?;
        (value > 0.0 && value < LATEST).then_some(value as i64)
    }

    fn without(&self, name: &str) -> bool {
        self.0
            .get(name)
            .is_none_or(|v| v.is_null() || v.as_f64() == Some(0.0))
    }

    fn text(&self, name: &str) -> Result<String> {
        match self.0.get(name) {
            None | Some(Value::Null) => Ok(String::new()),
            Some(Value::String(text)) => Ok(text.clone()),
            Some(_) => Err(unreadable()),
        }
    }

    fn list<T>(&self, name: &str, one: impl Fn(&Value) -> Option<T>) -> Result<Vec<T>> {
        match self.0.get(name) {
            None | Some(Value::Null) => Ok(Vec::new()),
            Some(Value::Array(all)) => all.iter().map(|v| one(v).ok_or_else(unreadable)).collect(),
            Some(_) => Err(unreadable()),
        }
    }

    fn audiences(&self) -> Result<Vec<&str>> {
        match self.0.get("aud") {
            Some(Value::String(one)) => Ok(vec![one]),
            Some(Value::Array(all)) => all
                .iter()
                .map(|v| v.as_str().ok_or_else(unreadable))
                .collect(),
            _ => Ok(Vec::new()),
        }
    }

    fn actors(&self) -> Result<Vec<String>> {
        let mut out = Vec::new();
        let mut within = self.0;
        while let Some(actor) = within.get("act").filter(|act| !act.is_null()) {
            within = actor.as_object().ok_or_else(unreadable)?;
            out.push(Claims(within).text("sub")?);
        }
        Ok(out)
    }

    fn thumbprint(&self) -> Result<Option<String>> {
        let Some(cnf) = self.0.get("cnf") else {
            return Ok(None);
        };
        cnf.as_object()
            .filter(|cnf| cnf.len() == 1)
            .and_then(|cnf| cnf.get("jkt")?.as_str())
            .filter(|jkt| !jkt.is_empty())
            .map(|jkt| Some(jkt.to_owned()))
            .ok_or_else(|| invalid("it is bound in a way that cannot be checked"))
    }
}

fn unreadable() -> Error {
    invalid("the claims cannot be read")
}
