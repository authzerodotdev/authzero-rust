use http::Method;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use crate::error::{Error, Result};
use crate::service::{Service, ServiceConfig};

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Entity {
    #[serde(rename = "type")]
    pub kind: String,
    pub id: String,
    #[serde(default, skip_serializing_if = "Map::is_empty")]
    pub properties: Map<String, Value>,
}

impl Entity {
    pub fn new(kind: impl Into<String>, id: impl Into<String>) -> Self {
        Self {
            kind: kind.into(),
            id: id.into(),
            properties: Map::new(),
        }
    }

    pub fn with(mut self, name: impl Into<String>, value: impl Into<Value>) -> Self {
        self.properties.insert(name.into(), value.into());
        self
    }
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Action {
    pub name: String,
    #[serde(default, skip_serializing_if = "Map::is_empty")]
    pub properties: Map<String, Value>,
}

impl Action {
    pub fn new(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            properties: Map::new(),
        }
    }

    pub fn with(mut self, name: impl Into<String>, value: impl Into<Value>) -> Self {
        self.properties.insert(name.into(), value.into());
        self
    }
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Question {
    pub subject: Entity,
    pub action: Action,
    pub resource: Entity,
    #[serde(default, skip_serializing_if = "Map::is_empty")]
    pub context: Map<String, Value>,
}

impl Question {
    pub fn new(subject: Entity, action: Action, resource: Entity) -> Self {
        Self {
            subject,
            action,
            resource,
            context: Map::new(),
        }
    }

    pub fn with(mut self, name: impl Into<String>, value: impl Into<Value>) -> Self {
        self.context.insert(name.into(), value.into());
        self
    }
}

#[derive(Clone, Debug, PartialEq)]
#[non_exhaustive]
pub struct Decision {
    pub allowed: bool,
    pub context: Map<String, Value>,
}

pub struct Decisions {
    service: Service,
    base: String,
}

opaque!(Decisions);

impl Decisions {
    pub fn new(config: ServiceConfig) -> Result<Self> {
        let base = format!("{}/access", config.issuer);
        Ok(Self {
            service: Service::new(config.or(base.clone(), "authzero:evaluate"))?,
            base: format!("{base}/v1"),
        })
    }

    pub async fn evaluate(&self, question: &Question) -> Result<Decision> {
        decision_of(&self.ask("evaluation", &json!(question)).await?)
    }

    pub async fn evaluate_all(&self, questions: &[Question]) -> Result<Vec<Decision>> {
        if questions.is_empty() {
            return Ok(Vec::new());
        }
        let said = self
            .ask("evaluations", &json!({ "evaluations": questions }))
            .await?;
        match said.get("evaluations") {
            Some(Value::Array(all)) if all.len() == questions.len() => {
                all.iter().map(decision_of).collect()
            }
            _ => Err(undecided()),
        }
    }

    async fn ask(&self, path: &str, body: &Value) -> Result<Value> {
        let address = format!("{}/{path}", self.base);
        self.service.call(Method::POST, &address, Some(body)).await
    }
}

fn decision_of(said: &Value) -> Result<Decision> {
    let allowed = said.get("decision").and_then(Value::as_bool);
    let context = match said.get("context") {
        None | Some(Value::Null) => Some(Map::new()),
        Some(context) => context.as_object().cloned(),
    };
    match (allowed, context) {
        (Some(allowed), Some(context)) => Ok(Decision { allowed, context }),
        _ => Err(undecided()),
    }
}

fn undecided() -> Error {
    Error::Unavailable("the answer holds no decision".into())
}
