use http::Method;
use serde::de::{DeserializeOwned, IgnoredAny};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use crate::encoding::form;
use crate::error::{Error, Result};
use crate::management::Management;

const TOOL_NOT_FOUND: &str = "mcp_tool_not_found";

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct McpPlanUse {
    pub route: String,
    pub operations: Vec<String>,
}

#[derive(Clone, Debug, Default, Serialize)]
pub struct NewMcpServer {
    pub key: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub instructions: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub domain: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub plans: Vec<McpPlanUse>,
}

#[derive(Clone, Debug, Default, Serialize)]
pub struct McpServerChanges {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub instructions: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub paused: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub domain: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub plans: Option<Vec<McpPlanUse>>,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default)]
#[non_exhaustive]
pub struct McpServer {
    pub key: String,
    pub name: String,
    pub instructions: String,
    pub paused: bool,
    pub url: String,
    pub domain: String,
    pub routes: Vec<McpServerRoute>,
    pub tools: Vec<McpTool>,
    pub plans: Vec<McpServerPlan>,
    pub warnings: Vec<McpServerWarning>,
    pub created_at: String,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default)]
#[non_exhaustive]
pub struct McpServerRoute {
    pub route: String,
    pub permissions: Vec<String>,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default)]
#[non_exhaustive]
pub struct McpServerPlan {
    pub route: String,
    pub operations: Vec<String>,
    pub closed: Vec<String>,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default)]
#[non_exhaustive]
pub struct McpServerWarning {
    pub code: String,
    pub tools: Vec<String>,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default)]
#[non_exhaustive]
pub struct McpTool {
    pub name: String,
    pub title: String,
    pub says: String,
    pub route: String,
    pub state: String,
    pub changes: bool,
    pub scopes: Vec<String>,
    pub latest_version: u32,
    pub published_version: Option<u32>,
    pub created_at: String,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default)]
#[non_exhaustive]
pub struct McpToolProblem {
    pub at: String,
    pub message: String,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default)]
#[non_exhaustive]
pub struct McpToolCheck {
    pub problems: Vec<McpToolProblem>,
    pub weak: Vec<McpToolProblem>,
    pub definition: Option<Map<String, Value>>,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default)]
#[non_exhaustive]
pub struct ApiDescription {
    pub title: String,
    pub version: String,
    pub server: String,
    pub operations: Vec<ApiOperation>,
    pub unnamed: u32,
    pub unfit: Vec<McpUnfitTool>,
    pub created_at: String,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default)]
#[non_exhaustive]
pub struct ApiOperation {
    pub operation: String,
    pub method: String,
    pub path: String,
    pub says: Option<String>,
    pub tool: Option<String>,
    pub reason: Option<String>,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default)]
#[non_exhaustive]
pub struct McpUnfitTool {
    pub mcp_server: String,
    pub tool: String,
    pub version: u32,
    pub problems: Vec<McpToolProblem>,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default)]
#[non_exhaustive]
pub struct McpPlan {
    pub id: String,
    pub route: String,
    pub source: Map<String, Value>,
    pub uses: u64,
    pub first_used_at: String,
    pub last_used_at: String,
}

#[derive(Deserialize)]
struct Servers {
    mcp_servers: Vec<McpServer>,
}

#[derive(Deserialize)]
struct Plans {
    plans: Vec<McpPlan>,
}

#[derive(Deserialize)]
struct Sourced {
    source: Value,
}

#[derive(Deserialize)]
struct Versioned {
    version: u32,
}

#[derive(Debug)]
pub struct McpServers<'a> {
    management: &'a Management,
    application: String,
}

impl<'a> McpServers<'a> {
    pub(crate) fn new(management: &'a Management, application: String) -> Self {
        Self {
            management,
            application,
        }
    }

    async fn call<T: DeserializeOwned>(
        &self,
        method: Method,
        parts: &[&str],
        body: Option<&Value>,
    ) -> Result<T> {
        let base = [
            segment("applications")?,
            segment(&self.application)?,
            "/relay".into(),
        ];
        let rest = parts.iter().map(|part| segment(part));
        let path = base.concat() + &rest.collect::<Result<String>>()?;
        self.management.call(method, &path, body).await
    }

    async fn delete_at(&self, parts: &[&str]) -> Result<()> {
        self.call::<IgnoredAny>(Method::DELETE, parts, None).await?;
        Ok(())
    }

    pub async fn list(&self) -> Result<Vec<McpServer>> {
        let all: Servers = self.call(Method::GET, &["mcp-servers"], None).await?;
        Ok(all.mcp_servers)
    }

    pub async fn get(&self, key: &str) -> Result<McpServer> {
        self.call(Method::GET, &["mcp-servers", key], None).await
    }

    pub async fn create(&self, server: &NewMcpServer) -> Result<McpServer> {
        self.call(Method::POST, &["mcp-servers"], Some(&json!(server)))
            .await
    }

    pub async fn change(&self, key: &str, changes: &McpServerChanges) -> Result<McpServer> {
        let parts = ["mcp-servers", key];
        self.call(Method::PATCH, &parts, Some(&json!(changes)))
            .await
    }

    pub async fn delete(&self, key: &str) -> Result<()> {
        self.delete_at(&["mcp-servers", key]).await
    }

    pub async fn describe_api(&self, route: &str, open_api: &str) -> Result<ApiDescription> {
        let parts = ["routes", route, "api-description"];
        let body = json!({ "document": open_api });
        self.call(Method::PUT, &parts, Some(&body)).await
    }

    pub async fn allow(&self, key: &str, route: &str, permissions: &[&str]) -> Result<()> {
        let parts = ["routes", route, "mcp-servers", key];
        let body = json!({ "permissions": permissions });
        self.call::<IgnoredAny>(Method::PUT, &parts, Some(&body))
            .await?;
        Ok(())
    }

    pub async fn disallow(&self, key: &str, route: &str) -> Result<()> {
        self.delete_at(&["routes", route, "mcp-servers", key]).await
    }

    pub async fn draft(&self, route: &str, operation: &str) -> Result<Value> {
        let parts = ["routes", route, "api-description", "operations", operation];
        let drafted: Sourced = self.call(Method::GET, &parts, None).await?;
        Ok(drafted.source)
    }

    pub async fn check(&self, route: &str, source: &Value) -> Result<McpToolCheck> {
        let parts = ["routes", route, "api-description", "check"];
        let body = json!({ "source": source });
        self.call(Method::POST, &parts, Some(&body)).await
    }

    pub async fn publish(&self, key: &str, route: &str, source: &Value) -> Result<McpTool> {
        let name = source.get("name").and_then(Value::as_str);
        let name = name
            .filter(|name| !name.is_empty())
            .ok_or_else(|| Error::Misuse("a tool is an object with a name".into()))?;
        let body = json!({ "route": route, "source": source });
        let versions = ["mcp-servers", key, "tools", name, "versions"];
        let made = self
            .call::<Versioned>(Method::POST, &versions, Some(&body))
            .await;
        let version = match made {
            Ok(made) => made.version,
            Err(Error::Problem(p)) if p.code == TOOL_NOT_FOUND => {
                let tools = ["mcp-servers", key, "tools"];
                self.call::<IgnoredAny>(Method::POST, &tools, Some(&body))
                    .await?;
                1
            }
            Err(e) => return Err(e),
        };
        let publication = ["mcp-servers", key, "tools", name, "publication"];
        let body = json!({ "version": version });
        self.call(Method::PUT, &publication, Some(&body)).await
    }

    pub async fn version(&self, key: &str, tool: &str, version: u32) -> Result<Value> {
        let version = version.to_string();
        let parts = ["mcp-servers", key, "tools", tool, "versions", &version];
        let kept: Sourced = self.call(Method::GET, &parts, None).await?;
        Ok(kept.source)
    }

    pub async fn unpublish(&self, key: &str, tool: &str) -> Result<()> {
        self.delete_at(&["mcp-servers", key, "tools", tool, "publication"])
            .await
    }

    pub async fn delete_tool(&self, key: &str, tool: &str) -> Result<()> {
        self.delete_at(&["mcp-servers", key, "tools", tool]).await
    }

    pub async fn plans(&self, key: &str) -> Result<Vec<McpPlan>> {
        let parts = ["mcp-servers", key, "plans"];
        let all: Plans = self.call(Method::GET, &parts, None).await?;
        Ok(all.plans)
    }

    pub async fn forget_plan(&self, key: &str, plan: &str) -> Result<()> {
        self.delete_at(&["mcp-servers", key, "plans", plan]).await
    }
}

fn segment(part: &str) -> Result<String> {
    if matches!(part, "" | "." | "..") {
        return Err(Error::Misuse(format!(
            "{part:?} cannot be a part of a path"
        )));
    }
    Ok(format!("/{}", form(part).replace('+', "%20")))
}
