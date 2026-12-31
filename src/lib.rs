#![forbid(unsafe_code)]

macro_rules! opaque {
    ($($name:ident),+) => {
        $(impl std::fmt::Debug for $name {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.debug_struct(stringify!($name)).finish_non_exhaustive()
            }
        })+
    };
}

mod answer;
mod clock;
mod credential;
mod decisions;
mod encoding;
mod error;
mod issuer;
mod keys;
mod management;
mod mcp_servers;
mod service;
mod store;
mod token;
mod transport;
mod verifier;
mod webhooks;

pub use answer::Answer;
pub use clock::Clock;
pub use credential::Credential;
pub use decisions::{Action, Decision, Decisions, Entity, Question};
pub use error::{Code, Error, Problem, Refusal, Result};
pub use http;
pub use keys::Algorithm;
pub use management::{CONSOLE, Management};
pub use mcp_servers::{
    ApiDescription, ApiOperation, McpPlan, McpPlanUse, McpServer, McpServerChanges, McpServerPlan,
    McpServerRoute, McpServerWarning, McpServers, McpTool, McpToolCheck, McpToolProblem,
    McpUnfitTool, NewMcpServer,
};
pub use reqwest;
pub use service::{AccessToken, Scheme, Service, ServiceConfig};
pub use store::{BoxFuture, MemoryStore, SeenStore, StoreError};
pub use token::Token;
pub use verifier::{Verifier, VerifierConfig};
pub use webhooks::{Event, Webhooks, WebhooksConfig};
