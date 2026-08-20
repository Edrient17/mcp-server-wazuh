//
// Purpose:
//
// This Rust application implements an MCP (Model Context Protocol) server that acts as a
// bridge to a Wazuh instance. It exposes various Wazuh functionalities as tools that can
// be invoked by MCP clients (e.g., AI models, automation scripts).
//
// Architecture:
// The application follows a modular design where the main MCP server delegates to
// domain-specific tool modules, promoting separation of concerns and maintainability.
//
// Structure:
// - `main()`: Entry point of the application. Initializes logging (tracing),
//   sets up the `WazuhToolsServer`, and starts the MCP server using stdio or HTTP transport.
//
// - `WazuhToolsServer`: The core orchestrator struct that implements the `rmcp::ServerHandler` trait
//   and uses `#[tool_router]` and `#[tool_handler]` macros. It acts as a facade that delegates
//   tool calls to specialized domain modules:
//   - Holds instances of domain-specific tool modules (AgentTools, AlertTools, RuleTools, etc.)
//   - Its methods, decorated with `#[tool(...)]`, define the MCP tool interface and delegate
//     to the appropriate domain module for actual implementation
//   - Manages the lifecycle and configuration of Wazuh client connections
//
// - Domain-Specific Tool Modules (in `tools/` package):
//   - `AlertTools` (`tools/alerts.rs`): Handles alert-related operations via Wazuh Indexer
//   - `RuleTools` (`tools/rules.rs`): Manages security rule queries via Wazuh Manager API
//   - `VulnerabilityTools` (`tools/vulnerabilities.rs`): Processes vulnerability data via Wazuh Manager API
//   - `AgentTools` (`tools/agents.rs`): Handles agent management and system information queries
//   - `StatsTools` (`tools/stats.rs`): Provides logging, statistics, and cluster health monitoring
//
// Configuration:
// The server requires the following environment variables to connect to the Wazuh instance:
// - `WAZUH_API_HOST`: Hostname or IP address of the Wazuh API.
// - `WAZUH_API_PORT`: Port number for the Wazuh API (default: 55000).
// - `WAZUH_API_USERNAME`: Username for Wazuh API authentication.
// - `WAZUH_API_PASSWORD`: Password for Wazuh API authentication.
// - `WAZUH_INDEXER_HOST`: Hostname or IP address of the Wazuh Indexer.
// - `WAZUH_INDEXER_PORT`: Port number for the Wazuh Indexer API (default: 9200).
// - `WAZUH_INDEXER_USERNAME`: Username for Wazuh Indexer authentication.
// - `WAZUH_INDEXER_PASSWORD`: Password for Wazuh Indexer authentication.
// - `WAZUH_VERIFY_SSL`: Set to "true" to enable SSL certificate verification, "false" otherwise (default: false).
// - `WAZUH_TEST_PROTOCOL`: (Optional) Protocol to use for Wazuh API/Indexer connections, e.g., "http" or "https" (default: "https").
// Logging behavior is controlled by the `RUST_LOG` environment variable (e.g., `RUST_LOG=info,mcp_server_wazuh=debug`).

use clap::Parser;
use dotenv::dotenv;
use serde_json::json;
use rmcp::{
    handler::server::{router::tool::ToolRouter, wrapper::Parameters},
    model::{CallToolResult, Implementation, ProtocolVersion, ServerCapabilities, ServerInfo},
    tool, tool_handler, tool_router,
    transport::stdio,
    ErrorData as McpError, ServerHandler, ServiceExt,
};
#[cfg(feature = "http")]
use rmcp::transport::streamable_http_server::{
    session::local::LocalSessionManager, StreamableHttpServerConfig, StreamableHttpService,
};
use std::env;
use std::sync::Arc;

use wazuh_client::WazuhClientFactory;

/// Reject anything without the expected bearer token before it reaches the
/// tool router. Compared byte-by-byte over the whole length so a wrong token
/// costs the same time whatever its first character is.
#[cfg(feature = "http")]
async fn require_bearer(
    expected: String,
    req: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    use axum::http::StatusCode;
    use axum::response::IntoResponse;

    let presented = req
        .headers()
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .unwrap_or("");

    let ok = presented.len() == expected.len()
        && presented
            .as_bytes()
            .iter()
            .zip(expected.as_bytes())
            .fold(0u8, |acc, (a, b)| acc | (a ^ b))
            == 0;

    if ok {
        next.run(req).await
    } else {
        tracing::warn!("rejected a request with a missing or wrong bearer token");
        (StatusCode::UNAUTHORIZED, "unauthorized").into_response()
    }
}

mod tools;
use tools::agents::{AgentTools, GetAgentPortsParams, GetAgentProcessesParams, GetAgentsParams};
use tools::alerts::{AlertTools, GetAlertSummaryParams};
// Only the tool structs are still imported. Their parameter types went with the
// router entries that were removed: rules, vulnerabilities and the manager's own
// statistics describe Wazuh rather than the hosts it watches, and every tool
// schema is re-sent on each turn of the agent loop. The implementations stay in
// src/tools/ so restoring one is a router edit, not a trip back to upstream.
use tools::rules::RuleTools;
use tools::stats::StatsTools;
use tools::vulnerabilities::VulnerabilityTools;

#[derive(Parser, Debug)]
#[command(name = "mcp-server-wazuh")]
#[command(about = "Wazuh SIEM MCP Server")]
struct Args {
    /// Transport mode: stdio or http
    #[arg(long, default_value = "stdio")]
    transport: String,

    /// HTTP server bind address (only for http transport)
    #[arg(long, default_value = "127.0.0.1")]
    host: String,

    /// HTTP server port (only for http transport)
    #[arg(long, default_value = "8080")]
    port: u16,
}

#[derive(Clone)]
struct WazuhToolsServer {
    agent_tools: AgentTools,
    alert_tools: AlertTools,
    // Still constructed and wired to their clients, though nothing in the
    // router reaches them. Left in place so putting a tool back is only the
    // #[tool] block below, with no client plumbing to redo.
    #[allow(dead_code)]
    rule_tools: RuleTools,
    #[allow(dead_code)]
    stats_tools: StatsTools,
    #[allow(dead_code)]
    vulnerability_tools: VulnerabilityTools,
    tool_router: ToolRouter<Self>,
}

impl WazuhToolsServer {
    fn new() -> Result<Self, anyhow::Error> {
        dotenv().ok();

        let api_host = env::var("WAZUH_API_HOST").unwrap_or_else(|_| "localhost".to_string());
        let api_port: u16 = env::var("WAZUH_API_PORT")
            .unwrap_or_else(|_| "55000".to_string())
            .parse()
            .unwrap_or(55000);
        let api_username = env::var("WAZUH_API_USERNAME").unwrap_or_else(|_| "wazuh".to_string());
        let api_password = env::var("WAZUH_API_PASSWORD").unwrap_or_else(|_| "wazuh".to_string());

        let indexer_host =
            env::var("WAZUH_INDEXER_HOST").unwrap_or_else(|_| "localhost".to_string());
        let indexer_port: u16 = env::var("WAZUH_INDEXER_PORT")
            .unwrap_or_else(|_| "9200".to_string())
            .parse()
            .unwrap_or(9200);
        let indexer_username =
            env::var("WAZUH_INDEXER_USERNAME").unwrap_or_else(|_| "admin".to_string());
        let indexer_password =
            env::var("WAZUH_INDEXER_PASSWORD").unwrap_or_else(|_| "admin".to_string());

        let verify_ssl = env::var("WAZUH_VERIFY_SSL")
            .unwrap_or_else(|_| "false".to_string())
            .parse()
            .unwrap_or(false);

        let test_protocol = env::var("WAZUH_TEST_PROTOCOL")
            .ok()
            .or_else(|| Some("https".to_string()));

        let mut builder = WazuhClientFactory::builder()
            .api_host(api_host)
            .api_port(api_port)
            .api_credentials(&api_username, &api_password)
            .indexer_host(indexer_host)
            .indexer_port(indexer_port)
            .indexer_credentials(&indexer_username, &indexer_password)
            .verify_ssl(verify_ssl);

        if let Some(protocol) = test_protocol {
            builder = builder.protocol(protocol);
        }

        let wazuh_factory = builder.build();

        let wazuh_indexer_client = wazuh_factory.create_indexer_client();
        let wazuh_rules_client = wazuh_factory.create_rules_client();
        let wazuh_vulnerability_client = wazuh_factory.create_vulnerability_client();
        let wazuh_agents_client = wazuh_factory.create_agents_client();
        let wazuh_logs_client = wazuh_factory.create_logs_client();
        let wazuh_cluster_client = wazuh_factory.create_cluster_client();

        let indexer_client_arc = Arc::new(wazuh_indexer_client);
        let rules_client_arc = Arc::new(tokio::sync::Mutex::new(wazuh_rules_client));
        let vulnerability_client_arc =
            Arc::new(tokio::sync::Mutex::new(wazuh_vulnerability_client));
        let agents_client_arc = Arc::new(tokio::sync::Mutex::new(wazuh_agents_client));
        let logs_client_arc = Arc::new(tokio::sync::Mutex::new(wazuh_logs_client));
        let cluster_client_arc = Arc::new(tokio::sync::Mutex::new(wazuh_cluster_client));

        let agent_tools =
            AgentTools::new(agents_client_arc.clone(), vulnerability_client_arc.clone());
        let alert_tools = AlertTools::new(indexer_client_arc.clone());
        let rule_tools = RuleTools::new(rules_client_arc.clone());
        let stats_tools = StatsTools::new(logs_client_arc.clone(), cluster_client_arc.clone());
        let vulnerability_tools = VulnerabilityTools::new(vulnerability_client_arc.clone());

        Ok(Self {
            agent_tools,
            alert_tools,
            rule_tools,
            stats_tools,
            vulnerability_tools,
            tool_router: declare_temporal_scope(Self::tool_router()),
        })
    }
}

/// Tools whose answer is only true at the moment it is asked.
///
/// Neither takes a time parameter, and neither can be narrowed to one. Asked
/// what was running on a host yesterday, the process tool returns what is
/// running now -- a well-formed list that is indistinguishable from a correct
/// answer by inspection. A client that means to prove something about the past
/// has to be told, and nothing in the input schema says it.
const CURRENT_ONLY: [&str; 2] = ["get_wazuh_agent_processes", "get_wazuh_agent_ports"];

/// Say so in `_meta`, where a client can read it without knowing these names.
///
/// The `#[tool]` macro takes a name, a description, a schema and annotations,
/// and none of those has anywhere to put this. The router's routes are public,
/// so the fact is stamped on after the macro has built them.
fn declare_temporal_scope(mut router: ToolRouter<WazuhToolsServer>) -> ToolRouter<WazuhToolsServer> {
    for name in CURRENT_ONLY {
        if let Some(route) = router.map.get_mut(name) {
            let mut meta = route.attr.meta.clone().unwrap_or_default();
            meta.insert("temporal_scope".to_string(), json!("current_only"));
            route.attr.meta = Some(meta);
        }
    }
    router
}

#[tool_router]
impl WazuhToolsServer {
    #[tool(
        name = "get_wazuh_alert_summary",
        description = "Search Wazuh alerts in a time window. Each alert returns timestamp, agent, rule level and description, plus the executed command, working directory and user where the alert carries them. Requires time_from and time_to (ISO 8601); optional agent_name, search_term, limit. The reply states how many alerts the window held before filtering, how many matched, and how many were returned."
    )]
    async fn get_wazuh_alert_summary(
        &self,
        Parameters(params): Parameters<GetAlertSummaryParams>,
    ) -> Result<CallToolResult, McpError> {
        self.alert_tools.get_wazuh_alert_summary(params).await
    }

    #[tool(
        name = "get_wazuh_agents",
        description = "List the hosts Wazuh has an agent on: id, name, IP, connection status, OS and last activity. Optional filters: status, name, ip, group, os_platform, version, limit. Omitting status returns every agent, including disconnected ones."
    )]
    async fn get_wazuh_agents(
        &self,
        Parameters(params): Parameters<GetAgentsParams>,
    ) -> Result<CallToolResult, McpError> {
        self.agent_tools.get_wazuh_agents(params).await
    }

    #[tool(
        name = "get_wazuh_agent_processes",
        description = "List the processes running on an agent host: PID, name, state, PPID, user and command. Requires agent_id; optional search (matches name or command) and limit. Reports the host at the time of the call; there is no time parameter."
    )]
    async fn get_wazuh_agent_processes(
        &self,
        Parameters(params): Parameters<GetAgentProcessesParams>,
    ) -> Result<CallToolResult, McpError> {
        self.agent_tools.get_wazuh_agent_processes(params).await
    }

    #[tool(
        name = "get_wazuh_agent_ports",
        description = "List network ports on an agent host with local and remote address, protocol, state, owning process and PID. Requires agent_id plus protocol and state values allowed by the input schema; limit is optional. Reports current state and accepts no time parameter."
    )]
    async fn get_wazuh_agent_ports(
        &self,
        Parameters(params): Parameters<GetAgentPortsParams>,
    ) -> Result<CallToolResult, McpError> {
        self.agent_tools.get_wazuh_agent_ports(params).await
    }

}

#[tool_handler]
impl ServerHandler for WazuhToolsServer {
    fn get_info(&self) -> ServerInfo {
        ServerInfo {
            protocol_version: ProtocolVersion::V_2025_06_18,
            server_info: Implementation {
                name: env!("CARGO_PKG_NAME").to_string(),
                // The crate version alone could not say which build was
                // running. This deployment ships a bare binary -- no git tree
                // beside it, no package manager -- so answering "which commit
                // is live?" meant probing behaviour until something differed,
                // which is how a stale port enum went unnoticed. The build
                // stamps the commit in; option_env keeps a plain `cargo build`
                // working without it.
                version: match option_env!("WAZUH_MCP_GIT_SHA") {
                    Some(sha) => format!("{} ({})", env!("CARGO_PKG_VERSION"), sha),
                    None => env!("CARGO_PKG_VERSION").to_string(),
                },
                ..Default::default()
            },
            instructions: Some(
                "This server provides tools to interact with a Wazuh SIEM instance for security monitoring and analysis."
                    .to_string(),
            ),
            capabilities: ServerCapabilities::builder()
                .enable_tools()
                .build(),
        }
    }
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let args = Args::parse();

    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::from_default_env()
                .add_directive(tracing::Level::DEBUG.into()),
        )
        .with_writer(std::io::stderr)
        .init();

    tracing::info!("Starting Wazuh MCP Server...");

    match args.transport.as_str() {
        "stdio" => {
            tracing::info!("Using stdio transport");
            let server = WazuhToolsServer::new().expect("Error initializing Wazuh tools server");
            let service = server.serve(stdio()).await.inspect_err(|e| {
                tracing::error!("serving error: {:?}", e);
            })?;
            service.waiting().await?;
        }
        #[cfg(feature = "http")]
        "http" => {
            use axum::Router;

            // Upstream serves /mcp with no middleware at all, so anything that
            // can reach the port reads the SIEM. Refuse to start rather than
            // come up unauthenticated: a server that is quietly open looks
            // exactly like one that is working.
            let expected_token = env::var("WAZUH_MCP_AUTH_TOKEN")
                .ok()
                .filter(|t| !t.trim().is_empty())
                .ok_or_else(|| {
                    anyhow::anyhow!(
                        "WAZUH_MCP_AUTH_TOKEN must be set for http transport. \
                         Generate one with: openssl rand -hex 32"
                    )
                })?;

            tracing::info!("Starting HTTP server on {}:{}", args.host, args.port);
            let addr = format!("{}:{}", args.host, args.port);

            let service = StreamableHttpService::new(
                || Ok(WazuhToolsServer::new().expect("Error initializing Wazuh tools server")),
                Arc::new(LocalSessionManager::default()),
                StreamableHttpServerConfig::default(),
            );

            let router = Router::new()
                .nest_service("/mcp", service)
                .layer(axum::middleware::from_fn(move |req, next| {
                    require_bearer(expected_token.clone(), req, next)
                }));
            let tcp_listener = tokio::net::TcpListener::bind(&addr).await?;

            tracing::info!("Listening on http://{}/mcp", addr);

            axum::serve(tcp_listener, router)
                .with_graceful_shutdown(async {
                    tokio::signal::ctrl_c().await.unwrap();
                    tracing::info!("Received Ctrl-C, shutting down...");
                })
                .await?;
        }
        #[cfg(not(feature = "http"))]
        "http" => {
            anyhow::bail!(
                "HTTP transport is not enabled. Rebuild with the 'http' feature: cargo build --features http"
            );
        }
        _ => {
            anyhow::bail!(
                "Unknown transport: '{}'. Use 'stdio' or 'http'",
                args.transport
            );
        }
    }

    Ok(())
}
