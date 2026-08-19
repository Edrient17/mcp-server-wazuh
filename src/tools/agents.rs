//! Agent tools module for Wazuh MCP Server
//! 
//! This module contains all agent-related tool implementations including:
//! - Agent listing and filtering
//! - Agent process monitoring
//! - Agent network port monitoring

use super::{ToolModule, ToolUtils};
use reqwest::StatusCode;
use rmcp::model::{CallToolResult, Content};
use rmcp::ErrorData as McpError;
use std::sync::Arc;
use tokio::sync::Mutex;
use wazuh_client::{AgentsClient, VulnerabilityClient};

#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
pub struct GetAgentsParams {
    #[schemars(description = "Maximum number of agents to retrieve (default: 300)")]
    pub limit: Option<u32>,
    // Optional, unlike upstream. A caller that must name a status before it can
    // count agents has to guess, and the natural guess is "active" -- which
    // hides exactly the disconnected agent an investigation is looking for.
    #[schemars(
        description = "Agent status filter (active, disconnected, pending, never_connected). \
                       Omit to cover every status."
    )]
    pub status: Option<String>,
    #[schemars(description = "Agent name to search for (optional)")]
    pub name: Option<String>,
    #[schemars(description = "Agent IP address to filter by (optional)")]
    pub ip: Option<String>,
    #[schemars(description = "Agent group to filter by (optional)")]
    pub group: Option<String>,
    #[schemars(description = "Operating system platform to filter by (optional)")]
    pub os_platform: Option<String>,
    #[schemars(description = "Agent version to filter by (optional)")]
    pub version: Option<String>,
}

#[derive(Debug, serde::Deserialize, rmcp::schemars::JsonSchema)]
pub struct GetAgentProcessesParams {
    #[schemars(
        description = "Required Wazuh agent ID containing one to three decimal digits.",
        regex(pattern = r"^\d{1,3}$")
    )]
    pub agent_id: String,
    #[schemars(description = "Maximum number of processes to retrieve (default: 300)")]
    pub limit: Option<u32>,
    #[schemars(description = "Search string to filter processes by name or command (optional)")]
    pub search: Option<String>,
}

#[derive(Debug, Clone, Copy, serde::Deserialize, rmcp::schemars::JsonSchema)]
#[serde(rename_all = "lowercase")]
#[schemars(inline)]
pub enum PortProtocol {
    Tcp,
    Udp,
}

impl PortProtocol {
    fn as_str(self) -> &'static str {
        match self {
            Self::Tcp => "tcp",
            Self::Udp => "udp",
        }
    }
}

#[derive(Debug, Clone, Copy, serde::Deserialize, rmcp::schemars::JsonSchema)]
#[schemars(inline)]
pub enum PortState {
    #[serde(rename = "LISTENING")]
    Listening,
    #[serde(rename = "ESTABLISHED")]
    Established,
}

impl PortState {
    fn as_str(self) -> &'static str {
        match self {
            Self::Listening => "LISTENING",
            Self::Established => "ESTABLISHED",
        }
    }
}

#[derive(Debug, serde::Deserialize, rmcp::schemars::JsonSchema)]
pub struct GetAgentPortsParams {
    #[schemars(
        description = "Required Wazuh agent ID containing one to three decimal digits.",
        regex(pattern = r"^\d{1,3}$")
    )]
    pub agent_id: String,
    #[schemars(description = "Maximum number of ports to retrieve (default: 300)")]
    pub limit: Option<u32>,
    #[schemars(description = "Required network protocol filter.")]
    pub protocol: PortProtocol,
    #[schemars(description = "Required network connection state filter.")]
    pub state: PortState,
}

#[derive(Clone)]
pub struct AgentTools {
    agents_client: Arc<Mutex<AgentsClient>>,
    vulnerability_client: Arc<Mutex<VulnerabilityClient>>,
}

impl AgentTools {
    pub fn new(
        agents_client: Arc<Mutex<AgentsClient>>,
        vulnerability_client: Arc<Mutex<VulnerabilityClient>>,
    ) -> Self {
        Self {
            agents_client,
            vulnerability_client,
        }
    }

    pub async fn get_wazuh_agents(
        &self,
        params: GetAgentsParams,
    ) -> Result<CallToolResult, McpError> {
        let limit = params.limit.unwrap_or(300);

        tracing::info!(
            limit = %limit,
            status = ?params.status,
            name = ?params.name,
            ip = ?params.ip,
            group = ?params.group,
            os_platform = ?params.os_platform,
            version = ?params.version,
            "Retrieving Wazuh agents"
        );

        let mut agents_client = self.agents_client.lock().await;

        match agents_client
            .get_agents(
                Some(limit),
                None, // offset
                None, // select
                None, // sort
                None, // search
                params.status.as_deref(),
                None, // query
                None, // older_than
                params.os_platform.as_deref(),
                None, // os_version
                None, // os_name
                None, // manager_host
                params.version.as_deref(),
                params.group.as_deref(),
                None, // node_name
                params.name.as_deref(),
                params.ip.as_deref(),
                None, // register_ip
                None, // group_config_status
                None, // distinct
            )
            .await
        {
            Ok(agents) => {
                if agents.is_empty() {
                    tracing::info!(
                        "No Wazuh agents found matching criteria. Returning standard message."
                    );
                    return Self::not_found_result(&format!(
                        "Wazuh agents matching the specified criteria (status: {})",
                        params.status.as_deref().unwrap_or("any")
                    ));
                }

                let num_agents = agents.len();
                let records: Vec<serde_json::Value> = agents
                    .iter()
                    .map(|agent| {
                        let os = agent.os.as_ref();
                        serde_json::json!({
                            "id": agent.id,
                            "name": agent.name,
                            "status": agent.status,
                            "ip": agent.ip,
                            "register_ip": agent.register_ip,
                            "os_name": os.and_then(|value| value.name.clone()),
                            "os_version": os.and_then(|value| value.version.clone()),
                            "os_arch": os.and_then(|value| value.arch.clone()),
                            "version": agent.version,
                            "group": agent.group,
                            "last_keep_alive": agent.last_keep_alive,
                            "registered": agent.date_add,
                            "node": agent.node_name,
                            "config_status": agent.group_config_status,
                            // 000 is the manager reporting on itself, not a
                            // monitored host, and callers usually want to skip it.
                            "is_manager": agent.id == "000",
                        })
                    })
                    .collect();

                tracing::info!("Successfully processed {} agents", num_agents);

                let summary = format!(
                    "{} agent(s): {}.",
                    num_agents,
                    agents
                        .iter()
                        .map(|agent| format!("{} ({})", agent.name, agent.id))
                        .collect::<Vec<_>>()
                        .join(", ")
                );
                Self::structured_result(
                    serde_json::json!({ "agents": records, "returned": num_agents }),
                    summary,
                )
            }
            Err(e) => {
                let err_msg = Self::format_error("agents", "retrieving agents", &e);
                tracing::error!("{}", err_msg);
                Self::error_result(err_msg)
            }
        }
    }

    pub async fn get_wazuh_agent_processes(
        &self,
        params: GetAgentProcessesParams,
    ) -> Result<CallToolResult, McpError> {
        let agent_id = match ToolUtils::format_agent_id(&params.agent_id) {
            Ok(formatted_id) => formatted_id,
            Err(err_msg) => {
                tracing::error!("Error formatting agent_id for agent processes: {}", err_msg);
                return Self::error_result(err_msg);
            }
        };
        let limit = params.limit.unwrap_or(300);
        let offset = 0;

        tracing::info!(
            agent_id = %agent_id,
            limit = %limit,
            search = ?params.search,
            "Retrieving Wazuh agent processes"
        );

        let mut vulnerability_client = self.vulnerability_client.lock().await;

        match vulnerability_client
            .get_agent_processes(
                &agent_id,
                Some(limit),
                Some(offset),
                params.search.as_deref(),
            )
            .await
        {
            Ok(processes) => {
                if processes.is_empty() {
                    tracing::info!("No processes found for agent {} with current filters. Returning standard message.", agent_id);
                    return Self::not_found_result(&format!(
                        "processes for agent {} matching the specified criteria",
                        agent_id
                    ));
                }

                let num_processes = processes.len();
                let records: Vec<serde_json::Value> = processes
                    .iter()
                    .map(|process| {
                        serde_json::json!({
                            "pid": process.pid,
                            "name": process.name,
                            "state": process.state,
                            "ppid": process.ppid,
                            "user": process.euser,
                            "command": process.cmd,
                            "start_time": process.start_time,
                            // Reported in bytes; kilobytes is what a reader wants.
                            "resident_kb": process.resident.map(|value| value / 1024),
                            "vm_size_kb": process.vm_size.map(|value| value / 1024),
                            // A kernel thread is a child of kthreadd (PID 2) and
                            // holds no resident memory. Callers asking what a host
                            // runs mean the services, and on a quiet machine the
                            // kernel threads outnumber them several times over.
                            "kernel_thread": process.ppid.as_deref() == Some("2")
                                && process.resident.unwrap_or(0) == 0,
                        })
                    })
                    .collect();

                tracing::info!(
                    "Successfully processed {} processes for agent {}",
                    num_processes,
                    agent_id
                );

                let summary = format!(
                    "{} process(es) on agent {}{}.",
                    num_processes,
                    agent_id,
                    if num_processes as u32 >= limit {
                        " (the row limit was reached, so this is a partial list)"
                    } else {
                        ""
                    }
                );
                Self::structured_result(
                    serde_json::json!({
                        "agent_id": agent_id,
                        "processes": records,
                        "returned": num_processes,
                        "limit": limit,
                        // The count is a floor when this is true.
                        "partial": num_processes as u32 >= limit,
                    }),
                    summary,
                )
            }
            Err(e) => match e {
                wazuh_client::WazuhApiError::HttpError {
                    status,
                    message: _,
                    url: _,
                } if status == StatusCode::NOT_FOUND => {
                    tracing::info!("No process data found for agent {}. Syscollector might not have run or data is unavailable.", agent_id);
                    Self::success_result(vec![Content::text(
                            format!("No process data found for agent {}. The agent might not exist, syscollector data might be unavailable, or the agent is not active.", agent_id),
                        )])
                }
                _ => {
                    let err_msg = Self::format_error(
                        "agent processes",
                        &format!("retrieving processes for agent {}", agent_id),
                        &e,
                    );
                    tracing::error!("{}", err_msg);
                    Self::error_result(err_msg)
                }
            },
        }
    }

    pub async fn get_wazuh_agent_ports(
        &self,
        params: GetAgentPortsParams,
    ) -> Result<CallToolResult, McpError> {
        let agent_id = match ToolUtils::format_agent_id(&params.agent_id) {
            Ok(formatted_id) => formatted_id,
            Err(err_msg) => {
                tracing::error!("Error formatting agent_id for agent ports: {}", err_msg);
                return Self::error_result(err_msg);
            }
        };
        let limit = params.limit.unwrap_or(300);
        let offset = 0; // Default offset

        tracing::info!(
            agent_id = %agent_id,
            limit = %limit,
            protocol = params.protocol.as_str(),
            state = params.state.as_str(),
            "Retrieving Wazuh agent network ports"
        );

        let mut vulnerability_client = self.vulnerability_client.lock().await;

        // wazuh-client filters protocol server-side but not state, so state is
        // matched exactly after the response arrives.
        match vulnerability_client
            .get_agent_ports(
                &agent_id,
                Some(limit * 2), // Fetch more to allow for client-side state filtering
                Some(offset),
                Some(params.protocol.as_str()),
            )
            .await
        {
            Ok(mut ports) => {
                let requested_state = params.state.as_str();

                ports.retain(|port| {
                    tracing::debug!(
                        "Pre-filter port: {:?} (State: {:?}), requested_state: {}",
                        port.inode, // Using inode for a concise port identifier in log
                        port.state,
                        requested_state
                    );
                    let result = port
                        .state
                        .as_deref()
                        .is_some_and(|actual| actual.trim().eq_ignore_ascii_case(requested_state));

                    tracing::debug!(
                        "Post-filter decision for port: {:?}, Keep: {}",
                        port.inode,
                        result
                    );
                    result
                });

                // Apply limit after client-side filtering
                ports.truncate(limit as usize);

                if ports.is_empty() {
                    tracing::info!("No network ports found for agent {} with current filters. Returning standard message.", agent_id);
                    return Self::not_found_result(&format!(
                        "network ports for agent {} matching the specified criteria",
                        agent_id
                    ));
                }

                let num_ports = ports.len();
                let records: Vec<serde_json::Value> = ports
                    .iter()
                    .map(|port| {
                        let local_ip = port.local.ip.clone();
                        serde_json::json!({
                            "protocol": port.protocol,
                            "local_ip": local_ip,
                            "local_port": port.local.port,
                            "remote_ip": port.remote.as_ref().and_then(|r| r.ip.clone()),
                            "remote_port": port.remote.as_ref().map(|r| r.port),
                            "state": port.state,
                            "process": port.process,
                            "pid": port.pid,
                            "inode": port.inode,
                            // Bound to every interface rather than loopback. The
                            // difference is the whole question when a reader asks
                            // what this host exposes.
                            "externally_bound": matches!(
                                port.local.ip.as_deref(),
                                Some("0.0.0.0") | Some("::") | Some("*")
                            ),
                        })
                    })
                    .collect();

                tracing::info!("Successfully processed {} ports", num_ports);

                let summary = format!(
                    "{} {} port(s) in state {} on agent {}{}.",
                    num_ports,
                    params.protocol.as_str(),
                    params.state.as_str(),
                    agent_id,
                    if num_ports as u32 >= limit {
                        " (the row limit was reached, so this is a partial list)"
                    } else {
                        ""
                    }
                );
                Self::structured_result(
                    serde_json::json!({
                        "agent_id": agent_id,
                        "ports": records,
                        "returned": num_ports,
                        "limit": limit,
                        "partial": num_ports as u32 >= limit,
                    }),
                    summary,
                )
            }
            Err(e) => match e {
                wazuh_client::WazuhApiError::HttpError {
                    status,
                    message: _,
                    url: _,
                } if status == StatusCode::NOT_FOUND => {
                    tracing::info!("No network port data found for agent {}. Syscollector might not have run or data is unavailable.", agent_id);
                    Self::success_result(vec![Content::text(
                            format!("No network port data found for agent {}. The agent might not exist, syscollector data might be unavailable, or the agent is not active.", agent_id),
                        )])
                }
                _ => {
                    let err_msg = Self::format_error(
                        "agent ports",
                        &format!("retrieving network ports for agent {}", agent_id),
                        &e,
                    );
                    tracing::error!("{}", err_msg);
                    Self::error_result(err_msg)
                }
            },
        }
    }
}

impl ToolModule for AgentTools {}

