//! Tools module for Wazuh MCP Server
//! 
//! This module contains all the tool implementations organized by Wazuh component domains.
//! Each submodule handles a specific area of Wazuh functionality.

pub mod agents;
pub mod alerts;

// Kept but no longer routed. These describe Wazuh itself -- its rules, its
// cluster, its own daemon logs and statistics -- rather than the hosts it
// watches, and a tool schema is re-sent on every turn of the agent loop, so
// they were dropped from the router in main.rs. The code stays because
// restoring one should be a router edit rather than a trip back upstream;
// allowing dead_code here keeps that decision from burying a real warning.
#[allow(dead_code)]
pub mod rules;
#[allow(dead_code)]
pub mod stats;
#[allow(dead_code)]
pub mod vulnerabilities;

use rmcp::model::{CallToolResult, Content};
use rmcp::ErrorData as McpError;

pub trait ToolModule {
    fn format_error(component: &str, operation: &str, error: &dyn std::fmt::Display) -> String {
        format!("Error {} from Wazuh {}: {}", operation, component, error)
    }

    fn success_result(content: Vec<Content>) -> Result<CallToolResult, McpError> {
        Ok(CallToolResult::success(content))
    }

    /// A result the caller can read as data, with prose alongside it.
    ///
    /// Tools here answered only in formatted text, which meant a client that
    /// wanted a field had to parse sentences. The RCA orchestrator needed an
    /// agent id to chain two calls and was reading it out of `Agent ID:` lines;
    /// worse, its evidence layer truncates long text, so a process list came
    /// back as the first few kilobytes of kernel threads with the services cut
    /// off the end.
    ///
    /// `content` is kept so clients that only render text still work.
    fn structured_result(
        value: serde_json::Value,
        summary: String,
    ) -> Result<CallToolResult, McpError> {
        let mut result = CallToolResult::structured(value);
        result.content = vec![Content::text(summary)];
        Ok(result)
    }

    fn error_result(message: String) -> Result<CallToolResult, McpError> {
        Ok(CallToolResult::error(vec![Content::text(message)]))
    }

    fn not_found_result(resource: &str) -> Result<CallToolResult, McpError> {
        let message = if resource == "Wazuh alerts" {
            "No Wazuh alerts found.".to_string()
        } else {
            format!("No {} found matching the specified criteria.", resource)
        };
        Ok(CallToolResult::success(vec![Content::text(message)]))
    }
}

pub struct ToolUtils;

// Its only remaining caller left with the unrouted stats tools.
#[allow(dead_code)]
impl ToolUtils {
    pub fn format_agent_id(agent_id_str: &str) -> Result<String, String> {
        // Attempt to parse as a number first
        if let Ok(num) = agent_id_str.parse::<u32>() {
            if num > 999 {
                Err(format!(
                    "Agent ID '{}' is too large. Must be a number between 0 and 999.",
                    agent_id_str
                ))
            } else {
                Ok(format!("{:03}", num))
            }
        } else if agent_id_str.len() == 3 && agent_id_str.chars().all(|c| c.is_ascii_digit()) {
            // Already correctly formatted (e.g., "001")
            Ok(agent_id_str.to_string())
        } else {
            Err(format!(
                "Invalid agent_id format: '{}'. Must be a number (e.g., 1, 12) or a 3-digit string (e.g., 001, 012).",
                agent_id_str
            ))
        }
    }
}

