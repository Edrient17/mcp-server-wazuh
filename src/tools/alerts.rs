//! Wazuh Indexer alert tools
//!
//! This module contains tools for retrieving and analyzing Wazuh security alerts
//! from the Wazuh Indexer.

use super::ToolModule;
use rmcp::{
    model::{CallToolResult, Content},
    tool, ErrorData as McpError,
};
use serde_json::{json, Value};
use std::sync::Arc;
use wazuh_client::WazuhIndexerClient;

/// The pattern the indexer stores Wazuh alerts under. Matches what the client's
/// own `get_alerts` targets, so both reach the same documents.
///
/// The leading slash is load-bearing: `make_indexer_request` builds the URL as
/// `format!("{}{}", base_url, endpoint)` with no separator, so without it the
/// port runs straight into the index name and reqwest fails at the builder.
const ALERT_INDEX: &str = "/wazuh-alerts*/_search";

/// Long `full_log` lines are usually a stack trace or a wall of syslog. Enough
/// to identify the event, not enough to crowd out the rest of the reply.
const MAX_FULL_LOG_CHARS: usize = 400;

/// Parameters for searching alerts
#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
pub struct GetAlertSummaryParams {
    // Required, because the version of this tool that took only a limit could
    // answer nothing but "the most recent N", and read as though it had
    // answered "what happened". An investigation is always about a window.
    #[schemars(
        description = "Required ISO 8601 date-time at the start of the window.",
        extend("format" = "date-time")
    )]
    pub time_from: String,
    #[schemars(
        description = "Required ISO 8601 date-time at the end of the window.",
        extend("format" = "date-time")
    )]
    pub time_to: String,
    #[schemars(description = "Exact Wazuh agent name. Omit to cover every agent.")]
    pub agent_name: Option<String>,
    #[schemars(
        description = "Substring matched against the executed command, the raw log line and the rule description."
    )]
    pub search_term: Option<String>,
    #[schemars(description = "Maximum number of alerts to return (default: 100)")]
    pub limit: Option<u32>,
}

/// Alert tools implementation
#[derive(Clone)]
pub struct AlertTools {
    indexer_client: Arc<WazuhIndexerClient>,
}

impl AlertTools {
    pub fn new(indexer_client: Arc<WazuhIndexerClient>) -> Self {
        Self { indexer_client }
    }

    /// The window and the host: the part of the query that says which slice of
    /// history is being asked about, as opposed to which alerts within it.
    fn scope_filters(params: &GetAlertSummaryParams) -> Vec<Value> {
        let mut filters = vec![json!({
            "range": { "timestamp": { "gte": params.time_from, "lte": params.time_to } }
        })];
        // agent.name is a keyword field, so a term match has to be exact -- which
        // is what is wanted here, since the caller got the name from find_hosts
        // or from another alert.
        if let Some(agent) = params.agent_name.as_deref().filter(|s| !s.trim().is_empty()) {
            filters.push(json!({ "term": { "agent.name": agent } }));
        }
        filters
    }

    /// Whether the caller asked for anything beyond the window and the host.
    fn is_narrowed(params: &GetAlertSummaryParams) -> bool {
        params
            .search_term
            .as_deref()
            .is_some_and(|s| !s.trim().is_empty())
    }

    fn build_query(params: &GetAlertSummaryParams, limit: u32) -> Value {
        let mut filters = Self::scope_filters(params);

        if let Some(term) = params.search_term.as_deref().filter(|s| !s.trim().is_empty()) {
            // data.command carries the command on its own; full_log carries the
            // whole syslog line. Either may hold the term, and rule.description
            // names the kind of event, so all three are searched.
            filters.push(json!({
                "query_string": {
                    "query": format!("*{}*", term.replace('\\', "\\\\").replace('"', "\\\"")),
                    "fields": ["data.command", "full_log", "rule.description"],
                    "analyze_wildcard": true
                }
            }));
        }

        json!({
            "size": limit,
            "track_total_hits": true,
            "query": { "bool": { "filter": filters } },
            "sort": [{ "timestamp": { "order": "asc" } }]
        })
    }

    /// How many alerts the window held before search_term was applied. Without
    /// this a narrowed reply reads as a description of the window: "1 alert
    /// matched" is true of the filtered set and false of the hour, and the
    /// caller cannot tell which it was given.
    fn build_scope_count_query(params: &GetAlertSummaryParams) -> Value {
        json!({
            "size": 0,
            "track_total_hits": true,
            "query": { "bool": { "filter": Self::scope_filters(params) } }
        })
    }

    /// One alert as fields, for a caller that reads rather than renders.
    fn alert_record(source: &serde_json::Value, fallback_id: Option<&str>) -> serde_json::Value {
        let get = |path: &[&str]| -> Option<String> {
            let mut node = source;
            for key in path {
                node = node.get(key)?;
            }
            node.as_str().map(str::to_string)
        };
        serde_json::json!({
            "id": get(&["id"]).or_else(|| fallback_id.map(str::to_string)),
            "timestamp": get(&["timestamp"]),
            "agent": get(&["agent", "name"]),
            "rule_level": source
                .get("rule")
                .and_then(|rule| rule.get("level"))
                .and_then(serde_json::Value::as_u64),
            "rule_description": get(&["rule", "description"]),
            // The sudo decoder splits an execution into these three. They are
            // why this server is attached at all: an actor question is answered
            // by the command, its directory and who ran it.
            "command": get(&["data", "command"]),
            "working_directory": get(&["data", "pwd"]),
            "user": get(&["data", "srcuser"]).or_else(|| get(&["data", "dstuser"])),
            "source_ip": get(&["data", "srcip"]).or_else(|| get(&["data", "src_ip"])),
            "destination_ip": get(&["data", "dstip"]).or_else(|| get(&["data", "dst_ip"])),
        })
    }

    fn format_alert(source: &Value, fallback_id: Option<&str>) -> String {
        let get = |path: &[&str]| -> Option<&str> {
            let mut node = source;
            for key in path {
                node = node.get(key)?;
            }
            node.as_str()
        };

        let id = get(&["id"]).or(fallback_id).unwrap_or("Unknown ID");
        let timestamp = get(&["timestamp"]).unwrap_or("Unknown time");
        let agent = get(&["agent", "name"]).unwrap_or("Unknown agent");
        let level = source
            .get("rule")
            .and_then(|r| r.get("level"))
            .and_then(|l| l.as_u64())
            .unwrap_or(0);
        let description = get(&["rule", "description"]).unwrap_or("No description available");

        let mut text = format!(
            "Alert ID: {}\nTime: {}\nAgent: {}\nLevel: {}\nDescription: {}",
            id, timestamp, agent, level, description
        );

        // The command is the whole reason this tool is worth calling for an
        // operator action: the rule description says someone escalated to root,
        // and this says what they then ran.
        let command = get(&["data", "command"]);
        if let Some(command) = command {
            text.push_str(&format!("\nCommand: {}", command));
        }
        if let Some(pwd) = get(&["data", "pwd"]) {
            text.push_str(&format!("\nWorking directory: {}", pwd));
        }
        if let Some(user) = get(&["data", "srcuser"]).or_else(|| get(&["data", "dstuser"])) {
            text.push_str(&format!("\nUser: {}", user));
        }
        if let Some(src_ip) = get(&["data", "srcip"]).or_else(|| get(&["data", "src_ip"])) {
            text.push_str(&format!("\nSource IP: {}", src_ip));
        }
        if let Some(dst_ip) = get(&["data", "dstip"]).or_else(|| get(&["data", "dst_ip"])) {
            text.push_str(&format!("\nDestination IP: {}", dst_ip));
        }

        // Only when the decoder did not pull a command out: for a sudo alert the
        // raw line repeats what data.command already said, and for everything
        // else it is the only place the detail lives.
        if command.is_none() {
            if let Some(full_log) = get(&["full_log"]).map(str::trim).filter(|s| !s.is_empty()) {
                if full_log.chars().count() > MAX_FULL_LOG_CHARS {
                    let cut: String = full_log.chars().take(MAX_FULL_LOG_CHARS).collect();
                    text.push_str(&format!("\nRaw log (truncated): {}", cut));
                } else {
                    text.push_str(&format!("\nRaw log: {}", full_log));
                }
            }
        }

        text
    }

    #[tool(
        name = "get_wazuh_alert_summary",
        description = "Search Wazuh alerts in a time window. Each alert returns timestamp, agent, rule level and description, plus the executed command, working directory and user where the alert carries them. Narrow with agent_name and search_term. The reply reports how many alerts the window held before filtering, how many matched, and how many were returned."
    )]
    pub async fn get_wazuh_alert_summary(
        &self,
        params: GetAlertSummaryParams,
    ) -> Result<CallToolResult, McpError> {
        let limit = params.limit.unwrap_or(100);

        tracing::info!(
            time_from = %params.time_from,
            time_to = %params.time_to,
            agent_name = ?params.agent_name,
            search_term = ?params.search_term,
            limit = %limit,
            "Searching Wazuh alerts"
        );

        let body = Self::build_query(&params, limit);
        let response = match self
            .indexer_client
            .make_indexer_request(reqwest::Method::POST, ALERT_INDEX, Some(body))
            .await
        {
            Ok(value) => value,
            Err(e) => {
                let err_msg = Self::format_error("Indexer", "retrieving alerts", &e);
                tracing::error!("{}", err_msg);
                return Self::error_result(err_msg);
            }
        };

        let total_of = |value: &Value| {
            value
                .get("hits")
                .and_then(|h| h.get("total"))
                .and_then(|t| t.get("value"))
                .and_then(|v| v.as_u64())
        };

        let matched = total_of(&response);
        let documents = response
            .get("hits")
            .and_then(|h| h.get("hits"))
            .and_then(|h| h.as_array())
            .cloned()
            .unwrap_or_default();

        // Only worth a second round trip when the caller narrowed; otherwise
        // the window total is the number already in hand.
        let scope_total = if Self::is_narrowed(&params) {
            match self
                .indexer_client
                .make_indexer_request(
                    reqwest::Method::POST,
                    ALERT_INDEX,
                    Some(Self::build_scope_count_query(&params)),
                )
                .await
            {
                Ok(value) => total_of(&value),
                // A failure here costs context, not correctness, so the answer
                // still goes out -- but without claiming a total it never got.
                Err(e) => {
                    tracing::warn!("could not count the unfiltered window: {}", e);
                    None
                }
            }
        } else {
            matched
        };

        let narrowing_note = match (scope_total, matched) {
            (Some(scope), Some(shown)) if scope > shown => format!(
                " The window held {} alert(s) before search_term narrowed it to {}.",
                scope, shown
            ),
            _ => String::new(),
        };

        if documents.is_empty() {
            // Said with the window in it, because an unqualified "no alerts" is
            // the sentence most easily mistaken for "nothing happened".
            let summary = format!(
                "No Wazuh alerts matched {} .. {}{}{}.{} The window was searched; this is \
                 not a statement about any other window.",
                params.time_from,
                params.time_to,
                params
                    .agent_name
                    .as_deref()
                    .map(|a| format!(" for agent {}", a))
                    .unwrap_or_default(),
                params
                    .search_term
                    .as_deref()
                    .map(|t| format!(" matching \"{}\"", t))
                    .unwrap_or_default(),
                // An empty answer is where the missing count does the most
                // damage: without it, "no alerts" and "your filter removed
                // them all" are the same sentence.
                match scope_total {
                    Some(scope) if scope > 0 => format!(
                        " The window itself held {} alert(s); the search_term removed all of \
                         them, so this says nothing about whether the window was quiet.",
                        scope
                    ),
                    _ => String::new(),
                },
            );
            return Self::structured_result(
                serde_json::json!({
                    "alerts": [],
                    "returned": 0,
                    // What the window held before search_term narrowed it.
                    // "Quiet window" and "your filter removed everything"
                    // are told apart here and nowhere else.
                    "matched": matched,
                    "window_total": scope_total,
                    "partial": false,
                }),
                summary,
            );
        }

        let returned = documents.len();
        let mut items: Vec<Content> = Vec::with_capacity(returned + 1);

        let matched_text = match matched {
            Some(total) if total as usize > returned => format!(
                "{} alerts matched {} .. {}; the {} earliest are below. Raise the limit or \
                 add a search_term to see the rest.",
                total, params.time_from, params.time_to, returned
            ),
            Some(total) => format!(
                "{} alert(s) matched {} .. {}; all are below.",
                total, params.time_from, params.time_to
            ),
            None => format!(
                "{} alert(s) returned for {} .. {}; the indexer did not report a total.",
                returned, params.time_from, params.time_to
            ),
        };
        items.push(Content::text(matched_text + &narrowing_note));

        for document in &documents {
            let source = document.get("_source").unwrap_or(document);
            let fallback_id = document.get("_id").and_then(|v| v.as_str());
            items.push(Content::text(Self::format_alert(source, fallback_id)));
        }

        tracing::info!(
            matched = ?matched,
            returned = %returned,
            "Successfully processed alerts into MCP content items"
        );
        let records: Vec<serde_json::Value> = documents
            .iter()
            .map(|document| {
                let source = document.get("_source").unwrap_or(document);
                Self::alert_record(source, document.get("_id").and_then(|v| v.as_str()))
            })
            .collect();
        let prose = items
            .iter()
            .filter_map(|item| item.as_text().map(|text| text.text.clone()))
            .collect::<Vec<_>>()
            .join("\n\n");
        Self::structured_result(
            serde_json::json!({
                "alerts": records,
                "returned": returned,
                "matched": matched,
                "window_total": scope_total,
                // True when more matched than came back, so the count is a
                // floor rather than the answer.
                "partial": matched.map(|m| m as usize > returned).unwrap_or(false),
            }),
            prose,
        )
    }
}

impl ToolModule for AlertTools {}
