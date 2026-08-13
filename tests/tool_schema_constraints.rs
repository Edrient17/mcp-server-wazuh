use mcp_server_wazuh::tools::agents::{GetAgentPortsParams, GetAgentProcessesParams};
use mcp_server_wazuh::tools::alerts::GetAlertSummaryParams;
use schemars::{schema_for, JsonSchema};
use serde_json::Value;

fn property_schema<T: JsonSchema>(name: &str) -> Value {
    let schema = serde_json::to_value(schema_for!(T)).expect("schema must serialize");
    schema["properties"][name].clone()
}

#[test]
fn alert_window_uses_date_time_format_without_concrete_examples() {
    for property in ["time_from", "time_to"] {
        let schema = property_schema::<GetAlertSummaryParams>(property);
        assert_eq!(schema["format"], "date-time");
        let description = schema["description"].as_str().unwrap_or_default();
        assert!(!description.contains("2026-"));
        assert!(!description.to_ascii_lowercase().contains("e.g."));
    }

    let agent_name = property_schema::<GetAlertSummaryParams>("agent_name");
    let description = agent_name["description"].as_str().unwrap_or_default();
    assert!(!description.contains("vm-java"));
    assert!(!description.to_ascii_lowercase().contains("e.g."));
}

#[test]
fn agent_ids_are_digit_patterns_without_id_examples() {
    for schema in [
        property_schema::<GetAgentProcessesParams>("agent_id"),
        property_schema::<GetAgentPortsParams>("agent_id"),
    ] {
        assert_eq!(schema["pattern"], r"^\d{1,3}$");
        let description = schema["description"].as_str().unwrap_or_default();
        assert!(!description.to_ascii_lowercase().contains("e.g."));
    }
}

#[test]
fn port_protocol_and_state_are_enums() {
    assert_eq!(
        property_schema::<GetAgentPortsParams>("protocol")["enum"],
        serde_json::json!(["tcp", "udp"]),
    );
    assert_eq!(
        property_schema::<GetAgentPortsParams>("state")["enum"],
        serde_json::json!(["LISTENING", "ESTABLISHED"]),
    );
}
