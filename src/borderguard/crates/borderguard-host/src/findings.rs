//! Groups a session's findings into distinct problems, the port of
//! `findings.ts`. It keeps aggregates only, and bounded ones, since the guest
//! decides how many routes it tries.

use std::collections::HashMap;

use serde_json::{Map, Value, json};

use crate::journal::{SCHEMA_VERSION, canonical_json, is_lifecycle, is_routine, sha256};

const GROUP_LIMIT: usize = 256;
const REQUEST_ID_LIMIT: usize = 10;
/// Allowed requests remembered, so that an upstream failure can say what it was.
const REQUEST_MEMORY_LIMIT: usize = 4096;

/// Who acts on a finding. Keep in step with `CATEGORY_BY_REASON` in `findings.py`.
fn category(reason: &str) -> &'static str {
    match reason {
        "request_input_invalid"
        | "request_input_too_large"
        | "request_scheme_invalid"
        | "request_path_invalid"
        | "request_body_too_large"
        | "request_encoding_unsupported"
        | "path_capture_invalid"
        | "query_unknown"
        | "json_malformed"
        | "json_type_invalid"
        | "json_field_missing"
        | "json_field_unknown"
        | "json_field_type_mismatch"
        | "header_missing"
        | "header_unknown"
        | "header_repeated"
        | "header_name_invalid"
        | "header_value_invalid"
        | "mapping_unmatched"
        | "mapping_ambiguous"
        | "mapping_validation_failed"
        | "mapping_output_invalid"
        | "semantic_request_invalid"
        | "semantic_field_missing"
        | "semantic_field_type_mismatch"
        | "semantic_field_unknown" => "catalog",
        "no_allow_rule_matched" | "host_authority_mismatch" => "policy",
        "request_upgrade_unsupported" | "network_flow_blocked" => "unsupported",
        "schema_version_unsupported"
        | "action_schema_invalid"
        | "policy_invalid"
        | "engine_not_configured"
        | "no_policy_configured"
        | "configuration_invalid"
        | "configuration_input_too_large" => "configuration",
        "engine_failure"
        | "engine_timeout"
        | "adapter_failure"
        | "transport_decode_failed"
        | "audit_write_failed"
        | "session_not_admitting"
        | "startup_failed"
        | "sandbox_error"
        | "websocket_gate_failed"
        | "drain_timeout"
        | "proxy_runtime_failed"
        | "proxy_runtime_stopped"
        | "session_incomplete" => "borderguard",
        "upstream_transport_failed" => "upstream",
        _ => "unclassified",
    }
}

// A path carries ids, so once the operation is known it would only split one
// problem into many.
fn route(transport: &Value, path: bool) -> Value {
    json!({
        "method": transport["method"],
        "authority": transport["authority"],
        "path": if path { transport["path"].clone() } else { Value::Null },
    })
}

#[derive(Default)]
struct Table {
    seen: HashMap<String, usize>,
    groups: Vec<Value>,
}

#[derive(Default)]
pub struct Digest {
    findings: Table,
    expected: Table,
    dropped: u64,
    requests: HashMap<String, (Value, Value)>,
}

impl Digest {
    pub fn add(&mut self, event: &Value) {
        let reason = event["reason_code"].as_str().unwrap_or("");
        match event["event_type"].as_str().unwrap_or("") {
            "request_decision" => self.decision(event),
            "upstream_failed" => {
                let (action, route) = event["request_id"]
                    .as_str()
                    .and_then(|id| self.requests.get(id))
                    .cloned()
                    .unwrap_or_default();
                self.finding(
                    event,
                    reason,
                    action,
                    route,
                    Value::Null,
                    json!([]),
                    json!({}),
                );
            }
            "session_finalizing" if reason != "session_incomplete" => {}
            kind if kind == "session_finalizing" || is_lifecycle(kind) && !is_routine(reason) => {
                let details = if event["details"].is_object() {
                    event["details"].clone()
                } else {
                    json!({})
                };
                let target = if details["target"].is_string() {
                    details["target"].clone()
                } else {
                    Value::Null
                };
                self.finding(
                    event,
                    reason,
                    Value::Null,
                    Value::Null,
                    target,
                    json!([]),
                    details,
                );
            }
            _ => {}
        }
    }

    fn decision(&mut self, event: &Value) {
        let (decision, transport) = (&event["decision"], &event["transport"]);
        let action = decision["operation"]["action"].clone();
        let diagnostics = decision["diagnostics"]
            .as_array()
            .cloned()
            .unwrap_or_default();
        match decision["outcome"].as_str().unwrap_or("") {
            "allowed" | "responded" => {
                if let Some(id) = event["request_id"]
                    .as_str()
                    .filter(|_| self.requests.len() < REQUEST_MEMORY_LIMIT)
                {
                    self.requests
                        .insert(id.to_owned(), (action, route(transport, false)));
                }
            }
            "denied_expected" => {
                let mut ids = decision["matching_expected_denial_ids"]
                    .as_array()
                    .cloned()
                    .unwrap_or_default();
                ids.sort_by(|a, b| a.as_str().cmp(&b.as_str()));
                let explanation = diagnostics
                    .iter()
                    .find(|diagnostic| diagnostic["code"] == "expected_denial_explanation")
                    .map_or(Value::Null, |diagnostic| diagnostic["message"].clone());
                let route = route(transport, action.is_null());
                let mut fields =
                    json!({"expected_denial_ids": ids, "action": action, "route": route});
                let mut key = fields.clone();
                key["kind"] = "expected_denial".into();
                fields["explanation"] = explanation;
                record(&mut self.expected, &mut self.dropped, &key, event, fields);
            }
            "denied_unexpected" => {
                let route = route(transport, action.is_null());
                let reason = decision["reason_code"].as_str().unwrap_or("").to_owned();
                self.finding(
                    event,
                    &reason,
                    action,
                    route,
                    Value::Null,
                    diagnostics.into(),
                    json!({}),
                );
            }
            _ => {}
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn finding(
        &mut self,
        event: &Value,
        reason: &str,
        action: Value,
        route: Value,
        target: Value,
        diagnostics: Value,
        details: Value,
    ) {
        let mut fields = json!({
            "category": category(reason),
            "reason_code": reason,
            "event_type": event["event_type"],
            "action": action,
            "route": route,
            "target": target,
        });
        let mut key = fields.clone();
        key["kind"] = "finding".into();
        fields["diagnostics"] = diagnostics;
        fields["details"] = details;
        record(&mut self.findings, &mut self.dropped, &key, event, fields);
    }

    pub fn to_json(&self, session_id: &str) -> Value {
        json!({
            "schema_version": SCHEMA_VERSION,
            "session_id": session_id,
            "findings": self.findings.groups,
            "expected_denials": self.expected.groups,
            "dropped": self.dropped,
        })
    }
}

fn record(table: &mut Table, dropped: &mut u64, key: &Value, event: &Value, fields: Value) {
    let id = sha256(&canonical_json(key));
    let index = match table.seen.get(&id) {
        Some(&index) => index,
        None if table.groups.len() >= GROUP_LIMIT => {
            *dropped += 1;
            return;
        }
        None => {
            let mut group = Map::new();
            group.insert("fingerprint".into(), id.clone().into());
            if let Value::Object(fields) = fields {
                group.extend(fields);
            }
            group.insert("count".into(), 0.into());
            group.insert("first_sequence".into(), event["sequence"].clone());
            group.insert("request_ids".into(), json!([]));
            table.groups.push(group.into());
            table.seen.insert(id, table.groups.len() - 1);
            table.groups.len() - 1
        }
    };
    let group = &mut table.groups[index];
    group["count"] = (group["count"].as_u64().unwrap_or(0) + 1).into();
    let request_id = &event["request_id"];
    if let Some(ids) = group["request_ids"].as_array_mut()
        && !request_id.is_null()
        && ids.len() < REQUEST_ID_LIMIT
    {
        ids.push(request_id.clone());
    }
}
