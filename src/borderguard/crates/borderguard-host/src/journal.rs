//! Pure audit-record formatting, the port of `journal.ts` and `journal.py`.
//!
//! No files and no clock. The bytes must equal theirs, which
//! `tests/conformance/journal/` checks.

use std::sync::LazyLock;

use regex::Regex;
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};

pub const SCHEMA_VERSION: u32 = 1;
pub const OUTCOMES: [&str; 4] = [
    "allowed",
    "denied_expected",
    "denied_unexpected",
    "responded",
];

const LIFECYCLE_EVENTS: [&str; 5] = [
    "session_starting",
    "session_ready",
    "session_stopping",
    "session_stopped",
    "session_failure",
];
const CREDENTIAL_HEADERS: [&str; 4] = [
    "authorization",
    "cookie",
    "proxy-authorization",
    "set-cookie",
];

/// A captured body is for writing a mapping from, so it keeps as much as the
/// engine would parse.
const CAPTURE_BODY_LIMIT: usize = 1024 * 1024;

static TOKENS: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r"(?i)\b(bearer|basic|token)\s+[a-z0-9._~+/=-]+",
        r"|\b(authorization|cookie|proxy-authorization|set-cookie)\b\s*[:=]\s*[^\s,;]+"
    ))
    .expect("a valid pattern")
});

#[derive(Debug)]
pub struct Invalid(pub &'static str);

/// Request bodies recorded beyond those of unexplained requests, which always are.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Capture {
    #[default]
    Off,
    Denied,
    All,
}

pub fn is_lifecycle(event_type: &str) -> bool {
    LIFECYCLE_EVENTS.contains(&event_type)
}

/// The reasons that are the normal course of a session, not findings.
pub fn is_routine(reason: &str) -> bool {
    is_lifecycle(reason) && reason != "session_failure"
}

pub fn is_valid_session_id(id: &str) -> bool {
    id.len() <= 128
        && id.starts_with(|c: char| c.is_ascii_alphanumeric())
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
}

// `json.dumps(sort_keys=True, ensure_ascii=False)`. Sorting UTF-8 by bytes is
// sorting by code point, as Python does.
fn dump(value: &Value, item: &str, colon: &str, out: &mut String) {
    match value {
        Value::Array(values) => {
            out.push('[');
            for (i, value) in values.iter().enumerate() {
                if i > 0 {
                    out.push_str(item);
                }
                dump(value, item, colon, out);
            }
            out.push(']');
        }
        Value::Object(members) => {
            let mut members: Vec<_> = members.iter().collect();
            members.sort_by_key(|(key, _)| key.as_str());
            out.push('{');
            for (i, (key, value)) in members.into_iter().enumerate() {
                if i > 0 {
                    out.push_str(item);
                }
                out.push_str(&Value::from(key.as_str()).to_string());
                out.push_str(colon);
                dump(value, item, colon, out);
            }
            out.push('}');
        }
        leaf => out.push_str(&leaf.to_string()),
    }
}

/// An artifact's bytes.
pub fn canonical_json(value: &Value) -> String {
    let mut out = String::new();
    dump(value, ",", ":", &mut out);
    out.push('\n');
    out
}

/// One line of the event stream.
pub fn event_line(event: &Value) -> String {
    let mut out = String::new();
    dump(event, ", ", ": ", &mut out);
    out.push('\n');
    out
}

pub fn sha256(text: &str) -> String {
    let digest = Sha256::digest(text.as_bytes());
    digest.iter().fold("sha256:".to_owned(), |text, byte| {
        text + &format!("{byte:02x}")
    })
}

fn bounded(text: &str, secrets: &[String], limit: usize) -> String {
    let mut text = text.to_owned();
    for secret in secrets.iter().filter(|secret| !secret.is_empty()) {
        if text.contains(secret.as_str()) {
            text = text.replace(secret.as_str(), "<redacted>");
        }
    }
    let text = TOKENS.replace_all(&text, "<redacted>");
    match text.char_indices().nth(limit) {
        Some((end, _)) => format!("{}…", &text[..end]),
        None => text.into_owned(),
    }
}

fn sanitize(value: &Value, secrets: &[String], depth: usize) -> Value {
    if depth >= 8 {
        return "<depth-limit>".into();
    }
    match value {
        Value::String(text) => bounded(text, secrets, 512).into(),
        Value::Array(values) => values
            .iter()
            .take(64)
            .map(|value| sanitize(value, secrets, depth + 1))
            .collect(),
        Value::Object(members) => Value::Object(
            members
                .iter()
                .take(64)
                .map(|(key, value)| {
                    (
                        bounded(key, secrets, 128),
                        sanitize(value, secrets, depth + 1),
                    )
                })
                .collect(),
        ),
        leaf => leaf.clone(),
    }
}

fn is_credential(name: &str) -> bool {
    CREDENTIAL_HEADERS
        .iter()
        .any(|known| name.eq_ignore_ascii_case(known))
}

fn headers(request: &Value) -> &[Value] {
    request["headers"].as_array().map_or(&[], Vec::as_slice)
}

/// A request's description for the log, without credentials.
fn transport(request: &Value, secrets: &[String], body: bool) -> Value {
    let mut out = Map::new();
    out.insert("untrusted".into(), true.into());
    for field in ["scheme", "authority", "method", "path", "query"] {
        if let Some(text) = request[field].as_str() {
            out.insert(field.into(), bounded(text, secrets, 512).into());
        }
    }
    if request["headers"].is_array() {
        let headers = headers(request).iter().take(64).map(|header| {
            if !header.is_object() {
                return json!({"name": "<invalid>", "value": "<redacted>"});
            }
            let name = header["name"].as_str();
            let value = match name {
                Some(name) if is_credential(name) => "<redacted>".into(),
                _ => bounded(
                    header["value"].as_str().unwrap_or("<missing>"),
                    secrets,
                    512,
                ),
            };
            json!({"name": bounded(name.unwrap_or("<missing>"), secrets, 128), "value": value})
        });
        out.insert("headers".into(), headers.collect());
    }
    // A body that was never recovered is left out, not shown as empty.
    if body && let Some(text) = request["body"].as_str() {
        out.insert(
            "body".into(),
            bounded(text, secrets, CAPTURE_BODY_LIMIT).into(),
        );
    }
    out.into()
}

fn component_hashes(configuration: &Value) -> Value {
    let mut hashes = Map::new();
    let mut add = |kind: &str, label: String, source: &Value| {
        hashes.insert(
            format!("{kind}:{label}"),
            sha256(source["text"].as_str().unwrap_or("")).into(),
        );
    };
    let policies = if configuration["policy"]["sources"].is_array() {
        "policy"
    } else {
        ""
    };
    for (kind, field) in [
        ("schema", "action_schemas"),
        ("mapping", "mappings"),
        ("policy", policies),
    ] {
        for (i, source) in configuration[field]["sources"]
            .as_array()
            .into_iter()
            .flatten()
            .enumerate()
        {
            add(
                kind,
                source["file"].as_str().map_or(i.to_string(), str::to_owned),
                source,
            );
        }
    }
    let policy = &configuration["policy"];
    if policy.is_object() && policies.is_empty() {
        add(
            "policy",
            policy["file"].as_str().unwrap_or("policy").to_owned(),
            policy,
        );
    }
    hashes.into()
}

pub struct Description<'a> {
    pub session_id: &'a str,
    pub engine_version: &'a str,
    pub tool_versions: Value,
    pub principal: Option<&'a str>,
    pub created_at: String,
    pub capture: Capture,
}

pub struct Journal {
    pub session_id: String,
    pub snapshot: String,
    pub manifest: Value,
    principal: Value,
    capture: Capture,
    /// Secrets the host holds, on top of the credential headers of a request.
    pub needles: Vec<String>,
}

/// An event's place in the stream.
pub struct At<'a> {
    pub sequence: u64,
    pub timestamp: &'a str,
}

impl Journal {
    pub fn new(
        configuration: &Value,
        description: Description,
        needles: Vec<String>,
    ) -> Result<Journal, Invalid> {
        let id = description.session_id;
        if !is_valid_session_id(id) {
            return Err(Invalid(
                "session_id must be a safe identifier of at most 128 characters",
            ));
        }
        let snapshot = canonical_json(configuration);
        let manifest = json!({
            "schema_version": SCHEMA_VERSION,
            "session_id": id,
            "created_at": description.created_at,
            "principal": description.principal,
            "engine_version": description.engine_version,
            "tool_versions": description.tool_versions,
            "configuration": {
                "snapshot": format!("{id}.configuration.json"),
                "hash": sha256(&snapshot),
                "component_hashes": component_hashes(configuration),
            },
            "audit_log": format!("{id}.events.jsonl"),
            "persistence": "each event is flushed to the OS before return; fsync is not performed",
        });
        Ok(Journal {
            session_id: id.to_owned(),
            snapshot,
            manifest,
            principal: description.principal.into(),
            capture: description.capture,
            needles,
        })
    }

    fn event(&self, event_type: &str, at: At, fields: Value) -> Value {
        let mut event = json!({
            "schema_version": SCHEMA_VERSION,
            "session_id": self.session_id,
            "sequence": at.sequence,
            "timestamp": at.timestamp,
            "event_type": event_type,
        });
        if let (Some(event), Value::Object(fields)) = (event.as_object_mut(), fields) {
            event.extend(fields);
        }
        event
    }

    pub fn lifecycle(
        &self,
        event_type: &str,
        reason: &str,
        details: &Value,
        at: At,
    ) -> Result<Value, Invalid> {
        if !is_lifecycle(event_type) {
            return Err(Invalid("unknown lifecycle event_type"));
        }
        Ok(self.event(
            event_type,
            at,
            json!({"reason_code": reason, "details": sanitize(details, &self.needles, 0)}),
        ))
    }

    pub fn decision(
        &self,
        request_id: &str,
        request: &Value,
        decision: &Value,
        at: At,
    ) -> Result<Value, Invalid> {
        let outcome = decision["outcome"]
            .as_str()
            .filter(|outcome| OUTCOMES.contains(outcome));
        let (Some(outcome), Some(_)) = (outcome, decision["reason_code"].as_str()) else {
            return Err(Invalid(
                "decision must contain a known outcome and string reason_code",
            ));
        };
        let mut secrets = self.needles.clone();
        for header in headers(request) {
            if let (Some(name), Some(value)) = (header["name"].as_str(), header["value"].as_str())
                && is_credential(name)
            {
                secrets.push(value.to_owned());
            }
        }
        // What nobody could account for is kept in full, whatever the mode:
        // its body is all there is to write the missing mapping from.
        let body = match self.capture {
            Capture::All => true,
            Capture::Denied => outcome.starts_with("denied"),
            Capture::Off => outcome == "denied_unexpected",
        };
        Ok(self.event(
            "request_decision",
            at,
            json!({
                "request_id": bounded(request_id, &secrets, 128),
                "principal": self.principal,
                "transport": transport(request, &secrets, body),
                "decision": sanitize(decision, &secrets, 0),
            }),
        ))
    }

    pub fn upstream(
        &self,
        request_id: &str,
        outcome: Result<Option<u16>, (Option<u16>, &str)>,
        at: At,
    ) -> Value {
        let (event_type, status, reason) = match outcome {
            Ok(status) => ("upstream_completed", status, None),
            Err((status, reason)) => ("upstream_failed", status, Some(reason)),
        };
        self.event(
            event_type,
            at,
            json!({
                "request_id": bounded(request_id, &self.needles, 128),
                "status_code": status,
                "reason_code": reason,
            }),
        )
    }

    pub fn finalizing(&self, complete: bool, at: At) -> Value {
        let reason = if complete {
            "session_complete"
        } else {
            "session_incomplete"
        };
        self.event(
            "session_finalizing",
            at,
            json!({"reason_code": reason, "details": {}}),
        )
    }
}
