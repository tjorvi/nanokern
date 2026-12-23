// Per-launch sources are data, never catalog paths or provider arguments.
use borderguard_engine::{Outcome, PolicySource, mcp::Mapper};
use serde_json::{Value, json};
use std::{
    fs::File,
    io::{self, Write},
    path::Path,
    sync::{Arc, Mutex},
};

pub struct Events(Mutex<File>);
impl Events {
    pub fn invalid(&self, layer: &str, scope: &str) {
        self.report(json!({"type":"policy_error", "layer":layer, "scope":scope}));
    }

    pub fn report(&self, event: Value) {
        if let Ok(mut out) = self.0.lock() {
            let _ = writeln!(out, "{event}");
        }
    }
}

#[derive(Default)]
pub struct Layers {
    pub events: Option<Arc<Events>>,
    mcp: Vec<(&'static str, Mapper)>,
}

fn sources(mut catalog: Value, layer: &Value) -> Value {
    if let Some(text) = layer["actions"].as_str() {
        catalog["sources"]
            .as_array_mut()
            .unwrap()
            .push(json!({"file":"inline.actions.json","text":text}));
    }
    catalog
}

impl Layers {
    pub fn load(path: Option<&Path>, host: &Value) -> io::Result<(Self, Option<Value>)> {
        let Some(path) = path else {
            return Ok((Self::default(), None));
        };
        let input: Value = serde_json::from_slice(&std::fs::read(path)?)?;
        let tools = input["tools"]
            .as_array()
            .ok_or_else(|| io::Error::other("missing tools"))?;
        let mut layers = Self {
            events: Some(Arc::new(Events(Mutex::new(
                File::options().write(true).open("/dev/fd/4")?,
            )))),
            mcp: vec![],
        };
        for name in ["host", "session"] {
            let layer = &input[name];
            if layer.is_null() {
                continue;
            }
            let source = layer["mappings"]
                .as_str()
                .ok_or_else(|| io::Error::other("MCP mappings required"))?;
            let schemas = serde_json::from_value(sources(host["action_schemas"].clone(), layer))?;
            let policy = PolicySource {
                file: format!("{name}.egress.bg"),
                text: layer["policy"].as_str().unwrap_or_default().into(),
            };
            let mapper =
                Mapper::compile("parent", tools, source, schemas, policy).map_err(|e| {
                    if let Some(events) = &layers.events {
                        events.invalid(name, "MCP");
                    }
                    io::Error::other(format!("{name}: {e}"))
                })?;
            layers.mcp.push((name, mapper));
        }
        let network = &input["network"];
        let inner = if network.is_null() {
            None
        } else {
            let mappings = match network["mappings"].as_str() {
                None => host["mappings"].clone(),
                Some(text) => json!({"sources":[{"file":"session.mapping.bg","text":text}]}),
            };
            Some(
                json!({"action_schemas":sources(host["action_schemas"].clone(),network),"mappings":mappings,
                "policy":{"sources":[{"file":"session.egress.bg","text":network["policy"]}]}}),
            )
        };
        Ok((layers, inner))
    }

    // Re-encode exactly the call we checked. In particular, Go struct field
    // names are case insensitive, whereas JSON object keys in Rust are not.
    pub fn check(&self, bytes: &[u8]) -> io::Result<Result<Vec<u8>, Vec<u8>>> {
        if self.mcp.is_empty() {
            return Ok(Ok(bytes.to_vec()));
        }
        let request: Value = serde_json::from_slice(bytes)?;
        let invalid = || io::Error::other("invalid agent request");
        match request["op"].as_str() {
            Some("list" | "next" | "message") => {
                if request
                    .as_object()
                    .unwrap()
                    .keys()
                    .any(|k| !matches!(k.as_str(), "op" | "text" | "mounts" | "is_error"))
                {
                    return Err(invalid());
                }
                return Ok(Ok(serde_json::to_vec(&request)?));
            }
            Some("call") => {}
            _ => return Err(invalid()),
        }
        let name = request["name"].as_str().ok_or_else(invalid)?;
        let arguments = &request["arguments"];
        let denied: Vec<_> = self
            .mcp
            .iter()
            .filter_map(|(layer, map)| {
                (!map
                    .evaluate(name, arguments)
                    .is_some_and(|d| d.outcome == Outcome::Allowed))
                .then_some(*layer)
            })
            .collect();
        if !denied.is_empty() {
            if let Some(events) = &self.events {
                events.report(json!({"type":"access_denied","operation":"tools/call","path":format!("parent/{name}"),"denied_by":denied}));
            }
            return Ok(Err(serde_json::to_vec(
                &json!({"isError":true,"content":[{"type":"text","text":"MCP call denied by policy"}]}),
            )?));
        }
        Ok(Ok(serde_json::to_vec(
            &json!({"op":"call","name":name,"arguments":arguments}),
        )?))
    }
}
