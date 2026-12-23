//! Transport-independent MCP tool mapping. The caller binds the server
//! identity and supplies the tool descriptions, never the calling guest.
use crate::{
    ActionSchemaSource, ActionSchemaSources, EvaluationOutput, PolicySource, Provenance,
    SemanticRequest, ValidatedPolicy, ValidatedSchemas, evaluate_validated,
};
use chumsky::{error::Rich, extra, prelude::*};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};

struct Tool {
    action: String,
    generated: bool,
    fields: BTreeMap<String, (String, String)>,
}

pub struct Mapper {
    server: String,
    tools: BTreeMap<String, Tool>,
    schemas: ValidatedSchemas,
    policy: ValidatedPolicy,
}

type Projection = (String, Vec<(String, (String, String))>);
type Declaration = (String, Option<Projection>);

fn parse(text: &str) -> Result<(String, Vec<Declaration>), String> {
    let pad = choice((
        one_of(" \t\r\n").ignored(),
        just("//").then(none_of('\n').repeated()).ignored(),
    ))
    .repeated();
    let token = |s: &'static str| just(s).padded_by(pad);
    let name = text::ascii::ident()
        .separated_by(just('-'))
        .at_least(1)
        .collect::<Vec<_>>()
        .map(|v| v.join("-"));
    let id = name.padded_by(pad);
    let action = name
        .separated_by(just('.'))
        .at_least(2)
        .collect::<Vec<_>>()
        .map(|v| v.join("."))
        .padded_by(pad);
    let field = id
        .then_ignore(token("->"))
        .then(
            choice((token("resource"), token("attributes")))
                .map(str::to_owned)
                .then_ignore(token("."))
                .then(id),
        )
        .then_ignore(token(";"));
    let project = token("->").ignore_then(action).then(
        field
            .repeated()
            .collect()
            .delimited_by(token("{"), token("}")),
    );
    let tool = token("tool")
        .ignore_then(name.delimited_by(just('"'), just('"')).padded_by(pad))
        .then(project.map(Some).or(token(";").to(None)));
    // A generated tool ends in a semicolon. A projection ends in a brace.
    let parser = token("mcp")
        .ignore_then(id)
        .then(
            tool.repeated()
                .at_least(1)
                .collect()
                .delimited_by(token("{"), token("}")),
        )
        .then_ignore(end());
    fn run<'a>(
        p: impl Parser<'a, &'a str, (String, Vec<Declaration>), extra::Err<Rich<'a, char>>>,
        s: &'a str,
    ) -> Result<(String, Vec<Declaration>), String> {
        p.parse(s)
            .into_result()
            .map_err(|e| format!("invalid MCP mapping: {}", e[0]))
    }
    run(parser, text)
}

impl Mapper {
    pub fn compile(
        server: &str,
        descriptions: &[Value],
        source: &str,
        mut schemas: ActionSchemaSources,
        policy: PolicySource,
    ) -> Result<Self, String> {
        let (identity, decls) = parse(source)?;
        if identity != server {
            return Err(format!("expected MCP server {server}"));
        }
        let mut tools = BTreeMap::new();
        let mut generated = vec![];
        for (name, projection) in decls {
            let mut fields = BTreeMap::new();
            let automatic = projection.is_none();
            let action = if let Some((action, bindings)) = projection {
                if action.starts_with("mcp.") {
                    return Err("mcp.* is reserved for generated actions".into());
                }
                let mut used = BTreeSet::new();
                for (arg, dest) in bindings {
                    if !used.insert(dest.clone()) || fields.insert(arg, dest).is_some() {
                        return Err("duplicate MCP binding".into());
                    }
                }
                action
            } else {
                let desc = descriptions
                    .iter()
                    .find(|t| t["name"] == name)
                    .ok_or_else(|| format!("no schema for {name}"))?;
                let schema = &desc["inputSchema"];
                let action = format!("mcp.{server}.{name}");
                let mut attributes = vec![];
                for (arg, prop) in schema["properties"].as_object().into_iter().flatten() {
                    let kind = match prop["type"].as_str() {
                        Some("string") => "string",
                        Some("boolean") => "boolean",
                        Some("array") if prop["items"]["type"] == "string" => "string list",
                        _ => return Err(format!("unsupported MCP field {name}.{arg}")),
                    };
                    let required = schema["required"]
                        .as_array()
                        .is_some_and(|a| a.iter().any(|k| k == arg));
                    attributes.push(json!({"name":arg,"type":kind,"required":required}));
                    fields.insert(arg.clone(), ("attributes".into(), arg.clone()));
                }
                generated.push(json!({"name":action,"resource":[{"name":"tool","type":"string","required":true}],"attributes":attributes}));
                action
            };
            if tools
                .insert(
                    name,
                    Tool {
                        action,
                        generated: automatic,
                        fields,
                    },
                )
                .is_some()
            {
                return Err("duplicate MCP tool".into());
            }
        }
        schemas.sources.push(ActionSchemaSource {
            file: "generated.actions.json".into(),
            text: json!({"schema_version":1,"actions":generated}).to_string(),
        });
        let schemas = schemas.parse_and_validate().map_err(|e| format!("{e:?}"))?;
        for tool in tools.values().filter(|t| !t.generated) {
            let action = schemas
                .action(&tool.action)
                .ok_or_else(|| format!("unknown action {}", tool.action))?;
            for (ns, field) in tool.fields.values() {
                let fields = if ns == "resource" {
                    &action.resource
                } else {
                    &action.attributes
                };
                if !fields.contains_key(field) {
                    return Err(format!("unknown field {ns}.{field}"));
                }
            }
            for (ns, fields) in [
                ("resource", &action.resource),
                ("attributes", &action.attributes),
            ] {
                for field in fields.values().filter(|f| f.required) {
                    if !tool
                        .fields
                        .values()
                        .any(|(n, k)| n == ns && k == &field.name)
                    {
                        return Err(format!("missing {ns}.{}", field.name));
                    }
                }
            }
        }
        let policy = policy
            .parse_and_validate(&schemas)
            .map_err(|e| format!("{e:?}"))?;
        Ok(Self {
            server: server.into(),
            tools,
            schemas,
            policy,
        })
    }

    /// One JSON-RPC call from a transport bound to this server. Reject
    /// batches, duplicate keys and unclassified extensions before dispatch.
    pub fn evaluate_json_rpc(&self, raw: &str) -> Option<EvaluationOutput> {
        let call = crate::mapping::unique_object(raw).ok()?;
        if call.get("jsonrpc")? != "2.0"
            || call.get("method")? != "tools/call"
            || !matches!(call.get("id")?, Value::Number(_) | Value::String(_))
            || call
                .keys()
                .any(|k| !matches!(k.as_str(), "id" | "method" | "jsonrpc" | "params"))
        {
            return None;
        }
        let params = call.get("params")?.as_object()?;
        if params
            .keys()
            .any(|k| !matches!(k.as_str(), "name" | "arguments"))
        {
            return None;
        }
        let name = params.get("name")?.as_str()?;
        self.evaluate(name, params.get("arguments").unwrap_or(&json!({})))
    }

    pub fn evaluate(&self, name: &str, arguments: &Value) -> Option<EvaluationOutput> {
        let tool = self.tools.get(name)?;
        let mut request = SemanticRequest {
            action: tool.action.clone(),
            resource: BTreeMap::new(),
            attributes: BTreeMap::new(),
            principal: None,
            provenance: Provenance {
                mapping_id: format!("{}.{}", self.server, name),
            },
        };
        if tool.generated {
            request.resource.insert("tool".into(), json!(name));
        }
        for (arg, value) in arguments.as_object()? {
            let (namespace, field) = tool.fields.get(arg)?;
            let dest = if namespace == "resource" {
                &mut request.resource
            } else {
                &mut request.attributes
            };
            dest.insert(field.clone(), value.clone());
        }
        self.schemas.validate_request(&request).ok()?;
        Some(evaluate_validated(&request, &self.policy))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Outcome;

    fn mapper(source: &str) -> Result<Mapper, String> {
        Mapper::compile("review",&[json!({"name":"submit","inputSchema":{"type":"object","properties":{"draft":{"type":"boolean"}},"required":["draft"]}})],
            source,ActionSchemaSources{sources:vec![ActionSchemaSource{file:"github.actions.json".into(),text:include_str!("../../../catalog/github/pull-requests.actions.json").into()}]},
            PolicySource{file:"review.egress.bg".into(),text:r#"
                allow submit { action mcp.review.submit where { arguments.draft == true } }
                allow draft { action github.pull_request.create where { resource.owner == "trusted" and attributes.draft == true } }
            "#.into()})
    }

    const SOURCE: &str = r#"mcp review {
       tool "submit";
       tool "pr" -> github.pull_request.create {
           org -> resource.owner;
           repo -> resource.repo;
           title -> attributes.title;
           base -> attributes.base;
           head -> attributes.head;
           draft -> attributes.draft;
       }
    }"#;

    #[test]
    fn generated_and_shared_actions() {
        let mapper = mapper(SOURCE).unwrap();
        let call = r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"submit","arguments":{"draft":true}}}"#;
        assert_eq!(
            mapper.evaluate_json_rpc(call).unwrap().outcome,
            Outcome::Allowed
        );
        assert_eq!(
            mapper
                .evaluate_json_rpc(&call.replace("true", "false"))
                .unwrap()
                .outcome,
            Outcome::DeniedUnexpected
        );
        for invalid in [
            call.replace("true", r#"true,"draft":false"#),
            call.replace("tools/call", "tools/list"),
            call.replace("true", "1"),
            call.replace("draft", "extra"),
            call.replace("submit", "other"),
        ] {
            assert!(mapper.evaluate_json_rpc(&invalid).is_none());
        }
        let mut args = json!({"org":"trusted","repo":"test","base":"main","head":"dev","draft":true,"title":"Test"});
        let decision = mapper.evaluate("pr", &args).unwrap();
        assert_eq!(decision.outcome, Outcome::Allowed);
        assert_eq!(
            decision.operation.unwrap().action,
            "github.pull_request.create"
        );
        args["org"] = json!("other");
        assert_eq!(
            mapper.evaluate("pr", &args).unwrap().outcome,
            Outcome::DeniedUnexpected
        );
        args["extra"] = json!(true);
        assert!(mapper.evaluate("pr", &args).is_none());
    }

    #[test]
    fn rejects_ambiguous_or_incomplete_projections() {
        for bad in [
            SOURCE.replace("mcp review", "mcp evil"),
            SOURCE.replace("tool \"submit\";", "tool \"submit\"; tool \"submit\";"),
            SOURCE.replace("title -> attributes.title;", ""),
            SOURCE.replace("resource.repo", "resource.owner"),
            SOURCE.replace("github.pull_request.create", "mcp.review.submit"),
        ] {
            assert!(mapper(&bad).is_err());
        }
    }
}
