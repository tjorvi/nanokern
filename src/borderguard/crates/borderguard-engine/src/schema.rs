use std::collections::BTreeMap;
use std::collections::btree_map::Entry;

use chumsky::{error::Rich, extra, input::MapExtra, prelude::*};
use serde::Deserialize;
use serde_json::Value;

use crate::{Diagnostic, SemanticRequest, SourceLocation};

/// A configured action-schema document, retained as source text so validation
/// diagnostics can carry file/line/column locations like the two `.bg` DSLs.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActionSchemaSource {
    pub file: String,
    pub text: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FieldType {
    String,
    Boolean,
    /// A list of strings, produced by a mapping's `body.x[*].y` projection.
    ///
    /// Exists so a policy can constrain what a request's arrays contain — the set
    /// of tools a model turn enables, say — without the policy language gaining
    /// quantifiers or paths. The mapping projects; the policy compares.
    StringList,
}

impl FieldType {
    pub(crate) fn accepts(self, value: &Value) -> bool {
        match self {
            Self::String => value.is_string(),
            Self::Boolean => value.is_boolean(),
            Self::StringList => value
                .as_array()
                .is_some_and(|elements| elements.iter().all(Value::is_string)),
        }
    }
}

#[derive(Debug, Clone)]
pub struct FieldSchema {
    pub name: String,
    pub field_type: FieldType,
    pub required: bool,
    pub location: SourceLocation,
}

#[derive(Debug)]
pub struct ValidatedSchemas {
    actions: BTreeMap<String, ValidatedAction>,
}

#[derive(Debug)]
pub(crate) struct ValidatedAction {
    pub resource: BTreeMap<String, FieldSchema>,
    pub attributes: BTreeMap<String, FieldSchema>,
}

/// One or more action-schema documents. The engine merges them into a single
/// action vocabulary; a name declared in two documents is a configuration error
/// located at the second declaration. Mirrors [`crate::MappingSources`].
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActionSchemaSources {
    pub sources: Vec<ActionSchemaSource>,
}

impl ActionSchemaSource {
    /// Parse and validate this document in isolation, returning its actions in
    /// declaration order. Within-document duplicates are reported and skipped.
    fn validated_actions(&self) -> Result<Vec<(String, ValidatedAction, usize)>, Vec<Diagnostic>> {
        let root = match json_document().parse(&self.text).into_result() {
            Ok(root) => root,
            Err(errors) => {
                return Err(errors
                    .into_iter()
                    .map(|error| Diagnostic {
                        code: "action_schema_parse_error".into(),
                        message: error.to_string(),
                        location: Some(location(&self.file, &self.text, error.span().start)),
                    })
                    .collect());
            }
        };

        let mut context = SchemaContext {
            file: &self.file,
            source: &self.text,
            diagnostics: Vec::new(),
        };
        let actions = context.validate_document(&root);
        if context.diagnostics.is_empty() {
            Ok(actions)
        } else {
            Err(context.diagnostics)
        }
    }

    pub fn parse_and_validate(&self) -> Result<ValidatedSchemas, Vec<Diagnostic>> {
        let actions = self.validated_actions()?;
        Ok(ValidatedSchemas {
            actions: actions
                .into_iter()
                .map(|(name, action, _)| (name, action))
                .collect(),
        })
    }
}

impl ActionSchemaSources {
    pub fn parse_and_validate(&self) -> Result<ValidatedSchemas, Vec<Diagnostic>> {
        let mut actions: BTreeMap<String, ValidatedAction> = BTreeMap::new();
        let mut diagnostics = Vec::new();

        for source in &self.sources {
            match source.validated_actions() {
                Ok(entries) => {
                    for (name, action, offset) in entries {
                        match actions.entry(name.clone()) {
                            Entry::Occupied(_) => diagnostics.push(Diagnostic {
                                code: "action_schema_duplicate_action".into(),
                                message: format!("duplicate action declaration `{name}`"),
                                location: Some(location(&source.file, &source.text, offset)),
                            }),
                            Entry::Vacant(slot) => {
                                slot.insert(action);
                            }
                        }
                    }
                }
                Err(mut errors) => diagnostics.append(&mut errors),
            }
        }

        if diagnostics.is_empty() {
            Ok(ValidatedSchemas { actions })
        } else {
            Err(diagnostics)
        }
    }
}

struct SchemaContext<'a> {
    file: &'a str,
    source: &'a str,
    diagnostics: Vec<Diagnostic>,
}

impl SchemaContext<'_> {
    fn at(&self, offset: usize) -> SourceLocation {
        location(self.file, self.source, offset)
    }

    fn error(&mut self, code: &str, message: impl Into<String>, offset: usize) {
        self.diagnostics.push(Diagnostic {
            code: code.into(),
            message: message.into(),
            location: Some(self.at(offset)),
        });
    }

    /// Read `node` as a JSON object, rejecting keys outside `allowed` and any
    /// duplicate keys. Returns the first occurrence of each accepted key.
    fn object<'n>(
        &mut self,
        node: &'n Node,
        what: &str,
        allowed: &[&str],
    ) -> Option<BTreeMap<&'n str, &'n Node>> {
        let Json::Object(members) = &node.value else {
            self.error(
                "action_schema_type_mismatch",
                format!("{what} must be a JSON object"),
                node.start,
            );
            return None;
        };
        let mut map: BTreeMap<&str, &Node> = BTreeMap::new();
        for member in members {
            if !allowed.contains(&member.key.as_str()) {
                self.error(
                    "action_schema_unknown_field",
                    format!("unknown field `{}` in {what}", member.key),
                    member.key_start,
                );
                continue;
            }
            match map.entry(member.key.as_str()) {
                Entry::Occupied(_) => self.error(
                    "action_schema_duplicate_key",
                    format!("duplicate key `{}` in {what}", member.key),
                    member.key_start,
                ),
                Entry::Vacant(slot) => {
                    slot.insert(&member.value);
                }
            }
        }
        Some(map)
    }

    fn required_string(
        &mut self,
        members: &BTreeMap<&str, &Node>,
        key: &str,
        parent: usize,
        what: &str,
    ) -> Option<String> {
        match members.get(key).copied() {
            Some(node) => match &node.value {
                Json::String(value) => Some(value.clone()),
                _ => {
                    self.error(
                        "action_schema_type_mismatch",
                        format!("`{key}` must be a string"),
                        node.start,
                    );
                    None
                }
            },
            None => {
                self.error(
                    "action_schema_field_missing",
                    format!("missing `{key}` in {what}"),
                    parent,
                );
                None
            }
        }
    }

    fn validate_document(&mut self, root: &Node) -> Vec<(String, ValidatedAction, usize)> {
        let mut actions: Vec<(String, ValidatedAction, usize)> = Vec::new();
        let Some(members) = self.object(
            root,
            "the action-schema document",
            &["schema_version", "actions"],
        ) else {
            return actions;
        };

        match members.get("schema_version").copied() {
            Some(node) => {
                if !matches!(&node.value, Json::Number(value) if *value == f64::from(crate::SCHEMA_VERSION))
                {
                    self.error(
                        "action_schema_version_unsupported",
                        format!("action-schema version must be {}", crate::SCHEMA_VERSION),
                        node.start,
                    );
                }
            }
            None => self.error(
                "action_schema_field_missing",
                "missing `schema_version`",
                root.start,
            ),
        }

        let Some(actions_node) = members.get("actions").copied() else {
            self.error(
                "action_schema_field_missing",
                "missing `actions`",
                root.start,
            );
            return actions;
        };
        let Json::Array(entries) = &actions_node.value else {
            self.error(
                "action_schema_type_mismatch",
                "`actions` must be a JSON array",
                actions_node.start,
            );
            return actions;
        };

        for entry in entries {
            let Some((name, action)) = self.validate_action(entry) else {
                continue;
            };
            if actions.iter().any(|(existing, _, _)| existing == &name) {
                self.error(
                    "action_schema_duplicate_action",
                    format!("duplicate action declaration `{name}`"),
                    entry.start,
                );
            } else {
                actions.push((name, action, entry.start));
            }
        }
        actions
    }

    fn validate_action(&mut self, node: &Node) -> Option<(String, ValidatedAction)> {
        let members = self.object(node, "an action entry", &["name", "resource", "attributes"])?;
        let name = self.required_string(&members, "name", node.start, "an action entry")?;
        if name.is_empty() {
            self.error(
                "action_schema_name_invalid",
                "action names must not be empty",
                node.start,
            );
            return None;
        }
        let resource = self.field_list(members.get("resource").copied(), node.start, "resource");
        let attributes =
            self.field_list(members.get("attributes").copied(), node.start, "attributes");
        Some((
            name,
            ValidatedAction {
                resource,
                attributes,
            },
        ))
    }

    fn field_list(
        &mut self,
        node: Option<&Node>,
        parent: usize,
        namespace: &str,
    ) -> BTreeMap<String, FieldSchema> {
        let mut fields = BTreeMap::new();
        let Some(node) = node else {
            self.error(
                "action_schema_field_missing",
                format!("missing `{namespace}` field list"),
                parent,
            );
            return fields;
        };
        let Json::Array(entries) = &node.value else {
            self.error(
                "action_schema_type_mismatch",
                format!("`{namespace}` must be a JSON array"),
                node.start,
            );
            return fields;
        };
        for entry in entries {
            let Some(field) = self.validate_field(entry, namespace) else {
                continue;
            };
            match fields.entry(field.name.clone()) {
                Entry::Occupied(_) => self.error(
                    "action_schema_duplicate_field",
                    format!("duplicate field declaration `{namespace}.{}`", field.name),
                    entry.start,
                ),
                Entry::Vacant(slot) => {
                    slot.insert(field);
                }
            }
        }
        fields
    }

    fn validate_field(&mut self, node: &Node, namespace: &str) -> Option<FieldSchema> {
        let members = self.object(node, "a field declaration", &["name", "type", "required"])?;
        let name = self.required_string(&members, "name", node.start, "a field declaration")?;
        if name.is_empty() {
            self.error(
                "action_schema_name_invalid",
                format!("{namespace} field names must not be empty"),
                node.start,
            );
            return None;
        }

        let type_node = members.get("type").copied();
        let type_name =
            self.required_string(&members, "type", node.start, "a field declaration")?;
        let field_type = match type_name.as_str() {
            "string" => FieldType::String,
            "boolean" => FieldType::Boolean,
            "string list" => FieldType::StringList,
            other => {
                self.error(
                    "action_schema_type_unknown",
                    format!("unknown field type `{other}`"),
                    type_node.map_or(node.start, |node| node.start),
                );
                return None;
            }
        };

        let required = match members.get("required").copied() {
            Some(entry) => match &entry.value {
                Json::Bool(value) => *value,
                _ => {
                    self.error(
                        "action_schema_type_mismatch",
                        "`required` must be a boolean",
                        entry.start,
                    );
                    return None;
                }
            },
            None => {
                self.error(
                    "action_schema_field_missing",
                    "missing `required` in a field declaration",
                    node.start,
                );
                return None;
            }
        };

        Some(FieldSchema {
            name,
            field_type,
            required,
            location: self.at(node.start),
        })
    }
}

#[derive(Debug, Clone)]
struct Node {
    value: Json,
    start: usize,
}

#[derive(Debug, Clone)]
enum Json {
    Null,
    Bool(bool),
    Number(f64),
    String(String),
    Array(Vec<Node>),
    Object(Vec<Member>),
}

#[derive(Debug, Clone)]
struct Member {
    key: String,
    key_start: usize,
    value: Node,
}

fn json_document<'src>() -> impl Parser<'src, &'src str, Node, extra::Err<Rich<'src, char>>> {
    let ws = one_of(" \t\r\n").repeated();

    let value = recursive(|value| {
        let hex4 = any()
            .filter(|character: &char| character.is_ascii_hexdigit())
            .repeated()
            .exactly(4)
            .collect::<String>()
            .map(|digits| {
                u32::from_str_radix(&digits, 16)
                    .ok()
                    .and_then(char::from_u32)
                    .unwrap_or('\u{FFFD}')
            });
        let escape = just('\\').ignore_then(choice((
            just('"').to('"'),
            just('\\').to('\\'),
            just('/').to('/'),
            just('n').to('\n'),
            just('t').to('\t'),
            just('r').to('\r'),
            just('b').to('\u{0008}'),
            just('f').to('\u{000C}'),
            just('u').ignore_then(hex4),
        )));
        let string = just('"')
            .ignore_then(
                choice((escape, none_of("\"\\")))
                    .repeated()
                    .collect::<String>(),
            )
            .then_ignore(just('"'));

        let number = one_of("-+0123456789.eE")
            .repeated()
            .at_least(1)
            .to_slice()
            .try_map(|slice: &str, span| {
                slice
                    .parse::<f64>()
                    .map_err(|_| Rich::custom(span, "invalid JSON number"))
            });

        let array = value
            .clone()
            .separated_by(just(','))
            .allow_trailing()
            .collect::<Vec<_>>()
            .delimited_by(just('[').then(ws), just(']'));

        let member = ws
            .ignore_then(string.map_with(
                |key, extra: &mut MapExtra<'src, '_, &'src str, extra::Err<Rich<'src, char>>>| {
                    (key, extra.span().start)
                },
            ))
            .then_ignore(ws)
            .then_ignore(just(':'))
            .then(value.clone())
            .map(|((key, key_start), value)| Member {
                key,
                key_start,
                value,
            });
        let object = member
            .separated_by(just(','))
            .allow_trailing()
            .collect::<Vec<_>>()
            .delimited_by(just('{').then(ws), just('}'));

        let atom = choice((
            just("null").to(Json::Null),
            just("true").to(Json::Bool(true)),
            just("false").to(Json::Bool(false)),
            number.map(Json::Number),
            string.map(Json::String),
            array.map(Json::Array),
            object.map(Json::Object),
        ));

        ws.ignore_then(atom.map_with(
            |value, extra: &mut MapExtra<'src, '_, &'src str, extra::Err<Rich<'src, char>>>| Node {
                value,
                start: extra.span().start,
            },
        ))
        .then_ignore(ws)
    });

    value.then_ignore(end())
}

impl ValidatedSchemas {
    pub(crate) fn action(&self, name: &str) -> Option<&ValidatedAction> {
        self.actions.get(name)
    }

    pub fn validate_request(&self, request: &SemanticRequest) -> Result<(), Vec<Diagnostic>> {
        let Some(action) = self.action(&request.action) else {
            return Err(vec![Diagnostic::config(
                "action_unknown",
                format!("unknown action `{}`", request.action),
            )]);
        };

        let mut diagnostics = Vec::new();
        validate_values(
            "resource",
            &request.resource,
            &action.resource,
            &mut diagnostics,
        );
        validate_values(
            "attributes",
            &request.attributes,
            &action.attributes,
            &mut diagnostics,
        );
        if diagnostics.is_empty() {
            Ok(())
        } else {
            Err(diagnostics)
        }
    }
}

fn validate_values(
    namespace: &str,
    values: &BTreeMap<String, Value>,
    fields: &BTreeMap<String, FieldSchema>,
    diagnostics: &mut Vec<Diagnostic>,
) {
    for name in values.keys() {
        if !fields.contains_key(name) {
            diagnostics.push(Diagnostic::config(
                "semantic_field_unknown",
                format!("unknown semantic field `{namespace}.{name}`"),
            ));
        }
    }
    for (name, field) in fields {
        match values.get(name) {
            None if field.required => diagnostics.push(Diagnostic::config(
                "semantic_field_missing",
                format!("missing required semantic field `{namespace}.{name}`"),
            )),
            Some(value) if !field.field_type.accepts(value) => {
                diagnostics.push(Diagnostic::config(
                    "semantic_field_type_mismatch",
                    format!(
                        "semantic field `{namespace}.{name}` must be {:?}",
                        field.field_type
                    ),
                ))
            }
            _ => {}
        }
    }
}

pub(crate) fn location(file: &str, source: &str, offset: usize) -> SourceLocation {
    let prefix = &source[..offset.min(source.len())];
    let line = prefix.bytes().filter(|byte| *byte == b'\n').count() as u32 + 1;
    let column = prefix
        .rsplit_once('\n')
        .map_or(prefix, |(_, tail)| tail)
        .chars()
        .count() as u32
        + 1;
    SourceLocation {
        file: file.to_owned(),
        line,
        column,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const EXAMPLE: &str = include_str!("../../../catalog/github/pull-requests.actions.json");

    fn source(text: &str) -> ActionSchemaSource {
        ActionSchemaSource {
            file: "catalog/github/pull-requests.actions.json".into(),
            text: text.into(),
        }
    }

    #[test]
    fn parses_the_checked_in_example() {
        let schemas = source(EXAMPLE).parse_and_validate().unwrap();
        let action = schemas.action("github.pull_request.create").unwrap();
        assert_eq!(action.resource.len(), 2);
        assert!(action.attributes["draft"].required);
        assert_eq!(action.attributes["draft"].field_type, FieldType::Boolean);
        assert!(!action.attributes["body"].required);
    }

    #[test]
    fn merges_multiple_sources_into_one_vocabulary() {
        let extra = r#"{"schema_version": 1, "actions": [
            {"name": "local.thing.do", "resource": [], "attributes": []}
        ]}"#;
        let schemas = ActionSchemaSources {
            sources: vec![
                source(EXAMPLE),
                ActionSchemaSource {
                    file: ".borderguard/catalog/local.actions.json".into(),
                    text: extra.into(),
                },
            ],
        }
        .parse_and_validate()
        .unwrap();
        assert!(schemas.action("github.pull_request.create").is_some());
        assert!(schemas.action("local.thing.do").is_some());
    }

    #[test]
    fn reports_a_duplicate_action_across_sources_at_the_second_file() {
        let redeclare = r#"{"schema_version": 1, "actions": [
            {"name": "github.pull_request.create", "resource": [], "attributes": []}
        ]}"#;
        let diagnostics = ActionSchemaSources {
            sources: vec![
                source(EXAMPLE),
                ActionSchemaSource {
                    file: "second.actions.json".into(),
                    text: redeclare.into(),
                },
            ],
        }
        .parse_and_validate()
        .unwrap_err();
        assert_eq!(diagnostics[0].code, "action_schema_duplicate_action");
        assert_eq!(
            diagnostics[0].location.as_ref().unwrap().file,
            "second.actions.json"
        );
    }

    #[test]
    fn field_declarations_retain_source_locations() {
        let schemas = source(EXAMPLE).parse_and_validate().unwrap();
        let draft = &schemas
            .action("github.pull_request.create")
            .unwrap()
            .attributes["draft"];
        assert_eq!(
            draft.location.file,
            "catalog/github/pull-requests.actions.json"
        );
        assert_eq!(draft.location.line, 12);
    }

    #[test]
    fn rejects_duplicate_fields_with_a_location() {
        let text = EXAMPLE.replace(
            r#"{"name": "repo", "type": "string", "required": true}"#,
            concat!(
                r#"{"name": "repo", "type": "string", "required": true},"#,
                "\n        ",
                r#"{"name": "repo", "type": "string", "required": true}"#,
            ),
        );
        let diagnostics = source(&text).parse_and_validate().unwrap_err();
        assert_eq!(diagnostics[0].code, "action_schema_duplicate_field");
        assert_eq!(diagnostics[0].location.as_ref().unwrap().line, 9);
    }

    #[test]
    fn rejects_unknown_fields_bad_types_and_missing_keys_with_locations() {
        let unknown = EXAMPLE.replace(
            r#""schema_version": 1,"#,
            r#""schema_version": 1, "extra": 1,"#,
        );
        let diagnostics = source(&unknown).parse_and_validate().unwrap_err();
        assert_eq!(diagnostics[0].code, "action_schema_unknown_field");
        assert_eq!(diagnostics[0].location.as_ref().unwrap().line, 2);

        let bad_type = EXAMPLE.replace(r#""type": "boolean""#, r#""type": "date""#);
        let diagnostics = source(&bad_type).parse_and_validate().unwrap_err();
        assert_eq!(diagnostics[0].code, "action_schema_type_unknown");

        let missing = EXAMPLE.replace(r#", "required": true}"#, "}");
        let diagnostics = source(&missing).parse_and_validate().unwrap_err();
        assert_eq!(diagnostics[0].code, "action_schema_field_missing");
    }

    #[test]
    fn rejects_unsupported_versions_and_duplicate_keys() {
        let version = EXAMPLE.replace(r#""schema_version": 1"#, r#""schema_version": 2"#);
        let diagnostics = source(&version).parse_and_validate().unwrap_err();
        assert_eq!(diagnostics[0].code, "action_schema_version_unsupported");

        let duplicate = EXAMPLE.replace(
            r#""schema_version": 1,"#,
            "\"schema_version\": 1,\n  \"schema_version\": 1,",
        );
        let diagnostics = source(&duplicate).parse_and_validate().unwrap_err();
        assert_eq!(diagnostics[0].code, "action_schema_duplicate_key");
    }

    #[test]
    fn reports_parse_errors_with_a_location() {
        let diagnostics = source("{\n  \"schema_version\": 1,\n  \"actions\": [oops]\n}\n")
            .parse_and_validate()
            .unwrap_err();
        assert_eq!(diagnostics[0].code, "action_schema_parse_error");
        assert_eq!(diagnostics[0].location.as_ref().unwrap().line, 3);
    }

    #[test]
    fn validation_is_deterministic() {
        let text = EXAMPLE.replace(r#""type": "boolean""#, r#""type": "date""#);
        let first = format!("{:?}", source(&text).parse_and_validate().unwrap_err());
        let second = format!("{:?}", source(&text).parse_and_validate().unwrap_err());
        assert_eq!(first, second);
    }
}
