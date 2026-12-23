use std::collections::{BTreeMap, BTreeSet};

use chumsky::{error::Rich, extra, input::MapExtra, prelude::*};
use serde::Deserialize;
use serde_json::Value;

use crate::{Diagnostic, SemanticRequest, SourceLocation, schema::ValidatedSchemas};

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicySource {
    pub file: String,
    pub text: String,
}

/// One policy written across several files: the union of their rules.
///
/// The rule language is order-independent (no priorities), so a union needs no
/// merge semantics beyond unique rule names. Each file is parsed and validated
/// on its own, so every diagnostic keeps its own file name and line; the only
/// cross-file check is that no rule name appears in two files.
///
/// On the wire this is either the original single `{file, text}` source or
/// `{sources: [{file, text}, ...]}`.
#[derive(Debug, Clone)]
pub struct PolicySources {
    pub sources: Vec<PolicySource>,
}

impl From<PolicySource> for PolicySources {
    fn from(source: PolicySource) -> Self {
        Self {
            sources: vec![source],
        }
    }
}

impl<'de> Deserialize<'de> for PolicySources {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Wire {
            Many(Many),
            One(PolicySource),
        }
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Many {
            sources: Vec<PolicySource>,
        }
        match Wire::deserialize(deserializer)? {
            Wire::One(source) => Ok(source.into()),
            Wire::Many(Many { sources }) if sources.is_empty() => Err(serde::de::Error::custom(
                "policy `sources` must list at least one file",
            )),
            Wire::Many(Many { sources }) => Ok(Self { sources }),
        }
    }
}

impl PolicySources {
    pub fn parse_and_validate(
        &self,
        schemas: &ValidatedSchemas,
    ) -> Result<ValidatedPolicy, Vec<Diagnostic>> {
        let mut diagnostics = Vec::new();
        let mut validated = Vec::new();
        for source in &self.sources {
            match source.parse_and_validate(schemas) {
                Ok(policy) => validated.push(policy),
                Err(errors) => diagnostics.extend(errors),
            }
        }
        if !diagnostics.is_empty() {
            return Err(diagnostics);
        }

        let mut merged = ValidatedPolicy {
            responds: Vec::new(),
            allows: Vec::new(),
            expected_denials: Vec::new(),
        };
        // Rule name -> where it was first declared. Within one file the
        // per-file check has already reported repeats.
        let mut seen: BTreeMap<String, SourceLocation> = BTreeMap::new();
        for policy in validated {
            let mut this_file: BTreeMap<String, SourceLocation> = BTreeMap::new();
            for declaration in policy
                .responds
                .iter()
                .chain(&policy.allows)
                .chain(&policy.expected_denials)
            {
                if let Some(first) = seen.get(&declaration.id) {
                    diagnostics.push(Diagnostic {
                        code: "policy_id_duplicate".into(),
                        message: format!(
                            "duplicate policy declaration `{}`, already declared at {}:{}:{}",
                            declaration.id, first.file, first.line, first.column
                        ),
                        location: Some(declaration.location.clone()),
                    });
                } else {
                    this_file
                        .entry(declaration.id.clone())
                        .or_insert_with(|| declaration.location.clone());
                }
            }
            seen.extend(this_file);
            merged.responds.extend(policy.responds);
            merged.allows.extend(policy.allows);
            merged.expected_denials.extend(policy.expected_denials);
        }
        if diagnostics.is_empty() {
            Ok(merged)
        } else {
            Err(diagnostics)
        }
    }
}

#[derive(Debug, Clone)]
pub struct ValidatedPolicy {
    /// Evaluated before `allows`, per SPEC "Responding on a service's behalf".
    /// The order is documented rather than emergent, because overlap between a
    /// `respond` and an `allow` is not statically detectable in general.
    pub(crate) responds: Vec<Declaration>,
    pub(crate) allows: Vec<Declaration>,
    pub(crate) expected_denials: Vec<Declaration>,
}

impl ValidatedPolicy {
    /// Every distinct action named by an `allow` or `expect-denial` rule, in the
    /// order rules appear. Used to derive the connect-time host allowlist.
    pub(crate) fn referenced_actions(&self) -> impl Iterator<Item = &str> {
        self.responds
            .iter()
            .chain(&self.allows)
            .chain(&self.expected_denials)
            .map(|declaration| declaration.action.as_str())
    }
}

#[derive(Debug, Clone)]
pub(crate) struct Declaration {
    pub id: String,
    pub action: String,
    pub explanation: Option<String>,
    /// Set only on a `respond` declaration: the reply to send instead of
    /// forwarding.
    pub reply: Option<crate::Reply>,
    pub predicates: Vec<Predicate>,
    pub location: SourceLocation,
}

#[derive(Debug, Clone)]
pub(crate) struct Predicate {
    namespace: Namespace,
    field: String,
    operator: Operator,
    value: Literal,
    location: SourceLocation,
}

/// How a predicate compares a semantic field to its literal.
///
/// `Contains` / `Excludes` test a list-valued field against one string. That is
/// the whole of the list vocabulary on purpose: it lets a policy say "these tools
/// are not enabled" without the language gaining quantifiers, paths, or any other
/// step toward an expression language.
/// Bound on a policy-authored reply body. Generous enough for a JSON error a
/// client can parse, small enough that a policy is not a place to stage payloads.
const MAX_REPLY_BODY_BYTES: usize = 8 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Operator {
    Equals,
    Contains,
    Excludes,
}

#[derive(Debug, Clone, Copy)]
enum Namespace {
    Resource,
    Attributes,
}

#[derive(Debug, Clone)]
enum Literal {
    String(String),
    Boolean(bool),
}

#[derive(Debug)]
struct Spanned<T> {
    value: T,
    start: usize,
}

#[derive(Debug)]
enum ParsedDeclaration {
    Allow {
        id: String,
        action: String,
        predicates: Vec<Spanned<ParsedPredicate>>,
        start: usize,
    },
    Respond {
        id: String,
        action: String,
        explanation: String,
        status: u64,
        content_type: Option<String>,
        body: Option<String>,
        predicates: Vec<Spanned<ParsedPredicate>>,
        start: usize,
    },
    ExpectDenial {
        id: String,
        action: String,
        explanation: String,
        predicates: Vec<Spanned<ParsedPredicate>>,
        start: usize,
    },
}

#[derive(Debug)]
struct ParsedPredicate {
    namespace: Namespace,
    field: String,
    operator: Operator,
    value: Literal,
}

impl PolicySource {
    pub fn parse_and_validate(
        &self,
        schemas: &ValidatedSchemas,
    ) -> Result<ValidatedPolicy, Vec<Diagnostic>> {
        let parsed = match parser().parse(&self.text).into_result() {
            Ok(parsed) => parsed,
            Err(errors) => {
                return Err(errors
                    .into_iter()
                    .map(|error| Diagnostic {
                        code: "policy_parse_error".into(),
                        message: error.to_string(),
                        location: Some(crate::schema::location(
                            &self.file,
                            &self.text,
                            error.span().start,
                        )),
                    })
                    .collect());
            }
        };

        validate_declarations(&self.file, &self.text, parsed, schemas)
    }
}

fn parser<'src>()
-> impl Parser<'src, &'src str, Vec<ParsedDeclaration>, extra::Err<Rich<'src, char>>> {
    let padding = choice((
        one_of(" \t\r\n").repeated().at_least(1).ignored(),
        just("//")
            .then(any().and_is(just('\n').not()).repeated())
            .ignored(),
    ))
    .repeated();

    let token = |word: &'static str| just(word).padded_by(padding);
    let identifier = text::ascii::ident()
        .separated_by(just('-'))
        .at_least(1)
        .collect::<Vec<_>>()
        .map(|parts| parts.join("-"))
        .padded_by(padding);
    let action = identifier
        .separated_by(just('.'))
        .at_least(2)
        .collect::<Vec<_>>()
        .map(|parts| parts.join("."))
        .padded_by(padding);
    // Three escapes, no more. A `respond` body is frequently JSON, which cannot be
    // written at all without `\"`; the rest of the language needs none of this, and
    // a larger escape vocabulary would be surface with no demand behind it.
    let escape = just('\\').ignore_then(choice((
        just('"').to('"'),
        just('\\').to('\\'),
        just('n').to('\n'),
    )));
    let string = just('"')
        .ignore_then(
            choice((escape, none_of("\"\n\r\\")))
                .repeated()
                .collect::<String>(),
        )
        .then_ignore(just('"'))
        .padded_by(padding);
    let literal = choice((
        token("true").to(Literal::Boolean(true)),
        token("false").to(Literal::Boolean(false)),
        string.map(Literal::String),
    ));
    let namespace = choice((
        token("resource").to(Namespace::Resource),
        token("attributes").to(Namespace::Attributes),
        token("arguments").to(Namespace::Attributes),
    ));
    let operator = choice((
        token("==").to(Operator::Equals),
        token("contains").to(Operator::Contains),
        token("excludes").to(Operator::Excludes),
    ));
    let predicate = namespace
        .then_ignore(token("."))
        .then(identifier)
        .then(operator)
        .then(literal)
        .map_with(
            |(((namespace, field), operator), value),
             extra: &mut MapExtra<'src, '_, &'src str, extra::Err<Rich<'src, char>>>| {
                Spanned {
                    value: ParsedPredicate {
                        namespace,
                        field,
                        operator,
                        value,
                    },
                    start: extra.span().start,
                }
            },
        );
    let predicates = predicate
        .separated_by(token("and").or(token(";")))
        .allow_trailing()
        .at_least(1)
        .collect::<Vec<_>>()
        .delimited_by(token("{"), token("}"));

    // An `allow` rule has exactly one body: a semantic `action … where { … }`
    // over a mapped operation. There is deliberately no authority-scoped form —
    // a grant that forwards a whole host unexamined cannot express the
    // operation-level constraints this policy language exists to enforce.
    let allow = token("allow")
        .ignore_then(identifier)
        .then_ignore(token("{"))
        .then_ignore(token("action"))
        .then(action)
        .then_ignore(token("where"))
        .then(predicates.clone())
        .then_ignore(token("}"))
        .map_with(
            |((id, action), predicates), extra| ParsedDeclaration::Allow {
                id,
                action,
                predicates,
                start: extra.span().start,
            },
        );
    let expect_denial = token("expect-denial")
        .ignore_then(identifier)
        .then_ignore(token("{"))
        .then_ignore(token("action"))
        .then(action)
        .then_ignore(token("explanation"))
        .then(string)
        .then_ignore(token("where"))
        .then(predicates.clone())
        .then_ignore(token("}"))
        .map_with(|(((id, action), explanation), predicates), extra| {
            ParsedDeclaration::ExpectDenial {
                id,
                action,
                explanation,
                predicates,
                start: extra.span().start,
            }
        });

    // `respond` answers a request locally. It carries an explanation like an
    // expect-denial (it is a decision an operator has to justify), plus the reply
    // itself: a status, and optionally a content type and body.
    let number = text::int(10)
        .to_slice()
        .map(|digits: &str| digits.parse::<u64>().unwrap_or(u64::MAX))
        .padded_by(padding);
    let respond = token("respond")
        .ignore_then(identifier)
        .then_ignore(token("{"))
        .then_ignore(token("action"))
        .then(action)
        .then_ignore(token("explanation"))
        .then(string)
        .then_ignore(token("status"))
        .then(number)
        .then(token("content-type").ignore_then(string).or_not())
        .then(token("body").ignore_then(string).or_not())
        .then_ignore(token("where"))
        .then(predicates)
        .then_ignore(token("}"))
        .map_with(
            |((((((id, action), explanation), status), content_type), body), predicates), extra| {
                ParsedDeclaration::Respond {
                    id,
                    action,
                    explanation,
                    status,
                    content_type,
                    body,
                    predicates,
                    start: extra.span().start,
                }
            },
        );

    padding
        .ignore_then(choice((allow, respond, expect_denial)).repeated().collect())
        .then_ignore(end())
}

fn validate_declarations(
    file: &str,
    source: &str,
    parsed: Vec<ParsedDeclaration>,
    schemas: &ValidatedSchemas,
) -> Result<ValidatedPolicy, Vec<Diagnostic>> {
    let mut ids = BTreeSet::new();
    let mut diagnostics = Vec::new();
    let mut allows = Vec::new();
    let mut responds = Vec::new();
    let mut expected_denials = Vec::new();

    for declaration in parsed {
        let mut reply = None;
        let (id, action, explanation, predicates, start, destination) = match declaration {
            ParsedDeclaration::Allow {
                id,
                action,
                predicates,
                start,
            } => (id, action, None, predicates, start, &mut allows),
            ParsedDeclaration::Respond {
                id,
                action,
                explanation,
                status,
                content_type,
                body,
                predicates,
                start,
            } => {
                let location = crate::schema::location(file, source, start);
                // A status outside the HTTP range would be unrepresentable on the
                // wire; `1xx` is not a reply a client can act on. Everything else,
                // including `2xx`, is deliberately permitted — synthesizing a
                // success is a declared purpose of this rule form, not something to
                // be smuggled past a restriction.
                if !(200..=599).contains(&status) {
                    diagnostics.push(Diagnostic {
                        code: "policy_reply_status_invalid".into(),
                        message: format!(
                            "respond declaration `{id}` uses status {status}; must be 200-599"
                        ),
                        location: Some(location.clone()),
                    });
                }
                let body = body.unwrap_or_default();
                if body.len() > MAX_REPLY_BODY_BYTES {
                    diagnostics.push(Diagnostic {
                        code: "policy_reply_body_too_large".into(),
                        message: format!(
                            "respond declaration `{id}` body exceeds {MAX_REPLY_BODY_BYTES} bytes"
                        ),
                        location: Some(location.clone()),
                    });
                }
                reply = Some(crate::Reply {
                    status: status.clamp(200, 599) as u16,
                    content_type: content_type.unwrap_or_else(|| "text/plain".into()),
                    body,
                });
                (
                    id,
                    action,
                    Some(explanation),
                    predicates,
                    start,
                    &mut responds,
                )
            }
            ParsedDeclaration::ExpectDenial {
                id,
                action,
                explanation,
                predicates,
                start,
            } => (
                id,
                action,
                Some(explanation),
                predicates,
                start,
                &mut expected_denials,
            ),
        };
        let declaration_location = crate::schema::location(file, source, start);
        if !ids.insert(id.clone()) {
            diagnostics.push(Diagnostic {
                code: "policy_id_duplicate".into(),
                message: format!("duplicate policy declaration `{id}`"),
                location: Some(declaration_location.clone()),
            });
        }
        let Some(action_schema) = schemas.action(&action) else {
            diagnostics.push(Diagnostic {
                code: "policy_action_unknown".into(),
                message: format!("policy declaration `{id}` references unknown action `{action}`"),
                location: Some(declaration_location),
            });
            continue;
        };

        let mut validated_predicates = Vec::new();
        let mut seen_fields = BTreeSet::new();
        for predicate in predicates {
            let location = crate::schema::location(file, source, predicate.start);
            let namespace_name = match predicate.value.namespace {
                Namespace::Resource => "resource",
                Namespace::Attributes => "attributes",
            };
            // One field, one equality constraint: `owner == "A" and owner == "B"`
            // can never match, so it is a mistake worth reporting rather than a
            // rule that silently never fires.
            //
            // List predicates are different in kind and compose: `excludes "a" and
            // excludes "b"` means both are absent, which is the normal way to
            // refuse a set of tools. Treating those as duplicates would cap a rule
            // at one forbidden value, and the alternative — one `allow` per value —
            // is wrong, since multiple allow rules are alternatives and would
            // *weaken* the constraint.
            let composes = matches!(
                predicate.value.operator,
                Operator::Contains | Operator::Excludes
            );
            if !composes && !seen_fields.insert((namespace_name, predicate.value.field.clone())) {
                diagnostics.push(Diagnostic {
                    code: "policy_field_duplicate".into(),
                    message: format!(
                        "declaration `{id}` constrains `{namespace_name}.{}` more than once",
                        predicate.value.field
                    ),
                    location: Some(location),
                });
                continue;
            }
            let fields = match predicate.value.namespace {
                Namespace::Resource => &action_schema.resource,
                Namespace::Attributes => &action_schema.attributes,
            };
            let Some(field) = fields.get(&predicate.value.field) else {
                diagnostics.push(Diagnostic {
                    code: "policy_field_unknown".into(),
                    message: format!(
                        "declaration `{id}` references unknown field `{namespace_name}.{}`",
                        predicate.value.field
                    ),
                    location: Some(location),
                });
                continue;
            };
            // `==` compares like with like; `contains`/`excludes` test one string
            // against a list field. Checked here so a predicate that could never
            // match — the usual cause being the wrong field — is a configuration
            // error with a source location, not a silent always-false rule.
            let type_error = match predicate.value.operator {
                Operator::Equals => {
                    let value = match &predicate.value.value {
                        Literal::String(value) => Value::String(value.clone()),
                        Literal::Boolean(value) => Value::Bool(*value),
                    };
                    (!field.field_type.accepts(&value)).then(|| {
                        format!(
                            "declaration `{id}` uses the wrong literal type for `{namespace_name}.{}`",
                            predicate.value.field
                        )
                    })
                }
                Operator::Contains | Operator::Excludes => {
                    if field.field_type != crate::FieldType::StringList {
                        Some(format!(
                            "declaration `{id}` uses a list operator on `{namespace_name}.{}`, which is not a `string list`",
                            predicate.value.field
                        ))
                    } else if !matches!(predicate.value.value, Literal::String(_)) {
                        Some(format!(
                            "declaration `{id}` compares `{namespace_name}.{}` against a non-string literal",
                            predicate.value.field
                        ))
                    } else {
                        None
                    }
                }
            };
            if let Some(message) = type_error {
                diagnostics.push(Diagnostic {
                    code: "policy_type_mismatch".into(),
                    message,
                    location: Some(location),
                });
                continue;
            }
            validated_predicates.push(Predicate {
                namespace: predicate.value.namespace,
                field: predicate.value.field,
                operator: predicate.value.operator,
                value: predicate.value.value,
                location,
            });
        }
        destination.push(Declaration {
            id,
            action,
            explanation,
            reply,
            predicates: validated_predicates,
            location: declaration_location,
        });
    }

    if diagnostics.is_empty() {
        Ok(ValidatedPolicy {
            responds,
            allows,
            expected_denials,
        })
    } else {
        Err(diagnostics)
    }
}

impl Declaration {
    pub(crate) fn matches(&self, request: &SemanticRequest) -> bool {
        self.action == request.action
            && self
                .predicates
                .iter()
                .all(|predicate| predicate.matches(request))
    }

    pub(crate) fn mismatch_diagnostics(&self, request: &SemanticRequest) -> Vec<Diagnostic> {
        if self.action != request.action {
            return vec![Diagnostic {
                code: "action_mismatch".into(),
                message: format!("declaration `{}` applies to `{}`", self.id, self.action),
                location: Some(self.location.clone()),
            }];
        }
        self.predicates
            .iter()
            .filter(|predicate| !predicate.matches(request))
            .map(|predicate| Diagnostic {
                code: "predicate_mismatch".into(),
                message: format!(
                    "declaration `{}` did not match `{}.{}`",
                    self.id,
                    predicate.namespace.as_str(),
                    predicate.field
                ),
                location: Some(predicate.location.clone()),
            })
            .collect()
    }

    pub(crate) fn expectation_diagnostic(&self) -> Option<Diagnostic> {
        self.explanation.as_ref().map(|explanation| Diagnostic {
            code: "expected_denial_explanation".into(),
            message: explanation.clone(),
            location: Some(self.location.clone()),
        })
    }
}

impl Namespace {
    fn as_str(self) -> &'static str {
        match self {
            Self::Resource => "resource",
            Self::Attributes => "attributes",
        }
    }
}

impl Predicate {
    fn matches(&self, request: &SemanticRequest) -> bool {
        let values: &BTreeMap<String, Value> = match self.namespace {
            Namespace::Resource => &request.resource,
            Namespace::Attributes => &request.attributes,
        };
        let Some(actual) = values.get(&self.field) else {
            return false;
        };
        match (self.operator, &self.value) {
            (Operator::Equals, Literal::String(expected)) => actual.as_str() == Some(expected),
            (Operator::Equals, Literal::Boolean(expected)) => actual.as_bool() == Some(*expected),
            // A non-list value never satisfies a list predicate: a type error must
            // not authorize, and `excludes` in particular would otherwise pass
            // vacuously on a field that is not the list the author thought it was.
            (Operator::Contains | Operator::Excludes, Literal::String(expected)) => {
                let Some(elements) = actual.as_array() else {
                    return false;
                };
                let present = elements
                    .iter()
                    .any(|element| element.as_str() == Some(expected));
                (self.operator == Operator::Contains) == present
            }
            (Operator::Contains | Operator::Excludes, Literal::Boolean(_)) => false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::{ProptestConfig, prop_assert_eq, prop_oneof, proptest};
    use proptest::{prelude::Just, prelude::any};

    fn schemas() -> ValidatedSchemas {
        crate::ActionSchemaSource {
            file: "catalog/github/pull-requests.actions.json".into(),
            text: include_str!("../../../catalog/github/pull-requests.actions.json").into(),
        }
        .parse_and_validate()
        .unwrap()
    }

    fn parse(text: &str) -> Result<Vec<ParsedDeclaration>, String> {
        parser()
            .parse(text)
            .into_result()
            .map_err(|errors| format!("{errors:?}"))
    }

    fn validate(text: &str) -> Result<ValidatedPolicy, Vec<Diagnostic>> {
        PolicySource {
            file: "policy.egress.bg".into(),
            text: text.into(),
        }
        .parse_and_validate(&schemas())
    }

    const RULE_A: &str = "allow rule-a {\n  action github.pull_request.create\n  where { resource.owner == \"A\" }\n}\n";
    const RULE_B: &str = "expect-denial rule-b {\n  action github.pull_request.create\n  explanation \"no\"\n  where { resource.owner == \"B\" }\n}\n";

    fn many(files: &[(&str, &str)]) -> PolicySources {
        PolicySources {
            sources: files
                .iter()
                .map(|(file, text)| PolicySource {
                    file: (*file).into(),
                    text: (*text).into(),
                })
                .collect(),
        }
    }

    #[test]
    fn several_policy_files_are_the_union_of_their_rules() {
        let policy = many(&[("one.bg", RULE_A), ("two.bg", RULE_B)])
            .parse_and_validate(&schemas())
            .unwrap();
        assert_eq!(policy.allows.len(), 1);
        assert_eq!(policy.expected_denials.len(), 1);
        assert_eq!(policy.allows[0].location.file, "one.bg");
        assert_eq!(policy.expected_denials[0].location.file, "two.bg");
    }

    #[test]
    fn a_rule_name_in_two_files_names_both_files() {
        let diagnostics = many(&[("one.bg", RULE_A), ("two.bg", RULE_A)])
            .parse_and_validate(&schemas())
            .unwrap_err();
        assert_eq!(diagnostics.len(), 1);
        assert_eq!(diagnostics[0].code, "policy_id_duplicate");
        assert_eq!(diagnostics[0].location.as_ref().unwrap().file, "two.bg");
        assert!(diagnostics[0].message.contains("one.bg:1:1"));
    }

    #[test]
    fn errors_in_a_later_file_keep_that_files_name_and_line() {
        let diagnostics = many(&[("one.bg", RULE_A), ("two.bg", "\n\nbogus\n")])
            .parse_and_validate(&schemas())
            .unwrap_err();
        let location = diagnostics[0].location.as_ref().unwrap();
        assert_eq!(location.file, "two.bg");
        assert_eq!(location.line, 3);
    }

    #[test]
    fn policy_wire_shape_accepts_one_source_or_a_list() {
        let one: PolicySources = serde_json::from_str(r#"{"file":"a.bg","text":""}"#).unwrap();
        assert_eq!(one.sources.len(), 1);
        let list: PolicySources = serde_json::from_str(
            r#"{"sources":[{"file":"a.bg","text":""},{"file":"b.bg","text":""}]}"#,
        )
        .unwrap();
        assert_eq!(list.sources.len(), 2);
        assert!(serde_json::from_str::<PolicySources>(r#"{"sources":[]}"#).is_err());
    }

    #[test]
    fn parses_the_checked_in_example() {
        let parsed = parse(include_str!("../../../examples/github-draft-pr.egress.bg")).unwrap();
        assert_eq!(parsed.len(), 2);
        assert!(matches!(parsed[0], ParsedDeclaration::Allow { .. }));
        assert!(matches!(parsed[1], ParsedDeclaration::ExpectDenial { .. }));
    }

    /// The policy language has no authority-scoped grant, by design: a rule that
    /// forwards a whole host unexamined cannot express operation-level
    /// constraints, so it is not expressible at all rather than discouraged.
    /// Every `allow` must name an action, which means every reachable host
    /// traces back to a mapping.
    #[test]
    fn a_host_scoped_allow_rule_is_not_valid_syntax() {
        for text in [
            "allow anthropic-api { host \"api.anthropic.com\" }\n",
            "allow x { host \"chatgpt.com\" }\n",
            concat!(
                "allow draft-pr {\n",
                "  action github.pull_request.create\n",
                "  where { resource.owner == \"A\" }\n",
                "}\n",
                "allow anthropic-api { host \"api.anthropic.com\" }\n",
            ),
        ] {
            parse(text).expect_err("host grants must not parse");
            let diagnostics = validate(text).expect_err("host grants must not validate");
            assert_eq!(diagnostics[0].code, "policy_parse_error", "for {text:?}");
            assert!(diagnostics[0].location.is_some(), "for {text:?}");
        }
    }

    #[test]
    fn accepts_comments_trailing_separators_and_semicolons() {
        let text = concat!(
            "// leading comment\n",
            "allow a-b {\n",
            "  action x.y // inline\n",
            "  where { resource.owner == \"A\"; attributes.draft == true; }\n",
            "}\n",
            "// trailing comment without newline"
        );
        let parsed = parse(text).unwrap();
        let ParsedDeclaration::Allow { id, predicates, .. } = &parsed[0] else {
            panic!("expected an allow rule");
        };
        assert_eq!(id, "a-b");
        assert_eq!(predicates.len(), 2);
    }

    #[test]
    fn preserves_multi_hyphen_identifiers_and_dotted_actions() {
        let parsed = parse(concat!(
            "allow one-two-three {\n",
            "  action a.b.c.d\n",
            "  where { resource.owner == \"A\" }\n",
            "}\n"
        ))
        .unwrap();
        let ParsedDeclaration::Allow { id, action, .. } = &parsed[0] else {
            panic!("expected an allow rule");
        };
        assert_eq!(id, "one-two-three");
        assert_eq!(action, "a.b.c.d");
    }

    #[test]
    fn rejects_single_segment_actions_and_empty_predicate_blocks() {
        assert!(
            parse("allow x {\n  action notdotted\n  where { resource.owner == \"A\" }\n}\n")
                .is_err()
        );
        assert!(parse("allow x {\n  action a.b\n  where { }\n}\n").is_err());
    }

    #[test]
    fn parse_errors_carry_the_offending_line() {
        let diagnostics = validate(concat!(
            "allow good {\n",
            "  action a.b\n",
            "  where { resource.owner == \"A\" }\n",
            "}\n",
            "allow bad {\n",
            "  action a.b\n",
            "  where { resource.owner == }\n",
            "}\n"
        ))
        .unwrap_err();
        assert_eq!(diagnostics[0].code, "policy_parse_error");
        assert_eq!(diagnostics[0].location.as_ref().unwrap().line, 7);
    }

    /// List predicates on one field compose; equality predicates do not.
    ///
    /// Refusing a set of tools needs several `excludes` on the same field. The
    /// obvious alternative — one `allow` per forbidden value — is wrong, because
    /// multiple allow rules are alternatives, so it would weaken the rule into
    /// "excludes A *or* excludes B".
    #[test]
    fn list_predicates_on_one_field_compose_but_equalities_do_not() {
        const ACTIONS: &str = r#"{
          "schema_version": 1,
          "actions": [
            {
              "name": "llm.turn.create",
              "resource": [{"name": "service", "type": "string", "required": true}],
              "attributes": [{"name": "tool_names", "type": "string list", "required": true}]
            }
          ]
        }"#;
        let schemas = crate::ActionSchemaSource {
            file: "llm.actions.json".into(),
            text: ACTIONS.into(),
        }
        .parse_and_validate()
        .unwrap();

        PolicySource {
            file: "policy.egress.bg".into(),
            text: concat!(
                "allow no-web {\n",
                "  action llm.turn.create\n",
                "  where {\n",
                "    resource.service == \"claude\" and\n",
                "    attributes.tool_names excludes \"WebSearch\" and\n",
                "    attributes.tool_names excludes \"WebFetch\"\n",
                "  }\n",
                "}\n",
            )
            .into(),
        }
        .parse_and_validate(&schemas)
        .expect("several list predicates on one field must be allowed");

        // Two equalities on one field can never both hold, so that stays an error.
        let diagnostics = validate(concat!(
            "allow contradiction {\n",
            "  action github.pull_request.create\n",
            "  where { resource.owner == \"A\" and resource.owner == \"B\" }\n",
            "}\n",
        ))
        .unwrap_err();
        assert_eq!(diagnostics[0].code, "policy_field_duplicate");
    }

    #[test]
    fn duplicate_predicate_fields_are_reported_with_a_location() {
        let diagnostics = validate(concat!(
            "allow dup {\n",
            "  action github.pull_request.create\n",
            "  where { resource.owner == \"A\" and resource.owner == \"B\" }\n",
            "}\n"
        ))
        .unwrap_err();
        assert_eq!(diagnostics[0].code, "policy_field_duplicate");
        assert_eq!(diagnostics[0].location.as_ref().unwrap().line, 3);
    }

    #[test]
    fn validation_is_deterministic() {
        let text = "allow x {\n  action a.b\n  where { resource.owner == }\n}\n";
        let first = format!("{:?}", validate(text).unwrap_err());
        let second = format!("{:?}", validate(text).unwrap_err());
        assert_eq!(first, second);
    }

    fn request(owner: &str, repo: &str, draft: bool) -> SemanticRequest {
        SemanticRequest {
            action: "github.pull_request.create".into(),
            resource: BTreeMap::from([
                ("owner".into(), Value::String(owner.into())),
                ("repo".into(), Value::String(repo.into())),
            ]),
            attributes: BTreeMap::from([
                ("title".into(), Value::String("t".into())),
                ("base".into(), Value::String("main".into())),
                ("head".into(), Value::String("feature".into())),
                ("draft".into(), Value::Bool(draft)),
            ]),
            principal: None,
            provenance: crate::Provenance {
                mapping_id: "m".into(),
            },
        }
    }

    proptest! {
        #![proptest_config(ProptestConfig { failure_persistence: None, cases: 400, ..ProptestConfig::default() })]

        #[test]
        fn arbitrary_bounded_input_never_panics(text in "\\PC{0,600}") {
            let _ = parser().parse(text.as_str()).into_result();
            let _ = validate(&text);
        }

        #[test]
        fn keyword_soup_never_panics(
            tokens in proptest::collection::vec(
                prop_oneof![
                    Just("allow"), Just("expect-denial"), Just("action"), Just("host"),
                    Just("where"), Just("explanation"), Just("resource"), Just("attributes"),
                    Just("=="), Just("and"), Just("{"), Just("}"), Just("."), Just(";"),
                    Just("true"), Just("false"), Just("\"x\""), Just("a.b"), Just("id"), Just(" "),
                ],
                0..60,
            ),
        ) {
            let text = tokens.join(" ");
            let _ = parser().parse(text.as_str()).into_result();
            let _ = validate(&text);
        }

        #[test]
        fn generated_orders_validate_and_authorize_their_own_request(
            owner in "[A-Za-z]{1,8}",
            repo in "[A-Za-z]{1,8}",
            draft in any::<bool>(),
        ) {
            let text = format!(
                "allow gen {{\n  action github.pull_request.create\n  where {{ resource.owner == {owner:?} and resource.repo == {repo:?} and attributes.draft == {draft} }}\n}}\n"
            );
            let policy = validate(&text).expect("generated policy is valid");
            let output = crate::evaluate_validated(&request(&owner, &repo, draft), &policy);
            prop_assert_eq!(output.outcome, crate::Outcome::Allowed);
            let flipped = crate::evaluate_validated(&request(&owner, &repo, !draft), &policy);
            prop_assert_eq!(flipped.outcome, crate::Outcome::DeniedUnexpected);
        }

        #[test]
        fn reformatting_with_comments_and_whitespace_preserves_semantics(
            owner in "[A-Za-z]{1,6}",
            draft in any::<bool>(),
        ) {
            let compact = format!(
                "allow g {{ action github.pull_request.create where {{ resource.owner == {owner:?} and attributes.draft == {draft} }} }}"
            );
            let spaced = format!(
                "// header\nallow   g {{\n\n  action   github.pull_request.create\n  // note\n  where {{\n    resource.owner == {owner:?} and\n    attributes.draft == {draft}\n  }}\n}}\n"
            );
            let a = validate(&compact).expect("compact valid");
            let b = validate(&spaced).expect("spaced valid");
            let req = request(&owner, "B", draft);
            prop_assert_eq!(
                crate::evaluate_validated(&req, &a).outcome,
                crate::evaluate_validated(&req, &b).outcome,
            );
        }
    }
}
