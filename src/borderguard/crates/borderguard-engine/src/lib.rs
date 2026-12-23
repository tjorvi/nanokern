pub mod mcp;
mod mapping;
mod policy;
mod schema;

use std::collections::BTreeMap;

pub use mapping::{
    Configuration, Header, MAX_BODY_BYTES, MappingSource, MappingSources, TransportRequest,
    ValidatedConfiguration,
};
pub use policy::{PolicySource, PolicySources, ValidatedPolicy};
pub use schema::{
    ActionSchemaSource, ActionSchemaSources, FieldSchema, FieldType, ValidatedSchemas,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;

pub const SCHEMA_VERSION: u32 = 1;

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConfigurationInput {
    pub schema_version: u32,
    pub configuration: Configuration,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RequestInput {
    pub schema_version: u32,
    pub request: TransportRequest,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvaluationInput {
    pub schema_version: u32,
    pub action_schemas: ActionSchemaSources,
    pub policy: PolicySource,
    pub request: SemanticRequest,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SemanticRequest {
    pub action: String,
    pub resource: BTreeMap<String, Value>,
    pub attributes: BTreeMap<String, Value>,
    #[serde(default)]
    pub principal: Option<String>,
    pub provenance: Provenance,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Provenance {
    pub mapping_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    Allowed,
    /// Border Guard answered the request itself; nothing was forwarded.
    ///
    /// Distinct from a denial because the guest's *belief* differs: a refused
    /// client knows it was refused, while one handed a synthesized success
    /// proceeds as though the operation happened.
    Responded,
    DeniedExpected,
    DeniedUnexpected,
}

/// The reply a `respond` rule authored.
///
/// Carried on the decision so the integration can send it and the journal can
/// record what the guest actually received — a reply the guest acted on has to be
/// reconstructable from the log.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Reply {
    pub status: u16,
    pub content_type: String,
    pub body: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SourceLocation {
    pub file: String,
    pub line: u32,
    pub column: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Diagnostic {
    pub code: String,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub location: Option<SourceLocation>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ConfigurationOutput {
    pub schema_version: u32,
    pub configured: bool,
    pub reason_code: String,
    /// Authorities a request may be forwarded to under this configuration,
    /// derived from the configured rules. Empty unless `configured` is true.
    /// A second barrier behind the gate — it bounds what can leave, not what the
    /// gate sees or records.
    pub authorities: Vec<String>,
    pub diagnostics: Vec<Diagnostic>,
}

impl ConfigurationOutput {
    pub fn success(authorities: Vec<String>) -> Self {
        Self {
            schema_version: SCHEMA_VERSION,
            configured: true,
            reason_code: "configuration_valid".into(),
            authorities,
            diagnostics: Vec::new(),
        }
    }

    pub fn invalid(reason_code: impl Into<String>, diagnostics: Vec<Diagnostic>) -> Self {
        Self {
            schema_version: SCHEMA_VERSION,
            configured: false,
            reason_code: reason_code.into(),
            authorities: Vec::new(),
            diagnostics,
        }
    }
}

impl Diagnostic {
    pub(crate) fn config(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            code: code.into(),
            message: message.into(),
            location: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct EvaluationOutput {
    pub schema_version: u32,
    pub outcome: Outcome,
    pub reason_code: String,
    pub matching_allow_ids: Vec<String>,
    pub matching_expected_denial_ids: Vec<String>,
    /// Empty for every outcome but `responded`, and omitted when empty so a
    /// decision that predates this field serialises to the same bytes.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub matching_respond_ids: Vec<String>,
    /// Present only on `responded`, for the same reason. Boxed to keep
    /// `EvaluationOutput` small: it is the `Err` variant of classification, on the
    /// path every request takes.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reply: Option<Box<Reply>>,
    /// What the request was understood to be — the action a mapping emitted and
    /// the fields it projected.
    ///
    /// A decision is only legible next to the operation it decided. Without this
    /// the journal records that `POST /backend-api/ps/mcp` was denied, when the
    /// useful fact is that the guest tried to call `sites.get_environment_variables`:
    /// one endpoint can carry a whole tool surface, and the transport line cannot
    /// tell them apart.
    ///
    /// Absent when classification never happened — an unmapped route, a body too
    /// large, a request that failed to decode — which is itself the signal that
    /// nothing here was understood.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub operation: Option<Box<Operation>>,
    /// Names of policies that denied this request when multiple named policies
    /// are configured. Omitted for single-policy configurations or allows.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub denied_by: Vec<String>,
    /// Per-policy verdicts when multiple named policies are configured.
    /// Omitted for single-policy configurations.
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub policy_decisions: BTreeMap<String, PolicyDecision>,
    pub diagnostics: Vec<Diagnostic>,
}

/// One named policy's individual verdict when multiple named policies are active.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PolicyDecision {
    pub outcome: Outcome,
    pub reason_code: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub matching_allow_ids: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub matching_expected_denial_ids: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub matching_respond_ids: Vec<String>,
}

/// The classified operation carried on a decision, for the audit to record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Operation {
    pub action: String,
    pub resource: BTreeMap<String, Value>,
    pub attributes: BTreeMap<String, Value>,
}

impl From<&SemanticRequest> for Operation {
    fn from(semantic: &SemanticRequest) -> Self {
        Self {
            action: semantic.action.clone(),
            resource: semantic.resource.clone(),
            attributes: semantic.attributes.clone(),
        }
    }
}

impl EvaluationOutput {
    pub fn invalid(reason_code: impl Into<String>) -> Self {
        Self::invalid_with_diagnostics(reason_code, Vec::new())
    }

    pub fn invalid_with_diagnostics(
        reason_code: impl Into<String>,
        diagnostics: Vec<Diagnostic>,
    ) -> Self {
        Self {
            schema_version: SCHEMA_VERSION,
            outcome: Outcome::DeniedUnexpected,
            reason_code: reason_code.into(),
            matching_allow_ids: Vec::new(),
            matching_expected_denial_ids: Vec::new(),
            matching_respond_ids: Vec::new(),
            reply: None,
            // Nothing was classified, which is the point: an unmapped or
            // undecodable request has no operation to name.
            operation: None,
            denied_by: Vec::new(),
            policy_decisions: BTreeMap::new(),
            diagnostics,
        }
    }
}

pub fn evaluate(input: &EvaluationInput) -> EvaluationOutput {
    if input.schema_version != SCHEMA_VERSION {
        return EvaluationOutput::invalid("schema_version_unsupported");
    }
    let schemas = match input.action_schemas.parse_and_validate() {
        Ok(schemas) => schemas,
        Err(diagnostics) => {
            return EvaluationOutput::invalid_with_diagnostics(
                "action_schema_invalid",
                diagnostics,
            );
        }
    };
    let policy = match input.policy.parse_and_validate(&schemas) {
        Ok(policy) => policy,
        Err(diagnostics) => {
            return EvaluationOutput::invalid_with_diagnostics("policy_invalid", diagnostics);
        }
    };
    if let Err(diagnostics) = schemas.validate_request(&input.request) {
        let reason = diagnostics
            .first()
            .map_or("semantic_request_invalid", |diagnostic| {
                diagnostic.code.as_str()
            })
            .to_owned();
        return EvaluationOutput::invalid_with_diagnostics(reason, diagnostics);
    }
    evaluate_validated(&input.request, &policy)
}

/// Match a `respond` rule, if any, and build the local answer.
///
/// Exposed separately so a request path that must never forward — a protocol
/// upgrade — can ask for a policy-authored reply without `allow` results ever
/// being computed. That keeps "no policy can authorize a tunnel" structural
/// rather than a filter over results that were computed anyway.
pub fn evaluate_respond(
    request: &SemanticRequest,
    policy: &ValidatedPolicy,
) -> Option<EvaluationOutput> {
    let mut matching: Vec<_> = policy
        .responds
        .iter()
        .filter(|rule| rule.matches(request))
        .collect();
    if matching.is_empty() {
        return None;
    }
    matching.sort_by(|a, b| a.id.cmp(&b.id));

    // Every match is recorded, but the reply of the first by identifier is the one
    // sent — deterministic rather than dependent on declaration order.
    let reply = matching
        .iter()
        .find_map(|rule| rule.reply.clone())
        .expect("a validated respond declaration always carries a reply");
    Some(EvaluationOutput {
        schema_version: SCHEMA_VERSION,
        outcome: Outcome::Responded,
        reason_code: "respond_matched".into(),
        matching_allow_ids: Vec::new(),
        matching_expected_denial_ids: Vec::new(),
        matching_respond_ids: matching.iter().map(|rule| rule.id.clone()).collect(),
        operation: Some(Box::new(request.into())),
        reply: Some(Box::new(reply)),
        denied_by: Vec::new(),
        policy_decisions: BTreeMap::new(),
        diagnostics: matching
            .iter()
            .filter_map(|rule| rule.expectation_diagnostic())
            .collect(),
    })
}

pub fn evaluate_validated(request: &SemanticRequest, policy: &ValidatedPolicy) -> EvaluationOutput {
    // `respond` is evaluated first. The precedence is documented rather than
    // emergent (SPEC "Responding on a service's behalf") because overlap between a
    // `respond` and an `allow` is not statically detectable in general, so the
    // order is what carries the guarantee. Answering locally never forwards, so
    // preferring it cannot widen access.
    if let Some(rule) = evaluate_respond(request, policy) {
        return rule;
    }

    let mut matching_allow_ids: Vec<_> = policy
        .allows
        .iter()
        .filter(|rule| rule.matches(request))
        .map(|rule| rule.id.clone())
        .collect();
    matching_allow_ids.sort();

    if !matching_allow_ids.is_empty() {
        return EvaluationOutput {
            schema_version: SCHEMA_VERSION,
            outcome: Outcome::Allowed,
            reason_code: "allow_matched".into(),
            matching_allow_ids,
            matching_expected_denial_ids: Vec::new(),
            matching_respond_ids: Vec::new(),
            reply: None,
            operation: Some(Box::new(request.into())),
            denied_by: Vec::new(),
            policy_decisions: BTreeMap::new(),
            diagnostics: Vec::new(),
        };
    }

    let matching_expectations: Vec<_> = policy
        .expected_denials
        .iter()
        .filter(|expectation| expectation.matches(request))
        .collect();
    let mut matching_expected_denial_ids: Vec<_> = matching_expectations
        .iter()
        .map(|expectation| expectation.id.clone())
        .collect();
    matching_expected_denial_ids.sort();
    let expected = !matching_expected_denial_ids.is_empty();
    let diagnostics = if expected {
        matching_expectations
            .iter()
            .filter_map(|expectation| expectation.expectation_diagnostic())
            .collect()
    } else {
        policy
            .allows
            .iter()
            .flat_map(|rule| rule.mismatch_diagnostics(request))
            .collect()
    };
    EvaluationOutput {
        schema_version: SCHEMA_VERSION,
        outcome: if expected {
            Outcome::DeniedExpected
        } else {
            Outcome::DeniedUnexpected
        },
        reason_code: if expected {
            "expected_denial_matched"
        } else {
            "no_allow_rule_matched"
        }
        .into(),
        matching_allow_ids: Vec::new(),
        matching_expected_denial_ids,
        matching_respond_ids: Vec::new(),
        reply: None,
        operation: Some(Box::new(request.into())),
        denied_by: Vec::new(),
        policy_decisions: BTreeMap::new(),
        diagnostics,
    }
}

/// Evaluates a request against multiple named policies (intersection semantics:
/// every named policy must allow the request for it to be forwarded).
pub fn evaluate_validated_named(
    request: &SemanticRequest,
    policies: &BTreeMap<String, ValidatedPolicy>,
) -> EvaluationOutput {
    let mut policy_decisions = BTreeMap::new();
    let mut denied_by = Vec::new();
    let mut any_unexpected = false;
    let mut matching_allow_ids = Vec::new();
    let mut matching_expected_denial_ids = Vec::new();
    let mut matching_respond_ids = Vec::new();
    let mut first_reply: Option<Box<Reply>> = None;
    let mut deny_diagnostics = Vec::new();
    let mut respond_diagnostics = Vec::new();
    let mut single_deny_reason: Option<String> = None;

    for (name, policy) in policies {
        let out = evaluate_validated(request, policy);
        let pd = PolicyDecision {
            outcome: out.outcome.clone(),
            reason_code: out.reason_code.clone(),
            matching_allow_ids: out.matching_allow_ids.clone(),
            matching_expected_denial_ids: out.matching_expected_denial_ids.clone(),
            matching_respond_ids: out.matching_respond_ids.clone(),
        };
        match out.outcome {
            Outcome::Allowed => {
                for id in out.matching_allow_ids {
                    matching_allow_ids.push(format!("{name}:{id}"));
                }
            }
            Outcome::Responded => {
                if first_reply.is_none() {
                    first_reply = out.reply;
                }
                for id in out.matching_respond_ids {
                    matching_respond_ids.push(format!("{name}:{id}"));
                }
                respond_diagnostics.extend(out.diagnostics);
            }
            Outcome::DeniedExpected => {
                denied_by.push(name.clone());
                if single_deny_reason.is_none() {
                    single_deny_reason = Some(out.reason_code);
                }
                for id in out.matching_expected_denial_ids {
                    matching_expected_denial_ids.push(format!("{name}:{id}"));
                }
                deny_diagnostics.extend(out.diagnostics);
            }
            Outcome::DeniedUnexpected => {
                any_unexpected = true;
                denied_by.push(name.clone());
                if single_deny_reason.is_none() {
                    single_deny_reason = Some(out.reason_code);
                }
                deny_diagnostics.extend(out.diagnostics);
            }
        }
        policy_decisions.insert(name.clone(), pd);
    }

    if !denied_by.is_empty() {
        let outcome = if any_unexpected {
            Outcome::DeniedUnexpected
        } else {
            Outcome::DeniedExpected
        };
        let reason_code = if denied_by.len() == 1 {
            single_deny_reason.unwrap_or_else(|| "no_allow_rule_matched".into())
        } else if any_unexpected {
            "no_allow_rule_matched".into()
        } else {
            "expected_denial_matched".into()
        };
        return EvaluationOutput {
            schema_version: SCHEMA_VERSION,
            outcome,
            reason_code,
            matching_allow_ids: Vec::new(),
            matching_expected_denial_ids,
            matching_respond_ids: Vec::new(),
            reply: None,
            operation: Some(Box::new(request.into())),
            denied_by,
            policy_decisions,
            diagnostics: deny_diagnostics,
        };
    }

    if let Some(reply) = first_reply {
        return EvaluationOutput {
            schema_version: SCHEMA_VERSION,
            outcome: Outcome::Responded,
            reason_code: "respond_matched".into(),
            matching_allow_ids: Vec::new(),
            matching_expected_denial_ids: Vec::new(),
            matching_respond_ids,
            reply: Some(reply),
            operation: Some(Box::new(request.into())),
            denied_by: Vec::new(),
            policy_decisions,
            diagnostics: respond_diagnostics,
        };
    }

    EvaluationOutput {
        schema_version: SCHEMA_VERSION,
        outcome: Outcome::Allowed,
        reason_code: "allow_matched".into(),
        matching_allow_ids,
        matching_expected_denial_ids: Vec::new(),
        matching_respond_ids: Vec::new(),
        reply: None,
        operation: Some(Box::new(request.into())),
        denied_by: Vec::new(),
        policy_decisions,
        diagnostics: Vec::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn input(owner: &str, draft: bool) -> EvaluationInput {
        serde_json::from_value(serde_json::json!({
            "schema_version": 1,
            "action_schemas": {
                "sources": [{
                    "file": "catalog/github/pull-requests.actions.json",
                    "text": include_str!("../../../catalog/github/pull-requests.actions.json"),
                }],
            },
            "policy": {
                "file": "policy.egress.bg",
                "text": concat!(
                    "allow draft-pr {\n",
                    "  action github.pull_request.create\n",
                    "  where { resource.owner == \"A\" and resource.repo == \"B\" and attributes.draft == true }\n",
                    "}\n",
                    "expect-denial non-draft {\n",
                    "  action github.pull_request.create\n",
                    "  explanation \"Non-draft pull requests are intentionally not allowed\"\n",
                    "  where { resource.owner == \"A\" and resource.repo == \"B\" and attributes.draft == false }\n",
                    "}\n"
                )
            },
            "request": {
                "action": "github.pull_request.create",
                "resource": {"owner": owner, "repo": "B"},
                "attributes": {"title": "Example", "draft": draft, "base": "main", "head": "feature"},
                "principal": "sandbox-1",
                "provenance": {"mapping_id": "github-create-pull-request-v1"}
            }
        })).unwrap()
    }

    #[test]
    fn produces_all_three_outcomes() {
        assert_eq!(evaluate(&input("A", true)).outcome, Outcome::Allowed);
        assert_eq!(
            evaluate(&input("A", false)).outcome,
            Outcome::DeniedExpected
        );
        assert_eq!(
            evaluate(&input("elsewhere", true)).outcome,
            Outcome::DeniedUnexpected
        );
    }

    #[test]
    fn checked_in_example_configuration_is_valid() {
        let mut value = input("A", true);
        value.policy.text = include_str!("../../../examples/github-draft-pr.egress.bg").into();
        assert_eq!(evaluate(&value).outcome, Outcome::Allowed);
    }

    #[test]
    fn expected_denial_cannot_override_an_allow() {
        let mut value = input("A", true);
        value.policy.text.push_str(concat!(
            "expect-denial irrelevant-when-allowed {\n",
            "  action github.pull_request.create\n",
            "  explanation \"diagnostics only\"\n",
            "  where { resource.owner == \"A\" and resource.repo == \"B\" and attributes.draft == true }\n",
            "}\n"
        ));
        assert_eq!(evaluate(&value).outcome, Outcome::Allowed);
    }

    #[test]
    fn multiple_allow_rules_are_alternatives_and_matches_are_sorted() {
        let mut value = input("A", true);
        value.policy.text.push_str(concat!(
            "allow z-second-match {\n",
            "  action github.pull_request.create\n",
            "  where { resource.owner == \"A\" and resource.repo == \"B\" and attributes.draft == true }\n",
            "}\n",
            "allow other-owner {\n",
            "  action github.pull_request.create\n",
            "  where { resource.owner == \"elsewhere\" }\n",
            "}\n",
            "allow a-first-match {\n",
            "  action github.pull_request.create\n",
            "  where { resource.owner == \"A\" }\n",
            "}\n"
        ));
        assert_eq!(
            evaluate(&value).matching_allow_ids,
            ["a-first-match", "draft-pr", "z-second-match"]
        );
    }

    #[test]
    fn rejects_unknown_policy_fields_with_a_source_location() {
        let mut value = input("A", true);
        value.policy.text = value
            .policy
            .text
            .replace("resource.owner", "resource.organization");
        let output = evaluate(&value);
        assert_eq!(output.reason_code, "policy_invalid");
        let diagnostic = &output.diagnostics[0];
        assert_eq!(diagnostic.code, "policy_field_unknown");
        assert_eq!(
            diagnostic.location.as_ref().unwrap().file,
            "policy.egress.bg"
        );
        assert_eq!(diagnostic.location.as_ref().unwrap().line, 3);
    }

    #[test]
    fn rejects_duplicate_schema_fields() {
        let mut value = input("A", true);
        value.action_schemas.sources[0].text = value.action_schemas.sources[0].text.replace(
            r#"{"name": "owner", "type": "string", "required": true}"#,
            concat!(
                r#"{"name": "owner", "type": "string", "required": true},"#,
                "\n        ",
                r#"{"name": "owner", "type": "string", "required": true}"#,
            ),
        );
        let output = evaluate(&value);
        assert_eq!(output.reason_code, "action_schema_invalid");
        assert_eq!(output.diagnostics[0].code, "action_schema_duplicate_field");
        assert!(output.diagnostics[0].location.is_some());
    }

    #[test]
    fn rejects_policy_literal_type_mismatches() {
        let mut value = input("A", true);
        value.policy.text = value
            .policy
            .text
            .replace("attributes.draft == true", "attributes.draft == \"yes\"");
        let output = evaluate(&value);
        assert_eq!(output.reason_code, "policy_invalid");
        assert_eq!(output.diagnostics[0].code, "policy_type_mismatch");
    }

    #[test]
    fn rejects_duplicate_policy_ids() {
        let mut value = input("A", true);
        value.policy.text.push_str(concat!(
            "allow draft-pr {\n",
            "  action github.pull_request.create\n",
            "  where { resource.owner == \"A\" }\n",
            "}\n"
        ));
        let output = evaluate(&value);
        assert_eq!(output.reason_code, "policy_invalid");
        assert_eq!(output.diagnostics[0].code, "policy_id_duplicate");
    }

    #[test]
    fn rejects_invalid_semantic_requests() {
        let mut value = input("A", true);
        value.request.attributes.remove("draft");
        let output = evaluate(&value);
        assert_eq!(output.reason_code, "semantic_field_missing");
    }

    #[test]
    fn source_columns_count_unicode_characters_not_bytes() {
        let location = crate::schema::location("policy.egress.bg", "// Þ\n  field", 8);
        assert_eq!(location.line, 2);
        assert_eq!(location.column, 3);
    }

    #[test]
    fn named_policies_intersect_and_attribute_denials() {
        let cfg: Configuration = serde_json::from_value(serde_json::json!({
            "action_schemas": {
                "sources": [{
                    "file": "catalog/github/pull-requests.actions.json",
                    "text": include_str!("../../../catalog/github/pull-requests.actions.json"),
                }],
            },
            "mappings": {
                "sources": [{
                    "file": "catalog/github/pull-requests.mapping.bg",
                    "text": include_str!("../../../catalog/github/pull-requests.mapping.bg"),
                }],
            },
            "policies": {
                "org": {
                    "sources": [{
                        "file": "org.egress.bg",
                        "text": "allow org-owner {\n  action github.pull_request.create\n  where { resource.owner == \"acme\" }\n}\n",
                    }]
                },
                "human": {
                    "sources": [{
                        "file": "human.egress.bg",
                        "text": "allow human-draft {\n  action github.pull_request.create\n  where { resource.owner == \"acme\" and attributes.draft == true }\n}\n",
                    }]
                },
                "agent": {
                    "sources": [{
                        "file": "agent.egress.bg",
                        "text": "allow agent-repo {\n  action github.pull_request.create\n  where { resource.owner == \"acme\" and resource.repo == \"app\" }\n}\n",
                    }]
                }
            }
        }))
        .unwrap();
        let validated = cfg.validate().unwrap();
        assert_eq!(validated.authorities(), vec!["api.github.com"]);

        let req = |owner: &str, repo: &str, draft: bool| TransportRequest {
            scheme: "https".into(),
            authority: "api.github.com".into(),
            method: "POST".into(),
            path: format!("/repos/{owner}/{repo}/pulls"),
            query: String::new(),
            headers: vec![
                Header { name: "content-type".into(), value: "application/json".into() },
                Header { name: "accept".into(), value: "application/vnd.github+json".into() },
            ],
            body: serde_json::json!({
                "title": "t",
                "head": "feat",
                "base": "main",
                "draft": draft,
            })
            .to_string(),
            principal: None,
        };

        // Allowed only when all three policies allow.
        let ok = validated.evaluate(&req("acme", "app", true));
        assert_eq!(ok.outcome, Outcome::Allowed);
        assert!(ok.denied_by.is_empty());
        assert_eq!(ok.policy_decisions.len(), 3);
        assert_eq!(ok.policy_decisions["org"].outcome, Outcome::Allowed);

        // Non-draft: org + agent allow, human denies -> denied_by = ["human"].
        let human_deny = validated.evaluate(&req("acme", "app", false));
        assert_eq!(human_deny.outcome, Outcome::DeniedUnexpected);
        assert_eq!(human_deny.denied_by, vec!["human"]);
        assert_eq!(human_deny.policy_decisions["org"].outcome, Outcome::Allowed);
        assert_eq!(human_deny.policy_decisions["agent"].outcome, Outcome::Allowed);
        assert_eq!(human_deny.policy_decisions["human"].outcome, Outcome::DeniedUnexpected);

        // Wrong repo + non-draft: org allows, agent + human deny -> denied_by = ["agent", "human"].
        let two_denies = validated.evaluate(&req("acme", "other", false));
        assert_eq!(two_denies.outcome, Outcome::DeniedUnexpected);
        assert_eq!(two_denies.denied_by, vec!["agent", "human"]);

        // Wrong org: all three deny.
        let all_denies = validated.evaluate(&req("evil", "app", true));
        assert_eq!(all_denies.denied_by, vec!["agent", "human", "org"]);
    }

    #[test]
    fn rejects_ambiguous_or_missing_policy_configuration() {
        let base = serde_json::json!({
            "action_schemas": {
                "sources": [{
                    "file": "catalog/github/pull-requests.actions.json",
                    "text": include_str!("../../../catalog/github/pull-requests.actions.json"),
                }],
            },
            "mappings": {
                "sources": [{
                    "file": "catalog/github/pull-requests.mapping.bg",
                    "text": include_str!("../../../catalog/github/pull-requests.mapping.bg"),
                }],
            },
        });
        let missing: Configuration = serde_json::from_value(base.clone()).unwrap();
        assert_eq!(missing.validate().unwrap_err()[0].code, "policy_missing");

        let mut both = base;
        both["policy"] = serde_json::json!({"sources": [{"file": "a.bg", "text": ""}]});
        both["policies"] = serde_json::json!({"org": {"sources": [{"file": "b.bg", "text": ""}]}});
        let both: Configuration = serde_json::from_value(both).unwrap();
        assert_eq!(both.validate().unwrap_err()[0].code, "policy_configuration_ambiguous");
    }
}
