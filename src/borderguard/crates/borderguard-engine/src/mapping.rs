use std::collections::{BTreeMap, BTreeSet};

use chumsky::{error::Rich, extra, input::MapExtra, prelude::*};
use serde::{Deserialize, Deserializer, de, de::DeserializeSeed};
use serde_json::Value;

#[cfg(test)]
use crate::{ActionSchemaSource, PolicySource};
use crate::{
    ActionSchemaSources, Diagnostic, EvaluationOutput, PolicySources, SemanticRequest,
    ValidatedPolicy, ValidatedSchemas, evaluate_validated,
};

/// Largest request body Borderguard reads, decompressed, and the engine parses.
/// The hosts use this one too. A larger body is denied with
/// `request_input_too_large` (or `request_body_too_large` once decompressed).
///
/// 32 MiB is what Anthropic's Messages API itself accepts, and an agent sends
/// every image in its context with each turn: two floor plans and a few
/// renders already pass 1 MiB. Cost: a guest can make the host buffer this
/// much per request in flight, so with nanogate's 64 slots up to 2 GiB at
/// once, and parsing a JSON body this size takes tens of milliseconds.
pub const MAX_BODY_BYTES: usize = 32 * 1024 * 1024;
const MAX_JSON_DEPTH: usize = 32;

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MappingSource {
    pub file: String,
    pub text: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MappingSources {
    pub sources: Vec<MappingSource>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Configuration {
    pub action_schemas: ActionSchemaSources,
    pub mappings: MappingSources,
    #[serde(default)]
    pub policy: Option<PolicySources>,
    #[serde(default)]
    pub policies: BTreeMap<String, PolicySources>,
}

#[derive(Debug)]
enum PolicySet {
    Single(ValidatedPolicy),
    Named(BTreeMap<String, ValidatedPolicy>),
}

#[derive(Debug)]
pub struct ValidatedConfiguration {
    schemas: ValidatedSchemas,
    mappings: Vec<Mapping>,
    policies: PolicySet,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Header {
    pub name: String,
    pub value: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TransportRequest {
    pub scheme: String,
    pub authority: String,
    pub method: String,
    pub path: String,
    pub query: String,
    pub headers: Vec<Header>,
    pub body: String,
    #[serde(default)]
    pub principal: Option<String>,
}

#[derive(Debug)]
struct Mapping {
    id: String,
    method: String,
    scheme: String,
    authority: String,
    path: PathPattern,
    /// `None` for `query none`: the raw query must be empty. `Some(params)`
    /// declares the accepted parameters; unknown and repeated ones are refused.
    query: Option<BTreeMap<String, QueryParam>>,
    headers: BTreeMap<String, HeaderRule>,
    /// `None` for `body none`: the request must arrive with an empty body, and no
    /// JSON is parsed. `Some(fields)` declares a JSON object's accepted shape.
    body: Option<BTreeMap<String, BodyField>>,
    action: String,
    outputs: Vec<Output>,
}

#[derive(Debug)]
struct PathPattern {
    segments: Vec<PathSegment>,
}

#[derive(Debug)]
enum PathSegment {
    Literal(String),
    /// `None` is the original untyped capture (plain unreserved ASCII, no `%`).
    Capture(String, Option<&'static CaptureType>),
}

/// A typed path capture over exactly one raw path segment: the grammar its
/// decoded value must satisfy and the bytes its one canonical spelling leaves
/// unescaped. A new grammar is one validator, one keep-set and one entry in
/// [`CAPTURE_TYPES`]; the decode-once, validate, canonical-spelling pipeline
/// in [`CaptureType::decode`] is shared.
#[derive(Debug)]
struct CaptureType {
    /// Applied to the decoded value.
    valid: fn(&str) -> bool,
    /// Bytes written literally in the canonical spelling; every other byte is
    /// `%xx`-escaped. Never include `/` or `%`: a `/` can then only arrive
    /// escaped, so it cannot be mistaken for a segment boundary.
    keep: fn(u8) -> bool,
}

static CAPTURE_TYPES: [(&str, CaptureType); 7] = [
    // One segment `name@version` of an attestations path: an unscoped npm name,
    // `@`, a semver version. A scoped package's last segment has the same shape.
    (
        "npm-name-at-version",
        CaptureType {
            valid: npm_name_at_version_valid,
            keep: npm_name_at_version_keep,
        },
    ),
    // A crate version: semver 2.0, build metadata included (`1.0.4+wasi-0.2.12`).
    (
        "crate-version",
        CaptureType {
            valid: crate_version_valid,
            keep: plus_name_keep,
        },
    ),
    // The file name of a release asset (`cpython-3.13.15+20260929-….tar.gz`).
    (
        "release-asset-name",
        CaptureType {
            valid: release_asset_name_valid,
            keep: plus_name_keep,
        },
    ),
    // A content digest, `sha256:` and 64 lowercase hex digits.
    (
        "sha256-digest",
        CaptureType {
            valid: sha256_digest_valid,
            keep: digest_keep,
        },
    ),
    // One segment: a plain name, or `@scope%2fname` for a scoped one.
    (
        "npm-package",
        CaptureType {
            valid: npm_package_valid,
            keep: npm_keep,
        },
    ),
    // The scope half of a literal scoped tarball path: `@scope`.
    (
        "npm-scope",
        CaptureType {
            valid: npm_scope_valid,
            keep: npm_keep,
        },
    ),
    // The name half of a literal scoped tarball path: `name`.
    (
        "npm-name",
        CaptureType {
            valid: npm_name_valid,
            keep: npm_keep,
        },
    ),
];

#[derive(Debug, Clone, Copy)]
enum HeaderKind {
    Required,
    Optional,
    Credential,
    Metadata,
    Framing,
}

#[derive(Debug)]
struct HeaderRule {
    kind: HeaderKind,
    value: HeaderValue,
}

/// What a header may hold.
#[derive(Debug, Clone)]
enum HeaderValue {
    Any,
    Exact(String),
    /// A comma-separated list, every item of which is one of these.
    ListOf(Vec<String>),
}

impl HeaderValue {
    fn check(&self, name: &str, value: &str) -> Result<(), Diagnostic> {
        let unsupported = match self {
            Self::Any => return Ok(()),
            Self::Exact(exact) if value == exact => return Ok(()),
            Self::Exact(_) => format!("header `{name}` has an unsupported value"),
            Self::ListOf(accepted) => {
                let unknown = value
                    .split(',')
                    .map(|item| item.trim_matches([' ', '\t']))
                    .find(|item| !accepted.iter().any(|known| known == item));
                match unknown {
                    None => return Ok(()),
                    // Named, because a new one is how a client update shows up.
                    Some(item) if item.len() <= 100 && valid_header_name(item) => {
                        format!("header `{name}` lists `{item}`, which is not accepted")
                    }
                    Some(_) => format!("header `{name}` lists an unsupported value"),
                }
            }
        };
        Err(Diagnostic::config("header_value_invalid", unsupported))
    }
}

#[derive(Debug, Clone)]
struct BodyField {
    required: bool,
    shape: BodyShape,
}

/// One accepted query parameter. `exact` pins the value when the operation's
/// meaning depends on it; otherwise only presence is declared.
#[derive(Debug, Clone)]
struct QueryParam {
    required: bool,
    exact: Option<String>,
}

/// The declared shape of one JSON value in a request body.
///
/// Strict coverage means every part of a body is accounted for by exactly one of
/// these. `Accepted` is the explicit escape: it declares that a value is present
/// and deliberately *not* authorized on — necessary for open-ended content like
/// prose, which cannot be enumerated and which V1 does not authorize over
/// anyway. It is a declaration, not a wildcard: the field must still be named.
#[derive(Debug, Clone)]
enum BodyShape {
    Scalar(ScalarType),
    Accepted,
    Object(BTreeMap<String, BodyField>),
    List(Box<BodyShape>),
}

#[derive(Debug, Clone, Copy)]
enum ScalarType {
    String,
    Boolean,
}

/// Bounds on a declared body, so a deeply nested or very wide value cannot make
/// validation expensive. Exceeding one is a denial, never a slow accept.
const MAX_BODY_LIST_ELEMENTS: usize = 512;
const MAX_BODY_SHAPE_DEPTH: usize = 12;

#[derive(Debug)]
struct Output {
    namespace: OutputNamespace,
    field: String,
    expression: Expression,
}

#[derive(Debug, Clone, Copy)]
enum OutputNamespace {
    Resource,
    Attributes,
}

#[derive(Debug, Clone)]
enum Expression {
    Path(String),
    Query(String),
    /// `body.<field>` or `body.<field>.<field>…` — one scalar, reached through
    /// declared objects. Crossing a list needs `BodyProjection` instead.
    Body(Vec<String>),
    /// `body.<root>[*].<field>…` — project one scalar out of every element of a
    /// declared list, yielding a list-valued semantic field.
    ///
    /// A projection, not a query: it selects, it does not filter or test. Keeping
    /// tests out of the mapping is what lets the policy language stay free of an
    /// expression language while still constraining what a list contains.
    BodyProjection {
        root: String,
        path: Vec<String>,
    },
    String(String),
    Boolean(bool),
}

#[derive(Debug)]
struct Spanned<T> {
    value: T,
    start: usize,
}

#[derive(Debug)]
struct ParsedMapping {
    id: String,
    method: String,
    scheme: String,
    authority: String,
    path: String,
    /// `None` for `query none` — the request declares no query parameters.
    query: Option<Vec<(bool, String, Option<String>)>>,
    headers: Vec<(HeaderKind, String, HeaderValue)>,
    /// `None` for `body none` — the request declares no body at all.
    body: Option<Vec<(bool, String, ParsedShape)>>,
    action: String,
    outputs: Vec<Spanned<ParsedOutput>>,
    start: usize,
}

/// A body shape as parsed, before duplicate-field and depth validation.
#[derive(Debug, Clone)]
enum ParsedShape {
    Scalar(ScalarType),
    Accepted,
    Object(Vec<(bool, String, ParsedShape)>),
    List(Box<ParsedShape>),
}

#[derive(Debug)]
struct ParsedOutput {
    namespace: OutputNamespace,
    field: String,
    expression: Expression,
}

impl Configuration {
    pub fn validate(self) -> Result<ValidatedConfiguration, Vec<Diagnostic>> {
        let schemas = self.action_schemas.parse_and_validate()?;
        let mappings = self.mappings.parse_and_validate(&schemas)?;
        let policies = match (self.policy, self.policies.is_empty()) {
            (Some(policy), true) => PolicySet::Single(policy.parse_and_validate(&schemas)?),
            (None, false) => {
                let mut validated = BTreeMap::new();
                let mut diagnostics = Vec::new();
                for (name, sources) in self.policies {
                    if name.trim().is_empty() {
                        diagnostics.push(Diagnostic::config(
                            "policy_name_empty",
                            "named policy must have a non-empty name",
                        ));
                        continue;
                    }
                    match sources.parse_and_validate(&schemas) {
                        Ok(policy) => {
                            validated.insert(name, policy);
                        }
                        Err(mut errs) => {
                            for err in &mut errs {
                                err.message = format!("[{name}] {}", err.message);
                            }
                            diagnostics.extend(errs);
                        }
                    }
                }
                if !diagnostics.is_empty() {
                    return Err(diagnostics);
                }
                PolicySet::Named(validated)
            }
            (Some(_), false) => {
                return Err(vec![Diagnostic::config(
                    "policy_configuration_ambiguous",
                    "specify either `policy` or `policies`, not both",
                )]);
            }
            (None, true) => {
                return Err(vec![Diagnostic::config(
                    "policy_missing",
                    "configuration must provide `policy` or non-empty `policies`",
                )]);
            }
        };
        Ok(ValidatedConfiguration {
            schemas,
            mappings,
            policies,
        })
    }
}

impl ValidatedConfiguration {
    /// The distinct authorities the guest may need to connect to under this
    /// configuration: for every action named by an `allow` or `expect-denial`
    /// rule, the `authority` of each mapping that emits it. Sorted, deduplicated.
    ///
    /// This is the set an integration lets a request be *forwarded* to, derived
    /// from the rules rather than hand-maintained alongside them. It is
    /// deliberately scoped to *referenced* actions: a mapping the policy never
    /// mentions contributes no forwardable host. Every host traffic can reach
    /// therefore traces back to a mapped operation.
    ///
    /// It does not govern what the gate *sees*. In an integration that owns the
    /// guest's network — Gondolin terminates every connection locally, whatever
    /// address the guest dialled — a request to an unlisted authority still
    /// arrives, is evaluated, and is recorded; it simply never leaves. So this is
    /// a second barrier behind the gate, not a filter in front of it, and the
    /// audit is complete regardless of what is on it.
    pub fn authorities(&self) -> Vec<String> {
        let referenced: BTreeSet<&str> = match &self.policies {
            PolicySet::Single(policy) => policy.referenced_actions().collect(),
            PolicySet::Named(policies) => {
                let mut iter = policies.values().map(|p| p.referenced_actions().collect::<BTreeSet<_>>());
                let Some(mut common) = iter.next() else {
                    return Vec::new();
                };
                for set in iter {
                    common.retain(|a| set.contains(a));
                }
                common
            }
        };
        let mut authorities: Vec<String> = self
            .mappings
            .iter()
            .filter(|mapping| referenced.contains(mapping.action.as_str()))
            .map(|mapping| mapping.authority.clone())
            .collect();
        authorities.sort();
        authorities.dedup();
        authorities
    }

    pub fn evaluate(&self, request: &TransportRequest) -> EvaluationOutput {
        let semantic = match self.classify(request) {
            Ok(semantic) => semantic,
            Err(output) => return *output,
        };
        if let Err(diagnostics) = self.schemas.validate_request(&semantic) {
            return EvaluationOutput::invalid_with_diagnostics(
                "mapping_output_invalid",
                diagnostics,
            );
        }
        match &self.policies {
            PolicySet::Single(policy) => evaluate_validated(&semantic, policy),
            PolicySet::Named(policies) => crate::evaluate_validated_named(&semantic, policies),
        }
    }

    /// Boxed error: a classification failure carries a whole `EvaluationOutput`,
    /// and this is on the path every request takes.
    pub fn classify(
        &self,
        request: &TransportRequest,
    ) -> Result<SemanticRequest, Box<EvaluationOutput>> {
        let candidates: Vec<_> = self
            .mappings
            .iter()
            .filter(|mapping| mapping.route_matches(request))
            .collect();
        match candidates.as_slice() {
            [] => Err(Box::new(EvaluationOutput::invalid_with_diagnostics(
                "mapping_unmatched",
                vec![Diagnostic::config(
                    "mapping_unmatched",
                    "no mapping matched the request method, authority, and path",
                )],
            ))),
            [mapping] => mapping.classify(request).map_err(|diagnostic| {
                Box::new(EvaluationOutput::invalid_with_diagnostics(
                    "mapping_validation_failed",
                    vec![diagnostic],
                ))
            }),
            _ => Err(Box::new(EvaluationOutput::invalid_with_diagnostics(
                "mapping_ambiguous",
                vec![Diagnostic::config(
                    "mapping_ambiguous",
                    "more than one mapping matched the request method, authority, and path",
                )],
            ))),
        }
    }
}

impl MappingSources {
    fn parse_and_validate(
        &self,
        schemas: &ValidatedSchemas,
    ) -> Result<Vec<Mapping>, Vec<Diagnostic>> {
        let mut mappings = Vec::new();
        let mut diagnostics = Vec::new();
        let mut ids = BTreeSet::new();

        for source in &self.sources {
            let parsed = match mapping_parser().parse(&source.text).into_result() {
                Ok(parsed) => parsed,
                Err(errors) => {
                    diagnostics.extend(errors.into_iter().map(|error| Diagnostic {
                        code: "mapping_parse_error".into(),
                        message: error.to_string(),
                        location: Some(crate::schema::location(
                            &source.file,
                            &source.text,
                            error.span().start,
                        )),
                    }));
                    continue;
                }
            };
            for parsed in parsed {
                match validate_mapping(&source.file, &source.text, parsed, schemas, &mut ids) {
                    Ok(mapping) => mappings.push(mapping),
                    Err(mut errors) => diagnostics.append(&mut errors),
                }
            }
        }

        for left in 0..mappings.len() {
            for right in (left + 1)..mappings.len() {
                if mappings[left].overlaps(&mappings[right]) {
                    diagnostics.push(Diagnostic::config(
                        "mapping_overlap",
                        format!(
                            "mappings `{}` and `{}` have overlapping routes",
                            mappings[left].id, mappings[right].id
                        ),
                    ));
                }
            }
        }

        if diagnostics.is_empty() {
            Ok(mappings)
        } else {
            Err(diagnostics)
        }
    }
}

fn mapping_parser<'src>()
-> impl Parser<'src, &'src str, Vec<ParsedMapping>, extra::Err<Rich<'src, char>>> {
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
    let dotted = text::ascii::ident()
        .separated_by(just('.'))
        .at_least(2)
        .collect::<Vec<_>>()
        .map(|parts| parts.join("."))
        .padded_by(padding);
    // Same three escapes as the policy language. Nothing in a mapping needs them
    // today; they exist so the two DSLs do not quietly disagree about what a string
    // literal is.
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

    let header_kind = choice((
        token("required").to(HeaderKind::Required),
        token("optional").to(HeaderKind::Optional),
        token("credential").to(HeaderKind::Credential),
        token("metadata").to(HeaderKind::Metadata),
        token("framing").to(HeaderKind::Framing),
    ));
    // `optional "accept";` / `required "content-type" "application/json";` /
    // `optional "x-features" list of "a", "b";`
    let header_value = choice((
        token("list")
            .ignore_then(token("of"))
            .ignore_then(
                string
                    .separated_by(token(","))
                    .at_least(1)
                    .collect::<Vec<_>>(),
            )
            .map(HeaderValue::ListOf),
        string.map(HeaderValue::Exact),
        empty().to(HeaderValue::Any),
    ));
    let header = header_kind
        .then(string)
        .then(header_value)
        .then_ignore(token(";"))
        .map(|((kind, name), value)| (kind, name, value));
    // `required "scope" "GLOBAL";` / `optional "limit";`
    let query_param = choice((token("required").to(true), token("optional").to(false)))
        .then(string)
        .then(string.or_not())
        .then_ignore(token(";"))
        .map(|((required, name), exact)| (required, name, exact));
    // A body declaration nests: `object { … }` for a JSON object, `list of <shape>`
    // for an array, `accepted` for a value declared but deliberately not
    // authorized on. Depth is bounded at validation time, not here, so a
    // too-deep declaration gets a diagnostic with a location instead of a parse
    // error nobody can read.
    let body_field = recursive(|body_field| {
        let shape = recursive(|shape| {
            choice((
                token("string").to(ParsedShape::Scalar(ScalarType::String)),
                token("boolean").to(ParsedShape::Scalar(ScalarType::Boolean)),
                token("accepted").to(ParsedShape::Accepted),
                token("object")
                    .ignore_then(
                        body_field
                            .clone()
                            .repeated()
                            .collect::<Vec<_>>()
                            .delimited_by(token("{"), token("}")),
                    )
                    .map(ParsedShape::Object),
                token("list")
                    .ignore_then(token("of"))
                    .ignore_then(shape)
                    .map(|inner| ParsedShape::List(Box::new(inner))),
            ))
        });
        choice((token("required").to(true), token("optional").to(false)))
            .then(identifier)
            .then(shape)
            .then_ignore(token(";"))
            .map(|((required, name), shape)| (required, name, shape))
    });
    let namespace = choice((
        token("resource").to(OutputNamespace::Resource),
        token("attributes").to(OutputNamespace::Attributes),
    ));
    let expression = choice((
        token("path")
            .ignore_then(token("."))
            .ignore_then(identifier)
            .map(Expression::Path),
        token("query")
            .ignore_then(token("."))
            .ignore_then(identifier)
            .map(Expression::Query),
        // `body.tools[*].type` projects a scalar out of every element; plain
        // `body.field` reads one value. The `[*]` form must be tried first, since
        // both start the same way.
        token("body")
            .ignore_then(token("."))
            .ignore_then(identifier)
            .then_ignore(token("["))
            .then_ignore(token("*"))
            .then_ignore(token("]"))
            .then(
                token(".")
                    .ignore_then(identifier)
                    .repeated()
                    .at_least(1)
                    .collect::<Vec<_>>(),
            )
            .map(|(root, path)| Expression::BodyProjection { root, path }),
        // A dotted path, so a scalar nested in an object is reachable. Tried after
        // the `[*]` projection above, which handles crossing an array.
        token("body")
            .ignore_then(token("."))
            .ignore_then(
                identifier
                    .separated_by(token("."))
                    .at_least(1)
                    .collect::<Vec<_>>(),
            )
            .map(Expression::Body),
        token("true").to(Expression::Boolean(true)),
        token("false").to(Expression::Boolean(false)),
        string.map(Expression::String),
    ));
    let output = namespace
        .then_ignore(token("."))
        .then(identifier)
        .then_ignore(token("="))
        .then(expression)
        .then_ignore(token(";"))
        .map_with(
            |((namespace, field), expression),
             extra: &mut MapExtra<'src, '_, &'src str, extra::Err<Rich<'src, char>>>| {
                Spanned {
                    value: ParsedOutput {
                        namespace,
                        field,
                        expression,
                    },
                    start: extra.span().start,
                }
            },
        );

    let mapping = token("mapping")
        .ignore_then(identifier)
        .then_ignore(token("{"))
        .then_ignore(token("method"))
        .then(string)
        .then_ignore(token("scheme"))
        .then(string)
        .then_ignore(token("authority"))
        .then(string)
        .then_ignore(token("path"))
        .then(string)
        .then_ignore(token("query"))
        // `query none` requires an empty raw query. A `{ … }` block declares the
        // accepted parameters — presence, and optionally an exact value — with
        // unknown and repeated parameters refused, exactly as headers are. Most
        // real GET endpoints carry a query, so without this they cannot be mapped
        // at all.
        .then(choice((
            token("none").to(None),
            query_param
                .repeated()
                .collect::<Vec<_>>()
                .delimited_by(token("{"), token("}"))
                .map(Some),
        )))
        .then_ignore(token("headers"))
        .then(
            header
                .repeated()
                .collect::<Vec<_>>()
                .delimited_by(token("{"), token("}")),
        )
        .then_ignore(token("body"))
        // `body none` declares a request that carries no body at all, mirroring
        // `query none`. Distinct from `body { }`, which declares a JSON object
        // that happens to accept no fields: an empty byte string is not an empty
        // object, and a GET — every WebSocket handshake among them — has no body
        // to parse as one.
        .then(choice((
            token("none").to(None),
            body_field
                .repeated()
                .collect::<Vec<_>>()
                .delimited_by(token("{"), token("}"))
                .map(Some),
        )))
        .then_ignore(token("emit"))
        .then(dotted)
        .then(
            output
                .repeated()
                .collect::<Vec<_>>()
                .delimited_by(token("{"), token("}")),
        )
        .then_ignore(token("}"))
        .map_with(
            |(
                ((((((((id, method), scheme), authority), path), query), headers), body), action),
                outputs,
            ),
             extra| ParsedMapping {
                id,
                method,
                scheme,
                authority,
                path,
                query,
                headers,
                body,
                action,
                outputs,
                start: extra.span().start,
            },
        );

    padding
        .ignore_then(mapping.repeated().at_least(1).collect())
        .then_ignore(end())
}

fn validate_mapping(
    file: &str,
    source: &str,
    parsed: ParsedMapping,
    schemas: &ValidatedSchemas,
    ids: &mut BTreeSet<String>,
) -> Result<Mapping, Vec<Diagnostic>> {
    let mut diagnostics = Vec::new();
    let declaration_location = crate::schema::location(file, source, parsed.start);
    if !ids.insert(parsed.id.clone()) {
        diagnostics.push(Diagnostic {
            code: "mapping_id_duplicate".into(),
            message: format!("duplicate mapping declaration `{}`", parsed.id),
            location: Some(declaration_location.clone()),
        });
    }
    let path = match PathPattern::parse(&parsed.path) {
        Ok(path) => path,
        Err(message) => {
            diagnostics.push(Diagnostic {
                code: "mapping_path_invalid".into(),
                message,
                location: Some(declaration_location.clone()),
            });
            PathPattern {
                segments: Vec::new(),
            }
        }
    };
    let captures: BTreeSet<_> = path
        .segments
        .iter()
        .filter_map(|segment| match segment {
            PathSegment::Capture(name, _) => Some(name.clone()),
            PathSegment::Literal(_) => None,
        })
        .collect();

    let mut headers = BTreeMap::new();
    for (kind, name, value) in parsed.headers {
        let canonical = name.to_ascii_lowercase();
        if let HeaderValue::ListOf(items) = &value
            && let Some(item) = items
                .iter()
                .find(|item| item.is_empty() || item.contains(',') || item.trim() != item.as_str())
        {
            diagnostics.push(Diagnostic::config(
                "mapping_header_invalid",
                format!("header `{name}` lists `{item}`, which no list item can equal"),
            ));
        }
        if name != canonical || !valid_header_name(&name) {
            diagnostics.push(Diagnostic::config(
                "mapping_header_invalid",
                format!("header `{name}` must be a lowercase HTTP token"),
            ));
        } else if headers
            .insert(canonical, HeaderRule { kind, value })
            .is_some()
        {
            diagnostics.push(Diagnostic::config(
                "mapping_header_duplicate",
                format!("duplicate header rule `{name}`"),
            ));
        }
    }
    // `body none` carries no field declarations at all, which is why this stays
    // an Option rather than collapsing to an empty map: the two mean different
    // things at request time.
    let query = parsed.query.map(|params| {
        let mut converted = BTreeMap::new();
        for (required, name, exact) in params {
            if converted
                .insert(name.clone(), QueryParam { required, exact })
                .is_some()
            {
                diagnostics.push(Diagnostic::config(
                    "mapping_query_param_duplicate",
                    format!("duplicate query parameter `{name}`"),
                ));
            }
        }
        converted
    });
    let body = parsed
        .body
        .map(|fields| convert_body_fields(fields, "body", 1, &mut diagnostics));

    let Some(action_schema) = schemas.action(&parsed.action) else {
        diagnostics.push(Diagnostic {
            code: "mapping_action_unknown".into(),
            message: format!(
                "mapping `{}` emits unknown action `{}`",
                parsed.id, parsed.action
            ),
            location: Some(declaration_location),
        });
        return Err(diagnostics);
    };
    let mut outputs = Vec::new();
    let mut output_fields = BTreeSet::new();
    for output in parsed.outputs {
        let location = crate::schema::location(file, source, output.start);
        let namespace_name = output.value.namespace.as_str();
        if !output_fields.insert((namespace_name, output.value.field.clone())) {
            diagnostics.push(Diagnostic {
                code: "mapping_output_duplicate".into(),
                message: format!(
                    "mapping `{}` emits `{namespace_name}.{}` more than once",
                    parsed.id, output.value.field
                ),
                location: Some(location),
            });
            continue;
        }
        let schema_fields = match output.value.namespace {
            OutputNamespace::Resource => &action_schema.resource,
            OutputNamespace::Attributes => &action_schema.attributes,
        };
        let Some(schema_field) = schema_fields.get(&output.value.field) else {
            diagnostics.push(Diagnostic {
                code: "mapping_output_unknown".into(),
                message: format!(
                    "mapping `{}` emits unknown field `{namespace_name}.{}`",
                    parsed.id, output.value.field
                ),
                location: Some(location),
            });
            continue;
        };
        let expression_type = match &output.value.expression {
            Expression::Path(name) => {
                if !captures.contains(name) {
                    diagnostics.push(Diagnostic {
                        code: "mapping_capture_unknown".into(),
                        message: format!(
                            "mapping `{}` references unknown path capture `{name}`",
                            parsed.id
                        ),
                        location: Some(location.clone()),
                    });
                }
                EmittedType::Scalar(ScalarType::String)
            }
            Expression::Query(name) => {
                // Only a *required* parameter can feed a field the schema requires;
                // an optional one may be absent. Checked here rather than at request
                // time so the mapping cannot emit an incomplete semantic request.
                match query.as_ref().and_then(|params| params.get(name)) {
                    Some(_) => EmittedType::Scalar(ScalarType::String),
                    None => {
                        diagnostics.push(Diagnostic {
                            code: "mapping_query_param_unknown".into(),
                            message: format!(
                                "mapping `{}` references undeclared query parameter `{name}`",
                                parsed.id
                            ),
                            location: Some(location.clone()),
                        });
                        EmittedType::Scalar(ScalarType::String)
                    }
                }
            }
            // `body none` declares no fields, so any `body.x` reference is a
            // reference to something that cannot exist.
            Expression::Body(path) => {
                let name = path.join(".");
                let name = &name;
                match body
                    .as_ref()
                    .and_then(|fields| declared_field(fields, path))
                {
                    Some(BodyField {
                        shape: BodyShape::Scalar(scalar),
                        ..
                    }) => EmittedType::Scalar(*scalar),
                    // An `accepted` value is declared precisely so nothing
                    // authorizes on it; emitting it would do exactly that.
                    Some(BodyField {
                        shape: BodyShape::Accepted,
                        ..
                    }) => {
                        diagnostics.push(Diagnostic {
                            code: "mapping_body_field_not_emittable".into(),
                            message: format!(
                                "mapping `{}` emits `body.{name}`, which is declared `accepted` and so is deliberately not authorized on",
                                parsed.id
                            ),
                            location: Some(location.clone()),
                        });
                        EmittedType::Scalar(ScalarType::String)
                    }
                    Some(_) => {
                        diagnostics.push(Diagnostic {
                            code: "mapping_body_field_not_emittable".into(),
                            message: format!(
                                "mapping `{}` emits `body.{name}` directly, but it is an object or list; project a scalar out of it with `body.{name}[*].<field>`",
                                parsed.id
                            ),
                            location: Some(location.clone()),
                        });
                        EmittedType::Scalar(ScalarType::String)
                    }
                    None => {
                        diagnostics.push(Diagnostic {
                            code: "mapping_body_field_unknown".into(),
                            message: format!(
                                "mapping `{}` references unknown body field `{name}`",
                                parsed.id
                            ),
                            location: Some(location.clone()),
                        });
                        EmittedType::Scalar(ScalarType::String)
                    }
                }
            }
            Expression::BodyProjection { root, path } => {
                match projection_type(body.as_ref(), root, path) {
                    Ok(scalar) => EmittedType::List(scalar),
                    Err(message) => {
                        diagnostics.push(Diagnostic {
                            code: "mapping_body_projection_invalid".into(),
                            message: format!("mapping `{}`: {message}", parsed.id),
                            location: Some(location.clone()),
                        });
                        EmittedType::List(ScalarType::String)
                    }
                }
            }
            Expression::String(_) => EmittedType::Scalar(ScalarType::String),
            Expression::Boolean(_) => EmittedType::Scalar(ScalarType::Boolean),
        };
        if !expression_type.matches_schema(schema_field.field_type) {
            diagnostics.push(Diagnostic {
                code: "mapping_output_type_mismatch".into(),
                message: format!(
                    "mapping `{}` emits the wrong type for `{namespace_name}.{}`",
                    parsed.id, output.value.field
                ),
                location: Some(location.clone()),
            });
        }
        // Every segment has to be required: a scalar declared `required` inside an
        // `optional` object is still absent whenever that object is.
        if schema_field.required
            && matches!(&output.value.expression, Expression::Body(path)
                if body.as_ref().is_some_and(|fields| !declared_path_always_present(fields, path)))
        {
            diagnostics.push(Diagnostic {
                code: "mapping_output_may_be_missing".into(),
                message: format!(
                    "mapping `{}` emits required field `{namespace_name}.{}` from an optional body field",
                    parsed.id, output.value.field
                ),
                location: Some(location.clone()),
            });
        }
        outputs.push(Output {
            namespace: output.value.namespace,
            field: output.value.field,
            expression: output.value.expression,
        });
    }
    for (namespace, fields) in [
        ("resource", &action_schema.resource),
        ("attributes", &action_schema.attributes),
    ] {
        for (name, field) in fields {
            if field.required && !output_fields.contains(&(namespace, name.clone())) {
                diagnostics.push(Diagnostic::config(
                    "mapping_output_missing",
                    format!(
                        "mapping `{}` does not emit required field `{namespace}.{name}`",
                        parsed.id
                    ),
                ));
            }
        }
    }

    if diagnostics.is_empty() {
        Ok(Mapping {
            id: parsed.id,
            method: parsed.method,
            scheme: parsed.scheme,
            authority: parsed.authority,
            path,
            query,
            headers,
            body,
            action: parsed.action,
            outputs,
        })
    } else {
        Err(diagnostics)
    }
}

impl Mapping {
    fn route_matches(&self, request: &TransportRequest) -> bool {
        self.method == request.method
            && self.authority == request.authority
            // A refused capture still routes here, so classify reports why.
            && !matches!(self.path.captures(&request.path), Ok(None))
    }

    fn overlaps(&self, other: &Self) -> bool {
        self.method == other.method
            && self.authority == other.authority
            && self.path.overlaps(&other.path)
    }

    fn classify(&self, request: &TransportRequest) -> Result<SemanticRequest, Diagnostic> {
        if request.scheme != self.scheme {
            return Err(Diagnostic::config(
                "request_scheme_invalid",
                format!("scheme must be `{}`", self.scheme),
            ));
        }
        let query = validate_query(&request.query, self.query.as_ref())?;
        let captures = self.path.captures(&request.path)?.ok_or_else(|| {
            Diagnostic::config(
                "request_path_invalid",
                "request path did not match the selected mapping",
            )
        })?;
        let headers = validate_headers(request, &self.headers)?;
        if let Some(host) = headers.get("host")
            && host != &request.authority
        {
            return Err(Diagnostic::config(
                "host_authority_mismatch",
                "Host header and request authority differ",
            ));
        }
        let body = match &self.body {
            None => {
                if !request.body.is_empty() {
                    return Err(Diagnostic::config(
                        "request_input_invalid",
                        "this operation declares no request body, but one was sent",
                    ));
                }
                BTreeMap::new()
            }
            Some(fields) => parse_body(&request.body, fields)?,
        };
        let mut resource = BTreeMap::new();
        let mut attributes = BTreeMap::new();
        for output in &self.outputs {
            let value = match &output.expression {
                Expression::Path(name) => captures.get(name).cloned().map(Value::String),
                Expression::Query(name) => query.get(name).cloned().map(Value::String),
                Expression::Body(path) => resolve_body_path(&body, path).cloned(),
                // An absent optional list projects to the empty list, not to
                // nothing. "No tools were requested" is a fact worth stating, and
                // it keeps the field always present — so a policy predicate over
                // it always has something to test, rather than silently failing
                // the "missing fields never authorize" rule for ordinary traffic.
                Expression::BodyProjection { root, path } => Some(project(
                    body.get(root).unwrap_or(&Value::Array(Vec::new())),
                    path,
                )),
                Expression::String(value) => Some(Value::String(value.clone())),
                Expression::Boolean(value) => Some(Value::Bool(*value)),
            };
            if let Some(value) = value {
                match output.namespace {
                    OutputNamespace::Resource => {
                        resource.insert(output.field.clone(), value);
                    }
                    OutputNamespace::Attributes => {
                        attributes.insert(output.field.clone(), value);
                    }
                }
            }
        }
        Ok(SemanticRequest {
            action: self.action.clone(),
            resource,
            attributes,
            principal: request.principal.clone(),
            provenance: crate::Provenance {
                mapping_id: self.id.clone(),
            },
        })
    }
}

/// Check a raw query string against the declared parameters, returning the values
/// so `emit` can read them.
///
/// Strict in the same way headers are: unknown parameters are refused rather than
/// ignored, repeats are refused rather than silently resolved to one of them, and
/// a declared exact value must match. Nothing here re-encodes or reorders — the
/// raw string is what upstream receives.
fn validate_query(
    raw: &str,
    declared: Option<&BTreeMap<String, QueryParam>>,
) -> Result<BTreeMap<String, String>, Diagnostic> {
    let Some(params) = declared else {
        if raw.is_empty() {
            return Ok(BTreeMap::new());
        }
        return Err(Diagnostic::config(
            "query_unknown",
            "this mapping accepts no query parameters",
        ));
    };

    let mut values: BTreeMap<String, String> = BTreeMap::new();
    if !raw.is_empty() {
        for pair in raw.split('&') {
            // A bare flag has no declared value to compare, and `a=b=c` is
            // ambiguous. Both are refused rather than interpreted.
            let Some((name, value)) = pair.split_once('=') else {
                return Err(Diagnostic::config(
                    "query_unknown",
                    format!("query parameter `{pair}` is not a `name=value` pair"),
                ));
            };
            if name.is_empty() || value.contains('=') {
                return Err(Diagnostic::config(
                    "query_unknown",
                    format!("query parameter `{pair}` is not unambiguous"),
                ));
            }
            let Some(rule) = params.get(name) else {
                return Err(Diagnostic::config(
                    "query_unknown",
                    format!("query parameter `{name}` is not accepted"),
                ));
            };
            // Repeats are checked before values: when a parameter appears twice,
            // that is the defect to report, whatever the second value happens to
            // be. Reporting a value mismatch instead would point at the wrong
            // thing.
            if values.contains_key(name) {
                return Err(Diagnostic::config(
                    "query_repeated",
                    format!("query parameter `{name}` appears more than once"),
                ));
            }
            if let Some(exact) = &rule.exact
                && exact != value
            {
                return Err(Diagnostic::config(
                    "query_value_invalid",
                    format!("query parameter `{name}` must be `{exact}`"),
                ));
            }
            values.insert(name.to_owned(), value.to_owned());
        }
    }
    for (name, rule) in params {
        if rule.required && !values.contains_key(name) {
            return Err(Diagnostic::config(
                "query_missing",
                format!("required query parameter `{name}` is missing"),
            ));
        }
    }
    Ok(values)
}

/// Resolve the scalar type a `body.<root>[*].<path…>` projection yields, or say
/// why the declaration cannot support it.
///
/// Checked at load time so a mapping that projects through a field that is not a
/// list, or that lands on an object rather than a scalar, is a configuration
/// error rather than a request-time surprise.
/// The declared field a `body.a.b.c` path names, walking through declared objects.
///
/// Stops at anything that is not an object, so `accepted` regions stay opaque:
/// nothing inside one is described, and emitting from it would authorize on a
/// shape the mapping deliberately refused to state.
fn declared_field<'a>(
    fields: &'a BTreeMap<String, BodyField>,
    path: &[String],
) -> Option<&'a BodyField> {
    let (head, rest) = path.split_first()?;
    let field = fields.get(head)?;
    if rest.is_empty() {
        return Some(field);
    }
    match &field.shape {
        BodyShape::Object(inner) => declared_field(inner, rest),
        _ => None,
    }
}

/// Whether every segment of a declared path is `required`.
fn declared_path_always_present(fields: &BTreeMap<String, BodyField>, path: &[String]) -> bool {
    let Some((head, rest)) = path.split_first() else {
        return true;
    };
    let Some(field) = fields.get(head) else {
        return false;
    };
    if !field.required {
        return false;
    }
    if rest.is_empty() {
        return true;
    }
    match &field.shape {
        BodyShape::Object(inner) => declared_path_always_present(inner, rest),
        _ => false,
    }
}

/// Walk a request body along a declared path. Absent at any depth is absent.
fn resolve_body_path<'a>(body: &'a BTreeMap<String, Value>, path: &[String]) -> Option<&'a Value> {
    let (head, rest) = path.split_first()?;
    let mut value = body.get(head)?;
    for segment in rest {
        value = value.as_object()?.get(segment)?;
    }
    Some(value)
}

fn projection_type(
    body: Option<&BTreeMap<String, BodyField>>,
    root: &str,
    path: &[String],
) -> Result<ScalarType, String> {
    let Some(field) = body.and_then(|fields| fields.get(root)) else {
        return Err(format!("references unknown body field `{root}`"));
    };
    let BodyShape::List(element) = &field.shape else {
        return Err(format!(
            "projects `body.{root}[*]`, but `{root}` is not declared as a list"
        ));
    };
    let mut shape = element.as_ref();
    for (index, segment) in path.iter().enumerate() {
        let BodyShape::Object(fields) = shape else {
            return Err(format!(
                "projects `body.{root}[*].{}`, but that path leaves a value that is not an object",
                path[..=index].join(".")
            ));
        };
        let Some(next) = fields.get(segment) else {
            return Err(format!(
                "projects `body.{root}[*].{}`, which is not a declared field",
                path[..=index].join(".")
            ));
        };
        shape = &next.shape;
    }
    match shape {
        BodyShape::Scalar(scalar) => Ok(*scalar),
        // Projecting an `accepted` value would authorize on something declared
        // uninspected; projecting a container has no scalar to compare against.
        _ => Err(format!(
            "projects `body.{root}[*].{}`, which is not a scalar",
            path.join(".")
        )),
    }
}

/// Collect `element.<path…>` from every element of an array.
///
/// Elements missing the path contribute nothing rather than a null: the result is
/// the set of values that were actually present, which is what a `contains` or
/// `excludes` predicate is asking about. The shape was validated first, so the
/// only way a value goes missing here is that it was declared optional.
fn project(root: &Value, path: &[String]) -> Value {
    let Value::Array(elements) = root else {
        return Value::Array(Vec::new());
    };
    let mut collected = Vec::new();
    for element in elements {
        let mut cursor = element;
        let mut found = true;
        for segment in path {
            match cursor.get(segment) {
                Some(next) => cursor = next,
                None => {
                    found = false;
                    break;
                }
            }
        }
        if found {
            collected.push(cursor.clone());
        }
    }
    Value::Array(collected)
}

impl PathPattern {
    fn parse(raw: &str) -> Result<Self, String> {
        // The root, and only the root, may end in a slash: it is the one path with no segment to end on. A request
        // for `https://host/` is ordinary (an installer script, an index page), and no other spelling reaches it.
        if raw == "/" {
            return Ok(Self {
                segments: Vec::new(),
            });
        }
        if !raw.starts_with('/') || raw.ends_with('/') || raw.contains('%') || !raw.is_ascii() {
            return Err("mapping paths must be absolute canonical ASCII paths without percent encoding or a trailing slash".into());
        }
        let mut names = BTreeSet::new();
        let mut segments = Vec::new();
        for segment in raw[1..].split('/') {
            if segment.is_empty() {
                return Err("mapping paths must not contain empty segments".into());
            }
            if let Some(inner) = segment
                .strip_prefix('{')
                .and_then(|value| value.strip_suffix('}'))
            {
                let (name, capture_type) = match inner.split_once(':') {
                    Some((name, type_name)) => {
                        let (_, capture_type) = CAPTURE_TYPES
                            .iter()
                            .find(|(known, _)| *known == type_name)
                            .ok_or_else(|| format!("unknown path capture type `{type_name}`"))?;
                        (name, Some(capture_type))
                    }
                    None => (inner, None),
                };
                if name.is_empty()
                    || !name
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
                    || !names.insert(name.to_owned())
                {
                    return Err(format!("invalid or duplicate path capture `{name}`"));
                }
                segments.push(PathSegment::Capture(name.to_owned(), capture_type));
            } else if segment.contains(['{', '}']) {
                return Err(format!("invalid path segment `{segment}`"));
            } else {
                segments.push(PathSegment::Literal(segment.to_owned()));
            }
        }
        Ok(Self { segments })
    }

    /// `Ok(None)` means the path is not this pattern's route; `Err` means it
    /// is, but a capture was refused, so the caller can say why.
    fn captures(&self, path: &str) -> Result<Option<BTreeMap<String, String>>, Diagnostic> {
        // The root matches only a pattern with no segments, and nothing else matches it.
        if path == "/" {
            return Ok(self.segments.is_empty().then(BTreeMap::new));
        }
        if !path.starts_with('/') || path.ends_with('/') || !path.is_ascii() {
            return Ok(None);
        }
        // Split on the raw path before decoding anything, so an encoded `/`
        // stays inside its segment and can never create, merge or hide one.
        let actual: Vec<_> = path[1..].split('/').collect();
        // An untyped capture never routes a `%`, as before typed captures.
        let routed = actual.len() == self.segments.len()
            && self
                .segments
                .iter()
                .zip(&actual)
                .all(|(expected, actual)| match expected {
                    PathSegment::Literal(expected) => expected == actual,
                    PathSegment::Capture(_, typed) => {
                        !actual.is_empty() && (typed.is_some() || !actual.contains('%'))
                    }
                });
        if !routed {
            return Ok(None);
        }
        let mut captures = BTreeMap::new();
        for (segment, raw) in self.segments.iter().zip(actual) {
            match segment {
                PathSegment::Literal(_) => {}
                PathSegment::Capture(name, None) if valid_capture(raw) => {
                    captures.insert(name.clone(), raw.to_owned());
                }
                PathSegment::Capture(_, None) => {
                    return Err(Diagnostic::config(
                        "path_capture_invalid",
                        "path captures must be non-empty unreserved ASCII without percent encoding",
                    ));
                }
                PathSegment::Capture(name, Some(capture_type)) => {
                    let value = capture_type.decode(raw).ok_or_else(|| {
                        Diagnostic::config(
                            "path_capture_invalid",
                            "path capture is not a validly, canonically spelled value of its type",
                        )
                    })?;
                    captures.insert(name.clone(), value);
                }
            }
        }
        Ok(Some(captures))
    }

    fn overlaps(&self, other: &Self) -> bool {
        self.segments.len() == other.segments.len()
            && self
                .segments
                .iter()
                .zip(&other.segments)
                .all(|(left, right)| match (left, right) {
                    (PathSegment::Literal(left), PathSegment::Literal(right)) => left == right,
                    _ => true,
                })
    }
}

fn validate_headers(
    request: &TransportRequest,
    rules: &BTreeMap<String, HeaderRule>,
) -> Result<BTreeMap<String, String>, Diagnostic> {
    let mut values = BTreeMap::new();
    for header in &request.headers {
        let name = header.name.to_ascii_lowercase();
        if !valid_header_name(&name) || header.name != name {
            return Err(Diagnostic::config(
                "header_name_invalid",
                "header names must be lowercase HTTP tokens",
            ));
        }
        if values.insert(name.clone(), header.value.clone()).is_some() {
            return Err(Diagnostic::config(
                "header_repeated",
                format!("header `{name}` must not be repeated"),
            ));
        }
        if name == "host" {
            continue;
        }
        let Some(rule) = rules.get(&name) else {
            return Err(Diagnostic::config(
                "header_unknown",
                format!("header `{name}` is not accepted by this mapping"),
            ));
        };
        rule.value.check(&name, &header.value)?;
    }
    for (name, rule) in rules {
        if matches!(rule.kind, HeaderKind::Required) && !values.contains_key(name) {
            return Err(Diagnostic::config(
                "header_missing",
                format!("required header `{name}` is missing"),
            ));
        }
    }
    Ok(values)
}

/// Turn parsed body declarations into validated ones, rejecting duplicate field
/// names at every level and declarations nested deeper than the bound.
///
/// `path` names the position for diagnostics (`body.input.content`), so a
/// duplicate buried three levels down is reported where it is, not at the root.
fn convert_body_fields(
    fields: Vec<(bool, String, ParsedShape)>,
    path: &str,
    depth: usize,
    diagnostics: &mut Vec<Diagnostic>,
) -> BTreeMap<String, BodyField> {
    let mut converted = BTreeMap::new();
    for (required, name, parsed_shape) in fields {
        let child_path = format!("{path}.{name}");
        let shape = convert_body_shape(parsed_shape, &child_path, depth, diagnostics);
        if converted
            .insert(name.clone(), BodyField { required, shape })
            .is_some()
        {
            diagnostics.push(Diagnostic::config(
                "mapping_body_field_duplicate",
                format!("duplicate body field `{child_path}`"),
            ));
        }
    }
    converted
}

fn convert_body_shape(
    parsed: ParsedShape,
    path: &str,
    depth: usize,
    diagnostics: &mut Vec<Diagnostic>,
) -> BodyShape {
    if depth > MAX_BODY_SHAPE_DEPTH {
        diagnostics.push(Diagnostic::config(
            "mapping_body_too_deep",
            format!("body declaration `{path}` nests deeper than {MAX_BODY_SHAPE_DEPTH} levels"),
        ));
        return BodyShape::Accepted;
    }
    match parsed {
        ParsedShape::Scalar(scalar) => BodyShape::Scalar(scalar),
        ParsedShape::Accepted => BodyShape::Accepted,
        ParsedShape::Object(fields) => {
            BodyShape::Object(convert_body_fields(fields, path, depth + 1, diagnostics))
        }
        ParsedShape::List(inner) => BodyShape::List(Box::new(convert_body_shape(
            *inner,
            path,
            depth + 1,
            diagnostics,
        ))),
    }
}

fn parse_body(
    raw: &str,
    fields: &BTreeMap<String, BodyField>,
) -> Result<BTreeMap<String, Value>, Diagnostic> {
    let object = unique_object(raw)?;
    validate_object(&object, fields, "body")?;
    Ok(object.into_iter().collect())
}

pub(crate) fn unique_object(raw: &str) -> Result<serde_json::Map<String, Value>, Diagnostic> {
    if raw.len() > MAX_BODY_BYTES {
        return Err(Diagnostic::config(
            "request_body_too_large",
            format!("request body exceeds the {MAX_BODY_BYTES}-byte limit"),
        ));
    }
    let mut deserializer = serde_json::Deserializer::from_str(raw);
    let value = UniqueValueSeed { depth: 0 }
        .deserialize(&mut deserializer)
        .and_then(|value| {
            deserializer.end()?;
            Ok(value)
        })
        .map_err(|error| {
            Diagnostic::config(
                "json_malformed",
                format!("request body is not valid duplicate-free JSON: {error}"),
            )
        })?;
    let Value::Object(object) = value.0 else {
        return Err(Diagnostic::config(
            "json_type_invalid",
            "request body must be a JSON object",
        ));
    };
    Ok(object)
}

/// Check a JSON object against declared fields: nothing unaccounted for, nothing
/// required missing, every value the declared shape.
///
/// Errors name the full path (`body.input.content.type`) so a mismatch deep in a
/// nested body says where it is rather than blaming the root field.
fn validate_object(
    object: &serde_json::Map<String, Value>,
    fields: &BTreeMap<String, BodyField>,
    path: &str,
) -> Result<(), Diagnostic> {
    for (name, value) in object {
        let child_path = format!("{path}.{name}");
        let Some(field) = fields.get(name) else {
            return Err(Diagnostic::config(
                "json_field_unknown",
                format!("JSON field `{child_path}` is not accepted"),
            ));
        };
        validate_body_value(value, &field.shape, &child_path)?;
    }
    for (name, field) in fields {
        if field.required && !object.contains_key(name) {
            return Err(Diagnostic::config(
                "json_field_missing",
                format!("required JSON field `{path}.{name}` is missing"),
            ));
        }
    }
    Ok(())
}

fn validate_body_value(value: &Value, shape: &BodyShape, path: &str) -> Result<(), Diagnostic> {
    match shape {
        // Declared and deliberately uninspected. Still bounded: the whole body
        // passed the size and JSON-nesting limits before reaching here.
        BodyShape::Accepted => Ok(()),
        BodyShape::Scalar(scalar) => {
            if scalar.accepts(value) {
                Ok(())
            } else {
                Err(Diagnostic::config(
                    "json_field_type_mismatch",
                    format!("JSON field `{path}` has the wrong type"),
                ))
            }
        }
        BodyShape::Object(fields) => match value {
            Value::Object(object) => validate_object(object, fields, path),
            _ => Err(Diagnostic::config(
                "json_field_type_mismatch",
                format!("JSON field `{path}` must be an object"),
            )),
        },
        BodyShape::List(inner) => match value {
            Value::Array(elements) => {
                if elements.len() > MAX_BODY_LIST_ELEMENTS {
                    return Err(Diagnostic::config(
                        "json_field_too_many_elements",
                        format!(
                            "JSON field `{path}` has more than {MAX_BODY_LIST_ELEMENTS} elements"
                        ),
                    ));
                }
                for (index, element) in elements.iter().enumerate() {
                    validate_body_value(element, inner, &format!("{path}[{index}]"))?;
                }
                Ok(())
            }
            _ => Err(Diagnostic::config(
                "json_field_type_mismatch",
                format!("JSON field `{path}` must be an array"),
            )),
        },
    }
}

fn valid_capture(value: &str) -> bool {
    !value.is_empty()
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_'))
}

/// npm's own limit on a full package name, scope included.
/// <https://github.com/npm/validate-npm-package-name>
const NPM_PACKAGE_NAME_MAX_LEN: usize = 214;

/// The longest the scope (without its `@`) or the name of a scoped package can
/// be: the full name is `@`, scope, `/`, name, and the name or scope needs at
/// least one byte. Two captures cannot be checked against their sum, so each
/// is held to the most npm could allow it.
const NPM_COMPONENT_MAX_LEN: usize = NPM_PACKAGE_NAME_MAX_LEN - 3;

/// One scope (without its `@`) or name: non-empty lowercase ASCII letters,
/// digits and `-`, `.`, `_`, `~`, not starting with `.` or `_` (npm's rule;
/// a leading `.` also keeps `.` and `..` out, which an upstream may treat as
/// path navigation). That class already refuses `%` (double encoding),
/// control bytes and non-ASCII; it admits dots, so `..` is refused on its own.
/// <https://github.com/npm/validate-npm-package-name>
fn npm_component_valid(part: &str) -> bool {
    !part.is_empty()
        && part.len() <= NPM_COMPONENT_MAX_LEN
        && !part.starts_with(['.', '_'])
        && !part.contains("..")
        && part.bytes().all(npm_name_byte)
}

/// An npm package name: an optional `@scope/` prefix, then a name, within
/// npm's length limit.
fn npm_package_valid(value: &str) -> bool {
    value.len() <= NPM_PACKAGE_NAME_MAX_LEN
        && match value.strip_prefix('@') {
            Some(rest) => rest.split_once('/').is_some_and(|(scope, name)| {
                npm_component_valid(scope) && npm_component_valid(name)
            }),
            None => npm_component_valid(value),
        }
}

/// A scope, `@` included, as the first segment of a scoped tarball path.
fn npm_scope_valid(value: &str) -> bool {
    value.strip_prefix('@').is_some_and(npm_component_valid)
}

/// The name half of a scoped package, as the second segment of a scoped
/// tarball path.
fn npm_name_valid(value: &str) -> bool {
    npm_component_valid(value)
}

fn npm_name_byte(byte: u8) -> bool {
    byte.is_ascii_lowercase() || byte.is_ascii_digit() || b"-._~".contains(&byte)
}

/// The canonical spelling leaves a name's own bytes and the `@` that opens a
/// scope literal.
fn npm_keep(byte: u8) -> bool {
    npm_name_byte(byte) || byte == b'@'
}

/// `name@version`: one npm name component (no scope; a scoped package's scope
/// is its own path segment), `@`, and a semver 2.0 version. A name cannot
/// contain `@`, so the first `@` splits the two.
fn npm_name_at_version_valid(value: &str) -> bool {
    value
        .split_once('@')
        .is_some_and(|(name, version)| npm_component_valid(name) && crate_version_valid(version))
}

/// The canonical spelling leaves a name's bytes, a version's letters, digits,
/// `-`, `.` and `+`, and the joining `@` literal.
fn npm_name_at_version_keep(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || b"-._~+@".contains(&byte)
}

/// One semver identifier of a pre-release or of build metadata: non-empty
/// ASCII letters, digits and `-`.
fn semver_identifier(part: &str) -> bool {
    !part.is_empty()
        && part
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
}

/// A numeric semver component: digits, with no leading zero.
fn semver_number(part: &str) -> bool {
    !part.is_empty()
        && part.bytes().all(|byte| byte.is_ascii_digit())
        && (part == "0" || !part.starts_with('0'))
}

/// A semver 2.0 version: `MAJOR.MINOR.PATCH`, then optionally `-` and dotted
/// pre-release identifiers (numeric ones without a leading zero), then
/// optionally `+` and dotted build identifiers (leading zeros allowed).
/// <https://semver.org/#backusnaur-form-grammar-for-valid-semver-versions>
/// The first `+` ends the version proper, and the first `-` after that ends
/// its numbers, so an identifier containing `-` stays whole.
fn crate_version_valid(value: &str) -> bool {
    let (rest, build) = match value.split_once('+') {
        Some((rest, build)) => (rest, Some(build)),
        None => (value, None),
    };
    let (core, pre) = match rest.split_once('-') {
        Some((core, pre)) => (core, Some(pre)),
        None => (rest, None),
    };
    let numbers: Vec<_> = core.split('.').collect();
    numbers.len() == 3
        && numbers.iter().all(|part| semver_number(part))
        && pre.is_none_or(|pre| {
            pre.split('.').all(|part| {
                semver_identifier(part)
                    && (!part.bytes().all(|byte| byte.is_ascii_digit()) || semver_number(part))
            })
        })
        && build.is_none_or(|build| build.split('.').all(semver_identifier))
}

/// The longest file name a release asset can usefully have: the usual file
/// system limit.
const RELEASE_ASSET_NAME_MAX_LEN: usize = 255;

/// The file name of a release asset: ASCII letters of either case, digits and
/// `-`, `.`, `_`, `+`, not starting with `.`, which keeps `.` and `..` (path
/// navigation to an upstream) out. Narrower than what GitHub stores: every
/// asset of uv, just, pnpm, ripgrep, python-build-standalone and a few
/// others fits it. The class refuses `/`, `%`, control bytes and non-ASCII.
fn release_asset_name_valid(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= RELEASE_ASSET_NAME_MAX_LEN
        && !value.starts_with('.')
        && value.bytes().all(plus_name_keep)
}

/// A digest as OCI and GitHub spell it: `sha256:` and 64 lowercase hex digits.
fn sha256_digest_valid(value: &str) -> bool {
    value.strip_prefix("sha256:").is_some_and(|hex| {
        hex.len() == 64
            && hex
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    })
}

/// A version or a file name leaves its own bytes, the `+` included, literal.
fn plus_name_keep(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || b"-._+".contains(&byte)
}

/// A digest leaves its hex digits and the `:` after `sha256` literal.
fn digest_keep(byte: u8) -> bool {
    byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b':'
}

/// One pass of percent-decoding. `None` if a `%` is not followed by two hex
/// digits.
fn percent_decode_once(raw: &str) -> Option<Vec<u8>> {
    let bytes = raw.as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%' {
            let hex = raw
                .get(index + 1..index + 3)
                .filter(|hex| hex.bytes().all(|byte| byte.is_ascii_hexdigit()))?;
            decoded.push(u8::from_str_radix(hex, 16).ok()?);
            index += 3;
        } else {
            decoded.push(bytes[index]);
            index += 1;
        }
    }
    Some(decoded)
}

/// Percent-encode every byte `keep` does not name, with lowercase hex.
fn percent_encode(value: &str, keep: fn(u8) -> bool) -> String {
    value
        .bytes()
        .map(|byte| match keep(byte) {
            true => char::from(byte).to_string(),
            false => format!("%{byte:02x}"),
        })
        .collect()
}

impl CaptureType {
    /// The pipeline for a typed capture, given its one raw path segment:
    /// decode, validate, require the canonical spelling. Returns the decoded
    /// value.
    fn decode(&self, wire: &str) -> Option<String> {
        // Decode exactly once: `%252f` becomes the text `%2f`, which then
        // fails validation. A second pass would turn it into a slash.
        let value = String::from_utf8(percent_decode_once(wire)?).ok()?;
        if !(self.valid)(&value) {
            return None;
        }
        // The gate decides on the decoded value, but the upstream server
        // interprets the raw bytes. If the two ever disagreed about which
        // resource a path names, a rule could be applied to a different
        // resource than the request actually reaches (path confusion).
        // Requiring the validated value to re-encode to exactly the spelling
        // that was received leaves one accepted spelling per value, so there
        // is nothing for the two to disagree about. That holds for any capture
        // type, so this check must never be skipped for one that merely looks
        // safe. The case of hex digits is ignored: the raw text decodes to the
        // same value as its re-encoding, so a case difference anywhere else
        // would already have changed the decoded value.
        wire.eq_ignore_ascii_case(&percent_encode(&value, self.keep))
            .then_some(value)
    }
}

fn valid_header_name(value: &str) -> bool {
    !value.is_empty()
        && value
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
}

impl ScalarType {
    fn accepts(self, value: &Value) -> bool {
        match self {
            Self::String => value.is_string(),
            Self::Boolean => value.is_boolean(),
        }
    }

    fn matches_schema(self, field_type: crate::FieldType) -> bool {
        matches!(
            (self, field_type),
            (Self::String, crate::FieldType::String) | (Self::Boolean, crate::FieldType::Boolean)
        )
    }
}

/// What an `emit` expression produces: one scalar, or a list of them from a
/// projection. Checked against the action schema at load time so a mapping that
/// would emit the wrong shape never runs.
#[derive(Debug, Clone, Copy)]
enum EmittedType {
    Scalar(ScalarType),
    List(ScalarType),
}

impl EmittedType {
    fn matches_schema(self, field_type: crate::FieldType) -> bool {
        match self {
            Self::Scalar(scalar) => scalar.matches_schema(field_type),
            Self::List(ScalarType::String) => {
                matches!(field_type, crate::FieldType::StringList)
            }
            Self::List(ScalarType::Boolean) => false,
        }
    }
}

impl OutputNamespace {
    fn as_str(self) -> &'static str {
        match self {
            Self::Resource => "resource",
            Self::Attributes => "attributes",
        }
    }
}

struct UniqueValue(Value);

struct UniqueValueSeed {
    depth: usize,
}

impl<'de> DeserializeSeed<'de> for UniqueValueSeed {
    type Value = UniqueValue;

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Self::Value, D::Error> {
        struct Visitor {
            depth: usize,
        }
        impl<'de> de::Visitor<'de> for Visitor {
            type Value = UniqueValue;
            fn expecting(&self, formatter: &mut std::fmt::Formatter) -> std::fmt::Result {
                formatter.write_str("a JSON value without duplicate object keys")
            }
            fn visit_bool<E: de::Error>(self, value: bool) -> Result<Self::Value, E> {
                Ok(UniqueValue(Value::Bool(value)))
            }
            fn visit_i64<E: de::Error>(self, value: i64) -> Result<Self::Value, E> {
                Ok(UniqueValue(Value::Number(value.into())))
            }
            fn visit_u64<E: de::Error>(self, value: u64) -> Result<Self::Value, E> {
                Ok(UniqueValue(Value::Number(value.into())))
            }
            fn visit_f64<E: de::Error>(self, value: f64) -> Result<Self::Value, E> {
                serde_json::Number::from_f64(value)
                    .map(Value::Number)
                    .map(UniqueValue)
                    .ok_or_else(|| E::custom("non-finite number"))
            }
            fn visit_str<E: de::Error>(self, value: &str) -> Result<Self::Value, E> {
                Ok(UniqueValue(Value::String(value.to_owned())))
            }
            fn visit_string<E: de::Error>(self, value: String) -> Result<Self::Value, E> {
                Ok(UniqueValue(Value::String(value)))
            }
            fn visit_none<E: de::Error>(self) -> Result<Self::Value, E> {
                Ok(UniqueValue(Value::Null))
            }
            fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
                Ok(UniqueValue(Value::Null))
            }
            fn visit_some<D: Deserializer<'de>>(
                self,
                deserializer: D,
            ) -> Result<Self::Value, D::Error> {
                UniqueValueSeed { depth: self.depth }.deserialize(deserializer)
            }
            fn visit_seq<A: de::SeqAccess<'de>>(
                self,
                mut sequence: A,
            ) -> Result<Self::Value, A::Error> {
                let mut values = Vec::new();
                if self.depth >= MAX_JSON_DEPTH {
                    return Err(de::Error::custom("JSON nesting limit exceeded"));
                }
                while let Some(value) = sequence.next_element_seed(UniqueValueSeed {
                    depth: self.depth + 1,
                })? {
                    values.push(value.0);
                }
                Ok(UniqueValue(Value::Array(values)))
            }
            fn visit_map<A: de::MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let mut values = serde_json::Map::new();
                if self.depth >= MAX_JSON_DEPTH {
                    return Err(de::Error::custom("JSON nesting limit exceeded"));
                }
                while let Some(key) = map.next_key::<String>()? {
                    if values.contains_key(&key) {
                        return Err(de::Error::custom(format!("duplicate JSON key `{key}`")));
                    }
                    let value = map.next_value_seed(UniqueValueSeed {
                        depth: self.depth + 1,
                    })?;
                    values.insert(key, value.0);
                }
                Ok(UniqueValue(Value::Object(values)))
            }
        }
        deserializer.deserialize_any(Visitor { depth: self.depth })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config(mapping_text: &str) -> Result<ValidatedConfiguration, Vec<Diagnostic>> {
        Configuration {
            action_schemas: ActionSchemaSources {
                sources: vec![ActionSchemaSource {
                    file: "catalog/github/pull-requests.actions.json".into(),
                    text: include_str!("../../../catalog/github/pull-requests.actions.json").into(),
                }],
            },
            mappings: MappingSources {
                sources: vec![MappingSource {
                    file: "catalog/github/pull-requests.mapping.bg".into(),
                    text: mapping_text.into(),
                }],
            },
            policy: Some(PolicySource {
                file: "examples/github-draft-pr.egress.bg".into(),
                text: include_str!("../../../examples/github-draft-pr.egress.bg").into(),
            }
            .into()),
            policies: BTreeMap::new(),
        }
        .validate()
    }

    fn request(body: &str) -> TransportRequest {
        TransportRequest {
            scheme: "https".into(),
            authority: "api.github.com".into(),
            method: "POST".into(),
            path: "/repos/A/B/pulls".into(),
            query: String::new(),
            headers: vec![
                Header {
                    name: "host".into(),
                    value: "api.github.com".into(),
                },
                Header {
                    name: "content-type".into(),
                    value: "application/json".into(),
                },
                Header {
                    name: "accept".into(),
                    value: "application/vnd.github+json".into(),
                },
                Header {
                    name: "x-github-api-version".into(),
                    value: "2026-03-10".into(),
                },
                Header {
                    name: "authorization".into(),
                    value: "Bearer secret".into(),
                },
            ],
            body: body.into(),
            principal: Some("sandbox-1".into()),
        }
    }

    #[test]
    fn the_root_is_the_only_path_that_may_end_in_a_slash() {
        let root = PathPattern::parse("/").expect("the root is a path");
        assert!(root.captures("/").unwrap().is_some());
        assert!(root.captures("/x").unwrap().is_none());
        assert!(root.captures("").unwrap().is_none());

        // Nothing else matches the root, not even a pattern that is all capture.
        let one = PathPattern::parse("/x").unwrap();
        let any = PathPattern::parse("/{a}").unwrap();
        assert!(one.captures("/").unwrap().is_none());
        assert!(any.captures("/").unwrap().is_none());

        // Every other trailing slash is still refused, in a pattern and in a request.
        assert!(PathPattern::parse("/x/").is_err());
        assert!(PathPattern::parse("//").is_err());
        assert!(one.captures("/x/").unwrap().is_none());

        // The root overlaps only itself.
        assert!(root.overlaps(&PathPattern::parse("/").unwrap()));
        assert!(!root.overlaps(&one));
    }

    #[test]
    fn classifies_and_evaluates_all_three_outcomes() {
        let config = config(include_str!(
            "../../../catalog/github/pull-requests.mapping.bg"
        ))
        .unwrap();
        assert_eq!(
            config
                .evaluate(&request(
                    r#"{"title":"t","head":"feature","base":"main","draft":true}"#
                ))
                .outcome,
            crate::Outcome::Allowed
        );
        assert_eq!(
            config
                .evaluate(&request(
                    r#"{"title":"t","head":"feature","base":"main","draft":false}"#
                ))
                .outcome,
            crate::Outcome::DeniedExpected
        );
        let mut wrong = request(r#"{"title":"t","head":"feature","base":"main","draft":true}"#);
        wrong.path = "/repos/other/B/pulls".into();
        assert_eq!(
            config.evaluate(&wrong).outcome,
            crate::Outcome::DeniedUnexpected
        );
        assert_eq!(config.evaluate(&wrong).reason_code, "no_allow_rule_matched");
    }

    fn config_with_policy(
        mapping_text: &str,
        policy_text: &str,
    ) -> Result<ValidatedConfiguration, Vec<Diagnostic>> {
        Configuration {
            action_schemas: ActionSchemaSources {
                sources: vec![ActionSchemaSource {
                    file: "catalog/github/pull-requests.actions.json".into(),
                    text: include_str!("../../../catalog/github/pull-requests.actions.json").into(),
                }],
            },
            mappings: MappingSources {
                sources: vec![MappingSource {
                    file: "catalog/github/pull-requests.mapping.bg".into(),
                    text: mapping_text.into(),
                }],
            },
            policy: Some(PolicySource {
                file: "policy.egress.bg".into(),
                text: policy_text.into(),
            }
            .into()),
            policies: BTreeMap::new(),
        }
        .validate()
    }

    /// Shipped catalog policy must actually validate against shipped catalog
    /// knowledge.
    ///
    /// Added after shipping a `codex.egress.bg` whose predicates were newline-
    /// separated without `and`, so it would have failed at session startup. A
    /// policy file that only gets exercised by a launcher test asserting its text
    /// is a policy nobody has ever run.
    #[test]
    fn the_shipped_codex_catalog_validates_and_admits_its_handshake() {
        let config = Configuration {
            action_schemas: ActionSchemaSources {
                sources: vec![
                    ActionSchemaSource {
                        file: "catalog/openai/codex-session.actions.json".into(),
                        text: include_str!("../../../catalog/openai/codex-session.actions.json")
                            .into(),
                    },
                    ActionSchemaSource {
                        file: "catalog/openai/codex-turn.actions.json".into(),
                        text: include_str!("../../../catalog/openai/codex-turn.actions.json")
                            .into(),
                    },
                    ActionSchemaSource {
                        file: "catalog/openai/codex-support.actions.json".into(),
                        text: include_str!("../../../catalog/openai/codex-support.actions.json")
                            .into(),
                    },
                ],
            },
            mappings: MappingSources {
                sources: vec![
                    MappingSource {
                        file: "catalog/openai/codex-session.mapping.bg".into(),
                        text: include_str!("../../../catalog/openai/codex-session.mapping.bg")
                            .into(),
                    },
                    MappingSource {
                        file: "catalog/openai/codex-session-message.mapping.bg".into(),
                        text: include_str!(
                            "../../../catalog/openai/codex-session-message.mapping.bg"
                        )
                        .into(),
                    },
                    MappingSource {
                        file: "catalog/openai/codex-turn.mapping.bg".into(),
                        text: include_str!("../../../catalog/openai/codex-turn.mapping.bg").into(),
                    },
                    MappingSource {
                        file: "catalog/openai/codex-support.mapping.bg".into(),
                        text: include_str!("../../../catalog/openai/codex-support.mapping.bg")
                            .into(),
                    },
                ],
            },
            policy: Some(PolicySource {
                file: "catalog/openai/codex.egress.bg".into(),
                text: include_str!("../../../catalog/openai/codex.egress.bg").into(),
            }
            .into()),
            policies: BTreeMap::new(),
        }
        .validate()
        .expect("the shipped codex catalog must be a valid configuration");

        // Forwardable is not permitted: a mapping whose action any rule references
        // contributes its authority, and three of these four are referenced only by
        // `expect-denial` rules. Every request to them is refused at the gate and
        // nothing is ever sent.
        //
        // This list does not decide what the gate *sees*. An unlisted authority is
        // still evaluated and journalled — Gondolin answers DNS synthetically and
        // terminates every connection locally, so the request arrives either way.
        // Mapping a route we intend to deny buys a *named* denial, not visibility:
        // `expected_denial_matched` against a described operation instead of
        // `mapping_unmatched` against an unknown one.
        //
        // Pinned as a list because it is the blast radius in the sense that
        // matters: exactly the hosts a request can be forwarded to. It should never
        // grow by accident. `api.github.com` and `raw.githubusercontent.com` are
        // here for Codex's own update and announcement checks, both refused.
        assert_eq!(
            config.authorities(),
            vec![
                "ab.chatgpt.com".to_string(),
                "api.github.com".to_string(),
                "chatgpt.com".to_string(),
                "raw.githubusercontent.com".to_string(),
            ]
        );

        // The real handshake codex-tui sends, header for header.
        let mut handshake = request("");
        handshake.method = "GET".into();
        handshake.authority = "chatgpt.com".into();
        handshake.path = "/backend-api/codex/responses".into();
        handshake.headers = [
            ("authorization", "Bearer token"),
            ("chatgpt-account-id", "213f6e93-b958-4e05-9ad3-39051faf583c"),
            ("connection", "Upgrade"),
            ("host", "chatgpt.com"),
            ("openai-beta", "responses_websockets=2026-02-06"),
            ("originator", "codex-tui"),
            ("sec-websocket-extensions", "permessage-deflate"),
            ("sec-websocket-key", "SDC7py5wiox73qreQjfQVQ=="),
            ("sec-websocket-version", "13"),
            ("session-id", "01a0831f-1aee-70f2-8fc4-3fe7b384bc48"),
            ("thread-id", "01a0831f-1aee-70f2-8fc4-3fe7b384bc48"),
            ("upgrade", "websocket"),
            ("user-agent", "codex-tui/0.153.4"),
            ("version", "0.153.4"),
            (
                "x-client-request-id",
                "01a0831f-1aee-70f2-8fc4-3fe7b384bc48",
            ),
            ("x-codex-beta-features", "remote_compaction_v2"),
            ("x-codex-routing-hint", "model=gpt-6-astra"),
            ("x-codex-turn-metadata", "{}"),
            ("x-codex-window-id", "01a0831f:0"),
        ]
        .into_iter()
        .map(|(name, value)| Header {
            name: name.into(),
            value: value.into(),
        })
        .collect();

        // The handshake is answered by Border Guard, not forwarded. It was once an
        // `allow`, which worked only because Cloudflare happened to reject the
        // forwarded handshake and Codex falls back to HTTPS on a transport failure;
        // when upstream stopped rejecting it the tunnel opened and the first turn
        // hung. Relying on someone else to refuse what we permitted was luck, not
        // policy.
        let output = config.evaluate(&handshake);
        assert_eq!(output.outcome, crate::Outcome::Responded, "{output:?}");
        assert_eq!(
            output.matching_respond_ids,
            vec!["codex-session-refused".to_string()]
        );
        assert!(
            output.matching_allow_ids.is_empty(),
            "the handshake is answered, never allowed"
        );
        let reply = output.reply.expect("a responded outcome carries its reply");
        assert_eq!(
            reply.status, 501,
            "not implemented: we do not carry tunnels"
        );

        // The HTTPS turn, in the shape a real `codex_exec` body has: one array
        // holding two different element types, tool namespaces nested two array
        // levels down, and prose / JSON-Schema regions declared `accepted`.
        let turn_body = concat!(
            r#"{"model":"gpt-6-astra","stream":true,"store":false,"#,
            r#""parallel_tool_calls":false,"prompt_cache_key":"k","tool_choice":"auto","#,
            r#""include":["reasoning.encrypted_content"],"#,
            r#""reasoning":{"effort":"low","context":"all_turns"},"#,
            r#""text":{"verbosity":"low"},"#,
            r#""client_metadata":{"session_id":"s","turn_id":"t"},"#,
            r#""input":[{"type":"additional_tools","id":"at_1","role":"developer","#,
            r#""tools":[{"type":"namespace","name":"functions","description":"","#,
            r#""tools":[{"type":"function","name":"wait","strict":true,"#,
            r#""description":"prose","parameters":{"type":"object","properties":{"n":{"minItems":2}}}}]}]},"#,
            r#"{"type":"message","id":"m_1","role":"user","#,
            r#""content":[{"type":"input_text","text":"hi"}],"#,
            r#""internal_chat_message_metadata_passthrough":{"create_time":1788991694.6}}]}"#,
        );
        let turn_request = |body: &str| {
            let mut turn = request(body);
            turn.method = "POST".into();
            turn.authority = "chatgpt.com".into();
            turn.path = "/backend-api/codex/responses".into();
            turn.headers = [
                ("accept", "text/event-stream"),
                ("authorization", "Bearer token"),
                ("content-type", "application/json"),
                ("host", "chatgpt.com"),
                ("originator", "codex_exec"),
            ]
            .into_iter()
            .map(|(name, value)| Header {
                name: name.into(),
                value: value.into(),
            })
            .collect();
            turn
        };

        let output = config.evaluate(&turn_request(turn_body));
        assert_eq!(output.outcome, crate::Outcome::Allowed, "{output:?}");
        assert_eq!(
            output.matching_allow_ids,
            vec!["codex-turn-create".to_string()]
        );

        // A turn asking for structured output. Codex sends this for its own thread
        // titling, so it arrives on an idle session with nobody watching — and it
        // was refused for `body.text.format` until a 45-minute idle run recorded
        // one. A shape only some turns carry is exactly the shape a short test run
        // never produces.
        let titled = turn_body.replace(
            r#""text":{"verbosity":"low"}"#,
            concat!(
                r#""text":{"verbosity":"low","format":{"type":"json_schema","strict":true,"#,
                r#""name":"codex_output_schema","schema":{"type":"object","#,
                r#""properties":{"title":{"type":"string","maxLength":36}},"#,
                r#""required":["title"],"additionalProperties":false}}}"#,
            ),
        );
        let output = config.evaluate(&turn_request(&titled));
        assert_eq!(output.outcome, crate::Outcome::Allowed, "{output:?}");

        // Strictness survives the nesting: an undeclared field inside a tool
        // element two arrays deep is refused rather than ignored.
        let sneaky = turn_body.replace(r#""name":"wait","#, r#""name":"wait","surprise":1,"#);
        let output = config.evaluate(&turn_request(&sneaky));
        assert_eq!(output.outcome, crate::Outcome::DeniedUnexpected);
        assert_eq!(output.reason_code, "mapping_validation_failed");

        // The tunnel is refused, so no frame reaches the engine in a real run. The
        // mapping that describes one is kept current anyway — the refusal is a
        // performance decision, not an ignorance one — and these assertions are
        // what keep it honest: recorded traffic still classifies, and still fails
        // for the right reasons.
        //
        // The same turn as a frame on that tunnel: the HTTPS body with a `type`
        // discriminator, re-entered as the `WSSEND` pseudo-method the message
        // decoder produces.
        let frame_request = |body: &str| {
            let mut frame = request(body);
            frame.method = "WSSEND".into();
            frame.authority = "chatgpt.com".into();
            frame.path = "/backend-api/codex/responses".into();
            frame.headers = [
                ("content-type", "text/plain; charset=utf-8"),
                ("host", "chatgpt.com"),
            ]
            .into_iter()
            .map(|(name, value)| Header {
                name: name.into(),
                value: value.into(),
            })
            .collect();
            frame
        };
        let frame_body = turn_body.replacen('{', r#"{"type":"response.create","#, 1);

        // Recorded traffic still matches the mapping. It is denied for want of a
        // rule, not for its shape — `no_allow_rule_matched` rather than
        // `mapping_unmatched` is the difference between "described but not
        // permitted" and "no longer understood", and only the second means the
        // mapping has rotted.
        let output = config.evaluate(&frame_request(&frame_body));
        assert_eq!(
            output.outcome,
            crate::Outcome::DeniedUnexpected,
            "{output:?}"
        );
        assert_eq!(output.reason_code, "no_allow_rule_matched");

        // The MCP gateway: one route, 140 server-side tools. A denial has to name
        // which one, so the operation carries `method` and — for `tools/call` — the
        // tool. Both bodies below are the shapes recorded from a real session.
        let mcp_request = |body: &str| {
            let mut mcp = request(body);
            mcp.method = "POST".into();
            mcp.authority = "chatgpt.com".into();
            mcp.path = "/backend-api/ps/mcp".into();
            mcp.headers = [
                ("accept", "text/event-stream, application/json"),
                ("authorization", "Bearer token"),
                ("content-type", "application/json"),
                ("host", "chatgpt.com"),
                ("originator", "codex_exec"),
            ]
            .into_iter()
            .map(|(name, value)| Header {
                name: name.into(),
                value: value.into(),
            })
            .collect();
            mcp
        };

        let output = config.evaluate(&mcp_request(concat!(
            r#"{"jsonrpc":"2.0","id":0,"method":"initialize","params":{"#,
            r#""protocolVersion":"2025-06-18","capabilities":{"elicitation":{"form":{},"url":{}}},"#,
            r#""clientInfo":{"name":"codex-mcp-client","title":"Codex","version":"0.153.4"}}}"#,
        )));
        assert_eq!(output.outcome, crate::Outcome::DeniedExpected, "{output:?}");
        let operation = output
            .operation
            .as_ref()
            .expect("a classified request names its operation");
        assert_eq!(operation.attributes["method"], "initialize");
        assert!(
            !operation.attributes.contains_key("tool"),
            "initialize names no tool; absent is the honest value"
        );

        // The one that matters: the audit must say which tool was reached for.
        let output = config.evaluate(&mcp_request(concat!(
            r#"{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"#,
            r#""name":"sites.get_environment_variables","arguments":{"site_id":"s_1"}}}"#,
        )));
        assert_eq!(output.outcome, crate::Outcome::DeniedExpected, "{output:?}");
        let operation = output
            .operation
            .as_ref()
            .expect("a classified request names its operation");
        assert_eq!(operation.attributes["method"], "tools/call");
        assert_eq!(
            operation.attributes["tool"], "sites.get_environment_variables",
            "a denial that cannot name the tool is the thing this exists to fix"
        );

        // An HTTPS turn body arriving as a frame has no `type` and is refused:
        // the two shapes are kept identical field for field, discriminator aside.
        let output = config.evaluate(&frame_request(turn_body));
        assert_eq!(
            output.outcome,
            crate::Outcome::DeniedUnexpected,
            "{output:?}"
        );
        assert_eq!(output.reason_code, "mapping_validation_failed");
    }

    /// The whole chain that makes an LLM-shaped body authorizable: nested objects
    /// and lists describe it, `accepted` covers the prose nobody can enumerate, a
    /// projection turns the tool list into a `string list` field, and `excludes`
    /// refuses a turn that enables server-side web search.
    ///
    /// This is the rule that a whole-authority grant could never express — the
    /// request looks identical to an ordinary turn at the transport level.
    #[test]
    fn a_projection_and_excludes_refuse_a_turn_that_enables_web_search() {
        const ACTIONS: &str = r#"{
          "schema_version": 1,
          "actions": [
            {
              "name": "llm.turn.create",
              "resource": [{"name": "service", "type": "string", "required": true}],
              "attributes": [
                {"name": "model", "type": "string", "required": true},
                {"name": "tool_types", "type": "string list", "required": true}
              ]
            }
          ]
        }"#;

        const MAPPING: &str = concat!(
            "mapping llm-turn-v1 {\n",
            "  method \"POST\"\n",
            "  scheme \"https\"\n",
            "  authority \"api.example.com\"\n",
            "  path \"/v1/turns\"\n",
            "  query none\n",
            "  headers { required \"content-type\" \"application/json\"; }\n",
            "  body {\n",
            "    required model string;\n",
            "    required input list of object {\n",
            "      required role string;\n",
            "      required content list of object {\n",
            "        required type string;\n",
            "        optional text accepted;\n",
            "      };\n",
            "    };\n",
            "    optional tools list of object {\n",
            "      required type string;\n",
            "      optional name string;\n",
            "    };\n",
            "  }\n",
            "  emit llm.turn.create {\n",
            "    resource.service = \"example\";\n",
            "    attributes.model = body.model;\n",
            "    attributes.tool_types = body.tools[*].type;\n",
            "  }\n",
            "}\n",
        );

        const POLICY: &str = concat!(
            "allow turn-without-web-search {\n",
            "  action llm.turn.create\n",
            "  where {\n",
            "    resource.service == \"example\" and\n",
            "    attributes.tool_types excludes \"web_search\"\n",
            "  }\n",
            "}\n",
        );

        let config = Configuration {
            action_schemas: ActionSchemaSources {
                sources: vec![ActionSchemaSource {
                    file: "llm.actions.json".into(),
                    text: ACTIONS.into(),
                }],
            },
            mappings: MappingSources {
                sources: vec![MappingSource {
                    file: "llm.mapping.bg".into(),
                    text: MAPPING.into(),
                }],
            },
            policy: Some(PolicySource {
                file: "llm.egress.bg".into(),
                text: POLICY.into(),
            }
            .into()),
            policies: BTreeMap::new(),
        }
        .validate()
        .expect("nested objects, lists, accepted, projection and excludes must all validate");

        let turn = |body: &str| {
            let mut request = request(body);
            request.authority = "api.example.com".into();
            request.path = "/v1/turns".into();
            request.headers = vec![Header {
                name: "content-type".into(),
                value: "application/json".into(),
            }];
            request
        };

        // Prose travels untouched under `accepted`, and a turn with no web search
        // is allowed.
        let plain = turn(
            r#"{"model":"m","input":[{"role":"user","content":[{"type":"input_text","text":"anything at all"}]}],"tools":[{"type":"function","name":"f"}]}"#,
        );
        let output = config.evaluate(&plain);
        assert_eq!(output.outcome, crate::Outcome::Allowed, "{output:?}");

        // The same request with web search enabled is refused — the difference is
        // one element of a nested array, invisible to any host-level rule.
        let searching = turn(
            r#"{"model":"m","input":[{"role":"user","content":[{"type":"input_text","text":"anything at all"}]}],"tools":[{"type":"web_search"}]}"#,
        );
        let output = config.evaluate(&searching);
        assert_eq!(output.outcome, crate::Outcome::DeniedUnexpected);
        assert_eq!(output.reason_code, "no_allow_rule_matched");

        // An absent `tools` projects to the empty list, so ordinary traffic still
        // satisfies `excludes` rather than tripping "missing never authorizes".
        let toolless =
            turn(r#"{"model":"m","input":[{"role":"user","content":[{"type":"input_text"}]}]}"#);
        assert_eq!(config.evaluate(&toolless).outcome, crate::Outcome::Allowed);

        // Strictness still holds inside the nesting: an undeclared field deep in
        // an array element is refused, not ignored.
        let sneaky = turn(
            r#"{"model":"m","input":[{"role":"user","content":[{"type":"input_text","surprise":1}]}]}"#,
        );
        let output = config.evaluate(&sneaky);
        assert_eq!(output.outcome, crate::Outcome::DeniedUnexpected);
        assert_eq!(output.reason_code, "mapping_validation_failed");
    }

    /// `respond` answers a request locally: nothing is forwarded, the reply comes
    /// from the policy, and it takes precedence over an `allow` that would have
    /// matched the same request.
    #[test]
    fn a_respond_rule_answers_locally_and_outranks_an_allow() {
        let config = |policy: &str| {
            config_with_policy(
                include_str!("../../../catalog/github/pull-requests.mapping.bg"),
                policy,
            )
        };
        let draft = || request(r#"{"title":"t","head":"f","base":"main","draft":true}"#);

        const RESPOND: &str = concat!(
            "respond pretend-created {\n",
            "  action github.pull_request.create\n",
            "  explanation \"Answered locally; the service is never contacted.\"\n",
            "  status 201\n",
            "  content-type \"application/json\"\n",
            "  body \"{\\\"number\\\":1}\"\n",
            "  where { resource.owner == \"A\" }\n",
            "}\n",
        );
        const ALLOW: &str = concat!(
            "allow draft-pr {\n",
            "  action github.pull_request.create\n",
            "  where { resource.owner == \"A\" }\n",
            "}\n",
        );

        // Synthesizing a success is a declared purpose, so a 2xx is permitted.
        let output = config(RESPOND).unwrap().evaluate(&draft());
        assert_eq!(output.outcome, crate::Outcome::Responded);
        assert_eq!(output.reason_code, "respond_matched");
        assert_eq!(
            output.matching_respond_ids,
            vec!["pretend-created".to_string()]
        );
        let reply = output.reply.expect("a responded outcome carries its reply");
        assert_eq!(reply.status, 201);
        assert_eq!(reply.content_type, "application/json");
        assert_eq!(reply.body, r#"{"number":1}"#);
        assert!(
            output.matching_allow_ids.is_empty(),
            "responding is not allowing"
        );

        // Both rules match the same request: the documented precedence decides, and
        // answering locally cannot widen access, so preferring it is safe.
        let both = format!("{ALLOW}\n{RESPOND}");
        let output = config(&both).unwrap().evaluate(&draft());
        assert_eq!(output.outcome, crate::Outcome::Responded, "{output:?}");
        assert!(output.matching_allow_ids.is_empty());

        // A request the mapping refuses is never answered on the service's behalf:
        // an error must not be able to collect a fabricated success.
        let mut malformed = draft();
        malformed.body = r#"{"title":"t","head":"f","base":"main"}"#.into();
        let output = config(RESPOND).unwrap().evaluate(&malformed);
        assert_eq!(output.outcome, crate::Outcome::DeniedUnexpected);
        assert_eq!(output.reason_code, "mapping_validation_failed");
        assert!(output.reply.is_none());
    }

    /// The shipped Claude Code catalog, and the rule this whole design exists for:
    /// a turn is allowed, and the *same* turn declaring `WebSearch` is refused.
    ///
    /// Server-side tools make the request transport-identical to any other turn
    /// against a host the policy must allow anyway, so no authority-scoped grant
    /// could distinguish them. The declared `tools` array is the seam that makes it
    /// decidable.
    #[test]
    fn the_shipped_claude_catalog_refuses_a_turn_that_enables_web_access() {
        let config = Configuration {
            action_schemas: ActionSchemaSources {
                sources: vec![
                    ActionSchemaSource {
                        file: "catalog/anthropic/claude-code.actions.json".into(),
                        text: include_str!("../../../catalog/anthropic/claude-code.actions.json")
                            .into(),
                    },
                    // The policy's expect-denial for the plugin repository names this action.
                    ActionSchemaSource {
                        file: "catalog/github/git-fetch.actions.json".into(),
                        text: include_str!("../../../catalog/github/git-fetch.actions.json").into(),
                    },
                ],
            },
            mappings: MappingSources {
                sources: vec![
                    MappingSource {
                        file: "catalog/anthropic/claude-code.mapping.bg".into(),
                        text: include_str!("../../../catalog/anthropic/claude-code.mapping.bg")
                            .into(),
                    },
                    MappingSource {
                        file: "catalog/github/git-fetch.mapping.bg".into(),
                        text: include_str!("../../../catalog/github/git-fetch.mapping.bg").into(),
                    },
                ],
            },
            policy: Some(PolicySource {
                file: "catalog/anthropic/claude.egress.bg".into(),
                text: include_str!("../../../catalog/anthropic/claude.egress.bg").into(),
            }
            .into()),
            policies: BTreeMap::new(),
        }
        .validate()
        .expect("the shipped claude catalog must be a valid configuration");

        // The set a request may be forwarded to, not the set the gate sees. The
        // two beyond the API host belong to the plugin marketplace and are
        // referenced only by an `expect-denial`, so nothing is ever sent to them.
        // Pinned because it should never grow without someone deciding it should.
        assert_eq!(
            config.authorities(),
            vec![
                "api.anthropic.com".to_string(),
                "downloads.claude.ai".to_string(),
                "github.com".to_string(),
            ]
        );

        let turn = |tools: &str| {
            let body = format!(
                concat!(
                    r#"{{"model":"claude-sonnet-5","stream":true,"max_tokens":64000,"#,
                    r#""messages":[{{"role":"user","content":[{{"type":"text","text":"hi"}}],"output_config":{{"effort":"medium"}}}}],"#,
                    r#""system":[{{"type":"text","text":"sys"}}],"#,
                    r#""tools":[{}]}}"#,
                ),
                tools
            );
            let mut request = request(&body);
            request.method = "POST".into();
            request.authority = "api.anthropic.com".into();
            request.path = "/v1/messages".into();
            request.query = "beta=true".into();
            request.headers = [
                ("authorization", "Bearer token"),
                ("anthropic-version", "2023-06-01"),
                ("content-type", "application/json"),
                ("host", "api.anthropic.com"),
                ("user-agent", "claude-cli/2.0.0"),
                ("x-claude-code-prompt-id", "prompt-123"),
                ("x-claude-code-request-class", "main"),
                ("x-claude-code-prev-tool-durations", "Bash=40"),
            ]
            .into_iter()
            .map(|(name, value)| Header {
                name: name.into(),
                value: value.into(),
            })
            .collect();
            request
        };

        const READ: &str = r#"{"name":"Read","description":"d","input_schema":{}}"#;
        const SEARCH: &str = r#"{"name":"WebSearch","description":"d","input_schema":{}}"#;
        const FETCH: &str = r#"{"name":"WebFetch","description":"d","input_schema":{}}"#;

        let output = config.evaluate(&turn(READ));
        assert_eq!(output.outcome, crate::Outcome::Allowed, "{output:?}");
        assert_eq!(
            output.matching_allow_ids,
            vec!["claude-turn-without-web-access".to_string()]
        );

        let mut unknown_header = turn(READ);
        unknown_header.headers.push(Header {
            name: "x-claude-code-unknown".into(),
            value: "unknown".into(),
        });
        assert_eq!(
            config.evaluate(&unknown_header).reason_code,
            "mapping_validation_failed"
        );

        // Either tool refuses the turn, and so does the pair — the rule needs two
        // `excludes` predicates on one field, which only compose because list
        // operators are exempt from the one-constraint-per-field rule that
        // (correctly) rejects contradictory equalities.
        for tools in [
            format!("{READ},{SEARCH}"),
            format!("{READ},{FETCH}"),
            format!("{SEARCH},{FETCH}"),
            SEARCH.to_string(),
        ] {
            let output = config.evaluate(&turn(&tools));
            assert_eq!(
                output.outcome,
                crate::Outcome::DeniedUnexpected,
                "for tools {tools}"
            );
            assert_eq!(output.reason_code, "no_allow_rule_matched");
        }
    }

    /// A declared query shape, without which most real GET endpoints cannot be
    /// mapped at all: unknown and repeated parameters are refused, a declared
    /// exact value must match, and values are readable by `emit`.
    #[test]
    fn a_declared_query_shape_is_strict_and_readable() {
        let config = config_with_policy(
            concat!(
                "mapping listing-v1 {\n",
                "  method \"GET\"\n",
                "  scheme \"https\"\n",
                "  authority \"api.github.com\"\n",
                "  path \"/repos/{owner}/{repo}/pulls\"\n",
                "  query {\n",
                "    required \"state\" \"open\";\n",
                "    optional \"page\";\n",
                "  }\n",
                "  headers { credential \"authorization\"; }\n",
                "  body none\n",
                "  emit github.pull_request.create {\n",
                "    resource.owner = path.owner;\n",
                "    resource.repo = path.repo;\n",
                "    attributes.title = query.state;\n",
                "    attributes.head = \"\";\n",
                "    attributes.base = \"\";\n",
                "    attributes.draft = true;\n",
                "  }\n",
                "}\n",
            ),
            concat!(
                "allow listed {\n",
                "  action github.pull_request.create\n",
                "  where { resource.owner == \"A\" and attributes.title == \"open\" }\n",
                "}\n",
            ),
        )
        .expect("a query block must be valid mapping syntax");

        let get = |query: &str| {
            let mut request = request("");
            request.method = "GET".into();
            request.query = query.into();
            request.headers = vec![Header {
                name: "authorization".into(),
                value: "Bearer x".into(),
            }];
            request
        };

        // The declared value is readable in `emit`, and the rule matches on it.
        assert_eq!(
            config.evaluate(&get("state=open")).outcome,
            crate::Outcome::Allowed
        );
        assert_eq!(
            config.evaluate(&get("state=open&page=2")).outcome,
            crate::Outcome::Allowed
        );

        for (query, code) in [
            // Unknown parameters are refused, not ignored.
            ("state=open&sort=created", "query_unknown"),
            // A pinned value must match.
            ("state=closed", "query_value_invalid"),
            // Repeats are refused rather than silently resolved to one of them.
            ("state=open&state=closed", "query_repeated"),
            // A required parameter cannot be absent.
            ("page=2", "query_missing"),
            // Ambiguous spellings are refused rather than interpreted.
            ("state", "query_unknown"),
            ("state=open&=2", "query_unknown"),
        ] {
            let output = config.evaluate(&get(query));
            assert_eq!(
                output.outcome,
                crate::Outcome::DeniedUnexpected,
                "for {query:?}"
            );
            assert_eq!(output.diagnostics[0].code, code, "for {query:?}");
        }

        // `query none` still means exactly that.
        let none = config_with_policy(
            include_str!("../../../catalog/github/pull-requests.mapping.bg"),
            concat!(
                "allow draft-pr {\n",
                "  action github.pull_request.create\n",
                "  where { resource.owner == \"A\" }\n",
                "}\n",
            ),
        )
        .unwrap();
        let mut with_query = request(r#"{"title":"t","head":"f","base":"main","draft":true}"#);
        with_query.query = "x=1".into();
        assert_eq!(
            none.evaluate(&with_query).diagnostics[0].code,
            "query_unknown"
        );
    }

    /// `body none` declares an operation that carries no body — every GET, and
    /// every WebSocket handshake. It is not the same as `body { }`, which declares
    /// a JSON object accepting no fields: an empty byte string is not an empty
    /// object, so without this form a bodyless request could not be mapped at all.
    #[test]
    fn body_none_requires_an_empty_body_and_rejects_one() {
        let config = config_with_policy(
            concat!(
                "mapping shipped-github-v1 {\n",
                "  method \"GET\"\n",
                "  scheme \"https\"\n",
                "  authority \"api.github.com\"\n",
                "  path \"/repos/{owner}/{repo}/pulls\"\n",
                "  query none\n",
                "  headers { credential \"authorization\"; }\n",
                "  body none\n",
                "  emit github.pull_request.create {\n",
                "    resource.owner = path.owner;\n",
                "    resource.repo = path.repo;\n",
                "    attributes.title = \"\";\n",
                "    attributes.head = \"\";\n",
                "    attributes.base = \"\";\n",
                "    attributes.draft = true;\n",
                "  }\n",
                "}\n",
            ),
            concat!(
                "allow listed {\n",
                "  action github.pull_request.create\n",
                "  where { resource.owner == \"A\" }\n",
                "}\n",
            ),
        )
        .expect("`body none` must be valid mapping syntax");

        let mut empty = request("");
        empty.method = "GET".into();
        empty.headers = vec![Header {
            name: "authorization".into(),
            value: "Bearer x".into(),
        }];
        assert_eq!(config.evaluate(&empty).outcome, crate::Outcome::Allowed);

        // A body where none is declared is unaccounted-for input, so it fails
        // closed rather than being ignored.
        let mut with_body = empty.clone();
        with_body.body = "{\"sneaky\":true}".into();
        let output = config.evaluate(&with_body);
        assert_eq!(output.outcome, crate::Outcome::DeniedUnexpected);
        assert_eq!(output.reason_code, "mapping_validation_failed");
    }

    /// Every reachable authority comes from a mapping for an action the policy
    /// names. An authority nobody mapped is unreachable and unauthorizable —
    /// there is no rule form that can grant it wholesale.
    #[test]
    fn an_unmapped_authority_is_neither_reachable_nor_allowed() {
        let config = config_with_policy(
            include_str!("../../../catalog/github/pull-requests.mapping.bg"),
            concat!(
                "allow draft-pr {\n",
                "  action github.pull_request.create\n",
                "  where { resource.owner == \"A\" and resource.repo == \"B\" and attributes.draft == true }\n",
                "}\n",
            ),
        )
        .unwrap();

        // Only the mapping's own authority is derived into the forwardable set.
        // No policy rule can add one.
        assert_eq!(config.authorities(), vec!["api.github.com".to_string()]);

        // A provider API with no mapping is denied, not forwarded.
        let mut agent = request(r#"{"anything":true}"#);
        agent.authority = "api.anthropic.com".into();
        agent.path = "/v1/messages".into();
        let output = config.evaluate(&agent);
        assert_eq!(output.outcome, crate::Outcome::DeniedUnexpected);
        assert!(output.matching_allow_ids.is_empty());

        // The mapped operation still authorizes normally.
        assert_eq!(
            config
                .evaluate(&request(
                    r#"{"title":"t","head":"feature","base":"main","draft":true}"#
                ))
                .outcome,
            crate::Outcome::Allowed,
        );
        let mut unmapped = request(r#"{}"#);
        unmapped.authority = "api.example.com".into();
        assert_eq!(config.evaluate(&unmapped).reason_code, "mapping_unmatched",);
    }

    #[test]
    fn native_engine_matches_shared_transport_corpus() {
        #[derive(serde::Deserialize)]
        struct Case {
            name: String,
            request: TransportRequest,
            outcome: crate::Outcome,
            reason_code: String,
        }

        let cases: Vec<Case> =
            serde_json::from_str(include_str!("../../../tests/fixtures/transport_cases.json"))
                .unwrap();
        let config = config(include_str!(
            "../../../catalog/github/pull-requests.mapping.bg"
        ))
        .unwrap();
        for case in cases {
            let output = config.evaluate(&case.request);
            assert_eq!(output.outcome, case.outcome, "{}", case.name);
            assert_eq!(output.reason_code, case.reason_code, "{}", case.name);
        }
    }

    #[test]
    fn authorities_are_derived_from_the_rules() {
        let config = config(include_str!(
            "../../../catalog/github/pull-requests.mapping.bg"
        ))
        .unwrap();
        assert_eq!(config.authorities(), vec!["api.github.com".to_string()]);
    }

    #[test]
    fn rejects_unknown_missing_bad_and_duplicate_body_fields() {
        let config = config(include_str!(
            "../../../catalog/github/pull-requests.mapping.bg"
        ))
        .unwrap();
        let cases = [
            (
                r#"{"title":"t","head":"h","base":"b","draft":true,"surprise":1}"#,
                "json_field_unknown",
            ),
            (
                r#"{"title":"t","head":"h","base":"b"}"#,
                "json_field_missing",
            ),
            (
                r#"{"title":"t","head":"h","base":"b","draft":"true"}"#,
                "json_field_type_mismatch",
            ),
            (
                r#"{"title":"t","head":"h","base":"b","draft":true,"draft":false}"#,
                "json_malformed",
            ),
        ];
        for (body, code) in cases {
            let output = config.evaluate(&request(body));
            assert_eq!(output.reason_code, "mapping_validation_failed");
            assert_eq!(output.diagnostics[0].code, code);
        }
    }

    #[test]
    fn rejects_query_header_and_transport_ambiguities() {
        let config = config(include_str!(
            "../../../catalog/github/pull-requests.mapping.bg"
        ))
        .unwrap();
        let body = r#"{"title":"t","head":"h","base":"b","draft":true}"#;
        let mut query = request(body);
        query.query = "x=1".into();
        assert_eq!(config.evaluate(&query).diagnostics[0].code, "query_unknown");
        let mut unknown_header = request(body);
        unknown_header.headers.push(Header {
            name: "x-surprise".into(),
            value: "yes".into(),
        });
        assert_eq!(
            config.evaluate(&unknown_header).diagnostics[0].code,
            "header_unknown"
        );
        let mut host = request(body);
        host.headers[0].value = "evil.example".into();
        assert_eq!(
            config.evaluate(&host).diagnostics[0].code,
            "host_authority_mismatch"
        );
        let mut percent = request(body);
        percent.path = "/repos/%41/B/pulls".into();
        assert_eq!(config.evaluate(&percent).reason_code, "mapping_unmatched");
    }

    #[test]
    fn every_item_of_a_listed_header_must_be_accepted() {
        let mapping = include_str!("../../../catalog/github/pull-requests.mapping.bg");
        let with = |rule: &str| mapping.replacen("headers {", &format!("headers {{\n{rule}"), 1);
        let config_with_list =
            config(&with("optional \"x-features\" list of \"a-1\", \"b-2\";")).unwrap();
        let evaluate = |value: &str| {
            let mut request = request(r#"{"title":"t","head":"h","base":"b","draft":true}"#);
            request.headers.push(Header {
                name: "x-features".into(),
                value: value.into(),
            });
            config_with_list.evaluate(&request)
        };
        for value in ["a-1", "b-2,a-1", "a-1, b-2", "a-1\t,b-2"] {
            assert_eq!(evaluate(value).reason_code, "allow_matched", "{value:?}");
        }
        for value in [
            "",
            ",",
            "a-1,",
            "a-1,c-3",
            "A-1",
            "a-1 b-2",
            "a-1;b-2",
            "a-1,\u{a0}b-2",
        ] {
            let decision = evaluate(value);
            assert_eq!(
                decision.reason_code, "mapping_validation_failed",
                "{value:?}"
            );
            assert_eq!(decision.diagnostics[0].code, "header_value_invalid");
        }
        assert_eq!(
            evaluate("a-1,c-3").diagnostics[0].message,
            "header `x-features` lists `c-3`, which is not accepted"
        );
        assert_eq!(
            evaluate("a-1,<b>").diagnostics[0].message,
            "header `x-features` lists an unsupported value"
        );
        for item in ["", "a,b", " a"] {
            let rule = format!("optional \"x-features\" list of \"{item}\";");
            assert_eq!(
                config(&with(&rule)).unwrap_err()[0].code,
                "mapping_header_invalid"
            );
        }
        assert!(config(&with("optional \"x-features\" list of;")).is_err());
    }

    #[test]
    fn rejects_unsupported_routes_and_body_resource_exhaustion() {
        let config = config(include_str!(
            "../../../catalog/github/pull-requests.mapping.bg"
        ))
        .unwrap();
        let body = r#"{"title":"t","head":"h","base":"b","draft":true}"#;
        for (method, path) in [
            ("POST", "/graphql"),
            ("PUT", "/repos/A/B/pulls/1/merge"),
            ("PATCH", "/repos/A/B/pulls/1"),
        ] {
            let mut request = request(body);
            request.method = method.into();
            request.path = path.into();
            assert_eq!(config.evaluate(&request).reason_code, "mapping_unmatched");
        }

        let mut oversized = request(body);
        oversized.body = " ".repeat(MAX_BODY_BYTES + 1);
        assert_eq!(
            config.evaluate(&oversized).diagnostics[0].code,
            "request_body_too_large"
        );

        let mut nested = request(body);
        nested.body = format!(
            "{{\"title\":{},\"head\":\"h\",\"base\":\"b\",\"draft\":true}}",
            "[".repeat(MAX_JSON_DEPTH + 1) + "0" + &"]".repeat(MAX_JSON_DEPTH + 1)
        );
        assert_eq!(
            config.evaluate(&nested).diagnostics[0].code,
            "json_malformed"
        );
    }

    #[test]
    fn rejects_overlapping_mappings_at_startup() {
        let source = include_str!("../../../catalog/github/pull-requests.mapping.bg");
        let duplicated = format!(
            "{source}\n{}",
            source.replace("github-create-pull-request-v1", "overlap")
        );
        let diagnostics = config(&duplicated).unwrap_err();
        assert!(
            diagnostics
                .iter()
                .any(|diagnostic| diagnostic.code == "mapping_overlap")
        );
    }

    #[test]
    fn mapping_diagnostics_retain_source_locations() {
        let source = include_str!("../../../catalog/github/pull-requests.mapping.bg")
            .replace("body.draft", "body.missing");
        let diagnostics = config(&source).unwrap_err();
        let diagnostic = diagnostics
            .iter()
            .find(|diagnostic| diagnostic.code == "mapping_body_field_unknown")
            .unwrap();
        assert_eq!(
            diagnostic.location.as_ref().unwrap().file,
            "catalog/github/pull-requests.mapping.bg"
        );
        assert!(diagnostic.location.as_ref().unwrap().line > 1);
    }

    /// Capture `package` from `path` with a typed pattern: the decoded value,
    /// or `None` if the route does not match or the capture is refused.
    fn typed_capture(pattern: &str, path: &str) -> Option<String> {
        let captures = PathPattern::parse(pattern).unwrap().captures(path);
        captures.ok().flatten()?.remove("package")
    }

    /// `{package:npm-package}`: a plain name or a scoped name with the scope
    /// separator percent-encoded. Every refused form here is refused for a
    /// distinct reason; the point is that none is let through by accident.
    #[test]
    fn npm_package_capture_decodes_validates_and_canonicalizes() {
        let decode =
            |segment: &str| typed_capture("/{package:npm-package}", &format!("/{segment}"));
        assert_eq!(decode("pnpm"), Some("pnpm".to_string()));
        assert_eq!(decode("@types%2fnode"), Some("@types/node".to_string()));
        // `%2F` and `%2f` are the same spelling.
        assert_eq!(decode("@types%2Fnode"), Some("@types/node".to_string()));

        for (raw, why) in [
            ("@types%252fnode", "double encoded"),
            ("%00", "control character"),
            ("%2e%2e", "encoded dots"),
            ("%c0%af", "overlong UTF-8"),
            ("%c3%a9", "decoded non-ASCII character"),
            ("pnpm%", "stray %"),
            ("no%2fde", "encoded slash outside a scope/name boundary"),
            ("@a%2fb%2fc", "two encoded slashes"),
            ("@Types%2fnode", "uppercase scope"),
            ("@scope%2f", "scope with no name"),
            ("p%6enpm", "needlessly encoded character"),
            (".", "a lone dot, which an upstream may treat as navigation"),
            ("_hidden", "name starting with `_`"),
        ] {
            assert_eq!(decode(raw), None, "{why}: {raw:?}");
        }
    }

    /// The scoped tarball path is two ordinary one-segment captures, `scope`
    /// (a literal `@` and a scope name) and `name`; neither can hold a slash,
    /// so an encoded one is refused in either half.
    #[test]
    fn scoped_tarball_path_captures_scope_and_name_separately() {
        let pattern = "/{scope:npm-scope}/{name:npm-name}/-/{filename}";
        let captured = |path: &str| {
            let mut captures = PathPattern::parse(pattern).unwrap().captures(path).ok()??;
            Some((captures.remove("scope")?, captures.remove("name")?))
        };
        assert_eq!(
            captured("/@types/node/-/node-22.0.0.tgz"),
            Some(("@types".to_string(), "node".to_string()))
        );

        for (path, why) in [
            ("/%40types/node/-/f.tgz", "needlessly encoded `@`"),
            ("/types/node/-/f.tgz", "scope without `@`"),
            ("/@Types/node/-/f.tgz", "uppercase scope"),
            ("/@/node/-/f.tgz", "empty scope"),
            ("/@types/Node/-/f.tgz", "uppercase name"),
            ("/@a%2fb/c/-/f.tgz", "encoded slash in the scope"),
            ("/@a/b%2fc/-/f.tgz", "encoded slash in the name"),
            ("/@a/b%252fc/-/f.tgz", "double-encoded slash in the name"),
            ("/@a/p%6enpm/-/f.tgz", "needless escape in the name"),
            ("/@a/%2e%2e/-/f.tgz", "encoded dots as the name"),
            ("/@a/../-/f.tgz", "dots as the name"),
            ("/@a/_b/-/f.tgz", "name starting with `_`"),
            ("/@types/node/-", "wrong number of segments"),
        ] {
            assert_eq!(captured(path), None, "{why}: {path:?}");
        }
        // The route matches either way; only the capture is refused.
        let route = PathPattern::parse(pattern).unwrap();
        assert!(route.captures("/@a%2fb/c/-/f.tgz").is_err());
        assert!(matches!(route.captures("/@types/node/-"), Ok(None)));
        // An empty half is no route at all.
        assert_eq!(captured("/@types//-/f.tgz"), None);
        assert!(matches!(route.captures("/@types//-/f.tgz"), Ok(None)));
    }

    /// `{package:crate-version}`: semver, with a literal `+` for build metadata.
    #[test]
    fn crate_version_capture_accepts_semver_and_one_spelling() {
        let decode =
            |segment: &str| typed_capture("/{package:crate-version}", &format!("/{segment}"));
        for version in [
            "1.0.4+wasi-0.2.12",
            "0.2.0-alpha.1",
            "1.0.0",
            "0.0.0",
            "10.20.30",
            "1.0.0-rc.1+build.5",
            "1.0.0-0.3.7",
            "1.0.0-x.7.z.92",
            "1.0.0-x-y-z.--",
            "1.0.0+001",
            "1.0.0+20130313144700",
            "1.0.0-beta+exp.sha.5114f85",
            "1.0.0+21AF26D3--117B344092BD",
            "3.5.0+3.5.0",
        ] {
            assert_eq!(decode(version), Some(version.to_string()), "{version}");
        }

        for (raw, why) in [
            (
                "1.0.4%2Bwasi-0.2.12",
                "encoded `+` (one spelling per value)",
            ),
            ("1.0.4%2bwasi-0.2.12", "lowercase encoded `+`"),
            ("1.0.4+wasi%2d0.2.12", "needlessly encoded `-`"),
            ("1.0.4+wasi%252d0", "double encoded"),
            ("1.0.4%2fx", "encoded slash"),
            ("1.0", "two numbers"),
            ("1", "one number"),
            ("1.0.0.0", "four numbers"),
            ("01.0.0", "leading zero"),
            ("1.00.0", "leading zero in the minor"),
            ("1.0.0-01", "numeric pre-release with a leading zero"),
            ("1.0.0-", "empty pre-release"),
            ("1.0.0-a..b", "empty pre-release identifier"),
            ("1.0.0-a.", "trailing empty pre-release identifier"),
            ("1.0.0+", "empty build metadata"),
            ("1.0.0+a..b", "empty build identifier"),
            ("1.0.0+a+b", "two `+`"),
            ("1.0.0-a_b", "underscore in an identifier"),
            ("v1.0.0", "leading `v`"),
            ("1.0.0 ", "trailing space"),
            ("1.0.0%20", "encoded space"),
            ("1.0.x", "non-numeric patch"),
            ("-1.0.0", "negative"),
            ("", "empty"),
            ("..", "dots"),
            ("%2e%2e", "encoded dots"),
            ("1.0.0+%", "stray %"),
            ("1.0.0%00", "control character"),
            ("1.0.0+%c0%af", "overlong UTF-8"),
            ("1.0.0+%c3%a9", "decoded non-ASCII character"),
            ("1.0.0+é", "raw non-ASCII"),
        ] {
            assert_eq!(decode(raw), None, "{why}: {raw:?}");
        }
    }

    /// `{package:release-asset-name}`: letters of either case, digits and
    /// `-._+`; case is kept, since asset names are case-sensitive.
    #[test]
    fn release_asset_name_capture_accepts_file_names_and_one_spelling() {
        let decode =
            |segment: &str| typed_capture("/{package:release-asset-name}", &format!("/{segment}"));
        for name in [
            "cpython-3.13.15+20260929-aarch64-unknown-linux-gnu-install_only_stripped.tar.gz",
            "cpython-3.10.22+20261003-aarch64-apple-darwin-pgo+lto-full.tar.zst",
            "just-1.42.4-aarch64-unknown-linux-musl.tar.gz",
            "uv-aarch64-unknown-linux-gnu.tar.gz.sha256",
            "SHA256SUMS",
            "Foo_Bar-1.0.TXT",
            "a",
        ] {
            assert_eq!(decode(name), Some(name.to_string()), "{name}");
        }
        // Case is preserved, not folded.
        assert_ne!(decode("SHA256SUMS"), decode("sha256sums"));

        let long = "a".repeat(RELEASE_ASSET_NAME_MAX_LEN);
        assert_eq!(decode(&long), Some(long.clone()));
        let too_long = "a".repeat(RELEASE_ASSET_NAME_MAX_LEN + 1);
        assert_eq!(decode(&too_long), None, "overlong name");

        for (raw, why) in [
            ("cpython-3.13.15%2B20260929.tar.gz", "encoded `+`"),
            ("a%2eb", "needlessly encoded `.`"),
            ("a%41", "needlessly encoded letter"),
            ("a%2fb", "encoded slash"),
            ("a%2Fb", "uppercase-hex encoded slash"),
            ("a%252fb", "double encoded slash"),
            ("a%5cb", "encoded backslash"),
            ("a%", "stray %"),
            ("a%zz", "malformed escape"),
            (".", "a lone dot"),
            ("..", "dots"),
            (".hidden", "leading dot"),
            ("%2e%2e", "encoded dots"),
            ("%2ehidden", "encoded leading dot"),
            ("a%00b", "control character"),
            ("a%0ab", "encoded newline"),
            ("a%c0%afb", "overlong UTF-8"),
            ("a%c3%a9", "decoded non-ASCII character"),
            ("aé", "raw non-ASCII"),
            ("a b", "space"),
            ("a%20b", "encoded space"),
            ("a:b", "colon"),
            ("a@b", "at sign"),
            ("a~b", "tilde"),
            ("a?b", "query character"),
            ("a#b", "fragment character"),
            ("", "empty"),
        ] {
            assert_eq!(decode(raw), None, "{why}: {raw:?}");
        }
        // A slash is not part of any segment: it is a different route.
        let route = PathPattern::parse("/{package:release-asset-name}").unwrap();
        assert!(matches!(route.captures("/a/b"), Ok(None)));
    }

    /// `{package:sha256-digest}`: `sha256:` and exactly 64 lowercase hex digits.
    #[test]
    fn sha256_digest_capture_accepts_one_spelling() {
        let decode =
            |segment: &str| typed_capture("/{package:sha256-digest}", &format!("/{segment}"));
        let hex = "0123456789abcdef".repeat(4);
        let digest = format!("sha256:{hex}");
        assert_eq!(decode(&digest), Some(digest.clone()));

        for (raw, why) in [
            (digest.replacen(':', "%3a", 1), "encoded colon"),
            (
                digest.replacen(':', "%3A", 1),
                "uppercase-hex encoded colon",
            ),
            (digest.to_uppercase(), "uppercase everything"),
            (
                format!("sha256:{}", hex.to_uppercase()),
                "uppercase hex digits",
            ),
            (format!("SHA256:{hex}"), "uppercase algorithm"),
            (format!("sha256:{}", &hex[1..]), "63 digits"),
            (format!("sha256:{hex}0"), "65 digits"),
            ("sha256:".to_string(), "no digits"),
            (hex.clone(), "no algorithm"),
            (format!("sha512:{hex}"), "another algorithm"),
            (format!("sha256%3a{hex}"), "encoded colon, lowercase"),
            (format!("sha256::{hex}"), "two colons"),
            (format!("sha256:{}g", &hex[1..]), "non-hex digit"),
            (
                format!("sha256:{}%61", &hex[2..]),
                "needlessly encoded digit",
            ),
            (format!("sha256:{}%2f", &hex[3..]), "encoded slash"),
            (format!("sha256:{}%252f", &hex[5..]), "double encoded slash"),
            (format!("sha256:{}%", &hex[1..]), "stray %"),
            (format!("sha256:{}%00", &hex[2..]), "control character"),
            (format!("sha256:{}%c0%af", &hex[3..]), "overlong UTF-8"),
            (format!("sha256:{}é", &hex[1..]), "raw non-ASCII"),
            (format!("sha256:{}%c3%a9", &hex[2..]), "decoded non-ASCII"),
            (format!(" sha256:{hex}"), "leading space"),
            (format!("sha256:{hex} "), "trailing space"),
            ("..".to_string(), "dots"),
            ("%2e%2e".to_string(), "encoded dots"),
            (String::new(), "empty"),
        ] {
            assert_eq!(decode(&raw), None, "{why}: {raw:?}");
        }
    }

    /// An untyped capture is unchanged: any `%` is no route match at all.
    #[test]
    fn untyped_capture_still_refuses_percent() {
        let pattern = PathPattern::parse("/{package}").unwrap();
        assert!(matches!(pattern.captures("/a%2fb"), Ok(None)));
        assert!(pattern.captures("/a@b").is_err());
    }

    /// The security property every entry in [`CAPTURE_TYPES`] rests on: each
    /// decoded value has exactly one accepted raw spelling. The hand-picked
    /// examples above (`npm_package_capture_…`, `crate_version_capture_…`, …)
    /// each check this for a handful of cases; this drives it with generated
    /// ones, for every type, so a new type cannot be added without the same
    /// scrutiny the existing six got by hand.
    mod capture_type_one_spelling_per_value {
        use super::*;
        use proptest::prelude::{
            BoxedStrategy, Just, ProptestConfig, Strategy, prop_assert, prop_assert_eq,
        };
        use proptest::string::string_regex;
        use proptest::test_runner::TestRunner;

        /// `a` and `b` are the same spelling, letting only the case of the two
        /// hex digits in each `%xx` escape differ. A difference anywhere else —
        /// including a literal letter's case — is a real difference: it names a
        /// different raw byte, not a respelling of the same one.
        fn same_up_to_hex_case(a: &str, b: &str) -> bool {
            let (a, b) = (a.as_bytes(), b.as_bytes());
            if a.len() != b.len() {
                return false;
            }
            let mut index = 0;
            while index < a.len() {
                if a[index] == b'%' {
                    if b[index] != b'%'
                        || index + 2 >= a.len()
                        || !a[index + 1].eq_ignore_ascii_case(&b[index + 1])
                        || !a[index + 2].eq_ignore_ascii_case(&b[index + 2])
                    {
                        return false;
                    }
                    index += 3;
                } else {
                    if a[index] != b[index] {
                        return false;
                    }
                    index += 1;
                }
            }
            true
        }

        /// The index of the first byte of `wire` that is not part of a `%xx`
        /// escape, assuming `wire` is well-formed (as a canonical spelling is).
        /// `None` only if every byte is escaped.
        fn first_literal_byte_index(wire: &str) -> Option<usize> {
            let bytes = wire.as_bytes();
            let mut index = 0;
            while index < bytes.len() {
                if bytes[index] == b'%' {
                    index += 3;
                } else {
                    return Some(index);
                }
            }
            None
        }

        /// Re-spell every `%xx` escape in `canonical` with the case `case_upper`
        /// chooses for it (by the escape's position among all escapes in the
        /// string), leaving every literal byte untouched. The result is still an
        /// accepted spelling of the same value: hex-digit case is the one thing
        /// that does not pin a spelling down.
        fn respell_hex_case(canonical: &str, case_upper: impl Fn(usize) -> bool) -> String {
            let bytes = canonical.as_bytes();
            let mut out = String::with_capacity(bytes.len());
            let mut index = 0;
            let mut escape_number = 0;
            while index < bytes.len() {
                if bytes[index] == b'%' {
                    let (mut h1, mut h2) = (bytes[index + 1], bytes[index + 2]);
                    if case_upper(escape_number) {
                        h1 = h1.to_ascii_uppercase();
                        h2 = h2.to_ascii_uppercase();
                    } else {
                        h1 = h1.to_ascii_lowercase();
                        h2 = h2.to_ascii_lowercase();
                    }
                    out.push('%');
                    out.push(h1 as char);
                    out.push(h2 as char);
                    index += 3;
                    escape_number += 1;
                } else {
                    out.push(bytes[index] as char);
                    index += 1;
                }
            }
            out
        }

        /// A semver 2.0 version string, built from the same grammar as
        /// [`crate_version_valid`]. The `prop_filter` is a safety net, not the
        /// mechanism: the generator is meant to already satisfy the grammar.
        fn crate_version_strategy() -> BoxedStrategy<String> {
            let number = || {
                proptest::prop_oneof![
                    Just("0".to_string()),
                    string_regex("[1-9][0-9]{0,2}").unwrap(),
                ]
            };
            let pre_identifier = || {
                proptest::prop_oneof![
                    string_regex("[A-Za-z-][A-Za-z0-9-]{0,4}").unwrap(),
                    string_regex("0|[1-9][0-9]{0,2}").unwrap(),
                ]
            };
            let build_identifier = || string_regex("[A-Za-z0-9-]{1,5}").unwrap();
            let dotted = |part: proptest::strategy::BoxedStrategy<String>| {
                proptest::collection::vec(part, 1..3).prop_map(|parts| parts.join("."))
            };
            (
                number(),
                number(),
                number(),
                proptest::option::of(dotted(pre_identifier().boxed())),
                proptest::option::of(dotted(build_identifier().boxed())),
            )
                .prop_map(|(major, minor, patch, pre, build)| {
                    let mut version = format!("{major}.{minor}.{patch}");
                    if let Some(pre) = pre {
                        version.push('-');
                        version.push_str(&pre);
                    }
                    if let Some(build) = build {
                        version.push('+');
                        version.push_str(&build);
                    }
                    version
                })
                .prop_filter("crate-version grammar", |value| crate_version_valid(value))
                .boxed()
        }

        /// Values accepted by one capture type, matched by name against
        /// [`CAPTURE_TYPES`] rather than by position. A type with no arm here
        /// has no way to be exercised, and that is the point: the test below
        /// iterates the real table and panics on whatever this function does
        /// not recognize, so a type cannot be added to `CAPTURE_TYPES` without
        /// also being taught to this generator.
        pub(super) fn value_strategy(type_name: &str) -> BoxedStrategy<String> {
            let component = || string_regex("[a-z0-9._~-]{1,12}").unwrap();
            match type_name {
                "npm-name" => component()
                    .prop_filter("npm-name grammar", |value| npm_name_valid(value))
                    .boxed(),
                "npm-name-at-version" => (component(), crate_version_strategy())
                    .prop_map(|(name, version)| format!("{name}@{version}"))
                    .prop_filter("npm-name-at-version grammar", |value| {
                        npm_name_at_version_valid(value)
                    })
                    .boxed(),
                "npm-scope" => string_regex("@[a-z0-9._~-]{1,12}")
                    .unwrap()
                    .prop_filter("npm-scope grammar", |value| npm_scope_valid(value))
                    .boxed(),
                "npm-package" => {
                    let unscoped = component();
                    let scoped = (component(), component())
                        .prop_map(|(scope, name)| format!("@{scope}/{name}"));
                    proptest::prop_oneof![unscoped, scoped]
                        .prop_filter("npm-package grammar", |value| npm_package_valid(value))
                        .boxed()
                }
                "crate-version" => crate_version_strategy(),
                "release-asset-name" => string_regex("[A-Za-z0-9_+-][A-Za-z0-9._+-]{0,19}")
                    .unwrap()
                    .prop_filter("release-asset-name grammar", |value| {
                        release_asset_name_valid(value)
                    })
                    .boxed(),
                "sha256-digest" => string_regex("[0-9a-f]{64}")
                    .unwrap()
                    .prop_map(|hex| format!("sha256:{hex}"))
                    .boxed(),
                other => panic!(
                    "capture type `{other}` has no property-test value generator: add one \
                     to `value_strategy` so the one-accepted-spelling property is checked \
                     for it too"
                ),
            }
        }

        /// Round trip, one spelling, and refusals for every type in
        /// `CAPTURE_TYPES`.
        #[test]
        fn every_capture_type_accepts_exactly_one_spelling_per_value() {
            for (name, capture_type) in &CAPTURE_TYPES {
                let strategy = value_strategy(name);
                let mut runner = TestRunner::new(ProptestConfig {
                    cases: 48,
                    failure_persistence: None,
                    ..ProptestConfig::default()
                });
                let outcome = runner.run(&strategy, |value| {
                    // 1. Round trip: the canonical spelling of an accepted value
                    // decodes back to that same value.
                    let canonical = percent_encode(&value, capture_type.keep);
                    prop_assert_eq!(
                        capture_type.decode(&canonical),
                        Some(value.clone()),
                        "{}: canonical spelling {:?} of {:?} did not round-trip",
                        name,
                        canonical,
                        value
                    );

                    // 2. One spelling: every raw segment that differs from the
                    // canonical one only by the case of hex digits in a `%xx`
                    // escape is still accepted, and decodes to the same value —
                    // and nothing else does, since any other difference is
                    // refused below.
                    for variant in [
                        respell_hex_case(&canonical, |_| true),
                        respell_hex_case(&canonical, |_| false),
                        respell_hex_case(&canonical, |escape| escape % 2 == 0),
                    ] {
                        prop_assert!(
                            same_up_to_hex_case(&variant, &canonical),
                            "{}: {:?} differs from canonical {:?} by more than hex-digit case",
                            name,
                            variant,
                            canonical
                        );
                        prop_assert_eq!(
                            capture_type.decode(&variant),
                            Some(value.clone()),
                            "{}: {:?} should decode like canonical {:?}",
                            name,
                            variant,
                            canonical
                        );
                    }

                    // 3. Refusals: a stray `%`, a needless escape of a byte the
                    // type keeps literal, and an encoded `/` spliced in where
                    // the canonical spelling never puts one, are all refused.
                    let stray_percent = format!("{canonical}%");
                    prop_assert_eq!(
                        capture_type.decode(&stray_percent),
                        None,
                        "{}: a trailing stray `%` must be refused: {:?}",
                        name,
                        stray_percent
                    );

                    if let Some(literal_index) = first_literal_byte_index(&canonical) {
                        let byte = canonical.as_bytes()[literal_index];
                        let needless_escape = format!(
                            "{}%{byte:02x}{}",
                            &canonical[..literal_index],
                            &canonical[literal_index + 1..]
                        );
                        prop_assert_eq!(
                            capture_type.decode(&needless_escape),
                            None,
                            "{}: needlessly escaping a literal byte must be refused: {:?}",
                            name,
                            needless_escape
                        );

                        let encoded_slash = format!(
                            "{}%2f{}",
                            &canonical[..=literal_index],
                            &canonical[literal_index + 1..]
                        );
                        prop_assert_eq!(
                            capture_type.decode(&encoded_slash),
                            None,
                            "{}: an encoded `/` outside the canonical spelling must be refused: {:?}",
                            name,
                            encoded_slash
                        );
                    }

                    Ok(())
                });
                if let Err(error) = outcome {
                    panic!("{name}: {error}");
                }
            }
        }
    }

    /// The property above mutates one escape or one hex-digit case at a time.
    /// This drives the same "exactly one accepted spelling" property from the
    /// other direction: describe a generated valid value as a sequence of
    /// slots — a run of untouched canonical text, or (at a few randomly
    /// chosen byte positions) the full list of raw spellings another parser
    /// might read as that one byte — then build one candidate by joining one
    /// picked alternative per slot, in order, and check that `decode` accepts
    /// it exactly when every widened slot's pick is the canonical one. The
    /// join order already matches the slots left to right, so no candidate
    /// needs to be re-matched against the slot list afterwards; this is also
    /// what lets the test pick one alternative per slot at a time instead of
    /// ever building the product of the slots.
    mod capture_type_slots {
        use super::*;
        use proptest::prelude::{Just, ProptestConfig, Strategy, any, prop_assert_eq};
        use proptest::test_runner::TestRunner;

        /// The bytes each type's canonical spelling writes literally; every
        /// other byte is `%xx`-escaped. This is its own hand-written copy —
        /// never read from `keep` or `percent_encode` — so the test can
        /// actually fail if a type's real `keep` ever drifted from the
        /// grammar it is supposed to leave unescaped.
        fn literal_byte(type_name: &str) -> fn(u8) -> bool {
            /// A crate version: letters of either case, digits, `-`, `.`,
            /// `+`. Semver identifiers never contain `_`, so it does not need
            /// a place on this list to cover every value the grammar emits.
            fn crate_version(byte: u8) -> bool {
                byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'+')
            }
            /// A release asset file name: letters of either case, digits,
            /// `-`, `.`, `_`, `+` — unlike a crate version, real asset names
            /// do use `_` (`install_only_stripped`).
            fn release_asset_name(byte: u8) -> bool {
                byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'+')
            }
            /// A sha256 digest: lowercase letters, digits, and the `:` after
            /// `sha256`.
            fn sha256_digest(byte: u8) -> bool {
                byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b':'
            }
            /// An npm package, scope or name: lowercase letters, digits,
            /// `-`, `.`, `_`, `~`, and the `@` that opens a scope. Never `/`:
            /// the scope/name separator must always be escaped.
            fn npm(byte: u8) -> bool {
                byte.is_ascii_lowercase()
                    || byte.is_ascii_digit()
                    || matches!(byte, b'-' | b'.' | b'_' | b'~' | b'@')
            }
            /// `name@version`: letters of either case (versions), digits,
            /// `-`, `.`, `_`, `~`, `+` and the joining `@`.
            fn npm_name_at_version(byte: u8) -> bool {
                byte.is_ascii_alphanumeric()
                    || matches!(byte, b'-' | b'.' | b'_' | b'~' | b'+' | b'@')
            }
            match type_name {
                "crate-version" => crate_version,
                "release-asset-name" => release_asset_name,
                "sha256-digest" => sha256_digest,
                "npm-package" | "npm-scope" | "npm-name" => npm,
                "npm-name-at-version" => npm_name_at_version,
                other => panic!(
                    "capture type `{other}` has no hand-written literal-byte list in this \
                     test: add one so its canonical spelling can be checked independently of \
                     `keep`"
                ),
            }
        }

        /// The one canonical spelling of a single byte: itself if `literal`
        /// keeps it, else lowercase `%xx`.
        fn canonical_spelling(byte: u8, literal: fn(u8) -> bool) -> String {
            if literal(byte) {
                (byte as char).to_string()
            } else {
                format!("%{byte:02x}")
            }
        }

        /// Every raw spelling another parser might read as the same byte,
        /// paired with whether `decode` must accept it (hex-digit case
        /// aside). Index `0` is always one such accepted spelling, so it can
        /// stand in for "this slot's canonical pick".
        fn alternatives(byte: u8, literal: fn(u8) -> bool) -> Vec<(String, bool)> {
            let raw = (byte as char).to_string();
            let lower = format!("%{byte:02x}");
            let upper = format!("%{byte:02X}");
            let mut options = if literal(byte) {
                vec![(raw, true), (lower, false), (upper, false)]
            } else {
                vec![(lower, true), (upper, true), (raw, false)]
            };
            // Aliases another parser has been known to fold into the same
            // byte, beyond ordinary percent-encoding: form-encoded `+` for a
            // space, and an overlong two-byte UTF-8 encoding for `.` or `/`.
            // `decode` must refuse all of them.
            match byte {
                b' ' => options.push(("+".to_string(), false)),
                b'.' => options.push(("%c0%ae".to_string(), false)),
                b'/' => options.push(("%c0%af".to_string(), false)),
                _ => {}
            }
            options
        }

        /// `value`'s wire spelling as a list of slots: a run of untouched
        /// canonical text where `widen` names no byte, or — at a byte
        /// `widen` does name — every alternative spelling of that one byte.
        fn slots(value: &str, literal: fn(u8) -> bool, widen: &[bool]) -> Vec<Vec<(String, bool)>> {
            let bytes = value.as_bytes();
            let mut slots = Vec::new();
            let mut pending = String::new();
            for (index, &byte) in bytes.iter().enumerate() {
                if widen[index] {
                    if !pending.is_empty() {
                        slots.push(vec![(std::mem::take(&mut pending), true)]);
                    }
                    slots.push(alternatives(byte, literal));
                } else {
                    pending.push_str(&canonical_spelling(byte, literal));
                }
            }
            if !pending.is_empty() {
                slots.push(vec![(pending, true)]);
            }
            slots
        }

        /// One candidate raw string: `picks[i]` chooses which alternative of
        /// `slots[i]` contributes.
        fn concat(slots: &[Vec<(String, bool)>], picks: &[usize]) -> String {
            slots
                .iter()
                .zip(picks)
                .map(|(slot, &pick)| slot[pick].0.as_str())
                .collect()
        }

        /// Round trip, one spelling, and refusals for every type in
        /// `CAPTURE_TYPES`, described as slots instead of as hand-picked
        /// mutations.
        #[test]
        fn every_capture_type_accepts_only_the_canonical_slot_pick() {
            for (name, capture_type) in &CAPTURE_TYPES {
                let literal = literal_byte(name);
                // Widen flags and slot picks are generated by proptest itself
                // (sized from each drawn value via `prop_flat_map`), not read
                // off a hand-rolled cursor: that is what makes proptest's
                // shrinking of a failure meaningful.
                let strategy = capture_type_one_spelling_per_value::value_strategy(name)
                    .prop_flat_map(|value| {
                        let len = value.len();
                        (
                            Just(value),
                            proptest::collection::vec(any::<bool>(), len),
                            proptest::collection::vec(any::<usize>(), len * 8),
                        )
                    });
                let mut runner = TestRunner::new(ProptestConfig {
                    cases: 48,
                    failure_persistence: None,
                    ..ProptestConfig::default()
                });
                let outcome = runner.run(&strategy, |(value, mut widen, pick_pool)| {
                    // Leave most positions as plain text; force at least one
                    // widened, so a value that happened to draw all-`false`
                    // still gets exercised.
                    if !widen.iter().any(|&w| w) {
                        widen[0] = true;
                    }
                    let slots = slots(&value, literal, &widen);
                    let canonical_picks = vec![0usize; slots.len()];

                    // 1. One slot at a time, the rest canonical: only the
                    // alternative(s) marked canonical for that slot (hex-digit
                    // case aside) are accepted.
                    for (slot_index, slot) in slots.iter().enumerate() {
                        if slot.len() == 1 {
                            continue;
                        }
                        for (pick_index, &(_, is_canonical)) in slot.iter().enumerate() {
                            let mut picks = canonical_picks.clone();
                            picks[slot_index] = pick_index;
                            let candidate = concat(&slots, &picks);
                            let expected = is_canonical.then(|| value.clone());
                            prop_assert_eq!(
                                capture_type.decode(&candidate),
                                expected,
                                "{}: slot {} alternative {:?} of {:?}",
                                name,
                                slot_index,
                                slots[slot_index][pick_index].0,
                                value
                            );
                        }
                    }

                    // 2. A modest number of combinations, one alternative per
                    // slot picked at random: accepted exactly when every pick
                    // is a canonical one. `pick_pool` was sized to `len * 8`,
                    // which covers 8 combinations of at most `len` slots each.
                    let mut pick_pool = pick_pool.into_iter();
                    for _ in 0..8 {
                        let mut picks = Vec::with_capacity(slots.len());
                        let mut all_canonical = true;
                        for slot in &slots {
                            let pick = pick_pool
                                .next()
                                .expect("pick pool sized for 8 combinations")
                                % slot.len();
                            all_canonical &= slot[pick].1;
                            picks.push(pick);
                        }
                        let candidate = concat(&slots, &picks);
                        let expected = all_canonical.then(|| value.clone());
                        prop_assert_eq!(
                            capture_type.decode(&candidate),
                            expected,
                            "{}: combination {:?} of {:?}",
                            name,
                            picks,
                            value
                        );
                    }

                    Ok(())
                });
                if let Err(error) = outcome {
                    panic!("{name}: {error}");
                }
            }
        }

        /// Hand-written counter-examples, independent of what the generated
        /// run above happens to draw: proof that the check above is capable
        /// of failing, not just agreeing with whatever `decode` does.
        #[test]
        fn decode_refuses_hand_picked_non_canonical_spellings() {
            fn capture_type(name: &str) -> &'static CaptureType {
                &CAPTURE_TYPES
                    .iter()
                    .find(|(candidate, _)| *candidate == name)
                    .unwrap_or_else(|| panic!("no capture type named {name}"))
                    .1
            }

            // (type name, a canonical wire spelling, its decoded value).
            let cases: Vec<(&str, String, String)> = vec![
                (
                    "crate-version",
                    "1.0.4-rc1+Build42".to_string(),
                    "1.0.4-rc1+Build42".to_string(),
                ),
                (
                    "release-asset-name",
                    "Asset-1.0.0+build.tar.gz".to_string(),
                    "Asset-1.0.0+build.tar.gz".to_string(),
                ),
                (
                    "sha256-digest",
                    format!("sha256:{}", "a".repeat(64)),
                    format!("sha256:{}", "a".repeat(64)),
                ),
                ("npm-scope", "@scope".to_string(), "@scope".to_string()),
                ("npm-name", "name".to_string(), "name".to_string()),
                (
                    "npm-name-at-version",
                    "undici@6.28.1-rc.1+b5".to_string(),
                    "undici@6.28.1-rc.1+b5".to_string(),
                ),
                (
                    "npm-package",
                    "@types%2fnode".to_string(),
                    "@types/node".to_string(),
                ),
            ];
            for (type_name, canonical, decoded) in &cases {
                let literal = literal_byte(type_name);

                // Sanity: the canonical spelling is accepted as given.
                assert_eq!(
                    capture_type(type_name).decode(canonical),
                    Some(decoded.clone()),
                    "{type_name}: canonical {canonical:?} should decode"
                );

                // Needlessly escaping a byte the type keeps literal is
                // refused (e.g. `%41` for a literal `A`).
                let index = canonical
                    .bytes()
                    .position(|byte| byte.is_ascii_alphabetic() && literal(byte))
                    .unwrap_or_else(|| {
                        panic!("{type_name}: canonical has no literal letter to escape")
                    });
                let byte = canonical.as_bytes()[index];
                let escaped = format!(
                    "{}%{byte:02x}{}",
                    &canonical[..index],
                    &canonical[index + 1..]
                );
                assert_eq!(
                    capture_type(type_name).decode(&escaped),
                    None,
                    "{type_name}: needlessly escaping literal byte {:?} must be refused: {escaped:?}",
                    byte as char,
                );

                // A stray trailing `%` is refused.
                let stray = format!("{canonical}%");
                assert_eq!(
                    capture_type(type_name).decode(&stray),
                    None,
                    "{type_name}: stray `%` must be refused: {stray:?}"
                );

                // An incomplete escape (one hex digit short) is refused.
                let incomplete = format!("{canonical}%2");
                assert_eq!(
                    capture_type(type_name).decode(&incomplete),
                    None,
                    "{type_name}: incomplete escape must be refused: {incomplete:?}"
                );
            }

            // `%2B` for a crate version's own literal `+`: escaping it is
            // refused exactly like escaping a literal letter is.
            assert_eq!(
                capture_type("crate-version").decode("1.0.4-rc1%2BBuild42"),
                None,
                "crate-version: %2B for a literal `+` must be refused"
            );

            // Scoped npm packages are the one type whose canonical spelling
            // itself escapes a byte (the `/` between scope and name); both
            // hex cases of that escape must be accepted alike.
            assert_eq!(
                capture_type("npm-package").decode("@types%2Fnode"),
                Some("@types/node".to_string()),
                "npm-package: %2F (uppercase hex) must be accepted"
            );
            assert_eq!(
                capture_type("npm-package").decode("@types%2fnode"),
                Some("@types/node".to_string()),
                "npm-package: %2f (lowercase hex) must be accepted"
            );
        }
    }

    mod parser_tests {
        use super::*;
        use proptest::prelude::{Just, ProptestConfig, prop_assert_eq, prop_oneof, proptest};

        const EXAMPLE: &str = include_str!("../../../catalog/github/pull-requests.mapping.bg");

        fn parse(text: &str) -> Result<Vec<ParsedMapping>, String> {
            mapping_parser()
                .parse(text)
                .into_result()
                .map_err(|errors| format!("{errors:?}"))
        }

        #[test]
        fn parses_the_checked_in_example_with_comments_and_whitespace() {
            let parsed = parse(EXAMPLE).unwrap();
            assert_eq!(parsed.len(), 1);
            assert_eq!(parsed[0].id, "github-create-pull-request-v1");
            assert_eq!(parsed[0].method, "POST");
            assert_eq!(parsed[0].action, "github.pull_request.create");
            assert_eq!(parsed[0].outputs.len(), 9);
        }

        #[test]
        fn accepts_multiple_mappings_and_multi_hyphen_identifiers() {
            let text = format!(
                "{}\n{}",
                EXAMPLE,
                EXAMPLE
                    .replace("github-create-pull-request-v1", "another-mapping-id-here")
                    .replace("api.github.com", "example.test")
            );
            let parsed = parse(&text).unwrap();
            assert_eq!(parsed.len(), 2);
            assert_eq!(parsed[1].id, "another-mapping-id-here");
        }

        #[test]
        fn requires_at_least_one_mapping_and_all_sections() {
            assert!(parse("   // just a comment\n").is_err());
            assert!(parse(&EXAMPLE.replace("emit github.pull_request.create", "")).is_err());
            assert!(parse(&EXAMPLE.replace("query none", "")).is_err());
        }

        #[test]
        fn parse_errors_carry_a_source_location() {
            let broken = EXAMPLE.replace("method \"POST\"", "method POST");
            let diagnostics = config(&broken).unwrap_err();
            assert_eq!(diagnostics[0].code, "mapping_parse_error");
            let location = diagnostics[0].location.as_ref().unwrap();
            assert_eq!(location.file, "catalog/github/pull-requests.mapping.bg");
            assert!(location.line >= 2);
        }

        #[test]
        fn parsing_is_deterministic() {
            let first = format!("{:?}", parse(EXAMPLE).unwrap());
            let second = format!("{:?}", parse(EXAMPLE).unwrap());
            assert_eq!(first, second);
        }

        proptest! {
            #![proptest_config(ProptestConfig { failure_persistence: None, cases: 400, ..ProptestConfig::default() })]

            #[test]
            fn arbitrary_bounded_input_never_panics(text in "\\PC{0,700}") {
                let _ = mapping_parser().parse(text.as_str()).into_result();
                let _ = config(&text);
            }

            #[test]
            fn keyword_soup_never_panics(
                tokens in proptest::collection::vec(
                    prop_oneof![
                        Just("mapping"), Just("method"), Just("scheme"), Just("authority"),
                        Just("path"), Just("query"), Just("none"), Just("headers"), Just("body"),
                        Just("emit"), Just("required"), Just("optional"), Just("credential"),
                        Just("metadata"), Just("framing"), Just("resource"), Just("attributes"),
                        Just("string"), Just("boolean"), Just("true"), Just("false"),
                        Just("{"), Just("}"), Just(";"), Just("="), Just("."),
                        Just("\"x\""), Just("a.b.c"), Just("id"), Just("path.owner"), Just(" "),
                    ],
                    0..80,
                ),
            ) {
                let text = tokens.join(" ");
                let _ = mapping_parser().parse(text.as_str()).into_result();
                let _ = config(&text);
            }

            #[test]
            fn mutated_authority_still_validates_and_routes(host in "[a-z]{1,10}\\.(com|test|net)") {
                let text = EXAMPLE.replace("api.github.com", &host);
                let validated = config(&text).expect("mutated mapping stays valid");
                let mut req = request(r#"{"title":"t","head":"h","base":"b","draft":true}"#);
                req.authority = host.clone();
                req.headers[0].value = host;
                prop_assert_eq!(validated.evaluate(&req).outcome, crate::Outcome::Allowed);
            }
        }
    }

    /// SPEC core invariants for the full transport → mapping → egress-rules path:
    /// arbitrary bounded requests never panic, and forwarding requires exactly
    /// one route-matching mapping plus a matching allow rule.
    mod forwarding_invariants {
        use super::*;
        use proptest::prelude::{
            Just, ProptestConfig, prop_assert, prop_assert_eq, prop_oneof, proptest,
        };

        fn transport(
            method: &str,
            path: &str,
            query: &str,
            body: &str,
            content_type: Option<&str>,
            extra_header: bool,
        ) -> TransportRequest {
            let mut headers = vec![Header {
                name: "host".into(),
                value: "api.github.com".into(),
            }];
            if let Some(value) = content_type {
                headers.push(Header {
                    name: "content-type".into(),
                    value: value.into(),
                });
            }
            if extra_header {
                headers.push(Header {
                    name: "x-extra".into(),
                    value: "1".into(),
                });
            }
            TransportRequest {
                scheme: "https".into(),
                authority: "api.github.com".into(),
                method: method.into(),
                path: path.into(),
                query: query.into(),
                headers,
                body: body.into(),
                principal: Some("sandbox-1".into()),
            }
        }

        proptest! {
            #![proptest_config(ProptestConfig { failure_persistence: None, cases: 600, ..ProptestConfig::default() })]

            #[test]
            fn arbitrary_transport_requests_cannot_bypass_the_allowlist(
                method in prop_oneof!["POST", "GET", "PUT", "PATCH", "post"],
                owner in "[A-Za-z]{0,3}",
                repo in "[A-Za-z]{0,3}",
                tail in prop_oneof!["", "/", "/extra", "/1/merge"],
                query in prop_oneof!["", "state=open", "draft=true&draft=true"],
                draft in prop_oneof![
                    "\"draft\":true", "\"draft\":false", "\"draft\":\"true\"",
                    "\"draft\":null", "\"other\":true"
                ],
                content_type in prop_oneof![
                    Just(Some("application/json")), Just(Some("text/plain")), Just(None)
                ],
                extra_header in proptest::bool::ANY,
            ) {
                let path = format!("/repos/{owner}/{repo}/pulls{tail}");
                let body = format!("{{\"title\":\"t\",\"head\":\"h\",\"base\":\"b\",{draft}}}");
                let config = config(include_str!("../../../catalog/github/pull-requests.mapping.bg")).unwrap();
                let request = transport(
                    &method, &path, &query, &body, content_type, extra_header,
                );

                // Never panics; always yields a serializable outcome.
                let output = config.evaluate(&request);

                let candidates = config
                    .mappings
                    .iter()
                    .filter(|mapping| mapping.route_matches(&request))
                    .count();

                if output.outcome == crate::Outcome::Allowed {
                    // Forwarding implies a unique valid mapping and a matching allow.
                    prop_assert_eq!(candidates, 1);
                    prop_assert!(!output.matching_allow_ids.is_empty());
                    // The only allow rule in the checked-in policy is A/B + draft:true.
                    prop_assert_eq!(owner.as_str(), "A");
                    prop_assert_eq!(repo.as_str(), "B");
                    prop_assert_eq!(tail.as_str(), "");
                    prop_assert_eq!(query.as_str(), "");
                    prop_assert_eq!(draft.as_str(), "\"draft\":true");
                    prop_assert_eq!(content_type, Some("application/json"));
                    prop_assert!(!extra_header);
                } else {
                    prop_assert!(output.matching_allow_ids.is_empty());
                }

                // No unique route match is always a non-forwarding refusal.
                if candidates != 1 {
                    prop_assert!(output.outcome != crate::Outcome::Allowed);
                }
            }
        }
    }

    /// The startup `mapping_overlap` check must be a *sound* over-approximation of
    /// "some request could match both mappings": if it ever passed a config whose
    /// mappings collide on a concrete request, the runtime `mapping_ambiguous`
    /// branch (`ValidatedConfiguration::classify`) would become reachable and a
    /// request could be claimed by two mappings at once. `overlaps` and
    /// `captures` encode the path model twice; these tests fail loudly if they
    /// ever drift apart.
    mod overlap_soundness {
        use super::*;
        use proptest::collection::vec as prop_vec;
        use proptest::prelude::{ProptestConfig, Strategy, prop_assert, prop_oneof, proptest};

        fn segment() -> impl Strategy<Value = PathSegment> {
            prop_oneof![
                prop_oneof!["a", "b", "repos", "pulls", "issues"].prop_map(PathSegment::Literal),
                prop_oneof!["p", "q", "r"].prop_map(|name| PathSegment::Capture(name, None)),
            ]
        }

        fn pattern() -> impl Strategy<Value = PathPattern> {
            prop_vec(segment(), 1..4).prop_map(|segments| PathPattern { segments })
        }

        fn matches_both(a: &PathPattern, b: &PathPattern, path: &str) -> bool {
            matches!(a.captures(path), Ok(Some(_))) && matches!(b.captures(path), Ok(Some(_)))
        }

        proptest! {
            #![proptest_config(ProptestConfig { failure_persistence: None, cases: 1024, ..ProptestConfig::default() })]

            /// A path built to match `a`: if it also matches `b`, `overlaps` holds.
            #[test]
            fn overlap_covers_paths_instantiated_from_a(
                a in pattern(),
                b in pattern(),
                fillers in prop_vec(prop_oneof!["a", "b", "pulls", "1", "x"], 1..5),
            ) {
                let mut parts = Vec::new();
                let mut next = fillers.iter().cycle();
                for seg in &a.segments {
                    match seg {
                        PathSegment::Literal(literal) => parts.push(literal.clone()),
                        PathSegment::Capture(_, _) => {
                            parts.push((*next.next().unwrap()).to_owned());
                        }
                    }
                }
                let path = format!("/{}", parts.join("/"));
                if matches_both(&a, &b, &path) {
                    prop_assert!(
                        a.overlaps(&b),
                        "path {path:?} matches both {a:?} and {b:?} but overlaps() is false",
                    );
                }
            }

            /// The same claim for arbitrary paths, not only ones derived from `a`.
            #[test]
            fn overlap_covers_arbitrary_shared_paths(
                a in pattern(),
                b in pattern(),
                raw in prop_vec(prop_oneof!["a", "b", "pulls", "x", "1"], 1..5),
            ) {
                let path = format!("/{}", raw.join("/"));
                if matches_both(&a, &b, &path) {
                    prop_assert!(a.overlaps(&b), "{a:?} vs {b:?} on {path:?}");
                }
            }
        }

        /// Non-identical mappings that collide only on a specific request shape
        /// (`.../pulls` vs. a trailing `{collection}` capture) are still rejected
        /// at load — the check is broader than "duplicate mappings".
        #[test]
        fn rejects_non_identical_but_overlapping_mappings() {
            let shipped = include_str!("../../../catalog/github/pull-requests.mapping.bg");
            let sibling = shipped
                .replace("github-create-pull-request-v1", "github-repo-collection")
                .replace(
                    "/repos/{owner}/{repo}/pulls",
                    "/repos/{owner}/{repo}/{collection}",
                );
            let diagnostics = config(&format!("{shipped}\n{sibling}")).unwrap_err();
            assert!(
                diagnostics.iter().any(|d| d.code == "mapping_overlap"),
                "expected mapping_overlap, got {:?}",
                diagnostics.iter().map(|d| &d.code).collect::<Vec<_>>(),
            );
        }
    }
}
