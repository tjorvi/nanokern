//! One sandbox's requests, from judgement to reply. The part of `session.ts`
//! that is not about Gondolin.

use std::io::{self, Read};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering::SeqCst};
use std::sync::mpsc::{RecvTimeoutError, SyncSender, sync_channel};
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;

use borderguard_engine::{Configuration, EvaluationOutput, Outcome};
use serde_json::{Value, json};

use crate::audit::Audit;
use crate::denial;
use crate::gate::{Gate, Verdict};
use crate::journal::{Capture, Description};
use crate::transport::{MAX_BODY_BYTES, Parts, Request, describe};
use crate::upstream::{Response, Secret, Upstream};

/// Connections to servers at a time. A request whose guest has given up keeps
/// its own until the server next says something, so this is more than a
/// sandbox has requests. 128 KiB and a thread each. The next one waits.
const CONNECTIONS: usize = 256;
const CHUNK: usize = 64 * 1024;
/// How long a guest that gave up can go unnoticed.
const ATTENTION: Duration = Duration::from_millis(100);

/// Where a reply goes: the guest's side of one request.
pub trait Reply {
    fn head(&mut self, status: u16, headers: &[(&str, &[u8])]) -> io::Result<()>;
    fn body(&mut self, bytes: &[u8]) -> io::Result<()>;
    /// Whether the guest no longer wants it.
    fn abandoned(&self) -> bool;
}

pub struct Options<'a> {
    /// The session's directory is made below this.
    pub output: &'a Path,
    pub session_id: &'a str,
    /// Action schemas, mappings and policy, with their texts.
    pub configuration: Value,
    pub principal: Option<&'a str>,
    /// Versions of what surrounds this, for the manifest.
    pub versions: Value,
    pub capture: Capture,
    pub secrets: Vec<Secret>,
    pub signer: Option<crate::upstream::Signer>,
    /// What the audit must never show, such as refresh tokens.
    pub redact: Vec<String>,
    /// See [`Upstream::new`].
    pub stand_in: Option<SocketAddr>,
}

pub struct Session {
    gate: Gate,
    upstream: Arc<Upstream>,
    authorities: Vec<String>,
    principal: Option<String>,
    counter: AtomicU64,
    connections: Arc<Connections>,
    pub directory: PathBuf,
}

#[derive(Default)]
struct Connections {
    used: Mutex<usize>,
    freed: Condvar,
}
struct Connection(Arc<Connections>);

impl Connections {
    // None if the guest gave up first.
    fn take(self: &Arc<Self>, abandoned: impl Fn() -> bool) -> Option<Connection> {
        let mut used = self
            .used
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        while *used >= CONNECTIONS && !abandoned() {
            used = self
                .freed
                .wait_timeout(used, ATTENTION)
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .0;
        }
        if *used >= CONNECTIONS {
            return None;
        }
        *used += 1;
        Some(Connection(self.clone()))
    }
}

impl Drop for Connection {
    fn drop(&mut self) {
        *self
            .0
            .used
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) -= 1;
        self.0.freed.notify_one();
    }
}

enum Part {
    Head(u16, Vec<(String, Vec<u8>)>),
    Data(Vec<u8>),
    End,
    Failed,
}

// Reads a response on a thread of its own, so that a silent server does not
// keep the request of a guest that has given up.
fn fetch(upstream: &Upstream, request: &Request, parts: &SyncSender<Part>) {
    let Response {
        status,
        headers,
        mut body,
    } = match upstream.send(request) {
        Ok(response) => response,
        Err(error) => {
            // The installer only sees the sanitized 502. Keep host diagnostics
            // categorical too: transport errors can include URLs and headers.
            if request.authority == "registry.npmjs.org" {
                let reason = match error {
                    ureq::Error::HostNotFound => "no permitted public DNS address",
                    ureq::Error::Timeout(_) => "connection timed out",
                    ureq::Error::Tls(_) | ureq::Error::Rustls(_) => "TLS handshake failed",
                    ureq::Error::Io(ref e) if e.kind() == io::ErrorKind::InvalidData => {
                        "invalid TLS or response data"
                    }
                    ureq::Error::Io(_) | ureq::Error::ConnectionFailed => "connection failed",
                    _ => "upstream request failed",
                };
                eprintln!("Borderguard: registry.npmjs.org: {reason}");
            }
            let _ = parts.send(Part::Failed);
            return;
        }
    };
    if parts.send(Part::Head(status, headers)).is_err() {
        return;
    }
    loop {
        let mut chunk = vec![0; CHUNK];
        let part = match body.read(&mut chunk) {
            Ok(0) => Part::End,
            Ok(n) => {
                chunk.truncate(n);
                Part::Data(chunk)
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => Part::Failed,
        };
        let last = matches!(part, Part::End | Part::Failed);
        if parts.send(part).is_err() || last {
            return;
        }
    }
}

// Only the trusted classification is used for upstream routing and audit.
// Keep each named decision, including an independently mapped session.
fn intersect(mut host: EvaluationOutput, session: EvaluationOutput) -> EvaluationOutput {
    use borderguard_engine::PolicyDecision;
    let decision = |d: &EvaluationOutput| PolicyDecision {
        outcome: d.outcome.clone(),
        reason_code: d.reason_code.clone(),
        matching_allow_ids: d.matching_allow_ids.clone(),
        matching_expected_denial_ids: d.matching_expected_denial_ids.clone(),
        matching_respond_ids: d.matching_respond_ids.clone(),
    };
    if host.policy_decisions.is_empty() {
        host.policy_decisions.insert("host".into(), decision(&host));
    }
    host.policy_decisions
        .insert("session".into(), decision(&session));
    let refused = matches!(
        host.outcome,
        Outcome::DeniedExpected | Outcome::DeniedUnexpected
    );
    if refused && host.denied_by.is_empty() {
        host.denied_by.push("host".into());
    }
    if matches!(
        session.outcome,
        Outcome::DeniedExpected | Outcome::DeniedUnexpected
    ) {
        host.denied_by.push("session".into());
        if !refused || session.outcome == Outcome::DeniedUnexpected {
            host.outcome = session.outcome;
            host.reason_code = session.reason_code;
        }
        host.matching_allow_ids.clear();
        host.matching_respond_ids.clear();
        host.reply = None;
        host.diagnostics.extend(session.diagnostics);
    } else if host.outcome == Outcome::Allowed && session.outcome == Outcome::Responded {
        host.outcome = session.outcome;
        host.reason_code = session.reason_code;
        host.reply = session.reply;
        host.matching_allow_ids.clear();
        host.matching_respond_ids = session.matching_respond_ids;
    }
    host
}

impl Session {
    /// Starts the audit and checks the configuration. Nothing is allowed
    /// without a policy that allows it.
    pub fn start(options: Options) -> io::Result<Session> {
        Self::start_layered(options, None, |_, _| {})
    }

    /// The host alone supplies reachable authorities. A second catalog can
    /// restrict a request but cannot reinterpret it on behalf of the host.
    pub fn start_layered(
        options: Options,
        inner: Option<Value>,
        on_deny: impl Fn(&borderguard_engine::TransportRequest, &EvaluationOutput)
        + Send
        + Sync
        + 'static,
    ) -> io::Result<Session> {
        if options.stand_in.is_some() && options.signer.is_some() {
            return Err(io::Error::other("cannot sign requests to a stand-in"));
        }
        let description = Description {
            session_id: options.session_id,
            engine_version: concat!("borderguard-engine/", env!("CARGO_PKG_VERSION")),
            tool_versions: options.versions,
            principal: options.principal,
            created_at: String::new(),
            capture: options.capture,
        };
        let mut redact = options.redact;
        redact.extend(options.secrets.iter().map(Secret::read));
        let manifest = inner
            .as_ref()
            .map(|session| json!({"host":options.configuration,"session":session}));
        let mut audit = Audit::create(
            options.output,
            manifest.as_ref().unwrap_or(&options.configuration),
            description,
            redact,
            None,
        )?;
        audit.lifecycle("session_starting", "session_starting", &json!({}))?;
        let validate = |value| {
            serde_json::from_value::<Configuration>(value)
                .map_err(|error| (error.to_string(), json!([])))
                .and_then(|configuration| {
                    configuration.validate().map_err(|diagnostics| {
                        let codes: Vec<_> = diagnostics
                            .iter()
                            .map(|d| format!("{}: {}", d.code, d.message))
                            .collect();
                        (
                            codes.join("; "),
                            serde_json::to_value(&diagnostics).unwrap_or_default(),
                        )
                    })
                })
        };
        let configured = validate(options.configuration).and_then(|host| {
            inner
                .map(validate)
                .transpose()
                .map(|session| (host, session))
                .map_err(|(message, diagnostics)| {
                    (format!("session network: {message}"), diagnostics)
                })
        });
        let (configuration, session) = match configured {
            Ok(pair) => pair,
            Err((message, diagnostics)) => {
                audit.lifecycle(
                    "session_failure",
                    "configuration_invalid",
                    &json!({"message": message, "diagnostics": diagnostics}),
                )?;
                audit.finalize(false)?;
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("configuration invalid: {message}"),
                ));
            }
        };
        let authorities = configuration.authorities();
        let directory = audit.directory.clone();
        let mut upstream = Upstream::new(options.secrets, options.stand_in);
        upstream.signer = options.signer;
        Ok(Session {
            gate: Gate::new(
                Box::new(move |request| {
                    let mut result = configuration.evaluate(request);
                    if let Some(inner) = &session {
                        result = intersect(result, inner.evaluate(request));
                    }
                    if matches!(
                        result.outcome,
                        Outcome::DeniedExpected | Outcome::DeniedUnexpected
                    ) {
                        on_deny(request, &result);
                    }
                    result
                }),
                audit,
            ),
            upstream: Arc::new(upstream),
            authorities,
            principal: options.principal.map(str::to_owned),
            counter: AtomicU64::new(0),
            connections: Arc::default(),
            directory,
        })
    }

    pub fn gate(&self) -> &Gate {
        &self.gate
    }

    /// Answers one request. `Ok` means that the reply is whole; after an error
    /// the guest must see that it is not.
    pub fn handle(&self, parts: Parts, body: impl Read, reply: &mut impl Reply) -> io::Result<()> {
        self.handle_with(parts, body, reply, |_| {})
    }

    /// Adapt a validated transport request before policy, audit and authentication.
    pub fn handle_with(
        &self,
        parts: Parts,
        body: impl Read,
        reply: &mut impl Reply,
        adapt: impl FnOnce(&mut Request),
    ) -> io::Result<()> {
        let mut bytes = Vec::new();
        body.take(MAX_BODY_BYTES as u64 + 1)
            .read_to_end(&mut bytes)?;
        let id = format!("req-{}", self.counter.fetch_add(1, SeqCst) + 1);
        let principal = self.principal.as_deref();
        let mut request = match Request::new(parts, bytes, principal) {
            Ok(request) => request,
            Err(refusal) => {
                return deny(
                    reply,
                    &id,
                    &self.gate.refuse(&id, &describe(parts, principal), &refusal),
                );
            }
        };
        adapt(&mut request);
        let verdict = self.gate.decide(&id, &request);
        if verdict.audited
            && verdict.decision.outcome == Outcome::Responded
            && let Some(answer) = &verdict.decision.reply
        {
            reply.head(
                answer.status,
                &[
                    ("content-type", answer.content_type.as_bytes()),
                    ("cache-control", b"no-store"),
                    ("x-borderguard-synthesized", b"1"),
                ],
            )?;
            return reply.body(answer.body.as_bytes());
        }
        if !verdict.allowed() {
            return deny(reply, &id, &verdict);
        }
        self.forward(&id, request, reply)
    }

    fn forward(&self, id: &str, request: Request, reply: &mut impl Reply) -> io::Result<()> {
        // The engine allowed it, so it is one of these. This is the second
        // lock on the door.
        if !self.authorities.contains(&request.authority) {
            self.gate
                .upstream(id, Err((None, "upstream_transport_failed")));
            return unreachable(reply, id);
        }
        let Some(connection) = self.connections.take(|| reply.abandoned()) else {
            return Err(abandoned());
        };
        let (sender, parts) = sync_channel(1);
        let upstream = self.upstream.clone();
        std::thread::Builder::new()
            .name(format!("upstream {id}"))
            .spawn(move || {
                fetch(&upstream, &request, &sender);
                drop(connection);
            })?;
        let mut status = None;
        loop {
            let part = match parts.recv_timeout(ATTENTION) {
                Ok(part) => part,
                Err(RecvTimeoutError::Timeout) if !reply.abandoned() => continue,
                // Not recorded, as with the other integrations: neither the
                // server nor Border Guard failed.
                Err(RecvTimeoutError::Timeout) => return Err(abandoned()),
                Err(RecvTimeoutError::Disconnected) => Part::Failed,
            };
            match part {
                Part::Head(code, headers) => {
                    status = Some(code);
                    let headers: Vec<_> = headers
                        .iter()
                        .map(|(name, value)| (name.as_str(), &value[..]))
                        .collect();
                    reply.head(code, &headers)?;
                }
                Part::Data(bytes) => reply.body(&bytes)?,
                Part::End => {
                    self.gate.upstream(id, Ok(status));
                    return Ok(());
                }
                Part::Failed => {
                    self.gate
                        .upstream(id, Err((status, "upstream_transport_failed")));
                    if status.is_none() {
                        return unreachable(reply, id);
                    }
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "the server stopped halfway",
                    ));
                }
            }
        }
    }

    /// Ends the session and publishes its result.
    pub fn finish(&self, complete: bool) -> io::Result<Value> {
        let mut audit = self.gate.audit();
        audit.lifecycle("session_stopping", "session_stopping", &json!({}))?;
        self.gate.stop_admission();
        audit.lifecycle("session_stopped", "session_stopped", &json!({}))?;
        audit.finalize(complete)
    }
}

fn abandoned() -> io::Error {
    io::Error::new(io::ErrorKind::ConnectionReset, "the guest gave up")
}

fn explain(
    reply: &mut impl Reply,
    status: u16,
    id: &str,
    outcome: Value,
    reason: &str,
    text: &str,
    denied_by: &[String],
) -> io::Result<()> {
    let mut payload = json!({
        "schema_version": 1,
        "request_id": id,
        "outcome": outcome,
        "reason_code": reason,
        "explanation": text,
    });
    if !denied_by.is_empty() {
        payload["denied_by"] = json!(denied_by);
    }
    let body = payload.to_string();
    reply.head(
        status,
        &[
            ("content-type", b"application/json"),
            ("cache-control", b"no-store"),
            ("content-length", body.len().to_string().as_bytes()),
        ],
    )?;
    reply.body(body.as_bytes())
}

fn deny(reply: &mut impl Reply, id: &str, verdict: &Verdict) -> io::Result<()> {
    let EvaluationOutput {
        outcome,
        reason_code,
        denied_by,
        ..
    } = &verdict.decision;
    let text = if verdict.audited {
        "request denied by Border Guard"
    } else {
        "Border Guard is unavailable and failed closed"
    };
    let outcome = serde_json::to_value(outcome).unwrap_or_default();
    explain(
        reply,
        denial::status(reason_code, verdict.audited),
        id,
        outcome,
        reason_code,
        text,
        denied_by,
    )
}

fn unreachable(reply: &mut impl Reply, id: &str) -> io::Result<()> {
    explain(
        reply,
        502,
        id,
        "allowed".into(),
        "upstream_transport_failed",
        "the server could not be reached",
        &[],
    )
}

fn catalog_sources(base: &Path, catalogs: &[PathBuf]) -> io::Result<(Vec<Value>, Vec<Value>)> {
    fn walk(directory: &Path, found: &mut Vec<PathBuf>) -> io::Result<()> {
        for entry in std::fs::read_dir(directory)? {
            let path = entry?.path();
            if path.is_dir() {
                walk(&path, found)?;
            } else {
                found.push(path);
            }
        }
        Ok(())
    }
    let mut files = Vec::new();
    for catalog in catalogs {
        walk(catalog, &mut files)?;
    }
    files.sort();
    let ending = |suffix: &str| -> io::Result<Vec<Value>> {
        files
            .iter()
            .filter(|path| path.to_string_lossy().ends_with(suffix))
            .map(|path| read_source(base, path))
            .collect()
    };
    Ok((ending(".actions.json")?, ending(".mapping.bg")?))
}

fn read_source(base: &Path, path: &Path) -> io::Result<Value> {
    let text = std::fs::read_to_string(path)
        .map_err(|error| io::Error::new(error.kind(), format!("{}: {error}", path.display())))?;
    Ok(json!({"file": path.strip_prefix(base).unwrap_or(path), "text": text}))
}

/// Reads `*.actions.json`, `*.mapping.bg` and policies into a configuration.
/// Files below `base` are named relative to it.
pub fn configuration(base: &Path, catalogs: &[PathBuf], policies: &[PathBuf]) -> io::Result<Value> {
    let (schemas, mappings) = catalog_sources(base, catalogs)?;
    // An empty policy allows nothing, and still says which mapping is missing.
    let mut policies = policies
        .iter()
        .map(|path| read_source(base, path))
        .collect::<io::Result<Vec<_>>>()?;
    if policies.is_empty() {
        policies.push(json!({"file": "(no egress policy)", "text": ""}));
    }
    Ok(json!({
        "action_schemas": {"sources": schemas},
        "mappings": {"sources": mappings},
        "policy": {"sources": policies},
    }))
}

/// Reads `*.actions.json`, `*.mapping.bg` and multiple named policies into a
/// configuration. Each named policy unions its own files; distinct named
/// policies intersect (every named policy must allow a request).
pub fn named_configuration(
    base: &Path,
    catalogs: &[PathBuf],
    policies: &std::collections::BTreeMap<String, Vec<PathBuf>>,
) -> io::Result<Value> {
    let (schemas, mappings) = catalog_sources(base, catalogs)?;
    let mut named = serde_json::Map::new();
    for (name, paths) in policies {
        let mut sources = paths
            .iter()
            .map(|path| read_source(base, path))
            .collect::<io::Result<Vec<_>>>()?;
        if sources.is_empty() {
            sources.push(json!({"file": format!("(no egress policy for {name})"), "text": ""}));
        }
        named.insert(name.clone(), json!({"sources": sources}));
    }
    Ok(json!({
        "action_schemas": {"sources": schemas},
        "mappings": {"sources": mappings},
        "policies": named,
    }))
}
