// Runs a VM whose only way out is Borderguard.
//   nano-borderguard [option...] OWNER nano [option...] kernel.bin app...
//
// Borderguard judges each request, records the decision, and only then sends
// that request. This only carries them between its Session and the window. The
// VM starts after the session does, and a session that cannot start its audit
// or read its policy starts no VM.
mod agent;
mod aws;
mod bedrock;
mod layers;
use borderguard_host::claude::{self, Claude};
use borderguard_host::journal::Capture;
use borderguard_host::session::{configuration, named_configuration};
use borderguard_host::transport::Parts;
use borderguard_host::{Options, Reply, Session};
use nano_http::{Exchange, Service};
use std::collections::BTreeMap;
use std::io::{self, Write};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{Command, exit};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
use std::time::{Duration, Instant};

const USAGE: &str = "usage: nano-borderguard [option...] OWNER nano [option...] kernel.bin app...
  --egress FILE         what may leave; repeatable (unioned). Without one nothing may
  --policy NAME=FILE    named authority policy; same NAME unions, distinct NAMEs intersect
  --agent-socket PATH   private nanoagent mailbox for this VM
  --agent claude|codex  Agent policy, with the credential outside the VM.
  --bedrock REGION:MODEL Claude with a host Bedrock bearer token or AWS_PROFILE.
                         auto:MODEL uses AWS_PROFILE only and resolves the AWS region.
                        OWNER is nanogate/gateway, which gives Claude a placeholder
  --catalog DIR         more mappings and actions than Borderguard's own
  --sessions DIR        where the audit goes (default: .borderguard/sessions)
  --capture MODE        record bodies of denied or all requests, or off
  --stand-in ADDR       for tests: a local server in place of every real one";

// Handlers that are still at work when the VM ends have this long to put
// their last words in the audit. They notice within a tenth of it.
const LAST_WORDS: Duration = Duration::from_secs(1);

// How every token of a login for tests begins.
const STAND_IN_TOKEN: &str = "stand-in-";

struct Guest<'a>(&'a Exchange);

impl Reply for Guest<'_> {
    fn head(&mut self, status: u16, headers: &[(&str, &[u8])]) -> io::Result<()> { self.0.respond(status, headers) }
    fn body(&mut self, bytes: &[u8]) -> io::Result<()> { (&mut &*self.0).write_all(bytes) }
    fn abandoned(&self) -> bool { self.0.abandoned() }
}

// An error drops the exchange, which tells the guest that the reply is not
// whole.
fn answer(session: &Session, layers: &layers::Layers, socket: Option<&Path>, bedrock: Option<&bedrock::Bedrock>, exchange: Exchange) -> io::Result<()> {
    let Some((exchange, request)) = exchange.gateway_request()? else { return Ok(()) };
    if let Some(path) = socket {
        if request.method == "POST" && request.url == "http://nanoagent.invalid/rpc" {
            return agent::relay(path, exchange, layers);
        }
    }
    let parts = Parts { method: &request.method, url: &request.url, headers: &request.headers };
    session.handle_with(parts, &exchange, &mut Guest(&exchange), |request| {
        if let Some(backend) = bedrock { backend.adapt(request); }
    })?;
    exchange.finish();
    Ok(())
}

// Where the arguments of an app begin: `[NAME=]FILE -- argument...`.
fn arguments_of(words: &[String], app: &str) -> Option<usize> {
    let named = |word: &str| match word.split_once('=') {
        Some((name, _)) => name == app,
        None if word == "@gateway" => app == "gateway",
        None => Path::new(word).file_name().is_some_and(|file| file == app),
    };
    words.windows(2).position(|pair| named(&pair[0]) && pair[1] == "--").map(|at| at + 2)
}

fn usage() -> ! { eprintln!("{USAGE}"); exit(2) }

fn main() {
    match run() {
        Ok(status) => exit(status),
        Err(error) => { eprintln!("nano-borderguard: {error}"); exit(1) }
    }
}

fn run() -> io::Result<i32> {
    #[cfg(feature = "packaged")]
    let base = std::env::current_exe()?.canonicalize()?.parent().unwrap()
        .join("../share/nanokern/borderguard").canonicalize()?;
    #[cfg(not(feature = "packaged"))]
    let base = PathBuf::from(env!("CARGO_MANIFEST_DIR")).parent().unwrap().canonicalize()?;
    let mut bearer = None;
    let mut bedrock = None;
    let mut socket = None;
    let mut layer_file = None;
    let mut policies = Vec::new();
    let mut named_policies: BTreeMap<String, Vec<PathBuf>> = BTreeMap::new();
    let mut catalogs = vec![base.join("catalog")];
    let mut output = PathBuf::from(".borderguard/sessions");
    let (mut agent, mut capture, mut stand_in) = (None, Capture::Denied, None::<SocketAddr>);
    let mut words = std::env::args().skip(1);
    let owner = loop {
        let Some(word) = words.next() else { usage() };
        if !word.starts_with("--") { break word }
        let Some(value) = words.next() else { usage() };
        match (&word[..], &value[..]) {
            ("--agent-layers", _) => layer_file = Some(PathBuf::from(value)),
            ("--agent-socket", _) => socket = Some(PathBuf::from(value)),
            ("--egress", _) => policies.push(value.into()),
            ("--policy", _) => {
                let Some((name, path)) = value.split_once('=') else { usage() };
                if name.is_empty() || path.is_empty() { usage() }
                named_policies.entry(name.to_owned()).or_default().push(path.into());
            }
            ("--catalog", _) => catalogs.push(value.into()),
            ("--sessions", _) => output = value.into(),
            ("--agent", "codex") if agent.is_none() && bearer.is_none() && bedrock.is_none() => {
                let agents = claude::agents_directory().ok_or_else(|| io::Error::other("no home directory"))?;
                policies.push(base.join("catalog/openai/codex.egress.bg"));
                bearer = Some(agent::codex(&agents)?);
            }
            ("--bedrock", _) if agent.is_none() && bearer.is_none() && bedrock.is_none() => {
                policies.push(base.join(claude::POLICY));
                bedrock = Some(bedrock::Bedrock::load(&value)?);
            }
            ("--agent", "claude") if agent.is_none() && bearer.is_none() && bedrock.is_none() => {
                let agents = claude::agents_directory().ok_or_else(|| io::Error::other("no home directory"))?;
                policies.push(base.join(claude::POLICY));
                agent = Some(Claude::load(&agents)?);
            }
            ("--capture", "off") => capture = Capture::Off,
            ("--capture", "denied") => capture = Capture::Denied,
            ("--capture", "all") => capture = Capture::All,
            ("--stand-in", _) => stand_in = Some(value.parse().ok().filter(|a: &SocketAddr| a.ip().is_loopback()).unwrap_or_else(|| usage())),
            _ => usage(),
        }
    };
    let Some(program) = words.next() else { usage() };
    // A stand-in gets the credential, so it has to be one made for that.
    if stand_in.is_some() && agent.iter().flat_map(Claude::tokens).any(|token| !token.starts_with(STAND_IN_TOKEN)) {
        return Err(io::Error::other("a stand-in may not see a real login"))
    }
    let mut words: Vec<String> = words.collect();
    let mut signer = None;
    if let Some(backend) = &bedrock {
        match backend.credentials(stand_in.is_some())? {
            bedrock::Auth::Bearer(secret) => bearer = Some(secret),
            bedrock::Auth::Profile { placeholder, signer: sign } => {
                let after = arguments_of(&words, &owner).ok_or_else(|| io::Error::other("missing gateway"))?;
                words.splice(after..after, backend.environment(&placeholder));
                signer = Some(sign);
            }
        }
    }
    if let Some(secret) = &bearer {
        if stand_in.is_some() && !secret.read().starts_with(STAND_IN_TOKEN) {
            return Err(io::Error::other("a stand-in may not see a real login"))
        }
        let after = arguments_of(&words, &owner).ok_or_else(|| io::Error::other("missing gateway"))?;
        if let Some(backend) = &bedrock {
            words.splice(after..after, backend.environment(&secret.placeholder));
        } else {
            words.insert(after, format!("NANO_CODEX_TOKEN={}", secret.placeholder));
        }
    }
    if let Some(agent) = &agent {
        let after = arguments_of(&words, &owner).ok_or_else(|| io::Error::other(format!("--agent needs `{owner} -- program`")))?;
        words.splice(after..after, agent.environment().into_iter().map(|(name, value)| format!("{name}={value}")));
    }

    let mut config = if named_policies.is_empty() {
        configuration(&base, &catalogs, &policies)?
    } else {
        if !policies.is_empty() {
            named_policies.entry("default".into()).or_default().extend(policies);
        }
        named_configuration(&base, &catalogs, &named_policies)?
    };
    if let Some(backend) = &bedrock { backend.configure(&mut config)?; }
    let (layers, inner) = layers::Layers::load(layer_file.as_deref(), &config)?;
    let events = layers.events.clone();
    let now = borderguard_host::audit::timestamp(std::time::SystemTime::now());
    let session = Arc::new(Session::start_layered(Options {
        output: &output,
        session_id: &format!("run-{}-{}", now.trim_end_matches('Z').replace([':', '.'], "-"), std::process::id()),
        configuration: config,
        principal: None,
        versions: serde_json::json!({"nano-borderguard": env!("CARGO_PKG_VERSION")}),
        capture,
        secrets: agent.iter().map(Claude::secret).chain(bearer.clone()).collect(),
        redact: agent.iter().flat_map(|agent| agent.tokens().to_vec()).chain(bearer.iter().map(|s| s.read())).collect(),
        stand_in, signer,
    }, inner, move |req, decision| {
        if let Some(events) = &events {
            let mut denied = decision.denied_by.clone();
            if denied.is_empty() { denied.push("host".into()); }
            events.report(serde_json::json!({"type":"access_denied","operation":req.method,
                "authority":req.authority,"path":req.path,"denied_by":denied,
                "action":decision.operation.as_ref().map(|op|&op.action)}));
        }
    }).inspect_err(|error| {
        if error.kind() == io::ErrorKind::InvalidInput && let Some(events) = &layers.events {
            let session = error.to_string().starts_with("configuration invalid: session network:");
            events.invalid(if session { "session" } else { "host" }, "network");
        }
    })?);
    let learner = session.clone();
    let _refreshing = agent.map(|agent| agent.refresh(move |token| learner.gate().audit().add_secret(token)));

    let (service, guest) = Service::new()?;
    survive_interrupts();
    let child = guest.inherit()
        .and_then(|option| Command::new(program).env_remove("AWS_BEARER_TOKEN_BEDROCK").args(["--http", &format!("{owner}={option}")]).args(words).spawn());
    drop(guest);
    let mut child = match child {
        Ok(child) => child,
        Err(error) => {
            session.gate().audit().lifecycle("session_failure", "startup_failed", &serde_json::json!({"message": error.to_string()}))?;
            session.finish(false)?;
            return Err(error)
        }
    };
    session.gate().audit().lifecycle("session_ready", "session_ready", &serde_json::json!({}))?;

    let active = Arc::new(AtomicUsize::new(0));
    let (handling, judge) = (active.clone(), session.clone());
    let served = service.serve(move |exchange| {
        struct Leave<'a>(&'a AtomicUsize);
        impl Drop for Leave<'_> { fn drop(&mut self) { self.0.fetch_sub(1, SeqCst); } }
        handling.fetch_add(1, SeqCst);
        let _leave = Leave(&handling);
        let _ = answer(&judge, &layers, socket.as_deref(), bedrock.as_ref(), exchange); // The audit has what went wrong, and the guest sees it.
    });
    let status = child.wait()?;
    session.gate().stop_admission();
    let end = Instant::now() + LAST_WORDS;
    while active.load(SeqCst) > 0 && Instant::now() < end { std::thread::sleep(Duration::from_millis(10)); }
    let result = session.finish(served.is_ok() && status.code().is_some())?;
    if result["requires_investigation"] == true {
        eprintln!("nano-borderguard: findings in {}", session.directory.display());
    }
    served?;
    Ok(status.code().unwrap_or(1))
}

// Ctrl-C goes to the VM too, whose end is ours. Until then there is an audit to
// finish. A handler, since the VM would inherit being deaf to it.
fn survive_interrupts() {
    extern "C" fn nothing(_: i32) {}
    unsafe extern "C" { fn signal(number: i32, handler: extern "C" fn(i32)) -> usize; }
    unsafe { signal(2, nothing); } // SIGINT
}
