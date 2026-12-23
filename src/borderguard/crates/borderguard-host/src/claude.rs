//! Claude Code's credential, the port of `agents/claude.ts` and the part of
//! `agents/store.ts` it needs. The guest gets a placeholder. The grant itself
//! comes from `nanoagent login claude`, stays on the host and is refreshed
//! here.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::mpsc::{RecvTimeoutError, Sender, channel};
use std::sync::{Arc, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde_json::{Value, json};

use crate::audit::timestamp;
use crate::upstream::Secret;

const AUTHORITY: &str = "api.anthropic.com";
const CLIENT_ID: &str = "9d1c250a-e61b-44d9-88ed-5944d1962f5e";
const TOKEN_URL: &str = "https://platform.claude.com/v1/oauth/token";
const PREFIX: &str = "sk-ant-oat01-borderguardPlaceholderNotACredential";
/// Below the repository's root.
pub const POLICY: &str = "catalog/anthropic/claude.egress.bg";

/// How long before a token expires it is replaced, and how often to look.
/// The clock is read anew each time, since the machine may have slept.
const EARLY_MS: u64 = 5 * 60_000;
const CHECK: Duration = Duration::from_secs(30);
/// For a grant that does not say when it expires.
const DEFAULT_TTL_MS: u64 = 8 * 60 * 60_000;

/// `~/.config/borderguard/agents`, or what the same variables say elsewhere.
pub fn agents_directory() -> Option<PathBuf> {
    let variable = |name| {
        std::env::var_os(name)
            .filter(|value| !value.is_empty())
            .map(PathBuf::from)
    };
    variable("BORDERGUARD_AGENTS_DIR").or_else(|| {
        let config =
            variable("XDG_CONFIG_HOME").or_else(|| Some(variable("HOME")?.join(".config")))?;
        Some(config.join("borderguard/agents"))
    })
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since| since.as_millis() as u64)
}

#[derive(Clone)]
struct Grant(Value); // Kept whole, for fields that others add.

impl Grant {
    fn text(&self, field: &str) -> &str {
        self.0[field].as_str().unwrap_or("")
    }
    fn expires(&self) -> u64 {
        self.0["expires_at"].as_f64().map_or(0, |ms| ms as u64)
    }
    fn stale(&self) -> bool {
        now_ms() + EARLY_MS >= self.expires()
    }

    fn read(path: &Path) -> io::Result<Grant> {
        let mut file = File::open(path).map_err(|error| match error.kind() {
            io::ErrorKind::NotFound => io::Error::new(
                error.kind(),
                "claude is not logged in: run `nanoagent login claude`",
            ),
            _ => error,
        })?;
        if file.metadata()?.permissions().mode() & 0o077 != 0 {
            file.set_permissions(fs::Permissions::from_mode(0o600))?;
        }
        let mut text = String::new();
        file.read_to_string(&mut text)?;
        // The error must not quote what it read.
        let grant = Grant(
            serde_json::from_str(&text)
                .map_err(|_| io::Error::other("claude's auth.json is not JSON"))?,
        );
        if grant.text("access_token").is_empty() || grant.text("refresh_token").is_empty() {
            return Err(io::Error::other(
                "claude's auth.json has no tokens: run `nanoagent login claude`",
            ));
        }
        Ok(grant)
    }

    // The refresh token was used up for this grant, so losing it means a new
    // login. There is a whole auth.json at every moment.
    fn write(&self, path: &Path) -> io::Result<()> {
        let _ = fs::copy(path, path.with_extension("json.bak"));
        let temporary = path.with_extension("json.tmp");
        let mut file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&temporary)?;
        file.write_all(format!("{:#}\n", self.0).as_bytes())?;
        file.sync_all()?;
        fs::rename(&temporary, path)
    }
}

struct Store {
    path: PathBuf,
    token_url: String,
}

impl Store {
    // Uses the stored grant if someone else has refreshed it meanwhile. Two
    // refreshes with one token would end the grant, so this holds a lock.
    fn refresh(&self, ours: &Grant) -> io::Result<Grant> {
        let lock = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .open(self.path.with_file_name(".lock"))?;
        lock.lock()?;
        let stored = Grant::read(&self.path)?;
        if stored.text("access_token") != ours.text("access_token") && !stored.stale() {
            return Ok(stored);
        }
        let agent: ureq::Agent = ureq::Agent::config_builder()
            .tls_config(crate::upstream::host_tls())
            .max_redirects(0)
            .http_status_as_error(false)
            .timeout_global(Some(Duration::from_secs(60)))
            .build()
            .into();
        let reply = agent
            .post(&self.token_url)
            .header("accept", "application/json")
            .send_form([
                ("grant_type", "refresh_token"),
                ("refresh_token", stored.text("refresh_token")),
                ("client_id", CLIENT_ID),
            ])
            .and_then(|mut response| {
                Ok((response.status(), response.body_mut().read_to_string()?))
            });
        let failed =
            |why: String| io::Error::other(format!("refreshing claude's token failed: {why}"));
        let (status, reply) = reply.map_err(|error| failed(error.to_string()))?;
        if !status.is_success() {
            return Err(failed(match refusal(&reply) {
                // The refresh token has expired, or another program has used it.
                Some("invalid_grant") => {
                    "the login is no longer valid; run `nanoagent login claude --force`".into()
                }
                Some(code) => format!("{status}, {code}"),
                None => status.to_string(),
            }));
        }
        let reply: Value = serde_json::from_str(&reply)
            .map_err(|_| io::Error::other("the token service did not answer with JSON"))?;
        if reply["access_token"].as_str().unwrap_or("").is_empty() {
            return Err(io::Error::other("the token service gave no access token"));
        }
        let mut fresh = stored;
        for field in ["access_token", "refresh_token", "scope"] {
            if reply[field].is_string() {
                fresh.0[field] = reply[field].clone();
            }
        }
        let lifetime = reply["expires_in"]
            .as_f64()
            .filter(|&seconds| seconds > 0.0)
            .map_or(DEFAULT_TTL_MS, |seconds| (seconds * 1000.0) as u64);
        fresh.0["expires_at"] = (now_ms() + lifetime).into();
        fresh.0["last_refresh"] = timestamp(SystemTime::now()).into();
        fresh.write(&self.path)?;
        Ok(fresh)
    }
}

/// The error code of OAuth, or of Anthropic's API. Nothing else of the reply is
/// repeated, as it could quote a token.
fn refusal(reply: &str) -> Option<&'static str> {
    const CODES: [&str; 7] = [
        "invalid_grant",
        "invalid_request",
        "invalid_client",
        "unauthorized_client",
        "unsupported_grant_type",
        "invalid_request_error",
        "rate_limit_error",
    ];
    let reply: Value = serde_json::from_str(reply).ok()?;
    let code = reply["error"]
        .as_str()
        .or(reply["error"]["type"].as_str())?;
    CODES.into_iter().find(|&known| known == code)
}

pub struct Claude {
    secret: Secret,
    tokens: Vec<String>,
    store: Store,
    grant: Grant,
}

/// Ends the refreshing when dropped.
pub struct Refreshing {
    _stop: Sender<()>,
}

impl Claude {
    /// Reads the grant, and refreshes it if it is about to expire.
    pub fn load(agents: &Path) -> io::Result<Claude> {
        Claude::load_from(agents, TOKEN_URL)
    }

    #[doc(hidden)] // With another token service, for tests.
    pub fn load_from(agents: &Path, token_url: &str) -> io::Result<Claude> {
        let store = Store {
            path: agents.join("claude/auth.json"),
            token_url: token_url.into(),
        };
        let mut grant = Grant::read(&store.path)?;
        let mut tokens = vec![
            grant.text("access_token").to_owned(),
            grant.text("refresh_token").to_owned(),
        ];
        if grant.stale() {
            grant = store.refresh(&grant)?;
            tokens.extend([
                grant.text("access_token").to_owned(),
                grant.text("refresh_token").to_owned(),
            ]);
        }
        let mut random = [0; 32];
        File::open("/dev/urandom")?.read_exact(&mut random)?;
        let tail: String = random
            .iter()
            .map(|byte| char::from(b'a' + byte % 26))
            .collect();
        let secret = Secret {
            placeholder: format!("{PREFIX}{tail}"),
            authorities: vec![AUTHORITY.into()],
            value: Arc::new(RwLock::new(grant.text("access_token").to_owned())),
        };
        Ok(Claude {
            secret,
            tokens,
            store,
            grant,
        })
    }

    pub fn secret(&self) -> Secret {
        self.secret.clone()
    }

    /// What the audit must never show.
    pub fn tokens(&self) -> &[String] {
        &self.tokens
    }

    /// For the guest. It has the placeholder, and nothing that is worth anything.
    pub fn environment(&self) -> Vec<(&'static str, String)> {
        let mut environment = vec![("CLAUDE_CODE_OAUTH_TOKEN", self.secret.placeholder.clone())];
        for name in [
            "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC",
            "DISABLE_AUTOUPDATER",
            "DISABLE_TELEMETRY",
            "DISABLE_ERROR_REPORTING",
        ] {
            environment.push((name, "1".into()));
        }
        environment
    }

    /// The guest's `~/.claude.json`, so that it does not ask to be set up.
    pub fn settings() -> Value {
        json!({"hasCompletedOnboarding": true, "numStartups": 1, "bypassPermissionsModeAccepted": true})
    }

    /// Keeps the token fresh. `learned` hears each new one before it is used.
    pub fn refresh(self, learned: impl Fn(&str) + Send + 'static) -> Refreshing {
        let (stop, stopped) = channel::<()>();
        let Claude {
            secret,
            store,
            mut grant,
            ..
        } = self;
        std::thread::spawn(move || {
            while let Err(RecvTimeoutError::Timeout) = stopped.recv_timeout(CHECK) {
                if !grant.stale() {
                    continue;
                }
                match store.refresh(&grant) {
                    Ok(fresh) => {
                        for field in ["access_token", "refresh_token"] {
                            learned(fresh.text(field));
                        }
                        *secret
                            .value
                            .write()
                            .unwrap_or_else(|poisoned| poisoned.into_inner()) =
                            fresh.text("access_token").into();
                        grant = fresh;
                    }
                    Err(error) => eprintln!("borderguard: {error}; trying again"),
                }
            }
        });
        Refreshing { _stop: stop }
    }
}
