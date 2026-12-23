//! Whole sessions against a local stand-in for every server.

use std::fs;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use borderguard_host::claude::Claude;
use borderguard_host::journal::Capture;
use borderguard_host::session::configuration;
use borderguard_host::transport::{MAX_BODY_BYTES, Parts, Request};
use borderguard_host::{Options, Reply, Session};
use serde_json::{Value, json};

type Log = Arc<Mutex<Vec<String>>>;

// Keeps every request's bytes, and answers with what `answer` writes.
fn server(answer: impl Fn(&str, &mut dyn Write) + Send + Sync + 'static) -> (SocketAddr, Log) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let log = Log::default();
    let (seen, answer) = (log.clone(), Arc::new(answer));
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let (mut stream, seen, answer) = (stream.unwrap(), seen.clone(), answer.clone());
            std::thread::spawn(move || {
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                loop {
                    let (mut text, mut length) = (String::new(), 0);
                    loop {
                        let mut line = String::new();
                        if reader.read_line(&mut line).unwrap_or(0) == 0 {
                            return;
                        }
                        if let Some(n) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                            length = n.trim().parse().unwrap();
                        }
                        text += &line;
                        if line == "\r\n" {
                            break;
                        }
                    }
                    let mut body = vec![0; length];
                    reader.read_exact(&mut body).unwrap();
                    text += &String::from_utf8_lossy(&body);
                    seen.lock().unwrap().push(text.clone());
                    answer(&text, &mut stream);
                    // Whatever asks to be cut off is.
                    if text.contains("/cut") {
                        let _ = stream.shutdown(std::net::Shutdown::Both);
                        return;
                    }
                }
            });
        }
    });
    (address, log)
}

#[derive(Default)]
struct Got {
    status: u16,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
    gone: Arc<AtomicBool>,
}

impl Reply for Got {
    fn head(&mut self, status: u16, headers: &[(&str, &[u8])]) -> io::Result<()> {
        self.status = status;
        self.headers = headers
            .iter()
            .map(|(name, value)| (name.to_string(), String::from_utf8_lossy(value).into()))
            .collect();
        Ok(())
    }
    fn body(&mut self, bytes: &[u8]) -> io::Result<()> {
        self.body.extend(bytes);
        Ok(())
    }
    fn abandoned(&self) -> bool {
        self.gone.load(SeqCst)
    }
}

struct Run {
    session: Session,
    root: PathBuf,
}

impl Run {
    fn new(name: &str, policy: &str, address: SocketAddr, claude: Option<&Claude>) -> Run {
        Self::layered(name, policy, address, claude, None)
    }

    fn layered(
        name: &str,
        policy: &str,
        address: SocketAddr,
        claude: Option<&Claude>,
        inner: Option<Value>,
    ) -> Run {
        let base = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../..")
            .canonicalize()
            .unwrap();
        let root = std::env::temp_dir().join(format!("borderguard-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        let file = root.join("test.egress.bg");
        fs::write(&file, policy).unwrap();
        let mut policies = vec![file];
        if claude.is_some() {
            policies.push(base.join("catalog/anthropic/claude.egress.bg"));
        }
        let session = Session::start_layered(
            Options {
                output: &root,
                session_id: "run",
                configuration: configuration(&base, &[base.join("catalog")], &policies).unwrap(),
                principal: None,
                versions: json!({}),
                capture: Capture::Off,
                secrets: claude.iter().map(|claude| claude.secret()).collect(),
                redact: claude
                    .iter()
                    .flat_map(|claude| claude.tokens().to_vec())
                    .collect(),
                stand_in: Some(address),
                signer: None,
            },
            inner,
            |_, _| {},
        )
        .unwrap();
        Run { session, root }
    }

    fn ask(
        &self,
        method: &str,
        url: &str,
        headers: &[(&str, &str)],
        body: &[u8],
    ) -> (Got, io::Result<()>) {
        let headers: Vec<_> = headers
            .iter()
            .map(|(name, value)| (name.to_string(), value.as_bytes().to_vec()))
            .collect();
        let mut got = Got::default();
        let result = self.session.handle(
            Parts {
                method,
                url,
                headers: &headers,
            },
            body,
            &mut got,
        );
        (got, result)
    }

    fn audit(&self) -> String {
        fs::read_to_string(self.session.directory.join("run.events.jsonl")).unwrap()
    }
    fn events(&self) -> Vec<Value> {
        self.audit()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect()
    }
}

impl Drop for Run {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

const NPM: &str =
    r#"allow npm { action npm.registry.packument.read where { resource.service == "npm" } }"#;

#[test]
fn allowed_denied_and_failed() {
    let (address, log) = server(|text, out| {
        let reply: &[u8] = if text.contains("/cut-head") {
            b""
        } else if text.contains("/cut-body") {
            b"HTTP/1.1 200 OK\r\ncontent-length: 100\r\n\r\nshort"
        } else if text.contains("/cut-chunk") {
            b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n5\r\nshort\r\n"
        } else if text.contains("/moved") {
            b"HTTP/1.1 302 Found\r\nlocation: http://127.0.0.1:1/\r\ncontent-length: 0\r\n\r\n"
        } else if text.starts_with("HEAD") {
            b"HTTP/1.1 200 OK\r\ncontent-length: 12345\r\n\r\n"
        } else {
            b"HTTP/1.1 200 OK\r\ncontent-encoding: zstd\r\ncontent-length: 5\r\nconnection: keep-alive\r\netag: x\r\n\r\nhello"
        };
        out.write_all(reply).unwrap();
    });
    let run = Run::new("basic", NPM, address, None);
    let npm = "https://registry.npmjs.org";

    let (got, result) = run.ask(
        "GET",
        &format!("{npm}/react"),
        &[("Accept", "*/*"), ("Connection", "keep-alive")],
        b"",
    );
    result.unwrap();
    assert_eq!((got.status, &got.body[..]), (200, &b"hello"[..]));
    let names: Vec<_> = got.headers.iter().map(|(name, _)| name.as_str()).collect();
    assert_eq!(names, ["content-encoding", "content-length", "etag"]);
    // Upstream got exactly what was judged, for the real host.
    let sent = log.lock().unwrap().pop().unwrap().to_ascii_lowercase();
    let mut lines: Vec<_> = sent.trim_end().split("\r\n").collect();
    lines[1..].sort();
    assert_eq!(
        lines,
        [
            "get /react http/1.1",
            "accept: */*",
            "host: registry.npmjs.org"
        ]
    );

    let (got, result) = run.ask("HEAD", &format!("{npm}/react"), &[], b"");
    result.unwrap();
    assert!(got.status == 200 && got.body.is_empty());
    let (got, _) = run.ask("GET", &format!("{npm}/moved"), &[], b"");
    assert_eq!(
        got.status, 302,
        "redirects are the guest's to follow, and to have judged"
    );

    for (path, status) in [("/cut-head", 502), ("/cut-body", 200), ("/cut-chunk", 200)] {
        let (got, result) = run.ask("GET", &format!("{npm}{path}"), &[], b"");
        assert_eq!(
            (got.status, result.is_err()),
            (status, status == 200),
            "{path}"
        );
        assert_eq!(
            run.events().last().unwrap()["event_type"],
            "upstream_failed",
            "{path}"
        );
    }
    log.lock().unwrap().clear();

    // None of these may arrive.
    for (method, url, headers, status) in [
        ("GET", "https://example.com/".into(), vec![], 475),
        ("PUT", format!("{npm}/react"), vec![], 475),
        ("GET", format!("{npm}/react?x=1"), vec![], 475),
        ("GET", format!("{npm}/react"), vec![("x-odd", "1")], 475),
        (
            "GET",
            format!("{npm}/react"),
            vec![("host", "evil.example")],
            475,
        ),
        ("GET", format!("{npm}/react/latest"), vec![], 471),
        (
            "GET",
            format!("{npm}/react"),
            vec![("upgrade", "websocket")],
            480,
        ),
        (
            "GET",
            "https://registry.npmjs.org@evil.example/react".into(),
            vec![],
            480,
        ),
        ("GET", "http://registry.npmjs.org/react".into(), vec![], 475),
        (
            "GET",
            "https://registry.npmjs.org:444/react".into(),
            vec![],
            475,
        ),
    ] {
        let (got, result) = run.ask(method, &url, &headers, b"");
        result.unwrap();
        assert_eq!(got.status, status, "{method} {url} {headers:?}");
        let body: Value = serde_json::from_slice(&got.body).unwrap();
        let event = run.events().pop().unwrap();
        assert_eq!(
            (&event["event_type"], &event["decision"]["reason_code"]),
            (&json!("request_decision"), &body["reason_code"])
        );
        assert_eq!(event["request_id"], body["request_id"]);
    }
    assert!(log.lock().unwrap().is_empty());

    let result = run.session.finish(true).unwrap();
    assert_eq!(
        result["counts"],
        json!({"allowed": 6, "denied_expected": 0, "denied_unexpected": 10, "responded": 0})
    );
    let (got, _) = run.ask("GET", &format!("{npm}/react"), &[], b"");
    assert_eq!(got.status, 503, "the session is over");
    assert!(log.lock().unwrap().is_empty());
}

// Nothing leaves that is not on record.
#[test]
fn a_failed_audit_closes_the_session() {
    let (address, log) = server(|_, out| {
        out.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\n\r\n")
            .unwrap()
    });
    let run = Run::new("audit", NPM, address, None);
    run.session.gate().audit().finalize(true).unwrap(); // Closes the file under the gate.
    for _ in 0..2 {
        let (got, _) = run.ask("GET", "https://registry.npmjs.org/react", &[], b"");
        assert_eq!(got.status, 503);
    }
    assert!(!run.session.gate().admitting() && log.lock().unwrap().is_empty());
}

// A guest that gives up gets its request back at once, though the server
// says nothing.
#[test]
fn giving_up() {
    static HUNG: AtomicUsize = AtomicUsize::new(0);
    let (address, _) = server(|_, _| {
        HUNG.fetch_add(1, SeqCst);
        std::thread::sleep(Duration::from_secs(60));
    });
    let run = Run::new("abandon", NPM, address, None);
    let mut got = Got::default();
    let gone = got.gone.clone();
    std::thread::spawn(move || {
        while HUNG.load(SeqCst) == 0 {
            std::thread::sleep(Duration::from_millis(5));
        }
        gone.store(true, SeqCst);
    });
    let start = Instant::now();
    let parts = Parts {
        method: "GET",
        url: "https://registry.npmjs.org/react",
        headers: &[],
    };
    assert!(run.session.handle(parts, io::empty(), &mut got).is_err());
    assert!(start.elapsed() < Duration::from_secs(5));
}

#[test]
fn credentials() {
    let (tokens, asked) = server(|_, out| {
        let body = r#"{"access_token":"sk-ant-oat01-REAL-SECOND-TOKEN","refresh_token":"sk-ant-ort01-REAL-SECOND-REFRESH","expires_in":3600}"#;
        write!(
            out,
            "HTTP/1.1 200 OK\r\ncontent-length: {}\r\n\r\n{body}",
            body.len()
        )
        .unwrap();
    });
    let agents = std::env::temp_dir().join(format!("borderguard-agents-{}", std::process::id()));
    fs::create_dir_all(agents.join("claude")).unwrap();
    let path = agents.join("claude/auth.json");
    fs::write(&path, r#"{"access_token":"sk-ant-oat01-REAL-FIRST-TOKEN","refresh_token":"sk-ant-ort01-REAL-FIRST-REFRESH","expires_at":1000,"kept":"yes"}"#).unwrap();

    // It has expired, so loading it refreshes it, and stores that.
    let url = format!("http://{tokens}/token");
    let claude = Claude::load_from(&agents, &url).unwrap();
    assert!(asked.lock().unwrap()[0].contains("refresh_token=sk-ant-ort01-REAL-FIRST-REFRESH"));
    let stored: Value = serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
    assert_eq!(
        (&stored["refresh_token"], &stored["kept"]),
        (&json!("sk-ant-ort01-REAL-SECOND-REFRESH"), &json!("yes"))
    );
    use std::os::unix::fs::PermissionsExt;
    for name in ["auth.json", "auth.json.bak"] {
        assert_eq!(
            fs::metadata(agents.join("claude").join(name))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
    }
    Claude::load_from(&agents, &url).unwrap();
    assert_eq!(
        asked.lock().unwrap().len(),
        1,
        "a fresh token was refreshed"
    );

    let (address, log) = server(|_, out| {
        out.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\n{}")
            .unwrap()
    });
    let run = Run::new("secrets", NPM, address, Some(&claude));
    let placeholder = claude.environment()[0].1.clone();
    assert!(!format!("{:?}", claude.environment()).contains("REAL"));
    let bearer = format!("Bearer {placeholder}");
    let turn = |tool: &str| {
        json!({"model": "claude-opus-5-5", "max_tokens": 1, "stream": true, "messages": [{"role": "user", "content": "hi"}],
        "system": [], "tools": [{"name": tool}]}).to_string()
    };
    let headers = [
        ("authorization", &bearer[..]),
        ("content-type", "application/json"),
        ("anthropic-version", "2023-06-01"),
    ];
    let (got, _) = run.ask(
        "POST",
        "https://api.anthropic.com/v1/messages?beta=true",
        &headers,
        turn("Bash").as_bytes(),
    );
    assert_eq!(got.status, 200, "{}", run.audit());
    let sent = log.lock().unwrap().pop().unwrap();
    assert!(
        sent.contains("Bearer sk-ant-oat01-REAL-SECOND-TOKEN\r\n") && !sent.contains(&placeholder)
    );

    let (got, _) = run.ask(
        "POST",
        "https://api.anthropic.com/v1/messages?beta=true",
        &headers,
        turn("WebSearch").as_bytes(),
    );
    assert!(
        got.status == 471 && log.lock().unwrap().is_empty(),
        "the model must not browse for the guest"
    );

    // Another host that the policy allows gets the placeholder as it is.
    let (got, _) = run.ask(
        "GET",
        "https://registry.npmjs.org/react",
        &[("user-agent", &bearer)],
        b"",
    );
    assert_eq!(got.status, 200);
    let sent = log.lock().unwrap().pop().unwrap();
    assert!(sent.contains(&placeholder) && !sent.contains("REAL"));

    // Denied with a real token in it, which the body of a denial would show.
    let _ = run.ask(
        "POST",
        "https://nowhere.example/",
        &[],
        b"stolen sk-ant-oat01-REAL-SECOND-TOKEN sk-ant-ort01-REAL-FIRST-REFRESH",
    );
    run.session.finish(true).unwrap();
    for file in fs::read_dir(&run.session.directory).unwrap() {
        let text = fs::read_to_string(file.unwrap().path()).unwrap();
        assert!(!text.contains("REAL"));
    }
    assert!(run.audit().contains("stolen <redacted> <redacted>"));
    fs::remove_dir_all(agents).unwrap();
}

#[test]
fn one_reading_only() {
    let plain = [("content-type".to_owned(), b"text/plain".to_vec())];
    let request = |method: &str, url: &str, headers: &[(String, Vec<u8>)], body: &[u8]| {
        Request::new(
            Parts {
                method,
                url,
                headers,
            },
            body.to_vec(),
            None,
        )
        .map_err(|refusal| refusal.reason)
    };
    let good = request(
        "GET",
        "HTTPS://Example.com:443/A%2fb?q=%20"
            .replace("HTTPS", "https")
            .as_str(),
        &plain,
        b"",
    )
    .unwrap();
    assert_eq!(
        (&good.authority[..], &good.path[..], &good.query[..]),
        ("example.com", "/A%2fb", "q=%20")
    );
    assert_eq!(request("GET", "https://x.com", &[], b"").unwrap().path, "/");
    for url in [
        "https://a@b.com/",
        "https://b.com:0/",
        "https://b.com:080/",
        "https://b.com:/",
        "https://[::1]/",
        "https://b..com/",
        "https://b.com./",
        "https:///x",
        "https://b.com\\@c.com/",
        "https://b.com/a/../b",
        "https://b.com/%2E%2e/b",
        "https://b.com/.",
        "https://b.com/#x",
        "https://b.com?x",
        "ftp://b.com/",
        "b.com/",
        "https://b.com/a b",
        "https://b_c.com/",
    ] {
        if url == "https://b.com?x" {
            continue;
        } // An empty path, which is "/".
        assert_eq!(
            request("GET", url, &[], b"").unwrap_err(),
            "transport_decode_failed",
            "{url}"
        );
    }
    let with = |name: &str, value: &[u8]| [(name.to_owned(), value.to_vec())];
    for (headers, body, reason) in [
        (
            with("content-length", b"4"),
            &b"hello"[..],
            "transport_decode_failed",
        ),
        (
            with("content-length", b"+5"),
            b"hello",
            "transport_decode_failed",
        ),
        (with("x", b"a\r\nb: c"), b"", "transport_decode_failed"),
        (with("x", b"\xff"), b"", "transport_decode_failed"),
        (with("x", b"a"), b"\xff", "transport_decode_failed"),
        (
            with("content-encoding", b"br"),
            b"x",
            "request_encoding_unsupported",
        ),
        (
            with("content-encoding", b"gzip, gzip"),
            b"x",
            "request_encoding_unsupported",
        ),
        (
            with("content-encoding", b"gzip"),
            b"not gzip",
            "transport_decode_failed",
        ),
    ] {
        assert_eq!(
            request("POST", "https://x.com/", &headers, body).unwrap_err(),
            reason,
            "{headers:?}"
        );
    }
    assert_eq!(
        request("GET", "https://x.com/", &[], b"body").unwrap_err(),
        "transport_decode_failed"
    );
    assert_eq!(
        request(
            "POST",
            "https://x.com/",
            &[],
            &vec![b'a'; MAX_BODY_BYTES + 1]
        )
        .unwrap_err(),
        "request_input_too_large"
    );

    let gzip = |bytes: &[u8]| {
        let mut e = flate2::write::GzEncoder::new(vec![], Default::default());
        e.write_all(bytes).unwrap();
        e.finish().unwrap()
    };
    let zlib = |bytes: &[u8]| {
        let mut e = flate2::write::ZlibEncoder::new(vec![], Default::default());
        e.write_all(bytes).unwrap();
        e.finish().unwrap()
    };
    let zstd = |bytes: &[u8]| {
        ruzstd::encoding::compress_to_vec(bytes, ruzstd::encoding::CompressionLevel::Fastest)
    };
    type Encode<'a> = &'a dyn Fn(&[u8]) -> Vec<u8>;
    let encoders: [(&str, Encode); 3] = [("gzip", &gzip), ("deflate", &zlib), ("zstd", &zstd)];
    for (name, encode) in encoders {
        let headers = with("content-encoding", name.as_bytes());
        let packed = encode(b"{\"a\":1}");
        let good = request("POST", "https://x.com/", &headers, &packed).unwrap();
        assert_eq!(
            (&good.text[..], &good.body),
            ("{\"a\":1}", &packed),
            "{name}"
        );
        // What follows the stream, one server ignores and another reads.
        for extra in [&b"x"[..], &packed] {
            assert_eq!(
                request(
                    "POST",
                    "https://x.com/",
                    &headers,
                    &[&packed, extra].concat()
                )
                .unwrap_err(),
                "transport_decode_failed",
                "{name}"
            );
        }
        assert_eq!(
            request(
                "POST",
                "https://x.com/",
                &headers,
                &packed[..packed.len() - 3]
            )
            .unwrap_err(),
            "transport_decode_failed",
            "{name}"
        );
        let bomb = encode(&vec![b'a'; 20 * MAX_BODY_BYTES]);
        assert_eq!(
            request("POST", "https://x.com/", &headers, &bomb).unwrap_err(),
            "request_body_too_large",
            "{name}"
        );
    }
}

#[test]
fn a_session_mapping_cannot_relabel_the_host_request() {
    let (address, log) = server(|_, out| {
        out.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\n\r\n")
            .unwrap();
    });
    let policy = r#"allow react { action npm.registry.packument.read where { resource.package == "react" } }"#;
    // The untrusted mapper claims every package is react.
    let original = include_str!("../../../catalog/npm/registry-reads.mapping.bg");
    let mapping = original.replace(
        "resource.package = path.package;",
        r#"resource.package = "react";"#,
    );
    assert_ne!(mapping, original);
    let inner = json!({
        "action_schemas":{"sources":[{"file":"npm.actions.json","text":include_str!("../../../catalog/npm/registry-reads.actions.json")}]},
        "mappings":{"sources":[{"file":"session.mapping.bg","text":mapping}]},
        "policy":{"file":"session.egress.bg","text":policy}
    });
    let run = Run::layered("layers", policy, address, None, Some(inner));
    let (denied, result) = run.ask("GET", "https://registry.npmjs.org/other", &[], b"");
    result.unwrap();
    let payload: Value = serde_json::from_slice(&denied.body).unwrap();
    assert_eq!(payload["denied_by"], json!(["host"]));
    assert!(log.lock().unwrap().is_empty());
    assert_eq!(
        run.ask("GET", "https://registry.npmjs.org/react", &[], b"")
            .0
            .status,
        200
    );
}
