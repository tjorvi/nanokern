//! Turns what a guest asks for into the request the engine judges. The same
//! `Request` is what goes upstream, so whatever a server could read in another
//! way than the engine is refused here, not repaired.

use std::io::Read;

use borderguard_engine::{Header, TransportRequest};
use serde_json::{Value, json};

/// As `MAX_BODY_BYTES` in the engine.
pub const MAX_BODY_BYTES: usize = 1024 * 1024;

/// Between the guest and its side of the connection only. Dropped before the
/// request is judged, so they neither count nor leave.
const HOP_BY_HOP: [&str; 9] = [
    "connection",
    "keep-alive",
    "proxy-connection",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailer",
    "transfer-encoding",
    "expect",
];

pub fn is_hop_by_hop(name: &str) -> bool {
    HOP_BY_HOP.contains(&name) || name == "upgrade"
}

#[derive(Clone, Debug)]
pub struct Request {
    pub scheme: String,
    pub authority: String,
    pub method: String,
    pub path: String,
    pub query: String,
    /// Names in lower case.
    pub headers: Vec<(String, String)>,
    /// What goes upstream.
    pub body: Vec<u8>,
    /// The body without its Content-Encoding, for the engine.
    pub text: String,
    pub principal: Option<String>,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Refusal {
    pub reason: &'static str,
    pub detail: String,
}

impl Refusal {
    pub fn message(&self) -> String {
        let message = match self.reason {
            "request_input_too_large" | "request_body_too_large" => {
                "the request body exceeded the configured bound"
            }
            "request_encoding_unsupported" => {
                "the request declares a Content-Encoding Border Guard cannot decode"
            }
            "request_upgrade_unsupported" => {
                "protocol upgrades are not forwarded: frames after the handshake cannot be evaluated"
            }
            _ => "the request could not be represented safely",
        };
        if self.detail.is_empty() {
            message.into()
        } else {
            format!("{message} ({})", self.detail)
        }
    }
}

fn refuse<T>(reason: &'static str, detail: impl Into<String>) -> Result<T, Refusal> {
    Err(Refusal {
        reason,
        detail: detail.into(),
    })
}

/// What a guest asked for, taken apart but not yet trusted.
#[derive(Clone, Copy)]
pub struct Parts<'a> {
    pub method: &'a str,
    pub url: &'a str,
    pub headers: &'a [(String, Vec<u8>)],
}

struct Url<'a> {
    scheme: &'a str,
    authority: String,
    path: &'a str,
    query: &'a str,
}

fn split(url: &str) -> Option<Url<'_>> {
    let (scheme, rest) = url.split_once("://")?;
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let (authority, rest) = rest.split_at(end);
    let (path, query) = rest.split_once('?').unwrap_or((rest, ""));
    let authority = authority.to_ascii_lowercase();
    let port = match scheme {
        "https" => ":443",
        "http" => ":80",
        _ => return None,
    };
    let authority = authority
        .strip_suffix(port)
        .map_or(authority.clone(), str::to_owned);
    Some(Url {
        scheme,
        authority,
        path: if path.is_empty() { "/" } else { path },
        query,
    })
}

// A name or an IPv4 address, maybe with a port. Nothing a URL parser could
// take for user information or an address in disguise.
fn plain_authority(authority: &str) -> bool {
    let (host, port) = authority.split_once(':').unwrap_or((authority, "1"));
    !host.is_empty()
        && !host.starts_with('.')
        && !host.ends_with('.')
        && !host.contains("..")
        && host
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'.')
        && port
            .parse::<u16>()
            .is_ok_and(|n| n > 0 && n.to_string() == port)
}

// Servers and proxies may resolve these, the engine does not.
fn dotted(path: &str) -> bool {
    path.split('/').any(|segment| {
        matches!(
            segment.to_ascii_lowercase().replace("%2e", ".").as_str(),
            "." | ".."
        )
    })
}

pub fn is_upgrade(parts: Parts) -> bool {
    parts
        .headers
        .iter()
        .any(|(name, value)| match name.to_ascii_lowercase().as_str() {
            "upgrade" | "sec-websocket-key" | "sec-websocket-version" => true,
            "connection" => String::from_utf8_lossy(value)
                .split(',')
                .any(|token| token.trim().eq_ignore_ascii_case("upgrade")),
            _ => false,
        })
}

/// What is known of a request that cannot be judged. No body, since none was
/// recovered.
pub fn describe(parts: Parts, principal: Option<&str>) -> Value {
    let url = split(parts.url).unwrap_or(Url {
        scheme: "https",
        authority: String::new(),
        path: "",
        query: "",
    });
    let headers: Vec<_> = parts.headers.iter()
        .map(|(name, value)| json!({"name": name.to_ascii_lowercase(), "value": String::from_utf8_lossy(value)})).collect();
    json!({"scheme": url.scheme, "authority": url.authority, "method": parts.method, "path": url.path,
        "query": url.query, "headers": headers, "principal": principal})
}

fn decode(bytes: &[u8], encoding: &str) -> Result<Vec<u8>, Refusal> {
    let encodings: Vec<_> = encoding
        .split(',')
        .map(|word| word.trim().to_ascii_lowercase())
        .filter(|word| !word.is_empty() && word != "identity")
        .collect();
    // Each decoder reads from `rest` and stops where its stream ends.
    let mut rest = bytes;
    let mut out = Vec::new();
    let limit = MAX_BODY_BYTES as u64 + 1;
    let read = match encodings.iter().map(String::as_str).collect::<Vec<_>>()[..] {
        [] => return Ok(bytes.to_vec()),
        ["gzip"] => flate2::bufread::GzDecoder::new(&mut rest)
            .take(limit)
            .read_to_end(&mut out)
            .map_err(|_| ()),
        ["deflate"] => flate2::bufread::ZlibDecoder::new(&mut rest)
            .take(limit)
            .read_to_end(&mut out)
            .map_err(|_| ()),
        ["zstd"] => ruzstd::decoding::StreamingDecoder::new(&mut rest)
            .map_err(|_| ())
            .and_then(|decoder| decoder.take(limit).read_to_end(&mut out).map_err(|_| ())),
        // Brotli's decoder does not say where its stream ends.
        _ => return refuse("request_encoding_unsupported", ""),
    };
    if out.len() > MAX_BODY_BYTES {
        return refuse(
            "request_body_too_large",
            format!("body {} bytes read", bytes.len()),
        );
    }
    // One decoder may ignore what follows the stream and another decode it.
    if read.is_err() || !rest.is_empty() {
        return refuse(
            "transport_decode_failed",
            "the body is not what its encoding says",
        );
    }
    Ok(out)
}

impl Request {
    pub fn new(parts: Parts, body: Vec<u8>, principal: Option<&str>) -> Result<Request, Refusal> {
        if is_upgrade(parts) {
            return refuse("request_upgrade_unsupported", "");
        }
        let Some(url) = split(parts.url) else {
            return refuse("transport_decode_failed", "bad URL");
        };
        if !plain_authority(&url.authority)
            || url.path.contains('#')
            || url.query.contains('#')
            || !url.path.starts_with('/')
            || dotted(url.path)
            || !parts
                .url
                .bytes()
                .all(|b| b.is_ascii_graphic() && !b"\"<>\\^`{|}".contains(&b))
        {
            return refuse(
                "transport_decode_failed",
                "the URL has more than one reading",
            );
        }
        if body.len() > MAX_BODY_BYTES {
            return refuse(
                "request_input_too_large",
                format!("more than {MAX_BODY_BYTES} bytes"),
            );
        }
        // Servers disagree on whether such a body exists.
        if !body.is_empty() && !matches!(parts.method, "POST" | "PUT" | "PATCH") {
            return refuse("transport_decode_failed", "this method has no body");
        }
        let mut headers = Vec::new();
        let mut encoding = None;
        for (name, value) in parts.headers {
            let name = name.to_ascii_lowercase();
            if HOP_BY_HOP.contains(&name.as_str()) {
                continue;
            }
            let Some(value) = std::str::from_utf8(value).ok().filter(|value| {
                value
                    .bytes()
                    .all(|b| b == b'\t' || (b >= 0x20 && b != 0x7f))
            }) else {
                return refuse("transport_decode_failed", "a header is not text");
            };
            match name.as_str() {
                "content-length" => {
                    if value != body.len().to_string() {
                        return refuse("transport_decode_failed", "content-length is wrong");
                    }
                    if body.is_empty() && matches!(parts.method, "GET" | "HEAD") {
                        continue;
                    }
                }
                "content-encoding" if encoding.replace(value.to_owned()).is_some() => {
                    return refuse("request_encoding_unsupported", "");
                }
                _ => {}
            }
            headers.push((name, value.to_owned()));
        }
        let decoded = decode(&body, encoding.as_deref().unwrap_or(""))?;
        let Ok(text) = String::from_utf8(decoded) else {
            return refuse("transport_decode_failed", "the body is not text");
        };
        Ok(Request {
            scheme: url.scheme.into(),
            authority: url.authority,
            method: parts.method.into(),
            path: url.path.into(),
            query: url.query.into(),
            headers,
            body,
            text,
            principal: principal.map(str::to_owned),
        })
    }

    pub fn for_engine(&self) -> TransportRequest {
        TransportRequest {
            scheme: self.scheme.clone(),
            authority: self.authority.clone(),
            method: self.method.clone(),
            path: self.path.clone(),
            query: self.query.clone(),
            headers: self
                .headers
                .iter()
                .map(|(name, value)| Header {
                    name: name.clone(),
                    value: value.clone(),
                })
                .collect(),
            body: self.text.clone(),
            principal: self.principal.clone(),
        }
    }

    pub fn to_json(&self) -> Value {
        let headers: Vec<_> = self
            .headers
            .iter()
            .map(|(name, value)| json!({"name": name, "value": value}))
            .collect();
        json!({"scheme": self.scheme, "authority": self.authority, "method": self.method, "path": self.path,
            "query": self.query, "headers": headers, "body": self.text, "principal": self.principal})
    }
}
