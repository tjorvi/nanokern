//! The real connection, the port of `fetch.ts`: never to an address of the
//! host's own networks, never redirected, and never retried.

use std::io::Read;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, RwLock};
use std::time::Duration;

pub use ureq::http;
use http::Uri;
use ureq::tls::{RootCerts, TlsConfig};
use ureq::unversioned::resolver::{DefaultResolver, ResolvedSocketAddrs, Resolver};
use ureq::unversioned::transport::{DefaultConnector, NextTimeout};

use crate::transport::{Request, is_hop_by_hop};

// Both forwarded traffic and host-side token refresh follow the OS trust
// policy. This is independent of the gateway CA presented inside the VM.
pub(crate) fn host_tls() -> TlsConfig {
    TlsConfig::builder()
        .root_certs(RootCerts::PlatformVerifier)
        .build()
}

/// Kept open for reuse, to one host and in all. Each costs a socket and some
/// 100 KB of buffers. Past it the connection closes after its response.
const IDLE_PER_HOST: usize = 64;
const IDLE: usize = 128;
const CONNECT: Duration = Duration::from_secs(30);
/// Silence from either end of a connection, as in Node's fetch.
const SILENCE: Duration = Duration::from_secs(300);

/// Whether an address is somewhere only the host can reach, or nowhere.
pub fn is_internal(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(ip) => internal_v4(ip),
        IpAddr::V6(ip) => internal_v6(ip),
    }
}

fn internal_v4(ip: Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    ip.is_private() || ip.is_loopback() || ip.is_link_local() || ip.is_documentation() || a == 0 || a >= 224
        || (a == 100 && b & 0xc0 == 64) // Carrier NAT, which VPNs use too.
        || (a == 198 && b & 0xfe == 18) || (a == 192 && b == 0 && c == 0)
}

fn internal_v6(ip: Ipv6Addr) -> bool {
    let s = ip.segments();
    // Global unicast only, without the ranges that carry an IPv4 address
    // (Teredo, 6to4) or are for documentation. NAT64 is outside 2000::/3.
    s[0] & 0xe000 != 0x2000
        || s[0] == 0x2002
        || (s[0] == 0x2001 && (s[1] < 0x200 || s[1] == 0xdb8))
        || s[0] == 0x3fff
}

// Checks the very addresses that are then connected to, so a name that
// changes its mind in between gains nothing.
#[derive(Debug, Default)]
struct Guarded(DefaultResolver);

impl Resolver for Guarded {
    fn resolve(
        &self,
        uri: &Uri,
        config: &ureq::config::Config,
        timeout: NextTimeout,
    ) -> Result<ResolvedSocketAddrs, ureq::Error> {
        let found = self.0.resolve(uri, config, timeout)?;
        let mut allowed = self.empty();
        for address in found.iter().filter(|address| !is_internal(address.ip())) {
            allowed.push(*address);
        }
        if allowed.is_empty() {
            Err(ureq::Error::HostNotFound)
        } else {
            Ok(allowed)
        }
    }
}

/// A credential the guest only has a placeholder for.
#[derive(Clone)]
pub struct Secret {
    pub placeholder: String,
    /// The only authorities that may see the real one.
    pub authorities: Vec<String>,
    pub value: Arc<RwLock<String>>,
}

impl Secret {
    pub fn read(&self) -> String {
        self.value
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }
}

/// Host-only authentication of the final outbound POST, after policy and audit.
pub type Signer = Box<dyn Fn(&mut http::Request<&[u8]>) -> std::io::Result<()> + Send + Sync>;

pub struct Upstream {
    pub(crate) signer: Option<Signer>,
    agent: ureq::Agent,
    broker: TrustBroker,
    stand_in: Option<SocketAddr>,
}

pub struct Response {
    pub status: u16,
    pub headers: Vec<(String, Vec<u8>)>,
    pub body: Box<dyn Read + Send>,
}

impl Upstream {
    /// `stand_in`, for tests, gets every request in place of the real host, in
    /// plain HTTP. It has to be on the loopback interface.
    pub fn new(secrets: Vec<Secret>, stand_in: Option<SocketAddr>) -> Upstream {
        assert!(
            stand_in.is_none_or(|address| address.ip().is_loopback()),
            "a stand-in has to be local"
        );
        let config = ureq::Agent::config_builder()
            .tls_config(host_tls())
            .proxy(None)
            .max_redirects(0)
            .max_redirects_will_error(false)
            .http_status_as_error(false)
            .allow_non_standard_methods(true)
            // Nothing that was not in the request that was judged.
            .user_agent(ureq::config::AutoHeaderValue::None)
            .accept(ureq::config::AutoHeaderValue::None)
            .accept_encoding(ureq::config::AutoHeaderValue::None)
            .max_idle_connections(IDLE)
            .max_idle_connections_per_host(IDLE_PER_HOST)
            .timeout_resolve(Some(CONNECT))
            .timeout_connect(Some(CONNECT))
            .timeout_per_read(Some(SILENCE))
            .timeout_per_write(Some(SILENCE))
            .build();
        let agent = match stand_in {
            Some(_) => ureq::Agent::with_parts(
                config,
                DefaultConnector::default(),
                DefaultResolver::default(),
            ),
            None => {
                ureq::Agent::with_parts(config, DefaultConnector::default(), Guarded::default())
            }
        };
        Upstream {
            signer: None,
            agent,
            broker: TrustBroker { secrets },
            stand_in,
        }
    }

    /// Sends the request that was judged, with real credentials in place of
    /// their placeholders. The body comes as the server encoded it.
    pub fn send(&self, request: &Request) -> Result<Response, ureq::Error> {
        let origin = match self.stand_in {
            Some(address) => format!("http://{address}"),
            None => format!("{}://{}", request.scheme, request.authority),
        };
        let query = if request.query.is_empty() {
            String::new()
        } else {
            format!("?{}", request.query)
        };
        let mut builder = http::Request::builder()
            .method(request.method.as_str())
            .uri(format!("{origin}{}{query}", request.path))
            .header("host", &request.authority);
        for (name, value) in &request.headers {
            if matches!(name.as_str(), "host" | "content-length") {
                continue;
            } // Both were checked.
            builder = builder.header(name, self.broker.inject(request, name, value));
        }
        let response = if matches!(request.method.as_str(), "POST" | "PUT" | "PATCH") {
            let mut outbound = builder.body(&request.body[..])?;
            if request.method == "POST" && let Some(sign) = &self.signer {
                sign(&mut outbound).map_err(ureq::Error::Io)?;
            }
            self.agent.run(outbound)?
        } else {
            self.agent.run(builder.body(())?)? // `Request` has checked that there is none.
        };
        let (parts, body) = response.into_parts();
        let headers = parts
            .headers
            .iter()
            .filter(|(name, _)| !is_hop_by_hop(name.as_str()) && *name != "alt-svc")
            .map(|(name, value)| (name.to_string(), value.as_bytes().to_vec()))
            .collect();
        Ok(Response {
            status: parts.status.as_u16(),
            headers,
            body: Box::new(body.into_reader()),
        })
    }
}

/// Host side of trust brokering. Only the final outbound header sees the
/// credential, after policy evaluation and before transport.
struct TrustBroker {
    secrets: Vec<Secret>,
}

impl TrustBroker {
    fn inject(&self, request: &Request, name: &str, value: &str) -> String {
        if name != "authorization" || request.headers.iter().filter(|(k, _)| k == name).count() > 1 {
            return value.to_owned();
        }
        for secret in &self.secrets {
            if value.strip_prefix("Bearer ") == Some(secret.placeholder.as_str())
                && request.scheme == "https"
                && secret.authorities.contains(&request.authority)
            {
                return format!("Bearer {}", secret.read());
            }
        }
        value.to_owned()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn upstream_uses_host_certificate_verification() {
        let upstream = Upstream::new(vec![], None);
        assert!(matches!(
            upstream.agent.config().tls_config().root_certs(),
            RootCerts::PlatformVerifier
        ));
        assert!(!upstream.agent.config().tls_config().disable_verification());
    }

    #[test]
    fn broker_only_injects_for_the_authorized_https_origin() {
        let broker = TrustBroker {
            secrets: vec![Secret {
                placeholder: "placeholder".into(),
                authorities: vec!["allowed.example".into()],
                value: Arc::new(RwLock::new("credential".into())),
            }],
        };
        for (url, expected) in [
            ("https://allowed.example/", "Bearer credential"),
            ("http://allowed.example/", "Bearer placeholder"),
            ("https://other.example/", "Bearer placeholder"),
        ] {
            let parts = crate::transport::Parts {
                method: "GET",
                url,
                headers: &[],
            };
            let mut request = Request::new(parts, vec![], None).unwrap();
            let bearer = "Bearer placeholder";
            assert_eq!(broker.inject(&request, "authorization", bearer), expected);
            assert_eq!(broker.inject(&request, "x-other", bearer), bearer);
            let partial = "Bearer placeholder-extra";
            assert_eq!(broker.inject(&request, "authorization", partial), partial);
            request.headers.push(("authorization".into(), bearer.into()));
            request.headers.push(("authorization".into(), bearer.into()));
            assert_eq!(broker.inject(&request, "authorization", bearer), bearer);
        }
    }

    #[test]
    fn internal_addresses() {
        for ip in [
            "127.0.0.1",
            "127.9.9.9",
            "10.1.2.3",
            "172.16.0.1",
            "172.31.255.255",
            "192.168.1.1",
            "169.254.169.254",
            "100.64.0.1",
            "100.127.0.1",
            "0.0.0.0",
            "224.0.0.1",
            "255.255.255.255",
            "198.18.0.1",
            "192.0.0.1",
            "::1",
            "::",
            "fe80::1",
            "fd00::1",
            "fc00::1",
            "ff02::1",
            "::ffff:127.0.0.1",
            "::ffff:8.8.8.8",
            "64:ff9b::7f00:1",
            "2002:7f00:1::",
            "2001::1",
            "2001:db8::1",
        ] {
            assert!(is_internal(ip.parse().unwrap()), "{ip}");
        }
        for ip in [
            "1.1.1.1",
            "104.16.0.35",
            "172.15.0.1",
            "172.32.0.1",
            "100.63.0.1",
            "100.128.0.1",
            "192.0.1.1",
            "198.17.0.1",
            "2606:4700::6810:23",
            "2001:4860:4860::8888",
            "2a00:1450::1",
        ] {
            assert!(!is_internal(ip.parse().unwrap()), "{ip}");
        }
    }

    // By address and by name, without the gate in front.
    #[test]
    fn the_hosts_own_services_are_out_of_reach() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let port = listener.local_addr().unwrap().port();
        for host in ["127.0.0.1", "localhost", "0.0.0.0", "2130706433", "0x7f.1"] {
            let parts = crate::transport::Parts {
                method: "GET",
                url: &format!("http://{host}:{port}/"),
                headers: &[],
            };
            let request = Request::new(parts, vec![], None).unwrap();
            assert!(
                Upstream::new(vec![], None).send(&request).is_err(),
                "{host}"
            );
        }
        assert!(listener.accept().is_err(), "something connected");
    }
}
