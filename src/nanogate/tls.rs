//! Host-only TLS endpoint for connections to the VM gateway.
use rcgen::{BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair, KeyUsagePurpose};
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use rustls::{ServerConfig, ServerConnection};
use std::collections::HashMap;
use std::cell::Cell;
thread_local! { static CERT_US: Cell<Option<u64>> = const { Cell::new(None) }; }
use std::io::{self, Read, Write};
use std::sync::{Arc, Mutex};
use std::time::Instant;


use crate::limits::gateway::CERTIFICATES;

/// trust.rs has a hash of it.
const SUBJECT: &str = "nano gateway of this VM";

fn failure(error: impl std::error::Error + Send + Sync + 'static) -> io::Error { io::Error::other(error) }

pub struct Authority { issuer: Issuer<'static, KeyPair>, pem: String, made: Mutex<HashMap<String, Arc<CertifiedKey>>> }

impl std::fmt::Debug for Authority {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result { f.write_str("Authority") }
}

// The clock can be a little off, and nothing here lives long.
fn lifetime(params: &mut CertificateParams) {
    params.not_before = rcgen::date_time_ymd(2020, 1, 1);
    params.not_after = rcgen::date_time_ymd(2049, 1, 1);
}

impl Authority {
    pub fn new() -> io::Result<Authority> {
        let mut params = CertificateParams::default();
        params.distinguished_name.push(DnType::CommonName, SUBJECT);
        params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        lifetime(&mut params);
        let key = KeyPair::generate().map_err(failure)?;
        let pem = params.self_signed(&key).map_err(failure)?.pem();
        Ok(Authority { issuer: Issuer::new(params, key), pem, made: Mutex::default() })
    }

    /// The certificate, never the key.
    pub fn pem(&self) -> &str { &self.pem }

    pub fn serve(self) -> Arc<ServerConfig> {
        // It lacks post-quantum key exchange, which traffic that never leaves
        // the VM has no use for.
        #[allow(deprecated)]
        let provider = rustls::crypto::ring::default_provider();
        let mut config = ServerConfig::builder_with_provider(Arc::new(provider))
            .with_safe_default_protocol_versions().expect("ring has them all")
            .with_no_client_auth()
            .with_cert_resolver(Arc::new(self));
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        Arc::new(config)
    }

    fn certificate(&self, name: &str) -> io::Result<CertifiedKey> {
        let mut params = CertificateParams::new(vec![name.to_owned()]).map_err(failure)?;
        params.distinguished_name.push(DnType::CommonName, "nano gateway");
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        params.use_authority_key_identifier_extension = true;
        lifetime(&mut params);
        let key = KeyPair::generate().map_err(failure)?;
        let certificate: CertificateDer = params.signed_by(&key, &self.issuer).map_err(failure)?.into();
        let key = rustls::crypto::ring::sign::any_supported_type(&PrivateKeyDer::Pkcs8(key.serialize_der().into())).map_err(failure)?;
        Ok(CertifiedKey::new(vec![certificate], key))
    }
}

impl ResolvesServerCert for Authority {
    fn resolve(&self, hello: ClientHello) -> Option<Arc<CertifiedKey>> {
        // Without a name the program connected to an address, which only the
        // gateway's own can be.
        let name = hello.server_name().unwrap_or("127.0.0.80").to_ascii_lowercase();
        let mut made = self.made.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(certificate) = made.get(&name) { return Some(certificate.clone()) }
        let t0 = Instant::now();
        let certificate = Arc::new(self.certificate(&name).ok()?);
        CERT_US.set(Some(t0.elapsed().as_micros() as u64));
        if made.len() >= CERTIFICATES { made.clear(); }
        made.insert(name, certificate.clone());
        Some(certificate)
    }
}

use crate::limits::gateway::{CONNECTIONS, TLS_BYTES};
use crate::{Exchange, invalid};
use crate::window::Fields;

// Each service has its own issuer, certificate cache and TLS connections.
// An index is local to this VM. Never wait on guest I/O while holding a lock.
pub(super) struct Endpoint {
    pem: String,
    config: Arc<ServerConfig>,
    connections: Vec<Mutex<Option<ServerConnection>>>,
}

impl Endpoint {
    pub(super) fn new() -> io::Result<Self> {
        let authority = Authority::new()?;
        Ok(Self {
            pem: authority.pem().to_owned(),
            config: authority.serve(),
            connections: (0..CONNECTIONS).map(|_| Mutex::new(None)).collect(),
        })
    }

    pub(super) fn answer(&self, mut exchange: Exchange, mut fields: Fields<'_>) -> io::Result<()> {
        let bad = || invalid("invalid gateway TLS operation");
        let (Some(Ok(op)), Some(Ok(id)), Some(Ok(data)), None) =
            (fields.next(), fields.next(), fields.next(), fields.next()) else { return Err(bad()) };
        let id = u32::from_le_bytes(id.try_into().map_err(|_| bad())?) as usize;
        if data.len() > TLS_BYTES { return Err(bad()) }
        let mut wire = Vec::new();
        let mut plain = Vec::new();
        let mut state = 0u8;
        if op == b"ca" && data.is_empty() {
            plain.extend(self.pem.as_bytes());
        } else {
            let mut slot = self.connections.get(id).ok_or_else(bad)?.lock().map_err(|_| bad())?;
            match op {
                b"open" if data.is_empty() && slot.is_none() => {
                    *slot = Some(ServerConnection::new(self.config.clone()).map_err(failure)?);
                }
                b"close" if data.is_empty() => *slot = None,
                b"read" | b"write" => {
                    let conn = slot.as_mut().ok_or_else(bad)?;
                    if op == b"read" {
                        let mut input = data;
                        while !input.is_empty() {
                            if conn.read_tls(&mut input)? == 0 { return Err(bad()) }
                            let status = conn.process_new_packets().map_err(failure)?;
                            if status.peer_has_closed() { state = 2; }
                            let n = status.plaintext_bytes_to_read();
                            let start = plain.len();
                            plain.resize(start + n, 0);
                            conn.reader().read_exact(&mut plain[start..])?;
                        }
                    } else {
                        if conn.is_handshaking() { return Err(bad()) }
                        conn.writer().write_all(data)?;
                    }
                    if conn.is_handshaking() { state = 1; }
                    while conn.wants_write() { conn.write_tls(&mut wire)?; }
                }
                _ => return Err(bad()),
            }
        }
        // The response head describes the two consecutive body slices.
        let elapsed = CERT_US.take().unwrap_or_default().to_le_bytes();
        exchange.respond(200, &[("state", &[state]), ("generation", &elapsed),
            ("wire", &(wire.len() as u32).to_le_bytes()), ("plain", &(plain.len() as u32).to_le_bytes())])?;
        exchange.write_all(&wire)?;
        exchange.write_all(&plain)?;
        exchange.finish();
        Ok(())
    }
}
