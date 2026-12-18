//! The gateway's end of HTTPS. Programs check certificates, so it has one for
//! each name they ask for, from an authority made when the VM starts. The
//! key is in this process's memory and opens nothing outside the VM. The
//! provider makes the real connection and checks the real certificate.
use rcgen::{BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair, KeyUsagePurpose};
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use rustls::{ServerConfig, ServerConnection};
use std::collections::HashMap;
use std::io::{self, Read, Write};
use std::net::TcpStream;
use std::sync::{Arc, Mutex};
use std::time::Instant;

static CERT_US: Mutex<Vec<u64>> = Mutex::new(Vec::new());

pub fn cert_samples() -> Vec<u64> {
    CERT_US.lock().unwrap_or_else(|p| p.into_inner()).clone()
}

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
        CERT_US.lock().unwrap_or_else(|p| p.into_inner()).push(t0.elapsed().as_micros() as u64);
        if made.len() >= CERTIFICATES { made.clear(); }
        made.insert(name, certificate.clone());
        Some(certificate)
    }
}

/// A connection in TLS. Dropping it says nothing to the client, so only a
/// `flush` that was the last says that all went well.
pub struct Stream<'a> { connection: ServerConnection, socket: &'a TcpStream }

impl<'a> Stream<'a> {
    pub fn new(connection: ServerConnection, socket: &'a TcpStream) -> Stream<'a> { Stream { connection, socket } }
}

impl Read for Stream<'_> {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> { rustls::Stream::new(&mut self.connection, &mut &*self.socket).read(bytes) }
}

impl Write for Stream<'_> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> { rustls::Stream::new(&mut self.connection, &mut &*self.socket).write(bytes) }
    fn flush(&mut self) -> io::Result<()> { rustls::Stream::new(&mut self.connection, &mut &*self.socket).flush() }
}
