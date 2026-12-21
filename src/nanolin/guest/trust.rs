//! Hand the public offer to the VFS before starting the Linux workload.
use crate::trust::{Trust, TrustBroker};
use std::process::Command;
use std::io;
use std::net::Ipv4Addr;

const CERTIFICATE: &str = "/certs/ca.pem";

/// Clients that consult their own trust configuration.
const VARIABLES: &[&str] = &["SSL_CERT_FILE", "NODE_EXTRA_CA_CERTS", "CURL_CA_BUNDLE", "REQUESTS_CA_BUNDLE", "PIP_CERT", "GIT_SSL_CAINFO",
    "CARGO_HTTP_CAINFO", "NIX_SSL_CERT_FILE", "DENO_CERT", "AWS_CA_BUNDLE"];

pub fn broker(cmd: &mut Command, resolver: Ipv4Addr) -> TrustBroker<impl FnOnce(Trust<'_>) -> io::Result<()> + '_> {
    TrustBroker(move |offer: Trust<'_>| {
        let bundle = match offer {
            Trust::System => None,
            Trust::Exclusive(pem) => Some(pem.to_owned()),
            Trust::Additional(pem) => {
                let mut roots = system_roots();
                if !roots.ends_with('\n') { roots.push('\n'); }
                roots.push_str(pem);
                Some(roots)
            }
        };
        present(bundle.as_deref(), resolver)?;
        if bundle.is_some() {
            cmd.envs(VARIABLES.iter().map(|name| (*name, CERTIFICATE)));
        }
        Ok(())
    })
}

// For selective passthrough, seed the explicit bundle from the launcher image.
fn system_roots() -> String {
    ["/etc/ssl/certs/ca-certificates.crt", "/etc/ssl/cert.pem", "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem"]
        .into_iter().find_map(|path| std::fs::read_to_string(path).ok()).unwrap_or_default()
}

fn present(bundle: Option<&str>, gateway: Ipv4Addr) -> io::Result<()> {
    let resolver = format!("nameserver {gateway}\n");
    let pem = bundle.unwrap_or_default();
    let data = [pem.as_ptr() as usize, pem.len(), resolver.as_ptr() as usize, resolver.len()];
    let ret = unsafe {
        libc::mount(c"trust".as_ptr(), c"/".as_ptr(), c"nanolin.trust".as_ptr(),
            libc::MS_RDONLY, data.as_ptr().cast())
    };
    if ret < 0 { return Err(io::Error::last_os_error()) }
    Ok(())
}
