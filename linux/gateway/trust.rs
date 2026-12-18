//! Tells the programs in the VM about the gateway. /certs is in memory and is
//! the one true place. Linux has no such convention, so it also shows up
//! where distributions keep their authorities, and in the environment.
//! Nothing is written to the VM's disk.
use std::ffi::CString;
use std::io;
use std::net::Ipv4Addr;
use std::path::Path;

pub const CERTIFICATE: &str = "/certs/ca.pem";

/// What tells programs which authorities to trust. Nothing else in the VM is
/// reachable over the network, so it can be this one alone.
pub const VARIABLES: [&str; 10] = ["SSL_CERT_FILE", "NODE_EXTRA_CA_CERTS", "CURL_CA_BUNDLE", "REQUESTS_CA_BUNDLE", "PIP_CERT", "GIT_SSL_CAINFO",
    "CARGO_HTTP_CAINFO", "NIX_SSL_CERT_FILE", "DENO_CERT", "AWS_CA_BUNDLE"];

// The same file under the names that programs look for in such a directory:
// Debian's, Fedora's, and OpenSSL's, which is `openssl x509 -subject_hash` of
// tls::SUBJECT.
const NAMES: [&str; 4] = ["ca.pem", "ca-certificates.crt", "ca-bundle.crt", "bd13c675.0"];
// Debian, Alpine, Arch; on Fedora a link to its own.
const DIRECTORY: &str = "/etc/ssl/certs";
// Alpine and BSD; openSUSE, twice; Fedora.
const FILES: [&str; 4] = ["/etc/ssl/cert.pem", "/etc/ssl/ca-bundle.pem", "/var/lib/ca-certificates/ca-bundle.pem",
    "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem"];

fn mount(source: &str, target: &str, kind: &str, flags: libc::c_ulong) -> io::Result<()> {
    let [source, target, kind] = [source, target, kind].map(|text| CString::new(text).unwrap());
    if unsafe { libc::mount(source.as_ptr(), target.as_ptr(), kind.as_ptr(), flags, std::ptr::null()) } < 0 { return Err(io::Error::last_os_error()) }
    Ok(())
}

pub fn publish_resolver(gateway: Ipv4Addr) -> io::Result<()> {
    let name = |what: &str, error: io::Error| io::Error::new(error.kind(), format!("{what}: {error}"));
    if !Path::new("/certs").is_dir() {
        std::fs::create_dir("/certs").map_err(|error| name("a read-only volume needs an empty /certs", error))?;
    }
    mount("tmpfs", "/certs", "tmpfs", 0).map_err(|error| name("mounting it", error))?;
    let resolver = "/certs/resolv.conf";
    std::fs::write(resolver, format!("nameserver {gateway}\n"))?;
    mount("", "/certs", "", libc::MS_REMOUNT | libc::MS_RDONLY).map_err(|error| name("making it read-only", error))?;
    let config = "/etc/resolv.conf";
    if !Path::new(config).exists() { std::fs::write(config, "").map_err(|error| name("a read-only volume needs an /etc/resolv.conf", error))?; }
    mount(resolver, config, "", libc::MS_BIND).map_err(|error| name(config, error))
}

pub fn publish(pem: &str, gateway: Ipv4Addr, keep_system: bool) -> io::Result<()> {
    let name = |what: &str, error: io::Error| io::Error::new(error.kind(), format!("{what}: {error}"));
    let mut bundle = String::new();
    if keep_system {
        for path in ["/etc/ssl/certs/ca-certificates.crt", "/etc/ssl/cert.pem", "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem"] {
            if let Ok(existing) = std::fs::read_to_string(path) {
                bundle = existing;
                if !bundle.ends_with('\n') { bundle.push('\n'); }
                break;
            }
        }
    }
    bundle.push_str(pem);
    let pem = bundle.as_str();
    if !Path::new("/certs").is_dir() {
        std::fs::create_dir("/certs").map_err(|error| name("a read-only volume needs an empty /certs", error))?;
    }
    mount("tmpfs", "/certs", "tmpfs", 0).map_err(|error| name("mounting it", error))?;
    for file in NAMES { std::fs::write(Path::new("/certs").join(file), pem)?; }
    let resolver = "/certs/resolv.conf";
    std::fs::write(resolver, format!("nameserver {gateway}\n"))?;
    mount("", "/certs", "", libc::MS_REMOUNT | libc::MS_RDONLY).map_err(|error| name("making it read-only", error))?;

    // The others are aliases, of which a system has some. Names are not
    // optional, so that one is made if it has to be.
    if Path::new(DIRECTORY).is_dir() { mount("/certs", DIRECTORY, "", libc::MS_BIND).map_err(|error| name(DIRECTORY, error))?; }
    for file in FILES {
        // Through a link this may be in the directory above already.
        if Path::new(file).is_file() && std::fs::read_to_string(file).ok().as_deref() != Some(pem) {
            mount(CERTIFICATE, file, "", libc::MS_BIND).map_err(|error| name(file, error))?;
        }
    }
    let config = "/etc/resolv.conf";
    if !Path::new(config).exists() { std::fs::write(config, "").map_err(|error| name("a read-only volume needs an /etc/resolv.conf", error))?; }
    mount(resolver, config, "", libc::MS_BIND).map_err(|error| name(config, error))
}
