// The SDK owns profile resolution, role assumption and SSO token rotation.
// Keep the provider alive across requests so its SSO cache survives a role refresh.
use aws_config::{
    Region, meta::region::ProvideRegion, profile::ProfileFileCredentialsProvider,
    profile::ProfileFileRegionProvider, provider_config::ProviderConfig,
};
use aws_credential_types::{Credentials, provider::ProvideCredentials};
use aws_sigv4::{
    http_request::{SignableBody, SignableRequest, SigningSettings, sign},
    sign::v4,
};
use borderguard_host::upstream::{Signer, http};
use nano_http::limits::agent::{REFRESH_EARLY_SECONDS, START_SECONDS};
use std::{
    io,
    sync::Mutex,
    time::{Duration, SystemTime},
};
use tokio::runtime::{Builder, Runtime};

// Resolve locally, without probing instance metadata.
pub fn region() -> io::Result<String> {
    for name in ["AWS_REGION", "AWS_DEFAULT_REGION"] {
        if let Ok(value) = std::env::var(name)
            && !value.is_empty()
        {
            return Ok(value);
        }
    }
    let provider = ProfileFileRegionProvider::builder().build();
    Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(provider.region())
        .map(|region| region.as_ref().to_owned())
        .ok_or_else(|| {
            io::Error::other("set AWS_REGION or configure region in the selected AWS profile")
        })
}

fn unavailable() -> io::Error {
    io::Error::other(
        "cannot obtain AWS profile credentials; for SSO run aws sso login --profile \"$AWS_PROFILE\"",
    )
}

struct Profile<P> {
    runtime: Runtime,
    provider: P,
    cached: Mutex<Option<Credentials>>,
}

impl<P: ProvideCredentials> Profile<P> {
    fn new(provider: P) -> io::Result<Self> {
        Ok(Self {
            runtime: Builder::new_current_thread().enable_all().build()?,
            provider,
            cached: Mutex::new(None),
        })
    }

    // Serialize concurrent misses. No timer or worker while the VM is idle.
    fn credentials(&self) -> io::Result<Credentials> {
        let mut cached = self.cached.lock().map_err(|_| unavailable())?;
        let early = SystemTime::now() + Duration::from_secs(REFRESH_EARLY_SECONDS);
        if let Some(creds) = cached.as_ref()
            && creds.expiry().is_none_or(|end| end > early)
        {
            return Ok(creds.clone());
        }
        let creds = self
            .runtime
            .block_on(async {
                tokio::time::timeout(
                    Duration::from_secs(START_SECONDS),
                    self.provider.provide_credentials(),
                )
                .await
            })
            .map_err(|_| io::Error::other("AWS credential lookup timed out"))?
            .map_err(|err| match err {
                aws_credential_types::provider::error::CredentialsError::InvalidConfiguration(
                    _,
                ) => io::Error::other(
                    "invalid AWS profile configuration, check AWS_PROFILE and AWS_CONFIG_FILE",
                ),
                _ => unavailable(),
            })?;
        if creds.expiry().is_some_and(|end| end <= SystemTime::now()) {
            return Err(io::Error::other("AWS profile returned expired credentials"));
        }
        *cached = Some(creds.clone());
        Ok(creds)
    }
}

pub fn signer(
    profile: String,
    region: String,
    authority: String,
    placeholder: &str,
) -> io::Result<Signer> {
    let config = ProviderConfig::default().with_region(Some(Region::new(region.clone())));
    let provider = ProfileFileCredentialsProvider::builder()
        .configure(&config)
        .profile_name(profile)
        .build();
    let profile = Profile::new(provider)?;
    profile.credentials()?; // Fail before launching a VM if the profile needs login.
    let expected = format!("Bearer {placeholder}");
    Ok(Box::new(move |request| {
        if request.uri().host() != Some(&authority) {
            return Ok(());
        }
        sign_messages(request, &region, &authority, &expected, || {
            profile
                .credentials()
                .inspect_err(|err| eprintln!("Borderguard: {err}"))
        })
    }))
}

fn sign_messages(
    request: &mut http::Request<&[u8]>,
    region: &str,
    authority: &str,
    expected: &str,
    credentials: impl FnOnce() -> io::Result<Credentials>,
) -> io::Result<()> {
    let invalid = || io::Error::other("invalid Bedrock signing request");
    let uri = request.uri();
    let headers = request.headers();
    if request.method() != "POST"
        || uri.scheme_str() != Some("https")
        || uri.authority().map(|a| a.as_str()) != Some(authority)
        || !matches!(
            uri.path(),
            "/anthropic/v1/messages" | "/anthropic/v1/messages/count_tokens"
        )
        || uri.query() != Some("beta=true")
        || headers.get("host").is_none_or(|value| value != authority)
        || headers.get_all("authorization").iter().ne([expected])
        || headers
            .keys()
            .any(|name| name.as_str().starts_with("x-amz-"))
    {
        return Err(invalid());
    }
    let identity = credentials()?.into();
    let params = v4::SigningParams::builder()
        .identity(&identity)
        .region(region)
        .name("bedrock")
        .time(SystemTime::now())
        .settings(SigningSettings::default())
        .build()
        .map_err(|_| invalid())?
        .into();
    // Sign the exact bytes sent on the wire. The SDK derives Host from the URI.
    let signable = SignableRequest::new(
        "POST",
        uri.to_string(),
        std::iter::empty(),
        SignableBody::Bytes(request.body()),
    )
    .map_err(|_| invalid())?;
    let (instructions, _) = sign(signable, &params).map_err(|_| invalid())?.into_parts();
    instructions.apply_to_request_http1x(request);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use aws_credential_types::provider::future;
    use std::sync::atomic::{AtomicUsize, Ordering};

    const HOST: &str = "bedrock-runtime.us-east-1.amazonaws.com";
    const EXPECTED: &str = "Bearer fixture";

    fn request() -> http::Request<&'static [u8]> {
        http::Request::post(format!("https://{HOST}/anthropic/v1/messages?beta=true"))
            .header("host", HOST)
            .header("authorization", EXPECTED)
            .body(b"{}".as_slice())
            .unwrap()
    }

    #[test]
    #[allow(deprecated)]
    fn named_profile_signs_only_the_outbound_request() {
        use aws_config::profile::profile_file::{ProfileFileKind, ProfileFiles};
        let files = ProfileFiles::builder().with_contents(ProfileFileKind::Config,
            "[profile team]\naws_access_key_id = EXAMPLE\naws_secret_access_key = test-secret\naws_session_token = temporary\n").build();
        let provider = ProfileFileCredentialsProvider::builder()
            .profile_files(files)
            .profile_name("team")
            .build();
        let profile = Profile::new(provider).unwrap();
        let mut outbound = request();
        sign_messages(&mut outbound, "us-east-1", HOST, EXPECTED, || {
            profile.credentials()
        })
        .unwrap();
        let headers = outbound.headers();
        let auth = headers["authorization"].to_str().unwrap();
        assert!(auth.starts_with("AWS4-HMAC-SHA256 Credential=EXAMPLE/"));
        assert!(auth.contains("/us-east-1/bedrock/aws4_request"));
        assert_eq!(headers["x-amz-security-token"], "temporary");
        assert!(headers.contains_key("x-amz-date"));
        assert_eq!(outbound.body(), &b"{}".as_slice());
    }

    #[test]
    fn refuse_before_loading_credentials() {
        let mut duplicate = request();
        duplicate
            .headers_mut()
            .append("authorization", EXPECTED.parse().unwrap());
        let mut injected = request();
        injected
            .headers_mut()
            .insert("x-amz-date", "bad".parse().unwrap());
        let mut other = request();
        *other.uri_mut() = "https://other.example/anthropic/v1/messages?beta=true"
            .parse()
            .unwrap();
        let mut path = request();
        *path.uri_mut() = format!("https://{HOST}/another?beta=true").parse().unwrap();
        for mut req in [duplicate, injected, other, path] {
            assert!(
                sign_messages(&mut req, "us-east-1", HOST, EXPECTED, || panic!(
                    "loaded credentials"
                ))
                .is_err()
            );
        }
    }

    #[derive(Debug, Default)]
    struct Rotating(AtomicUsize);
    impl ProvideCredentials for Rotating {
        fn provide_credentials<'a>(&'a self) -> future::ProvideCredentials<'a>
        where
            Self: 'a,
        {
            future::ProvideCredentials::new(async {
                let n = self.0.fetch_add(1, Ordering::SeqCst);
                let expiry = match n {
                    0 => Some(SystemTime::UNIX_EPOCH),
                    1 => Some(SystemTime::now() + Duration::from_secs(REFRESH_EARLY_SECONDS)),
                    _ => None,
                };
                Ok(Credentials::new(
                    format!("fixture{n}"),
                    "secret",
                    None,
                    expiry,
                    "fixture",
                ))
            })
        }
    }

    #[test]
    fn expired_credentials_fail_closed_and_near_expiry_refreshes_once() {
        let profile = Profile::new(Rotating::default()).unwrap();
        assert!(profile.credentials().is_err());
        assert_eq!(profile.credentials().unwrap().access_key_id(), "fixture1");
        std::thread::scope(|s| {
            let check = || assert_eq!(profile.credentials().unwrap().access_key_id(), "fixture2");
            s.spawn(check);
            s.spawn(check);
        });
        assert_eq!(profile.provider.0.load(Ordering::SeqCst), 3);
    }
}

#[cfg(test)]
#[path = "sso_test.rs"]
mod sso_test;
