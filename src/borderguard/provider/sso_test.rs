// Exercise the SDK's real SSO profile and token cache against a fake AWS connector.
// A subprocess isolates HOME from other tests and from the user's AWS profiles.
use super::*;
use aws_smithy_runtime_api::client::{
    http::{HttpConnector, HttpConnectorFuture, SharedHttpConnector, http_client_fn},
    orchestrator::{HttpRequest, HttpResponse},
};
use std::{fs, process::Command};

#[derive(Debug)]
struct IdentityCenter;

impl HttpConnector for IdentityCenter {
    fn call(&self, req: HttpRequest) -> HttpConnectorFuture {
        let reply = if req.uri().contains("/token") {
            assert!(req.uri().starts_with("https://oidc.us-east-1."));
            r#"{"accessToken":"renewed","expiresIn":3600,"refreshToken":"next","tokenType":"Bearer"}"#
        } else {
            assert!(req.uri().contains("/federation/credentials"));
            assert_eq!(req.headers().get("x-amz-sso_bearer_token"), Some("renewed"));
            r#"{"roleCredentials":{"accessKeyId":"EXAMPLE","secretAccessKey":"fixture","sessionToken":"role","expiration":4102444800000}}"#
        };
        HttpConnectorFuture::new(async move {
            Ok(HttpResponse::new(200.try_into().unwrap(), reply.into()))
        })
    }
}

#[test]
fn sso_renews_cached_login() {
    if std::env::var_os("NANO_TEST_ISOLATED_SSO").is_some() {
        // The selected static profile wins even with cached SSO and a Bedrock token.
        use crate::bedrock::{Auth, Bedrock};
        assert_eq!(region().unwrap(), "eu-west-1");
        let auto = Bedrock::load("auto:anthropic.claude-test").unwrap();
        assert!(matches!(
            auto.credentials(false).unwrap(),
            Auth::Profile { .. }
        ));
        let pinned = Bedrock::load("us-east-1:anthropic.claude-test").unwrap();
        assert!(matches!(
            pinned.credentials(false).unwrap(),
            Auth::Bearer(_)
        ));
        let config = ProviderConfig::default().with_http_client(http_client_fn(|_, _| {
            SharedHttpConnector::new(IdentityCenter)
        }));
        let provider = ProfileFileCredentialsProvider::builder()
            .configure(&config)
            .profile_name("work")
            .build();
        let creds = Profile::new(provider).unwrap().credentials().unwrap();
        assert_eq!(creds.session_token(), Some("role"));
        return;
    }
    let home = std::env::temp_dir().join(format!(
        "nano-test-sso-{}",
        crate::agent::placeholder().unwrap()
    ));
    let directory = home.join(".aws/sso/cache");
    fs::create_dir_all(&directory).unwrap();
    fs::write(home.join(".aws/config"), "[profile keys]\nregion = eu-west-1\n[profile work]\nsso_session = fixture-session\nsso_account_id = 123456789012\nsso_role_name = developer\n[sso-session fixture-session]\nsso_region = us-east-1\nsso_start_url = https://fixture.awsapps.com/start\n").unwrap();
    fs::write(
        home.join(".aws/credentials"),
        "[keys]\naws_access_key_id = EXAMPLE\naws_secret_access_key = fixture\n",
    )
    .unwrap();
    // The SDK names the cache file by the SHA-1 of the session name.
    let file = directory.join("3c53de6385a090050ef145199bf0ee89ab0e8976.json");
    fs::write(&file, r#"{"accessToken":"expired","expiresAt":"2000-01-01T00:00:00Z","clientId":"test","clientSecret":"fixture","refreshToken":"previous","registrationExpiresAt":"2100-01-01T00:00:00Z","region":"us-east-1","startUrl":"https://fixture.awsapps.com/start"}"#).unwrap();
    let status = Command::new(std::env::current_exe().unwrap())
        .env_clear()
        .env("HOME", &home)
        .env("AWS_PROFILE", "keys")
        .env("AWS_BEARER_TOKEN_BEDROCK", "fixture")
        .env("NANO_TEST_ISOLATED_SSO", "1")
        .arg("sso_renews_cached_login")
        .status()
        .unwrap();
    let cached = fs::read_to_string(file).unwrap();
    fs::remove_dir_all(home).unwrap();
    assert!(status.success() && cached.contains("renewed"));
}
