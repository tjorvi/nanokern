// AWS exposes the Anthropic Messages protocol directly. Keep the same body
// schema and tool checks, changing only the two Messages routes.
use crate::agent;
use borderguard_host::upstream::{Secret, Signer};
use serde_json::Value;
use std::io;

pub struct Bedrock {
    profile_only: bool,
    region: String,
    authority: String,
    model: String,
}

impl Bedrock {
    pub fn load(spec: &str) -> io::Result<Self> {
        let invalid = || io::Error::other("expected Bedrock REGION:MODEL");
        let (region, model) = spec.split_once(':').ok_or_else(invalid)?;
        let profile_only = region == "auto";
        let region = if profile_only {
            crate::aws::region()?
        } else {
            region.to_owned()
        };
        if region.is_empty()
            || !region
                .bytes()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
            || model.is_empty()
            || !model
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || b".:-".contains(&c))
        {
            return Err(invalid());
        }
        let authority = format!("bedrock-runtime.{region}.amazonaws.com");
        Ok(Self {
            profile_only,
            region,
            authority,
            model: model.into(),
        })
    }

    pub fn credentials(&self, stand_in: bool) -> io::Result<Auth> {
        let token = std::env::var("AWS_BEARER_TOKEN_BEDROCK").unwrap_or_default();
        if !self.profile_only && !token.is_empty() {
            if !token.bytes().all(|c| c.is_ascii_graphic()) {
                return Err(io::Error::other("invalid AWS_BEARER_TOKEN_BEDROCK"));
            }
            return Ok(Auth::Bearer(agent::bearer(&self.authority, &token)?));
        }
        if stand_in {
            return Err(io::Error::other(
                "AWS profiles cannot be used with a stand-in",
            ));
        }
        let profile = std::env::var("AWS_PROFILE")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| io::Error::other("set AWS_PROFILE or AWS_BEARER_TOKEN_BEDROCK"))?;
        let placeholder = agent::placeholder()?;
        let signer = crate::aws::signer(
            profile,
            self.region.clone(),
            self.authority.clone(),
            &placeholder,
        )?;
        Ok(Auth::Profile {
            placeholder,
            signer,
        })
    }

    pub fn environment(&self, placeholder: &str) -> Vec<String> {
        vec![
            format!("ANTHROPIC_BASE_URL=https://{}/anthropic", self.authority),
            format!("ANTHROPIC_AUTH_TOKEN={placeholder}"),
            format!("ANTHROPIC_MODEL={}", self.model),
            format!("ANTHROPIC_SMALL_FAST_MODEL={}", self.model),
            "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1".into(),
            "DISABLE_AUTOUPDATER=1".into(),
            "DISABLE_TELEMETRY=1".into(),
            "DISABLE_ERROR_REPORTING=1".into(),
        ]
    }

    pub fn configure(&self, config: &mut Value) -> io::Result<()> {
        let source = config["mappings"]["sources"]
            .as_array_mut()
            .and_then(|sources| {
                sources
                    .iter_mut()
                    .find(|s| s["file"] == "catalog/anthropic/claude-code.mapping.bg")
            })
            .ok_or_else(|| io::Error::other("missing Claude mapping"))?;
        let text = source["text"]
            .as_str()
            .ok_or_else(|| io::Error::other("invalid Claude mapping"))?;
        let route = "authority \"api.anthropic.com\"\n  path \"/v1/messages";
        if !text.contains(route) {
            return Err(io::Error::other("missing Claude Messages route"));
        }
        source["text"] = text
            .replace(
                route,
                &format!(
                    "authority \"{}\"\n  path \"/anthropic/v1/messages",
                    self.authority
                ),
            )
            .into();
        Ok(())
    }
}

pub enum Auth {
    Bearer(Secret),
    Profile { placeholder: String, signer: Signer },
}
