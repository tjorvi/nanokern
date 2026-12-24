// AWS exposes the Anthropic Messages protocol directly. Keep the same body
// schema and tool checks, changing only the two Messages routes.
use crate::agent;
use borderguard_host::transport::Request;
use borderguard_host::upstream::{Secret, Signer};
use serde::Deserialize;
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

    // Claude Code in Messages mode encodes device and session information as
    // JSON inside user_id. Bedrock accepts a plain ID. Borrow the exact token
    // so prompts, tool arguments, number literals and duplicate keys stay intact.
    pub fn adapt(&self, request: &mut Request) {
        if request.authority != self.authority
            || request.scheme != "https"
            || request.method != "POST"
            || request.path != "/anthropic/v1/messages"
            || request.body != request.text.as_bytes()
        {
            return;
        }
        #[derive(Deserialize)]
        struct Message<'a> {
            #[serde(borrow)]
            metadata: Metadata<'a>,
        }
        #[derive(Deserialize)]
        struct Metadata<'a> {
            #[serde(borrow)]
            user_id: &'a serde_json::value::RawValue,
        }
        #[derive(Deserialize)]
        struct Identity {
            session_id: String,
        }
        let Ok(message) = serde_json::from_str::<Message>(&request.text) else {
            return;
        };
        let raw = message.metadata.user_id.get();
        let Ok(id) = serde_json::from_str::<String>(raw) else {
            return;
        };
        let Ok(Identity { session_id }) = serde_json::from_str(&id) else {
            return;
        };
        if session_id.is_empty()
            || !session_id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return;
        }
        let start = raw.as_ptr() as usize - request.text.as_ptr() as usize;
        request
            .text
            .replace_range(start..start + raw.len(), &format!(r#""{session_id}""#));
        request.body.clear();
        request.body.extend_from_slice(request.text.as_bytes());
        for (name, value) in &mut request.headers {
            if name == "content-length" {
                *value = request.body.len().to_string();
            }
        }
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

#[cfg(test)]
mod tests {
    use super::*;
    use borderguard_host::transport::Parts;

    fn adapt(body: &str, url: &str) -> String {
        let headers = [("content-length".into(), body.len().to_string().into_bytes())];
        let mut request = Request::new(
            Parts {
                method: "POST",
                url,
                headers: &headers,
            },
            body.as_bytes().to_vec(),
            None,
        )
        .unwrap();
        Bedrock::load("us-east-1:anthropic.claude-test")
            .unwrap()
            .adapt(&mut request);
        assert_eq!(request.body, request.text.as_bytes());
        assert_eq!(request.headers[0].1, request.body.len().to_string());
        request.text
    }

    const URL: &str =
        "https://bedrock-runtime.us-east-1.amazonaws.com/anthropic/v1/messages?beta=true";

    #[test]
    fn only_replaces_the_nested_identifier() {
        let id = serde_json::to_string(r#"{"device_id":"device","session_id":"abc-123"}"#).unwrap();
        let body = |user: &str| {
            format!(r#"{{"prompt":{id}, "metadata":{{"user_id":{user},"extra":1.00}}}}"#)
        };
        assert_eq!(adapt(&body(&id), URL), body(r#""abc-123""#));
        for other in [
            "https://api.anthropic.com/v1/messages",
            "https://bedrock-runtime.us-east-1.amazonaws.com/elsewhere",
        ] {
            assert_eq!(adapt(&body(&id), other), body(&id));
        }
    }

    #[test]
    fn leaves_plain_missing_and_ambiguous_metadata_alone() {
        for body in [
            "{}",
            r#"{"metadata":{"user_id":"plain"}}"#,
            r#"{"metadata":{"user_id":"{\"session_id\":\"a b\"}"}}"#,
            r#"{"metadata":{"user_id":"{\"session_id\":\"abc\"}","user_id":"other"}}"#,
            r#"{"metadata":{"user_id":"{\"session_id\":\"abc\"}"},"metadata":{}}"#,
        ] {
            assert_eq!(adapt(body, URL), body);
        }
    }
}
