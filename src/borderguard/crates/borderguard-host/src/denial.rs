//! The HTTP status of a denial, the port of `denial.ts`. SPEC.md, "Decisions
//! and expectations", has the meaning of each.

pub fn status(reason: &str, audited: bool) -> u16 {
    match reason {
        _ if !audited => 503,
        "audit_write_failed" | "session_not_admitting" => 503,
        "expected_denial_matched" => 470,
        "no_allow_rule_matched" => 471,
        "host_authority_mismatch" => 472,
        "request_input_invalid"
        | "request_input_too_large"
        | "request_scheme_invalid"
        | "request_path_invalid"
        | "request_body_too_large"
        | "request_encoding_unsupported"
        | "path_capture_invalid"
        | "query_unknown"
        | "json_malformed"
        | "json_type_invalid"
        | "json_field_missing"
        | "json_field_unknown"
        | "json_field_type_mismatch" => 473,
        "header_missing"
        | "header_unknown"
        | "header_repeated"
        | "header_name_invalid"
        | "header_value_invalid" => 474,
        "mapping_unmatched"
        | "mapping_ambiguous"
        | "mapping_validation_failed"
        | "mapping_output_invalid" => 475,
        "semantic_request_invalid"
        | "semantic_field_missing"
        | "semantic_field_type_mismatch"
        | "semantic_field_unknown" => 476,
        "schema_version_unsupported" | "action_schema_invalid" | "policy_invalid" => 477,
        "engine_not_configured" | "no_policy_configured" => 478,
        "engine_failure" | "engine_timeout" => 479,
        "adapter_failure" | "transport_decode_failed" | "request_upgrade_unsupported" => 480,
        _ => 403,
    }
}

#[cfg(test)]
mod tests {
    use super::status;

    #[test]
    fn statuses_for_denial_reasons() {
        assert_eq!(status("audit_write_failed", true), 503);
        assert_eq!(status("something_new", true), 403);
        assert_eq!(status("something_new", false), 503);
    }
}
