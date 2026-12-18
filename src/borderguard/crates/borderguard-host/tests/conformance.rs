//! The corpora that Python and TypeScript pass too (tests/conformance).

use std::fs;
use std::path::{Path, PathBuf};

use borderguard_engine::{Configuration, TransportRequest};
use borderguard_host::audit::Audit;
use borderguard_host::journal::{Capture, Description, canonical_json};
use serde_json::{Value, json};

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}
fn read(path: &Path) -> Value {
    serde_json::from_str(&fs::read_to_string(path).unwrap()).unwrap()
}

#[test]
fn gate_corpus() {
    let spec = read(&root().join("tests/conformance/gate/config.json"));
    let source = |name: &Value| json!({"file": name, "text": fs::read_to_string(root().join(name.as_str().unwrap())).unwrap()});
    let sources = |field: &str| json!({"sources": spec[field].as_array().unwrap().iter().map(source).collect::<Vec<_>>()});
    let configuration = json!({"action_schemas": sources("action_schemas"), "mappings": sources("mappings"), "policy": source(&spec["policy"])});
    let engine = serde_json::from_value::<Configuration>(configuration)
        .unwrap()
        .validate()
        .unwrap();
    let cases = read(&root().join("tests/conformance/gate/cases.json"));
    for case in cases.as_array().unwrap() {
        let request: TransportRequest =
            serde_json::from_value(case["transport_request"].clone()).unwrap();
        let decision = serde_json::to_value(engine.evaluate(&request)).unwrap();
        assert_eq!(
            canonical_json(&decision),
            canonical_json(&case["expected_decision"]),
            "{}",
            case["name"]
        );
    }
    assert!(cases.as_array().unwrap().len() >= 38);
}

#[test]
fn journal_corpus() {
    let output = std::env::temp_dir().join(format!("borderguard-journal-{}", std::process::id()));
    let mut count = 0;
    for directory in fs::read_dir(root().join("tests/conformance/journal")).unwrap() {
        let directory = directory.unwrap().path();
        if !directory.is_dir() {
            continue;
        }
        let case = read(&directory.join("case.json"));
        let id = case["session_id"].as_str().unwrap();
        let steps = case["steps"].as_array().unwrap();
        let text = |value: &Value| value.as_str().unwrap().to_owned();
        let mut times: Vec<_> = steps
            .iter()
            .rev()
            .map(|step| text(&step["timestamp"]))
            .collect();
        times.push(text(&case["created_at"]));
        let capture = match case["capture_bodies"].as_str() {
            Some("all") => Capture::All,
            Some("denied") => Capture::Denied,
            _ => Capture::Off,
        };
        let description = Description {
            session_id: id,
            engine_version: case["engine_version"].as_str().unwrap(),
            tool_versions: case["tool_versions"].clone(),
            principal: case["principal"].as_str(),
            created_at: String::new(),
            capture,
        };
        let needles = case["redaction_needles"]
            .as_array()
            .into_iter()
            .flatten()
            .map(text)
            .collect();
        let clock = Box::new(move || times.pop().unwrap());
        let mut audit = Audit::create(
            &output,
            &case["configuration"],
            description,
            needles,
            Some(clock),
        )
        .unwrap();
        for step in steps {
            let word = |field: &str| step[field].as_str().unwrap_or("");
            match word("op") {
                "lifecycle" => {
                    let details = if step["details"].is_null() {
                        json!({})
                    } else {
                        step["details"].clone()
                    };
                    audit
                        .lifecycle(word("event_type"), word("reason_code"), &details)
                        .unwrap();
                }
                "decision" => audit
                    .decision(word("request_id"), &step["request"], &step["decision"])
                    .unwrap(),
                "upstream" => {
                    let status = step["status_code"].as_u64().map(|code| code as u16);
                    let outcome = if step["completed"] == true {
                        Ok(status)
                    } else {
                        Err((status, word("reason_code")))
                    };
                    audit.upstream(word("request_id"), outcome).unwrap();
                }
                "finalize" => {
                    audit.finalize(step["complete"] == true).unwrap();
                }
                other => panic!("unknown step {other}"),
            }
        }
        for kind in [
            "manifest.json",
            "events.jsonl",
            "findings.json",
            "result.json",
        ] {
            let name = format!("{id}.{kind}");
            let expected = fs::read_to_string(directory.join("expected").join(&name)).unwrap();
            let actual = fs::read_to_string(audit.directory.join(&name)).unwrap();
            for (i, (actual, expected)) in actual.lines().zip(expected.lines()).enumerate() {
                assert!(
                    actual == expected,
                    "{name}, line {}:\n{actual}\nnot\n{expected}",
                    i + 1
                );
            }
            assert_eq!(actual, expected, "{name}");
        }
        count += 1;
    }
    assert!(count >= 9);
    fs::remove_dir_all(output).unwrap();
}
