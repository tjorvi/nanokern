//! The audit on disk, the port of `audit.ts`: append-only, and closed for good
//! after the first write that fails.

use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::{Value, json};

use crate::findings::Digest;
use crate::journal::{
    At, Description, Invalid, Journal, OUTCOMES, SCHEMA_VERSION, canonical_json, event_line,
    is_routine,
};

pub type Clock = Box<dyn FnMut() -> String + Send>;

/// `2026-09-07T10:00:00.000Z`
pub fn timestamp(time: SystemTime) -> String {
    let ms = time
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since| since.as_millis() as i64);
    let (days, ms) = (ms.div_euclid(86_400_000), ms.rem_euclid(86_400_000));
    // Howard Hinnant's civil_from_days.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let (day, month) = (
        doy - (153 * mp + 2) / 5 + 1,
        if mp < 10 { mp + 3 } else { mp - 9 },
    );
    let year = yoe + era * 400 + i64::from(month <= 2);
    let (h, m, s) = (ms / 3_600_000, ms / 60_000 % 60, ms / 1000 % 60);
    format!(
        "{year:04}-{month:02}-{day:02}T{h:02}:{m:02}:{s:02}.{:03}Z",
        ms % 1000
    )
}

fn failed(message: &'static str) -> io::Error {
    io::Error::other(message)
}
fn invalid(error: Invalid) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, error.0)
}

fn write_atomically(path: &Path, text: &str) -> io::Result<()> {
    let name = path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("artifact");
    let temporary = path.with_file_name(format!(".{name}.tmp"));
    let written = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&temporary)
        .and_then(|mut file| file.write_all(text.as_bytes()))
        .and_then(|()| fs::rename(&temporary, path));
    if written.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    written
}

pub struct Audit {
    pub directory: PathBuf,
    journal: Journal,
    clock: Clock,
    events: File,
    sequence: u64,
    open: bool,
    outcomes: BTreeMap<String, u64>,
    findings: BTreeMap<String, u64>,
    digest: Digest,
}

impl Audit {
    /// Makes the session's directory below `root`. It must not exist yet.
    pub fn create(
        root: &Path,
        configuration: &Value,
        mut description: Description,
        needles: Vec<String>,
        clock: Option<Clock>,
    ) -> io::Result<Audit> {
        let mut clock = clock.unwrap_or_else(|| Box::new(|| timestamp(SystemTime::now())));
        description.created_at = clock();
        let journal = Journal::new(configuration, description, needles).map_err(invalid)?;
        let id = &journal.session_id;
        let directory = root.join(id);
        fs::create_dir_all(root)?;
        fs::create_dir(&directory)?;
        fs::write(
            directory.join(format!("{id}.configuration.json")),
            &journal.snapshot,
        )?;
        write_atomically(
            &directory.join(format!("{id}.manifest.json")),
            &canonical_json(&journal.manifest),
        )?;
        let events = OpenOptions::new()
            .append(true)
            .create_new(true)
            .open(directory.join(format!("{id}.events.jsonl")))?;
        Ok(Audit {
            directory,
            journal,
            clock,
            events,
            sequence: 0,
            open: true,
            outcomes: BTreeMap::new(),
            findings: BTreeMap::new(),
            digest: Digest::default(),
        })
    }

    /// Redacts this too from now on.
    pub fn add_secret(&mut self, secret: &str) {
        if !secret.is_empty() && !self.journal.needles.iter().any(|known| known == secret) {
            self.journal.needles.push(secret.to_owned());
        }
    }

    fn emit(&mut self, event: Value) -> io::Result<()> {
        if !self.open {
            return Err(failed("the audit is closed"));
        }
        if let Err(error) = self.events.write_all(event_line(&event).as_bytes()) {
            self.open = false;
            return Err(error);
        }
        self.sequence += 1;
        self.digest.add(&event);
        Ok(())
    }

    pub fn lifecycle(&mut self, event_type: &str, reason: &str, details: &Value) -> io::Result<()> {
        let timestamp = (self.clock)();
        let at = At {
            sequence: self.sequence + 1,
            timestamp: &timestamp,
        };
        let event = self
            .journal
            .lifecycle(event_type, reason, details, at)
            .map_err(invalid)?;
        if !is_routine(reason) {
            *self.findings.entry(reason.to_owned()).or_default() += 1;
        }
        self.emit(event)
    }

    pub fn decision(
        &mut self,
        request_id: &str,
        request: &Value,
        decision: &Value,
    ) -> io::Result<()> {
        let timestamp = (self.clock)();
        let at = At {
            sequence: self.sequence + 1,
            timestamp: &timestamp,
        };
        let event = self
            .journal
            .decision(request_id, request, decision, at)
            .map_err(invalid)?;
        self.emit(event)?;
        let text = |field: &str| decision[field].as_str().unwrap_or("").to_owned();
        if text("outcome") == "denied_unexpected" {
            *self.findings.entry(text("reason_code")).or_default() += 1;
        }
        *self.outcomes.entry(text("outcome")).or_default() += 1;
        Ok(())
    }

    /// How a forwarded request ended: the status, or a reason and the status if
    /// it got that far.
    pub fn upstream(
        &mut self,
        request_id: &str,
        outcome: Result<Option<u16>, (Option<u16>, &str)>,
    ) -> io::Result<()> {
        let timestamp = (self.clock)();
        let event = self.journal.upstream(
            request_id,
            outcome,
            At {
                sequence: self.sequence + 1,
                timestamp: &timestamp,
            },
        );
        if let Err((_, reason)) = outcome {
            *self.findings.entry(reason.to_owned()).or_default() += 1;
        }
        self.emit(event)
    }

    /// Publishes the findings and then the result, whose presence says that
    /// the session is over.
    pub fn finalize(&mut self, complete: bool) -> io::Result<Value> {
        if !self.open {
            return Err(failed("the audit is closed"));
        }
        if !complete {
            *self
                .findings
                .entry("session_incomplete".into())
                .or_default() += 1;
        }
        let timestamp = (self.clock)();
        self.emit(self.journal.finalizing(
            complete,
            At {
                sequence: self.sequence + 1,
                timestamp: &timestamp,
            },
        ))?;
        self.open = false;
        let id = &self.journal.session_id;
        let counts: BTreeMap<_, _> = OUTCOMES
            .iter()
            .map(|&name| (name, self.outcomes.get(name).copied().unwrap_or(0)))
            .collect();
        let result = json!({
            "schema_version": SCHEMA_VERSION,
            "session_id": id,
            "complete": complete,
            "requires_investigation": !self.findings.is_empty(),
            "counts": counts,
            "finding_counts": self.findings,
            "audit_log": format!("{id}.events.jsonl"),
            "manifest": format!("{id}.manifest.json"),
            "findings": format!("{id}.findings.json"),
        });
        write_atomically(
            &self.directory.join(format!("{id}.findings.json")),
            &canonical_json(&self.digest.to_json(id)),
        )?;
        write_atomically(
            &self.directory.join(format!("{id}.result.json")),
            &canonical_json(&result),
        )?;
        Ok(result)
    }
}
