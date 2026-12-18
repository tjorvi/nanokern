//! The decision and audit barrier, the port of `gate.ts`: judge a request,
//! record the decision, and only then say that it may leave. A write that
//! fails closes the session.

use std::io;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::atomic::{AtomicBool, Ordering::SeqCst};
use std::sync::{Mutex, MutexGuard};

use borderguard_engine::{Diagnostic, EvaluationOutput, Outcome, TransportRequest};
use serde_json::Value;

use crate::audit::Audit;
use crate::transport::{Refusal, Request};

pub type Engine = Box<dyn Fn(&TransportRequest) -> EvaluationOutput + Send + Sync>;

pub struct Verdict {
    pub decision: EvaluationOutput,
    /// Whether the decision is on record. If not, nothing may act on it.
    pub audited: bool,
}

impl Verdict {
    pub fn allowed(&self) -> bool {
        self.audited && self.decision.outcome == Outcome::Allowed
    }
}

pub struct Gate {
    engine: Engine,
    audit: Mutex<Audit>,
    admitting: AtomicBool,
}

pub fn denial(reason: &str, message: &str) -> EvaluationOutput {
    EvaluationOutput::invalid_with_diagnostics(
        reason,
        vec![Diagnostic {
            code: reason.into(),
            message: message.into(),
            location: None,
        }],
    )
}

impl Gate {
    pub fn new(engine: Engine, audit: Audit) -> Gate {
        Gate {
            engine,
            audit: Mutex::new(audit),
            admitting: true.into(),
        }
    }

    /// The audit, for what is not a decision. A thread that panicked while it
    /// held this may have left half a record, so that closes the session.
    pub fn audit(&self) -> MutexGuard<'_, Audit> {
        self.audit.lock().unwrap_or_else(|poisoned| {
            self.admitting.store(false, SeqCst);
            poisoned.into_inner()
        })
    }

    pub fn admitting(&self) -> bool {
        self.admitting.load(SeqCst)
    }
    pub fn stop_admission(&self) {
        self.admitting.store(false, SeqCst);
    }

    pub fn decide(&self, id: &str, request: &Request) -> Verdict {
        if !self.admitting() {
            return closed();
        }
        let decision = catch_unwind(AssertUnwindSafe(|| (self.engine)(&request.for_engine())))
            .unwrap_or_else(|_| denial("engine_failure", "the policy engine failed"));
        self.persist(id, &request.to_json(), decision)
    }

    /// Denies what never became a request the engine could judge.
    pub fn refuse(&self, id: &str, described: &Value, refusal: &Refusal) -> Verdict {
        self.persist(id, described, denial(refusal.reason, &refusal.message()))
    }

    pub fn upstream(&self, id: &str, outcome: Result<Option<u16>, (Option<u16>, &str)>) {
        if self.audit().upstream(id, outcome).is_err() {
            self.stop_admission();
        }
    }

    fn persist(&self, id: &str, request: &Value, decision: EvaluationOutput) -> Verdict {
        let mut audit = self.audit();
        if !self.admitting() {
            return closed();
        }
        let written: io::Result<()> = serde_json::to_value(&decision)
            .map_err(io::Error::from)
            .and_then(|decision| audit.decision(id, request, &decision));
        if written.is_err() {
            self.stop_admission();
            return Verdict {
                decision: denial(
                    "audit_write_failed",
                    "the audit decision could not be persisted",
                ),
                audited: false,
            };
        }
        Verdict {
            decision,
            audited: true,
        }
    }
}

fn closed() -> Verdict {
    Verdict {
        decision: denial("session_not_admitting", "the proxy session is closed"),
        audited: false,
    }
}
