//! Startup handoff between a trust provider and a guest personality. The
//! broker forwards the offer synchronously. It owns no keys or certificates.

/// Public PEM trust anchor and its relationship to the consumer's own roots.
pub enum Trust<'a> {
    System,
    Exclusive(&'a str),
    Additional(&'a str),
}

/// One consumer per launch. Its error goes back to the provider before the
/// workload starts. The consumer cannot retain a borrow from the provider.
pub struct TrustBroker<F>(pub F);

impl<F, E> TrustBroker<F>
where
    F: FnOnce(Trust<'_>) -> Result<(), E>,
{
    pub fn advertise(self, offer: Trust<'_>) -> Result<(), E> {
        (self.0)(offer)
    }
}
