//! The host's side of Border Guard, without a sandbox: judge a request, record
//! the decision, and only then send that same request with the real
//! credentials. The Rust counterpart of `integrations/gondolin/src`.
//!
//! A sandbox gives each request to [`Session::handle`] and passes on the reply.

pub mod audit;
pub mod claude;
pub mod denial;
mod findings;
pub mod gate;
pub mod journal;
pub mod session;
pub mod transport;
pub mod upstream;

pub use session::{Options, Reply, Session};
