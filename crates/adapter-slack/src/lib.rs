//! Slack channel adapter: Socket Mode in, `chat.postMessage` out,
//! bridged to the gateway over IPC.
//!
//! An `ApprovalRequest` frame from the Slack approval gate is rendered
//! as a Block Kit card with Approve and Deny buttons ([`adapter`]); a
//! press goes to the gateway as an `ApprovalDecision`, and the
//! gateway's answer, or the gate's word that the request closed,
//! settles the card.
pub mod adapter;
pub mod convert;
pub mod error;

pub use adapter::SlackAdapter;
pub use error::SlackError;

#[cfg(test)]
mod tests;
