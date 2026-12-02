// Slicing a str off a character boundary panics. Each slice that
// stays carries an allow naming why its offsets are boundaries.
#![cfg_attr(not(test), deny(clippy::string_slice))]

pub mod adapter_registry;
pub mod agent_config;
pub mod approver_registry;
pub mod budget;
pub mod config;
pub mod cron;
pub mod egress_dispatcher;
pub mod error;
pub mod hook_dispatcher;
pub mod hook_registry;
pub mod imported;
pub mod imported_archive;
pub mod imported_format;
pub mod injection_detect;
pub mod leak;
pub mod memory;
pub mod migrate;
pub mod org;
pub mod outbound_dispatcher;
pub mod pending_approvals;
pub mod permissions;
pub mod proxy;
pub mod proxy_identity;
pub mod rate_limit;
pub mod read_only;
pub mod release_keys;
pub mod router;
pub mod scheduler;
pub mod sender_registry;
pub mod session;
pub mod skill_registry;
pub mod sse_approval_registry;
pub mod sshsig;
pub mod terminal_sessions;

#[cfg(test)]
mod tests;
