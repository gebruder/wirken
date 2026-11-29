//! What each agent is doing right now in this process: model calls open
//! and tools running, read without touching the agent.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{LazyLock, Mutex, MutexGuard};

/// The longest command text an `exec` tool entry carries.
const DETAIL_CHARS: usize = 80;

/// One agent's current work.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AgentActivity {
    /// Provider calls the agent has in flight.
    pub model_calls_open: u32,
    /// Tool calls the agent has in flight, a `spawn_subagent` call
    /// included while its child runs.
    pub tools_running: u32,
    /// The most recently started tool still running.
    pub tool_name: Option<String>,
    /// That tool's command text, for `exec` only: the first 80
    /// characters of its `command` argument on one line. No other tool
    /// carries arguments here.
    pub tool_detail: Option<String>,
}

struct Running {
    token: u64,
    name: String,
    detail: Option<String>,
}

#[derive(Default)]
struct Slot {
    model_calls: u32,
    tools: Vec<Running>,
}

static ACTIVITY: LazyLock<Mutex<HashMap<String, Slot>>> = LazyLock::new(Default::default);
static NEXT_TOKEN: AtomicU64 = AtomicU64::new(0);

fn registry() -> MutexGuard<'static, HashMap<String, Slot>> {
    ACTIVITY
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// An open provider call. Dropping it, on completion, error, panic or
/// cancellation, closes the call.
#[must_use = "the call is open only while the guard is held"]
pub(crate) struct ModelCallGuard {
    agent_id: String,
}

/// A running tool call, closed the same way.
#[must_use = "the call is running only while the guard is held"]
pub(crate) struct ToolGuard {
    agent_id: String,
    token: u64,
}

/// Open a provider call for `agent_id`. An agent with no id records
/// nothing.
pub(crate) fn model_call(agent_id: Option<&str>) -> Option<ModelCallGuard> {
    let agent_id = agent_id?.to_string();
    registry().entry(agent_id.clone()).or_default().model_calls += 1;
    Some(ModelCallGuard { agent_id })
}

/// Start a tool call for `agent_id`. An agent with no id records
/// nothing.
pub(crate) fn tool(agent_id: Option<&str>, name: &str, arguments: &str) -> Option<ToolGuard> {
    let agent_id = agent_id?.to_string();
    let token = NEXT_TOKEN.fetch_add(1, Ordering::Relaxed);
    registry()
        .entry(agent_id.clone())
        .or_default()
        .tools
        .push(Running {
            token,
            name: name.to_string(),
            detail: detail_of(name, arguments),
        });
    Some(ToolGuard { agent_id, token })
}

/// The command of an `exec` call, cut and on one line. Nothing for any
/// other tool.
fn detail_of(name: &str, arguments: &str) -> Option<String> {
    if name != "exec" {
        return None;
    }
    let value: serde_json::Value = serde_json::from_str(arguments).ok()?;
    let command = value.get("command")?.as_str()?;
    let one_line = command.split_whitespace().collect::<Vec<_>>().join(" ");
    Some(one_line.chars().take(DETAIL_CHARS).collect())
}

fn release(agent_id: &str, f: impl FnOnce(&mut Slot)) {
    let mut map = registry();
    if let Some(slot) = map.get_mut(agent_id) {
        f(slot);
        if slot.model_calls == 0 && slot.tools.is_empty() {
            map.remove(agent_id);
        }
    }
}

impl Drop for ModelCallGuard {
    fn drop(&mut self) {
        release(&self.agent_id, |s| {
            s.model_calls = s.model_calls.saturating_sub(1)
        });
    }
}

impl Drop for ToolGuard {
    fn drop(&mut self) {
        release(&self.agent_id, |s| {
            s.tools.retain(|t| t.token != self.token)
        });
    }
}

fn report(slot: &Slot) -> AgentActivity {
    let latest = slot.tools.last();
    AgentActivity {
        model_calls_open: slot.model_calls,
        tools_running: slot.tools.len() as u32,
        tool_name: latest.map(|t| t.name.clone()),
        tool_detail: latest.and_then(|t| t.detail.clone()),
    }
}

/// What `agent_id` is doing now. An agent doing nothing reads as the
/// default.
pub fn snapshot(agent_id: &str) -> AgentActivity {
    registry().get(agent_id).map(report).unwrap_or_default()
}

/// Every agent doing something now, in no particular order. An idle
/// agent is absent.
pub fn snapshot_all() -> Vec<(String, AgentActivity)> {
    registry()
        .iter()
        .map(|(id, slot)| (id.clone(), report(slot)))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exec_detail_is_the_cut_command_on_one_line_and_no_other_tool_has_one() {
        let long = "x".repeat(200);
        let args = serde_json::json!({"command": format!("echo\n{long}")}).to_string();
        let detail = detail_of("exec", &args).unwrap();
        assert!(detail.starts_with("echo xxx"));
        assert_eq!(detail.chars().count(), DETAIL_CHARS);
        assert_eq!(
            detail_of("http_request", r#"{"command":"x","token":"y"}"#),
            None
        );
        assert_eq!(detail_of("exec", "not json"), None);

        let id = "activity-unit-exec";
        let running = tool(Some(id), "exec", r#"{"command":"ls  -l"}"#).unwrap();
        assert_eq!(snapshot(id).tool_detail.as_deref(), Some("ls -l"));
        drop(running);
    }

    #[test]
    fn an_agent_with_no_id_records_nothing() {
        assert!(model_call(None).is_none());
        assert!(tool(None, "grep", "{}").is_none());
    }

    #[test]
    fn the_latest_running_tool_is_reported_and_idle_agents_are_absent() {
        let id = "activity-unit-agent";
        let a = tool(Some(id), "grep", "{}").unwrap();
        let b = tool(Some(id), "read_file", "{}").unwrap();
        assert_eq!(snapshot(id).tools_running, 2);
        assert_eq!(snapshot(id).tool_name.as_deref(), Some("read_file"));
        drop(b);
        assert_eq!(snapshot(id).tool_name.as_deref(), Some("grep"));
        drop(a);
        assert_eq!(snapshot(id), AgentActivity::default());
        assert!(snapshot_all().iter().all(|(i, _)| i != id));
    }
}
