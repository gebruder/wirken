//! `wirken agents stop`: whether an agent is stopped, asked of the
//! permission store each time.

use std::sync::{Arc, Mutex};

use wirken_gateway::permissions::PermissionStore;

/// Whether `agent_id` is stopped. A store that cannot be read, or a
/// lock a panic poisoned, reads as stopped.
pub fn is_stopped(perms: &Arc<Mutex<PermissionStore>>, agent_id: &str) -> bool {
    stopped_state(perms, agent_id).unwrap_or(true)
}

/// Whether `agent_id` is stopped, or `None` when the store cannot be
/// read or its lock was poisoned. For a report: a gate asks
/// [`is_stopped`], which reads that case as stopped.
pub fn stopped_state(perms: &Arc<Mutex<PermissionStore>>, agent_id: &str) -> Option<bool> {
    perms.lock().ok()?.is_stopped(agent_id).ok()
}

/// What the model reads when a sub-agent it spawned is stopped.
pub fn stopped_child_message(agent_id: &str) -> String {
    format!("Agent stopped: '{agent_id}' was stopped by the operator. This call was not completed.")
}

/// One watch per agent id that has run a turn in this process. A stop
/// bumps it, and every turn of that agent listening ends.
static TURNS: std::sync::LazyLock<
    Mutex<std::collections::HashMap<String, tokio::sync::watch::Sender<u64>>>,
> = std::sync::LazyLock::new(Default::default);

fn turns_of(agent_id: &str) -> tokio::sync::watch::Sender<u64> {
    let mut turns = TURNS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    turns
        .entry(agent_id.to_string())
        .or_insert_with(|| tokio::sync::watch::channel(0).0)
        .clone()
}

/// End every turn of `agent_id` running in this process. Returns how
/// many were listening.
pub fn cancel_turns(agent_id: &str) -> usize {
    let turns = turns_of(agent_id);
    let listening = turns.receiver_count();
    turns.send_modify(|generation| *generation += 1);
    listening
}

/// Who ended a chat's turn and what the cancel did on the way.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TurnCancel {
    /// The surface's name for the actor.
    pub cancelled_by: String,
    /// Pending approvals of the chat the caller denied before it
    /// cancelled.
    pub approvals_denied: u32,
}

type SessionKey = (String, String);
type SessionCancels =
    std::collections::HashMap<SessionKey, tokio::sync::watch::Sender<Option<TurnCancel>>>;

/// One watch per (agent id, root session id) with a turn running. A
/// sub-agent lane `<root>#sub-N` listens on its root's watch.
static SESSION_TURNS: std::sync::LazyLock<Mutex<SessionCancels>> =
    std::sync::LazyLock::new(Default::default);

/// The key a turn on `session_id` listens under: the agent that leads
/// the session id and the root session.
fn session_key(session_id: &str) -> SessionKey {
    let root = crate::factory::root_session_id(session_id);
    let agent = root.split('/').next().unwrap_or(root);
    (agent.to_string(), root.to_string())
}

/// End the turn running on `root_session_id` of `agent_id`, and the
/// turns of its `#sub-N` lanes. No other session's turn, and no later
/// turn, is touched. The agent is not stopped, its session grants are
/// kept, and the caller's own mutex is not needed. Returns how many
/// turns were listening. The cancelled turn closes its open calls,
/// writes `TurnCancelled` on the root lane, and returns
/// `AgentError::TurnCancelled`.
pub fn cancel_session_turns(agent_id: &str, root_session_id: &str, cancel: TurnCancel) -> usize {
    let root = crate::factory::root_session_id(root_session_id);
    let turns = SESSION_TURNS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let Some(tx) = turns.get(&(agent_id.to_string(), root.to_string())) else {
        return 0;
    };
    let listening = tx.receiver_count();
    if listening > 0 {
        tx.send_replace(Some(cancel));
    }
    listening
}

/// Listens for a cancel of one session; removes the session's watch
/// once its last listener is gone.
struct SessionListener {
    key: SessionKey,
    rx: tokio::sync::watch::Receiver<Option<TurnCancel>>,
}

impl SessionListener {
    fn new(session_id: &str) -> Self {
        let key = session_key(session_id);
        let mut turns = SESSION_TURNS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let rx = turns
            .entry(key.clone())
            .or_insert_with(|| tokio::sync::watch::channel(None).0)
            .subscribe();
        Self { key, rx }
    }
}

impl Drop for SessionListener {
    fn drop(&mut self) {
        let mut turns = SESSION_TURNS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        // This listener's receiver is still alive here, so one left
        // means no other turn listens.
        if turns
            .get(&self.key)
            .is_some_and(|tx| tx.receiver_count() <= 1)
        {
            turns.remove(&self.key);
        }
    }
}

/// Lightweight handle held on [`Agent`](crate::runtime::Agent) for the
/// life of a turn so the runtime can check synchronously before writing
/// `LlmRequest` or starting a model call, without waiting for
/// [`until_stopped`]'s biased select — and without adding a second
/// `watch::Receiver` that would double `cancel_turns` /
/// `cancel_session_turns` listener counts.
pub(crate) struct TurnStop {
    agent_id: String,
    start_generation: u64,
    session_key: Option<SessionKey>,
}

impl TurnStop {
    pub(crate) fn subscribe(agent_id: String, session_id: Option<String>) -> Self {
        let start_generation = *turns_of(&agent_id).borrow();
        let session_key = session_id.as_deref().map(session_key);
        Self {
            agent_id,
            start_generation,
            session_key,
        }
    }

    /// Check synchronously whether a stop or session cancel has fired
    /// since this turn started.
    pub(crate) fn check(&self) -> Result<(), crate::error::AgentError> {
        let current = *turns_of(&self.agent_id).borrow();
        if current != self.start_generation {
            return Err(crate::error::AgentError::AgentStopped {
                agent_id: self.agent_id.clone(),
            });
        }
        if let Some(key) = &self.session_key {
            let turns = SESSION_TURNS
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(tx) = turns.get(key)
                && let Some(c) = tx.borrow().clone()
            {
                return Err(crate::error::AgentError::TurnCancelled {
                    cancelled_by: c.cancelled_by,
                    approvals_denied: c.approvals_denied,
                });
            }
        }
        Ok(())
    }
}

/// Run `turn` until it ends, [`cancel_turns`] is called for
/// `agent_id`, or [`cancel_session_turns`] is called for the turn's
/// root session, whichever is first. The first is
/// `Err(AgentStopped)`, the second `Err(TurnCancelled)`. The turn is
/// polled first, so a decision it was woken with, such as a denial
/// sent just before the cancel, is recorded before it ends.
pub(crate) async fn until_stopped<T>(
    agent_id: Option<String>,
    session_id: Option<String>,
    turn: impl std::future::Future<Output = Result<T, crate::error::AgentError>>,
) -> Result<T, crate::error::AgentError> {
    let Some(agent_id) = agent_id else {
        return turn.await;
    };
    let mut cancelled = turns_of(&agent_id).subscribe();
    let mut listener = session_id.as_deref().map(SessionListener::new);
    let session_cancel = async {
        match listener.as_mut() {
            Some(l) => {
                let _ = l.rx.changed().await;
                l.rx.borrow().clone()
            }
            None => std::future::pending().await,
        }
    };
    tokio::select! {
        biased;
        result = turn => result,
        _ = cancelled.changed() => Err(crate::error::AgentError::AgentStopped { agent_id }),
        cancel = session_cancel => Err(match cancel {
            Some(c) => crate::error::AgentError::TurnCancelled {
                cancelled_by: c.cancelled_by,
                approvals_denied: c.approvals_denied,
            },
            None => crate::error::AgentError::AgentStopped { agent_id },
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::{cancel_turns, is_stopped, stopped_state, until_stopped};
    use crate::error::AgentError;

    /// A report reads a stopped agent as stopped and a store it cannot
    /// read as unknown; the gate reads that case as stopped.
    #[test]
    fn a_report_reads_an_unreadable_store_as_unknown() {
        use std::sync::{Arc, Mutex};
        let dir = tempfile::tempdir().unwrap();
        let store =
            wirken_gateway::permissions::PermissionStore::open(&dir.path().join("p.db")).unwrap();
        let perms = Arc::new(Mutex::new(store));
        assert_eq!(stopped_state(&perms, "a"), Some(false));
        perms.lock().unwrap().stop_agent("a", "operator").unwrap();
        assert_eq!(stopped_state(&perms, "a"), Some(true));
        assert_eq!(stopped_state(&perms, "b"), Some(false));

        let poisoned = perms.clone();
        let _ = std::thread::spawn(move || {
            let _guard = poisoned.lock().unwrap();
            panic!("poison the lock");
        })
        .join();
        assert_eq!(stopped_state(&perms, "b"), None);
        assert!(is_stopped(&perms, "b"));
    }

    #[tokio::test]
    async fn a_cancel_ends_only_that_agents_turns() {
        let (tx, rx) = tokio::sync::oneshot::channel::<()>();
        let stopped = tokio::spawn(until_stopped(Some("stop-a".into()), None, async move {
            let _ = rx.await;
            Ok::<_, AgentError>("finished")
        }));
        let other = tokio::spawn(until_stopped(Some("stop-b".into()), None, async {
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            Ok::<_, AgentError>("finished")
        }));
        tokio::task::yield_now().await;
        while cancel_turns("stop-a") == 0 {
            tokio::task::yield_now().await;
        }
        assert!(matches!(
            stopped.await.unwrap(),
            Err(AgentError::AgentStopped { ref agent_id }) if agent_id == "stop-a"
        ));
        assert_eq!(other.await.unwrap().unwrap(), "finished");
        drop(tx);
    }

    #[tokio::test]
    async fn a_turn_woken_with_its_result_finishes_before_the_cancel() {
        let (tx, rx) = tokio::sync::oneshot::channel::<&'static str>();
        let turn = tokio::spawn(until_stopped(Some("stop-c".into()), None, async move {
            Ok::<_, AgentError>(rx.await.unwrap_or("dropped"))
        }));
        tokio::task::yield_now().await;
        tx.send("denied").unwrap();
        cancel_turns("stop-c");
        assert_eq!(turn.await.unwrap().unwrap(), "denied");
    }
}
