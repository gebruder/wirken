//! A read that fails while an agent is woken fails the wake: the agent
//! does not run without the limits the read would have loaded.

use super::*;
use wirken_audit::{
    AuditError, OwnSession, SessionHandle, SessionVerifyResult, SqliteSessionLog,
    StoredSessionEvent, TrustLevel,
};
use wirken_gateway::permissions::PermissionTier;

const PARENT: &str = "parent/test/c1";
const CHILD: &str = "parent/test/c1#sub-0";

struct Fault {
    /// The operation that fails, or any.
    op: Option<&'static str>,
    /// How many of them succeed first.
    after: usize,
    error: fn() -> AuditError,
}

/// A session log where one operation fails, once.
struct FailOnce {
    inner: Arc<dyn SessionLog>,
    fault: StdMutex<Option<Fault>>,
}

impl FailOnce {
    fn new(inner: Arc<dyn SessionLog>) -> Arc<Self> {
        Arc::new(Self {
            inner,
            fault: StdMutex::new(None),
        })
    }

    fn fail(&self, op: Option<&'static str>, after: usize, error: fn() -> AuditError) {
        *self.fault.lock().unwrap() = Some(Fault { op, after, error });
    }

    /// Whether the fault set was met, clearing it if it was not.
    fn met(&self) -> bool {
        self.fault.lock().unwrap().take().is_none()
    }

    fn reach(&self, op: &'static str) -> Result<(), AuditError> {
        let mut fault = self.fault.lock().unwrap();
        match fault.as_mut() {
            Some(f) if f.op.is_none_or(|o| o == op) => {
                if f.after == 0 {
                    let error = f.error;
                    *fault = None;
                    return Err(error());
                }
                f.after -= 1;
                Ok(())
            }
            _ => Ok(()),
        }
    }
}

impl SessionLog for FailOnce {
    fn handle_for(&self, id: SessionId) -> SessionHandle<OwnSession> {
        self.inner.handle_for(id)
    }
    fn append(
        &self,
        handle: &SessionHandle<OwnSession>,
        trust: TrustLevel,
        event: SessionEvent,
    ) -> Result<u64, AuditError> {
        self.reach("append")?;
        self.inner.append(handle, trust, event)
    }
    fn get_range(
        &self,
        handle: &SessionHandle<OwnSession>,
        range: std::ops::Range<u64>,
    ) -> Result<Vec<StoredSessionEvent>, AuditError> {
        self.reach("get_range")?;
        self.inner.get_range(handle, range)
    }
    fn get_since(
        &self,
        handle: &SessionHandle<OwnSession>,
        start: u64,
    ) -> Result<Vec<StoredSessionEvent>, AuditError> {
        self.reach("get_since")?;
        self.inner.get_since(handle, start)
    }
    fn last_index(&self, handle: &SessionHandle<OwnSession>) -> Result<Option<u64>, AuditError> {
        self.reach("last_index")?;
        self.inner.last_index(handle)
    }
    fn rewind(
        &self,
        handle: &SessionHandle<OwnSession>,
        n_before: u64,
        reason: &str,
    ) -> Result<u64, AuditError> {
        self.reach("rewind")?;
        self.inner.rewind(handle, n_before, reason)
    }
    fn verify(
        &self,
        handle: &SessionHandle<OwnSession>,
    ) -> Result<SessionVerifyResult, AuditError> {
        self.reach("verify")?;
        self.inner.verify(handle)
    }
}

fn io_error() -> AuditError {
    AuditError::Database(rusqlite::Error::SqliteFailure(
        rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_IOERR),
        None,
    ))
}

fn undecodable() -> AuditError {
    AuditError::SchemaDrift {
        session_id: CHILD.into(),
        seq: 0,
        reason: "unknown variant".into(),
    }
}

fn memory_log() -> Arc<dyn SessionLog> {
    Arc::new(SqliteSessionLog::open_in_memory().unwrap())
}

fn configs(workspace: &std::path::Path) -> HashMap<String, AgentStaticConfig> {
    HashMap::from([(
        "child".to_string(),
        AgentStaticConfig {
            agent_id: "child".into(),
            workspace: workspace.to_path_buf(),
            llm_config: LlmConfig::ollama("test"),
            channel_overrides: HashMap::new(),
            api_key: None,
            api_key_credential: None,
            skills: Vec::new(),
            mcp_client: None,
            identity: None,
            allowed_subagents: Default::default(),
            sandbox: Default::default(),
            extra_interceptors: Vec::new(),
            zirkel_db_path: None,
            plan_token_source: None,
            channel_egress: Default::default(),
        },
    )])
}

/// A factory that keeps no agent, so every wake reads the log.
fn factory(log: Arc<dyn SessionLog>) -> (Arc<AgentFactory>, tempfile::TempDir) {
    let tmp = tempfile::TempDir::new().unwrap();
    let factory = AgentFactory::with_options(
        configs(tmp.path()),
        log,
        crate::tests::test_permissions(),
        None,
        CacheMode::Drop,
        1,
    );
    (factory, tmp)
}

fn append(log: &dyn SessionLog, session: &str, event: SessionEvent) {
    let handle = log.handle_for(SessionId::new(session));
    log.append(&handle, TrustLevel::System, event).unwrap();
}

fn bound(tier: &str, tools: &[&str]) -> SessionEvent {
    let tools: Vec<String> = tools.iter().map(|t| t.to_string()).collect();
    SessionEvent::SubagentSessionBound {
        agent_id: "child".into(),
        parent_session_id: PARENT.into(),
        depth: 1,
        max_permission_tier: tier.into(),
        tools_granted: tools.clone(),
        offered_tools: tools,
    }
}

/// An agent's depth, tier cap and offered tools.
fn limits(agent: &AsyncMutex<Agent>) -> (usize, Option<PermissionTier>, Vec<String>) {
    let agent = agent.try_lock().unwrap();
    let tools = agent.build_turn_tool_defs(Vec::new()).into_inner();
    (
        agent.subagent_depth_for_test(),
        agent.auto_deny_above_tier_for_test(),
        tools.into_iter().map(|d| d.name).collect(),
    )
}

/// The error a wake returned, or a panic naming the limits it woke with.
fn refused(woken: Result<Arc<AsyncMutex<Agent>>, AgentError>) -> String {
    match woken {
        Err(e) => e.to_string(),
        Ok(agent) => panic!("the agent was woken with {:?}", limits(&agent)),
    }
}

/// How many `get_since` calls a wake makes before the one that reads this.
const BINDING_READ: usize = 5;

#[test]
fn a_failed_read_of_the_binding_row_fails_the_wake() {
    let log = FailOnce::new(memory_log());
    append(&*log, CHILD, bound("tier1", &["read_file"]));
    let (factory, _tmp) = factory(log.clone());
    for error in [io_error, undecodable] {
        log.fail(Some("get_since"), BINDING_READ, error);
        let said = refused(factory.wake("child", CHILD));
        assert!(said.contains("sub-agent's limits"), "{said}");
        assert!(log.met());

        let agent = factory.wake("child", CHILD).unwrap();
        assert_eq!(
            limits(&agent),
            (1, Some(PermissionTier::Tier1), vec!["read_file".into()])
        );
    }
}

/// How many `get_since` calls a wake makes before the one that reads this.
const PHASE_READ: usize = 4;

#[test]
fn a_failed_read_of_the_active_phase_fails_the_wake() {
    const SESSION: &str = "child/test/c1";
    let log = FailOnce::new(memory_log());
    append(
        &*log,
        SESSION,
        SessionEvent::PhaseEntered {
            skill_id: "s".into(),
            phase_name: "read-only".into(),
            denied: wirken_audit::PhaseDenyContent {
                tools: vec!["write_file".into()],
                ..Default::default()
            },
        },
    );
    let (factory, _tmp) = factory(log.clone());
    for error in [io_error, undecodable] {
        log.fail(Some("get_since"), PHASE_READ, error);
        let said = refused(factory.wake("child", SESSION));
        assert!(said.contains("active phase"), "{said}");
        assert!(log.met());

        let agent = factory.wake("child", SESSION).unwrap();
        let agent = agent.try_lock().unwrap();
        let phase = agent.current_phase().expect("the phase is active");
        assert!(phase.tools.contains("write_file"));
    }
}

/// How many `get_since` calls a wake makes before the one that reads this.
const APPROVALS_READ: usize = 3;

/// A grant this process holds and another process ended, as
/// `wirken sessions close` does, is dropped by the replay.
#[test]
fn a_failed_read_of_the_sessions_approvals_fails_the_wake() {
    use wirken_gateway::permissions::{Action, ApprovalScope, PermissionCheck};
    const SESSION: &str = "child/test/c1";
    let ls = Action::ShellExec {
        pattern: "ls".into(),
    };
    for error in [io_error, undecodable] {
        let log = FailOnce::new(memory_log());
        let (factory, _tmp) = factory(log.clone());
        let store = factory.permission_store().unwrap();
        let check = || {
            let store = store.lock().unwrap();
            store.check(&ls, SESSION, Some("child")).unwrap()
        };
        let scope = ApprovalScope::Session {
            session_id: SESSION.into(),
        };
        store
            .lock()
            .unwrap()
            .approve_with_scope(&ls, "child", "test", "operator", scope)
            .unwrap();
        append(
            &*log,
            SESSION,
            SessionEvent::SessionScopedApprovalsCleared {
                session_id: SESSION.into(),
                count: 1,
                reason: "session_ended".into(),
            },
        );
        assert_eq!(check(), PermissionCheck::Allowed);

        log.fail(Some("get_since"), APPROVALS_READ, error);
        let woken = factory.wake("child", SESSION);
        assert!(log.met());
        assert!(woken.is_err(), "woken with the grant {:?}", check());
        let said = refused(woken);
        assert!(said.contains("session's approvals"), "{said}");

        factory.wake("child", SESSION).unwrap();
        assert!(matches!(check(), PermissionCheck::NeedsApproval { .. }));
    }
}

/// A log on disk whose table is gone while [`SessionLog::last_index`]
/// reads it, as an I/O error on that one query would have it.
struct LastIndexFails {
    inner: SqliteSessionLog,
    side: StdMutex<rusqlite::Connection>,
    fail: std::sync::atomic::AtomicBool,
}

impl SessionLog for LastIndexFails {
    fn handle_for(&self, id: SessionId) -> SessionHandle<OwnSession> {
        self.inner.handle_for(id)
    }
    fn append(
        &self,
        handle: &SessionHandle<OwnSession>,
        trust: TrustLevel,
        event: SessionEvent,
    ) -> Result<u64, AuditError> {
        self.inner.append(handle, trust, event)
    }
    fn get_range(
        &self,
        handle: &SessionHandle<OwnSession>,
        range: std::ops::Range<u64>,
    ) -> Result<Vec<StoredSessionEvent>, AuditError> {
        self.inner.get_range(handle, range)
    }
    fn get_since(
        &self,
        handle: &SessionHandle<OwnSession>,
        start: u64,
    ) -> Result<Vec<StoredSessionEvent>, AuditError> {
        self.inner.get_since(handle, start)
    }
    fn last_index(&self, handle: &SessionHandle<OwnSession>) -> Result<Option<u64>, AuditError> {
        if !self.fail.load(std::sync::atomic::Ordering::Relaxed) {
            return self.inner.last_index(handle);
        }
        let side = self.side.lock().unwrap();
        side.execute_batch("ALTER TABLE session_events RENAME TO gone")
            .unwrap();
        let last = self.inner.last_index(handle);
        side.execute_batch("ALTER TABLE gone RENAME TO session_events")
            .unwrap();
        last
    }
    fn rewind(
        &self,
        handle: &SessionHandle<OwnSession>,
        n_before: u64,
        reason: &str,
    ) -> Result<u64, AuditError> {
        self.inner.rewind(handle, n_before, reason)
    }
    fn verify(
        &self,
        handle: &SessionHandle<OwnSession>,
    ) -> Result<SessionVerifyResult, AuditError> {
        self.inner.verify(handle)
    }
}

fn spawn_binding() -> SubagentBinding {
    SubagentBinding {
        depth: 1,
        max_permission_tier: PermissionTier::Tier2,
        tools_granted: ["list_files".to_string(), "read_file".to_string()].into(),
        parent_session_id: PARENT.into(),
    }
}

/// A lane that already carries a ceiling is not taken for an empty one,
/// and bound over, because the query for its rows failed.
#[tokio::test]
async fn a_failed_check_for_an_empty_lane_fails_the_spawn() {
    let tmp = tempfile::TempDir::new().unwrap();
    let path = tmp.path().join("audit.db");
    let log = Arc::new(LastIndexFails {
        inner: SqliteSessionLog::open(&path).unwrap(),
        side: StdMutex::new(rusqlite::Connection::open(&path).unwrap()),
        fail: true.into(),
    });
    append(&*log, CHILD, bound("tier1", &["read_file"]));
    let (factory, _tmp) = factory(log.clone());

    let said = refused(factory.wake_subagent("child", CHILD, spawn_binding()).await);
    assert!(said.contains("no such table"), "{said}");
    let agent = factory.wake("child", CHILD).unwrap();
    assert_eq!(
        limits(&agent),
        (1, Some(PermissionTier::Tier1), vec!["read_file".into()])
    );

    let fresh = format!("{PARENT}#sub-1");
    refused(
        factory
            .wake_subagent("child", &fresh, spawn_binding())
            .await,
    );
    log.fail.store(false, std::sync::atomic::Ordering::Relaxed);
    let agent = factory
        .wake_subagent("child", &fresh, spawn_binding())
        .await
        .unwrap();
    assert_eq!(limits(&agent).1, Some(PermissionTier::Tier2));
}

/// The hosts `exec` may not reach, whatever its allowlist says.
#[cfg(unix)]
#[test]
fn a_failed_read_of_the_provider_hosts_fails_the_wake() {
    const SESSION: &str = "child/test/c1";
    let (factory, _tmp) = factory(memory_log());
    factory.set_provider_hosts(vec!["models.example".into()]);
    let held = factory.clone();
    std::thread::spawn(move || {
        let _guard = held.provider_hosts.write().unwrap();
        panic!("poison the lock");
    })
    .join()
    .unwrap_err();
    let said = refused(factory.wake("child", SESSION));
    assert!(said.contains("poisoned"), "{said}");

    factory.provider_hosts.clear_poison();
    let agent = factory.wake("child", SESSION).unwrap();
    let egress = agent.try_lock().unwrap().sandbox_egress_for_test().unwrap();
    assert!(
        egress
            .policy
            .provider_hosts
            .contains(&"models.example".to_string())
    );
}

/// A row altered in place still decodes, and here widens the ceiling.
/// Only its hash says so.
#[test]
fn a_broken_chain_fails_the_wake() {
    let tmp = tempfile::TempDir::new().unwrap();
    let path = tmp.path().join("audit.db");
    let log: Arc<dyn SessionLog> = Arc::new(SqliteSessionLog::open(&path).unwrap());
    append(&*log, CHILD, bound("tier1", &["read_file"]));
    let (factory, workspace) = factory(log.clone());
    let side = rusqlite::Connection::open(&path).unwrap();
    let alter = |from: &str, to: &str| {
        let changed = side
            .execute(
                "UPDATE session_events SET payload = replace(payload, ?1, ?2)
                 WHERE session_id = ?3 AND payload LIKE '%' || ?1 || '%'",
                [from, to, CHILD],
            )
            .unwrap();
        assert_eq!(changed, 1);
    };

    alter("tier1", "tier3");
    let said = refused(factory.wake("child", CHILD));
    assert!(said.contains("hash chain is broken at row 0"), "{said}");
    // `wirken sessions verify` still wakes it, to report the break.
    AgentFactory::for_verify(configs(workspace.path()), log)
        .wake("child", CHILD)
        .unwrap();

    alter("tier3", "tier1");
    let agent = factory.wake("child", CHILD).unwrap();
    assert_eq!(
        limits(&agent),
        (1, Some(PermissionTier::Tier1), vec!["read_file".into()])
    );
}

fn poisoned_log() -> AuditError {
    AuditError::LockPoisoned
}

/// Whichever operation of a wake or a spawn fails, and however, a
/// sub-agent is handed back only with the depth, tier cap and tools its
/// parent allowed.
#[tokio::test]
async fn a_sub_agent_never_starts_wider_than_its_parent_allows() {
    let allowed = (
        1,
        Some(PermissionTier::Tier2),
        vec!["list_files".to_string(), "read_file".to_string()],
    );
    let sorted = |agent: &AsyncMutex<Agent>| {
        let mut got = limits(agent);
        got.2.sort();
        got
    };
    for error in [io_error, undecodable, poisoned_log] {
        let mut failed = 0;
        for after in 0.. {
            assert!(after < 50, "the spawn never succeeded");
            let log = FailOnce::new(memory_log());
            let (factory, _tmp) = factory(log.clone());
            log.fail(None, after, error);
            let spawned = factory.wake_subagent("child", CHILD, spawn_binding()).await;
            let met = log.met();
            assert_eq!(spawned.is_err(), met, "spawn, operation {after}");
            if let Ok(agent) = spawned {
                assert_eq!(sorted(&agent), allowed);
                break;
            }
            failed += 1;
            let again = factory
                .wake_subagent("child", CHILD, spawn_binding())
                .await
                .unwrap();
            assert_eq!(sorted(&again), allowed);
        }
        assert!(failed > BINDING_READ, "{failed}");

        let log = FailOnce::new(memory_log());
        append(&*log, CHILD, bound("tier2", &["list_files", "read_file"]));
        let (factory, _tmp) = factory(log.clone());
        let mut failed = 0;
        for after in 0.. {
            assert!(after < 50, "the wake never succeeded");
            log.fail(None, after, error);
            let woken = factory.wake("child", CHILD);
            let met = log.met();
            assert_eq!(woken.is_err(), met, "wake, operation {after}");
            if let Ok(agent) = woken {
                assert_eq!(sorted(&agent), allowed);
                break;
            }
            failed += 1;
            assert_eq!(sorted(&factory.wake("child", CHILD).unwrap()), allowed);
        }
        assert!(failed > BINDING_READ, "{failed}");
    }
}
