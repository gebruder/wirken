//! The scheduler `wirken run` fires cron jobs from, and the rows each
//! firing leaves: `cron.started` and `cron.finished`, or `cron.skipped`.
//! A firing the last run of the gateway started and did not finish is a
//! `cron.interrupted` row at the next start. It is not run again.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use wirken_agent::error::AgentError;
use wirken_agent::{AgentFactory, session_id_for};
use wirken_audit::{ActorKind, AuditEvent, AuditWriter};
use wirken_gateway::cron::{CronJob, CronStore};
use wirken_time::Timestamp;

use super::run::truncate;

const TICK: Duration = Duration::from_secs(30);

type Store = Arc<Mutex<CronStore>>;

/// Firings whose `mark_run` failed, by job id and the time they were due.
type Unmarked = HashMap<String, Timestamp>;

async fn row(audit: &AuditWriter, action: &str, job_id: &str, detail: serde_json::Value) {
    let row = AuditEvent::new(ActorKind::Service, "cron", action, job_id).with_detail(detail);
    if let Err(e) = audit.log(row).await {
        tracing::error!("could not record {action} for cron job {job_id}: {e}");
    }
}

/// Record each firing the last run left open. Called before the
/// scheduler starts. Returns how many there were.
pub async fn report_unfinished(store: &Store, audit: &AuditWriter) -> usize {
    let open = match store.lock().unwrap().open_firings() {
        Ok(open) => open,
        Err(e) => {
            tracing::error!("could not read the unfinished cron firings: {e}");
            return 0;
        }
    };
    for firing in &open {
        tracing::warn!(
            "Cron job {} started at {} and did not finish",
            firing.job_id,
            firing.started_at
        );
        row(
            audit,
            "cron.interrupted",
            &firing.job_id,
            serde_json::json!({
                "firing": firing.firing_id,
                "agent_id": firing.agent_id,
                "started_at": firing.started_at,
            }),
        )
        .await;
        end(store, &firing.firing_id);
    }
    open.len()
}

fn end(store: &Store, firing: &str) {
    if let Err(e) = store.lock().unwrap().end_firing(firing) {
        tracing::error!("could not close cron firing {firing}: {e}");
    }
}

pub async fn run(store: Store, factory: Arc<AgentFactory>, audit: Arc<AuditWriter>) {
    let mut interval = tokio::time::interval(TICK);
    let mut unmarked = Unmarked::new();
    loop {
        interval.tick().await;
        let due = match store.lock().unwrap().due_jobs() {
            Ok(jobs) => jobs,
            Err(e) => {
                tracing::error!("Cron query failed: {e}");
                continue;
            }
        };
        for job in due {
            if let Some(firing) = claim(&store, &audit, &mut unmarked, &job).await {
                fire(&store, &factory, &audit, &job, firing).await;
            }
        }
    }
}

/// Mark the job as run and return its firing's id. `None` when it could
/// not be marked: that firing does not run, now or once the store can be
/// written again.
async fn claim(
    store: &Store,
    audit: &AuditWriter,
    unmarked: &mut Unmarked,
    job: &CronJob,
) -> Option<String> {
    // Cron has no platform message id; one per firing, so dedup works.
    let firing = format!("cron-{}", uuid::Uuid::new_v4());
    let marked = store.lock().unwrap().mark_run(&job.id, &firing);
    let skipped_before = unmarked.get(&job.id) == Some(&job.next_run_at);
    match marked {
        Ok(()) => {
            unmarked.remove(&job.id);
            if skipped_before {
                end(store, &firing);
                return None;
            }
            Some(firing)
        }
        Err(e) => {
            if !skipped_before {
                tracing::error!("Cron job {} not marked as run; firing skipped: {e}", job.id);
                unmarked.insert(job.id.clone(), job.next_run_at);
                row(
                    audit,
                    "cron.skipped",
                    &job.id,
                    serde_json::json!({
                        "reason": "mark_run_failed",
                        "agent_id": job.agent_id,
                        "error": e.to_string(),
                    }),
                )
                .await;
            }
            None
        }
    }
}

async fn record_skipped_for_stop(audit: &AuditWriter, job: &CronJob) {
    row(
        audit,
        "cron.skipped",
        &job.id,
        serde_json::json!({ "reason": "agent_stopped", "agent_id": job.agent_id }),
    )
    .await;
}

async fn fire(
    store: &Store,
    factory: &AgentFactory,
    audit: &AuditWriter,
    job: &CronJob,
    firing: String,
) {
    // A firing during a stop is skipped, not deferred.
    if factory.is_stopped(&job.agent_id) {
        record_skipped_for_stop(audit, job).await;
        end(store, &firing);
        return;
    }
    tracing::info!("Cron firing: {} -> agent:{}", job.id, job.agent_id);
    row(
        audit,
        "cron.started",
        &job.id,
        serde_json::json!({ "firing": firing, "agent_id": job.agent_id }),
    )
    .await;
    let session_id = session_id_for(&job.agent_id, "cron", &job.id);
    let result = match factory.wake(&job.agent_id, &session_id) {
        Ok(agent) => {
            agent
                .lock()
                .await
                .process_message(&job.message, firing.clone())
                .await
        }
        Err(e) => Err(e),
    };
    let mut detail = serde_json::json!({ "firing": firing, "agent_id": job.agent_id });
    match result {
        Ok(result) => {
            tracing::info!("Cron response: {}", truncate(&result.response, 100));
            for denial in &result.denials {
                tracing::warn!(
                    "Cron permission denied: agent '{}' tool '{}'",
                    denial.agent_id,
                    denial.tool_name,
                );
            }
            detail["outcome"] = "completed".into();
        }
        Err(AgentError::AgentStopped { .. }) => {
            record_skipped_for_stop(audit, job).await;
            detail["outcome"] = "agent_stopped".into();
        }
        Err(e) => {
            tracing::error!("Cron job {} failed: {e}", job.id);
            detail["outcome"] = "failed".into();
            detail["error"] = e.to_string().into();
        }
    }
    row(audit, "cron.finished", &job.id, detail).await;
    end(store, &firing);
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::commands::run::scripted_model;
    use wirken_audit::{AuditLog, AuditQuery, SqliteSessionLog};

    struct Rig {
        tmp: tempfile::TempDir,
        store: Store,
        audit: AuditWriter,
        task: tokio::task::JoinHandle<()>,
    }

    impl Rig {
        fn new() -> Self {
            let tmp = tempfile::tempdir().unwrap();
            let store = CronStore::open(&tmp.path().join("cron.db")).unwrap();
            store
                .create("default", "0 0 9 * * *", "task", "", "test")
                .unwrap();
            let (audit, task) = AuditWriter::new(&tmp.path().join("audit.db")).unwrap();
            let rig = Self {
                tmp,
                store: Arc::new(Mutex::new(store)),
                audit,
                task,
            };
            rig.sql("UPDATE cron_jobs SET next_run_at = '2020-01-01T00:00:00Z'");
            rig
        }

        /// Run `sql` on the cron store from another connection.
        fn sql(&self, sql: &str) {
            rusqlite::Connection::open(self.tmp.path().join("cron.db"))
                .unwrap()
                .execute_batch(sql)
                .unwrap();
        }

        fn due(&self) -> Vec<CronJob> {
            self.store.lock().unwrap().due_jobs().unwrap()
        }

        /// The cron rows written, oldest first.
        async fn rows(self) -> Vec<(String, serde_json::Value)> {
            drop(self.audit);
            self.task.await.unwrap();
            let mut rows = AuditLog::open(&self.tmp.path().join("audit.db"))
                .unwrap()
                .query(&AuditQuery {
                    actor: Some("cron".into()),
                    ..Default::default()
                })
                .unwrap();
            rows.reverse();
            rows.into_iter()
                .map(|r| (r.event.action, r.event.detail))
                .collect()
        }
    }

    #[tokio::test]
    async fn a_firing_leaves_a_start_and_an_end_row() {
        let rig = Rig::new();
        let workspace = rig.tmp.path().join("workspace");
        std::fs::create_dir_all(&workspace).unwrap();
        let model = scripted_model::serve(vec![scripted_model::text_completion("Done.")]).await;
        let factory = AgentFactory::new(
            scripted_model::default_agent(model, workspace),
            Arc::new(SqliteSessionLog::open(&rig.tmp.path().join("sessions.db")).unwrap()),
            Arc::new(Mutex::new(
                wirken_gateway::permissions::PermissionStore::open(std::path::Path::new(
                    ":memory:",
                ))
                .unwrap(),
            )),
        );
        let job = rig.due().remove(0);
        let mut unmarked = Unmarked::new();
        let firing = claim(&rig.store, &rig.audit, &mut unmarked, &job)
            .await
            .unwrap();
        assert_eq!(rig.store.lock().unwrap().open_firings().unwrap().len(), 1);
        fire(&rig.store, &factory, &rig.audit, &job, firing.clone()).await;
        assert!(rig.store.lock().unwrap().open_firings().unwrap().is_empty());

        let rows = rig.rows().await;
        assert_eq!(rows.len(), 2, "{rows:?}");
        assert_eq!(rows[0].0, "cron.started");
        assert_eq!(rows[1].0, "cron.finished");
        assert_eq!(rows[1].1["outcome"], "completed");
        assert!(rows.iter().all(|r| r.1["firing"] == firing));
    }

    #[tokio::test]
    async fn an_unfinished_firing_is_reported_once() {
        let rig = Rig::new();
        let job = rig.due().remove(0);
        let firing = claim(&rig.store, &rig.audit, &mut Unmarked::new(), &job)
            .await
            .unwrap();
        assert_eq!(report_unfinished(&rig.store, &rig.audit).await, 1);
        assert_eq!(report_unfinished(&rig.store, &rig.audit).await, 0);
        assert!(rig.due().is_empty(), "it waits for its next time");
        let rows = rig.rows().await;
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].0, "cron.interrupted");
        assert_eq!(rows[0].1["firing"], firing);
    }

    #[tokio::test]
    async fn a_firing_that_cannot_be_marked_is_skipped_once() {
        let rig = Rig::new();
        rig.sql(
            "CREATE TRIGGER no_mark BEFORE UPDATE ON cron_jobs
             BEGIN SELECT RAISE(ABORT, 'read only'); END;",
        );
        let mut unmarked = Unmarked::new();
        for _ in 0..3 {
            let job = rig.due().remove(0);
            assert!(
                claim(&rig.store, &rig.audit, &mut unmarked, &job)
                    .await
                    .is_none()
            );
        }
        // Once it can be marked the job moves to its next time, and the
        // skipped firing still does not run.
        rig.sql("DROP TRIGGER no_mark");
        let job = rig.due().remove(0);
        assert!(
            claim(&rig.store, &rig.audit, &mut unmarked, &job)
                .await
                .is_none()
        );
        assert!(rig.due().is_empty());
        assert!(rig.store.lock().unwrap().open_firings().unwrap().is_empty());
        // The firing after it runs.
        rig.sql("UPDATE cron_jobs SET next_run_at = '2020-01-02T00:00:00Z'");
        let job = rig.due().remove(0);
        assert!(
            claim(&rig.store, &rig.audit, &mut unmarked, &job)
                .await
                .is_some()
        );
        let rows = rig.rows().await;
        assert_eq!(rows.len(), 1, "{rows:?}");
        assert_eq!(rows[0].0, "cron.skipped");
        assert_eq!(rows[0].1["reason"], "mark_run_failed");
    }
}
