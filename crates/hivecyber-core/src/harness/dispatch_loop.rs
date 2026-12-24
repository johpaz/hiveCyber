use anyhow::Result;
use hive_agent_core::harness::{Job, JobOutcome, WorkerPool};
use hive_agent_core::provider::CancellationToken;
use std::sync::Arc;
use tokio::sync::Mutex;
use tracing::{info, warn};

use crate::store::HiveDb;
use crate::store::collections::COL_TASKS;
use crate::config::Config;
use crate::harness::{DurableQueue, executors::{WorkerTaskExecutor, JobExecutor}};

const MAINTENANCE_TICK: std::time::Duration = std::time::Duration::from_secs(10);
const DISPATCH_TICK: std::time::Duration = std::time::Duration::from_millis(500);

/// Task statuses reaping treats as terminal — no further tool execution will
/// touch that task's scratch dir. `acceptance_pending`/`acceptance_unchecked`
/// are deliberately excluded: those tasks may still be re-run or re-checked.
const TERMINAL_TASK_STATUSES: &[&str] = &["completed", "blocked", "failed"];

pub struct DispatchLoop {
    db: HiveDb,
    config: Config,
    queue: Arc<DurableQueue>,
    executor: Arc<dyn JobExecutor>,
    running: Arc<Mutex<bool>>,
    security: Arc<hivecyber_tools::SecurityContext>,
    mcp: Option<crate::agent::mcp_integration::SharedMcp>,
}

impl DispatchLoop {
    pub fn new(db: HiveDb, config: Config) -> Self {
        let queue = Arc::new(DurableQueue::new(db.clone()));
        let security = Arc::new(hivecyber_tools::SecurityContext::default());

        let executor = Arc::new(WorkerTaskExecutor::new(db.clone(), config.clone()));
        DispatchLoop {
            db,
            config,
            queue,
            executor,
            running: Arc::new(Mutex::new(false)),
            security,
            mcp: None,
        }
    }

    /// Rebuild the `worker_task` executor from the current security + MCP so the
    /// builder setters compose (order-independent) instead of overwriting each
    /// other's configuration.
    fn rebuild_worker_executor(&mut self) {
        self.executor = Arc::new(
            WorkerTaskExecutor::new(self.db.clone(), self.config.clone())
                .with_security(self.security.clone())
                .with_mcp(self.mcp.clone()),
        );
    }

    pub fn with_security(mut self, security: Arc<hivecyber_tools::SecurityContext>) -> Self {
        self.security = security;
        self.rebuild_worker_executor();
        self
    }

    pub fn with_mcp(mut self, mcp: Option<crate::agent::mcp_integration::SharedMcp>) -> Self {
        self.mcp = mcp;
        self.rebuild_worker_executor();
        self
    }

    pub fn queue(&self) -> Arc<DurableQueue> {
        self.queue.clone()
    }

    /// Delete `$HIVECYBER_HOME/scratch/<task_id>/` for tasks that reached a
    /// terminal status more than `tools.scratch_retention_hours` ago.
    ///
    /// Scoped strictly to the `scratch/` subtree: this must never be widened
    /// to a blanket `$HIVECYBER_HOME` cleanup, since `findings/`/`reports/`
    /// (engagement deliverables) live as siblings of `scratch/` and are never
    /// meant to be reaped by this or any other maintenance pass.
    async fn reap_scratch_dirs(&self) {
        let scratch_root = std::path::PathBuf::from(&self.config.home_dir).join("scratch");
        if !scratch_root.is_dir() {
            return;
        }

        let retention = std::time::Duration::from_secs(
            self.config.tools.scratch_retention_hours.saturating_mul(3600),
        );
        let cutoff = chrono::Utc::now() - chrono::Duration::from_std(retention).unwrap_or_default();

        for (task_id, doc) in self.db.list(COL_TASKS).await {
            let status = doc.get("status").and_then(|s| s.as_str()).unwrap_or("");
            if !TERMINAL_TASK_STATUSES.contains(&status) {
                continue;
            }
            let updated_at = doc
                .get("updated_at")
                .and_then(|v| v.as_str())
                .and_then(|s| chrono::DateTime::parse_from_rfc3339(s).ok());
            let is_stale = match updated_at {
                Some(ts) => ts < cutoff,
                // No (or unparseable) updated_at on a terminal task — don't
                // guess; leave it for a future pass once it has one.
                None => false,
            };
            if !is_stale {
                continue;
            }

            // Defense in depth: task_id is an internally generated uuid, but
            // never resolve/remove anything outside `scratch_root` regardless.
            let dir = scratch_root.join(&task_id);
            if dir.parent() != Some(scratch_root.as_path()) {
                warn!("maintenance: refusing to reap suspicious scratch path for task {}", task_id);
                continue;
            }
            if dir.is_dir() {
                match tokio::fs::remove_dir_all(&dir).await {
                    Ok(()) => info!("maintenance: reaped scratch dir for terminal task {}", task_id),
                    Err(e) => warn!("maintenance: failed to reap scratch dir for task {}: {}", task_id, e),
                }
            }
        }
    }

    fn pool(&self) -> Result<WorkerPool> {
        let mut pool = self.queue.pool()?;
        let (db, executor) = (self.db.clone(), self.executor.clone());
        pool.register("worker_task", move |job: Job, cancel: CancellationToken| {
            let (db, executor) = (db.clone(), executor.clone());
            async move {
                let payload = &job.input.payload;
                info!("dispatching job {} lane={}", job.id, job.input.lane);
                let ended = tokio::select! {
                    ended = executor.execute(&job.id, payload) => ended,
                    // Soltar la ejecución termina también lo que la tool tuviera en marcha.
                    _ = cancel.cancelled() => return Ok(JobOutcome::Cancelled),
                };
                Ok(match ended {
                    // La entrega completa está en la tarea; en la cola basta el desenlace.
                    Ok(result) => JobOutcome::Completed {
                        result: serde_json::json!({"status": result["status"], "tool_calls": result["tool_calls"]}),
                    },
                    Err(e) => {
                        let error: String = e.to_string().chars().take(1000).collect();
                        warn!("executor error for job {}: {}", job.id, error);
                        fail_task(&db, payload, &error).await;
                        JobOutcome::Failed { error, retryable: false }
                    }
                })
            }
        })?;
        Ok(pool)
    }

    pub async fn start(self: Arc<Self>) {
        *self.running.lock().await = true;
        tokio::spawn(async move {
            let pool = match self.pool() {
                Ok(pool) => pool,
                Err(e) => {
                    tracing::error!("worker pool: {}", e);
                    return;
                }
            };
            let mut maintained: Option<tokio::time::Instant> = None;
            while *self.running.lock().await {
                if maintained.is_none_or(|t| t.elapsed() >= MAINTENANCE_TICK) {
                    self.reap_scratch_dirs().await;
                    maintained = Some(tokio::time::Instant::now());
                }
                match self.queue.work(&pool).await {
                    Ok(true) => continue,
                    Ok(false) => {}
                    Err(e) => warn!("dispatch error: {}", e),
                }
                tokio::time::sleep(DISPATCH_TICK).await;
            }
        });
    }

    pub async fn stop(&self) {
        *self.running.lock().await = false;
    }
}

/// Deja escrito por qué no hubo entrega: es lo que leerá el coordinador.
async fn fail_task(db: &HiveDb, payload: &serde_json::Value, error: &str) {
    let Some(task_id) = payload["taskId"].as_str() else { return };
    let Some(mut task) = db.get(COL_TASKS, task_id).await else { return };
    task["status"] = "failed".into();
    task["delivery"] = serde_json::json!({ "content": format!("El worker no pudo terminar la tarea: {error}") });
    task["updated_at"] = chrono::Utc::now().to_rfc3339().into();
    if let Err(e) = db.insert(COL_TASKS, task_id, task).await {
        warn!("task {} not marked as failed: {}", task_id, e);
    }
}
