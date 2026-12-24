//! Cola de tareas delegadas sobre la del SDK (`hive_agent_core::harness`): reclamar, renovar y
//! cerrar un trabajo son cambios atómicos, y solo lo cierra quien lo tiene.
//!
//! Aquí queda lo propio de hiveCyber: un trabajo interrumpido (caída, suspensión) puede haber
//! tocado ya un objetivo, así que no se repite solo. Su tarea pasa a `interrupted` y el operador la
//! relanza o la descarta.

use std::sync::{Arc, Mutex, PoisonError};

use anyhow::{anyhow, bail, Result};
use hive_agent_core::harness::{
    DurableQueue as SdkQueue, Job, JobFilter, JobInput, JobStatus, QueuePolicy, Resolution, WorkerPool,
};
use hive_agent_core::sessions::SessionStore;
use serde_json::{json, Value};
use tokio::sync::OnceCell;

use crate::store::collections::{COL_JOBS, COL_TASKS};
use crate::store::HiveDb;

/// Estado de una tarea cuyo trabajo se cortó y espera al operador.
pub const TASK_INTERRUPTED: &str = "interrupted";
/// Campo de la tarea con el trabajo que habría que relanzar.
const HELD_JOB: &str = "interrupted_job";

fn policy() -> QueuePolicy {
    QueuePolicy {
        // De uno en uno, como hasta ahora: los grupos de delegación no admiten cierres simultáneos.
        max_concurrency: 1,
        // Se renueva sola mientras el trabajo corre; tras una caída, esto tarda en detectarse.
        lease_ms: if cfg!(test) { 300 } else { 120_000 },
        task_timeout_ms: None,
        max_payload_bytes: 1_048_576,
        ..Default::default()
    }
}

/// Recibe el payload del trabajo y su resultado (`{"status": …}`).
type TerminalHook = Arc<dyn Fn(Value, Value) + Send + Sync>;

pub struct DurableQueue {
    db: HiveDb,
    queue: SdkQueue,
    ready: OnceCell<()>,
    hooks: Mutex<Vec<TerminalHook>>,
}

/// Las llamadas del SDK a la base son síncronas.
async fn blocking<T: Send + 'static>(
    work: impl FnOnce() -> hive_agent_core::Result<T> + Send + 'static,
) -> Result<T> {
    Ok(tokio::task::spawn_blocking(work).await??)
}

impl DurableQueue {
    pub fn new(db: HiveDb) -> Self {
        let queue = SessionStore::from_db(db.engine().clone(), "hivecyber".into())
            .and_then(|store| store.queue("workers"))
            .expect("identificadores de cola válidos");
        DurableQueue { db, queue, ready: OnceCell::new(), hooks: Mutex::new(Vec::new()) }
    }

    /// Abre la cola e importa, una vez, los trabajos de la cola anterior.
    async fn ready(&self) -> Result<()> {
        self.ready
            .get_or_try_init(|| async {
                let queue = self.queue.clone();
                blocking(move || queue.open(policy())).await?;
                self.import_previous().await
            })
            .await
            .copied()
    }

    pub async fn enqueue(&self, lane: &str, job_type: &str, payload: Value) -> Result<String> {
        self.ready().await?;
        self.put(lane, job_type, payload, None).await
    }

    async fn put(&self, lane: &str, job_type: &str, payload: Value, key: Option<String>) -> Result<String> {
        let input = JobInput {
            kind: job_type.into(),
            lane: lane.into(),
            payload,
            priority: 0,
            not_before: None,
            max_attempts: 1,
            retry_safe: false,
            idempotency_key: key,
            objective_id: None,
            depth: 1,
        };
        let queue = self.queue.clone();
        let job = blocking(move || match queue.enqueue(input.clone()) {
            // La cola conserva los trabajos terminados hasta su tope: se van los más antiguos.
            Err(e) if e.to_string().contains("QUEUE_RETENTION_LIMIT") => {
                let filter = JobFilter { kind: Some(input.kind.clone()), ..Default::default() };
                let now = chrono::Utc::now().timestamp_millis().max(0) as u64;
                queue.purge_jobs(&filter, now, 200)?;
                queue.enqueue(input)
            }
            other => other,
        })
        .await?;
        tracing::info!("enqueued job {} lane={} type={}", job.id, lane, job_type);
        Ok(job.id)
    }

    pub async fn job(&self, id: &str) -> Result<Option<Job>> {
        self.ready().await?;
        let (queue, id) = (self.queue.clone(), id.to_string());
        blocking(move || queue.get(&id)).await
    }

    /// Trabajos por estado, sin contar los terminados.
    async fn active(&self) -> Result<Value> {
        self.ready().await?;
        let queue = self.queue.clone();
        Ok(blocking(move || queue.inspect()).await?["active_counts"].take())
    }

    /// Trabajos pendientes o en marcha.
    pub async fn in_flight(&self) -> Result<usize> {
        let active = self.active().await?;
        Ok(active.as_object().map_or(0, |m| m.values().filter_map(Value::as_u64).sum::<u64>() as usize))
    }

    pub async fn running(&self) -> Result<usize> {
        Ok(self.active().await?["running"].as_u64().unwrap_or(0) as usize)
    }

    pub fn register_terminal_hook(&self, hook: TerminalHook) {
        self.hooks.lock().unwrap_or_else(PoisonError::into_inner).push(hook);
    }

    fn notify(&self, payload: Value, result: Value) {
        let hooks = self.hooks.lock().unwrap_or_else(PoisonError::into_inner).clone();
        for hook in hooks {
            hook(payload.clone(), result.clone());
        }
    }

    pub(crate) fn pool(&self) -> Result<WorkerPool> {
        Ok(WorkerPool::new(self.queue.clone(), format!("hivecyber-{}", uuid::Uuid::new_v4()))?)
    }

    /// Una vuelta: aparta los interrumpidos y ejecuta el siguiente trabajo. `false` si no había.
    pub(crate) async fn work(&self, pool: &WorkerPool) -> Result<bool> {
        self.ready().await?;
        self.settle_interrupted().await?;
        let done = pool.run_once().await?;
        for job in &done {
            // Un trabajo sin resultado confirmado lo recoge la siguiente vuelta.
            if job.status == JobStatus::Uncertain {
                continue;
            }
            let result = job.result.clone().unwrap_or_else(|| json!({"status": "failed", "error": job.error}));
            self.notify(job.input.payload.clone(), result);
        }
        Ok(!done.is_empty())
    }

    async fn settle_interrupted(&self) -> Result<()> {
        if self.active().await?["uncertain"].as_u64().unwrap_or(0) == 0 {
            return Ok(());
        }
        let queue = self.queue.clone();
        let filter = JobFilter { status: vec![JobStatus::Uncertain], ..Default::default() };
        let mut cursor: Option<String> = None;
        loop {
            let (q, f, c) = (queue.clone(), filter.clone(), cursor.take());
            let mut page = blocking(move || q.list_where(&f, 200, c.as_deref())).await?;
            for job in serde_json::from_value::<Vec<Job>>(page["items"].take())? {
                let reason = job.error.clone().unwrap_or_else(|| "interrumpido".into());
                // Primero la tarea: si esto se corta a medias, la siguiente vuelta lo repite.
                let finished = self.hold(&job.input.lane, &job.input.kind, &job.input.payload, &reason).await?;
                let (q, id, execution) = (queue.clone(), job.id.clone(), job.execution_id.clone().unwrap_or_default());
                blocking(move || q.reconcile(&id, &execution, Resolution::Failed { error: reason })).await?;
                if let Some(status) = finished {
                    self.notify(job.input.payload, json!({ "status": status }));
                }
            }
            cursor = page["next_cursor"].as_str().map(str::to_owned);
            if cursor.is_none() {
                return Ok(());
            }
        }
    }

    /// Deja la tarea a la espera del operador. Si el worker ya había entregado, no hay nada que
    /// revisar: devuelve el estado de la entrega.
    async fn hold(&self, lane: &str, kind: &str, payload: &Value, reason: &str) -> Result<Option<String>> {
        let Some(task_id) = payload["taskId"].as_str() else { return Ok(None) };
        let Some(mut task) = self.db.get(COL_TASKS, task_id).await else { return Ok(None) };
        let status = task["status"].as_str().unwrap_or("").to_string();
        if !matches!(status.as_str(), "" | "pending" | "running" | TASK_INTERRUPTED) {
            return Ok(Some(status));
        }
        task["status"] = TASK_INTERRUPTED.into();
        task["error"] = reason.into();
        task[HELD_JOB] = json!({"lane": lane, "kind": kind, "payload": payload});
        self.save_task(task_id, task).await?;
        eprintln!("[sistema] tarea {task_id} interrumpida ({reason}): no se repite sola, revísala (relanzar o descartar)");
        Ok(None)
    }

    async fn save_task(&self, task_id: &str, mut task: Value) -> Result<()> {
        task["updated_at"] = chrono::Utc::now().to_rfc3339().into();
        let status = task["status"].clone();
        self.db.insert(COL_TASKS, task_id, task).await?;
        crate::events::publish(json!({"type": "task", "task_id": task_id, "status": status}));
        Ok(())
    }

    /// La tarea interrumpida, ya sin su trabajo, y ese trabajo.
    async fn held(&self, task_id: &str) -> Result<(Value, Value)> {
        self.ready().await?;
        let mut task = self.db.get(COL_TASKS, task_id).await.ok_or_else(|| anyhow!("task not found: {task_id}"))?;
        if task["status"] != TASK_INTERRUPTED {
            bail!("la tarea {task_id} no está interrumpida (estado: {})", task["status"].as_str().unwrap_or("?"));
        }
        let held = task.as_object_mut().and_then(|t| {
            t.remove("error");
            t.remove(HELD_JOB)
        });
        Ok((task, held.ok_or_else(|| anyhow!("la tarea {task_id} no guarda su trabajo"))?))
    }

    /// El operador decide repetir una tarea interrumpida.
    pub async fn retry_interrupted(&self, task_id: &str) -> Result<String> {
        let (mut task, held) = self.held(task_id).await?;
        let (lane, kind) = (held["lane"].as_str().unwrap_or(""), held["kind"].as_str().unwrap_or(""));
        // Antes de encolar: el trabajo puede empezar, y acabar, enseguida.
        let before = self.db.get(COL_TASKS, task_id).await.unwrap_or_default();
        task["status"] = "pending".into();
        self.save_task(task_id, task).await?;
        match self.put(lane, kind, held["payload"].clone(), None).await {
            Ok(id) => Ok(id),
            Err(e) => {
                self.save_task(task_id, before).await?;
                Err(e)
            }
        }
    }

    /// El operador la descarta: cuenta como fallida para el coordinador que la espera.
    pub async fn discard_interrupted(&self, task_id: &str) -> Result<()> {
        let (mut task, held) = self.held(task_id).await?;
        task["status"] = "failed".into();
        task["delivery"] = json!({"content": "Tarea interrumpida y descartada por el operador. No la repitas."});
        self.save_task(task_id, task).await?;
        self.notify(held["payload"].clone(), json!({"status": "failed"}));
        Ok(())
    }

    /// Trabajos de la cola propia anterior (`jobs`). Los que no habían empezado pasan a esta; los
    /// que sí, quedan para revisión. Los terminados se dejan donde están, como historial.
    async fn import_previous(&self) -> Result<()> {
        for (id, mut doc) in self.db.list(COL_JOBS).await {
            let status = doc["status"].as_str().unwrap_or("").to_string();
            if !matches!(status.as_str(), "pending" | "running") {
                continue;
            }
            let payload = if doc["payload_json"].is_object() { doc["payload_json"].clone() } else { json!({}) };
            let lane = doc["lane"].as_str().unwrap_or("").to_string();
            let kind = doc["type"].as_str().unwrap_or("").to_string();
            if status == "pending" && doc["attempts"].as_u64().unwrap_or(0) == 0 {
                let new = match self.put(&lane, &kind, payload.clone(), Some(format!("jobs:{id}"))).await {
                    Ok(new) => new,
                    Err(e) => {
                        eprintln!("[sistema] trabajo anterior {id} sin importar: {e}");
                        continue;
                    }
                };
                if let Some(task_id) = payload["taskId"].as_str() {
                    if let Some(mut task) = self.db.get(COL_TASKS, task_id).await {
                        task["job_id"] = new.clone().into();
                        self.db.insert(COL_TASKS, task_id, task).await?;
                    }
                }
                doc["status"] = "migrated".into();
                doc["migrated_to"] = new.into();
            } else {
                self.hold(&lane, &kind, &payload, "había empezado con la versión anterior").await?;
                doc["status"] = "interrupted".into();
            }
            self.db.insert(COL_JOBS, &id, doc).await?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hive_agent_core::harness::JobOutcome;
    use hive_agent_core::provider::CancellationToken;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    struct Bed {
        db: HiveDb,
        queue: Arc<DurableQueue>,
        heard: Arc<Mutex<Vec<(Value, Value)>>>,
        _dir: tempfile::TempDir,
    }

    async fn bed() -> Bed {
        let dir = tempfile::tempdir().unwrap();
        let db = HiveDb::open(dir.path()).await.unwrap();
        db.insert(COL_TASKS, "t1", json!({"id": "t1", "status": "pending"})).await.unwrap();
        let queue = Arc::new(DurableQueue::new(db.clone()));
        let heard = Arc::new(Mutex::new(Vec::new()));
        let log = heard.clone();
        queue.register_terminal_hook(Arc::new(move |p, r| log.lock().unwrap().push((p, r))));
        Bed { db, queue, heard, _dir: dir }
    }

    impl Bed {
        fn pool<F>(&self, outcome: F) -> (WorkerPool, Arc<AtomicUsize>)
        where
            F: Fn() -> JobOutcome + Send + Sync + 'static,
        {
            let runs = Arc::new(AtomicUsize::new(0));
            let (count, outcome) = (runs.clone(), Arc::new(outcome));
            let mut pool = self.queue.pool().unwrap();
            pool.register("worker_task", move |_: Job, _: CancellationToken| {
                count.fetch_add(1, Ordering::SeqCst);
                let outcome = outcome.clone();
                async move { Ok(outcome()) }
            })
            .unwrap();
            (pool, runs)
        }
        async fn put(&self) -> String {
            self.queue.enqueue("task:t1", "worker_task", json!({"taskId": "t1"})).await.unwrap()
        }
        async fn task(&self) -> Value {
            self.db.get(COL_TASKS, "t1").await.unwrap()
        }
        fn heard(&self) -> Vec<Value> {
            self.heard.lock().unwrap().iter().map(|(p, r)| json!([p["taskId"], r["status"]])).collect()
        }
        /// Deja un trabajo a medias como lo haría una caída: nadie renueva ni cierra.
        async fn crash(&self) {
            self.put().await;
            let mut pool = self.queue.pool().unwrap();
            let (started, mut wait) = tokio::sync::mpsc::channel(1);
            pool.register("worker_task", move |_: Job, _: CancellationToken| {
                let started = started.clone();
                async move {
                    started.send(()).await.unwrap();
                    std::future::pending::<hive_agent_core::Result<JobOutcome>>().await
                }
            })
            .unwrap();
            let queue = self.queue.clone();
            let run = tokio::spawn(async move { queue.work(&pool).await });
            wait.recv().await.unwrap();
            run.abort();
            tokio::time::sleep(Duration::from_millis(450)).await;
        }
    }

    fn completed() -> JobOutcome {
        JobOutcome::Completed { result: json!({"status": "completed"}) }
    }

    #[tokio::test]
    async fn runs_once_and_reports_success_and_failure() {
        let bed = bed().await;
        let id = bed.put().await;
        assert_eq!(bed.queue.in_flight().await.unwrap(), 1);
        let (pool, runs) = bed.pool(completed);
        assert!(bed.queue.work(&pool).await.unwrap());
        assert!(!bed.queue.work(&pool).await.unwrap());
        assert_eq!(bed.queue.job(&id).await.unwrap().unwrap().status, JobStatus::Completed);

        // Un fallo definitivo también avisa: antes el coordinador se quedaba esperando.
        bed.put().await;
        let (pool, failed) = bed.pool(|| JobOutcome::Failed { error: "sin modelo".into(), retryable: false });
        assert!(bed.queue.work(&pool).await.unwrap());
        assert!(!bed.queue.work(&pool).await.unwrap());
        assert_eq!((runs.load(Ordering::SeqCst), failed.load(Ordering::SeqCst)), (1, 1));
        assert_eq!(bed.heard(), [json!(["t1", "completed"]), json!(["t1", "failed"])]);
        assert_eq!(bed.queue.in_flight().await.unwrap(), 0);
    }

    #[tokio::test]
    async fn interrupted_work_waits_for_the_operator() {
        let bed = bed().await;
        bed.crash().await;
        let (pool, runs) = bed.pool(completed);
        for _ in 0..4 {
            bed.queue.work(&pool).await.unwrap();
        }
        assert_eq!(runs.load(Ordering::SeqCst), 0, "se repitió sola");
        assert_eq!(bed.task().await["status"], TASK_INTERRUPTED);
        assert!(bed.heard().is_empty());

        // No bloquea a las demás.
        bed.db.insert(COL_TASKS, "t2", json!({"id": "t2", "status": "pending"})).await.unwrap();
        bed.queue.enqueue("task:t2", "worker_task", json!({"taskId": "t2"})).await.unwrap();
        assert!(bed.queue.work(&pool).await.unwrap());

        bed.queue.retry_interrupted("t1").await.unwrap();
        assert_eq!(bed.task().await["status"], "pending");
        assert!(bed.task().await[HELD_JOB].is_null());
        assert!(bed.queue.work(&pool).await.unwrap());
        assert_eq!(bed.heard(), [json!(["t2", "completed"]), json!(["t1", "completed"])]);
        assert!(bed.queue.retry_interrupted("t1").await.is_err(), "ya no está interrumpida");
    }

    #[tokio::test]
    async fn discarding_tells_the_coordinator() {
        let bed = bed().await;
        bed.crash().await;
        let (pool, runs) = bed.pool(completed);
        for _ in 0..3 {
            bed.queue.work(&pool).await.unwrap();
        }
        bed.queue.discard_interrupted("t1").await.unwrap();
        assert_eq!(bed.task().await["status"], "failed");
        assert_eq!(bed.heard(), [json!(["t1", "failed"])]);
        assert_eq!(runs.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn a_delivery_already_written_is_not_held() {
        let bed = bed().await;
        bed.crash().await;
        bed.db.insert(COL_TASKS, "t1", json!({"id": "t1", "status": "completed"})).await.unwrap();
        let (pool, _) = bed.pool(completed);
        for _ in 0..3 {
            bed.queue.work(&pool).await.unwrap();
        }
        assert_eq!(bed.task().await["status"], "completed");
        assert_eq!(bed.heard(), [json!(["t1", "completed"])]);
    }

    #[tokio::test]
    async fn imports_the_previous_queue_once() {
        let bed = bed().await;
        for id in ["t2", "t3"] {
            bed.db.insert(COL_TASKS, id, json!({"id": id, "status": "pending"})).await.unwrap();
        }
        let job = |task: &str, status: &str, attempts: u32| json!({"lane": format!("task:{task}"), "type": "worker_task",
            "status": status, "attempts": attempts, "payload_json": {"taskId": task}});
        for (id, doc) in [
            ("a", job("t1", "pending", 0)),
            ("b", job("t2", "running", 1)),
            ("c", job("t3", "pending", 2)),
            ("d", job("t4", "completed", 1)),
        ] {
            bed.db.insert(COL_JOBS, id, doc).await.unwrap();
        }
        assert_eq!(bed.queue.in_flight().await.unwrap(), 1);
        let again = DurableQueue::new(bed.db.clone());
        assert_eq!(again.in_flight().await.unwrap(), 1, "importado dos veces");

        let mut statuses = Vec::new();
        for id in ["a", "b", "c", "d"] {
            statuses.push(bed.db.get(COL_JOBS, id).await.unwrap()["status"].clone());
        }
        assert_eq!(statuses, ["migrated", "interrupted", "interrupted", "completed"]);
        for id in ["t2", "t3"] {
            assert_eq!(bed.db.get(COL_TASKS, id).await.unwrap()["status"], TASK_INTERRUPTED);
        }
        let (pool, runs) = bed.pool(completed);
        while bed.queue.work(&pool).await.unwrap() {}
        assert_eq!(runs.load(Ordering::SeqCst), 1);
        assert_eq!(bed.heard(), [json!(["t1", "completed"])]);
    }
}
