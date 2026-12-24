use anyhow::Result;
use chrono::Utc;

use crate::store::HiveDb;
use crate::store::collections::{COL_RUNS, RunDoc};

pub const RUN_STATUS_PENDING: &str = "pending";
pub const RUN_STATUS_RUNNING: &str = "running";
pub const RUN_STATUS_COMPLETED: &str = "completed";
pub const RUN_STATUS_FAILED: &str = "failed";
pub const RUN_STATUS_INTERRUPTED: &str = "interrupted";


pub async fn create_run(
    db: &HiveDb,
    kind: &str,
    agent_id: &str,
    thread_id: &str,
    goal: serde_json::Value,
) -> Result<String> {
    let id = uuid::Uuid::new_v4().to_string();
    let now = Utc::now().to_rfc3339();

    let run = RunDoc {
        id: id.clone(),
        kind: kind.into(),
        agent_id: agent_id.into(),
        thread_id: thread_id.into(),
        status: RUN_STATUS_PENDING.into(),
        goal,
        acceptance_json: None,
        epoch_json: None,
        state_json: None,
        lease_expires_at: None,
        parent_run_id: None,
        iterations_used: 0,
        turns_used: 0,
        tokens_used: 0,
        created_at: now,
    };

    db.insert(COL_RUNS, &id, serde_json::to_value(&run)?).await?;
    Ok(id)
}

/// Get the active run for a thread (running/interrupted/pending) or create one,
/// marking it running. One durable run per conversation thread — the interactive
/// coordinator loop checkpoints into it so `resume` has something to find.
pub async fn ensure_run(
    db: &HiveDb,
    kind: &str,
    agent_id: &str,
    thread_id: &str,
    goal: serde_json::Value,
) -> Result<String> {
    for (id, doc) in db.list(COL_RUNS).await {
        let same_thread = doc.get("thread_id").and_then(|v| v.as_str()) == Some(thread_id);
        let status = doc.get("status").and_then(|v| v.as_str()).unwrap_or("");
        if same_thread
            && matches!(
                status,
                RUN_STATUS_RUNNING | RUN_STATUS_INTERRUPTED | RUN_STATUS_PENDING
            )
        {
            // Reactivate the existing run.
            if let Some(mut run) = db.get(COL_RUNS, &id).await {
                if let Some(obj) = run.as_object_mut() {
                    obj.insert("status".into(), RUN_STATUS_RUNNING.into());
                }
                db.insert(COL_RUNS, &id, run).await?;
            }
            crate::events::publish(serde_json::json!({"type":"run","run_id":id,"status":RUN_STATUS_RUNNING,"thread_id":thread_id}));
            return Ok(id);
        }
    }

    let id = create_run(db, kind, agent_id, thread_id, goal).await?;
    if let Some(mut run) = db.get(COL_RUNS, &id).await {
        if let Some(obj) = run.as_object_mut() {
            obj.insert("status".into(), RUN_STATUS_RUNNING.into());
        }
        db.insert(COL_RUNS, &id, run).await?;
    }
    crate::events::publish(serde_json::json!({"type":"run","run_id":id,"status":RUN_STATUS_RUNNING,"thread_id":thread_id,"agent_id":agent_id}));
    Ok(id)
}

/// Update a run's progress counters + a small checkpoint snapshot, and renew its
/// lease (30 min). The full conversation lives in `COL_MESSAGES`; this is
/// metrics + status for discovery and `resume`.
pub async fn checkpoint_run(
    db: &HiveDb,
    run_id: &str,
    iterations: u32,
    tokens: u64,
    state: serde_json::Value,
) -> Result<()> {
    if let Some(mut run) = db.get(COL_RUNS, run_id).await {
        if let Some(obj) = run.as_object_mut() {
            obj.insert("iterations_used".into(), serde_json::json!(iterations));
            obj.insert("tokens_used".into(), serde_json::json!(tokens));
            if !state.is_null() {
                obj.insert("state_json".into(), state);
            }
            let lease = Utc::now()
                .checked_add_signed(chrono::Duration::minutes(30))
                .unwrap_or_else(Utc::now);
            obj.insert("lease_expires_at".into(), lease.to_rfc3339().into());
        }
        db.insert(COL_RUNS, run_id, run).await?;
    }
    Ok(())
}

/// Mark a still-running run as interrupted (e.g. the process exited or the loop
/// errored) so `resume` can pick it up.
pub async fn interrupt_run(db: &HiveDb, run_id: &str) -> Result<()> {
    if let Some(mut run) = db.get(COL_RUNS, run_id).await {
        let status = run.get("status").and_then(|v| v.as_str()).unwrap_or("");
        if status == RUN_STATUS_RUNNING {
            if let Some(obj) = run.as_object_mut() {
                obj.insert("status".into(), RUN_STATUS_INTERRUPTED.into());
            }
            db.insert(COL_RUNS, run_id, run).await?;
            crate::events::publish(serde_json::json!({"type":"run","run_id":run_id,"status":RUN_STATUS_INTERRUPTED}));
        }
    }
    Ok(())
}

pub async fn complete_run(db: &HiveDb, run_id: &str) -> Result<()> {
    let mut run = db
        .get(COL_RUNS, run_id)
        .await
        .ok_or_else(|| anyhow::anyhow!("run not found"))?;
    if run.get("status").and_then(|v| v.as_str()) == Some("cancelled") {
        return Ok(()); // una cancelación del operador no se pisa
    }
    if let Some(obj) = run.as_object_mut() {
        obj.insert("status".into(), RUN_STATUS_COMPLETED.into());
    }
    db.insert(COL_RUNS, run_id, run).await?;
    crate::events::publish(serde_json::json!({"type":"run","run_id":run_id,"status":RUN_STATUS_COMPLETED}));
    Ok(())
}

/// Bucles de agente en marcha, por run. Un run puede tener más de uno (p. ej. la reinyección de
/// entregas mientras el operador conversa).
static LOOPS: std::sync::Mutex<Vec<(String, tokio::task::AbortHandle)>> = std::sync::Mutex::new(Vec::new());

pub(crate) fn track_loop(run_id: &str, handle: tokio::task::AbortHandle) {
    let mut loops = LOOPS.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    loops.retain(|(_, h)| !h.is_finished());
    loops.push((run_id.to_string(), handle));
}

/// Cancelación pedida por el operador: detiene sus bucles, con la tool que tuvieran en curso, y el
/// run no se puede reanudar solo.
pub async fn cancel_run(db: &HiveDb, run_id: &str) -> Result<()> {
    LOOPS.lock().unwrap_or_else(std::sync::PoisonError::into_inner).retain(|(id, h)| {
        if id == run_id {
            h.abort();
        }
        id != run_id
    });
    let mut run = db
        .get(COL_RUNS, run_id)
        .await
        .ok_or_else(|| anyhow::anyhow!("run not found"))?;
    if let Some(obj) = run.as_object_mut() {
        obj.insert("status".into(), "cancelled".into());
    }
    db.insert(COL_RUNS, run_id, run).await?;
    crate::events::publish(serde_json::json!({"type":"run","run_id":run_id,"status":"cancelled"}));
    Ok(())
}

pub async fn fail_run(db: &HiveDb, run_id: &str, error: &str) -> Result<()> {
    let mut run = db
        .get(COL_RUNS, run_id)
        .await
        .ok_or_else(|| anyhow::anyhow!("run not found"))?;
    if let Some(obj) = run.as_object_mut() {
        obj.insert("status".into(), RUN_STATUS_FAILED.into());
        if let Some(state) = obj.get_mut("state_json") {
            if state.is_null() {
                *state = serde_json::json!({"error": error});
            }
        }
    }
    db.insert(COL_RUNS, run_id, run).await?;
    crate::events::publish(serde_json::json!({"type":"run","run_id":run_id,"status":RUN_STATUS_FAILED}));
    Ok(())
}
