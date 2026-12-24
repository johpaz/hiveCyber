//! REST routes (MVP: security status, dashboard, agents, runs, audit,
//! EngagementPolicy). Read-only wherever the CLI is read-only; scope changes
//! go exclusively through the versioned policy store.

use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::Json;
use hivecyber_core::security::audit;
use hivecyber_core::store::collections::{COL_AGENTS, COL_AUDIT_LOG, COL_RUNS};
use serde::Deserialize;
use serde_json::{json, Value};

use crate::policy_store;
use crate::state::{build_runtime, Shared};

pub type ApiResult = Result<Json<Value>, (StatusCode, Json<Value>)>;

fn err(code: StatusCode, msg: impl ToString) -> (StatusCode, Json<Value>) {
    (code, Json(json!({ "error": msg.to_string() })))
}

/// Read-only. `unsafe_mode` / `allow_cli_exec` can only be set by startup flags.
pub async fn security_status(State(s): State<Shared>) -> ApiResult {
    let rt = s.runtime().await;
    let active = policy_store::active(&s.db).await;
    Ok(Json(json!({
        "unsafe_mode": s.flags.unsafe_mode,
        "allow_cli_exec": s.flags.allow_cli_exec,
        "require_policy": s.flags.require_policy,
        "operator_id": s.flags.operator_id,
        "has_policy": rt.security.engagement_policy.is_some(),
        "active_policy_version": active.as_ref().and_then(|d| d.get("version")).cloned(),
        "program": rt.security.engagement_policy.as_ref().map(|p| p.program.clone()),
        "window": rt.security.engagement_policy.as_ref().and_then(|p| p.time_windows.as_ref().map(|w| json!({
            "allowed_hours_utc": w.allowed_hours_utc,
            "allowed_days": w.allowed_days,
            "open_now": p.is_within_window(chrono::Utc::now()),
        }))),
        "required_headers": rt.security.engagement_policy.as_ref()
            .map(|p| p.required_headers.keys().cloned().collect::<Vec<_>>()),
        "require_human_approval": rt.security.engagement_policy.as_ref()
            .map(|p| serde_json::to_value(&p.require_human_approval).unwrap_or(Value::Null)),
    })))
}

pub async fn ws_ticket(State(s): State<Shared>) -> ApiResult {
    Ok(Json(json!({ "ticket": s.issue_ticket(), "ttl_seconds": 30 })))
}

pub async fn list_agents(State(s): State<Shared>) -> ApiResult {
    let mut agents: Vec<Value> = s.db.list(COL_AGENTS).await.into_iter().map(|(_, v)| v).collect();
    agents.sort_by_key(|a| (a["role"] != "coordinator", a["id"].as_str().unwrap_or("").to_string()));
    Ok(Json(json!(agents)))
}

pub async fn get_agent(State(s): State<Shared>, Path(id): Path<String>) -> ApiResult {
    match s.db.get(COL_AGENTS, &id).await {
        Some(a) => Ok(Json(a)),
        None => Err(err(StatusCode::NOT_FOUND, format!("agent '{id}' not found"))),
    }
}

pub async fn list_runs(State(s): State<Shared>) -> ApiResult {
    let mut runs: Vec<Value> = s.db.list(COL_RUNS).await.into_iter().map(|(_, v)| v).collect();
    runs.sort_by(|a, b| {
        b["created_at"].as_str().unwrap_or("").cmp(a["created_at"].as_str().unwrap_or(""))
    });
    Ok(Json(json!(runs)))
}

#[derive(Deserialize)]
pub struct LimitQ {
    pub limit: Option<usize>,
}

pub async fn list_audit(State(s): State<Shared>, Query(q): Query<LimitQ>) -> ApiResult {
    let mut entries: Vec<Value> = s.db.list(COL_AUDIT_LOG).await.into_iter().map(|(_, v)| v).collect();
    entries.sort_by(|a, b| {
        b["timestamp"].as_str().unwrap_or("").cmp(a["timestamp"].as_str().unwrap_or(""))
    });
    entries.truncate(q.limit.unwrap_or(100).min(1000));
    Ok(Json(json!(entries)))
}

pub async fn verify_audit(State(s): State<Shared>) -> ApiResult {
    match audit::verify_chain(&s.db).await {
        Ok((ok, errors)) => Ok(Json(json!({ "verified": ok, "errors": errors }))),
        Err(e) => Err(err(StatusCode::INTERNAL_SERVER_ERROR, e)),
    }
}

pub async fn dashboard(State(s): State<Shared>) -> ApiResult {
    let agents = s.db.list(COL_AGENTS).await;
    let enabled = agents.iter().filter(|(_, a)| a["enabled"].as_bool().unwrap_or(false)).count();
    let runs = s.db.list(COL_RUNS).await;
    let count_status = |st: &str| runs.iter().filter(|(_, r)| r["status"] == st).count();
    let (verified, errors) = audit::verify_chain(&s.db).await.unwrap_or((false, vec!["verify failed".into()]));
    let audit_total = s.db.count(COL_AUDIT_LOG).await;
    let rt = s.runtime().await;
    Ok(Json(json!({
        "agents": { "total": agents.len(), "enabled": enabled },
        "runs": {
            "total": runs.len(),
            "running": count_status("running"),
            "interrupted": count_status("interrupted"),
            "completed": count_status("completed"),
            "failed": count_status("failed"),
        },
        "audit": { "entries": audit_total, "verified": verified, "errors": errors.len() },
        "scope": {
            "has_policy": rt.security.engagement_policy.is_some(),
            "program": rt.security.engagement_policy.as_ref().map(|p| p.program.clone()),
            "targets": rt.security.engagement_policy.as_ref().map(|p| p.targets.len()),
        },
        "unsafe_mode": s.flags.unsafe_mode,
    })))
}

// ---- EngagementPolicy ------------------------------------------------------

pub async fn get_policy(State(s): State<Shared>) -> ApiResult {
    let versions = policy_store::list_versions(&s.db).await;
    let active = versions.iter().find(|d| d["status"] == "active").cloned();
    let draft = versions.iter().rev().find(|d| d["status"] == "draft").cloned();
    Ok(Json(json!({ "active": active, "latest_draft": draft })))
}

pub async fn policy_versions(State(s): State<Shared>) -> ApiResult {
    Ok(Json(json!(policy_store::list_versions(&s.db).await)))
}

#[derive(Deserialize)]
pub struct PutPolicy {
    pub policy: Value,
    pub justification: Option<String>,
}

/// Saves a DRAFT only. Never changes the scope the agents run under.
pub async fn put_policy(State(s): State<Shared>, Json(body): Json<PutPolicy>) -> ApiResult {
    policy_store::save_draft(&s.db, body.policy, body.justification, &s.flags.operator_id)
        .await
        .map(Json)
        .map_err(|e| err(StatusCode::UNPROCESSABLE_ENTITY, e))
}

/// Activates a saved version: audited, then the runtime (SecurityContext +
/// worker dispatch loop) is rebuilt so narrowing AND widening apply everywhere.
pub async fn activate_policy(State(s): State<Shared>, Path(version): Path<u64>) -> ApiResult {
    let _g = s.activation_lock.lock().await;
    let policy = policy_store::activate(&s.db, version, &s.flags.operator_id)
        .await
        .map_err(|e| err(StatusCode::UNPROCESSABLE_ENTITY, e))?;

    let old = s.runtime().await;
    old.dispatch.stop().await;
    let new_rt = build_runtime(&s.db, &s.config, &s.flags, Some(policy), old.mcp.clone()).await;
    *s.runtime.write().await = new_rt;
    Ok(Json(json!({ "activated": version })))
}

// ---- runs: lanzar / cancelar ------------------------------------------------------

#[derive(Deserialize)]
pub struct StartRunBody {
    pub prompt: String,
    pub agent_id: Option<String>,
}

/// Lanza un run en segundo plano sobre un thread nuevo. Misma política y mismas
/// compuertas que el chat: sin EngagementPolicy activa no arranca.
pub async fn start_run(State(s): State<Shared>, Json(b): Json<StartRunBody>) -> ApiResult {
    let prompt = b.prompt.trim().to_string();
    if prompt.is_empty() || prompt.len() > 32 * 1024 {
        return Err(err(StatusCode::UNPROCESSABLE_ENTITY, "prompt vacío o mayor de 32 KiB"));
    }
    let rt = s.runtime().await;
    if rt.security.engagement_policy.is_none() {
        return Err(err(StatusCode::CONFLICT, "no hay EngagementPolicy activa"));
    }
    let agent_id = b.agent_id.unwrap_or_else(|| "caelum".into());
    let Some(agent) = s.db.get(COL_AGENTS, &agent_id).await else {
        return Err(err(StatusCode::NOT_FOUND, format!("agent '{agent_id}' not found")));
    };
    if agent["enabled"] == false {
        return Err(err(StatusCode::CONFLICT, format!("agent '{agent_id}' está deshabilitado")));
    }
    let thread = uuid::Uuid::new_v4().to_string();
    let max_iter = agent["max_iterations"].as_u64().unwrap_or(20) as u32;
    let opts = hivecyber_core::agent::loop_runner::AgentLoopOptions {
        agent_id: agent_id.clone(),
        user_message: prompt,
        thread_id: thread.clone(),
        max_iterations: max_iter.min(40),
        security: rt.security.clone(),
        queue: Some(rt.dispatch.queue()),
        mcp_manager: rt.mcp.clone(),
        rehydrate: false,
    };
    let _ = audit::append_audit(&s.db, "run_start", &agent_id, "gateway", &thread, &s.flags.operator_id).await;
    let (db, config) = ((*s.db).clone(), s.config.clone());
    tokio::spawn(async move {
        let runner = hivecyber_core::agent::AgentLoop::new(db, config);
        if let Ok(mut rx) = runner.run(opts).await {
            // Los bloqueos por aprobación se ven en el chat de este thread (Reanudar) o en eventos.
            while rx.recv().await.is_some() {}
        }
    });
    Ok(Json(json!({ "thread_id": thread, "agent_id": agent_id })))
}

pub async fn cancel_run(State(s): State<Shared>, Path(id): Path<String>) -> ApiResult {
    let Some(run) = s.db.get(COL_RUNS, &id).await else {
        return Err(err(StatusCode::NOT_FOUND, format!("run '{id}' not found")));
    };
    let thread = run["thread_id"].as_str().unwrap_or("").to_string();
    hivecyber_core::agent::run_store::cancel_run(&s.db, &id)
        .await
        .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, e))?;
    let _ = audit::append_audit(&s.db, "run_cancel", &id, "gateway", &thread, &s.flags.operator_id).await;
    Ok(Json(json!({ "ok": true, "note": "los jobs de workers ya despachados pueden terminar su tarea actual" })))
}

// ---- eventos en vivo (SSE) ---------------------------------------------------------

/// Flujo SSE del bus de eventos (runs, tools, aprobaciones). Solo metadatos.
pub async fn events(
    State(_s): State<Shared>,
) -> axum::response::sse::Sse<impl futures::Stream<Item = Result<axum::response::sse::Event, std::convert::Infallible>>> {
    use axum::response::sse::{Event, KeepAlive, Sse};
    let rx = hivecyber_core::events::subscribe();
    let stream = futures::stream::unfold(rx, |mut rx| async move {
        loop {
            match rx.recv().await {
                Ok(v) => {
                    // Los argumentos de aprobación van solo por el chat autenticado con ticket.
                    let mut v = v;
                    if v["type"] == "ApprovalRequired" {
                        v["args"] = Value::Null;
                    }
                    let ev = Event::default().event(v["type"].as_str().unwrap_or("event").to_string()).data(v.to_string());
                    return Some((Ok(ev), rx));
                }
                Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                Err(_) => return None,
            }
        }
    });
    Sse::new(stream).keep_alive(KeepAlive::default())
}

// ---- tareas delegadas y sus entregas ------------------------------------------------

pub async fn list_tasks(State(s): State<Shared>) -> ApiResult {
    use hivecyber_core::store::collections::COL_TASKS;
    let mut v: Vec<Value> = s.db.list(COL_TASKS).await.into_iter().map(|(_, d)| d).collect();
    v.sort_by(|a, b| b["updated_at"].as_str().unwrap_or("").cmp(a["updated_at"].as_str().unwrap_or("")));
    v.truncate(100);
    let v: Vec<Value> = v.into_iter().map(|t| json!({
        "id": t["id"], "worker_id": t["worker_id"], "status": t["status"],
        "description": t["task_description"].as_str().map(|d| d.chars().take(200).collect::<String>()),
        "progress": t["progress"], "updated_at": t["updated_at"],
    })).collect();
    Ok(Json(json!(v)))
}

/// Tarea interrumpida: el operador la repite. Exige política activa, como lanzar un run.
pub async fn retry_task(State(s): State<Shared>, Path(id): Path<String>) -> ApiResult {
    let rt = s.runtime().await;
    if rt.security.engagement_policy.is_none() {
        return Err(err(StatusCode::CONFLICT, "no hay EngagementPolicy activa"));
    }
    let job = rt.dispatch.queue().retry_interrupted(&id).await.map_err(|e| err(StatusCode::CONFLICT, e))?;
    let _ = audit::append_audit(&s.db, "task_retry", &id, "gateway", &job, &s.flags.operator_id).await;
    Ok(Json(json!({ "ok": true, "job_id": job })))
}

/// Tarea interrumpida: el operador la da por fallida y se avisa al coordinador.
pub async fn discard_task(State(s): State<Shared>, Path(id): Path<String>) -> ApiResult {
    s.runtime().await.dispatch.queue().discard_interrupted(&id).await.map_err(|e| err(StatusCode::CONFLICT, e))?;
    let _ = audit::append_audit(&s.db, "task_discard", &id, "gateway", &id, &s.flags.operator_id).await;
    Ok(Json(json!({ "ok": true })))
}

/// Detalle con la entrega (evidencia + checks de aceptación) del worker.
pub async fn get_task(State(s): State<Shared>, Path(id): Path<String>) -> ApiResult {
    use hivecyber_core::store::collections::COL_TASKS;
    match s.db.get(COL_TASKS, &id).await {
        Some(t) => Ok(Json(t)),
        None => Err(err(StatusCode::NOT_FOUND, format!("task '{id}' not found"))),
    }
}
