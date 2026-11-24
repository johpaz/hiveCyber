//! WebSocket chat: `/api/chat/:agent_id?ticket=…&thread=…`
//!
//! Client → server: `{"type":"user_message","text"}`,
//!                  `{"type":"approve","category"}`, `{"type":"deny","category"}`
//! Server → client: every `StreamChunk` (tagged by `type`) plus
//!                  `{"type":"ApprovalRequired","category","tool","args"}`
//!                  when the middleware blocked a tool pending human approval.

use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use futures::{SinkExt, StreamExt};
use hivecyber_core::agent::loop_runner::{AgentLoopOptions, StreamChunk};
use hivecyber_core::agent::AgentLoop;
use hivecyber_core::store::collections::COL_AGENTS;
use serde::Deserialize;
use serde_json::{json, Value};
use tokio::sync::mpsc;

use crate::state::Shared;

#[derive(Deserialize)]
pub struct ChatQ {
    pub ticket: String,
    pub thread: Option<String>,
    /// Resume: rebuild prior history from COL_MESSAGES for the first turn.
    /// `true`/`1` (el panel envía cualquiera de los dos).
    pub rehydrate: Option<String>,
}

pub async fn chat_ws(
    ws: WebSocketUpgrade,
    State(s): State<Shared>,
    Path(agent_id): Path<String>,
    Query(q): Query<ChatQ>,
) -> Response {
    if !s.redeem_ticket(&q.ticket) {
        return (StatusCode::UNAUTHORIZED, "invalid or expired ticket").into_response();
    }
    let thread = q.thread.unwrap_or_else(|| uuid::Uuid::new_v4().to_string());
    let rehydrate = parse_flag(q.rehydrate.as_deref());
    ws.on_upgrade(move |sock| handle(sock, s, agent_id, thread, rehydrate))
}

/// Vigencia de una aprobación del operador (un solo uso dentro de este plazo).
const APPROVAL_TTL: std::time::Duration = std::time::Duration::from_secs(300);
/// Tamaño máximo de un mensaje de usuario.
const MAX_MESSAGE_BYTES: usize = 32 * 1024;

fn parse_flag(v: Option<&str>) -> bool {
    matches!(v.map(|x| x.trim().to_ascii_lowercase()).as_deref(), Some("1" | "true" | "yes"))
}

async fn handle(sock: WebSocket, s: Shared, agent_id: String, thread: String, rehydrate: bool) {
    let rehydrate = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(rehydrate));
    // category → exact blocked call (tool, args). Approvals are only honoured for a call
    // the middleware actually blocked, and the retry names that exact call.
    let pending: Pending = std::sync::Arc::new(std::sync::Mutex::new(std::collections::HashMap::new()));
    // Un turno a la vez por conexión: evita que un cliente dispare turnos en paralelo.
    let turn_gate = std::sync::Arc::new(tokio::sync::Semaphore::new(1));
    let (mut sink, mut stream) = sock.split();
    let (out_tx, mut out_rx) = mpsc::channel::<Value>(256);

    let writer = tokio::spawn(async move {
        while let Some(v) = out_rx.recv().await {
            if sink.send(Message::Text(v.to_string())).await.is_err() {
                break;
            }
        }
    });

    // Fail closed: no active policy → no chat (the `--require-policy` gate).
    if s.runtime().await.security.engagement_policy.is_none() {
        let _ = out_tx
            .send(json!({"type":"Error","message":"no active EngagementPolicy — activate one before chatting"}))
            .await;
        drop(out_tx);
        let _ = writer.await;
        return;
    }
    let _ = out_tx.send(json!({"type":"Ready","agent":agent_id,"thread":thread})).await;

    // Bloqueos de workers (tareas delegadas): llegan por el bus de eventos, no por el stream del turno.
    let fwd = {
        let (pending, out) = (pending.clone(), out_tx.clone());
        let mut rx = hivecyber_core::events::subscribe();
        tokio::spawn(async move {
            while let Ok(ev) = rx.recv().await {
                if ev["type"] != "ApprovalRequired" || ev["origin"] != "worker" {
                    continue;
                }
                let id = uuid::Uuid::new_v4().simple().to_string();
                if let Some(cat) = ev["category"].as_str() {
                    pending.lock().unwrap().insert(
                        id.clone(),
                        (cat.to_string(), ev["tool"].as_str().unwrap_or("").to_string(), ev["args"].clone()),
                    );
                }
                let mut ev = ev;
                ev["id"] = json!(id);
                ev["ttl_secs"] = json!(APPROVAL_TTL.as_secs());
                if out.send(ev).await.is_err() {
                    break;
                }
            }
        })
    };

    while let Some(Ok(msg)) = stream.next().await {
        let Message::Text(text) = msg else { continue };
        let Ok(v) = serde_json::from_str::<Value>(&text) else { continue };
        match v["type"].as_str().unwrap_or("") {
            "user_message" => {
                let t = v["text"].as_str().unwrap_or("").trim().to_string();
                if t.len() > MAX_MESSAGE_BYTES {
                    let _ = out_tx.send(json!({"type":"Error","message":format!("mensaje demasiado largo (máx {MAX_MESSAGE_BYTES} bytes)")})).await;
                } else if !t.is_empty() {
                    let Ok(permit) = turn_gate.clone().try_acquire_owned() else {
                        let _ = out_tx.send(json!({"type":"Error","message":"hay un turno en curso; espera a que termine"})).await;
                        continue;
                    };
                    spawn_turn(s.clone(), agent_id.clone(), thread.clone(), t, out_tx.clone(), rehydrate.swap(false, std::sync::atomic::Ordering::SeqCst), pending.clone(), permit);
                }
            }
            "approve" => {
                let Some((cat, tool, args)) = take_pending(&pending, &v) else {
                    let _ = out_tx.send(json!({"type":"Error","message":"no hay aprobación pendiente (o ya caducó)"})).await;
                    continue;
                };
                let Ok(permit) = turn_gate.clone().try_acquire_owned() else {
                    let _ = out_tx.send(json!({"type":"Error","message":"hay un turno en curso; espera a que termine"})).await;
                    continue;
                };
                // Aprobación de UNA llamada (herramienta + argumentos), un solo uso, con caducidad.
                s.runtime().await.security.grant_scoped_approval(&cat, &tool, &args, APPROVAL_TTL);
                let _ = hivecyber_core::security::audit::append_audit(
                    &s.db, "human_approval", &format!("{cat}:{tool}"), "gateway", &thread, &s.flags.operator_id,
                ).await;
                let msg = format!(
                    "[Operador] APROBÓ la categoría '{cat}' para esta llamada exacta (vale 5 min y una sola ejecución). Ejecútala ahora, sin cambiar los argumentos (si la bloqueó un worker, vuelve a delegar la tarea con la misma llamada):\n{tool}({args})"
                );
                spawn_turn(s.clone(), agent_id.clone(), thread.clone(), msg, out_tx.clone(), false, pending.clone(), permit);
            }
            "deny" => {
                let cat = take_pending(&pending, &v).map(|(c, _, _)| c).unwrap_or_else(|| v["category"].as_str().unwrap_or("").to_string());
                let Ok(permit) = turn_gate.clone().try_acquire_owned() else {
                    let _ = out_tx.send(json!({"type":"Error","message":"hay un turno en curso; espera a que termine"})).await;
                    continue;
                };
                let _ = hivecyber_core::security::audit::append_audit(
                    &s.db, "human_denial", &cat, "gateway", &thread, &s.flags.operator_id,
                ).await;
                let msg = format!(
                    "[Operador] DENEGÓ la categoría '{cat}'. No reintentes esa acción en este turno; propón una alternativa dentro de lo permitido."
                );
                spawn_turn(s.clone(), agent_id.clone(), thread.clone(), msg, out_tx.clone(), false, pending.clone(), permit);
            }
            _ => {}
        }
    }
    fwd.abort();
    drop(out_tx);
    writer.abort();
}

/// id de la solicitud → (categoría, herramienta, argumentos exactos) bloqueados.
type Pending = std::sync::Arc<std::sync::Mutex<std::collections::HashMap<String, (String, String, Value)>>>;

/// Saca la aprobación pendiente nombrada por `id`; sin `id`, la primera de la `category`.
fn take_pending(pending: &Pending, v: &Value) -> Option<(String, String, Value)> {
    let mut m = pending.lock().unwrap();
    if let Some(id) = v["id"].as_str() {
        return m.remove(id);
    }
    let cat = v["category"].as_str()?;
    let key = m.iter().find(|(_, (c, _, _))| c == cat).map(|(k, _)| k.clone())?;
    m.remove(&key)
}

fn spawn_turn(s: Shared, agent_id: String, thread: String, text: String, out: mpsc::Sender<Value>, rehydrate: bool, pending: Pending, permit: tokio::sync::OwnedSemaphorePermit) {
    tokio::spawn(async move {
        let _permit = permit; // se libera al terminar el turno
        let rt = s.runtime().await;
        let max_iter = s
            .db
            .get(COL_AGENTS, &agent_id)
            .await
            .and_then(|a| a["max_iterations"].as_u64())
            .unwrap_or(20) as u32;
        let opts = AgentLoopOptions {
            agent_id: agent_id.clone(),
            user_message: text,
            thread_id: thread,
            max_iterations: max_iter.min(40),
            security: rt.security.clone(),
            queue: Some(rt.dispatch.queue()),
            mcp_manager: rt.mcp.clone(),
            rehydrate,
        };
        let loop_runner = AgentLoop::new((*s.db).clone(), s.config.clone());
        let mut rx = match loop_runner.run(opts).await {
            Ok(rx) => rx,
            Err(e) => {
                let _ = out.send(json!({"type":"Error","message":e.to_string()})).await;
                return;
            }
        };
        while let Some(chunk) = rx.recv().await {
            if let StreamChunk::ToolResult { result, .. } = &chunk {
                if result["status"] == "blocked_pending_approval" {
                    let id = uuid::Uuid::new_v4().simple().to_string();
                    if let Some(cat) = result["category"].as_str() {
                        pending.lock().unwrap().insert(
                            id.clone(),
                            (cat.to_string(), result["tool"].as_str().unwrap_or("").to_string(), result["args"].clone()),
                        );
                    }
                    let _ = out
                        .send(json!({
                            "type": "ApprovalRequired",
                            "id": id,
                            "ttl_secs": APPROVAL_TTL.as_secs(),
                            "category": result["category"],
                            "tool": result["tool"],
                            "args": result["args"],
                        }))
                        .await;
                }
            }
            let v = serde_json::to_value(&chunk).unwrap_or(Value::Null);
            if out.send(v).await.is_err() {
                break;
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::parse_flag;

    #[test]
    fn rehydrate_flag_accepts_one_and_true() {
        assert!(parse_flag(Some("1")));
        assert!(parse_flag(Some("true")));
        assert!(parse_flag(Some("TRUE")));
        assert!(!parse_flag(Some("0")));
        assert!(!parse_flag(Some("")));
        assert!(!parse_flag(None));
    }
}
