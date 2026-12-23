//! E2E del flujo de aprobación humana contra el binario real del gateway, con un LLM falso
//! (servidor compatible con OpenAI en loopback). Comprueba que:
//!   1. una herramienta que exige aprobación NO se ejecuta y llega `ApprovalRequired`;
//!   2. tras `approve` (por id) la llamada exacta pasa a ejecutarse;
//!   3. la aprobación es de un solo uso: la siguiente llamada vuelve a bloquearse.
//! No toca ningún objetivo real: el único "target" es una ruta inexistente en un temporal.

mod common;
use common::{start_gateway, Gateway};
use axum::{routing::post, Json, Router};
use futures::{SinkExt, StreamExt};
use serde_json::{json, Value};
use std::time::Duration;
use tokio_tungstenite::tungstenite::Message;

async fn fake_llm(victim: String) -> u16 {
    let app = Router::new().route(
        "/v1/chat/completions",
        post(move |Json(body): Json<Value>| {
            let victim = victim.clone();
            async move {
                let last_role = body["messages"].as_array().and_then(|m| m.last()).map(|m| m["role"].as_str().unwrap_or("").to_string()).unwrap_or_default();
                let message = if last_role == "tool" {
                    json!({"role":"assistant","content":"listo"})
                } else {
                    json!({"role":"assistant","content":null,"tool_calls":[{
                        "id":"call_1","type":"function",
                        "function":{"name":"fs_delete","arguments": json!({"path": victim}).to_string()}
                    }]})
                };
                let finish = if last_role == "tool" { "stop" } else { "tool_calls" };
                Json(json!({"choices":[{"message":message,"finish_reason":finish}],
                            "usage":{"prompt_tokens":1,"completion_tokens":1}}))
            }
        }),
    );
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
    port
}

type Ws = tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>;

async fn next_json(ws: &mut Ws) -> Value {
    loop {
        let m = tokio::time::timeout(Duration::from_secs(30), ws.next()).await.expect("timeout esperando al gateway").expect("ws cerrado").expect("ws error");
        if let Message::Text(t) = m {
            return serde_json::from_str(&t).unwrap();
        }
    }
}

/// Lee hasta ver un mensaje que cumpla `pred`; devuelve ese mensaje.
async fn until(ws: &mut Ws, what: &str, pred: impl Fn(&Value) -> bool) -> Value {
    for _ in 0..200 {
        let v = next_json(ws).await;
        if v["type"] == "Error" {
            panic!("error del gateway mientras se esperaba {what}: {v}");
        }
        if pred(&v) {
            return v;
        }
    }
    panic!("no llegó {what}");
}

#[tokio::test]
async fn approval_is_enforced_single_use_and_by_id() {
    let tmp = tempfile::tempdir().unwrap();
    let victim = tmp.path().join("no-existe.txt").display().to_string();
    let policy = tmp.path().join("policy.yaml");
    std::fs::write(&policy, "program: e2e\ntargets:\n  - host: e2e.test\nrequire_human_approval: [destructive_test]\n").unwrap();

    let llm = fake_llm(victim).await;
    let gw = start_gateway(&policy).await;
    let base = format!("http://127.0.0.1:{}", gw.port);
    let http = reqwest::Client::new();
    let put = |path: &str, body: Value| {
        let (http, url, tok) = (http.clone(), format!("{base}{path}"), gw.token.clone());
        async move { http.put(url).bearer_auth(tok).json(&body).send().await.unwrap().status() }
    };
    assert!(put("/api/providers/openai", json!({"base_url": format!("http://127.0.0.1:{llm}"), "model":"fake"})).await.is_success());
    assert!(put("/api/agents/workspace_file_operator/provider", json!({"provider":"openai"})).await.is_success());

    let ticket = http.post(format!("{base}/api/ws-ticket")).bearer_auth(&gw.token).send().await.unwrap().json::<Value>().await.unwrap()["ticket"].as_str().unwrap().to_string();
    let (mut ws, _) = tokio_tungstenite::connect_async(format!("ws://127.0.0.1:{}/api/chat/workspace_file_operator?ticket={ticket}", gw.port)).await.unwrap();
    until(&mut ws, "Ready", |v| v["type"] == "Ready").await;

    let say = |text: &str| Message::Text(json!({"type":"user_message","text":text}).to_string());

    // 1) bloqueada: no se ejecuta y se pide aprobación
    ws.send(say("borra el archivo")).await.unwrap();
    let req = until(&mut ws, "ApprovalRequired", |v| v["type"] == "ApprovalRequired").await;
    assert_eq!(req["category"], "destructive_test");
    assert_eq!(req["tool"], "fs_delete");
    let id = req["id"].as_str().expect("la solicitud lleva id").to_string();
    until(&mut ws, "fin del turno", |v| v["type"] == "Done").await;

    // 2) aprobada por id: la llamada exacta ya no se bloquea
    ws.send(Message::Text(json!({"type":"approve","id":id}).to_string())).await.unwrap();
    let res = until(&mut ws, "ToolResult tras aprobar", |v| v["type"] == "ToolResult" && v["name"] == "fs_delete").await;
    assert_ne!(res["result"]["status"], "blocked_pending_approval", "tras aprobar no debe seguir bloqueada: {res}");
    until(&mut ws, "fin del turno", |v| v["type"] == "Done").await;

    // 3) un solo uso: la siguiente llamada vuelve a pedir aprobación
    ws.send(say("hazlo otra vez")).await.unwrap();
    let again = until(&mut ws, "ApprovalRequired (2ª)", |v| v["type"] == "ApprovalRequired").await;
    assert_ne!(again["id"], req["id"], "cada solicitud tiene su propio id");

    // 4) un id inventado no aprueba nada
    ws.send(Message::Text(json!({"type":"approve","id":"inventado"}).to_string())).await.unwrap();
    // (aún pueden llegar restos del turno anterior antes del Error)
    let mut got_error = false;
    for _ in 0..50 {
        if next_json(&mut ws).await["type"] == "Error" {
            got_error = true;
            break;
        }
    }
    assert!(got_error, "un id inventado debe rechazarse con Error");
}
