//! Cancelar un run desde el gateway detiene de verdad la tool en curso, y el intento se audita.
#![cfg(target_os = "linux")]

mod common;
use axum::{routing::post, Json, Router};
use common::start_gateway_with;
use serde_json::{json, Value};
use std::time::Duration;

fn alive(marker: &str) -> bool {
    std::fs::read_dir("/proc").unwrap().flatten().any(|e| {
        std::fs::read(e.path().join("cmdline"))
            .is_ok_and(|c| c.split(|b| *b == 0).any(|a| a == marker.as_bytes()))
    })
}

async fn until(marker: &str, wanted: bool) -> bool {
    for _ in 0..100 {
        if alive(marker) == wanted {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    false
}

#[tokio::test]
async fn cancelling_a_run_stops_the_running_tool() {
    let marker = format!("48{}s", std::process::id());
    // LLM falso: siempre pide el mismo comando largo.
    let call = json!({"choices":[{"finish_reason":"tool_calls","message":{"role":"assistant","content":null,"tool_calls":[{
        "id":"c1","type":"function","function":{"name":"cli_exec",
        "arguments": json!({"command": format!("sleep {marker} & sleep {marker}"), "timeout_seconds": 50}).to_string()}}]}}],
        "usage":{"prompt_tokens":1,"completion_tokens":1}});
    let app = Router::new().route("/v1/chat/completions", post(move || async move { Json(call) }));
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let llm = l.local_addr().unwrap().port();
    tokio::spawn(async move { axum::serve(l, app).await.unwrap() });

    let tmp = tempfile::tempdir().unwrap();
    let policy = tmp.path().join("policy.yaml");
    std::fs::write(&policy, "program: e2e\ntargets:\n  - host: e2e.test\n").unwrap();
    let gw = start_gateway_with(&policy, &["--unsafe-mode", "--allow-cli-exec"]).await;
    let http = reqwest::Client::new();
    let send = |method: reqwest::Method, path: &str, body: Value| {
        let req = http.request(method, format!("http://127.0.0.1:{}/api{path}", gw.port)).bearer_auth(&gw.token).json(&body);
        async move {
            let r = req.send().await.unwrap();
            assert!(r.status().is_success(), "{}", r.status());
            r.json::<Value>().await.unwrap()
        }
    };
    use reqwest::Method;
    send(Method::PUT, "/providers/openai", json!({"base_url": format!("http://127.0.0.1:{llm}"), "model": "fake"})).await;
    send(Method::PUT, "/agents/workspace_file_operator/provider", json!({"provider": "openai"})).await;
    send(Method::POST, "/runs", json!({"prompt": "ejecuta el comando", "agent_id": "workspace_file_operator"})).await;
    assert!(until(&marker, true).await, "el comando no llegó a arrancar");

    let runs = send(Method::GET, "/runs", Value::Null).await;
    let id = runs[0]["id"].as_str().unwrap().to_string();
    send(Method::POST, &format!("/runs/{id}/cancel"), Value::Null).await;
    assert!(until(&marker, false).await, "el comando sigue vivo tras cancelar el run");

    // No vuelve a empezar, el run queda cancelado y el intento consta en la auditoría.
    tokio::time::sleep(Duration::from_millis(1500)).await;
    assert!(!alive(&marker), "el agente siguió trabajando");
    assert_eq!(send(Method::GET, "/runs", Value::Null).await[0]["status"], "cancelled");
    let audit = send(Method::GET, "/audit", Value::Null).await.to_string();
    assert!(audit.contains("cli_exec"), "{audit}");
}
