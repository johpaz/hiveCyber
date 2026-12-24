//! El alcance por rutas vale también para las redirecciones y para rutas escritas con `%2f`.

use hivecyber_tools::{EngagementPolicy, SecurityContext, TargetRule, ToolRegistry};
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

fn security(paths: &[&str]) -> SecurityContext {
    SecurityContext {
        engagement_policy: Some(Arc::new(EngagementPolicy {
            program: "acme".into(),
            targets: vec![TargetRule {
                host: "127.0.0.1".into(),
                paths: paths.iter().map(|p| p.to_string()).collect(),
                methods: vec!["GET".into()],
                rate_limit_rps: None,
                only_own_accounts: false,
            }],
            ..Default::default()
        })),
        ..Default::default()
    }
}

/// Servidor local: `/app/salto` redirige a `/admin`, `/app/largo` da un texto largo con tildes.
/// Devuelve su URL y las rutas que le han pedido.
async fn server() -> (String, Arc<Mutex<Vec<String>>>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let seen = Arc::new(Mutex::new(Vec::new()));
    let log = seen.clone();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = listener.accept().await {
            let mut buf = vec![0u8; 8192];
            let n = s.read(&mut buf).await.unwrap_or(0);
            let head = String::from_utf8_lossy(&buf[..n]).to_string();
            let path = head.split_whitespace().nth(1).unwrap_or("").to_string();
            log.lock().unwrap().push(path.clone());
            let reply = match path.as_str() {
                "/app/salto" => "HTTP/1.1 302 Found\r\nlocation: /admin\r\ncontent-length: 0\r\nconnection: close\r\n\r\n".to_string(),
                "/app/largo" => {
                    let body = format!("a{}", "ñ".repeat(40_000));
                    format!("HTTP/1.1 200 OK\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}", body.len())
                }
                // Anuncia más bytes de los que envía, como el listado `/ftp/` de Juice Shop.
                "/app/corto" => "HTTP/1.1 200 OK\r\ncontent-length: 500\r\nconnection: close\r\n\r\nlisting directory /ftp/ legal.md".to_string(),
                "/app/nada" => "HTTP/1.1 200 OK\r\ncontent-length: 500\r\nconnection: close\r\n\r\n".to_string(),
                _ => "HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: close\r\n\r\nok".to_string(),
            };
            let _ = s.write_all(reply.as_bytes()).await;
        }
    });
    (base, seen)
}

#[tokio::test]
async fn redirect_to_a_path_out_of_scope_is_not_followed() {
    let (base, seen) = server().await;
    let reg = ToolRegistry::create_with_security(Arc::new(security(&["/app/**"])));
    let r = reg.get("web_fetch").unwrap()
        .execute(serde_json::json!({"url": format!("{base}/app/salto")})).await.unwrap();
    assert_eq!(*seen.lock().unwrap(), ["/app/salto"], "se siguió la redirección: {r}");
    assert_eq!(r["status"], 302);
}

#[test]
fn path_scope_holds_for_every_spelling_of_the_path() {
    let s = security(&["/app/**"]);
    let url = |p: &str| serde_json::json!({"url": format!("http://127.0.0.1{p}")});
    for ok in ["/app/x", "/app/a%20b", "/app/a/../b"] {
        assert!(s.gate_tool_call("web_fetch", &url(ok)).is_ok(), "{ok}");
    }
    for bad in ["/admin", "/app/../admin", "/app/%2e%2e/admin", "/app/..%2fadmin", "/app/..%2Fadmin", "/app/%2e%2e%2fadmin", "/app/..%5cadmin", "/app/..%252fadmin"] {
        assert!(s.gate_tool_call("web_fetch", &url(bad)).is_err(), "{bad}");
        assert!(s.check_web_scope(&format!("http://127.0.0.1{bad}"), "GET", false).is_err(), "{bad}");
    }
    // Con todo el host en alcance, probar esas rutas sigue siendo posible.
    let all = security(&["/**"]);
    assert!(all.gate_tool_call("web_fetch", &url("/app/..%2fadmin")).is_ok());
    assert!(all.check_web_scope("http://127.0.0.1/", "GET", false).is_ok());
}

#[tokio::test]
async fn long_page_with_accents_is_cut_without_panicking() {
    let (base, _) = server().await;
    let reg = ToolRegistry::create_with_security(Arc::new(security(&["/app/**"])));
    let r = reg.get("web_fetch").unwrap()
        .execute(serde_json::json!({"url": format!("{base}/app/largo")})).await.unwrap();
    assert!(r["content"].as_str().unwrap().ends_with("...(truncated)"));
}

#[tokio::test]
async fn truncated_response_keeps_what_was_received() {
    let (base, _) = server().await;
    let reg = ToolRegistry::create_with_security(Arc::new(security(&["/**"])));
    let fetch = reg.get("web_fetch").unwrap();
    let r = fetch.execute(serde_json::json!({"url": format!("{base}/app/corto")})).await.unwrap();
    assert_eq!(r["content"], "listing directory /ftp/ legal.md");
    assert!(r["warning"].is_string(), "debe avisar de que está incompleta: {r}");
    let ok = fetch.execute(serde_json::json!({"url": format!("{base}/otra")})).await.unwrap();
    assert!(ok.get("warning").is_none());
    assert!(fetch.execute(serde_json::json!({"url": format!("{base}/app/nada")})).await.is_err());
}
