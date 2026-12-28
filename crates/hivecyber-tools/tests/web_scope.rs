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

/// Servidor que guarda cada petición entera; `/api/salto` redirige.
async fn write_server() -> (String, Arc<Mutex<Vec<String>>>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let seen = Arc::new(Mutex::new(Vec::new()));
    let log = seen.clone();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = listener.accept().await {
            let mut req = Vec::new();
            let mut buf = vec![0u8; 8192];
            loop {
                let n = s.read(&mut buf).await.unwrap_or(0);
                req.extend_from_slice(&buf[..n]);
                let text = String::from_utf8_lossy(&req).to_lowercase();
                let want = text.split("content-length: ").nth(1).and_then(|t| t.lines().next()).and_then(|t| t.trim().parse().ok()).unwrap_or(0usize);
                if n == 0 || text.split_once("\r\n\r\n").is_some_and(|(_, b)| b.len() >= want) { break; }
            }
            let req = String::from_utf8_lossy(&req).to_string();
            let reply = if !req.to_lowercase().contains("cookie:") {
                "HTTP/1.1 401 X\r\ncontent-length: 0\r\nconnection: close\r\n\r\n".to_string()
            } else if req.contains(" /api/salto ") {
                "HTTP/1.1 307 X\r\nlocation: /api/otro\r\ncontent-length: 0\r\nconnection: close\r\n\r\n".to_string()
            } else {
                let body = r#"{"m":"<b>x</b>"}"#;
                format!("HTTP/1.1 201 X\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}", body.len())
            };
            log.lock().unwrap().push(req);
            let _ = s.write_all(reply.as_bytes()).await;
        }
    });
    (base, seen)
}

fn write_security(methods: &[&str]) -> SecurityContext {
    let mut sec = security(&["/api/**"]);
    let mut policy = (**sec.engagement_policy.as_ref().unwrap()).clone();
    policy.targets[0].methods = methods.iter().map(|m| m.to_string()).collect();
    sec.engagement_policy = Some(Arc::new(policy));
    sec
}

async fn write(sec: SecurityContext, args: serde_json::Value) -> serde_json::Value {
    ToolRegistry::create_with_security(Arc::new(sec)).get("web_request").unwrap().execute(args).await.unwrap()
}

#[tokio::test]
async fn web_request_needs_an_explicit_method_path_and_policy() {
    let (base, seen) = write_server().await;
    let post = |path: &str| serde_json::json!({"url": format!("{base}{path}"), "method": "POST"});
    // Solo lectura, métodos sin nombrar, ruta u host ajenos y sin política.
    for (sec, args) in [
        (write_security(&["GET"]), post("/api/x")),
        (write_security(&[]), post("/api/x")),
        (write_security(&["POST"]), post("/admin")),
        (write_security(&["POST"]), serde_json::json!({"url": "http://localhost:1/api/x", "method": "POST"})),
        (SecurityContext::default(), post("/api/x")),
    ] {
        assert_eq!(write(sec, args).await["error"], "security_policy");
    }
    let get = write(write_security(&["GET", "POST"]), serde_json::json!({"url": format!("{base}/api/x"), "method": "GET"})).await;
    assert_eq!(get["error"], "invalid_method");
    let big = write(write_security(&["POST"]), serde_json::json!({"url": format!("{base}/api/x"), "method": "POST", "json": {"a": "x".repeat(70_000)}})).await;
    assert_eq!(big["error"], "body_too_large");
    assert!(seen.lock().unwrap().is_empty(), "nada debió salir");
}

#[tokio::test]
async fn web_request_sends_json_with_session_headers_and_stops_at_redirects() {
    use std::os::unix::fs::PermissionsExt;
    let (base, seen) = write_server().await;
    // `localhost`: HIVECYBER_HOME es de todo el proceso y las demás pruebas usan 127.0.0.1.
    let base = base.replace("127.0.0.1", "localhost");
    let write_security = |methods: &[&str]| {
        let mut sec = write_security(methods);
        let mut policy = (**sec.engagement_policy.as_ref().unwrap()).clone();
        policy.targets[0].host = "localhost".into();
        sec.engagement_policy = Some(Arc::new(policy));
        sec
    };
    let home = std::env::temp_dir().join(format!("hc-sesion-{}", std::process::id()));
    std::fs::create_dir_all(home.join("sessions")).unwrap();
    std::env::set_var("HIVECYBER_HOME", &home);
    for (name, host) in [("ana", "localhost"), ("ajena", "otro.example")] {
        let f = home.join(format!("sessions/{name}.json"));
        std::fs::write(&f, serde_json::json!({"hosts": [host], "cookie": "T=galleta", "headers": {"X-CSRF-Token": "ficha"}}).to_string()).unwrap();
        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    let args = |path: &str, session: &str| serde_json::json!({"url": format!("{base}{path}"), "method": "post", "json": {"a": 1}, "session": session});

    let denied = write(write_security(&["POST"]), args("/api/x", "ajena")).await;
    assert_eq!(denied["error"], "security_policy");
    assert!(seen.lock().unwrap().is_empty());

    let r = write(write_security(&["POST"]), args("/api/x", "ana")).await;
    assert_eq!(r["status"], 201);
    assert_eq!(r["content"], r#"{"m":"<b>x</b>"}"#, "el JSON no se trata como HTML");
    assert!(!r.to_string().contains("galleta") && !r.to_string().contains("ficha"));

    let r = write(write_security(&["POST"]), args("/api/salto", "ana")).await;
    assert_eq!((r["status"].as_u64(), r["location"].as_str()), (Some(307), Some("/api/otro")));

    assert_eq!(r["session"], "ana");
    // Olvidar la sesión no envía nada, y solo se ofrecen las que valen para este host.
    let bare = serde_json::json!({"url": format!("{base}/api/x"), "method": "POST"});
    for args in [bare.clone(), serde_json::json!({"url": bare["url"], "method": "POST", "session": ""})] {
        let r = write(write_security(&["POST"]), args).await;
        assert_eq!(r["error"], "session_required");
        assert!(r["message"].as_str().unwrap().contains("estos: ana;"), "{r}");
    }
    let reads = ToolRegistry::create_with_security(Arc::new(write_security(&["GET"])));
    for tool in ["web_fetch", "web_head"] {
        let r = reads.get(tool).unwrap().execute(serde_json::json!({"url": bare["url"]})).await.unwrap();
        assert_eq!(r["error"], "session_required", "{tool}");
    }
    assert_eq!(seen.lock().unwrap().len(), 2, "sin sesión no sale nada");

    // Probar sin identificarse sigue siendo posible, si se pide.
    let r = write(write_security(&["POST"]), serde_json::json!({"url": bare["url"], "method": "POST", "session": "anonymous"})).await;
    assert_eq!((r["status"].as_u64(), &r["session"]), (Some(401), &serde_json::Value::Null));

    let seen = seen.lock().unwrap();
    assert_eq!(seen.len(), 3, "la redirección no se sigue");
    let first = seen[0].to_lowercase();
    assert!(first.starts_with("post /api/x ") && first.contains("cookie: t=galleta") && first.contains("x-csrf-token: ficha") && first.ends_with(r#"{"a":1}"#));
    let _ = std::fs::remove_dir_all(&home);
}

#[test]
fn deleting_needs_approval_when_the_program_asks_for_it() {
    let mut sec = write_security(&["POST", "DELETE"]);
    let mut policy = (**sec.engagement_policy.as_ref().unwrap()).clone();
    policy.require_human_approval = vec![hivecyber_tools::engagement::ApprovalCategory::DestructiveTest];
    sec.engagement_policy = Some(Arc::new(policy));
    let call = |m: &str| serde_json::json!({"url": "http://127.0.0.1/api/x", "method": m});
    assert!(sec.gate_tool_call("web_request", &call("POST")).is_ok());
    assert!(sec.gate_tool_call("web_request", &call("DELETE")).unwrap_err().contains("aprobación"));

    // Si el programa las prohíbe, no hay aprobación que valga.
    let mut policy = (**sec.engagement_policy.as_ref().unwrap()).clone();
    policy.prohibited = vec![hivecyber_tools::ProhibitedActivity::DestructiveTest];
    policy.require_human_approval.clear();
    sec.engagement_policy = Some(Arc::new(policy));
    assert!(sec.gate_tool_call("web_request", &call("POST")).is_ok());
    assert!(sec.gate_tool_call("web_request", &call("DELETE")).unwrap_err().contains("prohíbe"));
}

/// Varias llamadas a la vez: esperan su turno, no se rechazan, y se respeta el ritmo.
#[tokio::test]
async fn parallel_requests_wait_for_their_turn() {
    let (base, seen) = server().await;
    let mut sec = security(&["/app/**"]);
    let mut policy = (**sec.engagement_policy.as_ref().unwrap()).clone();
    policy.program = "ritmo".into();
    policy.targets[0].rate_limit_rps = Some(5.0);
    sec.engagement_policy = Some(Arc::new(policy));
    let sec = Arc::new(sec);
    let reg = ToolRegistry::create_with_security(sec.clone());
    let tool = reg.get("web_fetch").unwrap();
    let start = std::time::Instant::now();
    let one = |n: u8| {
        let (args, sec, tool) = (serde_json::json!({"url": format!("{base}/app/{n}")}), sec.clone(), tool.clone());
        async move {
            sec.gate_tool_call("web_fetch", &args).expect("el gate no debe gastar el turno");
            tool.execute(args).await.unwrap()
        }
    };
    let (a, b, c) = tokio::join!(one(1), one(2), one(3));
    for r in [a, b, c] {
        assert_eq!(r["status"], 200, "{r}");
    }
    assert_eq!(seen.lock().unwrap().len(), 3);
    assert!(start.elapsed() >= std::time::Duration::from_millis(400), "5 por segundo");
}
