//! Lo que una tool lanza dentro del sandbox no sobrevive a la llamada: ni al timeout, ni a la
//! cancelación del run, ni en segundo plano tras una respuesta correcta.
#![cfg(target_os = "linux")]

use hivecyber_core::store::HiveDb;
use hivecyber_core::tool_runtime::middleware::{AuditCtx, ToolMiddleware};
use hivecyber_tools::{SecurityContext, ToolRegistry};
use std::sync::Arc;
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
async fn nothing_started_in_the_sandbox_outlives_the_call() {
    let bin = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../target/debug/hivecyber-worker");
    assert!(bin.exists(), "falta {bin:?}: cargo build -p hivecyber-worker");
    std::env::set_var("HIVECYBER_WORKER_BIN", &bin);

    let dir = tempfile::tempdir().unwrap();
    let db = HiveDb::open(dir.path()).await.unwrap();
    let security = Arc::new(SecurityContext { unsafe_mode: true, allow_cli_exec: true, ..Default::default() });
    let tool = ToolRegistry::create_with_security(security.clone()).get("cli_exec").unwrap().clone();
    let mw = Arc::new(ToolMiddleware::new(db.clone(), security));
    let call = |command: String, secs: u64| {
        let (mw, tool) = (mw.clone(), tool.clone());
        async move {
            let ctx = AuditCtx { worker: "w".into(), run_id: "r".into(), operator_id: "op".into() };
            mw.execute(tool, "cli_exec", serde_json::json!({"command": command, "timeout_seconds": secs}), 60_000, &ctx).await
        }
    };
    let id = std::process::id();

    // Timeout de la tool: error con la salida parcial y nada vivo.
    let m = format!("44{id}s");
    let r = call(format!("echo antes; sleep {m} & sleep {m}"), 2).await;
    assert!(!r.success);
    let error = r.error.unwrap();
    assert!(error.contains("timed out") && error.contains("antes"), "{error}");
    assert!(until(&m, false).await, "vivo tras el timeout");

    // Segundo plano con la salida cerrada: la llamada acaba bien y el proceso se termina.
    let m = format!("45{id}s");
    let r = call(format!("sleep {m} >/dev/null 2>&1 & echo listo"), 20).await;
    assert!(r.success, "{:?}", r.error);
    assert!(until(&m, false).await, "vivo en segundo plano");

    // Cancelar el run a mitad.
    let m = format!("46{id}s");
    let run = tokio::spawn(call(format!("sleep {m} & sleep {m}"), 30));
    assert!(until(&m, true).await, "el comando no llegó a arrancar");
    run.abort();
    assert!(until(&m, false).await, "vivo tras cancelar");

    // Las tres llamadas quedan auditadas, también la cancelada, y una sola vez.
    let log = hivecyber_core::store::collections::COL_AUDIT_LOG;
    for _ in 0..50 {
        if db.count(log).await == 3 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(db.count(log).await, 3);
}
