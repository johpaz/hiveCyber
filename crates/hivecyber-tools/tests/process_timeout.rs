//! Al agotarse el tiempo de un comando no puede quedar vivo ningún programa que lanzó: un escáner
//! huérfano seguiría enviando tráfico al objetivo.
#![cfg(target_os = "linux")]

use hivecyber_tools::{SecurityContext, ToolRegistry};
use std::sync::Arc;
use std::time::Duration;

/// ¿Hay algún proceso vivo con `marker` como argumento?
fn alive(marker: &str) -> bool {
    std::fs::read_dir("/proc").unwrap().flatten().any(|e| {
        std::fs::read(e.path().join("cmdline"))
            .is_ok_and(|c| c.split(|b| *b == 0).any(|a| a == marker.as_bytes()))
    })
}

#[tokio::test]
async fn timeout_kills_the_whole_process_tree() {
    let sec = SecurityContext { unsafe_mode: true, allow_cli_exec: true, ..Default::default() };
    let reg = ToolRegistry::create_with_security(Arc::new(sec));
    let marker = format!("43{}s", std::process::id());
    let r = reg
        .get("cli_exec")
        .unwrap()
        .execute(serde_json::json!({
            "command": format!("echo antes; sleep {marker} & sleep {marker}; echo nunca"),
            "timeout_seconds": 1,
        }))
        .await;
    println!("resultado: {r:?}");
    tokio::time::sleep(Duration::from_millis(300)).await;
    let left = alive(&marker);
    if left {
        let _ = std::process::Command::new("pkill").args(["-f", &format!("^sleep {marker}$")]).status();
    }
    assert!(!left, "quedaron procesos vivos tras el timeout");
}

/// Lo ejecuta `exit_signal_kills_running_commands` en un proceso aparte.
#[tokio::test]
#[ignore = "auxiliar: solo dentro de exit_signal_kills_running_commands"]
async fn helper_runs_a_long_command() {
    let Ok(marker) = std::env::var("HC_TEST_MARKER") else { return };
    hivecyber_tools::process::kill_all_on_exit_signal();
    let sec = SecurityContext { unsafe_mode: true, allow_cli_exec: true, ..Default::default() };
    let reg = ToolRegistry::create_with_security(Arc::new(sec));
    let command = format!("sleep {marker} & sleep {marker}");
    let _ = reg.get("cli_exec").unwrap()
        .execute(serde_json::json!({"command": command, "timeout_seconds": 60})).await;
}

#[test]
fn exit_signal_kills_running_commands() {
    let marker = format!("47{}s", std::process::id());
    let mut child = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "helper_runs_a_long_command", "--ignored"])
        .env("HC_TEST_MARKER", &marker)
        .stdout(std::process::Stdio::null())
        .spawn()
        .unwrap();
    let until = |wanted: bool| (0..100).any(|_| {
        std::thread::sleep(Duration::from_millis(100));
        alive(&marker) == wanted
    });
    assert!(until(true), "el comando no llegó a arrancar");
    assert!(std::process::Command::new("kill").arg(child.id().to_string()).status().unwrap().success());
    assert_eq!(child.wait().unwrap().code(), Some(143));
    assert!(until(false), "el comando sobrevivió a la señal");
}
