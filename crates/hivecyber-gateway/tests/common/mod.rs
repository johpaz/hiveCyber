//! Utilidades compartidas por los tests E2E del gateway (binario real, home temporal).
#![allow(dead_code)]
use std::time::Duration;

pub struct Gateway {
    child: std::process::Child,
    pub port: u16,
    pub token: String,
    _home: tempfile::TempDir,
}
impl Gateway {
    /// Directorio HIVECYBER_HOME temporal de este gateway.
    pub fn home(&self) -> &std::path::Path {
        self._home.path()
    }
}
impl Drop for Gateway {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

pub fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
}

pub async fn start_gateway(policy: &std::path::Path) -> Gateway {
    start_gateway_with(policy, &[]).await
}

pub async fn start_gateway_with(policy: &std::path::Path, extra: &[&str]) -> Gateway {
    let home = tempfile::tempdir().unwrap();
    let port = free_port();
    let child = std::process::Command::new(env!("CARGO_BIN_EXE_hivecyber-gateway"))
        .env("HIVECYBER_HOME", home.path())
        .env("OPENAI_API_KEY", "sk-test-fake")
        .args(["--port", &port.to_string(), "--engagement-policy"])
        .arg(policy)
        .args(extra)
        .env("HIVECYBER_WORKER_BIN", std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/debug/hivecyber-worker"))
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .expect("spawn gateway");
    let tokf = home.path().join("gateway.token");
    let http = reqwest::Client::new();
    for _ in 0..100 {
        if let Ok(t) = std::fs::read_to_string(&tokf) {
            let t = t.trim().to_string();
            if let Ok(r) = http.get(format!("http://127.0.0.1:{port}/api/security/status")).bearer_auth(&t).send().await {
                if r.status().is_success() {
                    return Gateway { child, port, token: t, _home: home };
                }
            }
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    panic!("el gateway no arrancó");
}

