//! Proceso del gateway: rutas, token y arranque/parada con `scripts/gateway.sh`.
//! La app nunca abre HiveDb ni decide sobre el alcance: todo pasa por la API.

use std::path::PathBuf;
use std::process::{Command, Stdio};

/// Raíz del repo: `HIVECYBER_ROOT` o la ruta desde la que se compiló la app.
pub fn root() -> PathBuf {
    std::env::var_os("HIVECYBER_ROOT")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_MANIFEST_DIR")).parent().unwrap().to_path_buf())
}

/// Mismo criterio que `gateway.sh`: ignora un `HIVECYBER_HOME` heredado del shell.
fn home() -> PathBuf {
    std::env::var_os("HIVECYBER_GATEWAY_HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| root().join(".hivecyber/gateway"))
}

pub fn port() -> u16 {
    std::env::var("HIVECYBER_PORT").ok().and_then(|p| p.parse().ok()).unwrap_or(18798)
}

/// Token 0600 que escribe el gateway. No se muestra ni se registra.
pub fn token() -> Option<String> {
    let t = std::fs::read_to_string(home().join("gateway.token")).ok()?;
    Some(t.trim().to_string()).filter(|t| !t.is_empty())
}

/// Ejecuta `gateway.sh <cmd>` (bloqueante). `start` imprime el token por stdout:
/// esa salida se descarta y solo se devuelve stderr si falla.
pub fn script(cmd: &str) -> Result<(), String> {
    use std::os::unix::process::CommandExt;
    let path = root().join("scripts/gateway.sh");
    if !path.is_file() {
        return Err(format!("no encuentro {} (define HIVECYBER_ROOT)", path.display()));
    }
    let out = Command::new("bash")
        .arg(&path)
        .arg(cmd)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .process_group(0) // el gateway sobrevive a la app y a un Ctrl-C en su terminal
        .spawn()
        .and_then(|c| c.wait_with_output())
        .map_err(|e| e.to_string())?;
    if out.status.success() {
        return Ok(());
    }
    let e = String::from_utf8_lossy(&out.stderr).trim().to_string();
    Err(if e.is_empty() { format!("gateway.sh {cmd} terminó con {}", out.status) } else { e })
}
