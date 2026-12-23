//! Ejecución de programas externos sin dejar huérfanos.
//!
//! Matar solo al hijo directo (`bash`) deja vivo lo que este lanzó: un escáner seguiría enviando
//! tráfico al objetivo después del timeout o de cancelar el run. Aquí cada comando encabeza su
//! propio grupo de procesos y se termina el grupo entero.
//!
//! Dentro de `hivecyber-worker` el seccomp no permite `setpgid` ni `kill`: los comandos se quedan
//! en el grupo del worker, que crea y termina el orquestador (`dispatch_to_worker`).

use anyhow::{anyhow, Result};
use std::collections::HashSet;
use std::process::{ExitStatus, Stdio};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::process::{Child, Command};

/// Grupos vivos, para poder terminarlos si el propio programa recibe una señal de salida.
static LIVE: Mutex<Option<HashSet<i32>>> = Mutex::new(None);

fn live<T>(f: impl FnOnce(&mut HashSet<i32>) -> T) -> T {
    f(LIVE.lock().unwrap_or_else(PoisonError::into_inner).get_or_insert_with(HashSet::new))
}

#[cfg(unix)]
fn kill_group(id: i32) {
    if id > 1 {
        // SAFETY: llamada al sistema sin punteros; el grupo lo creó `ProcessGroup::spawn`.
        unsafe { libc::kill(-id, libc::SIGKILL) };
    }
}
#[cfg(not(unix))]
fn kill_group(_: i32) {}

/// Termina todos los grupos vivos.
pub fn kill_all() {
    for id in live(std::mem::take) {
        kill_group(id);
    }
}

/// Los comandos no comparten grupo con este programa, así que un Ctrl-C o un `kill` no les llega.
/// Tras llamar a esto, al recibir la señal se terminan ellos primero y luego el programa.
pub fn kill_all_on_exit_signal() {
    #[cfg(unix)]
    tokio::spawn(async {
        use tokio::signal::unix::{signal, SignalKind};
        let (Ok(mut int), Ok(mut term), Ok(mut hup)) = (
            signal(SignalKind::interrupt()),
            signal(SignalKind::terminate()),
            signal(SignalKind::hangup()),
        ) else {
            return;
        };
        let number = tokio::select! {
            _ = int.recv() => 2,
            _ = term.recv() => 15,
            _ = hup.recv() => 1,
        };
        kill_all();
        std::process::exit(128 + number);
    });
}

/// Un hijo y todo lo que lance. Al soltarlo se termina el grupo, también si la tarea se cancela.
pub struct ProcessGroup {
    pub child: Child,
    id: Option<i32>,
}

impl ProcessGroup {
    pub fn spawn(command: &mut Command) -> std::io::Result<Self> {
        command.kill_on_drop(true);
        let in_worker = std::env::var_os("HIVECYBER_IN_WORKER").is_some();
        #[cfg(unix)]
        if !in_worker {
            command.process_group(0);
        }
        let child = command.spawn()?;
        let id = child.id().and_then(|id| i32::try_from(id).ok()).filter(|_| cfg!(unix) && !in_worker);
        if let Some(id) = id {
            live(|l| l.insert(id));
        }
        Ok(ProcessGroup { child, id })
    }

    /// Termina el grupo. Hay que llamarlo antes de esperar al hijo: hasta entonces su
    /// identificador no se puede haber reutilizado.
    pub fn kill(&mut self) {
        if let Some(id) = self.disarm() {
            kill_group(id);
        }
    }

    fn disarm(&mut self) -> Option<i32> {
        let id = self.id.take()?;
        live(|l| l.remove(&id));
        Some(id)
    }
}

impl Drop for ProcessGroup {
    fn drop(&mut self) {
        self.kill();
    }
}

pub(crate) struct Output {
    pub status: ExitStatus,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}

type Captured = Arc<Mutex<Vec<u8>>>;

async fn read_into(stream: Option<impl AsyncRead + Unpin>, captured: Captured) {
    let Some(mut stream) = stream else { return };
    let mut buffer = [0u8; 8192];
    while let Ok(read @ 1..) = stream.read(&mut buffer).await {
        captured.lock().unwrap_or_else(PoisonError::into_inner).extend_from_slice(&buffer[..read]);
    }
}

fn take(captured: &Captured) -> Vec<u8> {
    std::mem::take(&mut *captured.lock().unwrap_or_else(PoisonError::into_inner))
}

/// Ejecuta hasta que el programa termina y nadie más tiene abierta su salida. Al agotarse el
/// tiempo termina el grupo y el error lleva lo que se había leído.
pub(crate) async fn run(command: &mut Command, label: &str, timeout_secs: u64) -> std::io::Result<Result<Output>> {
    command.stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut group = ProcessGroup::spawn(command)?;
    let (stdout, stderr) = (Captured::default(), Captured::default());
    let reads = (
        read_into(group.child.stdout.take(), stdout.clone()),
        read_into(group.child.stderr.take(), stderr.clone()),
    );
    let ended = tokio::time::timeout(Duration::from_secs(timeout_secs), async {
        tokio::join!(group.child.wait(), reads.0, reads.1).0
    })
    .await;
    let (out, err) = (take(&stdout), take(&stderr));
    Ok(match ended {
        Ok(status) => {
            group.disarm();
            Ok(Output { status: status?, stdout: out, stderr: err })
        }
        Err(_) => {
            group.kill();
            let mut message = format!("{label} timed out after {timeout_secs}s");
            for (name, bytes, max) in [("stdout", out, 20_000), ("stderr", err, 4_000)] {
                if !bytes.is_empty() {
                    let text = String::from_utf8_lossy(&bytes).to_string();
                    message += &format!("\n--- {name} parcial ---\n{}", crate::base::cap_str(text, max, "...(truncated)"));
                }
            }
            Err(anyhow!(message))
        }
    })
}
