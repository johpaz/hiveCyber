use anyhow::Result;
use serde::Serialize;
use std::sync::Arc;
use std::time::Instant;

use crate::store::HiveDb;
use crate::security::audit;
use crate::tool_runtime::batch::ToolBatchResult;

use hivecyber_tools::{Tool, ToolRegistry, Isolation};

#[derive(Debug, Clone, Serialize)]
pub struct AuditCtx {
    pub worker: String,
    pub run_id: String,
    pub operator_id: String,
}

/// Tools that submit a report to the program's platform (matched on the name,
/// so MCP-prefixed names such as `bugcrowd_submit_finding` are covered).
const SUBMISSION_TOOL_MARKERS: &[&str] =
    &["submit_finding", "submit_report", "submit_vulnerability", "submit_submission"];

/// Approval category an operator grants (`--approve-human submit_report`) to let
/// a single run submit despite `ai_policy.autonomous_submission_allowed=false`.
pub const SUBMIT_APPROVAL: &str = "submit_report";

/// `Some(reason)` when `tool_name` is a submission tool and the active program
/// forbids autonomous submission and no operator approval is on record. Only
/// applies when an engagement policy is loaded (like the other policy gates).
pub fn submission_gate(security: &hivecyber_tools::SecurityContext, tool_name: &str) -> Option<String> {
    let policy = security.engagement_policy.as_ref()?;
    if policy.ai_policy.autonomous_submission_allowed {
        return None;
    }
    let name = tool_name.to_lowercase();
    if !SUBMISSION_TOOL_MARKERS.iter().any(|m| name.contains(m)) {
        return None;
    }
    if security.has_human_approval(SUBMIT_APPROVAL) {
        return None;
    }
    Some(format!(
        "politica del programa '{}': el envio autonomo de reportes no esta permitido \
         (ai_policy.autonomous_submission_allowed=false). Deja el hallazgo en borrador y entregalo \
         al operador humano, o apruebalo con --approve-human {SUBMIT_APPROVAL}.",
        policy.program
    ))
}

/// Tools that brute-force or mass-probe a target. Refused outright when the active
/// policy prohibits automated scanning / DoS (e.g. Vinted, Web.com), because these
/// tools do not enforce the program's required headers or per-host rate limit.
const AUTOMATED_SCAN_TOOLS: &[&str] = &["ffuf", "feroxbuster", "arjun", "katana", "gau", "nmap", "nuclei", "nikto", "sqlmap", "hydra"];

pub fn automated_scan_gate(security: &hivecyber_tools::SecurityContext, tool_name: &str) -> Option<String> {
    use hivecyber_tools::engagement::ProhibitedActivity as P;
    let policy = security.engagement_policy.as_ref()?;
    if !(policy.is_prohibited(&P::AutomatedScanning) || policy.is_prohibited(&P::DenialOfService)) {
        return None;
    }
    if !AUTOMATED_SCAN_TOOLS.contains(&tool_name.to_lowercase().as_str()) {
        return None;
    }
    Some(format!(
        "politica del programa '{}': '{}' es escaneo/fuerza bruta automatizada y la politica lo prohibe. \
         Usa web_fetch/web_head o el navegador acotado, o pide al operador que lo haga manualmente.",
        policy.program, tool_name
    ))
}

pub struct ToolMiddleware {
    db: HiveDb,
    security: Arc<hivecyber_tools::SecurityContext>,
}

impl ToolMiddleware {
    pub fn new(db: HiveDb, security: Arc<hivecyber_tools::SecurityContext>) -> Self {
        ToolMiddleware { db, security }
    }

    pub async fn execute(
        &self,
        tool: Arc<dyn Tool>,
        tool_name: &str,
        args: serde_json::Value,
        timeout_ms: u64,
        ctx: &AuditCtx,
    ) -> ToolBatchResult {
        let start = Instant::now();
        let target = extract_target(tool_name, &args);
        // Si cancelan la llamada a medias, el intento se audita igual.
        let mut attempt = Attempt {
            db: Some(self.db.clone()),
            tool: tool_name.to_string(),
            target: target.clone().unwrap_or_else(|| "unknown".into()),
            ctx: ctx.clone(),
        };

        // Policy gate: prohibited activities, human approval, and HTTP
        // host/path/method scope are enforced BEFORE any execution. A rejection
        // is still audited below (attempts are evidence).
        let mut gate = self.security.gate_tool_call(tool_name, &args);
        // Tools sandboxeadas corren en un worker nuevo por llamada: su limitador
        // en memoria nace vacío, así que el rps del programa se aplica AQUÍ.
        if gate.is_ok() && tool.isolation() == Isolation::Sandbox {
            if let Some(t) = target.as_deref() {
                gate = self.security.check_policy_rate(t);
            }
        }

        // Isolation router: tools declaring Isolation::Sandbox never execute
        // in-process. They are dispatched to the `hivecyber-worker` binary
        // over stdio, where seccomp + rlimits + namespaces confine them.
        // Policy gate: autonomous submission to the program's platform is
        // refused unless the program allows it or the operator approved it.
        // The refusal is an ordinary failed outcome, so it is still audited.
        //
        // Human-approval gate (checked first): if the active EngagementPolicy requires
        // human approval for a category this tool falls under and the operator has not
        // granted it, do NOT execute. Return a structured, auditable
        // "blocked_pending_approval" result the gateway/UI can surface.
        let outcome = if let Some(category) = self.pending_approval(tool_name, &args) {
            ToolOutcome {
                success: false,
                result: serde_json::json!({
                    "status": "blocked_pending_approval",
                    "category": category,
                    "tool": tool_name,
                    "args": args,
                }),
                error: Some(format!(
                    "blocked_pending_approval: '{}' requires human approval for category '{}'",
                    tool_name, category
                )),
            }
        } else if let Err(reason) = gate {
            ToolOutcome {
                success: false,
                result: serde_json::Value::Null,
                error: Some(format!("blocked by engagement policy: {}", reason)),
            }
        } else if let Some(reason) = automated_scan_gate(&self.security, tool_name) {
            ToolOutcome { success: false, result: serde_json::Value::Null, error: Some(reason) }
        } else if let Some(reason) = submission_gate(&self.security, tool_name) {
            ToolOutcome { success: false, result: serde_json::Value::Null, error: Some(reason) }
        } else if tool.isolation() == Isolation::Sandbox {
            dispatch_to_worker(tool_name, &args, timeout_ms, &self.security).await
        } else {
            match tokio::time::timeout(
                std::time::Duration::from_millis(timeout_ms),
                tool.execute(args.clone()),
            )
            .await
            {
                Ok(Ok(r)) => ToolOutcome {
                    success: true,
                    result: r,
                    error: None,
                },
                Ok(Err(e)) => ToolOutcome {
                    success: false,
                    result: serde_json::Value::Null,
                    error: Some(e.to_string()),
                },
                Err(_) => ToolOutcome {
                    success: false,
                    result: serde_json::Value::Null,
                    error: Some(format!("timeout after {}ms", timeout_ms)),
                },
            }
        };

        // Invariant: every attempt is audited. Fail closed if the audit chain
        // cannot be extended — the operation is treated as failed.
        if let Err(e) = attempt.audit(&outcome).await {
            tracing::error!("audit log write failed for tool '{}': {}", tool_name, e);
            return ToolBatchResult {
                tool_name: tool_name.to_string(),
                success: false,
                result: serde_json::Value::Null,
                duration_ms: start.elapsed().as_millis() as u64,
                error: Some(format!(
                    "audit chain broken — operation sealed: {}",
                    e
                )),
            };
        }

        // Evento para la app: solo metadatos (nunca argumentos ni resultados).
        crate::events::publish(serde_json::json!({
            "type": "tool",
            "tool": tool_name,
            "worker": ctx.worker,
            "run_id": ctx.run_id,
            "success": outcome.success,
            "blocked": outcome.result["status"] == "blocked_pending_approval",
            "duration_ms": start.elapsed().as_millis() as u64,
        }));

        ToolBatchResult {
            tool_name: tool_name.to_string(),
            success: outcome.success,
            result: outcome.result,
            duration_ms: start.elapsed().as_millis() as u64,
            error: outcome.error,
        }
    }

    /// First approval category (snake_case id) the active policy requires for
    /// this tool that has not yet been granted by a human, if any.
    fn pending_approval(&self, tool_name: &str, args: &serde_json::Value) -> Option<&'static str> {
        let policy = self.security.engagement_policy.as_ref()?;
        let pending = hivecyber_tools::engagement::approval_categories_for_tool(tool_name)
            .into_iter()
            .find(|c| {
                policy.requires_approval(c)
                    && !self.security.has_human_approval(c.as_str())
                    && !self.security.has_scoped_approval(c.as_str(), tool_name, args)
            })
            .map(|c| c.as_str());
        if pending.is_none() {
            // Todas las categorías cubiertas: la aprobación acotada se gasta aquí (un solo uso).
            self.security.consume_scoped_approvals(tool_name, args);
        }
        pending
    }
}

/// Un intento de llamada a una tool. Se audita al terminar o, si la tarea se cancela, al soltarlo.
struct Attempt {
    /// `None` cuando ya está en manos de `append`.
    db: Option<HiveDb>,
    tool: String,
    target: String,
    ctx: AuditCtx,
}

impl Attempt {
    /// En tarea aparte: una cancelación a mitad no puede dejar la entrada sin escribir ni
    /// duplicarla. Atomic read-head + append under the global audit lock, so concurrent tool
    /// executions can never fork the tamper-evident chain.
    fn append(&mut self) -> Option<tokio::task::JoinHandle<Result<String>>> {
        let runtime = tokio::runtime::Handle::try_current().ok()?;
        let db = self.db.take()?;
        let (tool, target, ctx) = (self.tool.clone(), self.target.clone(), self.ctx.clone());
        Some(runtime.spawn(async move {
            audit::append_audit(&db, &tool, &target, &ctx.worker, &ctx.run_id, &ctx.operator_id).await
        }))
    }

    async fn audit(&mut self, outcome: &ToolOutcome) -> Result<()> {
        let append = self.append().ok_or_else(|| anyhow::anyhow!("sin runtime para auditar"))?;
        append.await??;
        tracing::debug!(
            "audited tool={} target={} worker={} run={} ok={}",
            self.tool, self.target, self.ctx.worker, self.ctx.run_id, outcome.success
        );
        Ok(())
    }
}

impl Drop for Attempt {
    fn drop(&mut self) {
        self.append();
    }
}

struct ToolOutcome {
    success: bool,
    result: serde_json::Value,
    error: Option<String>,
}

// Spawn a hivecyber-worker subprocess, send one tool request, read one
// response. The worker applies seccomp + rlimits + namespaces before
// executing; if the binary is missing we fall back to an explicit error so
// the operator never gets a silent in-process execution of a sandboxed tool.
async fn dispatch_to_worker(
    tool_name: &str,
    args: &serde_json::Value,
    timeout_ms: u64,
    security: &hivecyber_tools::SecurityContext,
) -> ToolOutcome {
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::process::Command;

    // Platform gate: the worker's seccomp/namespaces sandbox is Linux-only. On
    // other platforms a sandboxed (exploit) tool would run UNCONFINED, so we
    // refuse by default — turning a silent security downgrade into an explicit,
    // audited failure. Operators who accept the risk opt in via
    // HIVECYBER_ALLOW_UNSANDBOXED=1 (e.g. an isolated macOS lab). The worker
    // itself enforces the same gate as defense in depth.
    if sandbox_refuses(sandbox_enforced(), allow_unsandboxed()) {
        return ToolOutcome {
            success: false,
            result: serde_json::Value::Null,
            error: Some(format!(
                "sandbox unavailable on {} — refusing to run sandboxed tool '{}'. \
                 Run it in the Linux Docker image, or set HIVECYBER_ALLOW_UNSANDBOXED=1 to override (unsafe).",
                std::env::consts::OS, tool_name
            )),
        };
    }

    let bin = std::env::var("HIVECYBER_WORKER_BIN")
        .unwrap_or_else(|_| "hivecyber-worker".to_string());

    // El worker encabeza un grupo de procesos: su seccomp no le deja terminar lo que lanza ni a
    // eso salir del grupo, así que lo termina este lado, también si se cancela la llamada.
    let mut command = Command::new(&bin);
    command.stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null());
    let mut worker = match hivecyber_tools::process::ProcessGroup::spawn(&mut command) {
        Ok(w) => w,
        Err(e) => {
            return ToolOutcome {
                success: false,
                result: serde_json::Value::Null,
                error: Some(format!(
                    "failed to spawn hivecyber-worker '{}': {} (set HIVECYBER_WORKER_BIN)",
                    bin, e
                )),
            };
        }
    };

    // The worker builds its own ToolRegistry from a security snapshot sent
    // over the wire, since a fresh process has none of the caller's state
    // (--unsafe-mode, --allowlist-hosts, engagement policy). Without this,
    // every exploit tool routed here would always see SecurityContext::default()
    // (unsafe_mode=false, empty allowlist) and reject itself regardless of
    // what the operator actually authorized.
    let job_id = uuid::Uuid::new_v4().to_string();
    let req = serde_json::json!({
        "job_id": job_id,
        "tool_name": tool_name,
        "args": args,
        "security": {
            "unsafe_mode": security.unsafe_mode,
            "allowlist_hosts": security.allowlist_hosts,
            "operator_id": security.operator_id,
            "allow_cli_exec": security.allow_cli_exec,
            "engagement_policy": security.engagement_policy.as_ref().map(|p| p.as_ref()),
            "task_root": security.task_root.as_ref().map(|p| p.display().to_string()),
        },
    });

    let stdin = match worker.child.stdin.take() {
        Some(s) => s,
        None => {
            return ToolOutcome {
                success: false,
                result: serde_json::Value::Null,
                error: Some("worker stdin unavailable".into()),
            };
        }
    };
    let stdout = match worker.child.stdout.take() {
        Some(s) => s,
        None => {
            return ToolOutcome {
                success: false,
                result: serde_json::Value::Null,
                error: Some("worker stdout unavailable".into()),
            };
        }
    };

    let mut stdin = stdin;
    let mut writer_line = serde_json::to_string(&req).unwrap_or_default();
    writer_line.push('\n');

    let send = async {
        stdin.write_all(writer_line.as_bytes()).await?;
        stdin.flush().await?;
        stdin.shutdown().await
    };

    let mut reader = BufReader::new(stdout);
    let mut line = String::new();
    let recv = reader.read_line(&mut line);

    let io = tokio::time::timeout(
        std::time::Duration::from_millis(timeout_ms.max(60_000)),
        async {
            send.await.ok();
            recv.await
        },
    )
    .await;

    worker.kill();
    let _ = worker.child.kill().await;

    match io {
        Ok(Ok(n)) if n > 0 => match serde_json::from_str::<serde_json::Value>(&line) {
            Ok(v) => {
                let success = v.get("success").and_then(|s| s.as_bool()).unwrap_or(false);
                let result = v.get("result").cloned().unwrap_or(serde_json::Value::Null);
                let error = v
                    .get("error")
                    .and_then(|e| e.as_str())
                    .map(String::from);
                ToolOutcome { success, result, error }
            }
            Err(e) => ToolOutcome {
                success: false,
                result: serde_json::Value::Null,
                error: Some(format!("worker parse error: {} ({})", e, line.chars().take(200).collect::<String>())),
            },
        },
        _ => ToolOutcome {
            success: false,
            result: serde_json::Value::Null,
            error: Some(format!("worker timeout or io error after {}ms", timeout_ms)),
        },
    }
}

pub fn extract_target(tool_name: &str, args: &serde_json::Value) -> Option<String> {
    let obj = args.as_object()?;
    match tool_name {
        "metasploit_rpc" | "hydra" | "crackmapexec" | "mimikatz" => {
            obj.get("target").and_then(|v| v.as_str()).map(String::from)
        }
        "nmap" | "dig" | "whois" | "theharvester" | "shodan" | "recon_ng" => obj
            .get("target")
            .or_else(|| obj.get("host"))
            .or_else(|| obj.get("source"))
            .and_then(|v| v.as_str())
            .map(String::from),
        "web_fetch" | "web_head" | "web_request" | "web_search" | "nikto" | "nuclei" | "sqlmap" | "browser_navigate"
        | "browser_screenshot" | "browser_click" | "browser_type" | "browser_extract" => obj
            .get("url")
            .or_else(|| obj.get("target"))
            .and_then(|v| v.as_str())
            .map(String::from),
        "searchsploit" | "semgrep" | "trivy" => {
            obj.get("target").and_then(|v| v.as_str()).map(String::from)
        }
        "fs_read" | "fs_write" | "fs_edit" | "fs_glob" | "fs_exists" | "fs_list"
        | "fs_delete" => obj.get("path").and_then(|v| v.as_str()).map(String::from),
        "cli_exec" => obj
            .get("command")
            .and_then(|v| v.as_str())
            .map(cli_first_host),
        _ => None,
    }
}

fn cli_first_host(command: &str) -> String {
    for tok in command.split_whitespace() {
        if tok.contains('.') || tok.parse::<std::net::IpAddr>().is_ok() {
            return tok.trim_matches(':').to_string();
        }
    }
    command.chars().take(120).collect()
}

pub async fn execute_tool_batch_audited(
    tool_calls: Vec<(String, serde_json::Value)>,
    registry: &ToolRegistry,
    timeout_ms: u64,
    middleware: &ToolMiddleware,
    ctx: &AuditCtx,
) -> Vec<ToolBatchResult> {
    let mut results = Vec::new();
    for (tool_name, args) in tool_calls {
        let result = match registry.get(&tool_name) {
            Some(tool) => {
                let tool = tool.clone() as Arc<dyn Tool>;
                middleware.execute(tool, &tool_name, args, timeout_ms, ctx).await
            }
            None => ToolBatchResult {
                tool_name: tool_name.clone(),
                success: false,
                result: serde_json::Value::Null,
                duration_ms: 0,
                error: Some(format!("tool '{}' not in registry", tool_name)),
            },
        };
        results.push(result);
    }
    results
}

pub fn requires_sandbox(tool: &Arc<dyn Tool>) -> bool {
    tool.isolation() == Isolation::Sandbox
}

/// Whether the worker sandbox can actually confine tools on this build's
/// platform. The seccomp + rlimits + namespaces sandbox is Linux-only.
pub fn sandbox_enforced() -> bool {
    cfg!(target_os = "linux")
}

/// Operator opt-in to run sandboxed tools UNCONFINED on a platform without a
/// real sandbox (`HIVECYBER_ALLOW_UNSANDBOXED=1`). Off by default.
pub fn allow_unsandboxed() -> bool {
    std::env::var("HIVECYBER_ALLOW_UNSANDBOXED")
        .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
        .unwrap_or(false)
}

/// Pure policy: refuse a sandboxed tool when the platform can't sandbox and the
/// operator has not explicitly opted in. Factored out so the decision is unit
/// tested independently of the host OS.
pub fn sandbox_refuses(enforced: bool, allow_unsandboxed: bool) -> bool {
    !enforced && !allow_unsandboxed
}

#[cfg(test)]
mod approval_gate_tests {
    use super::*;
    use hivecyber_tools::engagement::{approval_categories_for_tool, ApprovalCategory, EngagementPolicy};
    use hivecyber_tools::{SecurityContext, ToolCategory, ToolSchema};
    use std::sync::atomic::{AtomicUsize, Ordering};

    /// Stub standing in for a gated tool; counts real executions.
    struct Stub(Arc<AtomicUsize>);
    #[async_trait::async_trait]
    impl Tool for Stub {
        fn name(&self) -> &str { "hydra" }
        fn description(&self) -> &str { "stub" }
        fn category(&self) -> ToolCategory { ToolCategory::Exploit }
        fn parameters(&self) -> ToolSchema {
            ToolSchema { schema_type: "object".into(), properties: Default::default(), required: None }
        }
        async fn execute(&self, _p: serde_json::Value) -> anyhow::Result<serde_json::Value> {
            self.0.fetch_add(1, Ordering::SeqCst);
            Ok(serde_json::json!({"ran": true}))
        }
    }

    #[tokio::test]
    async fn blocks_until_human_approves_then_runs() {
        let dir = tempfile::tempdir().unwrap();
        let db = HiveDb::open(dir.path()).await.unwrap();
        let policy = EngagementPolicy {
            require_human_approval: vec![ApprovalCategory::Exploit],
            ..Default::default()
        };
        let security = Arc::new(SecurityContext {
            engagement_policy: Some(Arc::new(policy)),
            ..Default::default()
        });
        let mw = ToolMiddleware::new(db.clone(), security.clone());
        let runs = Arc::new(AtomicUsize::new(0));
        let tool: Arc<dyn Tool> = Arc::new(Stub(runs.clone()));
        let ctx = AuditCtx { worker: "w".into(), run_id: "r".into(), operator_id: "op".into() };
        let args = serde_json::json!({"target": "example.com"});

        let blocked = mw.execute(tool.clone(), "hydra", args.clone(), 1000, &ctx).await;
        assert!(!blocked.success);
        assert_eq!(blocked.result["status"], "blocked_pending_approval");
        assert_eq!(blocked.result["category"], "exploit");
        assert_eq!(runs.load(Ordering::SeqCst), 0, "tool must NOT execute while pending");

        security.grant_human_approval("exploit");
        let ok = mw.execute(tool, "hydra", args, 1000, &ctx).await;
        assert!(ok.success);
        assert_eq!(runs.load(Ordering::SeqCst), 1);

        // Both attempts are in the tamper-evident chain.
        let (verified, _) = crate::security::audit::verify_chain(&db).await.unwrap();
        assert!(verified);
        assert_eq!(db.count(crate::store::collections::COL_AUDIT_LOG).await, 2);
    }

    #[tokio::test]
    async fn scoped_approval_is_single_use_and_bound_to_exact_args() {
        let dir = tempfile::tempdir().unwrap();
        let db = HiveDb::open(dir.path()).await.unwrap();
        let policy = EngagementPolicy {
            require_human_approval: vec![ApprovalCategory::Exploit],
            ..Default::default()
        };
        let security = Arc::new(SecurityContext {
            engagement_policy: Some(Arc::new(policy)),
            ..Default::default()
        });
        let mw = ToolMiddleware::new(db.clone(), security.clone());
        let runs = Arc::new(AtomicUsize::new(0));
        let tool: Arc<dyn Tool> = Arc::new(Stub(runs.clone()));
        let ctx = AuditCtx { worker: "w".into(), run_id: "r".into(), operator_id: "op".into() };
        let approved = serde_json::json!({"target": "scoped-single-use.example"});
        let other = serde_json::json!({"target": "scoped-other.example"});

        security.grant_scoped_approval("exploit", "hydra", &approved, std::time::Duration::from_secs(60));

        // Otros argumentos no heredan la aprobación.
        let r = mw.execute(tool.clone(), "hydra", other, 1000, &ctx).await;
        assert_eq!(r.result["status"], "blocked_pending_approval");
        // La llamada exacta pasa una vez…
        assert!(mw.execute(tool.clone(), "hydra", approved.clone(), 1000, &ctx).await.success);
        // …y la segunda vez vuelve a pedir aprobación.
        let again = mw.execute(tool, "hydra", approved, 1000, &ctx).await;
        assert_eq!(again.result["status"], "blocked_pending_approval");
        assert_eq!(runs.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn scoped_approval_expires() {
        let security = SecurityContext::default();
        let args = serde_json::json!({"target": "scoped-ttl.example"});
        security.grant_scoped_approval("exploit", "hydra", &args, std::time::Duration::from_millis(0));
        assert!(!security.has_scoped_approval("exploit", "hydra", &args));
    }

    #[test]
    fn credential_tools_need_exploit_and_credential_use() {
        let cats = approval_categories_for_tool("hydra");
        assert!(cats.contains(&ApprovalCategory::Exploit));
        assert!(cats.contains(&ApprovalCategory::CredentialUse));
        assert!(approval_categories_for_tool("dig").is_empty());
    }

    #[test]
    fn category_ids_match_cli_flag_strings() {
        assert_eq!(ApprovalCategory::CredentialUse.as_str(), "credential_use");
        assert_eq!(ApprovalCategory::DestructiveTest.as_str(), "destructive_test");
    }
}

#[cfg(test)]
mod sandbox_policy_tests {
    use super::sandbox_refuses;

    #[test]
    fn refuses_only_when_unenforced_and_not_opted_in() {
        // Linux (enforced) → never refuses, regardless of opt-in.
        assert!(!sandbox_refuses(true, false));
        assert!(!sandbox_refuses(true, true));
        // Non-Linux without opt-in → refuse (the security-correct default).
        assert!(sandbox_refuses(false, false));
        // Non-Linux with explicit opt-in → allowed (unsafe, operator's choice).
        assert!(!sandbox_refuses(false, true));
    }
}
#[cfg(test)]
mod submission_gate_tests {
    use super::*;
    use hivecyber_tools::{EngagementPolicy, SecurityContext};

    fn security(policy: Option<EngagementPolicy>) -> SecurityContext {
        SecurityContext { engagement_policy: policy.map(Arc::new), ..Default::default() }
    }
    fn policy(autonomous: bool) -> EngagementPolicy {
        let mut p = EngagementPolicy { program: "acme".into(), ..Default::default() };
        p.ai_policy.autonomous_submission_allowed = autonomous;
        p
    }

    #[test]
    fn blocks_submission_tools_unless_allowed_or_approved() {
        let s = security(Some(policy(false)));
        for name in ["bugcrowd_submit_finding", "mcp__bugcrowd__bugcrowd_submit_finding", "Submit_Report"] {
            let reason = submission_gate(&s, name).expect(name);
            assert!(reason.contains("acme") && reason.contains("--approve-human submit_report"));
        }
        // Borradores y otras tools no se tocan.
        for name in ["bugcrowd_save_finding_draft", "nmap", "browser_submit_form", "finding_record"] {
            assert!(submission_gate(&s, name).is_none(), "{name}");
        }
        // Aprobacion explicita del operador.
        s.grant_human_approval(SUBMIT_APPROVAL);
        assert!(submission_gate(&s, "bugcrowd_submit_finding").is_none());
        // Programa que permite envio autonomo.
        assert!(submission_gate(&security(Some(policy(true))), "bugcrowd_submit_finding").is_none());
        // Sin politica cargada no hay gate (como el resto de gates de politica).
        assert!(submission_gate(&security(None), "bugcrowd_submit_finding").is_none());
    }
}

#[cfg(test)]
mod automated_scan_gate_tests {
    use super::*;
    use hivecyber_tools::engagement::ProhibitedActivity;
    use hivecyber_tools::{EngagementPolicy, SecurityContext};

    fn sec(prohibit: bool) -> SecurityContext {
        let mut p = EngagementPolicy { program: "acme".into(), ..Default::default() };
        if prohibit { p.prohibited = vec![ProhibitedActivity::AutomatedScanning]; }
        SecurityContext { engagement_policy: Some(Arc::new(p)), ..Default::default() }
    }

    #[test]
    fn blocks_bruteforce_tools_only_when_policy_prohibits_scanning() {
        assert!(automated_scan_gate(&sec(true), "ffuf").is_some());
        assert!(automated_scan_gate(&sec(true), "feroxbuster").is_some());
        assert!(automated_scan_gate(&sec(true), "web_fetch").is_none());
        assert!(automated_scan_gate(&sec(false), "ffuf").is_none());
        assert!(automated_scan_gate(&SecurityContext::default(), "ffuf").is_none());
    }
}
