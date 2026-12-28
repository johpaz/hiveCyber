use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::Arc;

use crate::base;
use crate::recon;
use crate::engagement::EngagementPolicy;

#[derive(Debug, Clone, Default)]
pub struct SecurityContext {
    pub unsafe_mode: bool,
    pub allowlist_hosts: Vec<String>,
    pub operator_id: String,
    pub engagement_policy: Option<Arc<EngagementPolicy>>,
    pub human_approvals: Arc<std::sync::Mutex<std::collections::HashSet<String>>>,
    pub allow_cli_exec: bool,
    /// Per-task/per-session scratch directory (`$HIVECYBER_HOME/scratch/<task_id>/`
    /// or `.../scratch/<thread_id>/`). Tools that need a default working
    /// directory (e.g. `cli_exec`'s `cwd`) fall back to this instead of the
    /// process's own cwd, so sandboxed-worker calls land in the calling
    /// task's scratch space rather than the fresh worker process's `$HOME`.
    pub task_root: Option<std::path::PathBuf>,
}

/// Process-global per-(program, host) last-request timestamps for rate limiting,
/// shared across every in-process tool and SecurityContext — so all scanners
/// together cannot exceed a target's configured rate. (Sandboxed exploit tools
/// run in a separate worker process; a cross-process limiter would need shared
/// IPC state, out of scope here.)
fn rate_limiter() -> &'static std::sync::Mutex<std::collections::HashMap<String, std::time::Instant>> {
    static LIMITER: std::sync::OnceLock<
        std::sync::Mutex<std::collections::HashMap<String, std::time::Instant>>,
    > = std::sync::OnceLock::new();
    LIMITER.get_or_init(|| std::sync::Mutex::new(std::collections::HashMap::new()))
}

impl SecurityContext {
    /// Scope check para recon pasivo/ligero: igual que `validate_target` pero SIN
    /// exigir `--unsafe-mode` (reservado a tools ofensivas). Con política:
    /// regla + exclusiones + ventana horaria + rate limit; sin política: allowlist.
    pub fn check_scope(&self, target: &str) -> Result<(), String> {
        if let Some(ref policy) = self.engagement_policy {
            let outcome = policy.target_allowed(target);
            if outcome.excluded {
                return Err(format!("target '{}' excluded by engagement policy", target));
            }
            if outcome.rule.is_none() {
                return Err(format!("target '{}' not in engagement policy allowlist", target));
            }
            if !policy.is_within_window(chrono::Utc::now()) {
                return Err(format!(
                    "fuera de la ventana horaria autorizada del programa '{}'",
                    policy.program
                ));
            }
            if let Some(rps) = policy.rate_limit_for(target) {
                self.check_rate_limit(&policy.program, target, rps)?;
            }
            return Ok(());
        }
        if validate_target_in_allowlist(target, &self.allowlist_hosts) {
            Ok(())
        } else {
            Err(format!("target '{}' not in allowlist — use --allowlist-hosts", target))
        }
    }

    pub fn validate_target(&self, target: &str) -> Result<(), String> {
        if !self.unsafe_mode {
            return Err(format!(
                "unsafe_mode disabled — target '{}' requires --unsafe flag",
                target
            ));
        }
        if let Some(ref policy) = self.engagement_policy {
            let outcome = policy.target_allowed(target);
            if outcome.excluded {
                return Err(format!("target '{}' excluded by engagement policy", target));
            }
            if outcome.rule.is_none() {
                return Err(format!(
                    "target '{}' not in engagement policy allowlist (targets={})",
                    target,
                    policy.targets.len()
                ));
            }
            // Operating window (e.g. "solo fuera de horario laboral").
            if !policy.is_within_window(chrono::Utc::now()) {
                return Err(format!(
                    "fuera de la ventana horaria autorizada del programa '{}'",
                    policy.program
                ));
            }
            // Per-target rate limit shared across in-process tools.
            if let Some(rps) = policy.rate_limit_for(target) {
                self.check_rate_limit(&policy.program, target, rps)?;
            }
            return Ok(());
        }
        if !validate_target_in_allowlist(target, &self.allowlist_hosts) {
            return Err(format!(
                "target '{}' not in allowlist (len={}) — use --allowlist-hosts",
                target,
                self.allowlist_hosts.len()
            ));
        }
        Ok(())
    }

    /// Scope check for web tools (no `unsafe_mode` requirement: they only issue
    /// the HTTP method the policy allows). With an active EngagementPolicy the
    /// host must match a target rule, not be excluded, be inside the operating
    /// window, and the path and method must be allowed by the rule. `rate` also applies
    /// the per-target rate limit. Without a policy: the allowlist (if any).
    pub fn check_web_scope(&self, url: &str, method: &str, rate: bool) -> Result<(), String> {
        if let Some(ref policy) = self.engagement_policy {
            let outcome = policy.target_allowed(url);
            if outcome.excluded {
                return Err(format!("target '{}' excluded by engagement policy", url));
            }
            let Some(rule) = outcome.rule else {
                return Err(format!("target '{}' not in engagement policy allowlist", url));
            };
            if !rule.methods.is_empty() && !rule.methods.iter().any(|m| m.eq_ignore_ascii_case(method) || (method.eq_ignore_ascii_case("HEAD") && m.eq_ignore_ascii_case("GET"))) {
                return Err(format!("method {} not allowed for '{}' by engagement policy", method, url));
            }
            // Un host suelto (`target`/`host` de una tool MCP) no trae ruta que comprobar.
            if let Ok(parsed) = reqwest::Url::parse(url) {
                if parsed.has_host() && !crate::engagement::EngagementPolicy::path_allowed(rule, parsed.path()) {
                    return Err(format!("path '{}' not allowed for '{}' by engagement policy", parsed.path(), url));
                }
            }
            if !policy.is_within_window(chrono::Utc::now()) {
                return Err(format!("fuera de la ventana horaria autorizada del programa '{}'", policy.program));
            }
            if rate {
                if let Some(rps) = rule.rate_limit_rps {
                    self.check_rate_limit(&policy.program, url, rps)?;
                }
            }
            return Ok(());
        }
        if !self.allowlist_hosts.is_empty() && !validate_target_in_allowlist(url, &self.allowlist_hosts) {
            return Err(format!("target '{}' not in allowlist", url));
        }
        Ok(())
    }

    /// Program-mandated headers for outgoing web requests.
    pub fn required_headers(&self) -> Vec<(String, String)> {
        self.engagement_policy
            .as_ref()
            .map(|p| p.required_headers.iter().map(|(k, v)| (k.clone(), v.clone())).collect())
            .unwrap_or_default()
    }

    /// `check_web_scope` that waits (up to ~10 s) for the rate limiter instead of
    /// failing, so parallel tool calls are paced rather than rejected.
    pub async fn admit_web(&self, url: &str, method: &str) -> Result<(), String> {
        let mut tries = 0;
        loop {
            match self.check_web_scope(url, method, true) {
                Err(e) if e.starts_with("rate limit") && tries < 12 => {
                    tries += 1;
                    tokio::time::sleep(std::time::Duration::from_millis(900)).await;
                }
                other => return other,
            }
        }
    }

    /// Cookie header for a named session profile, read from
    /// `$HIVECYBER_HOME/sessions/<name>.json` (`{"hosts":[..],"cookie":".."}`, 0600).
    /// Never logged. Only returned for hosts listed in the profile AND in scope.
    pub fn session_cookie(&self, name: &str, url: &str) -> Result<String, String> {
        let doc = self.session_profile(name, url, "GET")?;
        doc["cookie"].as_str().map(String::from).ok_or_else(|| "session has no cookie".into())
    }

    /// Cabeceras para escribir con una sesión: la cookie y las `headers` opcionales del perfil
    /// (p. ej. `X-CSRF-Token`). Mismas reglas que la cookie.
    pub fn session_write_headers(&self, name: &str, url: &str, method: &str) -> Result<Vec<(String, String)>, String> {
        let doc = self.session_profile(name, url, method)?;
        let mut out: Vec<(String, String)> = doc["cookie"].as_str().map(|c| ("cookie".to_string(), c.to_string())).into_iter().collect();
        if let Some(extra) = doc["headers"].as_object() {
            out.extend(extra.iter().filter_map(|(k, v)| Some((k.clone(), v.as_str()?.to_string()))));
        }
        if out.is_empty() {
            return Err(format!("session '{name}' has no cookie or headers"));
        }
        Ok(out)
    }

    /// Nombres (nunca el contenido) de los perfiles de sesión que valen para el host de `url`.
    pub fn sessions_for(&self, url: &str, method: &str) -> Vec<String> {
        let home = std::env::var("HIVECYBER_HOME").unwrap_or_else(|_| format!("{}/.hivecyber", std::env::var("HOME").unwrap_or_default()));
        let Ok(dir) = std::fs::read_dir(std::path::Path::new(&home).join("sessions")) else { return vec![] };
        let mut names: Vec<String> = dir
            .filter_map(|e| e.ok()?.path().file_stem()?.to_str().map(String::from))
            .filter(|n| self.session_profile(n, url, method).is_ok())
            .collect();
        names.sort();
        names
    }

    fn session_profile(&self, name: &str, url: &str, method: &str) -> Result<serde_json::Value, String> {
        if name.is_empty() || !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-') {
            return Err("invalid session name".into());
        }
        self.check_web_scope(url, method, false)?;
        let home = std::env::var("HIVECYBER_HOME").unwrap_or_else(|_| {
            format!("{}/.hivecyber", std::env::var("HOME").unwrap_or_default())
        });
        let path = std::path::Path::new(&home).join("sessions").join(format!("{name}.json"));
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path)
                .map_err(|_| format!("session '{name}' not found"))?
                .permissions()
                .mode();
            if mode & 0o077 != 0 {
                return Err(format!("session file for '{name}' must be chmod 600"));
            }
        }
        let doc: serde_json::Value = serde_json::from_str(
            &std::fs::read_to_string(&path).map_err(|_| format!("session '{name}' unreadable"))?,
        )
        .map_err(|_| format!("session '{name}' is not valid JSON"))?;
        let host = crate::engagement::normalize_host(url);
        let listed = doc["hosts"]
            .as_array()
            .map(|a| a.iter().filter_map(|h| h.as_str()).any(|h| crate::engagement::normalize_host(h) == host))
            .unwrap_or(false);
        if !listed {
            return Err(format!("session '{name}' is not authorised for host '{host}'"));
        }
        Ok(doc)
    }

    /// Enforce a minimum interval (`1/rps`) between requests to a given
    /// (program, host). Fail-closed: exceeding the rate is rejected rather than
    /// queued, so agents never flood a bug-bounty target. Records the request
    /// time on success.
    pub(crate) fn check_rate_limit(&self, program: &str, target: &str, rps: f64) -> Result<(), String> {
        if rps <= 0.0 {
            return Ok(());
        }
        let min_interval = std::time::Duration::from_secs_f64(1.0 / rps);
        let key = format!("{}::{}", program, crate::engagement::normalize_host(target));
        let now = std::time::Instant::now();
        let mut map = rate_limiter()
            .lock()
            .map_err(|_| "rate limiter lock poisoned".to_string())?;
        if let Some(&last) = map.get(&key) {
            if now.duration_since(last) < min_interval {
                return Err(format!(
                    "rate limit excedido para '{}' (máx {} req/s del programa)",
                    target, rps
                ));
            }
        }
        map.insert(key.clone(), now);
        drop(map);
        // Entre procesos (daemon + run, workers): lock de archivo en
        // `$HIVECYBER_HOME/state`. Fail-closed si no se puede leer/escribir.
        if let Some(dir) = crate::shared_state::state_dir() {
            crate::shared_state::file_rate_check(&dir, &key, min_interval)?;
        }
        Ok(())
    }

    /// Rate limit del programa para un destino, aplicado por el ORQUESTADOR
    /// (usado antes de despachar tools sandboxeadas: en el worker el limitador
    /// en memoria nace vacío en cada llamada y nunca limitaría).
    pub fn check_policy_rate(&self, target: &str) -> Result<(), String> {
        if let Some(ref policy) = self.engagement_policy {
            if let Some(rps) = policy.rate_limit_for(target) {
                return self.check_rate_limit(&policy.program, target, rps);
            }
        }
        Ok(())
    }

    pub fn grant_human_approval(&self, category: &str) {
        self.human_approvals
            .lock()
            .expect("human_approvals lock")
            .insert(category.to_string());
    }

    pub fn has_human_approval(&self, category: &str) -> bool {
        self.human_approvals
            .lock()
            .expect("human_approvals lock")
            .contains(category)
    }

    /// Aprobación del operador para UNA llamada concreta (herramienta + argumentos),
    /// de un solo uso y con caducidad. Sustituye a la concesión por categoría para
    /// todo el proceso que usaba el gateway.
    pub fn grant_scoped_approval(
        &self,
        category: &str,
        tool: &str,
        args: &serde_json::Value,
        ttl: std::time::Duration,
    ) {
        let mut g = scoped_approvals().lock().expect("scoped_approvals lock");
        let now = std::time::Instant::now();
        g.retain(|a| a.expires_at > now);
        g.push(ScopedApproval {
            category: category.to_string(),
            tool: tool.to_string(),
            args_hash: args_hash(args),
            expires_at: now + ttl,
        });
    }

    /// ¿Hay una aprobación vigente para esta categoría y esta llamada exacta?
    pub fn has_scoped_approval(&self, category: &str, tool: &str, args: &serde_json::Value) -> bool {
        let h = args_hash(args);
        let now = std::time::Instant::now();
        scoped_approvals()
            .lock()
            .expect("scoped_approvals lock")
            .iter()
            .any(|a| a.expires_at > now && a.category == category && a.tool == tool && a.args_hash == h)
    }

    /// Consume (un solo uso) las aprobaciones vigentes de esta llamada exacta.
    pub fn consume_scoped_approvals(&self, tool: &str, args: &serde_json::Value) {
        let h = args_hash(args);
        let now = std::time::Instant::now();
        scoped_approvals()
            .lock()
            .expect("scoped_approvals lock")
            .retain(|a| a.expires_at > now && !(a.tool == tool && a.args_hash == h));
    }

    /// Descarta todas las aprobaciones acotadas (al activar otra política).
    pub fn clear_scoped_approvals() {
        scoped_approvals().lock().expect("scoped_approvals lock").clear();
    }
}

struct ScopedApproval {
    category: String,
    tool: String,
    args_hash: u64,
    expires_at: std::time::Instant,
}

fn scoped_approvals() -> &'static std::sync::Mutex<Vec<ScopedApproval>> {
    static S: std::sync::OnceLock<std::sync::Mutex<Vec<ScopedApproval>>> = std::sync::OnceLock::new();
    S.get_or_init(|| std::sync::Mutex::new(Vec::new()))
}

/// Hash estable dentro del proceso de los argumentos (serde_json ordena las claves).
pub fn args_hash(args: &serde_json::Value) -> u64 {
    use std::hash::{Hash, Hasher};
    let mut h = std::collections::hash_map::DefaultHasher::new();
    args.to_string().hash(&mut h);
    h.finish()
}

fn validate_target_in_allowlist(target: &str, allowlist: &[String]) -> bool {
    if allowlist.is_empty() {
        return false;
    }
    let norm = crate::engagement::normalize_host(target);
    if norm.is_empty() {
        return false;
    }
    for entry in allowlist {
        if entry.contains('/') {
            if let Some((net, bits)) = entry.split_once('/') {
                let net_norm = crate::engagement::normalize_host(net);
                if let Ok(prefix) = net_norm.parse::<std::net::IpAddr>() {
                    if let Ok(mask_len) = bits.parse::<u32>() {
                        if let Ok(ip) = norm.parse::<std::net::IpAddr>() {
                            if ip_in_cidr(ip, prefix, mask_len) {
                                return true;
                            }
                        }
                    }
                }
            }
        } else {
            let entry_norm = crate::engagement::normalize_host(entry);
            if entry_norm == norm || norm.ends_with(format!(".{}", entry_norm).as_str()) {
                return true;
            }
        }
    }
    false
}

fn ip_in_cidr(ip: std::net::IpAddr, prefix: std::net::IpAddr, mask_len: u32) -> bool {
    let max_bits = match (&ip, &prefix) {
        (std::net::IpAddr::V4(_), std::net::IpAddr::V4(_)) => 32,
        (std::net::IpAddr::V6(_), std::net::IpAddr::V6(_)) => 128,
        _ => return false,
    };
    if mask_len > max_bits {
        return false;
    }
    match (ip, prefix, max_bits) {
        (std::net::IpAddr::V4(ip4), std::net::IpAddr::V4(net4), 32) => {
            let ip_int = u32::from(ip4);
            let net_int = u32::from(net4);
            let mask = if mask_len == 0 { 0 } else { !0u32 << (32 - mask_len) };
            (ip_int & mask) == net_int
        }
        (std::net::IpAddr::V6(ip6), std::net::IpAddr::V6(net6), 128) => {
            let ip_bytes = ip6.octets();
            let net_bytes = net6.octets();
            let full_bytes = (mask_len / 8) as usize;
            let remaining_bits = mask_len % 8;
            if full_bytes > 0 && ip_bytes[..full_bytes] != net_bytes[..full_bytes] {
                return false;
            }
            if remaining_bits > 0 {
                let mask = !0u8 << (8 - remaining_bits);
                if (ip_bytes[full_bytes] & mask) != (net_bytes[full_bytes] & mask) {
                    return false;
                }
            }
            true
        }
        _ => false,
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum ToolCategory {
    Base,
    Recon,
    Vulns,
    Exploit,
    Forensics,
    Web,
}

#[derive(Debug, Clone, PartialEq)]
pub enum Isolation {
    None,
    Sandbox,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ToolSchema {
    #[serde(rename = "type")]
    pub schema_type: String,
    pub properties: HashMap<String, serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub required: Option<Vec<String>>,
}

#[async_trait]
pub trait Tool: Send + Sync {
    fn name(&self) -> &str;
    fn description(&self) -> &str;
    fn category(&self) -> ToolCategory;
    fn parameters(&self) -> ToolSchema;
    fn main_thread_only(&self) -> bool {
        false
    }
    fn isolation(&self) -> Isolation {
        Isolation::None
    }
    async fn execute(&self, params: serde_json::Value) -> anyhow::Result<serde_json::Value>;
}

pub struct ToolRegistry {
    tools: HashMap<String, std::sync::Arc<dyn Tool>>,
}

impl ToolRegistry {
    pub fn new() -> Self {
        ToolRegistry {
            tools: HashMap::new(),
        }
    }

    pub fn register(&mut self, tool: std::sync::Arc<dyn Tool>) {
        self.tools.insert(tool.name().to_string(), tool);
    }

    pub fn get(&self, name: &str) -> Option<&std::sync::Arc<dyn Tool>> {
        self.tools.get(name)
    }

    pub fn all(&self) -> Vec<&std::sync::Arc<dyn Tool>> {
        let mut tools: Vec<&std::sync::Arc<dyn Tool>> = self.tools.values().collect();
        tools.sort_by(|a, b| a.name().cmp(b.name()));
        tools
    }

    pub fn names(&self) -> Vec<String> {
        self.tools.keys().cloned().collect()
    }

    pub fn filter_by_allowlist(&self, allowlist: &[String]) -> Vec<String> {
        let mut result = Vec::new();
        for pattern in allowlist {
            if pattern.contains('*') {
                let prefix = pattern.trim_end_matches('*');
                for name in self.tools.keys() {
                    if name.starts_with(prefix) {
                        result.push(name.clone());
                    }
                }
            } else if self.tools.contains_key(pattern) {
                result.push(pattern.clone());
            }
        }
        result
    }

    pub fn create_all() -> Self {
        Self::create_with_security(Arc::new(SecurityContext::default()))
    }

    pub fn create_with_security(security: Arc<SecurityContext>) -> Self {
        let mut reg = Self::new();

        let sec = security.clone();
        let base_tools: Vec<std::sync::Arc<dyn Tool>> = vec![
            std::sync::Arc::new(base::FsRead::new(sec.clone())),
            std::sync::Arc::new(base::FsWrite::new(sec.clone())),
            std::sync::Arc::new(base::FsEdit::new(sec.clone())),
            std::sync::Arc::new(base::FsGlob::new(sec.clone())),
            std::sync::Arc::new(base::FsExists::new(sec.clone())),
            std::sync::Arc::new(base::FsList::new(sec.clone())),
            std::sync::Arc::new(base::FsDelete::new(sec.clone())),
            std::sync::Arc::new(base::WebFetch::new(sec.clone())),
            std::sync::Arc::new(base::WebHead::new(sec.clone())),
            std::sync::Arc::new(base::WebRequest::new(sec.clone())),
            std::sync::Arc::new(base::WebSearch),
            std::sync::Arc::new(base::CliExec::new(sec.clone())),
        ];
        for tool in base_tools {
            reg.register(tool);
        }

        let recon_tools: Vec<std::sync::Arc<dyn Tool>> = vec![
            std::sync::Arc::new(recon::Nmap::new(sec.clone())),
            std::sync::Arc::new(recon::Dig),
            std::sync::Arc::new(recon::Whois),
            std::sync::Arc::new(recon::TheHarvester),
            std::sync::Arc::new(recon::Shodan),
            std::sync::Arc::new(recon::ReconNg::new(sec.clone())),
            // Modern ProjectDiscovery-style asset/web surface discovery.
            std::sync::Arc::new(recon::Subfinder::new(sec.clone())),
            std::sync::Arc::new(recon::Dnsx::new(sec.clone())),
            std::sync::Arc::new(recon::Httpx::new(sec.clone())),
            std::sync::Arc::new(recon::Katana::new(sec.clone())),
            std::sync::Arc::new(recon::Gau::new(sec.clone())),
            // Content/parameter discovery (web_pentester).
            std::sync::Arc::new(recon::Ffuf::new(sec.clone())),
            std::sync::Arc::new(recon::Feroxbuster::new(sec.clone())),
            std::sync::Arc::new(recon::Arjun::new(sec.clone())),
        ];
        for tool in recon_tools {
            reg.register(tool);
        }

        // `webrecon` solo aporta lo que `recon` no define (jsluice, trufflehog…):
        // en un choque de nombre gana la implementación ya registrada, para no
        // pisar en silencio las tools de `recon` (con sus propios tests).
        for tool in crate::webrecon::create_all(sec.clone()) {
            if reg.get(tool.name()).is_none() {
                reg.register(tool);
            }
        }
        for tool in crate::vulns::create_all(sec.clone()) {
            reg.register(tool);
        }
        for tool in crate::exploit::create_all(sec.clone()) {
            reg.register(tool);
        }
        for tool in crate::forensics::create_all() {
            reg.register(tool);
        }
        // Browser automation is provided by the Obscura MCP server (registered
        // via `hivecyber mcp add obscura ...`, see docker/egress-entrypoint.sh),
        // not a native tool — it needs to run inside this process's own
        // container boundary, not shell out to a host-level daemon. See
        // agent/mcp_integration.rs's native-tools-win collision rule: as long
        // as no native tool is registered under these names, Obscura's
        // `browser_navigate`/`browser_click`/etc. proxy in cleanly.
        for tool in crate::office::create_all() {
            reg.register(tool);
        }

        reg
    }

    pub fn create_coordinator_registry() -> Self {
        Self::create_all()
    }
}

impl Default for ToolRegistry {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod webrecon_overlap_tests {
    use super::*;

    #[test]
    fn webrecon_does_not_shadow_recon_tools_but_adds_missing_ones() {
        let reg = ToolRegistry::create_with_security(std::sync::Arc::new(SecurityContext::default()));
        // Los nombres duplicados siguen siendo los de `recon` (categoría Recon/Web).
        for n in ["subfinder", "httpx", "katana", "gau"] {
            let t = reg.get(n).unwrap_or_else(|| panic!("{n} falta"));
            assert_eq!(t.category(), ToolCategory::Recon, "{n} debe ser el de recon");
        }
        // Lo que `recon` no tiene sí llega desde `webrecon`.
        assert!(reg.get("jsluice").is_some());
        assert!(reg.get("trufflehog").is_some());
    }
}
