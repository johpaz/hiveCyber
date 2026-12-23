//! Gestión desde el panel: hallazgos (revisión humana) y alta/baja de skills y
//! servidores MCP. Todo exige el token Bearer y queda en el audit chain.
//!
//! Reglas de seguridad:
//!  * Revisión de hallazgos = la misma `human_review` que usa la CLI (exige pasos de
//!    reproducción para ready/submitted/accepted). El reporte es solo un borrador local.
//!  * Un MCP nuevo nace DESACTIVADO; activarlo es un paso aparte. Un MCP `stdio` ejecuta
//!    un comando del host, así que solo se admite si el gateway arrancó con `--allow-cli-exec`.
//!  * Solo se pueden quitar skills «managed»; las incluidas (bundled) no se tocan.
//!  * Los cambios de MCP se aplican en caliente al manager compartido (valen desde el
//!    siguiente turno); las skills ya se sincronizan al añadirlas o quitarlas.

use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::Json;
use hivecyber_core::findings::{human_review, render_report, Finding, FindingStatus};
use hivecyber_core::security::audit;
use hivecyber_core::store::collections::{COL_FINDINGS, COL_MCP_SERVERS, COL_SKILLS};
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::HashMap;

use crate::routes::ApiResult;
use crate::state::Shared;

fn err(code: StatusCode, msg: impl ToString) -> (StatusCode, Json<Value>) {
    (code, Json(json!({ "error": msg.to_string() })))
}

/// Nombres de skill/MCP: sin separadores de ruta ni caracteres raros.
pub fn valid_name(n: &str) -> bool {
    !n.is_empty()
        && n.len() <= 64
        && n.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        && !n.starts_with('-')
}

// ---- hallazgos ----------------------------------------------------------------------

#[derive(Deserialize)]
pub struct FindingsQ {
    pub status: Option<String>,
}

pub async fn list_findings(State(s): State<Shared>, Query(q): Query<FindingsQ>) -> ApiResult {
    let want = match q.status.as_deref() {
        Some(st) => Some(
            FindingStatus::parse(st).ok_or_else(|| err(StatusCode::UNPROCESSABLE_ENTITY, format!("status inválido '{st}'")))?,
        ),
        None => None,
    };
    let mut all: Vec<Finding> = s
        .db
        .list(COL_FINDINGS)
        .await
        .into_iter()
        .filter_map(|(_, v)| serde_json::from_value(v).ok())
        .filter(|f: &Finding| want.map_or(true, |w| f.status == w))
        .collect();
    all.sort_by(|a, b| b.created_at.cmp(&a.created_at));
    Ok(Json(serde_json::to_value(all).unwrap_or(Value::Null)))
}

pub async fn get_finding(State(s): State<Shared>, Path(id): Path<String>) -> ApiResult {
    s.db.get(COL_FINDINGS, &id)
        .await
        .map(Json)
        .ok_or_else(|| err(StatusCode::NOT_FOUND, format!("finding '{id}' no existe")))
}

#[derive(Deserialize)]
pub struct ReviewBody {
    pub status: String,
    pub note: Option<String>,
}

pub async fn review_finding(State(s): State<Shared>, Path(id): Path<String>, Json(b): Json<ReviewBody>) -> ApiResult {
    let to = FindingStatus::parse(&b.status)
        .ok_or_else(|| err(StatusCode::UNPROCESSABLE_ENTITY, format!("status inválido '{}'", b.status)))?;
    if b.note.as_deref().map_or(0, |n| n.len()) > 4096 {
        return Err(err(StatusCode::UNPROCESSABLE_ENTITY, "nota demasiado larga"));
    }
    if s.db.get(COL_FINDINGS, &id).await.is_none() {
        return Err(err(StatusCode::NOT_FOUND, format!("finding '{id}' no existe")));
    }
    let f = human_review(&s.db, &id, to, b.note)
        .await
        .map_err(|e| err(StatusCode::UNPROCESSABLE_ENTITY, e))?;
    let _ = audit::append_audit(&s.db, "finding_review", &format!("{id}->{}", b.status), "gateway", "", &s.flags.operator_id).await;
    Ok(Json(serde_json::to_value(f).unwrap_or(Value::Null)))
}

/// Borrador Markdown del reporte. Nunca se envía a ninguna plataforma desde aquí.
pub async fn finding_report(State(s): State<Shared>, Path(id): Path<String>) -> ApiResult {
    let doc = s
        .db
        .get(COL_FINDINGS, &id)
        .await
        .ok_or_else(|| err(StatusCode::NOT_FOUND, format!("finding '{id}' no existe")))?;
    let f: Finding = serde_json::from_value(doc).map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, e))?;
    let rt = s.runtime().await;
    let disclose = rt
        .security
        .engagement_policy
        .as_ref()
        .map(|p| p.ai_policy.disclosure_required)
        .unwrap_or(true);
    Ok(Json(json!({ "markdown": render_report(&f, disclose) })))
}

// ---- skills -------------------------------------------------------------------------

#[derive(Deserialize)]
pub struct SkillAddBody {
    /// Directorio local con SKILL.md (o el propio SKILL.md).
    pub path: String,
}

fn copy_dir(src: &std::path::Path, dest: &std::path::Path) -> std::io::Result<()> {
    std::fs::create_dir_all(dest)?;
    for entry in std::fs::read_dir(src)? {
        let entry = entry?;
        let ty = entry.file_type()?; // un symlink no es ni file ni dir aquí: se omite
        let (from, to) = (entry.path(), dest.join(entry.file_name()));
        if ty.is_dir() {
            copy_dir(&from, &to)?;
        } else if ty.is_file() {
            std::fs::copy(&from, &to)?;
        }
    }
    Ok(())
}

pub async fn add_skill(State(s): State<Shared>, Json(b): Json<SkillAddBody>) -> ApiResult {
    let path = std::path::PathBuf::from(&b.path);
    if !path.is_absolute() {
        return Err(err(StatusCode::UNPROCESSABLE_ENTITY, "la ruta debe ser absoluta"));
    }
    let src = if path.is_file() { path.parent().map(|p| p.to_path_buf()).unwrap_or(path.clone()) } else { path };
    let src = src.canonicalize().map_err(|e| err(StatusCode::UNPROCESSABLE_ENTITY, format!("ruta inválida: {e}")))?;
    if !src.join("SKILL.md").is_file() {
        return Err(err(StatusCode::UNPROCESSABLE_ENTITY, format!("no hay SKILL.md en {}", src.display())));
    }
    let name = src
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .filter(|n| valid_name(n))
        .ok_or_else(|| err(StatusCode::UNPROCESSABLE_ENTITY, "nombre de skill inválido (solo letras, números, - y _)"))?;
    let managed = std::path::PathBuf::from(&s.config.skills.managed_dir);
    let dest = managed.join(&name);
    if dest.exists() {
        return Err(err(StatusCode::CONFLICT, format!("la skill '{name}' ya existe; quítala antes")));
    }
    copy_dir(&src, &dest).map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, e))?;
    hivecyber_core::bootstrap::sync_skills_to_db(&s.db, &s.config).await;
    let _ = audit::append_audit(&s.db, "skill_add", &name, "gateway", "", &s.flags.operator_id).await;
    Ok(Json(json!({ "ok": true, "name": name, "dest": dest.display().to_string() })))
}

pub async fn delete_skill(State(s): State<Shared>, Path(name): Path<String>) -> ApiResult {
    if !valid_name(&name) {
        return Err(err(StatusCode::UNPROCESSABLE_ENTITY, "nombre inválido"));
    }
    let dest = std::path::PathBuf::from(&s.config.skills.managed_dir).join(&name);
    if !dest.is_dir() {
        return Err(err(StatusCode::NOT_FOUND, format!("'{name}' no es una skill gestionada (las incluidas no se pueden quitar)")));
    }
    std::fs::remove_dir_all(&dest).map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, e))?;
    let _ = s.db.delete(COL_SKILLS, &name).await;
    let _ = audit::append_audit(&s.db, "skill_remove", &name, "gateway", "", &s.flags.operator_id).await;
    Ok(Json(json!({ "ok": true })))
}

// ---- MCP ----------------------------------------------------------------------------

/// Aplica el cambio al manager en vivo (si el gateway tiene MCP) y devuelve el estado.
async fn hot_apply(s: &Shared, name: &str) -> Value {
    let Some(mcp) = s.runtime().await.mcp.clone() else {
        return json!({ "applied": false, "restart_required": true });
    };
    let doc = s.db.get(COL_MCP_SERVERS, name).await;
    let status = hivecyber_core::agent::mcp_integration::apply_server(&mcp, name, doc).await;
    json!({ "applied": true, "restart_required": false, "status": status })
}

#[derive(Deserialize)]
pub struct McpAddBody {
    pub name: String,
    pub transport: String,
    pub command: Option<String>,
    pub args: Option<Vec<String>>,
    pub url: Option<String>,
    #[serde(default)]
    pub env: HashMap<String, String>,
    #[serde(default)]
    pub headers: HashMap<String, String>,
}

pub async fn add_mcp(State(s): State<Shared>, Json(b): Json<McpAddBody>) -> ApiResult {
    if !valid_name(&b.name) {
        return Err(err(StatusCode::UNPROCESSABLE_ENTITY, "nombre inválido (solo letras, números, - y _)"));
    }
    if s.db.get(COL_MCP_SERVERS, &b.name).await.is_some() {
        return Err(err(StatusCode::CONFLICT, format!("'{}' ya está registrado", b.name)));
    }
    match b.transport.as_str() {
        "stdio" => {
            if !s.flags.allow_cli_exec {
                return Err(err(StatusCode::FORBIDDEN, "un MCP stdio ejecuta un comando del host: arranca el gateway con --allow-cli-exec para permitirlo"));
            }
            if b.command.as_deref().map_or(true, |c| c.trim().is_empty()) {
                return Err(err(StatusCode::UNPROCESSABLE_ENTITY, "stdio requiere command"));
            }
        }
        "sse" | "http" | "streamable-http" | "ws" | "wss" | "websocket" => {
            let u = b.url.as_deref().unwrap_or("");
            if !(u.starts_with("http://") || u.starts_with("https://") || u.starts_with("ws://") || u.starts_with("wss://")) {
                return Err(err(StatusCode::UNPROCESSABLE_ENTITY, "url inválida (http/https/ws/wss)"));
            }
        }
        other => return Err(err(StatusCode::UNPROCESSABLE_ENTITY, format!("transporte '{other}' no soportado"))),
    }
    let mut doc = json!({
        "enabled": false, // nace desactivado: activarlo es un paso aparte y auditado
        "transport": b.transport,
        "env": b.env,
        "headers": b.headers,
    });
    if let Some(c) = b.command { doc["command"] = json!(c); }
    if let Some(a) = b.args { doc["args"] = json!(a); }
    if let Some(u) = b.url { doc["url"] = json!(u); }
    s.db.insert(COL_MCP_SERVERS, &b.name, doc).await.map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, e))?;
    let _ = audit::append_audit(&s.db, "mcp_add", &b.name, "gateway", "", &s.flags.operator_id).await;
    // Nace desactivado: no se conecta nada hasta que el operador lo active.
    Ok(Json(json!({ "ok": true, "enabled": false, "restart_required": false })))
}

async fn set_mcp_enabled(s: &Shared, name: &str, enabled: bool) -> ApiResult {
    let Some(mut doc) = s.db.get(COL_MCP_SERVERS, name).await else {
        return Err(err(StatusCode::NOT_FOUND, format!("MCP '{name}' no existe")));
    };
    if enabled && doc["transport"] == "stdio" && !s.flags.allow_cli_exec {
        return Err(err(StatusCode::FORBIDDEN, "activar un MCP stdio exige --allow-cli-exec"));
    }
    doc["enabled"] = json!(enabled);
    s.db.insert(COL_MCP_SERVERS, name, doc).await.map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, e))?;
    let action = if enabled { "mcp_enable" } else { "mcp_disable" };
    let _ = audit::append_audit(&s.db, action, name, "gateway", "", &s.flags.operator_id).await;
    let applied = hot_apply(s, name).await;
    Ok(Json(json!({ "ok": true, "enabled": enabled, "apply": applied })))
}

pub async fn enable_mcp(State(s): State<Shared>, Path(name): Path<String>) -> ApiResult {
    set_mcp_enabled(&s, &name, true).await
}
pub async fn disable_mcp(State(s): State<Shared>, Path(name): Path<String>) -> ApiResult {
    set_mcp_enabled(&s, &name, false).await
}

pub async fn delete_mcp(State(s): State<Shared>, Path(name): Path<String>) -> ApiResult {
    if s.db.get(COL_MCP_SERVERS, &name).await.is_none() {
        return Err(err(StatusCode::NOT_FOUND, format!("MCP '{name}' no existe")));
    }
    s.db.delete(COL_MCP_SERVERS, &name).await.map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, e))?;
    let _ = audit::append_audit(&s.db, "mcp_remove", &name, "gateway", "", &s.flags.operator_id).await;
    let applied = hot_apply(&s, &name).await; // sin documento ⇒ solo desconecta
    Ok(Json(json!({ "ok": true, "apply": applied })))
}

#[cfg(test)]
mod tests {
    use super::valid_name;

    #[test]
    fn names_reject_path_tricks() {
        assert!(valid_name("my-skill_2"));
        assert!(!valid_name(""));
        assert!(!valid_name("../etc"));
        assert!(!valid_name("a/b"));
        assert!(!valid_name("-rf"));
        assert!(!valid_name("a b"));
    }
}
