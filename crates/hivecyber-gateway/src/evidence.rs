//! Evidencia: lista/descarga de artefactos y captura de tráfico del navegador.
//!
//! Reglas:
//!  * Todo exige el token Bearer. Los artefactos se sirven siempre como descarga
//!    (`attachment` + `nosniff`) y solo si el sha256 en disco coincide.
//!  * El tráfico se filtra con la EngagementPolicy activa (host, ruta, método y ventana
//!    horaria): lo que queda fuera de alcance se cuenta y se DESCARTA, no se guarda.
//!  * Cabeceras de credenciales se guardan como `[redacted]`; los cuerpos se truncan
//!    a 256 KiB y solo se aceptan si son texto. El volcado es un artefacto JSONL con
//!    permisos 0600; nunca se devuelve al chat ni a los agentes.

use axum::body::Body;
use axum::extract::{Path, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::Response;
use axum::Json;
use hivecyber_core::artifacts;
use hivecyber_core::security::audit;
use serde::Deserialize;
use serde_json::{json, Map, Value};

use crate::routes::ApiResult;
use crate::state::Shared;

fn err(code: StatusCode, msg: impl ToString) -> (StatusCode, Json<Value>) {
    (code, Json(json!({ "error": msg.to_string() })))
}

pub async fn list_artifacts(State(s): State<Shared>) -> ApiResult {
    let v: Vec<Value> = artifacts::list(&s.db)
        .await
        .into_iter()
        .map(|a| json!({
            "id": a.id, "name": a.name, "mime_type": a.mime_type, "size": a.size,
            "sha256": a.sha256, "owner": a.owner, "program": a.program,
            "created_at": a.created_at, "expires_at": a.expires_at, "status": a.status,
        }))
        .collect();
    Ok(Json(json!(v)))
}

pub async fn inspect_artifact(State(s): State<Shared>, Path(id): Path<String>) -> ApiResult {
    Ok(Json(artifacts::inspect(&s.db, &id).await))
}

/// Descarga con ETag fuerte (= sha256): una recarga sin cambios responde 304.
pub async fn download_artifact(
    State(s): State<Shared>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<Response, (StatusCode, Json<Value>)> {
    let (a, path) = artifacts::read_verified(&s.db, &id)
        .await
        .map_err(|e| err(StatusCode::NOT_FOUND, e))?;
    let etag = format!("\"{}\"", a.sha256);
    if headers
        .get(header::IF_NONE_MATCH)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.split(',').any(|t| t.trim() == etag))
    {
        return Ok(Response::builder().status(StatusCode::NOT_MODIFIED).header(header::ETAG, etag).body(Body::empty()).unwrap());
    }
    let bytes = tokio::fs::read(&path).await.map_err(|e| err(StatusCode::NOT_FOUND, e))?;
    let fname: String = a.name.chars().map(|c| if c.is_ascii_alphanumeric() || c == '.' || c == '-' || c == '_' { c } else { '_' }).collect();
    Ok(Response::builder()
        .header(header::CONTENT_TYPE, a.mime_type)
        .header(header::ETAG, etag)
        .header(header::CACHE_CONTROL, "private, max-age=3600")
        .header(header::X_CONTENT_TYPE_OPTIONS, "nosniff")
        .header(header::CONTENT_DISPOSITION, format!("attachment; filename=\"{fname}\""))
        .body(Body::from(bytes))
        .unwrap())
}

// ---- tráfico del navegador -----------------------------------------------------------

const MAX_ENTRIES: usize = 50;
const MAX_BODY: usize = 256 * 1024;
const SENSITIVE_HEADERS: [&str; 6] = ["authorization", "proxy-authorization", "cookie", "set-cookie", "x-api-key", "x-auth-token"];

#[derive(Deserialize)]
pub struct IngestBody {
    pub entries: Vec<Entry>,
}

#[derive(Deserialize)]
pub struct Entry {
    pub method: String,
    pub url: String,
    pub status: Option<u16>,
    #[serde(default)]
    pub request_headers: Map<String, Value>,
    #[serde(default)]
    pub response_headers: Map<String, Value>,
    pub request_body: Option<String>,
    pub response_body: Option<String>,
}

fn clean_headers(h: &Map<String, Value>) -> Value {
    Value::Object(
        h.iter()
            .map(|(k, v)| {
                let lk = k.to_ascii_lowercase();
                let v = if SENSITIVE_HEADERS.contains(&lk.as_str()) {
                    json!("[redacted]")
                } else {
                    json!(hivecyber_core::findings::redact_secrets(v.as_str().unwrap_or("")))
                };
                (k.clone(), v)
            })
            .collect(),
    )
}

fn clean_body(b: &Option<String>) -> Value {
    match b {
        None => Value::Null,
        Some(t) if t.contains('\0') => json!("[binario omitido]"),
        Some(t) => {
            let cut: String = t.chars().take(MAX_BODY).collect();
            json!(hivecyber_core::findings::redact_secrets(&cut))
        }
    }
}

pub async fn ingest_traffic(State(s): State<Shared>, Json(b): Json<IngestBody>) -> ApiResult {
    if b.entries.is_empty() || b.entries.len() > MAX_ENTRIES {
        return Err(err(StatusCode::UNPROCESSABLE_ENTITY, format!("el lote debe tener entre 1 y {MAX_ENTRIES} entradas")));
    }
    let rt = s.runtime().await;
    let Some(policy) = rt.security.engagement_policy.clone() else {
        return Err(err(StatusCode::CONFLICT, "no hay EngagementPolicy activa: no se captura tráfico sin alcance"));
    };
    if !policy.is_within_window(chrono::Utc::now()) {
        return Err(err(StatusCode::FORBIDDEN, "fuera de la ventana horaria autorizada"));
    }
    let (mut kept, mut dropped) = (Vec::new(), 0usize);
    for e in &b.entries {
        let allowed = reqwest::Url::parse(&e.url)
            .ok()
            .filter(|u| matches!(u.scheme(), "http" | "https"))
            .and_then(|u| {
                let port = u.port_or_known_default()?;
                u.host_str().map(|h| (format!("{h}:{port}"), u.path().to_string()))
            })
            .is_some_and(|(host, path)| policy.request_allowed(&host, &path, &e.method.to_ascii_uppercase()).is_ok());
        if !allowed {
            dropped += 1;
            continue;
        }
        kept.push(json!({
            "method": e.method.to_ascii_uppercase(),
            "url": hivecyber_core::findings::redact_secrets(&e.url),
            "status": e.status,
            "request_headers": clean_headers(&e.request_headers),
            "response_headers": clean_headers(&e.response_headers),
            "request_body": clean_body(&e.request_body),
            "response_body": clean_body(&e.response_body),
        }));
    }
    let mut artifact_id = Value::Null;
    if !kept.is_empty() {
        let jsonl = kept.iter().map(|v| v.to_string()).collect::<Vec<_>>().join("\n");
        let a = artifacts::create_with(
            &s.db,
            std::path::Path::new(&s.config.home_dir),
            "traffic.jsonl",
            jsonl.as_bytes(),
            &s.flags.operator_id,
            &policy.program,
            None,
            false, // los campos ya van redactados; una 2ª pasada rompería el JSONL
        )
        .await
        .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, e))?;
        artifact_id = json!(a.id);
    }
    let _ = audit::append_audit(
        &s.db,
        "traffic_ingest",
        &format!("kept={} dropped={}", kept.len(), dropped),
        "gateway",
        "",
        &s.flags.operator_id,
    )
    .await;
    Ok(Json(json!({ "accepted": kept.len(), "dropped_out_of_scope": dropped, "artifact_id": artifact_id })))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn credential_headers_are_redacted() {
        let mut h = Map::new();
        h.insert("Authorization".into(), json!("Bearer abc"));
        h.insert("Cookie".into(), json!("sid=1"));
        h.insert("Accept".into(), json!("text/html"));
        let c = clean_headers(&h);
        assert_eq!(c["Authorization"], "[redacted]");
        assert_eq!(c["Cookie"], "[redacted]");
        assert_eq!(c["Accept"], "text/html");
    }

    #[test]
    fn bodies_are_truncated_and_binary_dropped() {
        let big = Some("a".repeat(MAX_BODY + 10));
        assert_eq!(clean_body(&big).as_str().unwrap().chars().count(), MAX_BODY);
        assert_eq!(clean_body(&Some("a\0b".into())), json!("[binario omitido]"));
        assert!(clean_body(&Some("password=hunter2".into())).as_str().unwrap().contains("[REDACTED]"));
    }
}

#[cfg(test)]
mod jsonl_tests {
    #[test]
    fn cleaned_entries_stay_valid_json_lines() {
        let line = serde_json::json!({"response_body": super::clean_body(&Some("password=hunter2".into())), "n": 1}).to_string();
        let v: serde_json::Value = serde_json::from_str(&line).unwrap();
        assert_eq!(v["n"], 1);
    }
}
