//! Store de artefactos (capturas, volcados de tráfico, evidencia): archivos con
//! integridad verificable. Cada artefacto guarda sha256 y tamaño; `inspect` los
//! recalcula, así que un archivo alterado en disco se detecta.
//!
//! Invariantes:
//!  * Directorio 0700 y archivo 0600 (puede contener datos de usuarios del programa).
//!  * El texto se guarda con secretos redactados (`findings::redact_secrets`).
//!  * El nombre en disco lo genera el store (uuid): el nombre dado por el llamador
//!    solo es metadato, nunca una ruta.
//!  * Caducan (`expires_at`); `expire` borra el binario y deja el registro.

use anyhow::{anyhow, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};

use crate::store::HiveDb;

pub const COL_ARTIFACTS: &str = "artifacts";
/// Retención por defecto: 30 días.
pub const DEFAULT_TTL_SECS: i64 = 30 * 24 * 3600;
/// Tamaño máximo por artefacto.
pub const MAX_BYTES: usize = 25 * 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Artifact {
    pub id: String,
    pub name: String,
    pub mime_type: String,
    pub size: u64,
    pub sha256: String,
    pub path: String,
    pub owner: String,
    pub program: String,
    pub created_at: String,
    pub expires_at: String,
    /// `active` | `expired`
    pub status: String,
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes).iter().map(|b| format!("{b:02x}")).collect()
}

/// MIME por los bytes (no por lo que declare el llamador).
pub fn sniff_mime(bytes: &[u8]) -> &'static str {
    if bytes.starts_with(b"\x89PNG\r\n\x1a\n") {
        "image/png"
    } else if bytes.starts_with(b"\xff\xd8\xff") {
        "image/jpeg"
    } else if bytes.starts_with(b"%PDF-") {
        "application/pdf"
    } else if std::str::from_utf8(bytes).is_ok() && !bytes.contains(&0) {
        "text/plain"
    } else {
        "application/octet-stream"
    }
}

fn ext_for(mime: &str) -> &'static str {
    match mime {
        "image/png" => "png",
        "image/jpeg" => "jpg",
        "application/pdf" => "pdf",
        "text/plain" => "txt",
        _ => "bin",
    }
}

#[cfg(unix)]
fn restrict(path: &Path, mode: u32) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
}
#[cfg(not(unix))]
fn restrict(_: &Path, _: u32) -> std::io::Result<()> {
    Ok(())
}

/// Crea un archivo que desde el primer momento solo puede leer su dueño. Falla si ya existe.
pub fn write_private(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let mut f = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(path)?;
        f.write_all(bytes)
    }
    #[cfg(not(unix))]
    {
        std::fs::write(path, bytes)
    }
}

/// Guarda `bytes` como artefacto. Texto ⇒ redactado antes de calcular el hash.
pub async fn create(
    db: &HiveDb,
    home: &Path,
    name: &str,
    bytes: &[u8],
    owner: &str,
    program: &str,
    ttl_secs: Option<i64>,
) -> Result<Artifact> {
    create_with(db, home, name, bytes, owner, program, ttl_secs, true).await
}

/// Como `create`, pero `redact=false` guarda el texto tal cual. Solo para contenido
/// estructurado (p. ej. JSONL) cuyos campos el llamador YA redactó: la redacción por
/// regex sobre el documento serializado rompería el JSON.
pub async fn create_with(
    db: &HiveDb,
    home: &Path,
    name: &str,
    bytes: &[u8],
    owner: &str,
    program: &str,
    ttl_secs: Option<i64>,
    redact: bool,
) -> Result<Artifact> {
    if bytes.len() > MAX_BYTES {
        return Err(anyhow!("artefacto demasiado grande ({} bytes, máx {MAX_BYTES})", bytes.len()));
    }
    let mime = sniff_mime(bytes);
    let stored: Vec<u8> = if redact && mime == "text/plain" {
        crate::findings::redact_secrets(&String::from_utf8_lossy(bytes)).into_bytes()
    } else {
        bytes.to_vec()
    };
    let now = chrono::Utc::now();
    let id = uuid::Uuid::new_v4().to_string();
    let dir = home.join("artifacts").join(now.format("%Y-%m-%d").to_string());
    std::fs::create_dir_all(&dir)?;
    restrict(home.join("artifacts").as_path(), 0o700)?;
    restrict(&dir, 0o700)?;
    let path = dir.join(format!("{id}.{}", ext_for(mime)));
    write_private(&path, &stored)?;
    let a = Artifact {
        id: id.clone(),
        name: name.chars().filter(|c| !c.is_control()).take(200).collect(),
        mime_type: mime.into(),
        size: stored.len() as u64,
        sha256: sha256_hex(&stored),
        path: path.display().to_string(),
        owner: owner.into(),
        program: program.into(),
        created_at: now.to_rfc3339(),
        expires_at: (now + chrono::Duration::seconds(ttl_secs.unwrap_or(DEFAULT_TTL_SECS))).to_rfc3339(),
        status: "active".into(),
    };
    db.insert(COL_ARTIFACTS, &id, serde_json::to_value(&a)?).await?;
    Ok(a)
}

pub async fn get(db: &HiveDb, id: &str) -> Option<Artifact> {
    serde_json::from_value(db.get(COL_ARTIFACTS, id).await?).ok()
}

pub async fn list(db: &HiveDb) -> Vec<Artifact> {
    let mut v: Vec<Artifact> = db
        .list(COL_ARTIFACTS)
        .await
        .into_iter()
        .filter_map(|(_, d)| serde_json::from_value(d).ok())
        .collect();
    v.sort_by(|a, b| b.created_at.cmp(&a.created_at));
    v
}

fn is_expired(a: &Artifact) -> bool {
    a.status != "active"
        || chrono::DateTime::parse_from_rfc3339(&a.expires_at).map_or(true, |t| t < chrono::Utc::now())
}

/// Verifica existencia, caducidad, tamaño y sha256 del archivo en disco.
pub async fn inspect(db: &HiveDb, id: &str) -> Value {
    let Some(a) = get(db, id).await else {
        return json!({ "ok": false, "error": "artifact not found" });
    };
    if is_expired(&a) {
        return json!({ "ok": false, "id": a.id, "error": "artifact expired" });
    }
    let bytes = match std::fs::read(&a.path) {
        Ok(b) => b,
        Err(_) => return json!({ "ok": false, "id": a.id, "error": "artifact binary is missing" }),
    };
    let actual = sha256_hex(&bytes);
    let matches = actual == a.sha256 && bytes.len() as u64 == a.size;
    json!({
        "ok": matches,
        "id": a.id,
        "name": a.name,
        "mime_type": a.mime_type,
        "size": bytes.len(),
        "sha256": actual,
        "sha256_matches": actual == a.sha256,
        "expires_at": a.expires_at,
        "error": if matches { Value::Null } else { json!("artifact integrity check failed") },
    })
}

/// Bytes de un artefacto vigente y sin alterar (para servirlo).
pub async fn read_verified(db: &HiveDb, id: &str) -> Result<(Artifact, PathBuf)> {
    let a = get(db, id).await.ok_or_else(|| anyhow!("artifact not found"))?;
    let r = inspect(db, id).await;
    if r["ok"] != true {
        return Err(anyhow!(r["error"].as_str().unwrap_or("artifact unavailable").to_string()));
    }
    let p = PathBuf::from(&a.path);
    Ok((a, p))
}

/// Borra los binarios vencidos y marca el registro `expired`.
pub async fn expire(db: &HiveDb) -> usize {
    let mut n = 0;
    for a in list(db).await {
        if a.status == "active" && is_expired(&a) {
            let _ = std::fs::remove_file(&a.path);
            let mut v = serde_json::to_value(&a).unwrap_or_default();
            v["status"] = json!("expired");
            let _ = db.insert(COL_ARTIFACTS, &a.id, v).await;
            n += 1;
        }
    }
    n
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn create_inspect_detects_tampering_and_expiry() {
        let dir = tempfile::tempdir().unwrap();
        let db = HiveDb::open(dir.path()).await.unwrap();
        let a = create(&db, dir.path(), "nota.txt", b"hola mundo", "op", "prog", None).await.unwrap();
        assert_eq!(a.mime_type, "text/plain");
        assert_eq!(inspect(&db, &a.id).await["ok"], true);

        std::fs::write(&a.path, b"alterado").unwrap();
        let r = inspect(&db, &a.id).await;
        assert_eq!(r["ok"], false);
        assert_eq!(r["sha256_matches"], false);

        let b = create(&db, dir.path(), "x", b"abc", "op", "p", Some(-5)).await.unwrap();
        assert_eq!(inspect(&db, &b.id).await["error"], "artifact expired");
        assert_eq!(expire(&db).await, 1);
        assert!(!Path::new(&b.path).exists());
        assert_eq!(inspect(&db, "no-existe").await["ok"], false);
    }

    #[tokio::test]
    async fn text_is_redacted_and_file_is_private() {
        let dir = tempfile::tempdir().unwrap();
        let db = HiveDb::open(dir.path()).await.unwrap();
        let a = create(&db, dir.path(), "r.txt", b"Authorization: Bearer abc123\npassword=hunter2", "op", "p", None).await.unwrap();
        let body = std::fs::read_to_string(&a.path).unwrap();
        assert!(!body.contains("hunter2"), "{body}");
        assert!(body.contains("[REDACTED]"));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(std::fs::metadata(&a.path).unwrap().permissions().mode() & 0o777, 0o600);
            let d = Path::new(&a.path).parent().unwrap();
            assert_eq!(std::fs::metadata(d).unwrap().permissions().mode() & 0o777, 0o700);
        }
    }

    #[tokio::test]
    async fn create_with_no_redact_keeps_json_valid() {
        let dir = tempfile::tempdir().unwrap();
        let db = HiveDb::open(dir.path()).await.unwrap();
        let line = serde_json::json!({"b": "password=[REDACTED]", "n": 1}).to_string();
        let a = create_with(&db, dir.path(), "t.jsonl", line.as_bytes(), "op", "p", None, false).await.unwrap();
        let back: Value = serde_json::from_str(&std::fs::read_to_string(&a.path).unwrap()).unwrap();
        assert_eq!(back["n"], 1);
    }

    #[test]
    fn mime_comes_from_bytes() {
        assert_eq!(sniff_mime(b"\x89PNG\r\n\x1a\nxxxx"), "image/png");
        assert_eq!(sniff_mime(b"%PDF-1.7"), "application/pdf");
        assert_eq!(sniff_mime(&[0, 1, 2, 255]), "application/octet-stream");
    }
}
