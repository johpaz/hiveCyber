//! E2E de evidencia contra el binario real: captura de tráfico acotada al alcance,
//! redacción de credenciales, artefacto íntegro (sha256/ETag/304), permisos y autenticación.
mod common;
use common::start_gateway;
use serde_json::{json, Value};

#[tokio::test]
async fn traffic_is_scoped_redacted_and_served_with_integrity() {
    let tmp = tempfile::tempdir().unwrap();
    let policy = tmp.path().join("policy.yaml");
    std::fs::write(&policy, "program: e2e\ntargets:\n  - host: juice.test\n    methods: [GET]\n").unwrap();
    let gw = start_gateway(&policy).await;
    let base = format!("http://127.0.0.1:{}", gw.port);
    let http = reqwest::Client::new();

    // Sin token: 401 en todo lo de evidencia.
    for path in ["/api/artifacts", "/api/artifacts/x"] {
        assert_eq!(http.get(format!("{base}{path}")).send().await.unwrap().status(), 401);
    }
    assert_eq!(http.post(format!("{base}/api/traffic/ingest")).json(&json!({"entries":[]})).send().await.unwrap().status(), 401);

    // Lote de 1 dentro de alcance + 1 host ajeno + 1 método no permitido.
    let body = json!({"entries":[
        {"method":"GET","url":"https://juice.test/rest/products?token=abc123","status":200,
         "request_headers":{"Authorization":"Bearer SECRETO","Cookie":"sid=9","Accept":"text/html"},
         "response_body":"password=hunter2"},
        {"method":"GET","url":"https://otro.example/x","status":200},
        {"method":"POST","url":"https://juice.test/login","status":200}]});
    let r: Value = http.post(format!("{base}/api/traffic/ingest")).bearer_auth(&gw.token).json(&body).send().await.unwrap().json().await.unwrap();
    assert_eq!(r["accepted"], 1);
    assert_eq!(r["dropped_out_of_scope"], 2);
    let id = r["artifact_id"].as_str().unwrap().to_string();

    // Lote vacío o demasiado grande: 422.
    assert_eq!(http.post(format!("{base}/api/traffic/ingest")).bearer_auth(&gw.token).json(&json!({"entries":[]})).send().await.unwrap().status(), 422);
    let big: Vec<Value> = (0..51).map(|_| json!({"method":"GET","url":"https://juice.test/"})).collect();
    assert_eq!(http.post(format!("{base}/api/traffic/ingest")).bearer_auth(&gw.token).json(&json!({"entries":big})).send().await.unwrap().status(), 422);

    // Integridad verificada y descarga con cabeceras seguras.
    let ins: Value = http.get(format!("{base}/api/artifacts/{id}/inspect")).bearer_auth(&gw.token).send().await.unwrap().json().await.unwrap();
    assert_eq!(ins["ok"], true);
    let dl = http.get(format!("{base}/api/artifacts/{id}")).bearer_auth(&gw.token).send().await.unwrap();
    assert_eq!(dl.status(), 200);
    let etag = dl.headers()["etag"].to_str().unwrap().to_string();
    assert_eq!(dl.headers()["x-content-type-options"], "nosniff");
    assert!(dl.headers()["content-disposition"].to_str().unwrap().starts_with("attachment"));
    let text = dl.text().await.unwrap();
    for secret in ["SECRETO", "sid=9", "hunter2", "abc123"] {
        assert!(!text.contains(secret), "{secret} no debe guardarse: {text}");
    }
    let line: Value = serde_json::from_str(text.trim()).expect("el JSONL sigue siendo JSON válido");
    assert_eq!(line["request_headers"]["Authorization"], "[redacted]");
    assert_eq!(line["request_headers"]["Accept"], "text/html");
    assert_eq!(http.get(format!("{base}/api/artifacts/{id}")).bearer_auth(&gw.token).header("if-none-match", &etag).send().await.unwrap().status(), 304);

    // Permisos en disco: archivo 0600 y directorio 0700 (puede contener datos de usuarios del programa).
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = |p: &std::path::Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        let root = gw.home().join("artifacts");
        assert_eq!(mode(&root), 0o700);
        let day = std::fs::read_dir(&root).unwrap().next().unwrap().unwrap().path();
        assert_eq!(mode(&day), 0o700);
        let file = std::fs::read_dir(&day).unwrap().next().unwrap().unwrap().path();
        assert_eq!(mode(&file), 0o600);
    }

    // El audit chain sigue íntegro tras las operaciones.
    let v: Value = http.get(format!("{base}/api/audit/verify")).bearer_auth(&gw.token).send().await.unwrap().json().await.unwrap();
    assert_eq!(v["verified"], true);
}

#[tokio::test]
async fn out_of_scope_traffic_never_reaches_disk() {
    // Contrato: si TODO el lote queda fuera de alcance no se crea ningún artefacto.
    let tmp = tempfile::tempdir().unwrap();
    let policy = tmp.path().join("policy.yaml");
    std::fs::write(&policy, "program: e2e\ntargets:\n  - host: juice.test\n").unwrap();
    let gw = start_gateway(&policy).await;
    let base = format!("http://127.0.0.1:{}", gw.port);
    let http = reqwest::Client::new();
    let r: Value = http
        .post(format!("{base}/api/traffic/ingest"))
        .bearer_auth(&gw.token)
        .json(&json!({"entries":[{"method":"GET","url":"https://fuera.example/","status":200}]}))
        .send().await.unwrap().json().await.unwrap();
    assert_eq!(r["accepted"], 0);
    assert!(r["artifact_id"].is_null(), "nada fuera de alcance debe llegar a disco");
    let list: Vec<Value> = http.get(format!("{base}/api/artifacts")).bearer_auth(&gw.token).send().await.unwrap().json().await.unwrap();
    assert!(list.is_empty());
}
