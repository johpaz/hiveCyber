//! Transporte stdio contra un servidor MCP mínimo en `sh`: entorno, versión y llamadas perdidas.
#![cfg(unix)]

use hivecyber_mcp::McpClientManager;
use serde_json::json;

/// `$1` = versión que habla; `$2` = fichero donde anota cada `tools/call` recibida.
const SERVER: &str = r#"
while IFS= read -r line; do
  id=$(printf '%s' "$line" | sed -n 's/.*"id":\([0-9]*\).*/\1/p')
  case "$line" in
    *'"initialize"'*) r='{"protocolVersion":"'$1'","capabilities":{"tools":{}},"serverInfo":{"name":"m","version":"1"}}';;
    *'"tools/list"'*) r='{"tools":[{"name":"env","inputSchema":{"type":"object"}},{"name":"die","inputSchema":{"type":"object"}},{"name":"fail","inputSchema":{"type":"object"}}]}';;
    *'"tools/call"'*)
      echo x >> "$2"
      case "$line" in
        *'"name":"die"'*) exit 0;;
        *'"name":"fail"'*) r='{"content":[{"type":"text","text":"mal"}],"isError":true}';;
        *) r='{"content":[{"type":"text","text":"'"secreto=$MCP_TEST_SECRETO declarado=$DECLARADA ref=$REF"'"}]}';;
      esac;;
    *) continue;;
  esac
  printf '{"jsonrpc":"2.0","id":%s,"result":%s}\n' "$id" "$r"
done
"#;

fn manager(version: &str, log: &std::path::Path, env: serde_json::Value) -> McpClientManager {
    let mut mgr = McpClientManager::new();
    let cfg = json!({"transport":"stdio","command":"sh","args":["-c",SERVER,"mcp",version,log],"env":env});
    mgr.register("s", serde_json::from_value(cfg).unwrap());
    mgr
}

#[tokio::test]
async fn only_declared_env_reaches_the_server_and_old_versions_connect() {
    std::env::set_var("MCP_TEST_SECRETO", "clave-del-gateway");
    let log = tempfile::NamedTempFile::new().unwrap();
    let mut mgr = manager("2024-11-05", log.path(), json!({"DECLARADA":"si","REF":"${MCP_TEST_SECRETO}"}));
    mgr.connect_server("s").await.unwrap();
    let r = mgr.call_tool("s", "env", &serde_json::Value::Null).await.unwrap();
    assert_eq!(r["content"][0]["text"], "secreto= declarado=si ref=clave-del-gateway");
    // El error de una tool llega con la forma MCP de siempre.
    let r = mgr.call_tool("s", "fail", &json!({})).await.unwrap();
    assert_eq!((&r["isError"], &r["content"][0]["text"]), (&json!(true), &json!("mal")));
}

#[tokio::test]
async fn missing_declared_variable_is_named() {
    let log = tempfile::NamedTempFile::new().unwrap();
    let mut mgr = manager("2025-11-25", log.path(), json!({"X":"${MCP_TEST_NO_EXISTE}"}));
    let e = format!("{:#}", mgr.connect_server("s").await.unwrap_err());
    assert!(e.contains("MCP_TEST_NO_EXISTE"), "{e}");
}

/// Una llamada cuya respuesta se pierde no se repite; la siguiente reconecta sola.
#[tokio::test]
async fn lost_call_is_not_replayed_and_next_call_reconnects() {
    let log = tempfile::NamedTempFile::new().unwrap();
    let calls = || std::fs::read_to_string(log.path()).unwrap().lines().count();
    let mut mgr = manager("2025-11-25", log.path(), json!({}));
    mgr.connect_server("s").await.unwrap();
    let e = format!("{:#}", mgr.call_tool("s", "die", &json!({})).await.unwrap_err());
    assert!(e.contains("No se repitió"), "{e}");
    assert_eq!(calls(), 1);
    assert_eq!(mgr.list_servers()[0].status, "lost");
    mgr.call_tool("s", "env", &json!({})).await.unwrap();
    assert_eq!(calls(), 2);
    assert_eq!(mgr.list_servers()[0].status, "connected");
    mgr.disconnect_server("s").await.unwrap();
    assert!(mgr.call_tool("s", "env", &json!({})).await.is_err());
}
