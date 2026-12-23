//! Cliente MCP. stdio, streamable HTTP y HTTP+SSE clásico van por el SDK de Hive
//! (`hive-agent-core`); WebSocket, que el SDK no cubre, se mantiene aquí.

use anyhow::{anyhow, bail, Context, Result};
use hive_agent_core::mcp::McpClient;
use hive_agent_core::Error as SdkError;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::Arc;
use tokio::sync::Mutex;
use tracing::info;

/// De la más nueva a la más vieja. El SDK exige que el servidor acepte justo la versión pedida, así
/// que se baja de versión solo si el servidor contesta con otra.
const PROTOCOL_VERSIONS: [&str; 4] = ["2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"];
/// Tope de una llamada: el mismo que el resto de tools.
const CALL_TIMEOUT_MS: u64 = 300_000;
/// Tope de la conexión. Holgado: `npx` puede descargar el servidor al arrancar.
const CONNECT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(120);
/// Además del entorno mínimo del SDK (PATH, HOME, temporales): idioma y carpetas de usuario de
/// Windows. Nada secreto; lo demás se declara en `env`.
const INHERITED_ENV: [&str; 8] = [
    "LANG", "LC_ALL", "TZ", "USERPROFILE", "APPDATA", "LOCALAPPDATA", "ProgramFiles", "ProgramData",
];

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct McpServerConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    pub transport: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub command: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub args: Option<Vec<String>>,
    #[serde(default)]
    pub env: HashMap<String, String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    #[serde(default)]
    pub headers: HashMap<String, String>,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct McpConfig {
    pub servers: HashMap<String, McpServerConfig>,
}

#[derive(Debug, Clone)]
pub struct McpTool {
    pub name: String,
    pub description: String,
    pub parameters: serde_json::Value,
    pub server_name: String,
}

#[derive(Debug, Clone)]
pub struct McpServerState {
    pub name: String,
    pub config: McpServerConfig,
    pub status: String,
    pub tools: Vec<McpTool>,
    pub last_error: Option<String>,
    /// How many times we have reconnected this server (drives backoff).
    pub reconnect_attempts: u32,
}

/// Persistent WebSocket transport. JSON-RPC messages are text frames; the reply
/// is the next text frame carrying a JSON-RPC object (notifications without an
/// id are skipped when waiting for a response).
type WsStream = tokio_tungstenite::WebSocketStream<
    tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
>;

struct WsConnection {
    write: Mutex<futures::stream::SplitSink<WsStream, tokio_tungstenite::tungstenite::Message>>,
    read: Mutex<futures::stream::SplitStream<WsStream>>,
}

enum Transport {
    Sdk(Arc<McpClient>),
    Ws(Arc<WsConnection>),
}

/// Valor de `env` declarado: `${NOMBRE}` toma la variable del proceso de hiveCyber, para no tener
/// que guardar un secreto en la base de datos. Cualquier otro valor va tal cual.
fn declared_env(value: &str) -> Result<String> {
    match value.strip_prefix("${").and_then(|v| v.strip_suffix('}')) {
        Some(name) => std::env::var(name)
            .map_err(|_| anyhow!("la variable {name}, declarada en env, no está definida")),
        None => Ok(value.to_string()),
    }
}

fn stdio_config(config: &McpServerConfig) -> Result<Value> {
    let command = config
        .command
        .as_deref()
        .ok_or_else(|| anyhow!("stdio transport requires command"))?;
    let mut env: HashMap<String, String> = INHERITED_ENV
        .iter()
        .filter_map(|k| Some((k.to_string(), std::env::var(k).ok()?)))
        .collect();
    for (key, value) in &config.env {
        env.insert(key.clone(), declared_env(value)?);
    }
    Ok(json!({
        "transport": "stdio",
        "command": command,
        "args": config.args.clone().unwrap_or_default(),
        "env": env,
    }))
}

fn http_config(config: &McpServerConfig, transport: &str) -> Result<Value> {
    let url = config
        .url
        .as_deref()
        .ok_or_else(|| anyhow!("{transport} transport requires url"))?;
    Ok(json!({"transport": transport, "url": url, "headers": config.headers}))
}

async fn connect_sdk(mut config: Value) -> Result<Arc<McpClient>> {
    config["timeout_ms"] = json!(CALL_TIMEOUT_MS);
    let mut last = None;
    for version in PROTOCOL_VERSIONS {
        config["protocol_version"] = json!(version);
        let text = config.to_string();
        let attempt = tokio::time::timeout(CONNECT_TIMEOUT, McpClient::connect_json(&text))
            .await
            .map_err(|_| anyhow!("el servidor MCP no respondió en {} s", CONNECT_TIMEOUT.as_secs()))?;
        match attempt {
            Ok(client) => return Ok(client),
            Err(SdkError::Mcp(reason)) if reason.contains("negotiation is incompatible") => {
                last = Some(SdkError::Mcp(reason));
            }
            Err(error) => return Err(error.into()),
        }
    }
    Err(last.expect("al menos una versión").into())
}

/// `sse` es el nombre histórico en hiveCyber para streamable HTTP; muchos servidores con esa
/// etiqueta hablan el HTTP+SSE clásico. Se prueba primero el actual y después el clásico.
async fn connect_sse(config: &McpServerConfig) -> Result<Arc<McpClient>> {
    let streamable = match connect_sdk(http_config(config, "http")?).await {
        Ok(client) => return Ok(client),
        Err(error) => error,
    };
    connect_sdk(http_config(config, "sse")?)
        .await
        .map_err(|classic| anyhow!("streamable HTTP: {streamable}; SSE clásico: {classic}"))
}

pub struct McpClientManager {
    servers: HashMap<String, McpServerState>,
    conns: HashMap<String, Transport>,
    /// Ids de las llamadas por WebSocket (el SDK lleva los suyos).
    req_id: u64,
}

impl McpClientManager {
    pub fn new() -> Self {
        McpClientManager {
            servers: HashMap::new(),
            conns: HashMap::new(),
            req_id: 0,
        }
    }

    pub fn register(&mut self, name: &str, config: McpServerConfig) {
        self.servers.insert(
            name.to_string(),
            McpServerState {
                name: name.to_string(),
                config,
                status: "disconnected".into(),
                tools: Vec::new(),
                last_error: None,
                reconnect_attempts: 0,
            },
        );
    }

    pub async fn connect_server(&mut self, name: &str) -> Result<()> {
        let config = self
            .servers
            .get(name)
            .ok_or_else(|| anyhow::anyhow!("server not registered: {}", name))?
            .config
            .clone();

        match config.transport.as_str() {
            "stdio" => {
                let command = config.command.clone().unwrap_or_default();
                info!("MCP server '{}' connecting via stdio: {}", name, command);
                let client = connect_sdk(stdio_config(&config)?)
                    .await
                    .with_context(|| format!("mcp stdio '{command}'"))?;
                return self.connected(name, client);
            }
            transport @ ("sse" | "http" | "streamable-http") => {
                info!("MCP server '{}' connecting via {}", name, transport);
                let client = if transport == "sse" {
                    connect_sse(&config).await?
                } else {
                    connect_sdk(http_config(&config, "http")?).await?
                };
                return self.connected(name, client);
            }
            "ws" | "wss" | "websocket" => {
                use futures::StreamExt;
                use tokio_tungstenite::tungstenite::client::IntoClientRequest;

                let url = config
                    .url
                    .clone()
                    .ok_or_else(|| anyhow::anyhow!("websocket transport requires url"))?;
                info!("MCP server '{}' connecting via websocket: {}", name, url);

                // El binario enlaza dos motores de rustls (ring aquí, aws-lc por el SDK de Hive) y
                // tungstenite entra en pánico si nadie elige. Err = ya había uno elegido.
                let _ = rustls::crypto::ring::default_provider().install_default();

                let mut request = url
                    .into_client_request()
                    .with_context(|| format!("invalid ws url: {}", name))?;
                for (k, v) in &config.headers {
                    if let (Ok(hn), Ok(hv)) = (
                        k.parse::<tokio_tungstenite::tungstenite::http::header::HeaderName>(),
                        v.parse::<tokio_tungstenite::tungstenite::http::header::HeaderValue>(),
                    ) {
                        request.headers_mut().insert(hn, hv);
                    }
                }

                let (stream, _resp) = tokio_tungstenite::connect_async(request)
                    .await
                    .with_context(|| format!("ws connect {}", name))?;
                let (write, read) = stream.split();
                let conn = WsConnection {
                    write: Mutex::new(write),
                    read: Mutex::new(read),
                };
                self.conns
                    .insert(name.to_string(), Transport::Ws(Arc::new(conn)));
            }
            other => {
                if let Some(state) = self.servers.get_mut(name) {
                    state.status = "error".into();
                    state.last_error = Some(format!("unsupported transport: {}", other));
                }
                return Err(anyhow::anyhow!("unsupported MCP transport: {}", other));
            }
        }

        // Solo WebSocket llega aquí: el SDK ya hizo el saludo y el catálogo de los demás.
        if let Some(state) = self.servers.get_mut(name) {
            state.status = "connecting".into();
            state.last_error = None;
        }

        let init_req = serde_json::json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2024-11-05",
                "capabilities": {},
                "clientInfo": {"name": "hivecyber", "version": "0.1.0"},
            }
        });
        let _ = self.send_jsonrpc(name, &init_req, true).await?;

        let notif = serde_json::json!({
            "jsonrpc": "2.0",
            "method": "notifications/initialized"
        });
        let _ = self.send_jsonrpc(name, &notif, false).await?;

        let list_tools = serde_json::json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/list",
            "params": {}
        });
        let resp = self.send_jsonrpc(name, &list_tools, true).await?;

        if let Some(tools_arr) = resp
            .get("result")
            .and_then(|r| r.get("tools"))
            .and_then(|t| t.as_array())
        {
            let tools: Vec<McpTool> = tools_arr
                .iter()
                .filter_map(|t| {
                    Some(McpTool {
                        name: t.get("name")?.as_str()?.to_string(),
                        description: t.get("description").and_then(|d| d.as_str()).unwrap_or("").to_string(),
                        parameters: t.get("inputSchema").cloned().unwrap_or(serde_json::Value::Null),
                        server_name: name.to_string(),
                    })
                })
                .collect();
            if let Some(state) = self.servers.get_mut(name) {
                state.tools = tools;
            }
        }

        if let Some(state) = self.servers.get_mut(name) {
            state.status = "connected".into();
        }

        info!(
            "MCP server '{}' connected with {} tools",
            name,
            self.servers.get(name).map(|s| s.tools.len()).unwrap_or(0)
        );
        Ok(())
    }

    fn connected(&mut self, name: &str, client: Arc<McpClient>) -> Result<()> {
        let tools: Vec<McpTool> = client
            .tools()
            .iter()
            .map(|t| McpTool {
                name: t.name.clone(),
                description: t.description.clone(),
                parameters: t.input_schema.clone(),
                server_name: name.to_string(),
            })
            .collect();
        info!("MCP server '{}' connected with {} tools", name, tools.len());
        self.conns.insert(name.to_string(), Transport::Sdk(client));
        if let Some(state) = self.servers.get_mut(name) {
            state.tools = tools;
            state.status = "connected".into();
            state.last_error = None;
        }
        Ok(())
    }

    pub async fn connect_all(&mut self) -> Vec<String> {
        let names: Vec<String> = self.servers.keys().cloned().collect();
        let mut errors = Vec::new();
        for name in names {
            if let Err(e) = self.connect_server(&name).await {
                errors.push(format!("{}: {}", name, e));
            }
        }
        errors
    }

    pub async fn disconnect_server(&mut self, name: &str) -> Result<()> {
        // Cierra la sesión y, en stdio, el proceso hijo.
        if let Some(Transport::Sdk(client)) = self.conns.remove(name) {
            client.close().await;
        }
        if let Some(state) = self.servers.get_mut(name) {
            state.status = "disconnected".into();
            state.tools.clear();
        }
        Ok(())
    }

    pub async fn disconnect_all(&mut self) {
        let names: Vec<String> = self.servers.keys().cloned().collect();
        for name in names {
            let _ = self.disconnect_server(&name).await;
        }
    }

    /// Llama a una tool. Si la conexión se había cerrado, reconecta antes de enviar. Si se pierde
    /// durante la llamada NO la repite: pudo haberse ejecutado (y tocado un objetivo), así que se
    /// devuelve el error y la siguiente llamada reconecta.
    pub async fn call_tool(&mut self, server: &str, tool: &str, args: &Value) -> Result<Value> {
        let lost = match self.conns.get(server) {
            Some(Transport::Sdk(client)) => client.is_closed(),
            Some(Transport::Ws(_)) => false,
            // Un WebSocket caído en la llamada anterior; un servidor nunca conectado sigue siendo error.
            None => self.servers.get(server).is_some_and(|s| s.status == "lost"),
        };
        if lost {
            tracing::warn!("mcp '{}': conexión perdida; reconectando", server);
            self.reconnect_server(server)
                .await
                .with_context(|| format!("reconnect {}", server))?;
        }

        let result = match self.conns.get(server) {
            None => bail!("server not connected: {}", server),
            Some(Transport::Sdk(client)) => {
                let args = if args.is_null() { json!({}) } else { args.clone() };
                let request = client.start_call(tool.to_string(), args, json!({}))?;
                match request.result().await {
                    // El SDK envuelve los errores de la tool; el agente espera el resultado MCP tal cual.
                    Ok(mut value) if value["error"]["code"] == "MCP_TOOL_ERROR" => {
                        return Ok(value["error"]["result"].take());
                    }
                    Ok(value) => return Ok(value),
                    Err(SdkError::McpRemote(message)) => bail!("mcp error: {}", message),
                    Err(error) => Err(error.into()),
                }
            }
            Some(Transport::Ws(conn)) => {
                let conn = conn.clone();
                self.req_id += 1;
                let req = json!({
                    "jsonrpc": "2.0",
                    "id": self.req_id,
                    "method": "tools/call",
                    "params": {"name": tool, "arguments": args},
                });
                ws_send(&conn, &req, true).await
            }
        };
        match result {
            Ok(resp) => {
                if let Some(err) = resp.get("error") {
                    bail!("mcp error: {}", err);
                }
                Ok(resp.get("result").cloned().unwrap_or(Value::Null))
            }
            Err(error) => {
                let error: anyhow::Error = error;
                if matches!(self.conns.get(server), Some(Transport::Ws(_))) {
                    self.conns.remove(server);
                }
                if let Some(state) = self.servers.get_mut(server) {
                    state.status = "lost".into();
                    state.last_error = Some(error.to_string());
                }
                Err(error.context(format!(
                    "mcp '{server}': conexión perdida durante '{tool}'. No se repitió: pudo haberse \
                     ejecutado; comprueba su efecto antes de volver a llamarla"
                )))
            }
        }
    }

    async fn send_jsonrpc(&self, server: &str, req: &Value, wait: bool) -> Result<Value> {
        match self.conns.get(server) {
            Some(Transport::Ws(conn)) => ws_send(conn, req, wait).await,
            _ => bail!("server not connected: {}", server),
        }
    }

    /// Tear down and re-establish a server's connection with exponential backoff
    /// (200ms · 2^attempt, capped at 5s). Used to recover a stale stdio/ws
    /// session before retrying a call.
    pub async fn reconnect_server(&mut self, name: &str) -> Result<()> {
        let attempt = self.servers.get(name).map(|s| s.reconnect_attempts).unwrap_or(0);
        let backoff_ms = std::cmp::min(5_000u64, 200u64 * 2u64.saturating_pow(attempt));
        if let Some(state) = self.servers.get_mut(name) {
            state.reconnect_attempts = attempt.saturating_add(1);
            state.status = "reconnecting".into();
        }
        tokio::time::sleep(std::time::Duration::from_millis(backoff_ms)).await;

        let _ = self.disconnect_server(name).await;
        if let Err(error) = self.connect_server(name).await {
            // Sigue "perdido": la próxima llamada lo vuelve a intentar.
            if let Some(state) = self.servers.get_mut(name) {
                state.status = "lost".into();
                state.last_error = Some(error.to_string());
            }
            return Err(error);
        }
        if let Some(state) = self.servers.get_mut(name) {
            state.reconnect_attempts = 0; // success resets the backoff
        }
        Ok(())
    }

    pub fn list_servers(&self) -> Vec<&McpServerState> {
        self.servers.values().collect()
    }

    pub fn list_tools(&self) -> Vec<&McpTool> {
        self.servers.values().flat_map(|s| s.tools.iter()).collect()
    }
}

impl Default for McpClientManager {
    fn default() -> Self {
        Self::new()
    }
}

/// Send one JSON-RPC message over the persistent WebSocket. When `wait` is true,
/// read frames until a JSON-RPC response object arrives (skipping pings and
/// server-initiated notifications); when false (a client notification), only
/// write.
async fn ws_send(
    conn: &WsConnection,
    req: &serde_json::Value,
    wait: bool,
) -> Result<serde_json::Value> {
    use futures::{SinkExt, StreamExt};
    use tokio_tungstenite::tungstenite::Message as WsMessage;

    let json = serde_json::to_string(req)?;
    {
        let mut w = conn.write.lock().await;
        w.send(WsMessage::text(json)).await.context("ws send")?;
    }
    if !wait {
        return Ok(serde_json::Value::Null);
    }

    fn is_response(v: &serde_json::Value) -> bool {
        v.get("id").is_some() || v.get("result").is_some() || v.get("error").is_some()
    }

    let mut r = conn.read.lock().await;
    loop {
        match r.next().await {
            Some(Ok(WsMessage::Text(txt))) => {
                if let Ok(v) = serde_json::from_str::<serde_json::Value>(txt.as_str()) {
                    if is_response(&v) {
                        return Ok(v);
                    }
                }
            }
            Some(Ok(WsMessage::Binary(bin))) => {
                if let Ok(v) = serde_json::from_slice::<serde_json::Value>(&bin) {
                    if is_response(&v) {
                        return Ok(v);
                    }
                }
            }
            Some(Ok(WsMessage::Ping(_))) | Some(Ok(WsMessage::Pong(_))) => continue,
            Some(Ok(WsMessage::Close(_))) => return Err(anyhow::anyhow!("ws closed by server")),
            Some(Ok(_)) => continue,
            Some(Err(e)) => return Err(anyhow::anyhow!("ws read error: {}", e)),
            None => return Err(anyhow::anyhow!("ws stream ended")),
        }
    }
}
