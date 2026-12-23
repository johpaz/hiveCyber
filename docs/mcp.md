# MCP (Model Context Protocol)

## Resumen

El cliente MCP es el del SDK de Hive (`hive-agent-core`) para **stdio**, **streamable HTTP** y
**HTTP+SSE clásico**. **WebSocket**, que el SDK no cubre, es propio (`tokio-tungstenite`). Los
servers se persisten en la colección `mcp_servers`, se conectan en el arranque de `chat`/`run`, y
cada tool descubierta se expone al agente como una tool normal (`McpToolProxy`) que fluye por el
tool-selector BM25, con el control de alcance de la EngagementPolicy por delante.

## Arquitectura

```
crates/hivecyber-mcp/src/lib.rs
├── McpServerConfig     (transport, command, args, env, url, headers, enabled)
├── McpTool             ({ name, description, parameters, server_name })
├── McpServerState      ({ name, config, status, tools, last_error })
├── Transport           (Sdk(McpClient) | Ws)
└── McpClientManager    (servers + conns + req_id)

crates/hivecyber-core/src/agent/mcp_integration.rs
├── SharedMcp           (Arc<Mutex<McpClientManager>>)
├── load_and_connect()  (lee mcp_servers, registra, connect_all)
├── register_mcp_tools()(agrega un McpToolProxy por tool al ToolRegistry)
└── McpToolProxy        (impl hivecyber_tools::Tool → manager.call_tool)
```

## McpClientManager API

```rust
pub fn new() -> Self;
pub fn register(&mut self, name: &str, config: McpServerConfig);
pub async fn connect_server(&mut self, name: &str) -> Result<()>;   // stdio + sse
pub async fn connect_all(&mut self) -> Vec<String>;  // devuelve errores
pub async fn disconnect_server(&mut self, name: &str) -> Result<()>;
pub async fn disconnect_all(&mut self);
pub async fn call_tool(&mut self, server: &str, tool: &str, args: &Value) -> Result<Value>;
pub fn list_servers(&self) -> Vec<&McpServerState>;
pub fn list_tools(&self) -> Vec<&McpTool>;
```

## Transportes

### stdio
Proceso hijo con JSON-RPC por líneas (stderr descartado); se cierra en `disconnect_server`.

**El proceso no hereda el entorno de hiveCyber**, que contiene claves. Solo recibe `PATH`, `HOME`,
`USER`, temporales, idioma/zona horaria y las carpetas de usuario de Windows. Lo demás se declara
con `--env NOMBRE=valor`. Para no guardar un secreto en la base de datos, `--env 'TOKEN=${TOKEN}'`
(entre comillas simples) lo toma del entorno de hiveCyber al conectar; si no existe, la conexión
falla y dice cuál falta. Un servidor con ventana necesita declarar también `DISPLAY` o
`WAYLAND_DISPLAY` y `XDG_RUNTIME_DIR`.

### streamable HTTP y SSE
- `http` / `streamable-http`: un `POST` por mensaje, con eco de `Mcp-Session-Id`. No sigue redirecciones.
- `sse`: prueba streamable HTTP y, si falla, HTTP+SSE clásico (`GET` + evento `endpoint`).

El SDK es estricto con el protocolo: el servidor debe declarar la capacidad `tools`, cada tool un
`inputSchema` de tipo `object`, y los argumentos se validan contra él antes de enviarlos. Se
negocia desde `2025-11-25` hasta `2024-11-05`.

### WebSocket
Conexión persistente vía `tokio-tungstenite` (rustls habilita `wss://`; los
`headers` de config se envían en el handshake). Cada request es un frame de texto;
la respuesta es el siguiente frame JSON-RPC (se saltan pings y notificaciones
server→cliente). Transports admitidos: `ws`, `wss`, `websocket`. Cubierto por
`crates/hivecyber-mcp/tests/ws_transport.rs` (servidor WS real).

### Conexión perdida
Una llamada interrumpida **no se repite**: pudo haberse ejecutado y tocado un objetivo. El agente
recibe el error, el server queda en estado `lost` y la siguiente llamada reconecta antes de enviar
(espera `min(5s, 200ms·2^intentos)`). Topes: 120 s para conectar, 300 s por llamada (en WebSocket
aplica el tope general de tools).

## Protocolo JSON-RPC 2.0

`initialize` → `notifications/initialized` → `tools/list` en connect;
`tools/call` en cada invocación.

## Integración con el agente (tool-sync)

Equivalente en Rust del `mcp/tool-sync.ts` de Hive:

1. En el arranque de `chat`/`run`/`resume`, `mcp_integration::load_and_connect`
   lee `mcp_servers`, registra y conecta (best-effort: un server que falla no
   tumba al resto).
2. `register_mcp_tools` crea un `McpToolProxy` por cada tool descubierta y lo
   registra en el `ToolRegistry`. **Los tools nativos ganan** ante colisión de
   nombre (un tool MCP que se llame como un built-in se omite), para no ensombrecer
   los tools con gate de seguridad.
3. Al estar en el registry, los tools MCP entran automáticamente al tool-selector
   BM25 — no hay un índice MCP aparte.
4. El manager compartido (`SharedMcp`) se inyecta en `AgentLoopOptions.mcp_manager`
   (loop del coordinador) y en `WorkerTaskExecutor`/`DispatchLoop` (workers).

## Configuración y persistencia

Los servers viven en la colección `mcp_servers` (un doc por server, forma
`McpServerConfig`). Se gestionan con `hivecyber mcp add/remove`. `config.mcp.enabled`
(env `HIVECYBER_MCP_ENABLED`, default on) controla si se cargan.

## CLI

```bash
# stdio
hivecyber mcp add fs --transport stdio --command npx \
  --arg -y --arg @modelcontextprotocol/server-filesystem --arg /tmp
# sse / streamable-http
hivecyber mcp add remote --transport sse --url https://api.example.com/mcp \
  --header "Authorization=Bearer token123"
# websocket
hivecyber mcp add wsrv --transport ws --url wss://api.example.com/mcp \
  --header "Authorization=Bearer token123"

hivecyber mcp list                 # servers registrados + status
hivecyber mcp connect <name>       # conecta y lista sus tools
hivecyber mcp tools [name]         # tools de un server (o de todos)
hivecyber mcp call <name> <tool> '<json-args>'
hivecyber mcp disconnect <name>
hivecyber mcp remove <name>
```

Nota: en modo CLI cada comando abre una conexión efímera (el proceso es
corto). Las conexiones persistentes viven durante una sesión `chat`/`run`.

## Diferencias con Hive TS

| Hive TS | hiveCyber Rust |
|---|---|
| `@modelcontextprotocol/sdk` | Implementación nativa JSON-RPC |
| SSE transport (`transports/sse.ts`) | Implementado (`reqwest`, session id) |
| WebSocket transport (`transports/websocket.ts`) | Implementado (`tokio-tungstenite` + rustls) |
| tool-sync al índice de capacidades | `McpToolProxy` en el `ToolRegistry` → BM25 |
| Lazy connect on-demand 8s | Connect en boot de `chat`/`run` |
| Reconnect stale-session | Implementado (backoff exponencial, 1 reintento) |
| Hot-reload de config | Roadmap |
