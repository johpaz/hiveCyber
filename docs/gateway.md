# hivecyber-gateway

Proceso local que ejecuta los agentes y expone la API que usa la app de escritorio ([desktop.md](desktop.md)).
Código en `crates/hivecyber-gateway` (axum). La interfaz nunca es fuente de autorización. No sirve ninguna web.

## Arranque
```bash
cargo build --release -p hivecyber-gateway -p hivecyber-worker -p hivecyber-cli
scripts/gateway.sh start      # o el botón «Arrancar gateway» de la app
```
- Bind por defecto `127.0.0.1`; fuera de loopback exige `--allow-non-loopback`.
- Auth: `Authorization: Bearer <token>`; el WebSocket del chat usa un ticket de un solo uso (`POST /api/ws-ticket`, 30 s).
- **El gateway es el único proceso que abre HiveDb**: no ejecutes la CLI contra el mismo `HIVECYBER_HOME` mientras corre.

## Controles de alcance
- `unsafe_mode` / `allow_cli_exec` / `require_policy` solo se fijan por flags de arranque; la API los expone en solo lectura.
- El host de una regla puede llevar puerto (`127.0.0.1:3000`): entonces solo se admite ese puerto, y un destino sin puerto se rechaza. Sin puerto en la regla valen todos.
- El alcance cambia únicamente vía `EngagementPolicy` versionada: `PUT /api/engagement-policy` crea un **borrador**;
  `POST /api/engagement-policy/:v/activate` lo activa (auditado, falla cerrado) y reconstruye SecurityContext + dispatch loop.
- Relajar controles (levantar una prohibición o quitar una aprobación humana) exige justificación (validado en servidor).
- Sin política activa el chat se rechaza (servidor) y el compositor se bloquea (UI).
- **Approval gate**: `ToolMiddleware` no ejecuta una tool de categoría gated (`approval_categories_for_tool`) sin aprobación;
  devuelve `blocked_pending_approval`, el gateway emite `ApprovalRequired` por WS y `approve`/`deny` quedan en el audit log.
  Cada aprobación vale para UNA llamada exacta (herramienta + argumentos), una sola ejecución y 5 min; activar otra política las descarta.
  Los bloqueos de workers llegan a la app por el bus de eventos. Las aprobaciones por flag `--approve-human` siguen valiendo por proceso.
- API keys de providers: write-only (nunca se devuelven); credenciales MCP redactadas.

## Operación diaria (`scripts/gateway.sh`)
```bash
scripts/gateway.sh register-browser   # una vez (con el gateway parado): registra el MCP scoped-browser
scripts/gateway.sh start|stop|restart|status|token|logs
```
- El home del gateway es `.hivecyber/gateway` (ignorado por git). Usa `HIVECYBER_GATEWAY_HOME`, **no** hereda
  un `HIVECYBER_HOME` exportado en tu shell. `stop` también cierra el navegador acotado, que sobrevive al gateway.
- Cambiar de modelo y contexto: `POST /api/providers/:id/load-model` acepta `{"model": "...", "ctx": 500000}`. Sin `ctx` usa el del catálogo.

## Programa con reglas propias (flujo)
1. Lee el brief y crea `engagements/<programa>/engagement-policy.json` (parte de `_template`).
2. App → Alcance: guardar borrador → activar. El banner muestra programa, ventana horaria y cabeceras obligatorias.
3. `required_headers` se envían en todas las peticiones de `web_fetch`, `web_head` y `scoped-browser`.
4. Si un host devuelve un desafío de Cloudflare, el trabajo pasa al navegador del operador.

## scoped-browser (MCP de navegador de solo lectura)
Ver `tools/scoped-browser/README.md`. Aplica la política activa a **cada** petición del navegador (también las del
JavaScript de la página), añade `required_headers`, respeta el ritmo por host y un tope total, y no ejecuta clics ni
envía formularios. Las herramientas MCP genéricas quedan bloqueadas cuando el programa exige cabeceras; solo los
servidores listados como `SCOPE_ENFORCING_SERVERS` en `mcp_integration.rs` están exentos.

## Sesión del operador para `web_fetch` / `web_head`
Perfil opcional `session: "<nombre>"`: la cookie se lee de `$HIVECYBER_HOME/sessions/<nombre>.json`
(`{"hosts":[...],"cookie":"..."}`, permisos 0600), solo se envía a hosts listados que además estén en alcance, y nunca se registra.
Si hay perfiles para el sitio, `session` es obligatoria (también en `web_request`): sin ella la petición no sale y devuelve
`session_required`. Para probar sin identificarse se pide `session: "anonymous"`.

## `web_request`: enviar cambios
POST, PUT, PATCH y DELETE con cuerpo JSON (máx. 64 KB). Exige una política activa cuya regla **nombre el método**
(una lista vacía no basta), no sigue redirecciones, y `DELETE` cuenta como `destructive_test`: se bloquea si el programa lo prohíbe y pide aprobación si la exige.
Admite `session`; el perfil puede llevar además `"headers": {"X-CSRF-Token": "..."}`, que solo se envían al escribir.

## Runs, eventos, hallazgos, evidencia (rama `feat/artex-control`)
- `POST /api/runs` lanza un run en segundo plano (misma política que el chat; sin política activa devuelve 409); `POST /api/runs/:id/cancel` lo aborta, con la
  herramienta que tuviera en curso; vale también para los turnos del chat
  (los jobs de workers ya despachados pueden terminar su tarea actual). `GET /api/events` es un SSE con **solo metadatos** (runs, tools, aprobaciones sin argumentos).
- `GET /api/tasks[/:id]` expone tareas delegadas y su entrega (la evidencia puede ser sensible: solo con Bearer). Las que quedan en `interrupted` se deciden con `POST /api/tasks/:id/retry` o `/discard` (ver `delegation.md`).
- `/api/findings`: lista, detalle, `POST …/review` (misma `human_review` que la CLI) y `GET …/report` (borrador Markdown local; nunca se envía).
- `/api/skills` y `/api/mcp` (POST/DELETE): solo skills gestionadas; un MCP nace desactivado y uno `stdio` exige arrancar el gateway con `--allow-cli-exec`.
  Los cambios se aplican al reiniciar el gateway.
- **Artefactos** (`/api/artifacts`, `…/:id`, `…/:id/inspect`): sha256, MIME por bytes, 0600/0700, caducidad (30 días), texto con secretos redactados, descarga con ETag y `attachment`.
  El check de aceptación `artifact_inspect` recalcula el hash en disco.
- **Tráfico** (`POST /api/traffic/ingest`, lotes ≤50): solo entradas dentro del alcance activo (host, ruta, método, ventana); cabeceras de credenciales como `[redacted]`;
  se guarda como artefacto JSONL. Extensión mínima en `tools/browser-capture/` (método/URL/estado; sin probar aún en un navegador real).
