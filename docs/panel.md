# Panel web (Rune) + hivecyber-gateway

Panel de control local para el operador. Frontend en `../panel` (rune-ts + Vite); backend
`crates/hivecyber-gateway` (axum). **Sustituye la decisión previa "sin UI web"**, pero conserva
el modelo de seguridad: el navegador nunca es fuente de autorización.

## Arranque
```bash
cargo build --release -p hivecyber-gateway
(cd ../panel && npm install && npm run build)
hivecyber-gateway --panel-dir ../panel/dist      # imprime el token (también en $HIVECYBER_HOME/gateway.token)
# desarrollo: (cd ../panel && npm run dev)       # proxy /api → 127.0.0.1:18791
```
- Bind por defecto `127.0.0.1`; fuera de loopback exige `--allow-non-loopback`.
- Auth: `Authorization: Bearer <token>`; el WebSocket del chat usa un ticket de un solo uso (`POST /api/ws-ticket`, 30 s).
- **El gateway es el único proceso que abre HiveDb**: no ejecutes la CLI contra el mismo `HIVECYBER_HOME` mientras corre.

## Controles de alcance
- `unsafe_mode` / `allow_cli_exec` / `require_policy` solo se fijan por flags de arranque; la API los expone en solo lectura.
- El alcance cambia únicamente vía `EngagementPolicy` versionada: `PUT /api/engagement-policy` crea un **borrador**;
  `POST /api/engagement-policy/:v/activate` lo activa (auditado, falla cerrado) y reconstruye SecurityContext + dispatch loop.
- Relajar controles (levantar una prohibición o quitar una aprobación humana) exige justificación (validado en servidor).
- Sin política activa el chat se rechaza (servidor) y el compositor se bloquea (UI).
- **Approval gate**: `ToolMiddleware` no ejecuta una tool de categoría gated (`approval_categories_for_tool`) sin aprobación;
  devuelve `blocked_pending_approval`, el gateway emite `ApprovalRequired` por WS y `approve`/`deny` quedan en el audit log.
  Cada aprobación vale para UNA llamada exacta (herramienta + argumentos), una sola ejecución y 5 min; activar otra política las descarta.
  Los bloqueos de workers llegan al panel por el bus de eventos. Las aprobaciones por flag `--approve-human` siguen valiendo por proceso.
- API keys de providers: write-only (nunca se devuelven); credenciales MCP redactadas.

## Notas de Rune
- Los `<tr>` insertados dinámicamente por `ListView` se pierden (el parser los descarta): para tablas editables se re-renderiza la página.
- `view.data` es de solo lectura (mutar en ssitio); un `ListView` comparte y muta el array que recibe.

## Operación diaria (`scripts/gateway.sh`)
```bash
scripts/gateway.sh panel              # una vez: npm install + build del panel
scripts/gateway.sh register-browser   # una vez (con el gateway parado): registra el MCP scoped-browser
scripts/gateway.sh start|stop|restart|status|token|logs
```
- El home del gateway es `.hivecyber/gateway` (ignorado por git). Usa `HIVECYBER_GATEWAY_HOME`, **no** hereda
  un `HIVECYBER_HOME` exportado en tu shell. `stop` también cierra el navegador acotado, que sobrevive al gateway.
- Cambiar de modelo y contexto: `POST /api/providers/:id/load-model` acepta `{"model": "...", "ctx": 50000}`.

## Programa con reglas propias (flujo)
1. Lee el brief y crea `engagements/<programa>/engagement-policy.json` (parte de `_template`).
2. Panel → Política: guardar borrador → activar. El banner muestra programa, ventana horaria y cabeceras obligatorias.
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
