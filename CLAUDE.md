# hiveCyber — notas para sesiones de Claude Code

Harness Rust de agentes (Caelum + 8 workers) para bug bounty autorizado en Bugcrowd. Interfaz: app de escritorio GPUI (`desktop/`, se instala con `scripts/install-desktop.sh`) sobre `hivecyber-gateway`; no hay UI web.

## Operar
- `scripts/gateway.sh start|stop|restart|status|token|logs|register-browser`. Estado persistente en `.hivecyber/gateway/` (ignorado por git). Usa `HIVECYBER_GATEWAY_HOME`; no heredar `HIVECYBER_HOME` del shell.
- No ejecutes la CLI contra el mismo home mientras el gateway esté activo (HiveDb sin locking entre procesos).
- Dos proveedores del servidor propio, con la misma clave (la de `hiveagents`, salvo que `hiveagents-cyber` tenga una propia) y una petición a la vez entre ambos: `hiveagents` → `https://llm.hiveagents.io/v1` (Qwen4 35B normal) y `hiveagents-cyber` → `https://llm.hiveagents.io/cyber/v1` (`qwen4-35b-a3b-abliterated`). La clave se guarda con `scripts/set-provider-key.sh <proveedor>` desde el portapapeles o desde la app; nunca por el chat.
- Tests: `cargo test --workspace`.

## Reglas con programas de bug bounty
- Relee el brief antes de cada sesión; manda sobre las bitácoras en `engagements/`.
- El alcance lo fuerza la EngagementPolicy activa (host exacto, método, rate, cabeceras `required_headers`). Guardar = borrador; activar = paso aparte y auditado.
- No evadir Cloudflare/WAF ni usar modos stealth. Si hay desafío, parar y que el operador pruebe en su navegador.
- ffuf/feroxbuster/arjun/etc. se bloquean si la política prohíbe `automated_scanning` o DoS.
- Cuentas solo con alias `@bugcrowdninja.com`. Reportes: borrador local, los revisa y envía una persona.
- Cookies/tokens en `sessions/` (0600), nunca en el chat ni en commits.

## Pendiente
Probar con datos reales la app (Runs, Hallazgos, Evidencia) y en un navegador real la extensión `tools/browser-capture`, aplicar skills/MCP sin reiniciar el gateway, aprobaciones por `run_id`, probar los dos Qwen4 con herramientas en Juice Shop, empujar `feat/artex-control` y abrir PR.
