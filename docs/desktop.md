# App de escritorio (GPUI)

La interfaz de hiveCyber: 11 secciones nativas en Rust sobre el gateway ([gateway.md](gateway.md)). Vive en `desktop/`, con su propio workspace para que `cargo test --workspace` no compile GPUI.

```bash
scripts/install-desktop.sh            # compila e instala para tu usuario
scripts/install-desktop.sh uninstall  # la quita; no toca .hivecyber/
```

- Es solo un cliente de `hivecyber-gateway` (`127.0.0.1:18798`): alcance, aprobaciones y auditoría los decide el gateway. Nunca abre la base de datos.
- Si el gateway está parado, ofrece arrancarlo con `scripts/gateway.sh`. Cerrar la app no lo detiene.
- El token se lee de `.hivecyber/gateway/gateway.token` y no se muestra.
- Variables: `HIVECYBER_ROOT`, `HIVECYBER_GATEWAY_HOME`, `HIVECYBER_PORT`.
- La colmena (`src/hive3d/`) se pinta en la GPU con wgpu en un hilo aparte. Para revisar el diseño sin abrir la app: `HIVE_SHOT=/ruta cargo test shot -- --ignored`.
- Pruebas: `cd desktop && cargo test`. Para pilotar la interfaz: `cargo run --features driver` con `GPUI_KIT_DRIVER=stdin`.
