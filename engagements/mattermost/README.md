# Mattermost (Bugcrowd) — copia local

Programa público: <https://bugcrowd.com/engagements/mattermost-mbb-public>. **El brief vigente manda**: reléelo antes de
cada sesión. Pide probar en instancias propias instaladas en local y usar cuentas `@bugcrowdninja.com`.
`*.mattermost.com` no se toca.

## Laboratorio
```bash
engagements/mattermost/lab.sh up             # Mattermost 12.2.1 en 127.0.0.1:8065 y su base de datos
engagements/mattermost/lab.sh seed <alias>   # usuarios, datos con marcas secretas y sesiones mm-ana, mm-beto, mm-carla
engagements/mattermost/lab.sh diff           # qué cambió respecto a la copia de partida
engagements/mattermost/lab.sh reset          # vuelve a la copia de partida
engagements/mattermost/lab.sh down           # borra contenedores, claves y sesiones
python3 engagements/mattermost/check.py <mattermost/api/v4/source>   # lecturas indebidas, sin modelo
```
- `ana` administra el equipo Norte y tiene un canal privado; `beto` es miembro de Norte, fuera de ese canal; `carla` solo
  está en Sur. La cuenta `operador` es administradora y su sesión no se da a los agentes.
- Cada dato privado lleva una marca `MARCA…` única: si la ve quien no debe, hay fuga. No se le dicen al agente.
- Las cuentas de invitado necesitan licencia, así que no se prueban.

## Problemas que el programa no acepta (resumen, comprobar en el brief)
Aislamiento entre equipos (divulgación), enumeración de correos, límites saltados por condiciones de carrera, acciones de
administrador del sistema, metadatos EXIF, SSRF que exija ser administrador y lo que se arregle con un ajuste existente.

Los reportes quedan en borrador: los revisa y los envía una persona.

## Primera ronda (2026-12-24, Mattermost 12.2.1, Qwen 4)
- Sin fallos reportables. `check.py`: 0 lecturas indebidas con 209 rutas GET (41 sin identificador válido para probar).
- El agente señaló que un miembro normal puede añadir a otra persona al equipo. Es el permiso `add_user_to_team`, que
  Mattermost da por defecto a los miembros y se puede quitar: el programa no lo acepta.
- Igual con quitar a alguien de un canal público (`manage_public_channel_members`).
- Un borrador puede desaparecer tras el primer arranque: lo borra la tarea `delete_orphan_drafts_migration`.

## Misión de mensajes y canales privados, repetida (2026-12-28, Mattermost 12.2.1, Qwen4 Q6)
- Dos pasadas completas, sin fallos ni lecturas indebidas (`check.py`: 0).
- Primera: 81 peticiones, todas con sesión. En el informe final el modelo repitió `/` hasta agotar la salida (casi 8 min);
  el cliente ahora lo corta y reintenta.
- Segunda: 163 s, pero 25 de 44 peticiones sin el parámetro `session` (401), que no prueban nada.
