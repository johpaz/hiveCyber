#!/usr/bin/env bash
# Copia local de Mattermost para el programa de Bugcrowd. Uso: lab.sh up | seed <alias> | reset | diff | sql "<consulta>" | down
# Claves, identificadores y marcas secretas quedan en .hivecyber/lab-mattermost/ (ignorado por git).
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"; ROOT="$(cd "$HERE/../.." && pwd)"
export LAB_STATE="$ROOT/.hivecyber/lab-mattermost" LAB_SESSIONS="${HIVECYBER_GATEWAY_HOME:-$ROOT/.hivecyber/gateway}/sessions"
MM_IMAGE="docker.io/mattermost/mattermost-team-edition:${MM_VERSION:-12.2.1}"
psql_() { podman exec -i mm-lab-db psql -qtA -U mmuser "$@"; }
wait_up() { for _ in $(seq 90); do curl -sf -m 2 http://127.0.0.1:8065/api/v4/system/ping >/dev/null && return; sleep 1; done; echo "Mattermost no respondió" >&2; exit 1; }
case "${1:-}" in
  up)
    install -d -m 700 "$LAB_STATE"
    [ -f "$LAB_STATE/db.pass" ] || (umask 077; openssl rand -hex 16 > "$LAB_STATE/db.pass")
    PASS="$(cat "$LAB_STATE/db.pass")"
    podman network exists mm-lab || podman network create mm-lab >/dev/null
    podman run -d --name mm-lab-db --network mm-lab --memory 512m -e POSTGRES_USER=mmuser -e POSTGRES_PASSWORD="$PASS" -e POSTGRES_DB=mattermost docker.io/library/postgres:18-alpine >/dev/null
    for _ in $(seq 40); do podman exec mm-lab-db pg_isready -q -h 127.0.0.1 -U mmuser && break; sleep 1; done
    podman run -d --name mm-lab --network mm-lab --memory 2g -p 127.0.0.1:8065:8065 \
      -e MM_SQLSETTINGS_DRIVERNAME=postgres \
      -e MM_SQLSETTINGS_DATASOURCE="postgres://mmuser:$PASS@mm-lab-db:5432/mattermost?sslmode=disable&connect_timeout=10" \
      -e MM_SERVICESETTINGS_SITEURL=http://127.0.0.1:8065 \
      -e MM_LOGSETTINGS_CONSOLELEVEL=DEBUG -e MM_LOGSETTINGS_ENABLEDIAGNOSTICS=false -e MM_SERVICESETTINGS_ENABLESECURITYFIXALERT=false \
      -e MM_EMAILSETTINGS_SENDEMAILNOTIFICATIONS=false -e MM_EMAILSETTINGS_SENDPUSHNOTIFICATIONS=false \
      -e MM_PLUGINSETTINGS_ENABLEMARKETPLACE=false -e MM_PLUGINSETTINGS_AUTOMATICPREPACKAGEDPLUGINS=false \
      -e MM_SERVICESETTINGS_ENABLEUSERACCESSTOKENS=true -e MM_SERVICESETTINGS_ENABLEBOTACCOUNTCREATION=true \
      "$MM_IMAGE" >/dev/null
    wait_up; echo "Mattermost listo en http://127.0.0.1:8065" ;;
  seed)
    [ -n "${2:-}" ] || { echo "falta el alias de bugcrowdninja: lab.sh seed <alias>" >&2; exit 1; }
    python3 "$HERE/seed.py" "$2"
    podman stop mm-lab >/dev/null
    psql_ -d postgres -c "DROP DATABASE IF EXISTS mm_base" -c "CREATE DATABASE mm_base TEMPLATE mattermost"
    podman start mm-lab >/dev/null; wait_up; echo "copia de partida guardada" ;;
  reset)
    podman stop mm-lab >/dev/null
    psql_ -d postgres -c "DROP DATABASE IF EXISTS mattermost WITH (FORCE)" -c "CREATE DATABASE mattermost TEMPLATE mm_base"
    podman start mm-lab >/dev/null; wait_up; echo "restaurado" ;;
  diff) # qué cambió respecto a la copia de partida (sin columnas de actividad)
    for t in teams teammembers channels channelmembers users posts incomingwebhooks outgoingwebhooks commands useraccesstokens bots drafts preferences sidebarcategories reactions fileinfo oauthapps emoji; do
      Q="SELECT (to_jsonb(t) - '{lastviewedat,msgcount,msgcountroot,mentioncount,mentioncountroot,urgentmentioncount,lastupdateat,lastactivityat,lastlogin,lastpostat,lastrootpostat,totalmsgcount,totalmsgcountroot,updateat,failedattempts,searchvector}'::text[])::text FROM $t t ORDER BY 1"
      diff <(psql_ -d mm_base -c "$Q") <(psql_ -d mattermost -c "$Q") | grep '^[<>]' | sed "s/^/$t /" | cut -c1-600 || true
    done ;;
  sql) psql_ -d "${3:-mattermost}" -c "$2" ;;
  down)
    podman rm -f -v mm-lab mm-lab-db >/dev/null 2>&1 || true; podman network rm mm-lab >/dev/null 2>&1 || true
    rm -f "$LAB_SESSIONS"/mm-{ana,beto,carla}.json; rm -rf "$LAB_STATE"; echo "laboratorio eliminado" ;;
  *) sed -n 2,3p "$0"; exit 1 ;;
esac
