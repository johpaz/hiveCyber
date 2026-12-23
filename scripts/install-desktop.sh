#!/usr/bin/env bash
# Compila e instala la app de escritorio para el usuario actual (sin root).
#   scripts/install-desktop.sh            compila e instala
#   scripts/install-desktop.sh uninstall  la quita (no toca los datos del gateway)
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
ID=hivecyber-desktop
DATA="${XDG_DATA_HOME:-$HOME/.local/share}"
BIN="$HOME/.local/bin/$ID"
APP="$DATA/applications/$ID.desktop"
ICON="$DATA/icons/hicolor/scalable/apps/$ID.svg"

refresh() {
  update-desktop-database "$DATA/applications" 2>/dev/null || true
  gtk-update-icon-cache -qtf "$DATA/icons/hicolor" 2>/dev/null || true
}

if [ "${1:-}" = uninstall ]; then
  rm -f "$BIN" "$APP" "$ICON"; refresh
  echo "desinstalada"; exit 0
fi

(cd "$ROOT/desktop" && cargo build --release --locked)
install -Dm755 "$ROOT/desktop/target/release/$ID" "$BIN"
install -Dm644 "$ROOT/desktop/assets/hivecyber.svg" "$ICON"
mkdir -p "$(dirname "$APP")"
cat > "$APP" <<EOF
[Desktop Entry]
Type=Application
Name=hiveCyber
Comment=Centro de mando de los agentes de hiveCyber
Exec=env "HIVECYBER_ROOT=$ROOT" "$BIN"
Icon=$ID
Terminal=false
Categories=Development;Security;
StartupWMClass=$ID
EOF
refresh
echo "instalada: $BIN (menú de aplicaciones: hiveCyber)"
