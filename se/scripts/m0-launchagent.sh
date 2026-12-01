#!/bin/zsh
# M0-Spike: sshvault-se als LaunchAgent ausführen und Touch ID / Secure Enclave prüfen.
#
#   se/scripts/m0-launchagent.sh install [policy]  bauen, ad-hoc mit Hardened Runtime signieren,
#                                                  LaunchAgent laden (läuft sofort und bei jedem Login)
#   se/scripts/m0-launchagent.sh run               erneut auslösen
#   se/scripts/m0-launchagent.sh log               Ergebnisse anzeigen
#   se/scripts/m0-launchagent.sh uninstall         LaunchAgent und Spike-Daten entfernen
#
# Ablauf für „Entpacken klappt nach Neustart“: install → Touch ID bestätigen → Mac neu starten →
# nach dem Login erscheint der Dialog erneut → log zeigt eine Zeile mit "afterReboot":true,"ok":true.
set -euo pipefail

LABEL="sshvault.spike"
SUPPORT="$HOME/Library/Application Support/sshvault/spike"
BIN="$SUPPORT/sshvault-se"
DATA="$SUPPORT/data"
LOG="$SUPPORT/launchd.log"
PLIST="$HOME/Library/LaunchAgents/$LABEL.plist"
DOMAIN="gui/$(id -u)"
PKG="${0:A:h:h}"

case "${1:-}" in
install)
  policy="${2:-biometry}"
  swift build -c release --package-path "$PKG"
  mkdir -p "$SUPPORT" && chmod 700 "$SUPPORT" "${SUPPORT:h}"
  cp "$PKG/.build/release/sshvault-se" "$BIN"
  # Lokale Signatur: ad-hoc, Hardened Runtime, keine Entitlements (genau die M0-Frage).
  codesign --force --sign - --options runtime --identifier sshvault-se "$BIN"
  launchctl bootout "$DOMAIN/$LABEL" 2>/dev/null || true
  cat > "$PLIST" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>$LABEL</string>
  <key>ProgramArguments</key>
  <array>
    <string>$BIN</string>
    <string>selftest</string>
    <string>--dir</string><string>$DATA</string>
    <string>--policy</string><string>$policy</string>
    <string>--reason</string><string>den M0-Selbsttest des LaunchAgents freigeben</string>
  </array>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><false/>
  <key>LimitLoadToSessionType</key><string>Aqua</string>
  <key>ProcessType</key><string>Interactive</string>
  <key>StandardOutPath</key><string>$LOG</string>
  <key>StandardErrorPath</key><string>$LOG</string>
</dict>
</plist>
EOF
  launchctl bootstrap "$DOMAIN" "$PLIST"
  echo "Geladen. Touch-ID-Dialog bestätigen, dann: $0 log"
  ;;
run)
  launchctl kickstart -p "$DOMAIN/$LABEL"
  echo "Ausgelöst. Touch-ID-Dialog bestätigen, dann: $0 log"
  ;;
log)
  codesign -dv "$BIN" 2>&1 | grep -E '^(Signature|CodeDirectory)' || true
  echo "Entitlements: $(codesign -d --entitlements - "$BIN" 2>/dev/null | grep -c key || true) Schlüssel"
  [[ -f "$DATA/state.json" ]] && echo "state: $(cat "$DATA/state.json")"
  echo "aktuelle bootTime: $(sysctl -n kern.boottime)"
  echo "--- $LOG"
  cat "$LOG" 2>/dev/null || echo "(noch leer)"
  ;;
uninstall)
  launchctl bootout "$DOMAIN/$LABEL" 2>/dev/null || true
  rm -f "$PLIST"
  rm -rf "$SUPPORT"
  echo "Entfernt."
  ;;
*)
  sed -n '2,10p' "$0" | sed 's/^# \{0,1\}//'
  exit 2
  ;;
esac
