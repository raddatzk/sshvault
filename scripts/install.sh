#!/bin/zsh
# sshvault installieren (DESIGN.md, M5).
#
#   scripts/install.sh            bauen, Programme installieren, LaunchAgent laden (wenn gebunden)
#   scripts/install.sh uninstall  LaunchAgent, Programme und Symlinks entfernen (Tresor und
#                                 Geräteschlüssel bleiben)
#   scripts/install.sh status     zeigen, was installiert ist und ob der Agent läuft
#
# ~/.ssh/config wird nicht verändert: Der Umstieg (IdentityAgent) ist ein eigener Schritt.
# Zum Testen: HOME umbiegen und SSHVAULT_INSTALL_NO_LAUNCHD=1 setzen.
set -euo pipefail

REPO="${0:A:h:h}"
SUPPORT="$HOME/Library/Application Support/sshvault"
PREFIX="$SUPPORT/bin"
LINK_BIN="$HOME/.local/bin/sshvault"
SOCKET="$SUPPORT/agent.sock"
LINK_SOCKET="$HOME/.ssh/sshvault.sock"
LABEL="sshvault.agent"
PLIST="$HOME/Library/LaunchAgents/$LABEL.plist"
LOGDIR="$HOME/Library/Logs/sshvault"
DOMAIN="gui/$(id -u)"
NO_LAUNCHD="${SSHVAULT_INSTALL_NO_LAUNCHD:-}"

launchd() { [[ -z "$NO_LAUNCHD" ]] && launchctl "$@" || true; }

install_binaries() {
  echo "== Bauen"
  make -C "$REPO" build >/dev/null
  echo "== Installieren nach $PREFIX"
  mkdir -p "$PREFIX" && chmod 700 "$SUPPORT"
  /bin/cp -f "$REPO/bin/sshvault" "$PREFIX/sshvault"
  /bin/cp -f "$REPO/bin/sshvault-se" "$PREFIX/sshvault-se"
  codesign --verify "$PREFIX/sshvault-se"
  mkdir -p "${LINK_BIN:h}"
  ln -sfn "$PREFIX/sshvault" "$LINK_BIN"
  if [[ ":$PATH:" != *":${LINK_BIN:h}:"* ]]; then
    echo "Hinweis: ${LINK_BIN:h} ist nicht im PATH."
  fi
  # Socket-Pfad ohne Leerzeichen für ~/.ssh/config, GIT_SSH_COMMAND und -o IdentityAgent=…
  mkdir -p "$HOME/.ssh" && chmod 700 "$HOME/.ssh"
  ln -sfn "$SOCKET" "$LINK_SOCKET"
}

bound() {
  # Ausgabe erst einsammeln: grep -q in einer Pipe mit pipefail lässt status per SIGPIPE scheitern.
  local out
  out=$("$PREFIX/sshvault" status 2>/dev/null) || return 1
  [[ "$out" == *Tresor-Fingerprint* ]]
}

install_launchagent() {
  mkdir -p "$LOGDIR" "${PLIST:h}"
  cat > "$PLIST" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>$LABEL</string>
  <key>ProgramArguments</key>
  <array>
    <string>$PREFIX/sshvault</string>
    <string>agent</string>
  </array>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><dict><key>SuccessfulExit</key><false/></dict>
  <key>ThrottleInterval</key><integer>10</integer>
  <key>LimitLoadToSessionType</key><string>Aqua</string>
  <key>ProcessType</key><string>Interactive</string>
  <key>StandardOutPath</key><string>$LOGDIR/agent.log</string>
  <key>StandardErrorPath</key><string>$LOGDIR/agent.log</string>
</dict>
</plist>
EOF
  plutil -lint "$PLIST" >/dev/null
  launchd bootout "$DOMAIN/$LABEL" 2>/dev/null
  launchd bootstrap "$DOMAIN" "$PLIST"
  echo "== LaunchAgent $LABEL geladen (startet bei jedem Login, Log: $LOGDIR/agent.log)"
}

case "${1:-install}" in
install)
  install_binaries
  if bound; then
    install_launchagent
    cat <<EOF

Fertig. Zum Umstieg in ~/.ssh/config unter "Host *" die IdentityAgent-Zeile ersetzen durch:

    IdentityAgent ~/.ssh/sshvault.sock

Prüfen: ssh -T git@github.com  (Touch-ID-Dialog „… den SSH-Tresor entsperren und …“)
EOF
  else
    cat <<EOF

Programme installiert. Dieser Mac ist noch an keinen Tresor gebunden, daher kein LaunchAgent.
Weiter mit einem von:
    sshvault init       neuer Tresor (erster Mac)
    sshvault pair       an bestehenden Tresor koppeln (zweiter Mac)
    sshvault recover    mit Recovery-Passphrase (kein anderer Mac verfügbar)
Danach scripts/install.sh erneut ausführen.
EOF
  fi
  ;;
uninstall)
  launchd bootout "$DOMAIN/$LABEL" 2>/dev/null
  rm -f "$PLIST"
  [[ -L "$LINK_BIN" ]] && rm -f "$LINK_BIN"
  [[ -L "$LINK_SOCKET" ]] && rm -f "$LINK_SOCKET"
  rm -rf "$PREFIX"
  echo "Entfernt. Tresor ($HOME/Library/Mobile Documents/com~apple~CloudDocs/sshvault),"
  echo "Geräteschlüssel und Zustand ($SUPPORT) sind unverändert."
  echo "Falls ~/.ssh/config auf ~/.ssh/sshvault.sock zeigt: die IdentityAgent-Zeile zurückstellen."
  ;;
status)
  for f in "$PREFIX/sshvault" "$PREFIX/sshvault-se" "$LINK_BIN" "$LINK_SOCKET" "$PLIST"; do
    [[ -e "$f" || -L "$f" ]] && echo "ok      $f" || echo "fehlt   $f"
  done
  if [[ -z "$NO_LAUNCHD" ]] && launchctl print "$DOMAIN/$LABEL" >/dev/null 2>&1; then
    echo "Agent:  $(launchctl print "$DOMAIN/$LABEL" | awk '/^\tstate/ {print $3; exit}')"
  else
    echo "Agent:  nicht geladen"
  fi
  grep -n -i 'IdentityAgent' "$HOME/.ssh/config" 2>/dev/null | sed 's/^/ssh\/config: /' || true
  ;;
*)
  sed -n '2,10p' "$0" | sed 's/^# \{0,1\}//'
  exit 2
  ;;
esac
