#!/bin/zsh
# Install sshvault (DESIGN.md, M5).
#
#   scripts/install.sh            build, install programs, load the LaunchAgent (if bound)
#   scripts/install.sh uninstall  remove LaunchAgent, programs and symlinks (vault and
#                                 device key stay)
#   scripts/install.sh status     show what is installed and whether the agent is running
#
# ~/.ssh/config is not changed: switching over (IdentityAgent) is a separate step.
# For testing: redirect HOME and set SSHVAULT_INSTALL_NO_LAUNCHD=1.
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
  echo "== Building"
  make -C "$REPO" build >/dev/null
  echo "== Installing to $PREFIX"
  mkdir -p "$PREFIX" && chmod 700 "$SUPPORT"
  /bin/cp -f "$REPO/bin/sshvault" "$PREFIX/sshvault"
  /bin/cp -f "$REPO/bin/sshvault-se" "$PREFIX/sshvault-se"
  codesign --verify "$PREFIX/sshvault-se"
  mkdir -p "${LINK_BIN:h}"
  ln -sfn "$PREFIX/sshvault" "$LINK_BIN"
  if [[ ":$PATH:" != *":${LINK_BIN:h}:"* ]]; then
    echo "Note: ${LINK_BIN:h} is not in PATH."
  fi
  # Socket path without spaces for ~/.ssh/config, GIT_SSH_COMMAND and -o IdentityAgent=…
  mkdir -p "$HOME/.ssh" && chmod 700 "$HOME/.ssh"
  ln -sfn "$SOCKET" "$LINK_SOCKET"
}

bound() {
  # Capture the output first: grep -q in a pipe with pipefail makes status fail via SIGPIPE.
  local out
  out=$("$PREFIX/sshvault" status 2>/dev/null) || return 1
  [[ "$out" == *"vault fingerprint"* ]]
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
  echo "== LaunchAgent $LABEL loaded (starts at every login, log: $LOGDIR/agent.log)"
}

case "${1:-install}" in
install)
  install_binaries
  if bound; then
    install_launchagent
    cat <<EOF

Done. To use sshvault, add at the very top of ~/.ssh/config:

    Include ~/.ssh/sshvault/config

Hosts assigned to keys (sshvault keygen/import --hosts, sshvault hosts) then use sshvault.
To use it for all other hosts too, set under "Host *":

    IdentityAgent ~/.ssh/sshvault.sock

Check: ssh -T git@github.com  (a Touch ID dialog from sshvault-se should appear)
EOF
  else
    cat <<EOF

Programs installed. This Mac is not bound to a vault yet, so no LaunchAgent.
Continue with one of:
    sshvault init       new vault (first Mac)
    sshvault pair       pair with an existing vault (second Mac)
    sshvault recover    with the recovery passphrase (no other Mac available)
Then run scripts/install.sh again.
EOF
  fi
  ;;
uninstall)
  launchd bootout "$DOMAIN/$LABEL" 2>/dev/null
  rm -f "$PLIST"
  [[ -L "$LINK_BIN" ]] && rm -f "$LINK_BIN"
  [[ -L "$LINK_SOCKET" ]] && rm -f "$LINK_SOCKET"
  rm -rf "$PREFIX"
  echo "Removed. Vault ($HOME/Library/Mobile Documents/com~apple~CloudDocs/sshvault),"
  echo "device key and state ($SUPPORT) are unchanged."
  echo "If ~/.ssh/config points to ~/.ssh/sshvault.sock: restore the IdentityAgent line."
  ;;
status)
  for f in "$PREFIX/sshvault" "$PREFIX/sshvault-se" "$LINK_BIN" "$LINK_SOCKET" "$PLIST"; do
    [[ -e "$f" || -L "$f" ]] && echo "ok      $f" || echo "missing $f"
  done
  if [[ -z "$NO_LAUNCHD" ]] && launchctl print "$DOMAIN/$LABEL" >/dev/null 2>&1; then
    echo "Agent:  $(launchctl print "$DOMAIN/$LABEL" | awk '/^\tstate/ {print $3; exit}')"
  else
    echo "Agent:  not loaded"
  fi
  grep -n -i 'IdentityAgent' "$HOME/.ssh/config" 2>/dev/null | sed 's/^/ssh\/config: /' || true
  ;;
*)
  sed -n '2,10p' "$0" | sed 's/^# \{0,1\}//'
  exit 2
  ;;
esac
