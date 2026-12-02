#!/bin/zsh
# M0 spike: run sshvault-se as a LaunchAgent and check Touch ID / Secure Enclave.
#
#   se/scripts/m0-launchagent.sh install [policy]  build, sign ad hoc with Hardened Runtime,
#                                                  load the LaunchAgent (runs now and at every login)
#   se/scripts/m0-launchagent.sh run               trigger again
#   se/scripts/m0-launchagent.sh log               show results
#   se/scripts/m0-launchagent.sh uninstall         remove LaunchAgent and spike data
#
# Procedure for “unwrapping works after a reboot”: install → confirm Touch ID → reboot the Mac →
# after login the dialog appears again → log shows a line with "afterReboot":true,"ok":true.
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
  policy="${2:-presence}"
  swift build -c release --package-path "$PKG"
  mkdir -p "$SUPPORT" && chmod 700 "$SUPPORT" "${SUPPORT:h}"
  cp "$PKG/.build/release/sshvault-se" "$BIN"
  # Local signature: ad hoc, Hardened Runtime, no entitlements (exactly the M0 question).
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
    <string>--reason</string><string>approve the M0 LaunchAgent self-test</string>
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
  echo "Loaded. Confirm the Touch ID dialog, then: $0 log"
  ;;
run)
  launchctl kickstart -p "$DOMAIN/$LABEL"
  echo "Triggered. Confirm the Touch ID dialog, then: $0 log"
  ;;
log)
  codesign -dv "$BIN" 2>&1 | grep -E '^(Signature|CodeDirectory)' || true
  echo "Entitlements: $(codesign -d --entitlements - "$BIN" 2>/dev/null | grep -c key || true) keys"
  [[ -f "$DATA/state.json" ]] && echo "state: $(cat "$DATA/state.json")"
  echo "current bootTime: $(sysctl -n kern.boottime)"
  echo "--- $LOG"
  cat "$LOG" 2>/dev/null || echo "(still empty)"
  ;;
uninstall)
  launchctl bootout "$DOMAIN/$LABEL" 2>/dev/null || true
  rm -f "$PLIST"
  rm -rf "$SUPPORT"
  echo "Removed."
  ;;
*)
  sed -n '2,10p' "$0" | sed 's/^# \{0,1\}//'
  exit 2
  ;;
esac
