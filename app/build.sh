#!/bin/zsh
# Assemble and sign build/sshvault.app (DESIGN.md, M6).
#
#   app/build.sh                         sign with the "Apple Development" identity
#   IDENTITY="Developer ID Application: …" app/build.sh
#   PROFILE=path/to.provisionprofile app/build.sh   embed a profile and the keychain entitlements
#
# Layout:
#   Contents/MacOS/sshvault          SwiftUI app (main window, menu bar extra)
#   Contents/Helpers/sshvault        Go CLI and agent
#   Contents/Helpers/sshvault-se     Swift helper (Secure Enclave, Touch ID)
set -euo pipefail

REPO="${0:A:h:h}"
OUT="$REPO/build/sshvault.app"
BUNDLE_ID="me.raddatz.sshvault"
TEAM_ID="MDQY93XVHF"
IDENTITY="${IDENTITY:-Apple Development}"
PROFILE="${PROFILE:-}"
VERSION="${VERSION:-$(git -C "$REPO" describe --tags --always --dirty 2>/dev/null | sed 's/^v//')}"

echo "== build"
make -C "$REPO" build >/dev/null
swift build -c release --package-path "$REPO/app" 2>&1 | grep -E 'error|Build complete' || true

echo "== assemble $OUT"
rm -rf "${OUT:?}"
mkdir -p "$OUT/Contents/MacOS" "$OUT/Contents/Helpers"
# SwiftPM records the deployment target as the SDK version (sdk 14.0). AppKit then runs the
# app in compatibility mode with the old window style (flat sidebar, square titlebar corner).
# Record the SDK actually used, so the app gets the current system design.
vtool -set-build-version macos 14.0 "$(xcrun --show-sdk-version)" -replace \
  -output "$OUT/Contents/MacOS/sshvault" "$REPO/app/.build/release/SSHVaultApp" 2>/dev/null
/bin/cp -f "$REPO/bin/sshvault" "$OUT/Contents/Helpers/sshvault"
/bin/cp -f "$REPO/bin/sshvault-se" "$OUT/Contents/Helpers/sshvault-se"
cat > "$OUT/Contents/Info.plist" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleIdentifier</key><string>$BUNDLE_ID</string>
  <key>CFBundleName</key><string>sshvault</string>
  <key>CFBundleDisplayName</key><string>sshvault</string>
  <key>CFBundleExecutable</key><string>sshvault</string>
  <key>CFBundlePackageType</key><string>APPL</string>
  <key>CFBundleShortVersionString</key><string>${VERSION:-0.0.0}</string>
  <key>CFBundleVersion</key><string>${VERSION:-0.0.0}</string>
  <key>LSMinimumSystemVersion</key><string>14.0</string>
  <key>NSHumanReadableCopyright</key><string>MIT License</string>
</dict>
</plist>
EOF

# Spike: a LaunchAgent inside the bundle for SMAppService.agent(plistName:). It only prints
# the version, so registering it has no effect beyond the log line.
mkdir -p "$OUT/Contents/Library/LaunchAgents"
cat > "$OUT/Contents/Library/LaunchAgents/$BUNDLE_ID.spike.plist" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>$BUNDLE_ID.spike</string>
  <key>BundleProgram</key><string>Contents/Helpers/sshvault</string>
  <key>ProgramArguments</key><array><string>sshvault</string><string>version</string></array>
  <key>RunAtLoad</key><true/>
  <key>StandardOutPath</key><string>/private/tmp/sshvault-spike-agent.log</string>
  <key>StandardErrorPath</key><string>/private/tmp/sshvault-spike-agent.log</string>
</dict>
</plist>
EOF

ENT=()
if [[ -n "$PROFILE" ]]; then
  /bin/cp -f "$PROFILE" "$OUT/Contents/embedded.provisionprofile"
  ENTFILE="$REPO/build/sshvault.entitlements"
  cat > "$ENTFILE" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>com.apple.application-identifier</key><string>$TEAM_ID.$BUNDLE_ID</string>
  <key>com.apple.developer.team-identifier</key><string>$TEAM_ID</string>
  <key>keychain-access-groups</key><array><string>$TEAM_ID.$BUNDLE_ID</string></array>
</dict>
</plist>
EOF
  ENT=(--entitlements "$ENTFILE")
fi

# Notarization requires a secure timestamp; development builds skip the network round trip.
TS=--timestamp=none
[[ "$IDENTITY" == Developer\ ID* ]] && TS=--timestamp

echo "== sign with \"$IDENTITY\"${PROFILE:+ (profile + keychain entitlements on the app)}"
# Inside out: helpers first, then the app. Hardened runtime everywhere, no get-task-allow.
for h in sshvault sshvault-se; do
  codesign --force --options runtime "$TS" --sign "$IDENTITY" \
    --identifier "$BUNDLE_ID.$h" "$OUT/Contents/Helpers/$h"
done
codesign --force --options runtime "$TS" --sign "$IDENTITY" "${ENT[@]}" "$OUT"
codesign --verify --deep --strict "$OUT"
echo "== ok: $OUT"
codesign -dv "$OUT" 2>&1 | grep -E '^(Identifier|TeamIdentifier|Authority=Apple Development|Authority=Developer ID)' || true
