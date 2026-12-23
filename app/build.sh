#!/bin/zsh
# Assemble and sign build/sshvault.app (DESIGN.md, M6).
#
#   app/build.sh                                       sign with "Apple Development"
#   IDENTITY="Developer ID Application" app/build.sh   for distribution (secure timestamp)
#   PROFILE=path/to.provisionprofile app/build.sh      embed this profile instead of the default
#
# Provisioning profiles (not in git, they are account data): app/profiles/development.provisionprofile
# and app/profiles/developer-id.provisionprofile. If the one matching IDENTITY exists, it is embedded
# in the app and the helper app together with the keychain entitlements; otherwise both are signed
# without entitlements (the keychain access group is then not available).
#
# Layout:
#   Contents/MacOS/sshvault                             SwiftUI app (main window, menu bar popover)
#   Contents/Helpers/sshvault                           Go CLI and agent
#   Contents/Helpers/sshvault-se.app/Contents/MacOS/…   Swift helper (Secure Enclave, Touch ID) as a
#                                                       nested app: only a bundle may carry a profile
#                                                       and the keychain entitlement (M6.0)
#   Contents/Frameworks/Sparkle.framework               self-updates (DESIGN.md, "Self-updates with
#                                                       Sparkle"), re-signed with our identity
#
# Self-updates: only Developer ID builds get SUPublicEDKey (below); every other build leaves the
# updater off, so Sparkle never replaces a development build with a release.
set -euo pipefail

REPO="${0:A:h:h}"
OUT="$REPO/build/sshvault.app"
BUNDLE_ID="me.raddatz.sshvault"
TEAM_ID="MDQY93XVHF"
IDENTITY="${IDENTITY:-Apple Development}"
PROFILE="${PROFILE:-}"
if [[ -z "$PROFILE" ]]; then
  case "$IDENTITY" in
    Developer\ ID*) PROFILE="$REPO/app/profiles/developer-id.provisionprofile" ;;
    *)              PROFILE="$REPO/app/profiles/development.provisionprofile" ;;
  esac
  [[ -f "$PROFILE" ]] || PROFILE=""
fi
# NO_PROFILE=1: no profile and no entitlements, e.g. with IDENTITY=- for UI tests whose device keys
# must not go into the real keychain.
[[ -n "${NO_PROFILE:-}" ]] && PROFILE=""
HELPER_APP="Contents/Helpers/sshvault-se.app"
# VERSION as the Go binary prints it (v0.2.0, v0.2.0-3-gabc-dirty); the bundle's version keys
# take the numeric part, the full one goes to SSHVaultVersion (the app compares it with the agent).
VERSION="${VERSION:-$(git -C "$REPO" describe --tags --always --dirty 2>/dev/null || echo dev)}"
SHORT="$(print -r -- "${VERSION#v}" | grep -oE '^[0-9]+(\.[0-9]+){0,2}' || echo 0.0.0)"
# CFBundleVersion: the commit count, which grows with every release (Sparkle compares it; a tag
# like v1.0.0-rc1 and v1.0.0 would share the numeric part). Needs the full history (CI: fetch-depth 0).
BUILDNUM="$(git -C "$REPO" rev-list --count HEAD 2>/dev/null || echo 1)"
# Sparkle (DESIGN.md, "Self-updates with Sparkle"): the update feed and the public half of
# sshvault's EdDSA key (keychain account "sshvault", README "Sparkle key").
SPARKLE_FEED="https://github.com/raddatzk/sshvault/releases/latest/download/appcast.xml"
SPARKLE_PUBLIC_KEY="ufmr6pPfwE7/n0VnTnNviApoK0+LPRBI7s+Cdw28iGY="
ED_KEY=""
[[ "$IDENTITY" == Developer\ ID* ]] && ED_KEY="$SPARKLE_PUBLIC_KEY"
# The SU… keys in Info.plist below: a daily check; the archive's EdDSA signature is checked before
# it is unpacked; the feed itself must be signed with the same key and name this bundle id; no
# fallback to "same Developer ID team" for key rotation (SUSignedFeedFailureExpirationInterval 0,
# SUAllowsKeyRotationBeforeExtraction false). Without the EdDSA key there are no more updates.

echo "== build"
# The app's CLI ignores $SSHVAULT_SE (enclave.AllowHelperOverride): it only uses its bundled helper.
make -C "$REPO" build VERSION="$VERSION" GOLDFLAGS="-X sshvault/internal/enclave.AllowHelperOverride=no" >/dev/null
swift build -c release --package-path "$REPO/app" 2>&1 | grep -E 'error|Build complete' || true
SPARKLE_SRC="$REPO/app/.build/release/Sparkle.framework"
[[ -d "$SPARKLE_SRC" ]] || { echo "build.sh: no $SPARKLE_SRC (swift build failed?)" >&2; exit 1; }

echo "== assemble $OUT"
rm -rf "${OUT:?}"
mkdir -p "$OUT/Contents/MacOS" "$OUT/Contents/Helpers" "$OUT/Contents/Frameworks"
# SwiftPM records the deployment target as the SDK version (sdk 26.0). AppKit then runs the
# app in compatibility mode with the old window style (flat sidebar, square titlebar corner).
# Record the SDK actually used, so the app gets the current system design.
vtool -set-build-version macos 26.0 "$(xcrun --show-sdk-version)" -replace \
  -output "$OUT/Contents/MacOS/sshvault" "$REPO/app/.build/release/SSHVaultApp" 2>/dev/null
/bin/cp -f "$REPO/bin/sshvault" "$OUT/Contents/Helpers/sshvault"
# Sparkle, found through the rpath @executable_path/../Frameworks (app/Package.swift). Without the
# headers, and without the XPC services: those are only for sandboxed apps (Sparkle's sandboxing
# guide), and sshvault is not sandboxed, so they would be signed code nobody calls.
ditto "$SPARKLE_SRC" "$OUT/Contents/Frameworks/Sparkle.framework"
SPARKLE="$OUT/Contents/Frameworks/Sparkle.framework"
/bin/rm -rf "${SPARKLE:?}"/{Headers,PrivateHeaders,Modules,XPCServices} \
  "${SPARKLE:?}"/Versions/B/{Headers,PrivateHeaders,Modules,XPCServices}
# Icon (app/icon/make-icon.swift) for the app and the helper app: the helper's Touch ID dialog shows it.
mkdir -p "$OUT/Contents/Resources" "$OUT/$HELPER_APP/Contents/Resources"
/bin/cp -f "$REPO/app/icon/AppIcon.icns" "$OUT/Contents/Resources/AppIcon.icns"
/bin/cp -f "$REPO/app/icon/AppIcon.icns" "$OUT/$HELPER_APP/Contents/Resources/AppIcon.icns"
# Translations of the app's texts (app/l10n, checked by app/l10n/check.sh).
/bin/cp -Rf "$REPO"/app/l10n/*.lproj "$OUT/Contents/Resources/"
mkdir -p "$OUT/$HELPER_APP/Contents/MacOS"
/bin/cp -f "$REPO/bin/sshvault-se" "$OUT/$HELPER_APP/Contents/MacOS/sshvault-se"
# CFBundleName is what the Touch ID dialog shows; LSUIElement keeps it out of the Dock.
cat > "$OUT/$HELPER_APP/Contents/Info.plist" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleIdentifier</key><string>$BUNDLE_ID.se</string>
  <key>CFBundleName</key><string>sshvault</string>
  <key>CFBundleIconFile</key><string>AppIcon</string>
  <key>CFBundleDisplayName</key><string>sshvault</string>
  <key>CFBundleExecutable</key><string>sshvault-se</string>
  <key>CFBundlePackageType</key><string>APPL</string>
  <key>CFBundleShortVersionString</key><string>$SHORT</string>
  <key>CFBundleVersion</key><string>$BUILDNUM</string>
  <key>SSHVaultVersion</key><string>$VERSION</string>
  <key>LSMinimumSystemVersion</key><string>14.0</string>
  <key>LSUIElement</key><true/>
</dict>
</plist>
EOF
cat > "$OUT/Contents/Info.plist" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleIdentifier</key><string>$BUNDLE_ID</string>
  <key>CFBundleName</key><string>sshvault</string>
  <key>CFBundleIconFile</key><string>AppIcon</string>
  <key>CFBundleDisplayName</key><string>sshvault</string>
  <key>CFBundleExecutable</key><string>sshvault</string>
  <key>CFBundlePackageType</key><string>APPL</string>
  <key>CFBundleShortVersionString</key><string>$SHORT</string>
  <key>CFBundleVersion</key><string>$BUILDNUM</string>
  <key>SSHVaultVersion</key><string>$VERSION</string>
  <key>LSMinimumSystemVersion</key><string>26.0</string>
  <key>SUFeedURL</key><string>$SPARKLE_FEED</string>
  <key>SUPublicEDKey</key><string>$ED_KEY</string>
  <key>SUEnableAutomaticChecks</key><true/>
  <key>SUScheduledCheckInterval</key><integer>86400</integer>
  <key>SUVerifyUpdateBeforeExtraction</key><true/>
  <key>SURequireSignedFeed</key><true/>
  <key>SURequireFeedBundleIdentifier</key><true/>
  <key>SUSignedFeedFailureExpirationInterval</key><integer>0</integer>
  <key>SUAllowsKeyRotationBeforeExtraction</key><false/>
  <key>CFBundleDevelopmentRegion</key><string>en</string>
  <key>CFBundleLocalizations</key><array><string>en</string><string>de</string></array>
  <key>NSHumanReadableCopyright</key><string>MIT License</string>
</dict>
</plist>
EOF

# The agent as a LaunchAgent inside the bundle; the app registers it with SMAppService
# (the switch in the menu bar popover). Paths in the bundle cannot be per user, hence --log with ~/.
mkdir -p "$OUT/Contents/Library/LaunchAgents"
cat > "$OUT/Contents/Library/LaunchAgents/$BUNDLE_ID.agent.plist" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>$BUNDLE_ID.agent</string>
  <key>BundleProgram</key><string>Contents/Helpers/sshvault</string>
  <key>ProgramArguments</key>
  <array><string>sshvault</string><string>agent</string><string>--log</string><string>~/Library/Logs/sshvault/agent.log</string></array>
  <key>AssociatedBundleIdentifiers</key><array><string>$BUNDLE_ID</string></array>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><dict><key>SuccessfulExit</key><false/></dict>
  <key>ThrottleInterval</key><integer>10</integer>
  <key>LimitLoadToSessionType</key><string>Aqua</string>
  <key>ProcessType</key><string>Interactive</string>
</dict>
</plist>
EOF
plutil -lint -s "$OUT/Contents/Library/LaunchAgents/$BUNDLE_ID.agent.plist"

ENT=()
if [[ -n "$PROFILE" ]]; then
  # Only the helper app uses the keychain; the main app gets neither profile nor entitlements.
  /bin/cp -f "$PROFILE" "$OUT/$HELPER_APP/Contents/embedded.provisionprofile"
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

echo "== sign with \"$IDENTITY\"${PROFILE:+ (profile ${PROFILE:t} + keychain entitlement on the helper app)}"
# Inside out: Sparkle's helpers and the framework, then our helpers, then the app. Hardened
# runtime everywhere, no get-task-allow. Sparkle comes signed by its own project; library
# validation of the hardened runtime loads only frameworks of our team, so it is re-signed.
codesign --force --options runtime "$TS" --sign "$IDENTITY" "$SPARKLE/Versions/B/Autoupdate"
codesign --force --options runtime "$TS" --sign "$IDENTITY" "$SPARKLE/Versions/B/Updater.app"
codesign --force --options runtime "$TS" --sign "$IDENTITY" "$SPARKLE"
codesign --force --options runtime "$TS" --sign "$IDENTITY" \
  --identifier "$BUNDLE_ID.sshvault" "$OUT/Contents/Helpers/sshvault"
codesign --force --options runtime "$TS" --sign "$IDENTITY" "${ENT[@]}" "$OUT/$HELPER_APP"
codesign --force --options runtime "$TS" --sign "$IDENTITY" "$OUT"
codesign --verify --deep --strict "$OUT"
# A development build must not stand in for the installed app: LaunchServices would otherwise
# know two bundles with the same identifiers (notifications then fail for the helper).
# Spotlight would register it again, so build/ is not indexed.
touch "$REPO/build/.metadata_never_index"
LSREGISTER=/System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework/Support/lsregister
"$LSREGISTER" -u "$OUT/$HELPER_APP" >/dev/null 2>&1 || true
"$LSREGISTER" -u "$OUT" >/dev/null 2>&1 || true
echo "== ok: $OUT"
codesign -dv "$OUT" 2>&1 | grep -E '^(Identifier|TeamIdentifier|Authority=Apple Development|Authority=Developer ID)' || true
