#!/bin/zsh
# The disk image of a release: package a notarized, stapled app with make-dmg.sh, sign the image with
# Developer ID, notarize and staple it, and check it with Gatekeeper. Used by release-app.sh and by
# attach-dmg.sh (a disk image for a release that is already out).
#
#   scripts/release-dmg.sh APP DMG
#
# Notary credentials as in release-app.sh: NOTARY_KEY (path to the AuthKey_….p8), NOTARY_KEY_ID and
# NOTARY_ISSUER (CI, scripts/ci-signing.sh), or the keychain profile NOTARY_PROFILE (default
# "sshvault-notary").
set -euo pipefail

APP="${1:?usage: release-dmg.sh APP DMG}"
DMG="${2:?usage: release-dmg.sh APP DMG}"
REPO_DIR="${0:A:h:h}"

die() { echo "release-dmg: $*" >&2; exit 1; }

if [[ -n "${NOTARY_KEY:-}" ]]; then
  auth=(--key "$NOTARY_KEY" --key-id "${NOTARY_KEY_ID:?NOTARY_KEY_ID must be set with NOTARY_KEY}")
  if [[ -n "${NOTARY_ISSUER:-}" ]]; then auth+=(--issuer "$NOTARY_ISSUER"); fi
else
  auth=(--keychain-profile "${NOTARY_PROFILE:-sshvault-notary}")
fi

# The image holds the stapled app, so the app works offline even without the image's own ticket.
xcrun stapler validate -q "$APP" || die "the app is not stapled: $APP"

"$REPO_DIR/scripts/make-dmg.sh" "$APP" "$DMG" "Developer ID Application"

echo "release-dmg: notarize ${DMG:t}" >&2
result=$(xcrun notarytool submit "$DMG" "${auth[@]}" --wait --output-format json)
nstatus=$(print -r -- "$result" | python3 -c 'import json,sys; print(json.load(sys.stdin).get("status",""))')
id=$(print -r -- "$result" | python3 -c 'import json,sys; print(json.load(sys.stdin).get("id",""))')
if [[ "$nstatus" != "Accepted" ]]; then
  xcrun notarytool log "$id" "${auth[@]}" >&2 || true
  die "notarization of ${DMG:t}: $nstatus (id $id)"
fi

xcrun stapler staple -q "$DMG"
spctl -a -t open --context context:primary-signature "$DMG" || die "Gatekeeper does not accept ${DMG:t}"
echo "release-dmg: $DMG" >&2
