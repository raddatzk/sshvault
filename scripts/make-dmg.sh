#!/bin/zsh
# Package an app as a disk image for direct download: the app next to a link to /Applications, so
# installing is one drag. The image is signed with IDENTITY (secure timestamp unless ad hoc);
# notarizing and stapling it is the caller's job (release-app.sh).
#
#   scripts/make-dmg.sh APP DMG [IDENTITY]     e.g. build/sshvault.app build/sshvault-1.0.0.dmg
#
# Zip stays the format for Sparkle and Homebrew; the disk image is only for people who download by
# hand. Built with hdiutil alone (no Finder scripting), so it works on a CI runner without a GUI.
set -euo pipefail

APP="${1:?usage: make-dmg.sh APP DMG [IDENTITY]}"
DMG="${2:?usage: make-dmg.sh APP DMG [IDENTITY]}"
IDENTITY="${3:-}"
[[ -d "$APP" ]] || { echo "make-dmg: no such app: $APP" >&2; exit 1; }

name="${${APP:t}%.app}"
tmp="$(mktemp -d)"
trap '/bin/rm -rf "${tmp:?}"' EXIT
stage="$tmp/$name"
mkdir -p "$stage"

ditto "$APP" "$stage/${APP:t}"
ln -s /Applications "$stage/Applications"

/bin/rm -f "${DMG:?}"
hdiutil create -quiet -volname "$name" -srcfolder "$stage" -fs HFS+ -format ULFO -ov "$DMG"

if [[ -n "$IDENTITY" ]]; then
  ts=(--timestamp)
  if [[ "$IDENTITY" == "-" ]]; then ts=(); fi
  codesign --force --sign "$IDENTITY" "${ts[@]}" "$DMG"
  codesign --verify --strict "$DMG"
fi
echo "make-dmg: $DMG" >&2
