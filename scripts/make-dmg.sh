#!/bin/zsh
# Package an app as a disk image for direct download: a window with the app on the left, the
# Applications link on the right and a background with an arrow and a caption between them, so
# installing is one drag. The image is signed with IDENTITY (secure timestamp unless ad hoc);
# notarizing and stapling it is the caller's job (release-dmg.sh).
#
#   scripts/make-dmg.sh APP DMG [IDENTITY]     e.g. build/sshvault.app build/sshvault-1.0.0.dmg
#
# The layout is written by dmgbuild (packaging/dmg/settings.py; no Finder scripting, so it works on
# a CI runner), installed once into build/dmgbuild (a venv, pinned version). The background is drawn
# by packaging/dmg/background.swift in the app's colour (ACCENT). Zip stays the format for Sparkle
# and Homebrew; the disk image is only for people who download by hand.
set -euo pipefail

APP="${1:?usage: make-dmg.sh APP DMG [IDENTITY]}"
DMG="${2:?usage: make-dmg.sh APP DMG [IDENTITY]}"
IDENTITY="${3:-}"
REPO_DIR="${0:A:h:h}"
ACCENT="2F4A80"           # the app's colour, hex RGB
DMGBUILD_VERSION="2.0.0"

die() { echo "make-dmg: $*" >&2; exit 1; }
[[ -d "$APP" ]] || die "no such app: $APP"
name="${${APP:t}%.app}"

venv="$REPO_DIR/build/dmgbuild"
if [[ ! -x "$venv/bin/dmgbuild" ]] || [[ "$("$venv/bin/dmgbuild" --version 2>/dev/null)" != *"$DMGBUILD_VERSION"* ]]; then
  echo "make-dmg: installing dmgbuild $DMGBUILD_VERSION into build/dmgbuild" >&2
  python3 -m venv "$venv"
  "$venv/bin/pip" install --quiet --disable-pip-version-check "dmgbuild==$DMGBUILD_VERSION"
fi

tmp="$(mktemp -d)"
trap '/bin/rm -rf "${tmp:?}"' EXIT
swift "$REPO_DIR/packaging/dmg/background.swift" "$name" "$ACCENT" "$tmp" || die "could not draw the background"

/bin/rm -f "${DMG:?}"
"$venv/bin/dmgbuild" -s "$REPO_DIR/packaging/dmg/settings.py" \
  -D app="${APP:A}" -D background="$tmp/background.png" "$name" "$DMG" >&2

# The app inside must still verify: anything that writes Finder info onto the bundle breaks its seal.
mount="$tmp/mount"
mkdir -p "$mount"
hdiutil attach -quiet -nobrowse -readonly -mountpoint "$mount" "$DMG"
verified=0
codesign --verify --deep --strict "$mount/${APP:t}" && verified=1
hdiutil detach -quiet "$mount"
(( verified )) || die "the app inside the disk image does not verify"

if [[ -n "$IDENTITY" ]]; then
  ts=(--timestamp)
  if [[ "$IDENTITY" == "-" ]]; then ts=(); fi
  codesign --force --sign "$IDENTITY" "${ts[@]}" "$DMG"
  codesign --verify --strict "$DMG"
fi
echo "make-dmg: $DMG" >&2
