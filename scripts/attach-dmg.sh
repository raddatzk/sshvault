#!/bin/zsh
# Add the disk image to a release that is already published: take the app from the release's zip
# (already notarized and stapled, so nothing is rebuilt), package it with release-dmg.sh and upload
# the image to the same release. The zip, the appcast and the cask stay as they are.
#
#   scripts/attach-dmg.sh TAG       e.g. v1.0.0
#
# Needs gh (signed in, or GH_TOKEN) and the notary credentials of release-dmg.sh. CI runs it from
# the "Disk image" workflow (.github/workflows/disk-image.yml).
set -euo pipefail

TAG="${1:?usage: attach-dmg.sh TAG}"
VERSION="${TAG#v}"
REPO_DIR="${0:A:h:h}"
DMG="$REPO_DIR/build/sshvault-$VERSION.dmg"

die() { echo "attach-dmg: $*" >&2; exit 1; }

tmp="$(mktemp -d)"
trap '/bin/rm -rf "${tmp:?}"' EXIT

repo=()
if [[ -n "${GITHUB_REPOSITORY:-}" ]]; then repo=(--repo "$GITHUB_REPOSITORY"); fi

cd "$REPO_DIR"
gh release download "$TAG" "${repo[@]}" --pattern "sshvault-$VERSION.zip" --dir "$tmp" ||
  die "release $TAG has no sshvault-$VERSION.zip"
ditto -x -k "$tmp/sshvault-$VERSION.zip" "$tmp/app"
[[ -d "$tmp/app/sshvault.app" ]] || die "no sshvault.app in the zip"
codesign --verify --deep --strict "$tmp/app/sshvault.app" || die "the released app's signature does not verify"

mkdir -p "$REPO_DIR/build"
"$REPO_DIR/scripts/release-dmg.sh" "$tmp/app/sshvault.app" "$DMG"
gh release upload "$TAG" "$DMG" --clobber "${repo[@]}"
echo "attach-dmg: uploaded ${DMG:t} to $TAG" >&2
