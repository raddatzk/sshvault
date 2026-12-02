#!/bin/zsh
# Build, notarize and package sshvault.app for a release tag, and render the Homebrew cask.
#
#   scripts/release-app.sh TAG [TAP_DIR]
#   scripts/release-app.sh --dry-run [TAP_DIR]   current checkout, no tag checks (to try it out)
#
#   TAG      a tag on HEAD, e.g. v0.2.0; the working tree must be clean
#   TAP_DIR  checkout of the tap (homebrew-tap): the cask goes to TAP_DIR/Casks/sshvault.rb and
#            is committed there, not pushed. Without it the cask is printed to stdout.
#
# Needs (DESIGN.md, M6): the "Developer ID Application" identity in the keychain, the profile
# app/profiles/developer-id.provisionprofile and the notarytool keychain profile
# "sshvault-notary" (xcrun notarytool store-credentials). This script never handles passwords.
#
# Result: build/sshvault-VERSION.zip (signed, notarized, stapled). Nothing is uploaded, pushed or
# published; the commands for that are printed at the end.
set -euo pipefail

REPO_DIR="${0:A:h:h}"
NOTARY_PROFILE="${NOTARY_PROFILE:-sshvault-notary}"
DRY=0
if [[ "${1:-}" == "--dry-run" ]]; then
  DRY=1
  shift
  TAG="$(git -C "$REPO_DIR" describe --tags --always --dirty)"
else
  TAG="${1:-}"
  [[ -n "$TAG" ]] || { sed -n '2,17p' "$0" | sed 's/^# \{0,1\}//'; exit 2; }
  shift
fi
TAP_DIR="${1:-}"
VERSION="${TAG#v}"

die() { echo "release-app: $*" >&2; exit 1; }
say() { echo "release-app: $*" >&2; }

origin=$(git -C "$REPO_DIR" remote get-url origin 2>/dev/null) || die "no 'origin' remote"
slug=$(print -r -- "$origin" | sed -E 's#^(git@github\.com:|https://github\.com/)##; s#\.git$##')
homepage="https://github.com/$slug"

if (( ! DRY )); then
  [[ "$TAG" == v[0-9]* ]] || die "tag must look like v1.2.3: $TAG"
  [[ "$(git -C "$REPO_DIR" rev-parse -q --verify "refs/tags/$TAG^{commit}")" == "$(git -C "$REPO_DIR" rev-parse HEAD)" ]] ||
    die "HEAD is not at $TAG (git checkout $TAG)"
  [[ -z "$(git -C "$REPO_DIR" status --porcelain --untracked-files=no)" ]] || die "working tree has changes"
fi
security find-identity -v -p codesigning | grep -q "Developer ID Application" ||
  die "no 'Developer ID Application' identity in the keychain"
[[ -f "$REPO_DIR/app/profiles/developer-id.provisionprofile" ]] ||
  die "missing app/profiles/developer-id.provisionprofile (Developer ID profile for me.raddatz.sshvault)"
xcrun notarytool history --keychain-profile "$NOTARY_PROFILE" >/dev/null 2>&1 ||
  die "notarytool profile '$NOTARY_PROFILE' not found (xcrun notarytool store-credentials $NOTARY_PROFILE …)"

say "build $TAG"
IDENTITY="Developer ID Application" VERSION="$TAG" "$REPO_DIR/app/build.sh" >&2
APP="$REPO_DIR/build/sshvault.app"
ZIP="$REPO_DIR/build/sshvault-$VERSION.zip"

say "notarize (this takes a minute or two)"
/bin/rm -f "${ZIP:?}"
ditto -c -k --keepParent "$APP" "$ZIP"
result=$(xcrun notarytool submit "$ZIP" --keychain-profile "$NOTARY_PROFILE" --wait --output-format json)
nstatus=$(print -r -- "$result" | python3 -c 'import json,sys; print(json.load(sys.stdin).get("status",""))')
id=$(print -r -- "$result" | python3 -c 'import json,sys; print(json.load(sys.stdin).get("id",""))')
if [[ "$nstatus" != "Accepted" ]]; then
  xcrun notarytool log "$id" --keychain-profile "$NOTARY_PROFILE" >&2 || true
  die "notarization $nstatus (id $id)"
fi

say "staple and package"
xcrun stapler staple -q "$APP"
/bin/rm -f "${ZIP:?}"
ditto -c -k --keepParent "$APP" "$ZIP"
spctl -a -t exec "$APP" || die "Gatekeeper does not accept the stapled app"
sha=$(shasum -a 256 "$ZIP" | cut -d' ' -f1)
say "$ZIP ($sha)"

cask=$(sed -e "s#{{HOMEPAGE}}#$homepage#g" -e "s#{{VERSION}}#$VERSION#g" -e "s#{{SHA256}}#$sha#g" \
  "$REPO_DIR/packaging/homebrew/sshvault-cask.rb.tmpl" | sed '1,3d')

if [[ -z "$TAP_DIR" ]]; then
  print -r -- "$cask"
else
  git -C "$TAP_DIR" rev-parse --git-dir >/dev/null 2>&1 || die "$TAP_DIR is not a git repository"
  mkdir -p "$TAP_DIR/Casks"
  print -r -- "$cask" > "$TAP_DIR/Casks/sshvault.rb"
  say "wrote $TAP_DIR/Casks/sshvault.rb"
  if (( DRY )); then
    say "dry run: not committed in the tap"
  else
    git -C "$TAP_DIR" add Casks/sshvault.rb
    git -C "$TAP_DIR" diff --cached --quiet -- Casks/sshvault.rb ||
      git -C "$TAP_DIR" commit -q -m "sshvault $VERSION (app)" -- Casks/sshvault.rb
    say "committed $(git -C "$TAP_DIR" log -1 --format='%h %s')"
  fi
fi

if (( ! DRY )); then
  cat >&2 <<EOF
release-app: publish (in this order, the cask points at the uploaded zip):
  gh release create $TAG "$ZIP" --repo $slug --title "sshvault $VERSION" --notes-from-tag   # or: gh release upload $TAG "$ZIP"
  ${TAP_DIR:+git -C $TAP_DIR push}
EOF
fi
