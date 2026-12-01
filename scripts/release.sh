#!/bin/zsh
# Render the Homebrew formula for a pushed release tag.
#
#   scripts/release.sh TAG [TAP_DIR]
#
#   TAG      an existing tag that is already pushed to GitHub, e.g. v0.1.0
#   TAP_DIR  checkout of your tap repository (homebrew-tap); the formula is written to
#            TAP_DIR/Formula/sshvault.rb and committed there ("sshvault 0.1.0"), not pushed.
#            Without it, the formula is printed to stdout.
#
# The repository is taken from the "origin" remote (github.com/<owner>/<repo>). The checksum
# is computed from the archive GitHub serves for the tag, which is what Homebrew downloads.
# Nothing is pushed or published by this script.
set -euo pipefail

REPO_DIR="${0:A:h:h}"
TAG="${1:-}"
TAP_DIR="${2:-}"
[[ -n "$TAG" ]] || { sed -n '2,13p' "$0" | sed 's/^# \{0,1\}//'; exit 2; }

origin=$(git -C "$REPO_DIR" remote get-url origin 2>/dev/null) || {
  echo "release: no 'origin' remote; push sshvault to GitHub first" >&2; exit 1; }
slug=$(print -r -- "$origin" | sed -E 's#^(git@github\.com:|https://github\.com/)##; s#\.git$##')
[[ "$slug" == */* ]] || { echo "release: cannot read owner/repo from $origin" >&2; exit 1; }

git -C "$REPO_DIR" rev-parse -q --verify "refs/tags/$TAG" >/dev/null || {
  echo "release: tag $TAG does not exist (git tag -s $TAG && git push origin $TAG)" >&2; exit 1; }
git -C "$REPO_DIR" ls-remote --exit-code --tags origin "refs/tags/$TAG" >/dev/null || {
  echo "release: tag $TAG is not pushed (git push origin $TAG)" >&2; exit 1; }

homepage="https://github.com/$slug"
url="$homepage/archive/refs/tags/$TAG.tar.gz"
echo "release: downloading $url" >&2
sha=$(curl -fsSL "$url" | shasum -a 256 | cut -d' ' -f1)

formula=$(sed -e "s#{{HOMEPAGE}}#$homepage#g" -e "s#{{URL}}#$url#g" -e "s#{{SHA256}}#$sha#g" \
  "$REPO_DIR/packaging/homebrew/sshvault.rb.tmpl")
# Drop the template note (first three comment lines).
formula=$(print -r -- "$formula" | sed '1,3d')

if [[ -z "$TAP_DIR" ]]; then
  print -r -- "$formula"
else
  git -C "$TAP_DIR" rev-parse --git-dir >/dev/null 2>&1 || {
    echo "release: $TAP_DIR is not a git repository (clone github.com/${slug%%/*}/homebrew-tap)" >&2; exit 1; }
  mkdir -p "$TAP_DIR/Formula"
  print -r -- "$formula" > "$TAP_DIR/Formula/sshvault.rb"
  echo "release: wrote $TAP_DIR/Formula/sshvault.rb ($TAG, sha256 $sha)" >&2
  git -C "$TAP_DIR" add Formula/sshvault.rb
  if git -C "$TAP_DIR" diff --cached --quiet -- Formula/sshvault.rb; then
    echo "release: formula unchanged, nothing to commit" >&2
  else
    # Commit only the formula; other changes in the tap stay untouched.
    git -C "$TAP_DIR" commit -q -m "sshvault ${TAG#v}" -- Formula/sshvault.rb
    echo "release: committed $(git -C "$TAP_DIR" log -1 --format='%h %s')" >&2
  fi
  echo "release: publish with: git -C $TAP_DIR push" >&2
  echo "release: users: update sshvault on all Macs before using new features (older versions refuse newer vault data)" >&2
fi
