#!/bin/zsh
# Provide the Developer ID signing material to scripts/release-app.sh on a CI runner
# (.github/workflows/release.yml). Only for ephemeral runners: it changes the user's keychain
# search list and refuses to run outside CI.
#
#   scripts/ci-signing.sh setup     temporary keychain with the identity; profile, API key and
#                                   Sparkle key as files
#   scripts/ci-signing.sh cleanup   delete the keychain and the files again
#
# setup reads these variables (GitHub secrets, see README "Publishing a release"):
#   DEVELOPER_ID_P12_BASE64      base64 of the exported "Developer ID Application" identity (.p12)
#   DEVELOPER_ID_P12_PASSWORD    the password chosen when exporting the .p12
#   DEVELOPER_ID_PROFILE_BASE64  base64 of the Developer ID provisioning profile for me.raddatz.sshvault
#   NOTARY_API_KEY_BASE64        base64 of the App Store Connect API key (AuthKey_….p8)
#   NOTARY_API_KEY_ID            its key ID
#   NOTARY_API_ISSUER_ID         the issuer ID (empty for an individual key)
#   SPARKLE_PRIVATE_KEY          the Sparkle EdDSA private key (generate_keys --account sshvault -x)
# and appends PROFILE, NOTARY_KEY, NOTARY_KEY_ID, NOTARY_ISSUER and SPARKLE_KEY_FILE to $GITHUB_ENV
# for release-app.sh. The keychain password is random and never leaves the job.
set -euo pipefail

[[ -n "${CI:-}" && -n "${RUNNER_TEMP:-}" ]] || {
  echo "ci-signing: only for CI runners (needs CI and RUNNER_TEMP)" >&2; exit 1; }

WORK="$RUNNER_TEMP/sshvault-signing"
KEYCHAIN="$WORK/signing.keychain-db"
say() { echo "ci-signing: $*" >&2; }
die() { echo "ci-signing: $*" >&2; exit 1; }

setup() {
  local v
  for v in DEVELOPER_ID_P12_BASE64 DEVELOPER_ID_P12_PASSWORD DEVELOPER_ID_PROFILE_BASE64 \
    NOTARY_API_KEY_BASE64 NOTARY_API_KEY_ID SPARKLE_PRIVATE_KEY; do
    [[ -n "${(P)v:-}" ]] || die "secret $v is not set"
  done
  /bin/rm -rf "${WORK:?}"
  mkdir -m 700 -p "$WORK"

  local kpass
  kpass=$(openssl rand -hex 24)
  if [[ -n "${GITHUB_ACTIONS:-}" ]]; then echo "::add-mask::$kpass"; fi
  security create-keychain -p "$kpass" "$KEYCHAIN"
  security set-keychain-settings -lut 7200 "$KEYCHAIN"
  security unlock-keychain -p "$kpass" "$KEYCHAIN"

  print -rn -- "$DEVELOPER_ID_P12_BASE64" | base64 -D > "$WORK/identity.p12"
  security import "$WORK/identity.p12" -k "$KEYCHAIN" -f pkcs12 \
    -P "$DEVELOPER_ID_P12_PASSWORD" -T /usr/bin/codesign >/dev/null
  /bin/rm -f "$WORK/identity.p12"
  # Let codesign use the key without a dialog.
  security set-key-partition-list -S apple-tool:,apple:,codesign: -s -k "$kpass" "$KEYCHAIN" >/dev/null
  # Search list: the temporary keychain first, the existing ones after it.
  security list-keychains -d user -s "$KEYCHAIN" \
    ${(f)"$(security list-keychains -d user | sed -E 's/^[[:space:]]*"(.*)"[[:space:]]*$/\1/')"}

  # The runner images ship Apple's intermediates; fetch Developer ID G2 if this one does not.
  if ! security find-certificate -c "Developer ID Certification Authority" >/dev/null 2>&1; then
    say "importing the Developer ID G2 intermediate from apple.com"
    curl -fsSL https://www.apple.com/certificateauthority/DeveloperIDG2CA.cer -o "$WORK/DeveloperIDG2CA.cer"
    security import "$WORK/DeveloperIDG2CA.cer" -k "$KEYCHAIN" >/dev/null
  fi
  security find-identity -v -p codesigning "$KEYCHAIN" | grep -q "Developer ID Application" ||
    die "the .p12 holds no valid 'Developer ID Application' identity"

  print -rn -- "$DEVELOPER_ID_PROFILE_BASE64" | base64 -D > "$WORK/developer-id.provisionprofile"
  security cms -D -i "$WORK/developer-id.provisionprofile" >/dev/null ||
    die "DEVELOPER_ID_PROFILE_BASE64 is not a provisioning profile"
  print -rn -- "$NOTARY_API_KEY_BASE64" | base64 -D > "$WORK/AuthKey.p8"
  grep -q 'BEGIN PRIVATE KEY' "$WORK/AuthKey.p8" ||
    die "NOTARY_API_KEY_BASE64 is not an App Store Connect API key (.p8)"
  chmod 600 "$WORK/AuthKey.p8"

  # Sparkle's private key, as generate_appcast --ed-key-file reads it.
  print -rn -- "$SPARKLE_PRIVATE_KEY" > "$WORK/sparkle.key"
  chmod 600 "$WORK/sparkle.key"

  if [[ -n "${GITHUB_ENV:-}" ]]; then
    {
      echo "PROFILE=$WORK/developer-id.provisionprofile"
      echo "NOTARY_KEY=$WORK/AuthKey.p8"
      echo "NOTARY_KEY_ID=$NOTARY_API_KEY_ID"
      echo "NOTARY_ISSUER=${NOTARY_API_ISSUER_ID:-}"
      echo "SPARKLE_KEY_FILE=$WORK/sparkle.key"
    } >> "$GITHUB_ENV"
  fi
  say "ready: $(security find-identity -v -p codesigning "$KEYCHAIN" | grep -o '"Developer ID Application[^"]*"' | head -1)"
}

cleanup() {
  security delete-keychain "$KEYCHAIN" 2>/dev/null || true
  /bin/rm -rf "${WORK:?}"
  say "removed the temporary keychain and files"
}

case "${1:-}" in
  setup) setup ;;
  cleanup) cleanup ;;
  *) sed -n '2,20p' "$0" | sed 's/^# \{0,1\}//'; exit 2 ;;
esac
