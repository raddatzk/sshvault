#!/bin/zsh
# Checks that every localizable text of the app has a German translation and that no stale
# translations are left. The keys come from the compiler (swiftc -emit-localized-strings), as in
# Xcode's string extraction; the English text is the key.
#
#   app/l10n/check.sh
set -euo pipefail

REPO="${0:A:h:h:h}"
WORK="$(mktemp -d)"
trap 'rm -rf "${WORK:?}"' EXIT

# With Xcode selected, the SwiftUI macros (@State, @Observable) live in the platform folder,
# which a plain swiftc does not search.
PLUGINS=()
PLATFORM_PLUGINS="$(xcrun --sdk macosx --show-sdk-platform-path 2>/dev/null || true)/Developer/usr/lib/swift/host/plugins"
[[ -d "$PLATFORM_PLUGINS" ]] && PLUGINS=(-plugin-path "$PLATFORM_PLUGINS")

(cd "$WORK" && xcrun swiftc -c -wmo -swift-version 5 -target arm64-apple-macos26.0 \
  -sdk "$(xcrun --show-sdk-path)" "${PLUGINS[@]}" -module-name SSHVaultApp -parse-as-library \
  -emit-localized-strings -emit-localized-strings-path "$WORK" \
  "$REPO"/app/Sources/SSHVaultApp/*.swift 2>&1 | grep -E 'error' || true)

python3 - "$WORK" "$REPO/app/l10n" <<'PYEOF'
import glob, json, subprocess, sys
work, l10n = sys.argv[1], sys.argv[2]
keys = set()
for f in glob.glob(work + "/*.stringsdata"):
    for entries in json.load(open(f))["tables"].values():
        keys |= {e["key"] for e in entries}
keys -= {"", "sshvault"}  # not translated
if not keys:
    sys.exit("no keys extracted – did the compile fail?")
ok = True
for lang in ["de"]:
    table = json.loads(subprocess.run(["plutil", "-convert", "json", "-o", "-", f"{l10n}/{lang}.lproj/Localizable.strings"],
                                      check=True, capture_output=True).stdout)
    missing, stale = sorted(keys - table.keys()), sorted(table.keys() - keys)
    for k in missing:
        print(f"{lang}: missing {k!r}"); ok = False
    for k in stale:
        print(f"{lang}: stale {k!r}"); ok = False
    for k, v in table.items():
        if k.count("%") != v.count("%"):
            print(f"{lang}: placeholders differ in {k!r}"); ok = False
print(f"{len(keys)} texts checked" if ok else "translations incomplete")
sys.exit(0 if ok else 1)
PYEOF
