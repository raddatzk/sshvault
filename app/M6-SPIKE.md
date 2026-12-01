# M6.0 spike – results

Questions from DESIGN.md, "Open questions for M6". Bundle ID `me.raddatz.sshvault`, Team ID `MDQY93XVHF`, macOS 27.2.1, Command Line Tools only (Xcode licence not accepted).

| Question | Result | Evidence |
|---|---|---|
| SwiftUI app (window + menu bar extra) built without Xcode? | **Yes.** SwiftPM executable target, bundle assembled by `app/build.sh`. | `swift build` with CLT |
| Signing with the team's certificate from a script? | **Yes** (Apple Development identity so far). Hardened runtime, inside-out. | `codesign -dv`: `TeamIdentifier=MDQY93XVHF` |
| Keychain access group without a provisioning profile? | **No**, as expected: `-34018` (required entitlement not present). This is the protection we want: no process without our entitlement can use the item. | `--spike keychain` |
| Keychain access group with a development profile? | **open** – needs the profile from the portal | |
| Helper can identify its caller by code signature? | **Yes.** From the app: `me.raddatz.sshvault`, team `MDQY93XVHF`, requirement matches. From zsh: `com.apple.zsh`, no team, does not match. | `sshvault-se caller --team MDQY93XVHF` |
| Can a command line helper inside the bundle use the keychain entitlement? | **open** – needs the profile | |
| Touch ID dialog shows the app's name and icon (app vs. helper)? | **open** – needs a person at the sensor | Spike area in the app |
| `UNUserNotificationCenter` from the bundle? | **open** – needs a click | Spike area in the app |
| `SMAppService` login item? | **open**: status `notFound` from `build/`; probably needs the app in `/Applications` or `~/Applications` | `--spike login-status` |
| `notarytool` / `stapler` with CLT only? | **Partly**: `xcrun notarytool --version` runs (1.1.4) although the Xcode licence is not accepted; submission needs a Developer ID certificate and a stored credential profile | |

## Still needed from the account holder

- Device registration of this Mac, App ID `me.raddatz.sshvault`, "macOS App Development" profile → keychain questions.
- "Developer ID Application" certificate and `xcrun notarytool store-credentials sshvault-notary` → notarization, cask.

## How to run

```bash
app/build.sh                                   # sign with "Apple Development"
PROFILE=~/Downloads/sshvault_Development.provisionprofile app/build.sh
open build/sshvault.app                        # Spike area: buttons per question
build/sshvault.app/Contents/MacOS/sshvault --spike keychain   # headless: identity, keychain, caller, login-status
```
