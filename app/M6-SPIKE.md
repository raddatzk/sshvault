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
| Touch ID dialog shows the app's name and icon (app vs. helper)? | **Only from the app process.** From the app: "„sshvault“ möchte …" with the app icon (generic until there is one). From `Contents/Helpers/sshvault-se`: "„sshvault-se“ möchte …" with the exec icon – a plain command line tool inside the bundle does not inherit the app identity. **Consequence:** the Touch ID dialog must come from the app (or a nested helper `.app` / XPC service), not from `sshvault-se`. | Spike area, both buttons |
| `UNUserNotificationCenter` from the bundle? | **Yes.** Permission prompt and notification show "sshvault". Without a `UNUserNotificationCenterDelegate` returning `.banner` in `willPresent`, notifications of the frontmost app go only to Notification Center (no banner); the app now sets one. | Spike area |
| Current window design (Liquid Glass) with SwiftPM? | **Yes, with a fix**: SwiftPM records the deployment target as the SDK version (`sdk 14.0`), so AppKit uses compatibility mode (old flat sidebar, unclean titlebar corner). `build.sh` sets the real SDK version with `vtool -set-build-version` before signing. | `vtool -show-build` |
| `SMAppService` login item? | **Yes**, from `build/` and from `~/Applications`. `notFound` only means "never registered"; `register()` gives `enabled`, `unregister()` gives `notRegistered`. | `--spike login-register` / `login-unregister` |
| Agent as `SMAppService.agent(plistName:)` from `Contents/Library/LaunchAgents`? | **Yes.** Status `enabled` right away (no `requiresApproval` with Apple Development signing), launchd runs `Contents/Helpers/sshvault` via `BundleProgram` (exit 0, version in the log), with a launch constraint (`has LWCR`). Unregister removes the job. Replaces `scripts/install.sh`'s own plist in the app. | `--spike agent-register`, `launchctl print gui/$UID/me.raddatz.sshvault.spike` |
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
