# M6.0 spike – results

Questions from DESIGN.md, "Open questions for M6". Bundle ID `me.raddatz.sshvault`, Team ID `MDQY93XVHF`, macOS 27.2.1, Command Line Tools only (Xcode licence not accepted).

| Question | Result | Evidence |
|---|---|---|
| SwiftUI app (window + menu bar extra) built without Xcode? | **Yes.** SwiftPM executable target, bundle assembled by `app/build.sh`. | `swift build` with CLT |
| Signing with the team's certificate from a script? | **Yes**, Apple Development and Developer ID Application (created in the portal with a CSR from Keychain Access; Xcode refused with "only the Account Holder", although the account is an individual one). Hardened runtime, inside-out, secure timestamp for Developer ID. `spctl`: "Unnotarized Developer ID" until notarized. | `codesign -dv`, `spctl -a -vv -t exec` |
| Keychain access group without a provisioning profile? | **No**, as expected: `-34018` (required entitlement not present). This is the protection we want: no process without our entitlement can use the item. | `--spike keychain` |
| Keychain access group with a development profile? | **Yes.** App signed with Apple Development, `embedded.provisionprofile` ("macOS App Development", App ID `me.raddatz.sshvault`, `keychain-access-groups` = `MDQY93XVHF.*`) and the entitlements from `build.sh`: item stored and read back in `MDQY93XVHF.me.raddatz.sshvault`. | `PROFILE=… app/build.sh`, `--spike keychain` |
| Keychain access group with Developer ID? | **Yes.** Developer ID profile "sshvault" (`ProvisionsAllDevices`, `keychain-access-groups` = `MDQY93XVHF.*`), app signed with Developer ID Application: item stored and read back; caller check still matches. | `PROFILE=…/sshvault.provisionprofile IDENTITY="Developer ID Application" app/build.sh` |
| Helper can identify its caller by code signature? | **Yes.** From the app: `me.raddatz.sshvault`, team `MDQY93XVHF`, requirement matches. From zsh: `com.apple.zsh`, no team, does not match. | `sshvault-se caller --team MDQY93XVHF` |
| Can a command line helper inside the bundle use the keychain entitlement? | **No.** `Contents/Helpers/sshvault-se` signed with `keychain-access-groups` is killed at launch (exit 137, AMFI): a bare executable cannot carry a provisioning profile, so restricted entitlements are not allowed. **A nested helper app works:** `Contents/Helpers/sshvault-se.app` (own Info.plist, `LSUIElement`, `embedded.provisionprofile`, same entitlements) starts and stores/reads the item in the group – even with the app's profile; a separate App ID `me.raddatz.sshvault.se` with its own profile is the cleaner variant. | spike copy in the scratchpad, app binary as stand-in executable |
| Touch ID dialog shows the app's name and icon (app vs. helper)? | **Only from the app process.** From the app: "„sshvault“ möchte …" with the app icon (generic until there is one). From `Contents/Helpers/sshvault-se`: "„sshvault-se“ möchte …" with the exec icon – a plain command line tool inside the bundle does not inherit the app identity. **Consequence:** the Touch ID dialog must come from the app (or a nested helper `.app` / XPC service), not from `sshvault-se`. | Spike area, both buttons |
| `UNUserNotificationCenter` from the bundle? | **Yes.** Permission prompt and notification show "sshvault". Without a `UNUserNotificationCenterDelegate` returning `.banner` in `willPresent`, notifications of the frontmost app go only to Notification Center (no banner); the app now sets one. | Spike area |
| Current window design (Liquid Glass) with SwiftPM? | **Yes, with a fix**: SwiftPM records the deployment target as the SDK version (`sdk 14.0`), so AppKit uses compatibility mode (old flat sidebar, unclean titlebar corner). `build.sh` sets the real SDK version with `vtool -set-build-version` before signing. | `vtool -show-build` |
| `SMAppService` login item? | **Yes**, from `build/` and from `~/Applications`. `notFound` only means "never registered"; `register()` gives `enabled`, `unregister()` gives `notRegistered`. | `--spike login-register` / `login-unregister` |
| Agent as `SMAppService.agent(plistName:)` from `Contents/Library/LaunchAgents`? | **Yes.** Status `enabled` right away (no `requiresApproval` with Apple Development signing), launchd runs `Contents/Helpers/sshvault` via `BundleProgram` (exit 0, version in the log), with a launch constraint (`has LWCR`). Unregister removes the job. Replaces `scripts/install.sh`'s own plist in the app. | `--spike agent-register`, `launchctl print gui/$UID/me.raddatz.sshvault.spike` |
| `notarytool` / `stapler` with CLT only? | **Yes.** Zip via `ditto`, `notarytool submit --keychain-profile sshvault-notary --wait`: Accepted in about a minute, no issues in the log. `stapler staple` and `validate` work. `spctl`: "accepted, source=Notarized Developer ID", also for a quarantined copy (as if downloaded); the bundled Go CLI runs from it. | `xcrun notarytool log …`, `spctl -a -vv -t exec` |

## Consequence for the architecture

`sshvault-se` becomes a nested helper app `Contents/Helpers/sshvault-se.app`. That solves both findings: it may carry the keychain entitlement, and it has a bundle identity for the Touch ID dialog (still to confirm with a person at the sensor). The Go agent keeps starting it as a process, only the path changes.

## Confirmed in M6.1

- Touch ID dialog from the nested helper app (`Contents/Helpers/sshvault-se.app`, `CFBundleName` sshvault): "„sshvault“ möchte …", "um mit „sshvault“ fortzufahren". The helper app has the app identity for Touch ID as well, so the agent's dialogs can keep coming from `sshvault-se`.

## How to run

The spike area and the `--spike` checks were removed from the app in M6.2; they are in git history up to commit 2b2864c.


```bash
app/build.sh                                   # sign with "Apple Development"
PROFILE=~/Downloads/sshvault_Development.provisionprofile app/build.sh
PROFILE=~/Downloads/sshvault.provisionprofile IDENTITY="Developer ID Application" app/build.sh
ditto -c -k --keepParent build/sshvault.app build/sshvault.zip
xcrun notarytool submit build/sshvault.zip --keychain-profile sshvault-notary --wait
xcrun stapler staple build/sshvault.app
open build/sshvault.app                        # Spike area: buttons per question
build/sshvault.app/Contents/MacOS/sshvault --spike keychain   # headless: identity, keychain, caller, login-status
```
