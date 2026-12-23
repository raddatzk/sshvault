# SSH Agent with iCloud Vault – Architecture & Threat Model

1 Dec 2026

## Goals & Non-Goals

sshvault (working title) is a custom SSH agent for macOS: the keys are stored encrypted in iCloud Drive, and every use is approved with Touch ID. It is the 1Password model without 1Password.

### Goals

- SSH login for `ssh`, `scp` and Git over SSH with keys from a vault that is synced via iCloud Drive.
- Approval per use with Touch ID. The dialog shows which process wants which key. Optionally an approval stays valid for a few minutes.
- A new device is ready to use within a few minutes, without copying private keys.
- Existing OpenSSH keys can be imported (ed25519, ECDSA, RSA). New ones are generated directly in the vault by `sshvault keygen` (ed25519 or ECDSA P-256). They never exist as a file; with `ssh-keygen` followed by an import, plaintext remnants would remain on the SSD, in snapshots and in backups.
- Keys can be exported again (`sshvault export NAME --out FILE`), so they are never locked into sshvault. A passphrase is optional and the user's decision; the Touch ID dialog states whether the export is unencrypted, and every export goes to `sign.log` and a notification. `sshvault pubkey NAME` prints a public key from the verified manifest (it unlocks), because the unauthenticated list could carry a swapped public key that would end up in `authorized_keys`.
- Losing a device does not lock you out: there is a recovery path.

### Non-Goals

- Commit signing: sshvault only signs SSH logins. Commit signing stays with a separate setup (e.g. the macOS agent with its own signing key), which keeps working while the screen is locked.
- Passwords, TOTP, sharing keys with other people.
- Platforms other than macOS on Apple Silicon.
- Agent forwarding and FIDO/smartcard features in version 1.

## Architecture Overview

Four parts: an agent in Go, a small Swift helper for the Secure Enclave and Touch ID, a CLI, and the vault in iCloud Drive. Commit signing runs alongside via the macOS agent and does not touch sshvault.

### Flow of a signature

1. `ssh` or `git` connects to the agent's socket via `IdentityAgent`.
2. The agent checks UID, program and target host and asks the Swift helper for an approval via Touch ID.
3. If the vault key is not in memory, the helper unwraps it with the device key from the Secure Enclave.
4. The agent reads the matching entry from the vault, decrypts it, signs and discards the plaintext.

## Cryptography & Key Hierarchy

A random vault key encrypts all SSH keys. It never lies on disk in plaintext; instead it is wrapped per device with a key from the Secure Enclave and additionally with a recovery key.

| Key | Stored where | Protects | Loss means |
|---|---|---|---|
| SSH key (private) | vault file in iCloud Drive, encrypted with the vault key | access to GitHub, servers | nothing, as long as the vault key is reachable |
| Vault key (256 bit, random) | only in the agent's memory, on disk only wrapped | all SSH keys | vault unreadable once no device and no recovery key are left |
| Device key (P-256) | Secure Enclave of the respective Mac, not exportable | the vault key on this device | only this device drops out |
| Recovery key | offline (paper, safe), derived from a passphrase via Argon2id | the vault key, independent of devices | no emergency exit left once the last device is gone |

### Algorithms

- **Key derivation:** HKDF-SHA256 (`crypto/hkdf` from the standard library) derives three separate values from the vault key with the vault ID as salt: the entry key, the MAC key and a public key ID (fingerprint of the vault key).
- **Encrypting entries:** XChaCha20-Poly1305 (`golang.org/x/crypto/chacha20poly1305`), random nonce per entry. The AAD contains entry ID, format version, vault ID and the public key, length-prefixed via `ssh.Marshal`. This way an entry can neither be moved nor assigned to a different public key. The plaintext is the private key in OpenSSH format.
- **Wrapping the vault key per device:** ECIES with the public device key (Security framework: `kSecKeyAlgorithmECIESEncryptionCofactorVariableIVX963SHA256AESGCM`). Only the Secure Enclave of this Mac can unwrap it.
- **Recovery:** Argon2id (`golang.org/x/crypto/argon2`) derives a key from a long passphrase, which wraps the vault key a second time. Parameters and salt are stored in the manifest.
- **Protecting the manifest:** The manifest carries a counter, the SHA-256 of every entry file and an HMAC-SHA256 over its canonical JSON form (`encoding/json` of the struct, unknown fields rejected). This way every change to the manifest or the entries is noticed, including swapped or deleted files.
- **Binding and rollback:** Every device remembers locally (`state.json`, not in iCloud) vault ID, key ID and the highest counter seen. An older manifest, a foreign vault (even under the same ID) and a deleted manifest are rejected. Without a binding a device does not unlock at all, so there is no trust on first use: otherwise an attacker with write access to iCloud could build their own vault for the public device key. Binding only happens explicitly: through `init`, from M4 on through `pair approve` (vault ID and key ID in the pairing code), and through `recover`.

### File format (folder `sshvault/` in iCloud Drive)

- `manifest.json`: format version, vault ID, counter, list of devices with their wrapped vault key, hash of every entry file, HMAC (from M4 on additionally the recovery parameters).
- `keys/<uuid>.json`: name, comment, public key in plaintext (for listing without unlocking), creation date, nonce, ciphertext. The ID must be a UUID because it ends up in file paths.
- Locally under `~/Library/Application Support/sshvault/` (never in iCloud): `device.key` (Secure Enclave blob), `device.key.pub`, `device.json` (device ID and name), `state.json` (binding and counter), `agent.sock`.

What can be read without unlocking (the list of public keys) is not authenticated and is only used for display. After unlocking, the agent serves the list from the verified manifest. Before signing, it checks that the decrypted key is exactly the requested one. A damaged entry only hides itself, not the whole vault, because iCloud does not necessarily deliver manifest and entries at the same time.
- `pairing/<uuid>.json`: pairing requests from new devices (see next section).

## Device Pairing & iCloud Sync

**Recommendation: variant B.** Only encrypted files are synced via iCloud Drive; each device receives the vault key once through a pairing.

| | A: vault key in the iCloud Keychain | B: Secure Enclave wrapping per device |
|---|---|---|
| New device | automatic, as soon as iCloud syncs | pair once, via an existing device or the recovery key |
| Where Touch ID is checked | only in your code (`LAContext`) – as far as known, a synced item does not combine with an access rule that requires biometry | additionally in the Secure Enclave: unwrapping the vault key can enforce Touch ID |
| Who can read the vault key | every instance of your signed app on every device of your iCloud account | only the Secure Enclave of the respective Mac |
| Prerequisite | app signature with keychain entitlement, i.e. an Apple Developer account | none: a local ad-hoc signature is enough (M0) |
| Effort | low | medium (pairing flow) |

### Pairing in variant B

1. New device: `sshvault pair` creates the device key in the Secure Enclave and writes `pairing/<uuid>.json` (ID, device ID, name, public key, time). It shows a **pairing code** over all fields of the request: 12 characters Crockford Base32, 60 bit, e.g. `WKAC-PQ4C-V3ZJ`. It then waits up to 15 minutes for the approval. While waiting it asks iCloud Drive for the current `manifest.json` (`sshvault-se download`: `startDownloadingUbiquitousItem` and a coordinated read) right away and then every 10 seconds: on 2 Dec 2026 a macOS VM only saw the approval after `manifest.json` was opened by hand, because reading the local copy does not bring in a change from another Mac.
2. Existing device: `sshvault pair approve [ID]` shows the device name and the same pairing code. You compare and confirm, then Touch ID follows. If there are several requests, the ID is required; invalid or expired requests are reported or deleted respectively.
3. The existing device wraps the vault key for the new device, adds it to the manifest, deletes the request and shows the **vault fingerprint**: 16 characters, 80 bit, e.g. `E4FK-3TVD-T3Q1-APT8`.
4. The new device unlocks without a binding (`Inspect`), shows the fingerprint and only binds itself once you confirm that it matches. Otherwise someone with iCloud access could, after the approval, slip in their own vault for the new device's public key.
5. No existing device available: `sshvault recover` on the new device with the recovery passphrase. The passphrase authenticates the vault; a fingerprint comparison is not needed.

The pairing code only has to hold for the duration of one pairing (60 bit). The fingerprint is long-lived and displayed, hence 80 bit: searching offline for a matching vault key is then not feasible.

**Recovery passphrase:** sshvault generates it itself, 30 characters Crockford Base32 (150 bit) in groups of six. When typing it in, case, spaces and hyphens do not matter, and O/0 and I/L/1 are treated as equal. Argon2id runs with t=3 and 256 MiB; when reading, the parameters are capped from above so that a manipulated manifest cannot cripple `recover`. Store it where you will find it in an emergency: paper, Apple Passwords or both, but not solely in the same iCloud account as the vault.

**Removing a device:** `sshvault device rm NAME|ID` (from another device; the device itself cannot remove itself). For ambiguous names only by ID. Against a stolen device that already knew the vault key, only **rotation** helps (`sshvault rotate`):
- New vault key, all entries re-encrypted under new IDs, re-wrapped for the remaining devices.
- Beforehand, sshvault backs up the old state locally (`Application Support/sshvault/backups/`). If a Mac with an older iCloud copy writes the old manifest back, the keys are not lost this way.
- There is always a **new** recovery passphrase. Otherwise the old one would open restored old manifests with the compromised key.
- Other devices rebind with `sshvault rebind`, after comparing the new fingerprint. `rebind` only accepts the same vault and no lower counter.
- Until a device has been rebound, it still accepts manifests with the old key. Whoever has the old key could therefore slip it a forged state. So run `rebind` on all devices promptly.
- You should then also replace the affected SSH keys themselves.

## Agent Protocol & Approval

The agent only supports two messages, listing keys and signing; it refuses everything else. Before every signature it checks who is asking and obtains the approval via Touch ID.

### Protocol

Via `golang.org/x/crypto/ssh/agent`, with a custom implementation of the `ExtendedAgent` interface.

- `REQUEST_IDENTITIES` (11): public keys from the vault, without unlocking.
- Order when signing: check the data, look up the entry (without unlocking), approval, only then decrypt. This way the dialog with program and target host comes before any Touch ID prompt from the Secure Enclave.
- Only SSH logins are signed (RFC 4252 `publickey` and OpenSSH's `publickey-hostbound-v00`) where the key in the data is the requested one. If the connection is bound via `session-bind`, session ID and host key must match as well. `SSHSIG` (file and commit signatures) and arbitrary other data are refused by the agent without a dialog, and the attempt is logged. Clients without `session-bind` (older OpenSSH, x/crypto) may log in; the target host is then considered unknown.
- After the approval, the agent checks that the verified name of the entry is the one shown in the dialog. Before unlocking, the name comes from the unauthenticated list.
- `SIGN_REQUEST` (13): signature, for RSA with the flags for `rsa-sha2-256` and `rsa-sha2-512`.
- `ADD_IDENTITY`, `REMOVE_IDENTITY`, `LOCK`/`UNLOCK`: refused by the agent. Keys only get into the vault via the CLI.
- Extension `session-bind@openssh.com` (OpenSSH 8.9 and later): provides host key, session ID, the host's signature over it, and whether the request was forwarded. x/crypto does not parse it; the agent verifies the host signature itself (`internal/agent/bind.go`). One bind per connection is allowed. If `is_forwarding` is set, the agent blocks the connection for signatures.
- `session-bind` only provides the host key, not the name that was typed. The agent looks up the name for dialog and rules via the host key in `~/.ssh/known_hosts` and `/etc/ssh/ssh_known_hosts`. Hashed entries cannot be reversed; the dialog then shows the fingerprint.

### Flow of an approval

1. Connection on the Unix socket: check the peer's UID (`LOCAL_PEERCRED`, which `getpeereid` uses internally on macOS), disconnect foreign UIDs immediately. Remember the PID via `LOCAL_PEERPID`.
2. Check the data (see Protocol), look up the entry.
3. Read the parent chain from the kernel (`kern.proc.pid`, path of the executable from `proc_pidpath`): e.g. ssh ← git ← zsh ← login ← iTerm2. The program is the first link above ssh that is not a shell (here git), the app is the first `.app` in the chain (here iTerm). Since 3 Dec 2026 the path is the executable's real path (`proc_info` with `PROC_PIDPATHINFO`, like `proc_pidpath`), not the one from `kern.procargs2`. The kernel keeps the latter as it was passed to exec, `..` included, so a program in `~/evil` started as `/Applications/Claude.app/../../Users/…/evil/git` was named “git (Claude)” in the dialog. `kern.procargs2` remains the fallback, and a path with `..`, `.` or doubled slashes never counts as being in `/Applications` or a system folder: it is shown in full. Programs reached through a symlink now show the target's name and path (`/opt/homebrew/bin/git` becomes `/opt/homebrew/Cellar/git/…/bin/git`, still named git). The cache key changes after an upgrade, so the next signature asks again.
4. If a valid approval is in the cache, continue directly. The cache key is SSH key + host key + program path + app path; any difference asks again.
5. Otherwise Touch ID with the text `use the key “github” for git@github.com from git (iTerm)`. macOS puts `“sshvault-se” wants to` in front of it (M0). If the vault key is not in memory, the unlock takes care of the approval: the helper evaluates `LAContext` with this text and passes the same context to the Secure Enclave (`unwrap --preauth`). That results in one dialog instead of two. Dialogs abort after 60 s. Concurrent requests wait for each other and then use the cache.
6. Decrypt, sign, overwrite the plaintext (as far as Go allows).
7. Every request, including a denied one, ends up in the log `sign.log` (JSON lines: time, result, key, host, user, program, chain). After every successful signature a notification is shown. In the app (since 2 Dec 2026) the helper posts it as sshvault with `UNUserNotificationCenter` (`sshvault-se notify`, the first one asks for permission) and removes it from Notification Center after 8 seconds: it only needs to show up, `sign.log` and the app's activity keep the record. Unlock and lock notices behave the same; exports, pairings, recovery, rotation, device removal and resets stay in Notification Center. The helper answers as soon as the notification is shown and keeps running for the removal, so the agent never waits. Ad-hoc builds (formula, `make build`) have no app bundle for the helper and fall back to `osascript` (shown as Script Editor; title and text are passed as arguments, not into the script). If the user turned sshvault's notifications off, nothing is shown. `sshvault test-notification` and a button in Settings show one on demand. `sshvault log --clear` (Activity → "Clear Activity…" in the app, decided 2 Dec 2026) empties `sign.log` down to one line `log-cleared` with the requesting program and shows a notification that stays, so a cleared log you did not expect stands out. It needs no Touch ID: anyone with the user's rights can delete the file anyway. The new file replaces the old one with a rename, so the agent, which opens the file for every line, never writes into a log without that line.

### Touch ID or password

Decided 2 Dec 2026: every approval and unlock accepts **Touch ID or the Mac password**. Device keys are created with `.userPresence` (`--policy presence`, the only policy besides `none` for tests), and the helper's dialogs use `.deviceOwnerAuthentication`. With Touch ID only (`.biometryCurrentSet`, until then) nothing could be approved while a MacBook runs with its lid closed and an external keyboard, and a Mac without Touch ID (Mac mini or Studio without a Touch ID keyboard, a macOS VM, no fingerprint enrolled) could not create a device key at all (`Failed to get bio catacomb UUID`). There is no setting for Touch ID only.

- No migration: device keys created before are Touch ID only (enforced by the Secure Enclave) and are replaced by setting the Mac up again (`reset`, then `init`, `pair` or `recover`).
- Security: knowing the Mac password is enough to approve, also for someone at the unlocked Mac who watched it being typed. The dialog is the system's, so a process running as the user cannot fill it in without Accessibility access.

### Socket & configuration

- Socket at `~/Library/Application Support/sshvault/agent.sock`, folder `0700`, socket `0600`. Unix socket paths are limited to 103 bytes on macOS; the agent checks this up front. An orphaned socket is replaced, a running agent is not.
- In `~/.ssh/config`: `Host *` → `IdentityAgent` pointing to this socket (or per host through the generated `~/.ssh/sshvault/config`). `SSH_AUTH_SOCK` is not touched.
- sshvault never touches `SSH_AUTH_SOCK`, so tools that rely on it (e.g. commit signing through the macOS agent) keep working. Some programs set `SSH_AUTH_SOCK` themselves, so a signing setup should not depend on its value.
- Approval duration in `~/Library/Application Support/sshvault/config`, deliberately local and not in iCloud. Default is 1 minute, upper limit 15 minutes. Rules approve a tool for a key and host (criteria key, host, app, program; made from the activity), with `until-lock` for confirmed rules (see "Approval rules for background tools"). `notify yes|no` toggles the notification after each signature, globally or per rule, `notify-unlock yes|no` (default no since 23 Dec 2026, before yes; files that set it keep their value) the one when the agent unlocks the vault and when a lock closes it again. The latter only covers the agent's own unlocks; a process unwrapping the vault key on its own is not seen. An error in the file prevents startup.
- Locking: `sshvault-se watch` reports screen lock, screen saver, sleep, sleeping displays and user switching. The agent then discards all approvals and the vault key. If the watcher is not running, safe mode applies until it is restarted (every 5 s): no approvals in the cache, and the vault key is discarded after every signature. Forged lock notifications from a local process can only cause additional locking.

## M6: App, Developer ID and cask (planned)

With an Apple Developer account, sshvault can become a signed and notarized app. That brings three things: a proper identity (dialogs and notifications say "sshvault" with an icon), distribution as a Homebrew cask (prebuilt, no Go or Swift on the target Mac), and, most importantly, a way to largely close the main residual risk from the review after M4.

### Goals

- **App with a main window (SwiftUI)** to manage everything that today needs the CLI, plus a **menu bar extra** for the quick look. The CLI stays and is bundled; the app never offers more than the CLI can do.

  | Area | Contents |
  |---|---|
  | Keys | list with type, fingerprint, hosts, aliases; detail view; generate, import (file picker, passphrase prompt), export (with optional passphrase), copy public key, rename, remove |
  | Hosts | which host uses which key (from the keys' host lists), add and remove hosts per key with an alias per host, state of `~/.ssh/sshvault/config` and whether it is included in `~/.ssh/config` |
  | Devices | paired Macs, approve a pairing request (code comparison side by side), pair this Mac, remove a device |
  | Recovery | recovery set up or not, set up and replace (passphrase shown once, typed back), rotation with the rebind instructions for other Macs |
  | Activity | `sign.log` as a table: time, result, key, host, user, program; filter by key, host, result |
  | Settings | approve-for globally and per host/key, notify, notify-unlock, start at login, agent state and log, updates (Sparkle) |

  Menu bar and Settings: see "Menu bar and settings" below (since 23 Dec 2026 a popover and a window of their own).
  The Dock icon shows only while a window is open or minimized (activation policy regular, otherwise accessory, 8 Dec 2026): with the window closed the app lives in the menu bar.
- **Identity:** the Touch ID dialog and notifications show the app name and icon; notifications via `UNUserNotificationCenter` instead of `osascript`.
- **Start at login** via `SMAppService` (login item with a LaunchAgent inside the bundle) instead of a plist written by a script.
- **Distribution:** `brew install --cask raddatzk/tap/sshvault`, signed with Developer ID, notarized and stapled. The formula stays for source builds (CLI only) and `conflicts_with` the cask. Since 19 Dec 2026 the app updates itself with Sparkle (see "Self-updates with Sparkle").
- **Security:** a process running as the user must no longer be able to get the vault key through a dialog with text of its choosing.

Non-goals: Mac App Store (the sandbox does not fit an SSH agent socket and access to iCloud Drive outside a container), other platforms.

### Closing the main risk

Today the device key is a file (`device.key`); any process of the user can use it with its own CryptoKit code and show a Touch ID dialog with any text. With Developer ID:

1. **Device key in the data protection keychain** with a keychain access group of our Team ID (`TEAMID.sshvault`). Only binaries signed by that team with the entitlement can read the item; the Secure Enclave key blob inside is useless to anyone else. Migration: read `device.key`, store it in the keychain item, delete the file.
2. **The helper serves only our binaries.** It checks the code signature of its caller (parent process or XPC peer: designated requirement with our Team ID and identifiers) and refuses everyone else. A foreign process can still start our signed CLI, but then the dialog text is decided by our code and describes the real action ("export the private key … unencrypted", "use the key … from <real program>"), not by the attacker.
3. **Hardened runtime without `get-task-allow`** stays, so no injection into our processes; a modified binary loses the Team ID signature and the keychain access.

Residual risk afterwards: the user approves a dialog that honestly describes the action; root can still do anything.

**Implemented in M6.4** (only in the team-signed app bundle; the formula and `make build` are ad hoc and keep the M0 behaviour):

- The helper `sshvault-se.app` keeps the device key blob in the data protection keychain: service `me.raddatz.sshvault.device-key`, account = the local folder's path, access group `TEAM.me.raddatz.sshvault`, `kSecAttrAccessibleWhenUnlockedThisDeviceOnly`, not synchronizable (never in iCloud Keychain or a backup). On the first run the CLI moves an existing `device.key` there (store, read back, compare, overwrite and delete the file). `device.key.pub` stays a file.
- A team-signed helper takes requests only over fd 3: a socketpair the CLI creates after it started. The command, its input and the answer travel over that socket (`{"args":[…],"stdin":"…"}`). The helper checks the peer's audit token (`LOCAL_PEERTOKEN`) against `anchor apple generic and certificate leaf[subject.OU] = TEAM and (identifier "me.raddatz.sshvault" or identifier "me.raddatz.sshvault.sshvault")`, plus the Developer ID marker when the helper itself is a Developer ID release. The audit token carries the PID version, which changes on exec. A first version checked the parent PID instead; the review after M6 showed that a process could start the helper and then exec our CLI. The socket-based check refuses that (tried), and since the request comes from the checked socket, nobody can choose the command, the dialog text or read the answer.
- The app's CLI is built with `enclave.AllowHelperOverride=no`: it ignores `$SSHVAULT_SE` and only runs the helper inside its bundle. Otherwise a process could hand the signed CLI a helper of its own and receive the vault key when the CLI wraps it for a new Mac.
- The control socket also checks the peer's audit token (helper `verify-token`): only the app and the CLI get an answer. Each connection costs one helper start; the socket offers nothing but state, lock, reload and events.
- CLI dialogs name the program that asked for them ("… (requested by zsh, iTerm)"; a program inside the app's own bundle only by the app, "… (requested by sshvault)"), names from argv are cleaned of control and bidi characters, and `--replace` has its own text. Pairing approvals, recovery setup or replacement, rotation, device removal, exports and resets are written to `sign.log` with the requesting program and always shown as a notification, also with `notify no`.
- Only the helper app carries the keychain entitlement and the profile; the main app needs neither.
- `sshvault reset` removes the local data including the keychain item, after Touch ID; it refuses while the agent runs or does not answer.

**Review after M6** (independent agent, threat model as checklist). Fixed:

1. Helper caller check bypassable by exec (high): requests over a socketpair, audit token (see above).
2. The agent hung after its first unlock (high): `Keys` called `OnUnlock` while holding its lock, and `OnUnlock` asked for the state. Unlocks now have their own lock, the state lock is held briefly, `OnUnlock` runs without locks, a lock during the dialog discards the result. Status no longer waits for an open dialog.
3. The app's pairing approval showed the code from an earlier list (high): it now shows the code the CLI computed from the request it is about to approve, and warns if it differs.
4. "Copy Public Key" copied the unverified key (medium): the app now copies `sshvault pubkey` (unlocks).
5. CLI flows (pair approve, recovery, rotate, export) left no trace and did not name the requester (medium): see above.
6. Smaller: names sanitized; `reset` fails closed and needs Touch ID; the caller requirement pins Developer ID in releases; `--` ends options (key names starting with "-").

Accepted and documented (residual risks below): the migration moves the existing device key blob instead of creating a new one (finding 5), and a process that controls `SSHVAULT_VAULT` for a CLI it starts can point it at another vault (suspicion).

### Architecture

```
sshvault.app/Contents/
  MacOS/sshvault                 SwiftUI app: main window and menu bar extra (main executable)
  Helpers/sshvault               Go CLI and agent (also linked as the `sshvault` command)
  Helpers/sshvault-se.app        Swift helper as nested app (embedded profile): Secure Enclave, Touch ID, keychain item
  Library/LaunchAgents/…plist    agent, registered via SMAppService
  Frameworks/Sparkle.framework   self-updates (see "Self-updates with Sparkle"), re-signed with our identity
  embedded.provisionprofile      Developer ID profile with keychain-access-groups
```

- **Agent stays in Go** (protocol, vault, approval); the app is UI only.
- **Control socket** `control.sock` (0600) between app and agent, JSON lines: `status`, `events` (subscribe; first the current state, then state changes, including an approval running out, and every `sign.log` line), `lock`, `reload-config`. Peer check: same UID (M6.1). It can never unlock, sign or export; "lock" only ever makes things safer, and everything it shows is readable by the user anyway (`sign.log`). **Deviation:** the code signing check of the peer moves to M6.4 together with the helper's caller check; for these commands the UID check is sufficient. `sshvault lock` uses the same socket, so the app offers nothing the CLI cannot do.
- **Approvals during a dialog (M6.1):** the approver serializes dialogs with its own lock and holds its state lock only briefly, so status queries never wait for Touch ID. A screen lock (or safe mode) during an open dialog advances an epoch; the approval from that dialog is then not remembered.
- **Data for the window** comes from the bundled CLI with machine-readable output (`list --json`, `status --json` including the agent state, `log --json` for the signing log; `hosts` and `pubkey` are covered by `list`), live agent state from the control socket. The JSON field names are pinned by tests.
- **Changes in the UI** run the bundled CLI (same code paths, same Touch ID dialogs, same logs, same checks); interactive steps (passphrases, confirmations, pairing codes) get a non-interactive mode the app drives, without passing secrets through arguments or the environment.

### Languages

macOS frames the Touch ID reason in the system language ("„sshvault“ möchte …"), so an English reason in a German frame reads badly. What macOS shows on sshvault's behalf therefore follows the user's first preferred language (`AppleLanguages`), English if it is not supported; so far English and German.

- **Touch ID reasons and notifications:** `internal/i18n` (Go), message IDs with placeholders; the CLI and the agent pick the language once per process, `SSHVAULT_LANG` overrides it. The approver keeps an English text for the logs next to the translated dialog text.
- **App:** `Localizable.strings` per language in the bundle; the keys are the English texts, extracted by the compiler (`app/l10n/check.sh`, part of `make test`).
- **Stays English:** CLI output, `sign.log`, the agent log, docs, code. They are for scripts, search and bug reports.

### What the app shows of the agent (23 Dec 2026)

The app used to show "Locked" and "Unlocked", meaning whether the vault key is in the agent's memory. That misled: "Unlocked" sounded as if the keys were free to use, although every signature still needs an approval, and "Locked" as if sshvault were off, although the next request simply asks for Touch ID. What matters to the user is whether something can use a key right now without asking.

- **Shown:** "Ready" (asks for Touch ID), the number of active approvals (open lock, green), safe mode, agent not running. Whether the vault key is in memory is only in the tooltip of the agent state and in `sshvault status`.
- **Approvals page:** "Active now" lists the remembered approvals (key, user and host, tool, time left, default duration or a rule), below it the rules grouped by host, marked "Active" while one of these approvals falls under them, and the default for all other tools. The agent sends the list in its state (`active` on the control socket), matched against the current config. The list tells the user's other processes nothing new: `sign.log` has the same facts.
- **Changed rules end approvals.** Until now a remembered approval kept its expiry when the config was reloaded, so an `until-lock` approval outlived its removed rule. Now `SetConfig` ends the approvals of a rule that is gone and shortens those whose duration got shorter (counted from the approval); writing the config file alone never makes an approval longer. If the rules change while a dialog is open, that approval is not remembered. Renaming a key also ends the approvals of its rules, since their text changes.
- **"End All Approvals"** replaces "Lock now". It does the same as before (`lock` on the control socket): drops the approvals and the vault key.
- **Unlock and lock notices are off by default** (`notify-unlock no`). Cost: one signal less for an unlock you did not trigger. The Touch ID dialog still names the unlock ("unlock the SSH vault and …"), and the notification after a signature stays on by default.
- **Dropped: an on/off switch for the vault state.** Off would not be off, the switch would flip by itself on every screen lock and request, and switching on would cost a Touch ID dialog of its own before the one for the first signature. A real pause (refuse every request without a dialog) would be a separate feature.

### Menu bar and settings (23 Dec 2026)

pilcrow, tapboard, shareparty and sshvault come from the same person and now share one structure. `MenuBarParts.swift` (header, card, tile, footer) is a copy of pilcrow's file and knows nothing about sshvault; it is too small for a package of its own.

- **Popover** on a click on the icon, instead of the plain menu: status and switch, active approvals with "End All" (only while there are any; the right-click menu and the window always have "End All Approvals"), the last three logins, then "Open sshvault…", Settings and Quit. A right click opens a short plain menu. This needs AppKit (`NSStatusItem`, `StatusItemController.swift`): `MenuBarExtra` has no right click.
- **The switch is the agent.** On registers the LaunchAgent (`SMAppService`): it starts now and at every login. Off unregisters it: the process ends and with it all approvals and the vault key, and SSH logins through sshvault fail until it is switched on again, also after a restart. It replaces "Run the agent at login" in Settings, which did the same. It is not the vault-state switch dropped above: off is really off, and only the user flips it.
- **Instead of the switch:** "Set Up…" while this Mac has no vault, "Allow…" while macOS waits under Login Items. An agent this app did not start (formula, `scripts/install.sh`) cannot be stopped here, so the switch is locked and a hint says why. If the agent is switched on but does not answer, the hint offers a restart.
- **Settings** is a window of its own (⌘,) with the tabs General (open at login, updates), Approvals, Notifications and Agent; the area in the main window's sidebar is gone. Changes apply at once, without Save: each one is made on top of what the config file holds at that moment, so a rule added meanwhile is not lost.
- **The main window stays** for keys, hosts, devices, recovery, activity and approvals: that is managing the vault, not settings.
- **macOS 26** is the app's minimum (before: 14), as for the sibling apps. The formula, the CLI and the helper's Swift package stay at 14.

### Build, signing, release

- Built with the Command Line Tools: SwiftPM executable targets (SwiftPM records the deployment target as SDK version; the script sets the real one with `vtool -set-build-version`, otherwise AppKit draws the old window style), a script assembles the bundle (Info.plist, icon via `iconutil`, entitlements, embedded profile) and signs inside-out with `codesign --options runtime --sign "Developer ID Application: …"`.
- Notarization with `xcrun notarytool submit --keychain-profile sshvault-notary --wait`, then `xcrun stapler staple`. The user creates the keychain profile once (`xcrun notarytool store-credentials`); scripts never handle passwords.
- `scripts/release.sh` grows a cask path: build, sign, notarize, staple, zip, upload the zip as a GitHub release asset, render `Casks/sshvault.rb` (url, sha256, `app`, `binary` for the CLI, `zap` for local files) and commit it in the tap.
- Since 19 Dec 2026 the release also writes the Sparkle appcast (`build/appcast.xml`, next to the zip in the GitHub release), and the workflow runs on GitHub's `xcode-27` image (macOS 27, Apple silicon; there is no `macos-27` label). The app's minimum system is macOS 26 since 23 Dec 2026, before 14 (`LSMinimumSystemVersion`, `vtool`).

### Milestones

| Step | Content | Done when |
|---|---|---|
| M6.0 Spike | Developer ID signing without Xcode; keychain item with access group for app and helper; helper checks its caller; Touch ID dialog shows the app name; `UNUserNotificationCenter`; `SMAppService`; notarization with CLT only | All questions below answered, or a decision on what changes. **Done** (1 Dec 2026): everything works with the Command Line Tools; `sshvault-se` becomes a nested helper app. Results: [app/M6-SPIKE.md](app/M6-SPIKE.md). |
| M6.1 Interfaces | control socket (`status`, `events`, `lock`, `reload-config`, UID check); CLI `--json` output, `sshvault log` and `sshvault lock`; `sshvault-se` as nested helper app | App prototype reads all data and live state. **Done** (1 Dec 2026): Keys and Activity from the CLI, live state and new log lines from the events stream, "Lock now" in window and menu bar. The non-interactive mode for prompts moves to M6.2, where the first UI flow needs it (import with passphrase). |
| M6.2 App shell | main window with Keys, Hosts, Activity, Settings (read and edit); non-interactive mode for prompts (passphrases over a pipe, never argv or environment); app icon | Keys and hosts managed without terminal. **Done** (1 Dec 2026): generate, import (file picker, passphrase over the pipe), export, remove, hosts and alias per key; Hosts area with the include check of `~/.ssh/config`; Activity with search and filter; Settings through `sshvault config --json/--set-json` (canonical file, agent reloads). Icon drawn by `app/icon/make-icon.swift`, also on the helper app for its Touch ID dialog. "Start at login" and the agent log in Settings move to M6.5, together with the LaunchAgent inside the bundle. |
| M6.3 Devices and recovery | pairing (both sides), device removal, recovery setup, rotation, rebind | All CLI flows also in the UI. **Done** (1 Dec 2026): `--steps` on pair, pair approve, rebind, recovery setup, recover and rotate (JSON steps on stdout, answers on stdin; the terminal flow is unchanged); `status --json` also for a Mac that is not set up (`bound`, `vault_exists`, open pairing requests with codes). The app has a setup assistant (new vault, join, recovery passphrase), Devices (approve with the code side by side, remove, check after a rotation) and Recovery (set up or replace the passphrase with type-back, rotate). Played through with three test Macs on one vault. |
| M6.4 Hardening | device key into the keychain (with migration), helper caller check, threat model update, review by a separate agent | Review findings fixed. **Implemented** (1 Dec 2026), see "Closing the main risk"; also the control socket's code signing check and `sshvault reset`. Tried with the signed app: migration, direct helper calls refused, `$SSHVAULT_SE` ignored, untrusted control socket peer dropped, app and CLI accepted, reset. |
| M6.5 Cask | release script, notarization, cask in the tap, migration from the formula | `brew install --cask raddatzk/tap/sshvault` on a fresh Mac. **Built** (1 Dec 2026, done before M6.3/M6.4): the agent's LaunchAgent in the bundle, registered from Settings via SMAppService (with restart after an update, log, warning about a second agent from the formula or install.sh); `scripts/release-app.sh` (Developer ID, notarization, staple, zip, cask; tried with `--dry-run`, notarization accepted); `packaging/homebrew/sshvault-cask.rb.tmpl` (`binary` for the CLI, zap keeps the device key). The agent's job is booted out only by `zap`: brew runs `uninstall` on every upgrade, and an upgrade test (2 Dec 2026) showed that this left the agent stopped until the next login while its login item stayed enabled. `uninstall` stops the agent with `signal` TERM instead, which brew skips on upgrade and reinstall (the agent exits 0, so KeepAlive does not restart it). A `postflight_steps` block restarts the agent (`launchctl kickstart -k`): keeping the old process was tried and does not work, since the new helper refuses a process whose binary was replaced (its signature no longer validates), so the old agent could neither answer the control socket nor sign. The app also registers the login item again when launchd has no job for it. Releases run in GitHub Actions (`.github/workflows/release.yml`, 2 Dec 2026): a pushed tag `v*` tests, builds, notarizes with an App Store Connect API key, creates the release and pushes cask and formula to the tap; the signing material comes from secrets of the environment `release` into a temporary keychain (`scripts/ci-signing.sh`). The local path with the keychain profile stays. Open: the first real release and the test on a fresh Mac. |

### Open questions for M6

- [x] Can a command line helper inside the bundle use a restricted entitlement (keychain-access-groups), or must it be a nested helper app with its own profile? – **Nested helper app** (M6.0): a bare executable with the entitlement is killed at launch; `Contents/Helpers/sshvault-se.app` with an embedded profile can use the keychain group.
- [x] Does the Touch ID dialog show the app's name and icon when the helper runs inside the bundle? – **No** (M6.0): a command line tool in `Contents/Helpers` shows its own name ("„sshvault-se“ möchte …") and the exec icon; only the app process shows "sshvault" with the app icon. Touch ID for the app identity must therefore run in a process with the app's bundle identity: the app itself, or `sshvault-se` as a nested helper `.app` / XPC service. **Decided in M6.1:** nested helper app `sshvault-se.app`; its dialog shows "sshvault" (confirmed at the sensor). Details in [app/M6-SPIKE.md](app/M6-SPIKE.md).
- [x] Do `notarytool` and `stapler` work with the Command Line Tools alone (no accepted Xcode licence)? – **Yes** (M6.0): submitted, accepted, stapled; Gatekeeper accepts a quarantined copy.
- [ ] Team ID, bundle identifier and app icon. – Team ID `MDQY93XVHF`, bundle ID `me.raddatz.sshvault`; icon open.
- [ ] Window layout: sidebar with the areas above (like System Settings) or tabs? Light and dark mode, keyboard shortcuts.
- [ ] How does the app pass passphrases (import, export, recovery) to the CLI safely: a pipe with a defined protocol, never argv or environment?

## Versions and compatibility

Manifest and entries carry `format: 1`. New optional fields keep the format (older vaults keep their bytes and hashes), but an older sshvault does not know them: strict decoding treats unknown fields as untrusted. It reports them as "written by a newer sshvault – update sshvault on this Mac" (`ErrNewerVersion`) instead of plain tampering, while still refusing the data (`errors.Is(err, ErrTampered)` stays true, because an attacker could add unknown fields as well). A higher `format` number is reported the same way. Rule for changes: optional fields for additions, a new format number only for changes older versions must not read at all. Users keep all Macs on the same version.

## Hosts and aliases

A key can be restricted to hosts, and each concrete host can get ssh_config aliases: short names (`cloud`, `ce` for `cloud.example.com`) or a second account on the same service (`github-work` for `github.com`). Both are stored in the vault entry (`hosts`, `aliases` as host → list of aliases; optional fields, entries without them keep their bytes), so they sync to every Mac and are covered by the manifest hash. Values from iCloud are validated on read with the same conservative character set as user input, because they end up in a generated ssh_config.

```bash
sshvault keygen github      --hosts github.com
sshvault keygen github-work --hosts github.com --alias github.com=github-work
sshvault hosts prod --hosts '*.prod.example.com,db.example.com'   # also --add, --remove, --clear
```

Three mechanisms use them:

1. **Offering (agent).** OpenSSH sends `session-bind` before it asks for the key list (verified with a real OpenSSH client in `internal/server`). On a bound connection the agent offers only the keys whose hosts match the target, or the unrestricted keys if none match. Without session-bind (`ssh-add -L`, old clients) it lists all keys. This avoids "Too many authentication failures" without any `IdentityFile` lines.
2. **Enforcement (agent).** A key with hosts signs only for a host that matches, checked against the host key from session-bind (names from known_hosts, or a `SHA256:` fingerprint pattern). Otherwise it is refused before any dialog, and without session-bind it is refused as well. Even an approved dialog cannot use the GitHub key on your server.
3. **Selection (generated ssh config).** Like 1Password's SSH bookmarks, sshvault writes `~/.ssh/sshvault/config` plus one `.pub` file per key: an alias block (`Host github-work`, `HostName github.com`; several aliases of a host share one `Host a b` line) for each host with aliases, and host blocks for the hosts without. A host with aliases gets no host block of its own, so the second account never competes with the first one for `github.com`. The alias sets only the key and `HostName` (plus `Port` for `[host]:port`); users and everything else stay in the user's own ssh config, since sshvault only handles keys. Each block has `IdentityFile` (the `.pub`), `IdentitiesOnly yes` and `IdentityAgent`. Included at the top of `~/.ssh/config`, OpenSSH picks the right key, including the second account (`git@github-work:org/repo.git`). Hosts in the file use sshvault even if `Host *` still points to another agent, so you can switch over host by host. The file is regenerated after `keygen`, `import`, `rename`, `rm`, `hosts` and whenever the agent unlocks (changes from other Macs). It is written only from the verified, unlocked vault, so a public key swapped in iCloud never becomes an `IdentityFile`. Fingerprint patterns cannot be expressed in ssh_config and stay agent-only.

Until 2 Dec 2026 a key had one alias, which silently applied to its first concrete host; a key used for several servers could not have a short name for one of them, and its other hosts were left out of the config. Aliases per host (several per host) replaced it without compatibility (one vault, one Mac at the time): an entry with the old `alias` field is refused as written by a newer version. v0.1.0-40 stored one alias per host as a plain string; such values are still read as a list of one.

Limits: the alias only selects; enforcement comes from `hosts` and the dialog. Clients that do not read `~/.ssh/config` (some IDE-internal SSH clients) only get the agent's offering by host. Considered and dropped: reading the alias from the ssh process's command line (works, but heuristic; the generated config does the same with OpenSSH's own means).

## Renaming a key (21 Dec 2026)

`sshvault rename NAME|ID NEW` (Keys → "Rename…" in the app) gives a key a new name. Until then the name was fixed at `keygen` or `import`; the only way was export, import under the new name and `rm`, with the private key in a file on the way.

- **Vault.** The name lives only in the entry file: not in the encrypted key (that holds the comment) and not in the AAD. `Unlocked.Rename` rewrites the entry like `SetMeta` (re-encrypted under a new ID, written before the manifest), so key, comment, hosts, aliases and creation date stay, and the manifest hash covers the new name. The new name is checked like one for `keygen` (trimmed, no control characters, unique). The comment stays on purpose: it is what servers see in `authorized_keys`. The ssh config is regenerated (`.pub` files are named after the key).
- **Rules follow the key, on this Mac.** Rules whose `key` criterion is exactly the old name get the new one (`Config.RenameKey`); patterns such as `veyq-*` and other keys are left alone. The config is written in canonical form, without comments, like `config --set-json`.
- **Confirmations follow only if they were valid.** A renamed `until-lock` rule gets a new MAC only if its old MAC checks out with the vault key, which `rename` has unlocked anyway; there is no second dialog, since the rule keeps its meaning ("this tool for this key"). `config.mac` keeps only entries of rules that are in the file, so a stale entry for the new rule text cannot confirm a rule that was not confirmed before.
- **Refused, before anything changes:**
  - a rule already names the new name literally, for example left over from a removed key: it would apply to the renamed key from then on. Remove it first.
  - rules name the key and the new name cannot stand in a rule literally (space, quote, `#`, or `* ? [ ] \`, which would turn the rule into a pattern).
- **Other Macs.** Rules are local, so on other Macs they keep the old name and then match nothing: those Macs ask again (fail closed). If another key later gets the old name, their rules apply to that key, as after `rm` and a new key with the same name on those Macs.
- **`rm` removes the rules (23 Dec 2026).** Rules on this Mac whose `key` criterion is exactly the removed key go with it, `until-lock` confirmations included (`Config.RemoveKey`), and the agent ends their approvals. Before, a new key with the same name inherited them, even a confirmed `until-lock`. The key is removed first, so a failed removal costs no rules. Patterns stay. Other Macs keep their rules, since the config is local.
- **Not logged** to `sign.log`, like `hosts`: the dialog names old and new name, and nothing is exposed.

## Approval rules for background tools (3 Dec 2026)

**Problem.**

- **Background fetches.** Tools fetch in the background without anyone asking. The Claude desktop app refreshes the remote of every open coding session about every 10 minutes (`ssh ← git ← Claude`), and IDEs do the same.
- **The cap turns them into dialogs.** Approvals last at most 15 minutes, so each fetch is a Touch ID dialog nobody expects. Such dialogs teach people to approve without reading, which is the main risk from the threat model.
- **How 1Password avoids it.** 1Password remembers an approval per application, including its subprocesses, until it locks. That one grant then also covers pushes, commit signatures and logins to other hosts.

**Approach.** Rules approve a tool, a program in an app, for a key and host. Each rule can set how long an approval lasts, up to "until the screen locks", and whether a signature shows a notification. sshvault does not decide what is safe to approve for long; the user does, per tool and key.

**Rules come from the activity, not from typing.** `sign.log` records for every request the key, host, program and app, with their paths since 3 Dec 2026 (`program_path`, `app_path`). The user approves an entry from there: in the app, “Allow This Tool…” on an entry under Activity, or the “Used by” list of a key, which groups the activity by tool and host. `AllowFor` (Go) turns an entry into the rule's criteria. `sshvault log --json` and the agent's events carry them as `allow`, computed when read, never stored.
- **Why.** Names and paths typed by hand are error-prone: a typo matches nothing, and a pattern that is too broad matches too much. A rule from an entry names exactly what asked.
- **Manual rules are gone from the app.** The first version had free-text rules per host, key, app and program, decided on 3 Dec 2026 and replaced the same day. The file can still be edited by hand.

Making such a decision sensible is the user's part, and the README gives a recipe. Agents and background tools get narrow credentials of their own, as usually advised for coding agents:

- **A key that can only read**, for example a GitHub deploy key without write access. GitHub ties a deploy key to one repository.
- **Fetch through that key's alias**, push with the normal key:
  - `git remote set-url origin git@github-veyq:owner/veyq.git`
  - `git remote set-url --push origin git@github.com:owner/veyq.git`
- **Approve the fetch** from the activity with `approve-for until-lock`.

Everything stays SSH.

**Rules.**

```
approve-for 1m
notify yes

match key veyq-ro host github.com app Claude program git
  approve-for until-lock
  notify no
```

- **Criteria.** `key`, `host`, `app` and `program`, each at most once, in any order; at least one. A rule applies when all of its criteria match.
  - `host`: a name from known_hosts or a `SHA256:` fingerprint (an entry for an unknown host proposes the fingerprint). An unknown host matches no host criterion.
  - `app` matches the app in the parent chain (the first `.app`), `program` the program (the first link above ssh that is not a shell).
  - An entry without an app proposes no app criterion, so that rule matches the program in any app.
- **How names match.** They match like the dialog names them:
  - A bare name (`Claude`, `git`) matches only apps in `/Applications` or `/System/Applications`, and programs in the system and Homebrew folders.
  - Anything elsewhere matches only by its full path, and `AllowFor` proposes the full path for it.
  - So a `Claude.app` in `~/Downloads` does not match `app Claude`.
- **Settings in a rule.** `approve-for` (0 up to 15 minutes, or `until-lock`) and `notify yes|no`. Until now `notify` was global only.
- **Several matching rules.** The stricter value of each setting wins: the shorter `approve-for` (`until-lock` is the longest), and `notify yes` over `no`. The defaults at the top apply only to settings no matching rule sets. `until-lock` only in rules, not as the default.
- **Syntax.** Patterns are globs. App names and paths may contain spaces (`app "IntelliJ IDEA"`), the other criteria may not. A rule needs `approve-for` or `notify`. The app saves a new rule first and replaces one with the same criteria.
- **Older files.** `host` and `key` rules with several patterns are still read, one `match` rule per pattern with the same settings. The next write stores them as `match` rules. Their meaning is unchanged: before, the shorter value won as well.
- **What stays unchanged.** The cache key stays SSH key + host key + user + program + app. Screen lock, sleep and user switching drop every approval, `until-lock` included, and safe mode still disables caching.
- **Key criteria use the verified name.** Before the first unlock the key's name comes from the unauthenticated list in iCloud. The approver reads the rules after the dialog and takes the name from the verified manifest (`VerifiedName`). Otherwise a name swapped in iCloud could give the personal key the rule of the deploy key, and the cache would keep that approval under the key's fingerprint.
- **Result for the recipe.** One dialog per app after each unlock of the Mac: the first background fetch. After that, the fetches run quietly until the screen locks.

**Approving from the notification (23 Dec 2026).** The notification after a signature offers the rule for exactly this tool, key and host (`AllowFor`), unless a rule already sets how long it is approved.

- **Buttons.** "From now on, remember for 15 minutes" and "… until the screen locks" save a permanent rule, like "Allow This Tool…"; "Customize…" opens that sheet in the app. A click on the notification itself approves nothing.
- **Path.** The helper that shows the notification waits for the click and reports only the button's ID over the request channel (`notify --actions`). The agent keeps the criteria and accepts only the IDs it offered. It runs its own `sshvault config --allow DURATION`, so checks, the Touch ID dialog for `until-lock`, `sign.log` and the reload are the same as from the app.
- **"Customize…"** goes to the app as an `allow` event on the control socket's events stream; the agent opens the app first if it does not follow the events. No URL scheme on purpose: a web page could open the sheet with its own values.
- **A click that fails** (other than a cancelled dialog) shows a notification that stays; the reason is in the agent log.
- **30 seconds** instead of 8, so there is time to open the options. The banner itself is on screen for only 5 of them (macOS decides, measured 23 Dec 2026), the rest it is in Notification Center; only the user can choose persistent banners. Ad-hoc builds (`osascript`) have no buttons.
- **Counts for the login just made.** Found while trying it: with the default "always ask", nothing was remembered, so the new rule only worked from the second login on. The approver now keeps the logins of the last 5 minutes (`recent`, never used to sign, dropped like the approvals on a lock). A confirmed `until-lock` rule makes a matching one active when the config is reloaded, wherever the rule was saved, because its confirmation took a Touch ID dialog. A rule in minutes does so only through the click in the notification (`Approver.Extend`), counted from the login: any process of the user can write such a rule, and that alone must not lengthen an approval.
- **Risk.** The 15 minute rule is one click without Touch ID, as in the sheet, and every process of the user can write such a rule into the file anyway. What is new is that the click is easy: someone who approves without reading makes the next 15 minutes quiet for that tool and key. The text names key, host and tool, and `until-lock` still shows the dialog that names the rule.

**Long rules need Touch ID.**

- **The danger.** The config file is local and writable by every process of the user. If a rule in it could grant `until-lock`, such a process could write `app * approve-for until-lock` and restart the agent.
- **Confirmation.** So `until-lock` only takes effect once confirmed, and confirming needs the unlocked vault:
  - `sshvault config --set-json` (Settings in the app) unlocks the vault when it saves new `until-lock` rules. The dialog names the rule in words: `allow git (Claude) to use the key “veyq-ro” for github.com without asking again until the screen locks (requested by sshvault)`; several rules at once only by their number. If the dialog is cancelled, nothing is written.
  - `sshvault config --confirm` confirms all `until-lock` rules again, after editing the file by hand or a rotation. It writes only `config.mac` and leaves the file and its comments alone. The app shows "Confirm…" next to a rule without a confirmation.
  - `config.mac` next to the config holds one HMAC-SHA256 per rule, keyed by its canonical text (`{"until_lock": {"match key veyq-ro host github.com": "<base64>"}}`). The MAC covers `sshvault/v1/until-lock`, a NUL and the rule text. Its key comes from the vault key by HKDF (`crypto/hkdf`, salt = vault ID, info `sshvault/v1/config-mac`), next to the other derived keys.
  - Confirmations of rules that are gone are dropped when saving. `--json` reports `confirmed` per `until-lock` rule, which only says that an entry exists: whether it is valid only the vault key can tell.
  - The change goes to `sign.log` (`until-lock-allowed`, with the rules), and a notification for it stays.
- **Unconfirmed rules.** A hand-edited `until-lock` rule without a valid MAC counts as 15 minutes, and the agent logs a warning.
- **When the agent checks the MAC.** The agent checks the MAC after the dialog, when the vault is unlocked, because it only has the vault key then (`Keys.ConfigMAC`). Before an unlock there are no cached approvals anyway, since a lock drops both the vault key and the cache.
- **Why not every rule.** Rules up to 15 minutes need no confirmation: the cap already bounds what a forged rule can do.
- **Rotation.** After a vault key rotation, the confirmations become invalid and need confirming again.

**Threat model.**

- **Accepted risk.** A confirmed `until-lock` rule lets every process of the user that runs under the same program and app sign with that key, for that host, without a dialog until the screen locks. This includes an agent following injected instructions.
- **How wide that is depends on the rule.** A read-only deploy key exposes one repository. A rule for Claude with the personal key exposes everything that key can do from Claude, which is about how 1Password behaves by default.
- **What protects it.** The confirmation dialog names the rule. The README recommends read-only keys and warns against long rules for keys that can write.

**Considered and dropped.**

- **Free-text rules per host, key, app and program** (the first version): error-prone, and their combination by the shorter value could not say "this tool for this key".
- **A read-only flag in the vault entry, required for `until-lock`.** It was the first draft. It is safer by default, but less general, and sshvault could not check the flag anyway.
- **Sliding windows** (an approval renews on each use): no clear end, and a lock does the same job better.
- **Telling fetches from pushes by `git-upload-pack` vs `git-receive-pack` on ssh's command line:** the signature authenticates the whole connection, so whoever gets it can then run either command.
- **HTTPS for fetches:** works, but means a second kind of credential next to SSH.

## Self-updates with Sparkle (19 Dec 2026)

**Decision.** The app (the cask) updates itself with [Sparkle 2](https://sparkle-project.org), like the sibling app tapboard. Before, an update needed `brew upgrade --cask`, which many users never run; for a security tool, fixes that reach nobody are worth little. The formula (CLI only) and `scripts/install.sh` are unchanged.

- **Dependency.** Sparkle is the app's first third-party dependency (deviation from "keep dependencies minimal", accepted for this reason). SwiftPM package from 2.11.0 (`app/Package.swift`), a binary target: `app/Package.resolved` pins the revision, and Sparkle's manifest pins the checksum of the prebuilt framework. `app/build.sh` copies `Sparkle.framework` to `Contents/Frameworks` (rpath `@executable_path/../Frameworks`, a linker setting), without headers and without the XPC services, which only sandboxed apps use. It re-signs Autoupdate, Updater.app and the framework with our identity and the hardened runtime before our own helpers and the app: library validation loads only frameworks of our team.
- **Feed.** `https://github.com/raddatzk/sshvault/releases/latest/download/appcast.xml`, written by `generate_appcast` in `scripts/release-app.sh` with one item (`--maximum-versions 1`) and uploaded next to the zip. Checked once a day (`SUEnableAutomaticChecks`, `SUScheduledCheckInterval` 86400) unless switched off in Settings → General; "Check for Updates…" in the app menu and the right-click menu of the menu bar icon. Sparkle asks before it installs.
- **Key.** sshvault's own EdDSA key (keychain account `sshvault`, separate from tapboard's); the public half is `SPARKLE_PUBLIC_KEY` in `app/build.sh` and goes into `SUPublicEDKey` of Developer ID builds only. Development and ad-hoc builds, and every build while the key is empty, leave the updater off ("This build doesn't update itself"), so Sparkle never replaces `build/sshvault.app` with a release. `release-app.sh` refuses to release without the key. CI gets the private key from the secret `SPARKLE_PRIVATE_KEY` (environment `release`) as a file (`scripts/ci-signing.sh`).
- **Strict policy.** `SUVerifyUpdateBeforeExtraction` (the archive's EdDSA signature is checked before anything is unpacked), `SURequireSignedFeed` with `SURequireFeedBundleIdentifier` (the feed is signed with the same key and names `me.raddatz.sshvault`), `SUSignedFeedFailureExpirationInterval` 0 and `SUAllowsKeyRotationBeforeExtraction` false: Sparkle's fallback that accepts an update signed by the same Developer ID team instead of the EdDSA key (meant for key rotation, by default after 20 days of failing feed signatures) is off. The EdDSA key is therefore required for every update; losing it ends self-updates (users then update with `brew upgrade --cask --greedy sshvault`).
- **Version.** `CFBundleVersion` is the commit count (`git rev-list --count HEAD`), which Sparkle compares; it grows with every release, also from `v1.0.0-rc1` to `v1.0.0`, which share the short version.
- **Alerts in front (23 Dec 2026).** "Check for Updates…" from the menu bar ends in a modal alert, and without a window the app is not active when it appears. One stayed unnoticed for over an hour, and during that time no menu item and no window of sshvault worked. `UpdateAlerts` (Sparkle's user driver delegate) now activates the app before an alert and keeps the Dock icon while it is open.
- **The agent after an update.** Sparkle replaces the bundle under the running agent; the new helper does not trust the old process (see M6.5). The cask's `postflight_steps` cover `brew upgrade`; for Sparkle the app restarts the agent once (`launchctl kickstart -k`) when it first starts with a new `SSHVaultVersion` and the login item is enabled, only in builds that update themselves. Approvals start over.
- **Cask.** `auto_updates true`: `brew upgrade` skips the app unless `--greedy`, and brew's recorded version may lag behind the installed one.

**What Sparkle adds to the threat model, and why it is acceptable.** A new update path inside the app: a daily HTTPS request to GitHub, and an installer (Sparkle's `Autoupdate`) that replaces `sshvault.app` and relaunches it.

- *Network attacker:* HTTPS to github.com, plus EdDSA signatures over the feed and the archive, checked against the key in the installed app before unpacking. A forged feed or archive is refused, and Sparkle only offers an item whose version is newer than the installed `CFBundleVersion`.
- *Compromised GitHub account or release:* uploading an appcast and a zip is not enough; both must be signed with the EdDSA private key, which is not on GitHub except as an environment secret.
- *What Sparkle does not check:* the archive's EdDSA signature is what counts. Of the new bundle's code signature Sparkle only demands that it is valid, not that it is ours, and it removes the quarantine flag, so Gatekeeper's notarization check does not run on an update. Notarization stays our release pipeline's job, not a client-side check. With the EdDSA key alone (plus the ability to publish a release), an attacker could therefore ship a bundle signed by someone else. That bundle runs as the user, like the malicious process of the main risk, but it is cut off from what M6.4 protects: it is not signed by our team, so it cannot read the device key blob in the keychain, and the real helper refuses it as a caller. It could still ask for the recovery passphrase in a window of its own.
- *Release secrets:* the environment `release` now also holds `SPARKLE_PRIVATE_KEY`, next to the Developer ID identity, the notary key and `TAP_TOKEN`. Whoever can read these secrets could already push a malicious, notarized cask to the tap; Sparkle changes how quickly it would arrive (at the next daily check, after one click), not what such an attacker can do. Restrict the environment to the tag rule `v*` and `main`, with a required reviewer.
- *Code size:* Sparkle runs inside the app process (not the agent, not the helper). The XPC services are removed; `Autoupdate` and `Updater.app` are re-signed by us with the hardened runtime.

Considered and dropped: **only `brew upgrade`** (updates rarely arrive), **Sparkle's default policy** (EdDSA *or* the same Developer ID team; the Developer ID identity is also in the login keychain for local builds and serves the sibling apps, so it should not be enough on its own), **checking the team ourselves before installing** (Sparkle has no hook between unpacking and installing; the app-level protection above covers the case).

## Threat Model

The largest residual risk is a malicious process running as your own user. With the ad-hoc builds (formula, `make build`) it can intercept an approval that you are expecting anyway, and show a dialog with text of its own choosing. This works through our helper or through its own CryptoKit code with `device.key`; the Secure Enclave does not check which process is asking. If you confirm such a dialog while unlocking, it has the **vault key and thus all keys**, permanently and offline (review M4). A single signature, by contrast, is harmless.

**With the app (M6.4)** this path is closed: the device key blob is in the keychain, readable only by binaries signed by our team with the entitlement, and the helper serves only the app and its CLI. A process of the user can still start our signed CLI, but then our code writes the dialog and it names the real action (`export the private key … unencrypted`, `use the key … from <real program>`). What remains is a user who approves an honest dialog they did not expect, and root. Everything else can be contained well.

**What is protected:** private SSH keys, the vault key, the recovery key, and the decision who may sign when.

### Attackers

- Process running as your user: malware, a compromised dependency, an agent that does more than intended.
- Thief: Mac stolen, powered off or locked.
- Access to iCloud Drive: compromised Apple account or a leak at Apple.
- Supply chain: own dependencies, build, update path.
- Server you connect to: abuse of a forwarded agent connection.

### STRIDE

| | Scenario | Countermeasure | Residual risk |
|---|---|---|---|
| Spoofing | A foreign process talks to the socket and gets a signature | UID check, Touch ID per use, program and target host in the dialog, programs outside system and Homebrew folders shown with path | A process running as your user intercepts an expected dialog; the cache extends this window. Ad-hoc builds: if it intercepts the unlock this way, it gets the vault key. App (M6.4): the unlock dialog only comes from our code with the real action. |
| Spoofing | A foreign process uses the helper directly (dialog with its own text, device key) or the control socket | App (M6.4): requests only over a socketpair created by our CLI, checked by the peer's audit token (team, identifier, Developer ID in releases; exec changes the token); the control socket checks its peers' audit tokens; the device key blob is only in the team's keychain group | Ad-hoc builds: helper and control socket trust every process of the user (UID). Any binary signed by the team with the keychain entitlement (also development builds on the developer's Mac) can read the item. |
| Spoofing | Someone who knows the Mac password approves | The dialog comes from the system and names program, key and host; notification and `sign.log` for every use | The password is enough, also for someone who watched it being typed at the unlocked Mac |
| Spoofing | A process runs our signed CLI to export a key, approve a pairing, replace the recovery passphrase or rotate | The dialog is written by our code, names the real action and the requesting program; the action goes to `sign.log` and always to a notification | The user approves a dialog they did not expect. A process that starts the CLI can also set `SSHVAULT_VAULT` to another vault (rebind would then bind this Mac to it after Touch ID and a fingerprint confirmation it answers itself); the agent then refuses the real vault, which stands out. |
| Information Disclosure | Copies of `device.key` from before the app (formula, Time Machine, APFS snapshots) | The app moves the blob into the keychain and overwrites the file | The blob is the same key: a copy made before keeps working on this Mac for any process. If malware may have had it, rotate the vault key and replace the SSH keys after switching to the app. |
| Tampering | Vault files in iCloud are modified, swapped, deleted, replaced by older versions or by a vault of the attacker's own | AEAD (AAD with ID, vault, public key), file hashes, HMAC and counter in the manifest, local binding to vault ID and key ID, no trust on first use | Deletion is noticed but cannot be prevented. A device that never saw the newer version does not detect a rollback. |
| Repudiation | Unclear when which key signed for whom | Notification per signature, local log with time, program, target host | Whoever is root can modify the log |
| Information Disclosure | iCloud data or a backup falls into the wrong hands | Only ciphertext in iCloud; vault key only via Secure Enclave or recovery key | A weak recovery passphrase would be attackable, hence Argon2id and a long passphrase |
| Information Disclosure | The agent's memory is read | Hardened Runtime without `get-task-allow`, plaintext only briefly in memory, discard vault key on lock | Go does not guarantee secure erasure (garbage collector, copies); no protection against root |
| Information Disclosure | A process of the user reuses an `until-lock` approval, or writes such a rule into the config | `until-lock` only after a Touch ID confirmation (HMAC with a key from the vault key), approvals dropped on lock, cache per key, host, program and app | Everything the key of a confirmed rule can do, until the screen locks; small for a read-only deploy key, large for a key that can write |
| Denial of Service | iCloud does not sync, Mac gone, Secure Enclave replaced | Local copy of the vault files, pairing, recovery key, a separate emergency access for critical servers | Without a device and without the recovery passphrase the vault is lost |
| Elevation of Privilege | A server abuses a forwarded agent connection | No forwarding in version 1, reject forwarded requests via session-bind | Clients that do not send session-bind cannot be detected this way |
| Elevation of Privilege | Manipulated update or dependency | Few dependencies, `go.sum` and `app/Package.resolved` pinned, build from tag, signature and notarization | Compromised Go toolchain, x/crypto or Sparkle |
| Elevation of Privilege | A manipulated self-update (Sparkle): forged feed or archive, a compromised release | HTTPS, EdDSA signature over feed and archive with sshvault's own key, checked before unpacking, no fallback to the Developer ID team; a bundle not signed by our team loses the keychain item and the helper (see "Self-updates with Sparkle") | Whoever has the EdDSA private key and can publish a release can install a bundle of their own choosing; Sparkle does not demand our team or notarization |
| Elevation of Privilege | A process running as your user replaces the helper or `device.key.pub` | Every command compares the public device key with the Secure Enclave. The helper is only looked up next to `sshvault` (or via `$SSHVAULT_SE` for tests, ignored by the app's CLI), not in `PATH`. `unwrap` never writes the vault key to a file. `sshvault` and `sshvault-se` run with Hardened Runtime without `get-task-allow`. App: a modified helper loses the team signature and with it the keychain item; macOS App Management protects signed apps in /Applications from modification by other apps. | Ad-hoc builds: malicious code running as your user can use `device.key` with its own CryptoKit code (see main risk). |

**Biggest lever against the main risk:** dialog with program and target host, short or disableable cache, notification after every use. A request you did not trigger then stands out immediately.

## Technology Decisions

Go for agent, protocol, vault and CLI; a small Swift helper for everything that needs the Secure Enclave and Touch ID. This keeps the macOS-specific part small and testable.

| | Go + Swift helper | All in Go (cgo) | All in Swift |
|---|---|---|---|
| SSH agent protocol | ready-made in `x/crypto/ssh/agent` | ready-made in `x/crypto/ssh/agent` | build it yourself or borrow from Secretive |
| Secure Enclave, Touch ID | native via CryptoKit and LocalAuthentication | Objective-C bridge via cgo, error-prone | native |
| Tests | core testable without Mac hardware, helper mockable through an interface | core and hardware more tightly intertwined | XCTest, hardware parts hard to mock |
| Distribution | sign two binaries in one bundle | one binary | one app |

### Building blocks

- **Go:** `golang.org/x/crypto/ssh` and `/ssh/agent`, `/chacha20poly1305`, `/argon2`, `/hkdf`, `golang.org/x/sys/unix` for `LOCAL_PEERCRED` and `LOCAL_PEERPID`, `golang.org/x/term` for passphrase input without echo (import of encrypted OpenSSH keys). Otherwise only the standard library.
- **Swift helper (`sshvault-se`):** creates the device key, unwraps the vault key, shows the Touch ID dialog. Talks to the agent over stdin/stdout with a small JSON protocol, or as a long-running process behind a Unix socket connection.
- **App:** SwiftUI; Sparkle 2 for self-updates (the only third-party dependency of the app, see "Self-updates with Sparkle").
- **Operation:** A LaunchAgent under `~/Library/LaunchAgents/` starts the agent at login. Touch ID dialogs need a user session; a LaunchDaemon would be wrong here.

### Signing & entitlements

- Enable Hardened Runtime, no `get-task-allow` in the release build.
- Secure Enclave keys work without a keychain entitlement (confirmed by M0): the CryptoKit key is stored as `dataRepresentation` in a file under `~/Library/Application Support/sshvault/` (not in iCloud, only usable on this Mac). The app keeps it in the keychain instead (M6.4, "Closing the main risk").
- For personal use a local signature may be enough. Distribution to others requires a Developer ID and notarization.

## Implementation Plan for Claude Code

Six milestones, each runnable on its own. M0 comes first because it tests the riskiest assumption: Secure Enclave and Touch ID from a LaunchAgent without an entitlement.

| Milestone | Content | Done when |
|---|---|---|
| M0 Spike | Swift helper creates device key, wraps and unwraps 32 bytes, shows Touch ID from within a LaunchAgent | Unwrapping works after reboot, dialog appears, entitlement question answered |
| M1 Agent MVP | ServeAgent with one ed25519 key in memory, UID check, socket permissions | `ssh-add -L` and `ssh -T git@github.com` work via IdentityAgent; integration test against an x/crypto/ssh test server |
| M2 Vault | File format, vault key, AEAD, manifest with HMAC, import from OpenSSH incl. passphrase, CLI import/list/rm | Round-trip tests; modified entries, swapped files and old manifests are detected. **Done**, incl. `init`, `verify`, agent serving from the vault, and review (see below). |
| M3 Approval | Touch ID per signature, peer PID with parent chain, session-bind, cache, clearing on lock, notifications, log | Dialog names program and target host; after screen lock it asks again. **Done** (1 Dec 2026, with Touch ID: one dialog, then cache, after lock a dialog again; ssh and git against github.com). |
| M4 Devices & Recovery | pair request/approve, pairing code, recovery with Argon2id, rotation of the vault key | A second Mac pairs; a fresh device only gets to the keys with the recovery passphrase. **Implemented**, played through with four devices on one Mac (each with its own Secure Enclave key); a real second Mac is still pending. |
| M5 Operation | LaunchAgent plist, install script, ssh/config snippet, signing, `sshvault keygen`, unmistakable unlock dialog (option 1) | A fresh Mac is running in under 10 minutes following the guide. **Implemented**: `scripts/install.sh`, [README.md](README.md); played through in a test home, the switch-over on the real Mac is still pending. |
| M6 App, Developer ID, cask | Signed and notarized `sshvault.app`: SwiftUI app with main window and menu bar extra, Go agent and helper in one bundle; device key in a keychain access group; control socket; cask in the tap. See "M6: App, Developer ID and cask". | Planned. Spike M6.0 first. |

### Working with Claude Code

- Put this document into the repo as `DESIGN.md` and reference it from `CLAUDE.md`.
- One branch and PR per milestone, tests first. Assemble crypto code only from the named libraries, implement nothing yourself.
- Hardware parts behind a Go interface (`Enclave`, `Approver`) so that the tests run without Touch ID.
- After M2 and M4, a review by a separate agent without context, with the threat model as checklist.

### Review after M2

A separate agent without context reviewed M1 and M2 against the threat model (1 Dec 2026). Fixed, each with a test that fails without the fix:

- **Trust on first use (medium).** A device without a binding accepted any vault that could be unlocked. Now binding only happens explicitly.
- **Requested ≠ decrypted key (medium).** A forged list entry could redirect a request to a different entry. Now the key is matched, and after unlocking the list comes from the verified manifest.
- **Deleted manifest (low).** It was reported as "no vault", and `init` silently replaced the binding. Now it counts as tampering, and `init` only replaces the binding with `--replace`.
- **Entry IDs and control characters (low).** IDs from iCloud went into paths unchecked, names went to the terminal unfiltered. Now IDs must be UUIDs, and control characters are replaced.
- **`device.key.pub` instead of Secure Enclave (low).** Now `init` compares the public key with the Secure Enclave.

Open and planned:
- ~~Signing only SSH logins (M3).~~ Implemented in M3.
- Verify the helper via code signature and remove spike functions (M5).
- MAC over the canonical JSON form: the format depends on the behaviour of `encoding/json`. On a format change, consider a MAC over raw bytes or `ssh.Marshal`.
- Two devices changing at the same time can overwrite each other (relevant from M4 on).

### Review after M4

A separate agent without context reviewed M3 and M4 (1 Dec 2026). Fixed, each with a test:

- **Rotation and loss (medium).** A rotation plus a write by a Mac with an older iCloud copy could cost all keys. Now there is a local backup before every rotation.
- **Rotation and old recovery (medium).** The old passphrase opened restored manifests with the old key. Now every rotation produces a new passphrase.
- **Device key from the file (medium).** `pair` and `recover` did not compare `device.key.pub` with the Secure Enclave. Now every command checks this. It does not help against malicious code that replaces `device.key` itself (see main risk).
- **Approval cache without remote user (low).** It did not distinguish by the user on the target host (`deploy@` versus `root@`). Now the user is part of the cache key.
- **Fingerprint with 60 bit (low).** It was long-lived and therefore attackable offline. Now it has 80 bit.
- **`rebind` without continuity (low).** It also accepted a different vault or a lower counter. Not anymore, and the error message is worded neutrally.
- **Unfiltered names in `status` (low).** Control characters from iCloud reached the terminal. Now they are filtered.
- **Dialog with bare program name (low).** It only showed the name, not the path. Now it shows the path for programs outside system and Homebrew folders and for apps outside `/Applications`. If a program other than ssh talks to the agent directly, the dialog names that program.

Deliberately not adopted: confirmations only on the terminal instead of also via stdin. A process running as your user can write `state.json` directly anyway. The confirmation protects against mistakes; it is not a security boundary.

**Decided (high, design), 1 Dec 2026: option 1, implemented in M5.** The unlock dialog reads "unlock the SSH vault and …" and only appears once after each lock. Honest assessment: this does not protect against an attacker who words their dialog like an ordinary approval ("use … from git"). It only helps someone who pays attention to dialogs they did not trigger. A process running as your user can obtain the vault key through an intercepted unlock (see threat model). This can only be fully prevented if the key never leaves the hardware. That rules out imported keys and iCloud sync. Malicious code running as your user has other routes anyway (redirecting `~/.ssh/config`, capturing passphrases). The goal is therefore: make damage visible instead of promising the impossible. The options considered:
1. Accept the residual risk and make the unlock dialog unmistakable. The agent only unlocks once per lock, and the dialog then explicitly says "unlock the SSH vault". A foreign prompt at another time is then more likely to stand out.
2. Wrap keys individually (per entry instead of one vault key). An intercepted dialog then costs one key instead of all. In exchange, pairing and rotation become more complex.
3. Keychain with access group (variant A): only the signed app can get to the key. This requires an Apple Developer account. **Now available (Apple Developer account exists): planned as M6, see "M6: App, Developer ID and cask".**
4. For hosts that accept ECDSA P-256 (e.g. GitHub), generate keys directly in the Secure Enclave (like Secretive). They never leave the chip, but they are not synced via iCloud either.

## Open Questions

- [x] Do Secure Enclave keys and Touch ID work from a locally signed LaunchAgent without a keychain entitlement? (M0) – **Yes**, also after reboot: CryptoKit `dataRepresentation` as a file, ad-hoc + Hardened Runtime, 0 entitlements. Details in [se/M0.md](se/M0.md).
- [ ] Is it true that a synced keychain item does not allow an access rule with biometry? Only relevant if variant A becomes interesting after all.
- [x] Does `x/crypto/ssh/agent` support the extension `session-bind@openssh.com`, or does the agent have to parse it itself? – **Parse it itself** (M1): x/crypto passes extensions raw to `ExtendedAgent.Extension`. OpenSSH 10.5 does send `session-bind@openssh.com` (179 bytes for github.com), per connection before the first signature. The state therefore belongs in the per-connection session.
- [x] Cache duration: 0, 1 or 5 minutes as default, and configurable per key? – **1 minute**, configurable globally, per host and per key (M3, see "Socket & configuration").
- [ ] Approval rules: match apps by path and name only, or also by code signature (team ID, Security.framework)? Should `config.mac` stay local, or should confirmed rules sync with the vault? (Local for now.)
- [ ] Is RSA really needed, or are ed25519 and ECDSA enough?
- [ ] Which hosts from the ssh/config should go through sshvault, and which need their own emergency access?
- [x] Where is the recovery passphrase kept: paper in a safe, Apple Passwords, both? – sshvault generates it (150 bit) and shows it once; where to store it is your choice, see "Recovery passphrase" for advice (M4).
- [ ] iCloud Drive may offload files with "Optimise Mac Storage": keep the `sshvault/` folder permanently local, or let the agent work with a local copy? – Partially (M2): offloaded files (`.<name>.icloud`) are detected and reported with a hint to `brctl download`; a local copy does not exist yet.
