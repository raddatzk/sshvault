# sshvault

Custom SSH agent for macOS (Apple Silicon): keys encrypted in iCloud Drive, approval via Touch ID.

**Architecture, cryptography, threat model and milestones are in [DESIGN.md](DESIGN.md). Read it before every change; record deviations from the design there.** Usage, installation and migration: [README.md](README.md).

**Project language is English: code, comments, CLI output, logs, docs and commit messages.** What macOS shows on sshvault's behalf follows the system language (English and German so far): Touch ID reasons and notifications from `internal/i18n` (a test checks that every translation keeps its placeholders), the app's texts from `app/l10n/<lang>.lproj/Localizable.strings` (keys are the English texts, `app/l10n/check.sh` in `make test` finds missing and stale ones). A new user-visible text needs its translation.

## Layout

- `se/` – Swift helper `sshvault-se` (Secure Enclave, Touch ID). Swift package, macOS only.
- `cmd/sshvault/commands.go` – help texts of all commands (summary, details, examples); options come from each command's FlagSet (`newFlags(name)`, `parse`, `noArgs`). A new command needs an entry there, `help_test.go` enforces it and checks that `--help` never touches the vault.
- `cmd/sshvault/` – CLI: `init`, `keygen`, `import`, `pubkey`, `export`, `hosts`, `ssh-config`, `list`, `rename`, `rm`, `verify`, `agent`, `status`, `log`, `lock`, `test-notification`, `config`, `reset`, `pair [approve]`, `rebind`, `recovery setup`, `recover`, `device rm`, `rotate`. Paths can be redirected via `SSHVAULT_HOME` (local) and `SSHVAULT_VAULT` (vault), the device name via `SSHVAULT_DEVICE_NAME`.
- `internal/agent/` – agent protocol (List/Sign only), one session per connection. Interfaces `Keys` (lookup without unlocking, signer only after the approval) and `Approver`.
- `internal/server/` – Unix socket, permissions, peer UID/PID.
- `internal/control/` – control socket `control.sock` for the app (JSON lines: status, lock, reload-config, events) and its client. `--json` output of the CLI is pinned in `cmd/sshvault/json_test.go`.
- `app/` – SwiftUI app `sshvault.app` (M6): `app/build.sh` assembles and signs the bundle (Go CLI in `Contents/Helpers`, `sshvault-se` as nested helper app, `Sparkle.framework` in `Contents/Frameworks`, signed inside-out), profiles from `app/profiles/` (not in git), icon from `app/icon/make-icon.swift`. Self-updates with Sparkle 2 (SwiftPM dependency, `app/Package.resolved`; DESIGN.md "Self-updates with Sparkle"): `Updater.swift`, "Check for Updates…" in the app menu and menu bar, Settings → Updates. Only Developer ID builds get `SUPublicEDKey` (`SPARKLE_PUBLIC_KEY` in `app/build.sh`); every other build leaves the updater off. `CFBundleVersion` is the commit count. Sparkle's tools (`generate_appcast`, `generate_keys`) are in `app/.build/artifacts/sparkle/Sparkle/bin` after a build. The app changes nothing itself: every change runs the bundled CLI, passphrases over stdin (`--passphrase-stdin`). Pipes and sockets are read with `Lines.of` (readabilityHandler), never `FileHandle.bytes`: Foundation serves all of them on one serial queue with a blocking read, so the events stream would hold back every other reader. The menu bar item is AppKit (`StatusItemController.swift`: click = popover, right click = menu); `MenuBarParts.swift` is shared with pilcrow, tapboard and shareparty, keep it free of sshvault. `SelfTest.swift` (debug builds only) renders popover and settings to PNG (`--selftest-render DIR`) and checks that the windows open (`--selftest-windows DIR`, with a test `SSHVAULT_HOME`). Spike results: [app/M6-SPIKE.md](app/M6-SPIKE.md).
- `internal/vault/` – vault: format, crypto, manifest with HMAC, local state (binding, counter), OpenSSH import, `Keys` for the agent. `devices.go`: pairing (pairing code, fingerprint, Inspect/Bind), removing devices, rotation. `recovery.go`: recovery passphrase with Argon2id.
- `internal/enclave/` – calls `sshvault-se` over stdin/stdout (the vault's `Enclave` interface). In the app the device key blob is in the keychain (`Helper.Store`, M6.4) and the team-signed helper serves only the app and CLI; ad-hoc builds use `device.key`. The app's CLI ignores `SSHVAULT_SE` (`AllowHelperOverride`).
- `scripts/install.sh` – installs to `~/Library/Application Support/sshvault/bin`, symlinks `~/.local/bin/sshvault` and `~/.ssh/sshvault.sock`, LaunchAgent `sshvault.agent` (only when bound). Testable with a redirected `HOME` (keep it short, socket limit) and `SSHVAULT_INSTALL_NO_LAUNCHD=1`.
- `packaging/homebrew/sshvault.rb.tmpl` – Homebrew formula template (build, sign, `service` block, caveats, test); `scripts/release.sh TAG [TAP_DIR]` renders it for a pushed tag. Change install steps in both the formula and `scripts/install.sh`.
- `packaging/homebrew/sshvault-cask.rb.tmpl` – cask for the app (`auto_updates true`); `scripts/release-app.sh TAG [TAP_DIR]` builds with Developer ID, notarizes, staples, zips, writes the Sparkle appcast `build/appcast.xml` (EdDSA key: keychain account `sshvault` or `SPARKLE_KEY_FILE`; refuses without `SUPublicEDKey`) and renders the cask (`--dry-run` without a tag); it also packages the stapled app as the disk image `build/sshvault-VERSION.dmg` for downloading by hand (`scripts/release-dmg.sh`: `make-dmg.sh` with Developer ID, notarize, staple, Gatekeeper check). Never uploads or pushes. The app runs the agent through the LaunchAgent in its bundle (`me.raddatz.sshvault.agent`, SMAppService).
- `.github/workflows/release.yml` – runs on GitHub's `xcode-27` image (macOS 27, Apple silicon; there is no `macos-27` label). On a pushed tag `v*`: `make test`, `scripts/ci-signing.sh setup` (temporary keychain, profile, App Store Connect API key and Sparkle key from secrets), `release-app.sh`, GitHub release with the disk image, the zip and `appcast.xml`, `release.sh`, push of the tap. Run by hand it is a dry run. `.github/workflows/disk-image.yml` (by hand, with a tag) runs `scripts/attach-dmg.sh`: the disk image for a release that is already out, made from its zip. Secrets: README "Publishing a release". `release-app.sh` notarizes with `NOTARY_KEY`/`NOTARY_KEY_ID`/`NOTARY_ISSUER` when set, else with the keychain profile.
- `internal/sshconfig/` – generates `~/.ssh/sshvault/config` and `.pub` files from the hosts/aliases of verified entries (DESIGN.md, "Hosts and aliases"). Tests run the real `ssh -G` against it.
- `internal/approve/` – approval: parent chain, host name from known_hosts, config (`approve-for` per host/key), cache, Touch ID, lock watcher, signature log and notifications. A signature notification can offer a rule for its tool (`Audit.Offer`, `cmd/sshvault/offer.go`; the helper only reports the clicked button).

## Rules

- Feature branches and pull requests into `main`. Tests first.
- Assemble crypto only from the libraries named in DESIGN.md (`golang.org/x/crypto/*`, CryptoKit, Security.framework). Implement nothing yourself.
- Hardware parts behind Go interfaces (`Enclave`, `Approver`), so that `go test ./...` runs without Touch ID and without the Secure Enclave.
- Keep dependencies minimal; commit `go.sum`.
- Commit signing is **not** sshvault's concern: the agent only signs SSH logins. Never redirect `SSH_AUTH_SOCK`; sshvault is wired in only via `~/.ssh/config` (`Include ~/.ssh/sshvault/config`, `IdentityAgent`).
- Vault format: additions as optional fields (`omitempty`, existing files keep their bytes and hashes); bump `formatVersion` only for incompatible changes. Older versions report unknown fields as `ErrNewerVersion` (still refused), see DESIGN.md "Versions and compatibility".
- No private keys, vault keys or passphrases in logs, test fixtures with real keys, or commits.
- After M2 and M4: review by a separate agent without context, using the threat model from DESIGN.md as checklist.

## Commands

```bash
make build      # bin/sshvault and bin/sshvault-se (both ad-hoc signed, Hardened Runtime)
make install    # scripts/install.sh
make test       # go vet, go test, swift test – without Secure Enclave and Touch ID
make test-hw    # helper against the real Secure Enclave (policy none, no dialog)
se/scripts/m0-launchagent.sh   # M0: check the helper as a LaunchAgent (install|run|log|uninstall)
```

Playing it through without a real vault and without Touch ID (short paths, socket limit 103 bytes):

```bash
T=$(mktemp -d); export SSHVAULT_HOME=$T/home SSHVAULT_VAULT=$T/vault
bin/sshvault init --policy none && bin/sshvault import KEYFILE && bin/sshvault agent --socket $T/a.sock
```

- Builds need only the Command Line Tools; Xcode is not required.
- The interactive commands (pair, pair approve, rebind, recovery setup, recover, rotate) take `--steps` for the app: JSON steps on stdout, answers on stdin (`cmd/sshvault/steps.go`).
- Tests with the signed app's CLI (`build/sshvault.app/Contents/Helpers/sshvault`) put the device key of the test home into the real keychain; clean up with `sshvault reset` on that test home. `reset` asks for Touch ID (also with `--policy none`): announce it to the user first.
- The team-signed helper only takes requests over fd 3 from the app or CLI; calling it directly from a shell is refused (intended).
- Run tests and scripts that trigger Touch ID (policy `presence`) only on request; without a user at the sensor use only `--policy none`.
- M0 results (completed): [se/M0.md](se/M0.md).
- Shell pitfalls: `cp` may be aliased to `cp -i` (in scripts use `/bin/cp -f`); `rm` on variables only with `"${VAR:?}"`. Never restore files with `git checkout` while there are uncommitted changes; use backup copies.
- Checks with `ssh-keygen -Y sign -f KEY.pub` only without the private file next to it: otherwise ssh-keygen signs by itself when the agent refuses.
- Playing through several devices on one Mac: a separate `SSHVAULT_HOME` per device (its own Secure Enclave key) and a shared `SSHVAULT_VAULT`, all with `--policy none`. Without a terminal, confirmations and passphrases are read from stdin.
- From M3 on, the agent only signs SSH logins: `ssh-keygen -Y sign` via the agent is always refused (intended). Every signature needs Touch ID; without a user at the sensor only refusals, lock events (post the notification `com.apple.screenIsLocked` yourself) and the watcher can be tested.
- `ssh` takes the home directory from the user database, not `$HOME`: with a redirected `HOME`, pass `-F` and absolute `Include` paths in tests, or ssh reads the real `~/.ssh/config`.
