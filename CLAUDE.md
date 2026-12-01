# sshvault

Custom SSH agent for macOS (Apple Silicon): keys encrypted in iCloud Drive, approval via Touch ID.

**Architecture, cryptography, threat model and milestones are in [DESIGN.md](DESIGN.md). Read it before every change; record deviations from the design there.** Usage, installation and migration: [README.md](README.md).

**Project language is English: code, comments, CLI output, Touch ID dialog texts, docs and commit messages.**

## Layout

- `se/` – Swift helper `sshvault-se` (Secure Enclave, Touch ID). Swift package, macOS only.
- `cmd/sshvault/commands.go` – help texts of all commands (summary, details, examples); options come from each command's FlagSet (`newFlags(name)`, `parse`, `noArgs`). A new command needs an entry there, `help_test.go` enforces it and checks that `--help` never touches the vault.
- `cmd/sshvault/` – CLI: `init`, `keygen`, `import`, `pubkey`, `export`, `hosts`, `ssh-config`, `list`, `rm`, `verify`, `agent`, `status`, `pair [approve]`, `rebind`, `recovery setup`, `recover`, `device rm`, `rotate`. Paths can be redirected via `SSHVAULT_HOME` (local) and `SSHVAULT_VAULT` (vault), the device name via `SSHVAULT_DEVICE_NAME`.
- `internal/agent/` – agent protocol (List/Sign only), one session per connection. Interfaces `Keys` (lookup without unlocking, signer only after the approval) and `Approver`.
- `internal/server/` – Unix socket, permissions, peer UID/PID.
- `internal/vault/` – vault: format, crypto, manifest with HMAC, local state (binding, counter), OpenSSH import, `Keys` for the agent. `devices.go`: pairing (pairing code, fingerprint, Inspect/Bind), removing devices, rotation. `recovery.go`: recovery passphrase with Argon2id.
- `internal/enclave/` – calls `sshvault-se` over stdin/stdout (the vault's `Enclave` interface).
- `scripts/install.sh` – installs to `~/Library/Application Support/sshvault/bin`, symlinks `~/.local/bin/sshvault` and `~/.ssh/sshvault.sock`, LaunchAgent `sshvault.agent` (only when bound). Testable with a redirected `HOME` (keep it short, socket limit) and `SSHVAULT_INSTALL_NO_LAUNCHD=1`.
- `packaging/homebrew/sshvault.rb.tmpl` – Homebrew formula template (build, sign, `service` block, caveats, test); `scripts/release.sh TAG [TAP_DIR]` renders it for a pushed tag. Change install steps in both the formula and `scripts/install.sh`.
- `internal/sshconfig/` – generates `~/.ssh/sshvault/config` and `.pub` files from the hosts/aliases of verified entries (DESIGN.md, "Hosts and aliases"). Tests run the real `ssh -G` against it.
- `internal/approve/` – approval: parent chain, host name from known_hosts, config (`approve-for` per host/key), cache, Touch ID, lock watcher, signature log and notifications.

## Rules

- One branch (`m0-spike`, `m1-agent`, …) and PR per milestone. Tests first.
- Assemble crypto only from the libraries named in DESIGN.md (`golang.org/x/crypto/*`, CryptoKit, Security.framework). Implement nothing yourself.
- Hardware parts behind Go interfaces (`Enclave`, `Approver`), so that `go test ./...` runs without Touch ID and without the Secure Enclave.
- Keep dependencies minimal; commit `go.sum`.
- Commit signing is **not** sshvault's concern: `git_signing` runs through the macOS agent and the keychain (`gpg.ssh.program` = `~/.local/bin/git-ssh-sign`). Never redirect `SSH_AUTH_SOCK`; sshvault is only wired in via `IdentityAgent` in `~/.ssh/config`. Until then SSH runs through Secretive.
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

- Builds use the Command Line Tools; the Xcode license is not accepted, so do not point `DEVELOPER_DIR` at Xcode.app.
- Run tests and scripts that trigger Touch ID (policy `biometry`/`presence`) only on request; without a user at the sensor use only `--policy none`.
- M0 results (completed): [se/M0.md](se/M0.md).
- Shell pitfalls: `cp` is an alias for `cp -i` (in scripts use `/bin/cp -f`); `rm` on variables only with `"${VAR:?}"`.
- Checks with `ssh-keygen -Y sign -f KEY.pub` only without the private file next to it: otherwise ssh-keygen signs by itself when the agent refuses.
- Playing through several devices on one Mac: a separate `SSHVAULT_HOME` per device (its own Secure Enclave key) and a shared `SSHVAULT_VAULT`, all with `--policy none`. Without a terminal, confirmations and passphrases are read from stdin.
- From M3 on, the agent only signs SSH logins: `ssh-keygen -Y sign` via the agent is always refused (intended). Every signature needs Touch ID; without a user at the sensor only refusals, lock events (post the notification `com.apple.screenIsLocked` yourself) and the watcher can be tested.
- `ssh` takes the home directory from the user database, not `$HOME`: with a redirected `HOME`, pass `-F` and absolute `Include` paths in tests, or ssh reads the real `~/.ssh/config`.
