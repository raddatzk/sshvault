# sshvault – Guide

SSH keys encrypted in iCloud Drive, every use approved with Touch ID. Background, cryptography and threat model: [DESIGN.md](DESIGN.md).

## Requirements

- Mac with Apple Silicon and Touch ID, iCloud Drive turned on
- Command Line Tools: `xcode-select --install`
- Go: `brew install go`

## First Mac: new vault

```bash
git clone <repo> && cd sshvault
scripts/install.sh            # builds and installs to ~/Library/Application Support/sshvault/bin
sshvault init                 # device key in the Secure Enclave, vault in iCloud Drive/sshvault
sshvault recovery setup       # recovery passphrase: write it down, type it back once
```

Put keys into the vault, newly generated (recommended) or existing:

```bash
sshvault keygen github | pbcopy            # add the public key on GitHub
sshvault import ~/.ssh/id_ed25519 --name server
```

A key generated with `keygen` never exists as a file. Delete imported original files under `~/.ssh` once everything runs through sshvault.

Later, for `authorized_keys` on a server, print a key's public part with `sshvault pubkey server`. It unlocks the vault (Touch ID) on purpose: the list readable without unlocking is unauthenticated, and a swapped public key in `authorized_keys` would let someone else in.

## Hosts and second accounts

Restrict keys to hosts, and use an alias for a second account on the same service:

```bash
sshvault keygen github      --hosts github.com
sshvault keygen github-work --hosts github.com --alias github-work
sshvault hosts prod '*.prod.example.com' db.example.com   # change later; --clear removes the restriction
sshvault list                                            # shows the hosts per key
```

Then include the generated config once, at the very top of `~/.ssh/config`:

```
Include ~/.ssh/sshvault/config
```

- `git clone git@github.com:me/repo.git` uses `github`, `git clone git@github-work:company/repo.git` uses `github-work`.
- The agent offers only the keys for the host you connect to (no "Too many authentication failures"), and a key restricted to `github.com` cannot sign for any other host.
- The file is regenerated automatically (after `keygen`, `import`, `rm`, `hosts`, and whenever the agent unlocks, so hosts added on another Mac arrive too). `sshvault ssh-config` regenerates it by hand.
- Hosts listed there use sshvault even if `Host *` still points to Secretive: you can switch over host by host.

## Exporting a private key

For moving a key elsewhere (a Linux machine, CI, or leaving sshvault):

```bash
sshvault export github --out github_key            # asks for a passphrase, empty = unencrypted
sshvault export github --out github_key --no-passphrase
```

Whether the file gets a passphrase is your decision. The file is written with mode 0600, never to stdout, and must not exist yet. The Touch ID dialog says whether the export is unencrypted, and every export is logged to `sign.log` (`exported` / `exported-unencrypted`) and shown as a notification. Keep in mind: once exported, the key exists as a file outside the vault, and SSDs, snapshots and backups may keep copies even after deleting it. For backups, use the recovery passphrase instead. `sshvault import` reads an exported file back into a vault.

Set up the agent and switch SSH over:

```bash
scripts/install.sh            # now with LaunchAgent (starts at every login)
```

In `~/.ssh/config`, replace the `IdentityAgent` line under `Host *`:

```
Host *
  IdentityAgent ~/.ssh/sshvault.sock
```

Check:

```bash
ssh -T git@github.com
```

Once, you will see `“sshvault-se” wants to unlock the SSH vault and use the key “github” for git@github.com from ssh (…)`, followed by a notification.

## Additional Mac: pairing

On the new Mac:

```bash
scripts/install.sh
sshvault pair                 # shows a pairing code and waits
```

On a Mac that is already paired:

```bash
sshvault pair approve         # shows the same pairing code → compare, confirm, Touch ID
```

The old Mac then shows a vault fingerprint. You confirm it on the new Mac; only then does it bind itself. Afterwards run `scripts/install.sh` again on the new Mac and adjust `~/.ssh/config` as above.

## Everyday use

- **Approval:** Every login shows program, key and target host. An approval is valid for 1 minute for the same combination of key, host, user and program. Screen lock and sleep discard all approvals and lock the vault.
- **Settings** in `~/Library/Application Support/sshvault/config`, effective after restarting the agent (`launchctl kickstart -k gui/$(id -u)/sshvault.agent`):

  ```
  approve-for 1m          # default, at most 15m
  notify yes
  host github.com
    approve-for 5m
  key prod
    approve-for 0         # ask every time
  ```

- **Inspecting:**
  - `sshvault status`: vault, devices, recovery
  - `sshvault list`: keys
  - `~/Library/Application Support/sshvault/sign.log`: every signature, including denied ones
  - `~/Library/Logs/sshvault/agent.log`: agent output
- **SSH logins only:** sshvault refuses commit and file signatures (`git commit -S`, `ssh-keygen -Y sign`). Commit signing keeps running through `git_signing` in the macOS agent as before.
- **Agent forwarding** (`ssh -A`) is refused.

## Mac lost or reinstalled

1. **No other Mac available:** Install on the new Mac and run `sshvault recover` with the recovery passphrase.
2. **Remove the lost Mac**, from another Mac: `sshvault status` shows the devices, then `sshvault device rm "Name"` (use the ID if the name is ambiguous).
3. **If the lost Mac knew the vault key** (it was unlocked or stolen):
   - Run `sshvault rotate`. This creates a new vault key and a **new** recovery passphrase; destroy the old paper.
   - Run `sshvault rebind` on all other Macs and compare the fingerprint.
   - Replace the SSH keys themselves: generate new ones with `keygen`, add them on GitHub and on the servers, and remove the old ones there.

## Migrating from Secretive

Secretive keys live in the Secure Enclave and cannot be exported. So for each service, generate a new key with `sshvault keygen`, add it, and remove the Secretive key there later.

Easiest path: give each new sshvault key its hosts (`--hosts`) and add `Include ~/.ssh/sshvault/config` at the top of `~/.ssh/config`. Those hosts then use sshvault, everything else keeps using Secretive through `Host *` until you switch that line too.

Alternatively, hosts that have not been switched over yet can keep using Secretive explicitly. Add dedicated `Host` blocks **before** `Host *`:

```
Host old-server
  IdentityAgent /Users/<you>/Library/Containers/com.maxgoedjen.Secretive.SecretAgent/Data/socket.ssh
```

## Uninstalling

```bash
scripts/install.sh uninstall
```

This removes the LaunchAgent, programs and symlinks. Vault, device key and state remain. You restore the `IdentityAgent` line in `~/.ssh/config` yourself.

## Limitations

- **Malicious code running as your user** can show a Touch ID dialog with believable text. If you confirm it while unlocking, it has the vault key and thus all keys. This cannot be prevented without a hardware key or an Apple Developer account (DESIGN.md, threat model).
  - So watch out for dialogs you did not trigger yourself.
  - "Unlock the SSH vault" only appears once after each lock.
- **Without a paired Mac and without the recovery passphrase**, the vault is lost.
- **Two Macs changing the vault at the same time** (keys, devices, rotation) can overwrite each other via iCloud. Before every rotation, sshvault makes a local backup (`Application Support/sshvault/backups`).
