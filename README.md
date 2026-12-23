# sshvault

An SSH agent for macOS that keeps your SSH keys encrypted in iCloud Drive and asks for Touch ID before every use. Think of the 1Password SSH agent, without 1Password.

- **Keys in a vault, not in `~/.ssh`.** Private keys are encrypted in iCloud Drive and synced to every Mac you pair. New keys are generated directly in the vault and never exist as a file.
- **Touch ID per use.** The dialog names the program, key and target host, e.g. *“sshvault-se” wants to use the key “github” for git@github.com from git (iTerm)*. An approval can be reused for a short, configurable time.
- **Keys bound to hosts.** A key can be restricted to hosts (`github.com`) and is then neither offered nor usable anywhere else. Each host can get aliases: short names of its own, or a second account on the same service.
- **Several Macs, no lock-in.** Pair further Macs with a pairing code, recover with a recovery passphrase, export keys again whenever you want.

## Install and uninstall

Use **one** of the ways; each starts the agent at login, and two of them would start two agents on the same socket.

### The app (Homebrew cask, recommended)

```bash
brew install --cask raddatzk/tap/sshvault
```

Installs `sshvault.app` (signed with Developer ID and notarized) and the `sshvault` command from inside it. Without Homebrew, download `sshvault-….dmg` from the [latest release](https://github.com/raddatzk/sshvault/releases/latest), open it and drag sshvault to Applications. After the setup in [Getting started](#getting-started), open sshvault and switch on the agent in the menu bar popover; the app also creates `~/.ssh/sshvault.sock`. The app sets up this Mac (new vault, join from another Mac, or recovery passphrase), manages keys, hosts, devices, recovery and settings, and shows the activity; everything runs through the bundled CLI.

### With Homebrew, CLI only (formula)

```bash
brew install raddatzk/tap/sshvault
```

The formula builds from source (Go is pulled in as a build dependency). After the setup in [Getting started](#getting-started), the agent runs with `brew services start sshvault`. Homebrew does not write into your home folder, so create the socket symlink yourself:

```bash
ln -sfn "$HOME/Library/Application Support/sshvault/agent.sock" ~/.ssh/sshvault.sock
```

### From source

```bash
git clone https://github.com/raddatzk/sshvault.git
cd sshvault
scripts/install.sh
```

This builds sshvault (see [Building](#building)), installs both programs to `~/Library/Application Support/sshvault/bin`, links `~/.local/bin/sshvault` and creates `~/.ssh/sshvault.sock` (a socket path without spaces, for `~/.ssh/config`). It loads the LaunchAgent `sshvault.agent` only once this Mac is bound to a vault, so run it again after `sshvault init`. `scripts/install.sh status` shows what is installed.

### Update

The app updates itself: it looks for a new version once a day (Settings → General, or "Check for Updates…" in the menu), asks, installs it and restarts the agent. `brew upgrade` leaves it alone for that reason; by hand:

```bash
brew upgrade --cask --greedy sshvault                      # app; restarts the agent
brew upgrade sshvault && brew services restart sshvault    # formula
git pull && scripts/install.sh                             # from source
```

Keep **all Macs on the same version**. A newer sshvault may store data an older one does not know yet (e.g. hosts on a key); the older one then refuses that data with "written by a newer sshvault – update sshvault on this Mac". `brew pin sshvault` holds a version back if needed.

### Uninstall

```bash
brew uninstall --cask sshvault                            # app, stops the agent (--zap also removes logs and the generated ssh config)
brew services stop sshvault && brew uninstall sshvault    # formula
scripts/install.sh uninstall                               # from source
```

This removes the programs, the agent and the symlinks. The vault, the device key and the local state stay, so a reinstall picks up where you left off. If this Mac should leave the vault for good, run `sshvault reset` first (removes the device key, also from the keychain) and remove the Mac on another one. Remove the `Include` and `IdentityAgent` lines from `~/.ssh/config` yourself.

Switching from the formula to the app moves the device key into the keychain on the first run; the formula's `sshvault` cannot read it there afterwards.

## Requirements

- Mac with Apple Silicon, iCloud Drive turned on. Approvals take Touch ID or the Mac password, so they also work with the lid closed and on Macs without Touch ID.
- OpenSSH 8.9 or newer as SSH client (macOS ships a recent one)
- To build (also for Homebrew): Command Line Tools (`xcode-select --install`); Go comes with Homebrew or `brew install go`. Xcode itself is not needed.

## Getting started

### 1. Create the vault

```bash
sshvault init               # device key in the Secure Enclave, vault in iCloud Drive/sshvault
sshvault recovery setup     # recovery passphrase: write it down, type it back once
```

Keep the recovery passphrase where you will find it in an emergency and nobody else does: paper in a safe, Apple Passwords, or both, but not only in the same iCloud account as the vault.

### 2. Put keys into the vault

Generate new keys (recommended) or import existing ones, optionally restricted to hosts:

```bash
sshvault keygen github --hosts github.com | pbcopy       # paste the public key at GitHub
sshvault import ~/.ssh/id_ed25519 --name server --hosts 'server.example.com'
```

`keygen` prints only the public key. Delete imported key files from `~/.ssh` once everything runs through sshvault.

### 3. Start the agent

```bash
brew services start sshvault   # Homebrew
scripts/install.sh             # from source: loads the LaunchAgent now that the Mac is bound
```

### 4. Point SSH at sshvault

Add at the **very top** of `~/.ssh/config`:

```
Include ~/.ssh/sshvault/config
```

Hosts assigned to keys now use sshvault, everything else stays as it was. To use sshvault for all hosts, also set under `Host *`:

```
Host *
  IdentityAgent ~/.ssh/sshvault.sock
```

`SSH_AUTH_SOCK` is left alone, so tools that use it (e.g. commit signing through the macOS agent) are not affected.

### 5. Try it

```bash
ssh -T git@github.com
```

You get one dialog, *“sshvault-se” wants to unlock the SSH vault and use the key “github” for git@github.com from ssh (…)*, then a notification. Within the next minute the same command runs without a dialog.

## Using sshvault

### Approvals

- Every login shows a Touch ID dialog with program, key, user and target host. The first one after a lock also unlocks the vault ("unlock the SSH vault and …").
- An approval is reused for 1 minute for the same key, host, remote user, program and app. Screen lock, screensaver, sleep and user switching drop all approvals and the vault key.
- Settings in `~/Library/Application Support/sshvault/config` (local, not synced), or in the app under Settings. Saving with `sshvault config --set-json` or in the app reloads the agent by itself. After editing the file by hand, run `sshvault config --confirm` if it has `until-lock` rules, and restart the agent: `brew services restart sshvault`, or `launchctl kickstart -k gui/$(id -u)/sshvault.agent` when installed from source.

  ```
  approve-for 1m          # default, at most 15m
  notify yes              # notification after every signature
  notify-unlock no        # default; yes: notification when the vault is unlocked and locked again
  match key veyq-ro host github.com app Claude program git
    approve-for until-lock
    notify no
  ```

  - **Approving tools.** A rule approves a tool, a program in an app, for a key and host. You do not type it: in the app, right-click an entry under Activity and choose “Allow This Tool…”, or use the “Used by” list of a key. The entry already has the exact key, host, app and program.
  - **From the notification.** With the app, the notification after a signature has buttons (under “Options”) as long as no rule covers the tool: remember its approvals for 15 minutes or until the screen locks from now on, or “Customize…” to open the app's sheet. The first two count for the login you just made, too, and save a rule that stays until you remove it under Approvals; until the screen locks asks for Touch ID. macOS shows the banner for about 5 seconds; after that the notification is in Notification Center until 30 seconds have passed. To keep banners on screen until you react, choose the persistent style for sshvault in System Settings → Notifications.
  - **Seeing them.** Approvals in the app lists what signs without asking right now, with the time left, and all rules by host; a rule in use is marked “Active”. Removing a rule also ends the approvals it gave, and shortening it ends them sooner. “End All Approvals” (or `sshvault lock`) ends all of them.
  - **What a rule sets.** `approve-for` (0 up to 15 minutes, or `until-lock`), `notify`, or both. A rule applies when all of its criteria match. If several apply, the shorter duration wins, and `notify yes` wins over `no`.
  - **Names and paths.** Apps in `/Applications` and programs in system and Homebrew folders are matched by name, everything else by full path. So a `Claude.app` in `~/Downloads` is not “Claude”.
  - **`until-lock`.** It keeps an approval until the screen locks, sleep or user switching. It only takes effect once confirmed with Touch ID: saving it in the app, or `sshvault config --confirm`. Until then it counts as 15 minutes. The confirmation is tied to the vault key, so a process that edits the file cannot grant it.
  - **Use `until-lock` only for keys that cannot do much harm.** Everything the approved app starts counts as that app, including commands of an AI agent following instructions it found somewhere.
  - **Older files.** `host` and `key` rules from older versions are still read, one rule per pattern, and are written back as `match` rules.

#### Background fetches without dialogs

The Claude desktop app and IDEs fetch every few minutes in the background, and each fetch would ask for Touch ID. Instead of approving your normal key for long, give fetches a key that can only read:

1. Create a key for the repository, with an alias for github.com:
   ```bash
   sshvault keygen veyq-ro --hosts github.com --alias github.com=github-veyq
   ```
2. On GitHub, add `~/.ssh/sshvault/veyq-ro.pub` as a deploy key of that repository without write access (Settings → Deploy keys). GitHub ties a deploy key to one repository, so each repository needs its own key.
3. Fetch through the alias, push with your normal key:
   ```bash
   git remote set-url origin git@github-veyq:owner/veyq.git
   git remote set-url --push origin git@github.com:owner/veyq.git
   ```
4. Approve the fetch once with Touch ID. Then, in the app under Activity, right-click the entry for `veyq-ro` from Claude and choose “Allow This Tool…”, with “Until the screen locks” and no notification. Saving asks for Touch ID.

After unlocking the Mac, the first fetch asks once. Fetches then run quietly until the screen locks, and pushes still ask every time.

### Managing keys

| Task | Command |
|---|---|
| Generate a key in the vault | `sshvault keygen NAME [--type ed25519\|ecdsa] [--hosts H,H] [--alias H=A,H=A] [--pub FILE]` |
| Import an existing key | `sshvault import PATH [--name NAME] [--hosts H,H] [--alias H=A,H=A]` (asks for its passphrase if encrypted) |
| List keys | `sshvault list` (no Touch ID; shows type, fingerprint, hosts) |
| Public key for `authorized_keys` | `sshvault pubkey NAME` (unlocks: prints only the verified key) |
| Rename a key | `sshvault rename NAME NEW` (key, comment and hosts stay) |
| Remove a key | `sshvault rm NAME` (its approval rules on this Mac go with it) |
| Check the whole vault | `sshvault verify` |
| Export a private key | `sshvault export NAME --out FILE [--no-passphrase]` |

**Export** writes the key in OpenSSH format to a new file (mode 0600, never stdout). A passphrase is optional and your choice; leave it empty or use `--no-passphrase` for an unencrypted file. The Touch ID dialog says when the export is unencrypted, and every export is logged and notified. Once exported, the key exists outside the vault, and SSDs, snapshots and backups may keep copies even after deleting the file. For backups, use the recovery passphrase. `sshvault import` reads an exported file back in.

**Rename** changes only the name in the vault; the key, its comment (what servers see in `authorized_keys`), its hosts and aliases stay, and every Mac sees the new name. Approval rules on this Mac that name the key follow it, `until-lock` confirmations included; the config file is written anew, without comments. Other Macs keep their rules under the old name, which then match nothing: approve the tool there again from the activity, or change the name in their config file and run `sshvault config --confirm`. A rule that still names the new name, for example left over from a removed key, blocks the rename until you remove it, because it would apply to the renamed key.

### Hosts and aliases

```bash
sshvault keygen github      --hosts github.com
sshvault keygen github-work --hosts github.com --alias github.com=github-work
sshvault hosts personal --hosts cloud.example.com,github.com --alias cloud.example.com=cloud,cloud.example.com=ce
sshvault hosts personal --alias cloud.example.com=                # remove its aliases
sshvault hosts prod --add '*.prod.example.com,db.example.com'
sshvault hosts prod --remove db.example.com
sshvault hosts prod --hosts 'a.example.com, b.example.com'   # replace the list
sshvault hosts prod --clear                                   # usable for any host again
sshvault hosts prod                                           # show
```

- Host lists use the same syntax everywhere: comma-separated, patterns like `*.example.com` in quotes. A host can also be given as a host key fingerprint (`SHA256:…`).
- **Offering:** when you connect, the agent offers only the keys for that host (or the unrestricted ones if none match). No more "Too many authentication failures".
- **Enforcement:** a key with hosts signs only for those hosts, checked against the server's host key. Anything else is refused without a dialog.
- **Aliases:** each concrete host of a key can get one or more aliases (`HOST=ALIAS`, repeated for more; in the app a column next to the host, separated by commas). sshvault writes a `Host ALIAS …` block with `HostName HOST` into `~/.ssh/sshvault/config`, and the key is then selected only through the aliases. Short names: `ssh cloud` or `ssh ce` for `cloud.example.com`. A second account: `git clone git@github-work:company/repo.git` uses `github-work`, `git@github.com:…` uses `github`. Only the key is set: user, port forwards and the like stay in your own `~/.ssh/config` (e.g. a `Host cloud` block with `User`).
- The generated `~/.ssh/sshvault/config` and its `.pub` files are updated automatically after `keygen`, `import`, `rm`, `hosts`, and whenever the agent unlocks, so hosts set on another Mac arrive too. `sshvault ssh-config` regenerates it by hand.
- Host names are recognised from `~/.ssh/known_hosts` via the server's host key. Hashed `known_hosts` entries cannot be read back; use the `SHA256:` fingerprint for such hosts.

### Status and logs

| What | Where |
|---|---|
| Vault, binding, devices, recovery, agent state | `sshvault status` |
| Every signature, export and refusal | `sshvault log` (from `~/Library/Application Support/sshvault/sign.log`, JSON lines) |
| End all approvals and drop the vault key (“End All Approvals” in the app) | `sshvault lock` |
| Test a notification (the first one asks macOS for permission; in the app they vanish from Notification Center after a few seconds) | `sshvault test-notification` |
| Agent output | `$(brew --prefix)/var/log/sshvault.log` (Homebrew) or `~/Library/Logs/sshvault/agent.log` (from source) |

### What sshvault refuses

- **Commit and file signatures** (`git commit -S`, `ssh-keygen -Y sign`): only SSH logins are signed. Use a separate signing setup, e.g. the macOS agent.
- **Agent forwarding** (`ssh -A`).
- Keys restricted to other hosts.
- Adding, removing or locking keys through `ssh-add`: keys are managed with the `sshvault` CLI only.

### Migrating from Secretive

Secretive keys live in the Secure Enclave and cannot be exported. For each service, generate a new key with `sshvault keygen --hosts …`, add it there, and remove the Secretive key later.

With `Include ~/.ssh/sshvault/config` at the top of `~/.ssh/config`, hosts that have an sshvault key use sshvault, while everything else keeps using Secretive through `Host *`. Switch the `Host *` line once all hosts are moved. Hosts that should stay on Secretive explicitly get their own block before `Host *`:

```
Host old-server
  IdentityAgent /Users/<you>/Library/Containers/com.maxgoedjen.Secretive.SecretAgent/Data/socket.ssh
```

## More Macs

Install sshvault on the new Mac, then:

```bash
sshvault pair               # shows a pairing code and waits
```

On a Mac that is already paired:

```bash
sshvault pair approve       # shows the same code → compare, confirm, Touch ID
```

The paired Mac then shows a vault fingerprint; confirm on the new Mac that it is the same. Only then does the new Mac bind itself. Then continue with [Getting started](#getting-started) from step 3: start the agent and add the `Include` line. Keys, hosts and aliases come over iCloud; the generated ssh config is written as soon as the agent unlocks.

## Recovery and lost Macs

1. **No paired Mac available:** install on a new Mac and run `sshvault recover` with the recovery passphrase.
2. **Remove the lost Mac** from another Mac: `sshvault status` lists the devices, then `sshvault device rm "Name"` (or its ID if the name is ambiguous).
3. **If the lost Mac knew the vault key** (it was unlocked or stolen):
   - `sshvault rotate`: new vault key and a **new** recovery passphrase; destroy the old one. A local backup of the old state is kept in `~/Library/Application Support/sshvault/backups`.
   - On every other Mac: `sshvault rebind` and compare the fingerprint.
   - Replace the SSH keys themselves: `keygen` new ones, add them at GitHub and on your servers, remove the old ones there.

## Command reference

| Command | Purpose |
|---|---|
| `sshvault init [--policy P] [--replace]` | device key and new vault (first Mac) |
| `sshvault pair` / `sshvault pair approve [ID]` | join an existing vault / approve a new Mac |
| `sshvault recovery setup [--replace]` | create the recovery passphrase |
| `sshvault recover` | join with the recovery passphrase |
| `sshvault keygen`, `import`, `pubkey`, `export`, `rename`, `rm`, `list`, `verify` | manage keys (see [Managing keys](#managing-keys)) |
| `sshvault hosts NAME …` | hosts and aliases of a key |
| `sshvault ssh-config` | regenerate `~/.ssh/sshvault/config` |
| `sshvault status [--json]` | vault, binding, devices, recovery, agent state |
| `sshvault log [-n N] [--json] [--clear]` | signature log; `--clear` empties it down to one line that records the clearing |
| `sshvault lock` | drop approvals and the vault key in the running agent |
| `sshvault config [--json] [--set-json] [--confirm]` | approval settings: show, replace with JSON from stdin, or confirm `until-lock` rules with Touch ID |
| `sshvault device rm NAME\|ID` | remove another Mac |
| `sshvault rotate` / `sshvault rebind` | new vault key / confirm it on other Macs |
| `sshvault reset` | remove this Mac's local data (device key, binding, settings) |
| `sshvault agent [--socket PATH] [--control PATH] [-v]` | run the agent (normally via LaunchAgent or `brew services`) |
| `sshvault version` | version |

`sshvault help` lists all commands; `sshvault help COMMAND` (or `sshvault COMMAND --help`) shows a command's options and examples, and `sshvault help environment` the paths and environment variables. `list`, `status` and `log` take `--json` for scripts and the app. `--policy none` creates a device key without Touch ID and is meant for tests only.

## Files and locations

| Path | Contents |
|---|---|
| `~/Library/Mobile Documents/com~apple~CloudDocs/sshvault/` | the vault (iCloud Drive): `manifest.json`, `keys/`, `pairing/` |
| `~/Library/Application Support/sshvault/` | local: `device.key` (Secure Enclave blob; with the app it is in the keychain instead), `device.key.pub`, `device.json`, `state.json`, `config`, `sign.log`, `agent.sock`, `control.sock` (for the app and `sshvault lock`), `backups/`, `bin/` (from source) |
| `~/.ssh/sshvault/config`, `~/.ssh/sshvault/*.pub` | generated ssh config and public keys |
| `~/.ssh/sshvault.sock` | symlink to the agent socket |
| `~/Library/LaunchAgents/sshvault.agent.plist` | LaunchAgent (from source) |

Environment variables for testing and special setups: `SSHVAULT_HOME` (local folder), `SSHVAULT_VAULT` (vault folder), `SSHVAULT_DEVICE_NAME` (name of a new device), `SSHVAULT_SE` (helper path, tests only).

## How it works

- A random **vault key** encrypts every SSH key (XChaCha20-Poly1305). The vault in `iCloud Drive/sshvault` only ever contains ciphertext, protected by an HMAC over a manifest.
- Each Mac has a **device key in the Secure Enclave**. It wraps the vault key for that Mac; unwrapping requires Touch ID and is only possible on that Mac.
- A **recovery passphrase** (generated, 150 bits) wraps the vault key a second time, for when no paired Mac is left.
- The **agent** (`sshvault agent`) speaks the SSH agent protocol on a Unix socket. It only signs SSH logins, checks the target host via OpenSSH's `session-bind`, and asks for Touch ID through the small Swift helper `sshvault-se`.
- Screen lock and sleep drop all approvals and the vault key from memory.

Details, cryptography and the threat model: [DESIGN.md](DESIGN.md).

## Building

```bash
make build      # bin/sshvault and bin/sshvault-se
make test       # go vet, go test, swift test – no Secure Enclave or Touch ID needed
make test-hw    # helper against the real Secure Enclave (no dialog)
```

`make build` compiles the Go program `sshvault` (CLI and agent) and the Swift helper `sshvault-se` (Secure Enclave, Touch ID). Both are signed ad hoc with hardened runtime and no entitlements, so no other process can read the agent's memory. No Apple Developer account is needed. The helper must stay next to `sshvault`: it is only looked up there.

| Path | Contents |
|---|---|
| `cmd/sshvault/` | CLI commands |
| `internal/agent/` | SSH agent protocol, `session-bind`, host filter |
| `internal/server/` | Unix socket, peer credentials |
| `internal/vault/` | vault format, crypto, pairing, recovery, rotation |
| `internal/approve/` | Touch ID approval, cache, config, process chain, signing log |
| `internal/sshconfig/` | generated `~/.ssh/sshvault/config` |
| `internal/enclave/` | talks to the Swift helper |
| `internal/control/` | control socket between agent and app |
| `se/` | Swift helper `sshvault-se` |
| `app/` | macOS app `sshvault.app` (in development, M6): keys, hosts, activity, settings |
| `scripts/` | `install.sh`, `release.sh`, `release-app.sh`, `make-dmg.sh`, `release-dmg.sh`, `attach-dmg.sh`, `ci-signing.sh` |
| `packaging/dmg/` | the disk image's layout for `make-dmg.sh`: `settings.py` for [dmgbuild](https://github.com/dmgbuild/dmgbuild) (installed into the venv `build/dmgbuild` at a pinned version) and `background.swift`, the background in sshvault's colour |
| `packaging/homebrew/` | Homebrew formula template |

### The app (in development)

```bash
app/build.sh                                       # build/sshvault.app, signed with "Apple Development"
IDENTITY="Developer ID Application" app/build.sh   # for distribution
```

The app bundles the CLI and the helper and does everything through them: it reads `sshvault list/status/log/config --json`, follows the agent's control socket for the live state, and runs the CLI for every change (passphrases go over a pipe with `--passphrase-stdin`). It needs an Apple Developer team; provisioning profiles go to `app/profiles/` (see the comment in `app/build.sh`). `IDENTITY=- NO_PROFILE=1 app/build.sh` builds ad hoc without either. Only Developer ID builds update themselves (Sparkle, see [Publishing a release](#publishing-a-release)). The icon is drawn by `swift app/icon/make-icon.swift`.

## Publishing a release

Pushing a tag `v*` runs [.github/workflows/release.yml](.github/workflows/release.yml) on GitHub's Xcode 27 image (`xcode-27`: macOS 27 on Apple silicon; there is no `macos-27` label). The app itself runs on macOS 26 and later; the formula (CLI only) also on older versions.

1. `make test`.
2. `scripts/ci-signing.sh setup`: a temporary keychain with the Developer ID identity, the provisioning profile, the App Store Connect API key and the Sparkle key from the secrets below.
3. `scripts/release-app.sh TAG ../homebrew-tap`: builds `sshvault.app` with Developer ID, notarizes and staples it, writes `build/sshvault-VERSION.zip`, the disk image `build/sshvault-VERSION.dmg` (the stapled app next to a link to Applications, signed, notarized and stapled itself; `scripts/release-dmg.sh`, which uses `scripts/make-dmg.sh`) and the update feed `build/appcast.xml` (signed with the Sparkle key) and commits `Casks/sshvault.rb` in the tap.
4. Creates the GitHub release for the tag (notes from the tag message) with the disk image, the zip and `appcast.xml`, or replaces them if the release exists. The disk image is for downloading by hand; Sparkle and the cask use the zip. Installed apps read the feed from the latest release.
5. `scripts/release.sh TAG ../homebrew-tap` commits `Formula/sshvault.rb`, then the tap is pushed. The tap is pushed only after the zip is uploaded, since the cask points at it.
6. `scripts/ci-signing.sh cleanup`, also when a step failed.

To release:

```bash
git tag -s v0.2.0 -m "sshvault 0.2.0"
```

```bash
git push origin main v0.2.0
```

```bash
gh run watch --repo raddatzk/sshvault
```

Users then install or upgrade with `brew install --cask raddatzk/tap/sshvault` (app) or `brew install raddatzk/tap/sshvault` (CLI only) and `brew upgrade`. The tap's git history is the version history of cask and formula. If a release adds new fields to the vault format, tell users to update all their Macs before using the new feature.

**Dry run:** Actions → Release → Run workflow (on `main`) runs tests, build, signing, notarization and the appcast with the real secrets and keeps the disk image, the zip and `appcast.xml` as a workflow artifact for seven days. It creates no release and commits nothing in the tap. Do this once after the setup below, before the first tag.

**Disk image for a release that is already out:** Actions → Disk image → Run workflow, with the tag (e.g. `v1.0.0`), runs [.github/workflows/disk-image.yml](.github/workflows/disk-image.yml): `scripts/attach-dmg.sh` takes the app from that release's zip (nothing is rebuilt), makes the disk image with `scripts/release-dmg.sh` and uploads it to the release. It uses the same `release` environment and secrets.

### One-time setup in GitHub

The secrets live in a GitHub environment `release`, so only the release workflow on the refs you allow can read them. Create it under Settings → Environments → New environment → `release`, and under "Deployment branches and tags" choose "Selected branches and tags" with the tag rule `v*` and the branch `main` (for dry runs). A required reviewer there makes every release wait for your approval. Never commit any of the files below; delete the exported `.p12` and the `.p8` once they are stored (keep the `.p8` in your password manager if you want a copy, Apple offers the download only once).

| Secret | Content |
| --- | --- |
| `DEVELOPER_ID_P12_BASE64` | the "Developer ID Application" identity (certificate and private key) as `.p12`, base64 |
| `DEVELOPER_ID_P12_PASSWORD` | the password you chose when exporting the `.p12` |
| `DEVELOPER_ID_PROFILE_BASE64` | `app/profiles/developer-id.provisionprofile`, base64 |
| `NOTARY_API_KEY_BASE64` | App Store Connect API key `AuthKey_KEYID.p8`, base64 |
| `NOTARY_API_KEY_ID` | its key ID |
| `NOTARY_API_ISSUER_ID` | the issuer ID of your team's keys (leave unset for an individual key) |
| `SPARKLE_PRIVATE_KEY` | sshvault's Sparkle EdDSA private key, as `generate_keys -x` exports it |
| `TAP_TOKEN` | token with write access to `raddatzk/homebrew-tap` |

`gh secret set NAME --env release --repo raddatzk/sshvault` reads the value from stdin or asks for it, so it ends up neither in the shell history nor in a file.

**Developer ID identity (.p12).** In Keychain Access, open "My Certificates" in the login keychain, right-click "Developer ID Application: … (MDQY93XVHF)" (it must show the private key underneath) → Export → format "Personal Information Exchange (.p12)", and choose a strong password. Then:

```bash
base64 -i DeveloperID.p12 | gh secret set DEVELOPER_ID_P12_BASE64 --env release --repo raddatzk/sshvault
```

```bash
gh secret set DEVELOPER_ID_P12_PASSWORD --env release --repo raddatzk/sshvault
```

**Provisioning profile.** The same Developer ID profile for `me.raddatz.sshvault` the local build uses (renew it together with the certificate):

```bash
base64 -i app/profiles/developer-id.provisionprofile | gh secret set DEVELOPER_ID_PROFILE_BASE64 --env release --repo raddatzk/sshvault
```

**App Store Connect API key (notarization).** On appstoreconnect.apple.com → Users and Access → Integrations → App Store Connect API → Team Keys, generate a key with the role "Developer", download `AuthKey_KEYID.p8` and note the key ID and the issuer ID shown above the list. Check it locally, then store it:

```bash
xcrun notarytool history --key AuthKey_KEYID.p8 --key-id KEYID --issuer ISSUER-ID
```

```bash
base64 -i AuthKey_KEYID.p8 | gh secret set NOTARY_API_KEY_BASE64 --env release --repo raddatzk/sshvault
```

```bash
gh secret set NOTARY_API_KEY_ID --env release --repo raddatzk/sshvault
```

```bash
gh secret set NOTARY_API_ISSUER_ID --env release --repo raddatzk/sshvault
```

**Sparkle key.** Every update is signed with sshvault's own EdDSA key (keychain account `sshvault`, separate from the other apps'); installed apps accept only updates signed with it. Until it exists, the app does not update itself and `release-app.sh` refuses to release. Create it once on your Mac; `generate_keys` puts the private key into the login keychain and prints the public key:

```bash
swift package resolve --package-path app   # once: fetches Sparkle and its tools
```

```bash
app/.build/artifacts/sparkle/Sparkle/bin/generate_keys --account sshvault
```

Put the printed public key into `app/build.sh` as `SPARKLE_PUBLIC_KEY="…"` and commit it (it is public); from then on Developer ID builds update themselves. Export the private key, store it as the secret and delete the file:

```bash
app/.build/artifacts/sparkle/Sparkle/bin/generate_keys --account sshvault -x sparkle-private-key.txt
```

```bash
gh secret set SPARKLE_PRIVATE_KEY --env release --repo raddatzk/sshvault < sparkle-private-key.txt && rm sparkle-private-key.txt
```

**Don't lose it:** the app accepts no other key and no fallback, so without it no installed copy updates itself again (users would need `brew upgrade --cask --greedy sshvault`). Keep a backup of the exported text in your password manager. `generate_keys --account sshvault -p` prints the public key again, `-f FILE` imports the private key on another Mac.

**Tap token.** On github.com → Settings → Developer settings → Fine-grained personal access tokens, generate a token with resource owner `raddatzk`, repository access "Only select repositories" → `raddatzk/homebrew-tap`, permission "Contents: Read and write", and an expiry date (renew it before it expires; a release then fails at the tap checkout). Store it with `gh secret set TAP_TOKEN --env release --repo raddatzk/sshvault`.

The release itself uses the workflow's own `GITHUB_TOKEN` (`contents: write`); no secret is needed for it.

### By hand

The same steps work on your Mac, with the "Developer ID Application" identity in the login keychain, `app/profiles/developer-id.provisionprofile`, the Sparkle key in the login keychain (or `SPARKLE_KEY_FILE=path`) and the notarytool profile `sshvault-notary` (`xcrun notarytool store-credentials sshvault-notary`), or an API key through `NOTARY_KEY=path/AuthKey_KEYID.p8 NOTARY_KEY_ID=… NOTARY_ISSUER=…`. With the tag pushed and checked out, a clean tree and the tap cloned next to sshvault:

```bash
scripts/release-app.sh v0.2.0 ../homebrew-tap
```

```bash
gh release create v0.2.0 build/sshvault-0.2.0.dmg build/sshvault-0.2.0.zip build/appcast.xml --title "sshvault 0.2.0" --notes-from-tag
```

```bash
scripts/release.sh v0.2.0 ../homebrew-tap
```

```bash
git -C ../homebrew-tap push
```

`release-app.sh` and `release.sh` commit in the tap but never push or upload. `scripts/release-app.sh --dry-run` runs build, signing, notarization and the appcast without a tag and prints the cask.

The formula builds both programs, signs them ad hoc with hardened runtime, installs them side by side in `libexec`, and defines `brew services` for the agent. It does not touch `$HOME`; its caveats list the setup steps.

## Security notes

- **Malicious code running as your user**, with the formula or a build from source, can show a Touch ID dialog with believable text. If you confirm such a dialog while the vault is being unlocked, it gets the vault key and thus all keys. **The app closes this**: its device key is in the keychain, readable only by sshvault's own signed binaries, and its helper serves only the app and its CLI, so every dialog comes from sshvault and names the real action (see the threat model in DESIGN.md). Either way, be suspicious of dialogs you did not trigger; "unlock the SSH vault" appears only once after each lock.
- **Without a paired Mac and without the recovery passphrase**, the vault is lost. Nobody, including Apple, can open it.
- **Two Macs changing the vault at the same time** (keys, devices, rotation) can overwrite each other through iCloud.
- The list shown by `sshvault list` and `ssh-add -L` is read without unlocking and not authenticated; everything that leads to a signature or a public key you hand out (`pubkey`, generated ssh config) is verified.

## License

MIT, see [LICENSE](LICENSE).
