# sshvault

Eigener SSH-Agent für macOS (Apple Silicon): Schlüssel verschlüsselt in iCloud Drive, Freigabe per Touch ID.

**Architektur, Kryptografie, Bedrohungsmodell und Meilensteine stehen in [DESIGN.md](DESIGN.md). Vor jeder Änderung lesen; Abweichungen vom Design dort nachtragen.** Bedienung, Installation und Umstieg: [ANLEITUNG.md](ANLEITUNG.md).

## Aufbau

- `se/` – Swift-Helfer `sshvault-se` (Secure Enclave, Touch ID). Swift Package, nur macOS.
- `cmd/sshvault/` – CLI: `init`, `keygen`, `import`, `list`, `rm`, `verify`, `agent`, `status`, `pair [approve]`, `rebind`, `recovery setup`, `recover`, `device rm`, `rotate`. Pfade über `SSHVAULT_HOME` (lokal) und `SSHVAULT_VAULT` (Tresor) umbiegbar, Gerätename über `SSHVAULT_DEVICE_NAME`.
- `internal/agent/` – Agent-Protokoll (nur List/Sign), eine Session pro Verbindung. Interfaces `Keys` (Lookup ohne Entsperren, Signer erst nach der Freigabe) und `Approver`.
- `internal/server/` – Unix-Socket, Rechte, Peer-UID/-PID.
- `internal/vault/` – Tresor: Format, Krypto, Manifest mit HMAC, lokaler Zustand (Bindung, Zähler), OpenSSH-Import, `Keys` für den Agent. `devices.go`: Kopplung (Prüfcode, Fingerprint, Inspect/Bind), Geräte entfernen, Rotation. `recovery.go`: Recovery-Passphrase mit Argon2id.
- `internal/enclave/` – Aufruf von `sshvault-se` über stdin/stdout (`Enclave`-Interface des Tresors).
- `scripts/install.sh` – Installation nach `~/Library/Application Support/sshvault/bin`, Symlinks `~/.local/bin/sshvault` und `~/.ssh/sshvault.sock`, LaunchAgent `sshvault.agent` (nur wenn gebunden). Testbar mit umgebogenem `HOME` (kurz halten, Socket-Limit) und `SSHVAULT_INSTALL_NO_LAUNCHD=1`.
- `internal/approve/` – Freigabe: Elternkette, Hostname aus known_hosts, Config (`approve-for` pro Host/Schlüssel), Cache, Touch ID, Sperr-Watcher, Signatur-Log und Mitteilungen.

## Regeln

- Pro Meilenstein ein eigener Branch (`m0-spike`, `m1-agent`, …) und PR. Tests zuerst.
- Krypto nur aus den in DESIGN.md genannten Bibliotheken zusammensetzen (`golang.org/x/crypto/*`, CryptoKit, Security.framework). Nichts selbst implementieren.
- Hardware-Teile hinter Go-Interfaces (`Enclave`, `Approver`), damit `go test ./...` ohne Touch ID und ohne Secure Enclave läuft.
- Abhängigkeiten minimal halten; `go.sum` committen.
- Commit-Signing ist **kein** Thema von sshvault: `git_signing` läuft über den macOS-Agent und den Schlüsselbund (`gpg.ssh.program` = `~/.local/bin/git-ssh-sign`). `SSH_AUTH_SOCK` nie umbiegen; sshvault wird nur per `IdentityAgent` in `~/.ssh/config` eingebunden. SSH läuft bis dahin über Secretive.
- Keine privaten Schlüssel, Vault Keys oder Passphrasen in Logs, Tests-Fixtures mit echten Schlüsseln oder Commits.
- Nach M2 und M4: Review durch einen separaten Agent ohne Kontext, Bedrohungsmodell aus DESIGN.md als Prüfliste.

## Befehle

```bash
make build      # bin/sshvault und bin/sshvault-se (beide ad-hoc signiert, Hardened Runtime)
make install    # scripts/install.sh
make test       # go vet, go test, swift test – ohne Secure Enclave und Touch ID
make test-hw    # Helfer gegen die echte Secure Enclave (Policy none, kein Dialog)
se/scripts/m0-launchagent.sh   # M0: Helfer als LaunchAgent prüfen (install|run|log|uninstall)
```

Durchspielen ohne echten Tresor und ohne Touch ID (kurze Pfade, Socket-Limit 103 Byte):

```bash
T=$(mktemp -d); export SSHVAULT_HOME=$T/home SSHVAULT_VAULT=$T/vault
bin/sshvault init --policy none && bin/sshvault import KEYFILE && bin/sshvault agent --socket $T/a.sock
```

- Gebaut wird mit den Command Line Tools; die Xcode-Lizenz ist nicht akzeptiert, `DEVELOPER_DIR` also nicht auf Xcode.app setzen.
- Tests und Skripte, die Touch ID auslösen (Policy `biometry`/`presence`), nur auf Wunsch laufen lassen; ohne Nutzer am Sensor nur `--policy none`.
- M0-Ergebnisse (abgeschlossen): [se/M0.md](se/M0.md).
- Shell-Fallen: `cp` ist ein Alias für `cp -i` (in Skripten `/bin/cp -f`); `rm` auf Variablen nur mit `"${VAR:?}"`.
- Prüfungen mit `ssh-keygen -Y sign -f KEY.pub` nur ohne die private Datei daneben: sonst signiert ssh-keygen selbst, wenn der Agent ablehnt.
- Mehrere Geräte auf einem Mac durchspielen: je Gerät eigenes `SSHVAULT_HOME` (eigener Secure-Enclave-Schlüssel) und gemeinsames `SSHVAULT_VAULT`, alle mit `--policy none`. Bestätigungen und Passphrasen kommen ohne Terminal von stdin.
- Ab M3 signiert der Agent nur SSH-Anmeldungen: `ssh-keygen -Y sign` über den Agent wird immer abgelehnt (gewollt). Jede Signatur braucht Touch ID; ohne Nutzer am Sensor lassen sich nur Ablehnungen, Sperr-Ereignisse (Mitteilung `com.apple.screenIsLocked` selbst posten) und der Watcher prüfen.
