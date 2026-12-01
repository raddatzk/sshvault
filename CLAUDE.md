# sshvault

Eigener SSH-Agent für macOS (Apple Silicon): Schlüssel verschlüsselt in iCloud Drive, Freigabe per Touch ID.

**Architektur, Kryptografie, Bedrohungsmodell und Meilensteine stehen in [DESIGN.md](DESIGN.md). Vor jeder Änderung lesen; Abweichungen vom Design dort nachtragen.**

## Aufbau

- `se/` – Swift-Helfer `sshvault-se` (Secure Enclave, Touch ID). Swift Package, nur macOS.
- `cmd/sshvault/` – CLI, `sshvault agent` startet den Agent.
- `internal/agent/` – Agent-Protokoll (nur List/Sign), eine Session pro Verbindung, Interfaces `Keys` und `Approver`.
- `internal/server/` – Unix-Socket, Rechte, Peer-UID/-PID.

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
go test ./...                              # Go-Tests, inkl. SSH-Login gegen x/crypto-Testserver
go build -o bin/sshvault ./cmd/sshvault    # CLI bauen
swift build -c release --package-path se   # Swift-Helfer bauen
swift test --package-path se               # Tests (Swift Testing, laufen ohne Secure Enclave)
se/scripts/m0-launchagent.sh               # M0: Helfer als LaunchAgent prüfen (install|run|log|uninstall)
```

- Gebaut wird mit den Command Line Tools; die Xcode-Lizenz ist nicht akzeptiert, `DEVELOPER_DIR` also nicht auf Xcode.app setzen.
- Tests und Skripte, die Touch ID auslösen (Policy `biometry`/`presence`), nur auf Wunsch laufen lassen; ohne Nutzer am Sensor nur `--policy none`.
- M0-Ergebnisse (abgeschlossen): [se/M0.md](se/M0.md). Der Swift-Helfer liegt auf Branch `m0-spike`.
