# sshvault – Anleitung

SSH-Schlüssel verschlüsselt in iCloud Drive, jede Nutzung per Touch ID freigegeben. Hintergründe, Kryptografie und Bedrohungsmodell: [DESIGN.md](DESIGN.md).

## Voraussetzungen

- Mac mit Apple Silicon und Touch ID, iCloud Drive eingeschaltet
- Command Line Tools: `xcode-select --install`
- Go: `brew install go`

## Erster Mac: neuer Tresor

```bash
git clone <repo> && cd sshvault
scripts/install.sh            # baut und installiert nach ~/Library/Application Support/sshvault/bin
sshvault init                 # Geräteschlüssel in der Secure Enclave, Tresor in iCloud Drive/sshvault
sshvault recovery setup       # Recovery-Passphrase: aufschreiben, einmal abtippen
```

Schlüssel in den Tresor bringen, neu erzeugt (empfohlen) oder bestehend:

```bash
sshvault keygen github | pbcopy            # öffentlichen Schlüssel bei GitHub eintragen
sshvault import ~/.ssh/id_ed25519 --name server
```

Ein mit `keygen` erzeugter Schlüssel existiert nie als Datei. Importierte Originaldateien unter `~/.ssh` löschen, sobald alles über sshvault läuft.

Agent einrichten und SSH umstellen:

```bash
scripts/install.sh            # jetzt mit LaunchAgent (startet bei jedem Login)
```

In `~/.ssh/config` unter `Host *` die `IdentityAgent`-Zeile ersetzen:

```
Host *
  IdentityAgent ~/.ssh/sshvault.sock
```

Prüfen:

```bash
ssh -T git@github.com
```

Es erscheint einmal „„sshvault-se“ möchte den SSH-Tresor entsperren und für ssh (…) den Schlüssel „github“ für git@github.com verwenden“, danach eine Mitteilung.

## Weiterer Mac: koppeln

Auf dem neuen Mac:

```bash
scripts/install.sh
sshvault pair                 # zeigt einen Prüfcode und wartet
```

Auf einem bereits gekoppelten Mac:

```bash
sshvault pair approve         # zeigt denselben Prüfcode → vergleichen, bestätigen, Touch ID
```

Der alte Mac zeigt danach einen Tresor-Fingerprint. Den bestätigst du auf dem neuen Mac, erst dann bindet er sich. Danach auf dem neuen Mac `scripts/install.sh` erneut ausführen und `~/.ssh/config` wie oben anpassen.

## Alltag

- **Freigabe:** Jede Anmeldung zeigt Programm, Schlüssel und Zielhost. Eine Freigabe gilt 1 Minute für dieselbe Kombination aus Schlüssel, Host, Benutzer und Programm. Bildschirmsperre und Ruhezustand verwerfen alle Freigaben und sperren den Tresor.
- **Einstellungen** in `~/Library/Application Support/sshvault/config`, wirksam nach Neustart des Agents (`launchctl kickstart -k gui/$(id -u)/sshvault.agent`):

  ```
  approve-for 1m          # Standard, höchstens 15m
  notify yes
  host github.com
    approve-for 5m
  key prod
    approve-for 0         # jedes Mal fragen
  ```

- **Nachsehen:**
  - `sshvault status`: Tresor, Geräte, Recovery
  - `sshvault list`: Schlüssel
  - `~/Library/Application Support/sshvault/sign.log`: jede Signatur, auch abgelehnte
  - `~/Library/Logs/sshvault/agent.log`: Ausgaben des Agents
- **Nur SSH-Anmeldungen:** Commit- und Datei-Signaturen (`git commit -S`, `ssh-keygen -Y sign`) lehnt sshvault ab. Commit-Signing läuft wie bisher über `git_signing` im macOS-Agent.
- **Agent-Forwarding** (`ssh -A`) wird abgewiesen.

## Mac verloren oder neu aufgesetzt

1. **Kein anderer Mac verfügbar:** Auf dem neuen Mac installieren und `sshvault recover` mit der Recovery-Passphrase ausführen.
2. **Den verlorenen Mac austragen**, von einem anderen Mac aus: `sshvault status` zeigt die Geräte, dann `sshvault device rm "Name"` (bei mehrdeutigen Namen die ID).
3. **Kannte der verlorene Mac den Vault Key** (er war entsperrt oder gestohlen):
   - `sshvault rotate` ausführen. Das erzeugt einen neuen Vault Key und eine **neue** Recovery-Passphrase; das alte Papier vernichten.
   - Auf allen anderen Macs `sshvault rebind` ausführen und den Fingerprint vergleichen.
   - Die SSH-Schlüssel selbst tauschen: mit `keygen` neu erzeugen, bei GitHub und auf den Servern eintragen, die alten dort entfernen.

## Umstieg von Secretive

Secretive-Schlüssel liegen in der Secure Enclave und lassen sich nicht exportieren. Für jeden Dienst also mit `sshvault keygen` einen neuen Schlüssel erzeugen, eintragen und den Secretive-Schlüssel dort später entfernen.

Hosts, die noch nicht umgestellt sind, können vorübergehend weiter Secretive nutzen. Eigene `Host`-Blöcke **vor** `Host *` eintragen:

```
Host alter-server
  IdentityAgent /Users/<du>/Library/Containers/com.maxgoedjen.Secretive.SecretAgent/Data/socket.ssh
```

## Deinstallieren

```bash
scripts/install.sh uninstall
```

Das entfernt LaunchAgent, Programme und Symlinks. Tresor, Geräteschlüssel und Zustand bleiben. Die `IdentityAgent`-Zeile in `~/.ssh/config` stellst du selbst zurück.

## Grenzen

- **Schadcode unter deinem Benutzer** kann einen Touch-ID-Dialog mit glaubwürdigem Text zeigen. Bestätigst du ihn beim Entsperren, hat er den Vault Key und damit alle Schlüssel. Das lässt sich ohne Hardware-Schlüssel oder Apple-Developer-Konto nicht verhindern (DESIGN.md, Bedrohungsmodell).
  - Achte deshalb auf Dialoge, die du nicht selbst ausgelöst hast.
  - „SSH-Tresor entsperren“ kommt nur einmal nach jeder Sperre.
- **Ohne gekoppelten Mac und ohne Recovery-Passphrase** ist der Tresor verloren.
- **Zwei Macs, die gleichzeitig am Tresor ändern** (Schlüssel, Geräte, Rotation), können sich über iCloud gegenseitig überschreiben. Vor jeder Rotation legt sshvault eine lokale Sicherung an (`Application Support/sshvault/backups`).
