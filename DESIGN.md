# SSH-Agent mit iCloud-Tresor – Architektur & Bedrohungsmodell

1. Dez. 2026 · Kevin Raddatz

## Ziel & Nicht-Ziele

sshvault (Arbeitstitel) ist ein eigener SSH-Agent für macOS: Die Schlüssel liegen verschlüsselt in iCloud Drive, jede Nutzung wird per Touch ID freigegeben. Das ist das 1Password-Modell ohne 1Password.

### Ziele

- SSH-Anmeldung für `ssh`, `scp` und Git über SSH mit Schlüsseln aus einem Tresor, der über iCloud Drive synchronisiert wird.
- Freigabe pro Nutzung per Touch ID. Der Dialog zeigt, welcher Prozess welchen Schlüssel will. Optional gilt eine Freigabe einige Minuten.
- Ein neues Gerät ist in wenigen Minuten einsatzbereit, ohne dass private Schlüssel kopiert werden.
- Bestehende OpenSSH-Schlüssel lassen sich importieren (ed25519, ECDSA, RSA).
- Verlust eines Geräts sperrt dich nicht aus: Es gibt einen Recovery-Weg.

### Nicht-Ziele

- Commit-Signing: Das bleibt beim macOS-Agent mit dem eigenen `git_signing`-Key. Claude Code muss auch bei gesperrtem Bildschirm signieren können.
- Passwörter, TOTP, Teilen von Schlüsseln mit anderen Personen.
- Andere Plattformen als macOS auf Apple Silicon.
- Agent-Forwarding und FIDO-/Smartcard-Funktionen in Version 1.

## Architektur-Überblick

Vier Teile: ein Agent in Go, ein kleiner Swift-Helfer für Secure Enclave und Touch ID, eine CLI und der Tresor in iCloud Drive. Commit-Signing läuft daneben über den macOS-Agent und berührt sshvault nicht.

### Ablauf einer Signatur

1. `ssh` oder `git` verbindet sich über `IdentityAgent` mit dem Socket des Agents.
2. Der Agent prüft UID, Programm und Zielhost und fragt den Swift-Helfer nach einer Freigabe per Touch ID.
3. Ist der Vault Key nicht im Speicher, entpackt der Helfer ihn mit dem Geräteschlüssel aus der Secure Enclave.
4. Der Agent liest den passenden Eintrag aus dem Tresor, entschlüsselt ihn, signiert und verwirft den Klartext.

## Kryptografie & Schlüsselhierarchie

Ein zufälliger Vault Key verschlüsselt alle SSH-Schlüssel. Er selbst liegt nie im Klartext auf der Platte, sondern ist pro Gerät mit einem Schlüssel aus der Secure Enclave verpackt und zusätzlich mit einem Recovery Key.

| Schlüssel | Liegt wo | Schützt | Verlust bedeutet |
|---|---|---|---|
| SSH-Schlüssel (privat) | Tresor-Datei in iCloud Drive, verschlüsselt mit dem Vault Key | Zugang zu GitHub, Servern | nichts, solange Vault Key erreichbar ist |
| Vault Key (256 Bit, zufällig) | nur im Speicher des Agents, auf Platte nur verpackt | alle SSH-Schlüssel | Tresor unlesbar, wenn kein Gerät und kein Recovery Key mehr da ist |
| Geräteschlüssel (P-256) | Secure Enclave des jeweiligen Macs, nicht exportierbar | den Vault Key auf diesem Gerät | nur dieses Gerät fällt aus |
| Recovery Key | offline (Papier, Tresor), abgeleitet per Argon2id aus einer Passphrase | den Vault Key, geräteunabhängig | kein Notausgang mehr, sobald das letzte Gerät weg ist |

### Verfahren

- **Einträge verschlüsseln:** XChaCha20-Poly1305 (`golang.org/x/crypto/chacha20poly1305`), zufälliger Nonce pro Eintrag. Als AAD dienen Eintrags-ID, Format-Version und Tresor-ID, damit ein Eintrag nicht unbemerkt umgehängt werden kann.
- **Vault Key pro Gerät verpacken:** ECIES mit dem öffentlichen Geräteschlüssel (Security-Framework: `kSecKeyAlgorithmECIESEncryptionCofactorVariableIVX963SHA256AESGCM`). Entpacken kann nur die Secure Enclave dieses Macs.
- **Recovery:** Argon2id (`golang.org/x/crypto/argon2`) leitet aus einer langen Passphrase einen Schlüssel ab, der den Vault Key ein zweites Mal verpackt. Parameter und Salt stehen im Manifest.
- **Manifest schützen:** Das Manifest trägt eine Versionsnummer und einen HMAC mit einem vom Vault Key abgeleiteten Schlüssel (HKDF). So fällt Manipulation auf, und ein Zurückspielen alter Versionen lässt sich erkennen.

### Dateiformat (Ordner `sshvault/` in iCloud Drive)

- `manifest.json`: Format-Version, Tresor-ID, Zähler, Liste der Geräte mit ihrem verpackten Vault Key, Recovery-Parameter, HMAC.
- `keys/<uuid>.json`: Name, Kommentar, öffentlicher Schlüssel im Klartext (zum Auflisten ohne Entsperren), Erstellungsdatum, Nonce, Chiffrat.
- `pairing/<uuid>.json`: Kopplungsanfragen neuer Geräte (siehe nächster Abschnitt).

## Gerätekopplung & iCloud-Sync

**Empfehlung: Variante B.** Synchronisiert werden nur verschlüsselte Dateien über iCloud Drive; jedes Gerät bekommt den Vault Key einmalig über eine Kopplung.

| | A: Vault Key im iCloud-Schlüsselbund | B: Secure-Enclave-Verpackung pro Gerät |
|---|---|---|
| Neues Gerät | automatisch, sobald iCloud synchronisiert | einmal koppeln, per Altgerät oder Recovery Key |
| Wo Touch ID prüft | nur in deinem Code (`LAContext`) – soweit bekannt verträgt sich ein synchronisierter Eintrag nicht mit einer Zugriffsregel, die Biometrie verlangt | zusätzlich in der Secure Enclave: Entpacken des Vault Keys kann Touch ID erzwingen |
| Wer den Vault Key lesen kann | jede Instanz deiner signierten App auf jedem Gerät deines iCloud-Accounts | nur die Secure Enclave des jeweiligen Macs |
| Voraussetzung | App-Signatur mit Keychain-Entitlement, also Apple-Developer-Konto | keine: lokale ad-hoc-Signatur genügt (M0) |
| Aufwand | gering | mittel (Kopplungsablauf) |

### Kopplung in Variante B

1. Neues Gerät: `sshvault pair request` erzeugt den Geräteschlüssel in der Secure Enclave und legt `pairing/<uuid>.json` mit öffentlichem Schlüssel, Gerätenamen und einem kurzen Prüfcode an.
2. Altgerät: `sshvault pair approve <uuid>` zeigt Gerätename und Prüfcode. Du vergleichst den Code auf beiden Bildschirmen und bestätigst per Touch ID.
3. Altgerät verpackt den Vault Key für das neue Gerät, trägt es ins Manifest ein und löscht die Anfrage.
4. Kein Altgerät verfügbar: `sshvault recover` auf dem neuen Gerät mit der Recovery-Passphrase.

**Gerät entfernen:** `sshvault device rm <name>` löscht den Eintrag im Manifest. Gegen ein gestohlenes Gerät, das den Vault Key schon kannte, hilft nur Rotation: neuen Vault Key erzeugen, alle Einträge neu verschlüsseln und für die verbliebenen Geräte neu verpacken. Die betroffenen SSH-Schlüssel selbst solltest du dann ebenfalls tauschen.

## Agent-Protokoll & Freigabe

Der Agent beherrscht nur zwei Nachrichten, Schlüssel auflisten und signieren; alles andere lehnt er ab. Vor jeder Signatur prüft er, wer fragt, und holt die Freigabe per Touch ID.

### Protokoll

Über `golang.org/x/crypto/ssh/agent`, eigene Implementierung des `ExtendedAgent`-Interfaces.

- `REQUEST_IDENTITIES` (11): öffentliche Schlüssel aus dem Tresor, ohne Entsperren.
- `SIGN_REQUEST` (13): Signatur, bei RSA mit den Flags für `rsa-sha2-256` und `rsa-sha2-512`.
- `ADD_IDENTITY`, `REMOVE_IDENTITY`, `LOCK`/`UNLOCK`: lehnt der Agent ab. Schlüssel kommen nur über die CLI in den Tresor.
- Erweiterung `session-bind@openssh.com` (OpenSSH ab 8.9): liefert Zielhost und ob die Anfrage weitergeleitet wurde. Damit kann der Dialog den Zielhost nennen und weitergeleitete Anfragen abweisen. x/crypto parst sie nicht; der Agent wertet die Rohdaten in M3 selbst aus (Format: PROTOCOL.agent in OpenSSH).

### Ablauf einer Freigabe

1. Verbindung am Unix-Socket: UID des Gegenübers prüfen (`LOCAL_PEERCRED`, was `getpeereid` auf macOS intern nutzt), fremde UIDs sofort trennen.
2. PID des Gegenübers per `LOCAL_PEERPID` holen, Programmpfad und Elternkette auflösen (ssh ← git ← iTerm2).
3. Liegt eine gültige Freigabe im Cache (gleicher Schlüssel, gleiches Programm, jünger als die Cache-Dauer), direkt signieren.
4. Sonst `LAContext.evaluatePolicy` mit `deviceOwnerAuthenticationWithBiometrics` und einem Text wie „für git (iTerm2) den Schlüssel github für github.com verwenden“. macOS stellt „„sshvault-se“ möchte“ davor, daher als Satzrest formulieren (M0). Freigaben brauchen ein Zeitlimit, sonst wartet der Helfer unbegrenzt auf einen Dialog.
5. Ist der Vault Key nicht im Speicher, ihn über die Secure Enclave entpacken. Je nach Zugriffsregel des Geräteschlüssels löst das selbst eine Touch-ID-Abfrage aus. Schritt 4 und 5 teilen sich deshalb einen `LAContext`; laut M0 bleibt es dann bei einem Dialog.
6. Eintrag entschlüsseln, signieren, Klartext-Schlüssel sofort überschreiben, Mitteilung und Logeintrag schreiben.

### Socket & Konfiguration

- Socket unter `~/Library/Application Support/sshvault/agent.sock`, Ordner `0700`, Socket `0600`. Unix-Socket-Pfade sind auf macOS auf 103 Byte begrenzt; der Agent prüft das vorab. Ein verwaister Socket wird ersetzt, ein laufender Agent nicht.
- In `~/.ssh/config`: `Host *` → `IdentityAgent` auf diesen Socket (ersetzt dort den heutigen Secretive-Eintrag). `SSH_AUTH_SOCK` wird nicht angefasst.
- Git-Signing hängt nicht an `SSH_AUTH_SOCK`: `gpg.ssh.program` zeigt auf `~/.local/bin/git-ssh-sign`, das immer den macOS-Agent nutzt (`launchctl getenv SSH_AUTH_SOCK`) und `git_signing` bei Bedarf mit der Passphrase aus dem Schlüsselbund nachlädt. Das ist nötig, weil Programme wie die Claude-App `SSH_AUTH_SOCK` selbst setzen (dort auf Secretive).
- Cache-Dauer konfigurierbar, Vorschlag 5 Minuten. Bildschirmsperre und Ruhezustand leeren Cache und Vault Key.

## Bedrohungsmodell

Das größte Restrisiko ist ein bösartiger Prozess unter deinem eigenen Benutzer: Er kann keine Schlüssel stehlen, aber eine Freigabe abpassen, die du gerade ohnehin erwartest. Alles andere lässt sich gut eingrenzen.

**Was geschützt wird:** private SSH-Schlüssel, der Vault Key, der Recovery Key und die Entscheidung, wer wann signieren darf.

### Angreifer

- Prozess unter deinem Benutzer: Malware, eine kompromittierte Abhängigkeit, ein Agent, der mehr tut als gedacht.
- Dieb: Mac gestohlen, ausgeschaltet oder gesperrt.
- Zugriff auf iCloud Drive: kompromittierter Apple-Account oder ein Leck bei Apple.
- Lieferkette: eigene Abhängigkeiten, Build, Update-Weg.
- Server, mit dem du dich verbindest: Missbrauch einer weitergeleiteten Agent-Verbindung.

### STRIDE

| | Szenario | Gegenmaßnahme | Restrisiko |
|---|---|---|---|
| Spoofing | Fremder Prozess spricht den Socket an und lässt signieren | UID-Prüfung, Touch ID pro Nutzung, Programm und Zielhost im Dialog | Prozess unter deinem Benutzer passt einen erwarteten Dialog ab; der Cache verlängert dieses Fenster |
| Tampering | Tresor-Dateien in iCloud werden verändert, vertauscht oder durch ältere Versionen ersetzt | AEAD mit Eintrags-ID als AAD, HMAC und Zähler im Manifest | Ein Angreifer kann Dateien löschen; das fällt auf, ist aber nicht verhinderbar |
| Repudiation | Unklar, wann welcher Schlüssel für wen signiert hat | Mitteilung pro Signatur, lokales Log mit Zeit, Programm, Zielhost | Wer root ist, kann das Log ändern |
| Information Disclosure | iCloud-Daten oder ein Backup gelangen in fremde Hände | Nur Chiffrat in iCloud; Vault Key nur über Secure Enclave oder Recovery Key | Schwache Recovery-Passphrase wäre angreifbar, daher Argon2id und eine lange Passphrase |
| Information Disclosure | Speicher des Agents wird ausgelesen | Hardened Runtime ohne `get-task-allow`, Klartext nur kurz im Speicher, Vault Key bei Sperre verwerfen | Go garantiert kein sicheres Löschen (Garbage Collector, Kopien); gegen root kein Schutz |
| Denial of Service | iCloud synchronisiert nicht, Mac weg, Secure Enclave ersetzt | Lokale Kopie der Tresor-Dateien, Kopplung, Recovery Key, Notfallzugang laut Serverplan | Ohne Gerät und ohne Recovery-Passphrase ist der Tresor verloren |
| Elevation of Privilege | Server missbraucht eine weitergeleitete Agent-Verbindung | Kein Forwarding in Version 1, weitergeleitete Anfragen per session-bind abweisen | Clients, die session-bind nicht senden, sind so nicht erkennbar |
| Elevation of Privilege | Manipuliertes Update oder Abhängigkeit | Wenige Abhängigkeiten, `go.sum` gepinnt, Build aus Tag, Signatur und Notarisierung | Kompromittierte Go-Toolchain oder x/crypto |

**Größter Hebel gegen das Hauptrisiko:** Dialog mit Programm und Zielhost, kurzer oder abschaltbarer Cache, Mitteilung nach jeder Nutzung. Eine Anfrage, die du nicht ausgelöst hast, fällt dann sofort auf.

## Technologie-Entscheidungen

Go für Agent, Protokoll, Tresor und CLI; ein kleiner Swift-Helfer für alles, was Secure Enclave und Touch ID braucht. Das hält den macOS-spezifischen Teil klein und testbar.

| | Go + Swift-Helfer | Alles in Go (cgo) | Alles in Swift |
|---|---|---|---|
| SSH-Agent-Protokoll | fertig in `x/crypto/ssh/agent` | fertig in `x/crypto/ssh/agent` | selbst bauen oder bei Secretive abschauen |
| Secure Enclave, Touch ID | nativ über CryptoKit und LocalAuthentication | Objective-C-Brücke per cgo, fehleranfällig | nativ |
| Tests | Kern ohne Mac-Hardware testbar, Helfer über ein Interface mockbar | Kern und Hardware enger verwoben | XCTest, Hardware-Teile schwer zu mocken |
| Verteilung | zwei Binärdateien in einem Bundle signieren | eine Binärdatei | eine App |

### Bausteine

- **Go:** `golang.org/x/crypto/ssh` und `/ssh/agent`, `/chacha20poly1305`, `/argon2`, `/hkdf`, `golang.org/x/sys/unix` für `LOCAL_PEERCRED` und `LOCAL_PEERPID`, `golang.org/x/term` für die Passphrase-Eingabe ohne Echo (Import verschlüsselter OpenSSH-Schlüssel). Sonst nur die Standardbibliothek.
- **Swift-Helfer (`sshvault-se`):** erzeugt den Geräteschlüssel, entpackt den Vault Key, zeigt den Touch-ID-Dialog. Spricht mit dem Agent über stdin/stdout mit einem kleinen JSON-Protokoll, oder als dauerhaft laufender Prozess hinter einer Unix-Socket-Verbindung.
- **Betrieb:** LaunchAgent unter `~/Library/LaunchAgents/` startet den Agent beim Login. Touch-ID-Dialoge brauchen eine Benutzersitzung; ein LaunchDaemon wäre hier falsch.

### Signatur & Entitlements

- Hardened Runtime aktivieren, kein `get-task-allow` im Release-Build.
- Secure-Enclave-Schlüssel funktionieren ohne Keychain-Entitlement (M0 bestätigt): Der CryptoKit-Schlüssel liegt als `dataRepresentation` in einer Datei unter `~/Library/Application Support/sshvault/` (nicht in iCloud, nur auf diesem Mac verwendbar).
- Für den Eigengebrauch reicht eventuell eine lokale Signatur. Für Verteilung an andere sind Developer ID und Notarisierung nötig.

## Umsetzungsplan für Claude Code

Sechs Meilensteine, jeder für sich lauffähig. M0 kommt zuerst, weil er die riskanteste Annahme prüft: Secure Enclave und Touch ID aus einem LaunchAgent ohne Entitlement.

| Meilenstein | Inhalt | Fertig, wenn |
|---|---|---|
| M0 Spike | Swift-Helfer erzeugt Geräteschlüssel, verpackt und entpackt 32 Byte, zeigt Touch ID aus einem LaunchAgent heraus | Entpacken klappt nach Neustart, Dialog erscheint, Entitlement-Frage beantwortet |
| M1 Agent-MVP | ServeAgent mit einem ed25519-Schlüssel im Speicher, UID-Prüfung, Socket-Rechte | `ssh-add -L` und `ssh -T git@github.com` funktionieren über IdentityAgent; Integrationstest gegen einen x/crypto/ssh-Testserver |
| M2 Tresor | Dateiformat, Vault Key, AEAD, Manifest mit HMAC, Import aus OpenSSH inkl. Passphrase, CLI import/list/rm | Round-Trip-Tests; veränderte Einträge, vertauschte Dateien und alte Manifeste werden erkannt |
| M3 Freigabe | Touch ID pro Signatur, Peer-PID mit Elternkette, session-bind, Cache, Leeren bei Sperre, Mitteilungen, Log | Dialog nennt Programm und Zielhost; nach Bildschirmsperre wird erneut gefragt |
| M4 Geräte & Recovery | pair request/approve, Prüfcode, Recovery mit Argon2id, Rotation des Vault Keys | Zweiter Mac koppelt sich; frisches Gerät kommt nur mit Recovery-Passphrase an die Schlüssel |
| M5 Betrieb | LaunchAgent-Plist, Installationsskript, ssh/config-Schnipsel, Signatur, optional Homebrew-Tap | Frischer Mac läuft nach Anleitung in unter 10 Minuten |

### Arbeitsweise mit Claude Code

- Dieses Dokument als `DESIGN.md` ins Repo legen und in der `CLAUDE.md` darauf verweisen.
- Pro Meilenstein ein eigener Branch und PR, Tests zuerst. Krypto-Code nur aus den genannten Bibliotheken zusammensetzen, nichts selbst implementieren.
- Hardware-Teile hinter ein Go-Interface (`Enclave`, `Approver`), damit die Tests ohne Touch ID laufen.
- Nach M2 und M4 ein Review durch einen separaten Agent ohne Kontext, mit dem Bedrohungsmodell als Prüfliste.

## Offene Fragen

- [x] Funktionieren Secure-Enclave-Schlüssel und Touch ID aus einem lokal signierten LaunchAgent ohne Keychain-Entitlement? (M0) – **Ja**, auch nach Neustart: CryptoKit-`dataRepresentation` als Datei, ad-hoc + Hardened Runtime, 0 Entitlements. Details in [se/M0.md](se/M0.md).
- [ ] Stimmt es, dass ein synchronisierter Schlüsselbund-Eintrag keine Zugriffsregel mit Biometrie erlaubt? Relevant nur, falls Variante A doch interessant wird.
- [x] Unterstützt `x/crypto/ssh/agent` die Erweiterung `session-bind@openssh.com`, oder muss der Agent sie selbst parsen? – **Selbst parsen** (M1): x/crypto reicht Erweiterungen roh an `ExtendedAgent.Extension` durch. OpenSSH 10.5 sendet `session-bind@openssh.com` tatsächlich (179 Byte bei github.com), pro Verbindung vor der ersten Signatur. Der Zustand gehört deshalb in die Session pro Verbindung.
- [ ] Cache-Dauer: 0, 1 oder 5 Minuten als Standard, und pro Schlüssel einstellbar?
- [ ] Wird RSA wirklich gebraucht, oder reichen ed25519 und ECDSA?
- [ ] Welche Hosts aus der ssh/config sollen über sshvault laufen, welche brauchen einen eigenen Notfallzugang?
- [ ] Wo liegt die Recovery-Passphrase: Papier im Tresor, Apple Passwörter, beides?
- [ ] iCloud Drive lagert Dateien bei „Mac-Speicher optimieren“ evtl. aus: Ordner `sshvault/` dauerhaft lokal halten oder den Agent mit einer lokalen Kopie arbeiten lassen?
