# SSH-Agent mit iCloud-Tresor – Architektur & Bedrohungsmodell

1. Dez. 2026 · Kevin Raddatz

## Ziel & Nicht-Ziele

sshvault (Arbeitstitel) ist ein eigener SSH-Agent für macOS: Die Schlüssel liegen verschlüsselt in iCloud Drive, jede Nutzung wird per Touch ID freigegeben. Das ist das 1Password-Modell ohne 1Password.

### Ziele

- SSH-Anmeldung für `ssh`, `scp` und Git über SSH mit Schlüsseln aus einem Tresor, der über iCloud Drive synchronisiert wird.
- Freigabe pro Nutzung per Touch ID. Der Dialog zeigt, welcher Prozess welchen Schlüssel will. Optional gilt eine Freigabe einige Minuten.
- Ein neues Gerät ist in wenigen Minuten einsatzbereit, ohne dass private Schlüssel kopiert werden.
- Bestehende OpenSSH-Schlüssel lassen sich importieren (ed25519, ECDSA, RSA). Neue erzeugt `sshvault keygen` direkt im Tresor (ed25519 oder ECDSA P-256). Sie existieren nie als Datei; mit `ssh-keygen` und anschließendem Import blieben Klartextreste auf SSD, in Snapshots und in Backups.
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

- **Schlüssel ableiten:** HKDF-SHA256 (`crypto/hkdf` der Standardbibliothek) leitet aus dem Vault Key mit der Tresor-ID als Salt drei getrennte Werte ab: den Eintragsschlüssel, den MAC-Schlüssel und eine öffentliche Key-ID (Fingerabdruck des Vault Keys).
- **Einträge verschlüsseln:** XChaCha20-Poly1305 (`golang.org/x/crypto/chacha20poly1305`), zufälliger Nonce pro Eintrag. Die AAD enthält Eintrags-ID, Format-Version, Tresor-ID und den öffentlichen Schlüssel, längenpräfixiert per `ssh.Marshal`. So lässt sich ein Eintrag weder umhängen noch einem anderen öffentlichen Schlüssel zuordnen. Der Klartext ist der private Schlüssel im OpenSSH-Format.
- **Vault Key pro Gerät verpacken:** ECIES mit dem öffentlichen Geräteschlüssel (Security-Framework: `kSecKeyAlgorithmECIESEncryptionCofactorVariableIVX963SHA256AESGCM`). Entpacken kann nur die Secure Enclave dieses Macs.
- **Recovery:** Argon2id (`golang.org/x/crypto/argon2`) leitet aus einer langen Passphrase einen Schlüssel ab, der den Vault Key ein zweites Mal verpackt. Parameter und Salt stehen im Manifest.
- **Manifest schützen:** Das Manifest trägt einen Zähler, den SHA-256 jeder Eintragsdatei und einen HMAC-SHA256 über seine kanonische JSON-Form (`encoding/json` der Struktur, unbekannte Felder abgelehnt). So fällt jede Änderung an Manifest oder Einträgen auf, auch vertauschte oder gelöschte Dateien.
- **Bindung und Rollback:** Jedes Gerät merkt sich lokal (`state.json`, nicht in iCloud) Tresor-ID, Key-ID und den höchsten gesehenen Zähler. Ein älteres Manifest, ein fremder Tresor (auch unter gleicher ID) und ein gelöschtes Manifest werden abgewiesen. Ohne Bindung entsperrt ein Gerät gar nicht, es gibt also kein Vertrauen beim ersten Kontakt: Ein Angreifer mit Schreibzugriff auf iCloud könnte sonst für den öffentlichen Geräteschlüssel einen eigenen Tresor bauen. Gebunden wird nur ausdrücklich: durch `init`, ab M4 durch `pair approve` (Tresor-ID und Key-ID im Prüfcode) und durch `recover`.

### Dateiformat (Ordner `sshvault/` in iCloud Drive)

- `manifest.json`: Format-Version, Tresor-ID, Zähler, Liste der Geräte mit ihrem verpackten Vault Key, Hash jeder Eintragsdatei, HMAC (ab M4 zusätzlich Recovery-Parameter).
- `keys/<uuid>.json`: Name, Kommentar, öffentlicher Schlüssel im Klartext (zum Auflisten ohne Entsperren), Erstellungsdatum, Nonce, Chiffrat. Die ID muss eine UUID sein, weil sie in Dateipfade eingeht.
- Lokal unter `~/Library/Application Support/sshvault/` (nie in iCloud): `device.key` (Secure-Enclave-Blob), `device.key.pub`, `device.json` (Geräte-ID und Name), `state.json` (Bindung und Zähler), `agent.sock`.

Was ohne Entsperren lesbar ist (Liste der öffentlichen Schlüssel), ist nicht authentisiert und dient nur dem Anzeigen. Nach dem Entsperren liefert der Agent die Liste aus dem geprüften Manifest. Vor dem Signieren prüft er, dass der entschlüsselte Schlüssel genau der angefragte ist. Ein beschädigter Eintrag blendet nur sich selbst aus, nicht den ganzen Tresor, denn iCloud liefert Manifest und Einträge nicht unbedingt gleichzeitig.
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

1. Neues Gerät: `sshvault pair` erzeugt den Geräteschlüssel in der Secure Enclave und legt `pairing/<uuid>.json` an (ID, Geräte-ID, Name, öffentlicher Schlüssel, Zeit). Es zeigt einen **Prüfcode** über alle Felder der Anfrage: 12 Zeichen Crockford-Base32, 60 Bit, z. B. `WKAC-PQ4C-V3ZJ`. Danach wartet es bis zu 15 Minuten auf die Freigabe.
2. Altgerät: `sshvault pair approve [ID]` zeigt Gerätename und denselben Prüfcode. Du vergleichst und bestätigst, dann folgt Touch ID. Gibt es mehrere Anfragen, braucht es die ID; ungültige oder abgelaufene Anfragen meldet es bzw. löscht es.
3. Altgerät verpackt den Vault Key für das neue Gerät, trägt es ins Manifest ein, löscht die Anfrage und zeigt den **Tresor-Fingerprint**: 16 Zeichen, 80 Bit, z. B. `E4FK-3TVD-T3Q1-APT8`.
4. Neues Gerät entsperrt ohne Bindung (`Inspect`), zeigt den Fingerprint und bindet sich erst, wenn du bestätigst, dass er übereinstimmt. Sonst könnte jemand mit iCloud-Zugriff nach der Freigabe einen eigenen Tresor für den öffentlichen Schlüssel des neuen Geräts unterschieben.
5. Kein Altgerät verfügbar: `sshvault recover` auf dem neuen Gerät mit der Recovery-Passphrase. Die Passphrase authentisiert den Tresor, ein Fingerprint-Vergleich ist nicht nötig.

Der Prüfcode muss nur während einer Kopplung halten (60 Bit). Der Fingerprint ist langlebig und wird angezeigt, deshalb 80 Bit: Offline nach einem passenden Vault Key zu suchen, ist dann nicht machbar.

**Recovery-Passphrase:** sshvault erzeugt sie selbst, 30 Zeichen Crockford-Base32 (150 Bit) in Sechsergruppen. Beim Eintippen sind Groß- und Kleinschreibung, Leerzeichen und Bindestriche egal, O/0 und I/L/1 werden gleich behandelt. Argon2id läuft mit t=3 und 256 MiB; beim Lesen sind die Parameter nach oben begrenzt, damit ein manipuliertes Manifest kein `recover` lahmlegt. Abgelegt wird sie, wo du sie im Notfall findest: Papier, Apple Passwörter oder beides, aber nicht allein im selben iCloud-Konto wie der Tresor.

**Gerät entfernen:** `sshvault device rm NAME|ID` (von einem anderen Gerät aus; das eigene geht nicht). Bei mehrdeutigen Namen nur per ID. Gegen ein gestohlenes Gerät, das den Vault Key schon kannte, hilft nur **Rotation** (`sshvault rotate`):
- Neuer Vault Key, alle Einträge unter neuen IDs neu verschlüsselt, neu verpackt für die verbliebenen Geräte.
- Vorher sichert sshvault den alten Stand lokal (`Application Support/sshvault/backups/`). Schreibt ein Mac mit älterer iCloud-Kopie das alte Manifest zurück, sind die Schlüssel so nicht verloren.
- Es gibt immer eine **neue** Recovery-Passphrase. Die alte würde sonst zurückgespielte alte Manifeste mit dem kompromittierten Key öffnen.
- Andere Geräte binden sich mit `sshvault rebind` neu, nach Vergleich des neuen Fingerprints. `rebind` akzeptiert nur denselben Tresor und keinen kleineren Zähler.
- Bis ein Gerät neu gebunden ist, akzeptiert es noch Manifeste mit dem alten Key. Wer den alten Key hat, könnte ihm also einen gefälschten Stand unterschieben. Deshalb zeitnah auf allen Geräten `rebind` ausführen.
- Die betroffenen SSH-Schlüssel selbst solltest du dann ebenfalls tauschen.

## Agent-Protokoll & Freigabe

Der Agent beherrscht nur zwei Nachrichten, Schlüssel auflisten und signieren; alles andere lehnt er ab. Vor jeder Signatur prüft er, wer fragt, und holt die Freigabe per Touch ID.

### Protokoll

Über `golang.org/x/crypto/ssh/agent`, eigene Implementierung des `ExtendedAgent`-Interfaces.

- `REQUEST_IDENTITIES` (11): öffentliche Schlüssel aus dem Tresor, ohne Entsperren.
- Reihenfolge beim Signieren: Daten prüfen, Eintrag nachschlagen (ohne Entsperren), Freigabe, erst dann entschlüsseln. So kommt der Dialog mit Programm und Zielhost vor jeder Touch-ID-Abfrage der Secure Enclave.
- Signiert werden nur SSH-Anmeldungen (RFC 4252 `publickey` und OpenSSHs `publickey-hostbound-v00`), bei denen der Schlüssel in den Daten der angefragte ist. Ist die Verbindung per `session-bind` gebunden, müssen auch Session-ID und Host-Key passen. `SSHSIG` (Datei- und Commit-Signaturen) und beliebige andere Daten lehnt der Agent ohne Dialog ab und protokolliert den Versuch. Clients ohne `session-bind` (ältere OpenSSH, x/crypto) dürfen sich anmelden; der Zielhost gilt dann als unbekannt.
- Nach der Freigabe prüft der Agent, dass der geprüfte Name des Eintrags der im Dialog gezeigte ist. Vor dem Entsperren stammt der Name aus der unauthentisierten Liste.
- `SIGN_REQUEST` (13): Signatur, bei RSA mit den Flags für `rsa-sha2-256` und `rsa-sha2-512`.
- `ADD_IDENTITY`, `REMOVE_IDENTITY`, `LOCK`/`UNLOCK`: lehnt der Agent ab. Schlüssel kommen nur über die CLI in den Tresor.
- Erweiterung `session-bind@openssh.com` (OpenSSH ab 8.9): liefert Host-Key, Session-ID, die Signatur des Hosts darüber und ob die Anfrage weitergeleitet wurde. x/crypto parst sie nicht; der Agent prüft die Host-Signatur selbst (`internal/agent/bind.go`). Erlaubt ist ein Bind pro Verbindung. Ist `is_forwarding` gesetzt, sperrt der Agent die Verbindung für Signaturen.
- `session-bind` liefert nur den Host-Key, nicht den eingetippten Namen. Den Namen für Dialog und Regeln sucht der Agent über den Host-Key in `~/.ssh/known_hosts` und `/etc/ssh/ssh_known_hosts`. Gehashte Einträge lassen sich nicht zurückrechnen; dann zeigt der Dialog den Fingerprint.

### Ablauf einer Freigabe

1. Verbindung am Unix-Socket: UID des Gegenübers prüfen (`LOCAL_PEERCRED`, was `getpeereid` auf macOS intern nutzt), fremde UIDs sofort trennen. PID per `LOCAL_PEERPID` merken.
2. Daten prüfen (siehe Protokoll), Eintrag nachschlagen.
3. Elternkette vom Kernel lesen (`kern.proc.pid`, Pfad aus `kern.procargs2`): z. B. ssh ← git ← zsh ← login ← iTerm2. Als Programm gilt das erste Glied oberhalb von ssh, das keine Shell ist (hier git), als App die erste `.app` in der Kette (hier iTerm).
4. Liegt eine gültige Freigabe im Cache, direkt weiter. Der Cache-Schlüssel ist SSH-Schlüssel + Host-Key + Programmpfad + App-Pfad; jede Abweichung fragt neu.
5. Sonst Touch ID mit dem Text „für git (iTerm) den Schlüssel „github“ für git@github.com verwenden“. macOS stellt „„sshvault-se“ möchte“ davor (M0). Ist der Vault Key nicht im Speicher, erledigt das Entsperren die Freigabe: Der Helfer evaluiert `LAContext` mit diesem Text und gibt denselben Kontext an die Secure Enclave (`unwrap --preauth`). Das ergibt einen Dialog statt zweier. Dialoge brechen nach 60 s ab. Gleichzeitige Anfragen warten aufeinander und nutzen dann den Cache.
6. Entschlüsseln, signieren, Klartext überschreiben (soweit Go es zulässt).
7. Jede Anfrage, auch eine abgelehnte, landet im Log `sign.log` (JSON-Zeilen: Zeit, Ergebnis, Schlüssel, Host, Benutzer, Programm, Kette). Nach jeder erfolgreichen Signatur kommt eine Mitteilung über `osascript`; Titel und Text gehen als Argumente hinein, nicht ins Skript.

### Socket & Konfiguration

- Socket unter `~/Library/Application Support/sshvault/agent.sock`, Ordner `0700`, Socket `0600`. Unix-Socket-Pfade sind auf macOS auf 103 Byte begrenzt; der Agent prüft das vorab. Ein verwaister Socket wird ersetzt, ein laufender Agent nicht.
- In `~/.ssh/config`: `Host *` → `IdentityAgent` auf diesen Socket (ersetzt dort den heutigen Secretive-Eintrag). `SSH_AUTH_SOCK` wird nicht angefasst.
- Git-Signing hängt nicht an `SSH_AUTH_SOCK`: `gpg.ssh.program` zeigt auf `~/.local/bin/git-ssh-sign`, das immer den macOS-Agent nutzt (`launchctl getenv SSH_AUTH_SOCK`) und `git_signing` bei Bedarf mit der Passphrase aus dem Schlüsselbund nachlädt. Das ist nötig, weil Programme wie die Claude-App `SSH_AUTH_SOCK` selbst setzen (dort auf Secretive).
- Freigabedauer in `~/Library/Application Support/sshvault/config`, bewusst lokal und nicht in iCloud. Standard ist 1 Minute, Obergrenze 15 Minuten. Regeln pro Host (Namensmuster aus known_hosts oder `SHA256:`-Fingerprint) und pro Schlüssel; treffen beide zu, gilt der kürzere Wert. `notify yes|no` schaltet die Mitteilungen. Ein Fehler in der Datei verhindert den Start.
- Sperre: `sshvault-se watch` meldet Bildschirmsperre, Bildschirmschoner, Ruhezustand, schlafende Bildschirme und Benutzerwechsel. Der Agent verwirft dann alle Freigaben und den Vault Key. Läuft der Watcher nicht, gilt der sichere Modus bis zu seinem Neustart (alle 5 s): keine Freigaben im Cache, und der Vault Key wird nach jeder Signatur verworfen. Gefälschte Sperr-Mitteilungen eines lokalen Prozesses können nur zusätzlich sperren.

## Bedrohungsmodell

Das größte Restrisiko ist ein bösartiger Prozess unter deinem eigenen Benutzer. Er kann eine Freigabe abpassen, die du gerade ohnehin erwartest, und dabei einen Dialog mit selbst gewähltem Text zeigen. Das geht über unseren Helfer oder über eigenen CryptoKit-Code mit `device.key`; die Secure Enclave prüft nicht, welcher Prozess fragt. Bestätigst du so einen Dialog beim Entsperren, hat er den **Vault Key und damit alle Schlüssel**, dauerhaft und offline (Review M4). Eine einzelne Signatur ist dagegen harmlos. Abhilfe ohne Apple-Developer-Konto gibt es nur teilweise (siehe „Review nach M4“). Alles andere lässt sich gut eingrenzen.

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
| Spoofing | Fremder Prozess spricht den Socket an und lässt signieren | UID-Prüfung, Touch ID pro Nutzung, Programm und Zielhost im Dialog, Programme außerhalb von System- und Homebrew-Ordnern mit Pfad | Prozess unter deinem Benutzer passt einen erwarteten Dialog ab; der Cache verlängert dieses Fenster. Fängt er so das Entsperren ab, bekommt er den Vault Key. |
| Tampering | Tresor-Dateien in iCloud werden verändert, vertauscht, gelöscht, durch ältere Versionen oder einen eigenen Tresor ersetzt | AEAD (AAD mit ID, Tresor, öffentlichem Schlüssel), Datei-Hashes, HMAC und Zähler im Manifest, lokale Bindung an Tresor-ID und Key-ID, kein Vertrauen beim ersten Kontakt | Löschen fällt auf, ist aber nicht verhinderbar. Ein Gerät, das die neuere Version nie gesehen hat, erkennt ein Zurückspielen nicht. |
| Repudiation | Unklar, wann welcher Schlüssel für wen signiert hat | Mitteilung pro Signatur, lokales Log mit Zeit, Programm, Zielhost | Wer root ist, kann das Log ändern |
| Information Disclosure | iCloud-Daten oder ein Backup gelangen in fremde Hände | Nur Chiffrat in iCloud; Vault Key nur über Secure Enclave oder Recovery Key | Schwache Recovery-Passphrase wäre angreifbar, daher Argon2id und eine lange Passphrase |
| Information Disclosure | Speicher des Agents wird ausgelesen | Hardened Runtime ohne `get-task-allow`, Klartext nur kurz im Speicher, Vault Key bei Sperre verwerfen | Go garantiert kein sicheres Löschen (Garbage Collector, Kopien); gegen root kein Schutz |
| Denial of Service | iCloud synchronisiert nicht, Mac weg, Secure Enclave ersetzt | Lokale Kopie der Tresor-Dateien, Kopplung, Recovery Key, Notfallzugang laut Serverplan | Ohne Gerät und ohne Recovery-Passphrase ist der Tresor verloren |
| Elevation of Privilege | Server missbraucht eine weitergeleitete Agent-Verbindung | Kein Forwarding in Version 1, weitergeleitete Anfragen per session-bind abweisen | Clients, die session-bind nicht senden, sind so nicht erkennbar |
| Elevation of Privilege | Manipuliertes Update oder Abhängigkeit | Wenige Abhängigkeiten, `go.sum` gepinnt, Build aus Tag, Signatur und Notarisierung | Kompromittierte Go-Toolchain oder x/crypto |
| Elevation of Privilege | Prozess unter deinem Benutzer tauscht Helfer oder `device.key.pub` aus | Jeder Befehl vergleicht den öffentlichen Geräteschlüssel mit der Secure Enclave. Der Helfer wird nur neben `sshvault` gesucht (oder per `$SSHVAULT_SE` für Tests), nicht im `PATH`. `unwrap` schreibt den Vault Key nie in eine Datei. `sshvault` und `sshvault-se` laufen mit Hardened Runtime ohne `get-task-allow`. | Eine Prüfung der Code-Signatur des Helfers bringt wenig: Schadcode unter deinem Benutzer kann `device.key` mit eigenem CryptoKit-Code nutzen (siehe Hauptrisiko). `selftest` und `prompt` bleiben (prompt braucht der Agent). |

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
| M2 Tresor | Dateiformat, Vault Key, AEAD, Manifest mit HMAC, Import aus OpenSSH inkl. Passphrase, CLI import/list/rm | Round-Trip-Tests; veränderte Einträge, vertauschte Dateien und alte Manifeste werden erkannt. **Erledigt**, inkl. `init`, `verify`, Agent aus dem Tresor und Review (siehe unten). |
| M3 Freigabe | Touch ID pro Signatur, Peer-PID mit Elternkette, session-bind, Cache, Leeren bei Sperre, Mitteilungen, Log | Dialog nennt Programm und Zielhost; nach Bildschirmsperre wird erneut gefragt. **Erledigt** (1. Dez. 2026, mit Touch ID: ein Dialog, danach Cache, nach Sperre wieder Dialog; ssh und git gegen github.com). |
| M4 Geräte & Recovery | pair request/approve, Prüfcode, Recovery mit Argon2id, Rotation des Vault Keys | Zweiter Mac koppelt sich; frisches Gerät kommt nur mit Recovery-Passphrase an die Schlüssel. **Umgesetzt**, durchgespielt mit vier Geräten auf einem Mac (eigene Secure-Enclave-Schlüssel); ein echter zweiter Mac steht aus. |
| M5 Betrieb | LaunchAgent-Plist, Installationsskript, ssh/config-Schnipsel, Signatur, `sshvault keygen`, unverwechselbarer Entsperrdialog (Option 1) | Frischer Mac läuft nach Anleitung in unter 10 Minuten. **Umgesetzt**: `scripts/install.sh`, [ANLEITUNG.md](ANLEITUNG.md); durchgespielt in einem Test-Home, der Umstieg am echten Mac steht aus. |

### Arbeitsweise mit Claude Code

- Dieses Dokument als `DESIGN.md` ins Repo legen und in der `CLAUDE.md` darauf verweisen.
- Pro Meilenstein ein eigener Branch und PR, Tests zuerst. Krypto-Code nur aus den genannten Bibliotheken zusammensetzen, nichts selbst implementieren.
- Hardware-Teile hinter ein Go-Interface (`Enclave`, `Approver`), damit die Tests ohne Touch ID laufen.
- Nach M2 und M4 ein Review durch einen separaten Agent ohne Kontext, mit dem Bedrohungsmodell als Prüfliste.

### Review nach M2

Ein separater Agent ohne Kontext hat M1 und M2 gegen das Bedrohungsmodell geprüft (1. Dez. 2026). Behoben, jeweils mit Test, der ohne den Fix fehlschlägt:

- **Vertrauen beim ersten Kontakt (mittel).** Ein Gerät ohne Bindung übernahm jeden Tresor, der sich entsperren ließ. Jetzt wird nur ausdrücklich gebunden.
- **Angefragter ≠ entschlüsselter Schlüssel (mittel).** Ein gefälschter Listeneintrag konnte eine Anfrage auf einen anderen Eintrag umlenken. Jetzt wird der Schlüssel abgeglichen, und nach dem Entsperren kommt die Liste aus dem geprüften Manifest.
- **Gelöschtes Manifest (niedrig).** Es wurde als „kein Tresor“ gemeldet, und `init` hat die Bindung still ersetzt. Jetzt gilt es als Manipulation, und `init` ersetzt die Bindung nur mit `--replace`.
- **Eintrags-IDs und Steuerzeichen (niedrig).** IDs aus iCloud gingen ungeprüft in Pfade, Namen ungefiltert ins Terminal. Jetzt müssen IDs UUIDs sein, und Steuerzeichen werden ersetzt.
- **`device.key.pub` statt Secure Enclave (niedrig).** Jetzt vergleicht `init` den öffentlichen Schlüssel mit der Secure Enclave.

Offen und eingeplant:
- ~~Signieren nur von SSH-Anmeldungen (M3).~~ Umgesetzt in M3.
- Helfer per Code-Signatur prüfen und Spike-Funktionen entfernen (M5).
- MAC über die kanonische JSON-Form: Das Format hängt am Verhalten von `encoding/json`. Bei einem Formatwechsel MAC über Rohbytes oder `ssh.Marshal` erwägen.
- Zwei Geräte, die gleichzeitig ändern, können sich gegenseitig überschreiben (relevant ab M4).

### Review nach M4

Ein separater Agent ohne Kontext hat M3 und M4 geprüft (1. Dez. 2026). Behoben, jeweils mit Test:

- **Rotation und Verlust (mittel).** Eine Rotation plus ein Schreibvorgang eines Macs mit älterer iCloud-Kopie konnte alle Schlüssel kosten. Jetzt gibt es vor jeder Rotation eine lokale Sicherung.
- **Rotation und alte Recovery (mittel).** Die alte Passphrase öffnete zurückgespielte Manifeste mit dem alten Key. Jetzt gibt es bei jeder Rotation eine neue Passphrase.
- **Geräteschlüssel aus der Datei (mittel).** `pair` und `recover` verglichen `device.key.pub` nicht mit der Secure Enclave. Jetzt prüft jeder Befehl das. Gegen Schadcode, der `device.key` selbst tauscht, hilft das nicht (siehe Hauptrisiko).
- **Freigabe-Cache ohne Remote-Benutzer (niedrig).** Er unterschied nicht nach dem Benutzer auf dem Zielhost (`deploy@` gegenüber `root@`). Jetzt gehört der Benutzer zum Cache-Schlüssel.
- **Fingerprint mit 60 Bit (niedrig).** Er war langlebig und damit offline angreifbar. Jetzt hat er 80 Bit.
- **`rebind` ohne Kontinuität (niedrig).** Es nahm auch einen anderen Tresor oder einen kleineren Zähler an. Jetzt nicht mehr, und die Fehlermeldung ist neutral formuliert.
- **Ungefilterte Namen in `status` (niedrig).** Steuerzeichen aus iCloud kamen ins Terminal. Jetzt werden sie gefiltert.
- **Dialog mit bloßem Programmnamen (niedrig).** Er zeigte nur den Namen, nicht den Pfad. Jetzt zeigt er bei Programmen außerhalb von System- und Homebrew-Ordnern sowie bei Apps außerhalb von `/Applications` den Pfad. Spricht ein anderes Programm als ssh den Agent direkt an, nennt der Dialog dieses Programm.

Bewusst nicht übernommen: Bestätigungen nur am Terminal statt auch über stdin. Ein Prozess unter deinem Benutzer kann `state.json` ohnehin direkt schreiben. Die Bestätigung schützt vor Versehen, sie ist keine Sicherheitsgrenze.

**Entschieden (hoch, Entwurf), 1. Dez. 2026: Option 1, umgesetzt in M5.** Der Entsperrdialog lautet „den SSH-Tresor entsperren und …“ und kommt nur einmal nach jeder Sperre. Ehrliche Einordnung: Das schützt nicht gegen einen Angreifer, der seinen Dialog wie eine gewöhnliche Freigabe („für git … verwenden“) formuliert. Es hilft nur dem, der auf Dialoge achtet, die er nicht ausgelöst hat. Ein Prozess unter deinem Benutzer kann über ein abgepasstes Entsperren den Vault Key bekommen (siehe Bedrohungsmodell). Vollständig verhindern lässt sich das nur, wenn der Schlüssel die Hardware nie verlässt. Das schließt importierte Schlüssel und iCloud-Sync aus. Schadcode unter deinem Benutzer hat ohnehin andere Wege (`~/.ssh/config` umbiegen, Passphrasen mitlesen). Ziel ist deshalb: Schaden sichtbar machen statt Unmögliches versprechen. Die betrachteten Möglichkeiten:
1. Restrisiko akzeptieren und den Entsperrdialog unverwechselbar machen. Der Agent entsperrt nur einmal pro Sperre, und der Dialog zeigt dabei ausdrücklich „Tresor entsperren“. Eine fremde Abfrage zu anderer Zeit fällt so eher auf.
2. Schlüssel einzeln verpacken (pro Eintrag statt eines Vault Keys). Ein abgepasster Dialog kostet dann einen Schlüssel statt aller. Dafür wird Kopplung und Rotation aufwendiger.
3. Schlüsselbund mit Zugriffsgruppe (Variante A): Nur die signierte App kommt an den Key. Das braucht ein Apple-Developer-Konto.
4. Für Hosts, die ECDSA P-256 akzeptieren (z. B. GitHub), Schlüssel direkt in der Secure Enclave erzeugen (wie Secretive). Die verlassen den Chip nie, werden aber auch nicht über iCloud synchronisiert.

## Offene Fragen

- [x] Funktionieren Secure-Enclave-Schlüssel und Touch ID aus einem lokal signierten LaunchAgent ohne Keychain-Entitlement? (M0) – **Ja**, auch nach Neustart: CryptoKit-`dataRepresentation` als Datei, ad-hoc + Hardened Runtime, 0 Entitlements. Details in [se/M0.md](se/M0.md).
- [ ] Stimmt es, dass ein synchronisierter Schlüsselbund-Eintrag keine Zugriffsregel mit Biometrie erlaubt? Relevant nur, falls Variante A doch interessant wird.
- [x] Unterstützt `x/crypto/ssh/agent` die Erweiterung `session-bind@openssh.com`, oder muss der Agent sie selbst parsen? – **Selbst parsen** (M1): x/crypto reicht Erweiterungen roh an `ExtendedAgent.Extension` durch. OpenSSH 10.5 sendet `session-bind@openssh.com` tatsächlich (179 Byte bei github.com), pro Verbindung vor der ersten Signatur. Der Zustand gehört deshalb in die Session pro Verbindung.
- [x] Cache-Dauer: 0, 1 oder 5 Minuten als Standard, und pro Schlüssel einstellbar? – **1 Minute**, einstellbar global, pro Host und pro Schlüssel (M3, siehe „Socket & Konfiguration“).
- [ ] Wird RSA wirklich gebraucht, oder reichen ed25519 und ECDSA?
- [ ] Welche Hosts aus der ssh/config sollen über sshvault laufen, welche brauchen einen eigenen Notfallzugang?
- [x] Wo liegt die Recovery-Passphrase: Papier im Tresor, Apple Passwörter, beides? – sshvault erzeugt sie (150 Bit) und zeigt sie einmal; der Ablageort ist deine Wahl, Hinweise siehe „Recovery-Passphrase“ (M4).
- [ ] iCloud Drive lagert Dateien bei „Mac-Speicher optimieren“ evtl. aus: Ordner `sshvault/` dauerhaft lokal halten oder den Agent mit einer lokalen Kopie arbeiten lassen? – Teilweise (M2): Ausgelagerte Dateien (`.<name>.icloud`) werden erkannt und mit Hinweis auf `brctl download` gemeldet; eine lokale Kopie gibt es noch nicht.
