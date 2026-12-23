// Package i18n translates what macOS shows on behalf of sshvault: the reason in the Touch ID
// dialog and the notifications. macOS frames the reason in the system language ("„sshvault“
// möchte …"), so the reason must be in that language too. CLI output, logs and docs stay English.
package i18n

import (
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"sync"
)

// Supported languages; English is the fallback.
var Supported = []string{"en", "de"}

// Message IDs. Dialog reasons complete the sentence "“sshvault” wants to …" (infinitive).
const (
	CreateKey       = "create-key"
	ImportKey       = "import-key"
	RemoveKey       = "remove-key"
	VerifyVault     = "verify-vault"
	ShowHosts       = "show-hosts"
	ChangeHosts     = "change-hosts"
	RenameKey       = "rename-key" // old name, new name
	UpdateSSHConf   = "update-ssh-config"
	ShowPubkey      = "show-pubkey"
	ExportKey       = "export-key"
	ExportPlain     = "export-key-plain"
	PairDevice      = "pair-device"
	CheckPaired     = "check-paired"
	SetupRecovery   = "setup-recovery"
	RemoveDevice    = "remove-device"
	RotateKey       = "rotate"
	CheckRotated    = "check-rotated"
	UnlockForSSH    = "unlock-for-ssh"
	UseKey          = "use-key"           // key, target, program
	UnlockAnd       = "unlock-and"        // a UseKey text
	UnknownHost     = "unknown-host"      // target in UseKey
	HostFP          = "host-fp"           // target in UseKey: short fingerprint
	NoteUnlocked    = "note-unlocked"     // notification
	NoteLocked      = "note-locked"       // notification
	NoteSigned      = "note-signed"       // notification: key, target, program
	NoteUnknownHst  = "note-unknown-host" // target in NoteSigned
	NoteExported    = "note-exported"     // notification: key
	NoteExportedPl  = "note-exported-plain"
	RequestedBy     = "requested-by" // dialog text, requesting program
	ReplaceRecov    = "replace-recovery"
	ResetDevice     = "reset-device"
	NotePaired      = "note-paired" // notification: device
	NoteRecovery    = "note-recovery"
	NoteRecovRepl   = "note-recovery-replaced"
	NoteRotated     = "note-rotated"
	NoteDeviceRm    = "note-device-removed" // notification: device
	NoteReset       = "note-reset"
	NoteLogClear    = "note-log-cleared"
	NoteTest        = "note-test"
	AllowUntilLock  = "allow-until-lock"   // dialog: tool, key, host of one rule
	AllowUntilLockN = "allow-until-lock-n" // dialog: number of rules
	NoteUntilLock   = "note-until-lock"    // notification: tool, key, host of one rule
	NoteUntilLockN  = "note-until-lock-n"  // notification: number of rules
	RuleAnyProgram  = "rule-any-program"   // tool of a rule without app and program (dialog)
	NoteAnyProgram  = "note-any-program"   // the same in a notification
	RuleTheKey      = "rule-the-key"       // key of a rule: name
	RuleAnyKey      = "rule-any-key"
	RuleAnyHost     = "rule-any-host"
	OfferMinutes    = "offer-minutes" // buttons of a signature notification
	OfferUntilLock  = "offer-until-lock"
	OfferCustomize  = "offer-customize"
	NoteOfferFailed = "note-offer-failed" // notification
)

var catalog = map[string]map[string]string{
	"en": {
		CreateKey:       "create a new key “%s” in the vault",
		ImportKey:       "import the key “%s” into the vault",
		RemoveKey:       "remove the key “%s” from the vault",
		VerifyVault:     "verify the vault",
		ShowHosts:       "show the hosts of the key “%s”",
		ChangeHosts:     "change the hosts of the key “%s”",
		RenameKey:       "rename the key “%s” to “%s”",
		UpdateSSHConf:   "update the ssh config from the vault",
		ShowPubkey:      "show the verified public key “%s”",
		ExportKey:       "export the private key “%s” to a file",
		ExportPlain:     "export the private key “%s” unencrypted to a file",
		PairDevice:      "pair the device “%s” with the vault",
		CheckPaired:     "check the newly paired vault",
		SetupRecovery:   "set up a recovery passphrase",
		RemoveDevice:    "remove the device “%s” from the vault",
		RotateKey:       "rotate the vault key",
		CheckRotated:    "check the rotated vault",
		UnlockForSSH:    "unlock the vault for SSH",
		UseKey:          "use the key “%s” for %s from %s",
		UnlockAnd:       "unlock the SSH vault and %s",
		UnknownHost:     "an unknown host",
		HostFP:          "host %s",
		NoteUnlocked:    "SSH vault unlocked – it stays open until the screen locks",
		NoteLocked:      "SSH vault locked",
		NoteSigned:      "%s → %s (%s)",
		NoteUnknownHst:  "unknown host",
		NoteExported:    "Private key %s exported, encrypted with your passphrase",
		NoteExportedPl:  "Private key %s exported UNENCRYPTED",
		RequestedBy:     "%s (requested by %s)",
		ReplaceRecov:    "replace the recovery passphrase",
		ResetDevice:     "delete this Mac's device key and leave the vault",
		NotePaired:      "Mac %s can now open the vault",
		NoteRecovery:    "Recovery passphrase set up",
		NoteRecovRepl:   "Recovery passphrase replaced",
		NoteRotated:     "Vault key rotated",
		NoteDeviceRm:    "Mac %s removed from the vault",
		NoteReset:       "sshvault was reset on this Mac",
		NoteLogClear:    "Activity log cleared",
		AllowUntilLock:  "allow %s to use %s for %s without asking again until the screen locks",
		AllowUntilLockN: "allow %d tools to sign without asking again until the screen locks",
		NoteUntilLock:   "%s may use %s for %s without asking again until the screen locks",
		NoteUntilLockN:  "%d tools may sign without asking again until the screen locks",
		RuleAnyProgram:  "any program",
		NoteAnyProgram:  "Any program",
		RuleTheKey:      "the key “%s”",
		RuleAnyKey:      "any key",
		RuleAnyHost:     "any host",
		OfferMinutes:    "From Now On: Remember for 15 Minutes",
		OfferUntilLock:  "From Now On: Until the Screen Locks",
		OfferCustomize:  "Customize…",
		NoteOfferFailed: "The approval was not saved. Try again in the app under Activity.",
		NoteTest:        "Notifications work. This one disappears again in a few seconds.",
	},
	"de": {
		CreateKey:       "einen neuen Schlüssel „%s“ im Tresor anlegen",
		ImportKey:       "den Schlüssel „%s“ in den Tresor importieren",
		RemoveKey:       "den Schlüssel „%s“ aus dem Tresor entfernen",
		VerifyVault:     "den Tresor prüfen",
		ShowHosts:       "die Hosts des Schlüssels „%s“ anzeigen",
		ChangeHosts:     "die Hosts des Schlüssels „%s“ ändern",
		RenameKey:       "den Schlüssel „%s“ in „%s“ umbenennen",
		UpdateSSHConf:   "die SSH-Konfiguration aus dem Tresor aktualisieren",
		ShowPubkey:      "den geprüften öffentlichen Schlüssel „%s“ anzeigen",
		ExportKey:       "den privaten Schlüssel „%s“ in eine Datei exportieren",
		ExportPlain:     "den privaten Schlüssel „%s“ unverschlüsselt in eine Datei exportieren",
		PairDevice:      "das Gerät „%s“ mit dem Tresor koppeln",
		CheckPaired:     "den neu gekoppelten Tresor prüfen",
		SetupRecovery:   "eine Wiederherstellungs-Passphrase einrichten",
		RemoveDevice:    "das Gerät „%s“ aus dem Tresor entfernen",
		RotateKey:       "den Tresorschlüssel erneuern",
		CheckRotated:    "den erneuerten Tresor prüfen",
		UnlockForSSH:    "den Tresor für SSH entsperren",
		UseKey:          "den Schlüssel „%s“ für %s aus %s verwenden",
		UnlockAnd:       "den SSH-Tresor entsperren und %s",
		UnknownHost:     "einen unbekannten Host",
		HostFP:          "Host %s",
		NoteUnlocked:    "SSH-Tresor entsperrt – er bleibt offen, bis der Bildschirm gesperrt wird",
		NoteLocked:      "SSH-Tresor gesperrt",
		NoteSigned:      "%s → %s (%s)",
		NoteUnknownHst:  "unbekannter Host",
		NoteExported:    "Privater Schlüssel %s exportiert, mit deiner Passphrase verschlüsselt",
		NoteExportedPl:  "Privater Schlüssel %s UNVERSCHLÜSSELT exportiert",
		RequestedBy:     "%s (angefordert von %s)",
		ReplaceRecov:    "die Wiederherstellungs-Passphrase ersetzen",
		ResetDevice:     "den Geräteschlüssel dieses Macs löschen und den Tresor verlassen",
		NotePaired:      "Mac %s kann den Tresor jetzt öffnen",
		NoteRecovery:    "Wiederherstellungs-Passphrase eingerichtet",
		NoteRecovRepl:   "Wiederherstellungs-Passphrase ersetzt",
		NoteRotated:     "Tresorschlüssel erneuert",
		NoteDeviceRm:    "Mac %s aus dem Tresor entfernt",
		NoteReset:       "sshvault wurde auf diesem Mac zurückgesetzt",
		NoteLogClear:    "Aktivitätsprotokoll gelöscht",
		AllowUntilLock:  "%s erlauben, %s für %s bis zur Bildschirmsperre ohne erneute Nachfrage zu nutzen",
		AllowUntilLockN: "%d Werkzeugen erlauben, bis zur Bildschirmsperre ohne erneute Nachfrage zu signieren",
		NoteUntilLock:   "%s darf %s für %s bis zur Bildschirmsperre ohne erneute Nachfrage nutzen",
		NoteUntilLockN:  "%d Werkzeuge dürfen bis zur Bildschirmsperre ohne erneute Nachfrage signieren",
		RuleAnyProgram:  "jedem Programm",
		NoteAnyProgram:  "Jedes Programm",
		RuleTheKey:      "den Schlüssel „%s“",
		RuleAnyKey:      "jeden Schlüssel",
		RuleAnyHost:     "jeden Host",
		OfferMinutes:    "Künftig 15 Minuten merken",
		OfferUntilLock:  "Künftig bis zur Bildschirmsperre merken",
		OfferCustomize:  "Anpassen …",
		NoteOfferFailed: "Die Freigabe wurde nicht gespeichert. Versuche es in der App unter Aktivität.",
		NoteTest:        "Mitteilungen funktionieren. Diese verschwindet in ein paar Sekunden wieder.",
	},
}

// T formats message id in lang; unknown languages and missing texts fall back to English.
func T(lang, id string, args ...any) string {
	format, ok := catalog[lang][id]
	if !ok {
		format, ok = catalog["en"][id]
	}
	if !ok {
		return id
	}
	return fmt.Sprintf(format, args...)
}

var (
	detectOnce sync.Once
	detected   string
)

// Detect returns the language for dialogs and notifications: $SSHVAULT_LANG if set, otherwise
// macOS' first preferred language (AppleLanguages) if supported, else English. Cached; the
// override is read every time so that tests can set it.
func Detect() string {
	if l := os.Getenv("SSHVAULT_LANG"); l != "" {
		return supported(strings.ToLower(l))
	}
	detectOnce.Do(func() {
		out, _ := exec.Command("/usr/bin/defaults", "read", "-g", "AppleLanguages").Output()
		detected = pick(string(out))
	})
	return detected
}

var langItem = regexp.MustCompile(`"?([A-Za-z]{2,3})(?:[-_][A-Za-z0-9-]+)?"?\s*,?\s*$`)

// pick reads the output of `defaults read -g AppleLanguages`, e.g. ("de-DE", "en-DE"). Only the
// first language counts: macOS frames the dialog in it, and if sshvault does not speak it,
// English is the better fallback than a third language.
func pick(out string) string {
	for _, line := range strings.Split(out, "\n") {
		m := langItem.FindStringSubmatch(strings.TrimSpace(line))
		if m == nil {
			continue
		}
		return supported(strings.ToLower(m[1]))
	}
	return "en"
}

func supported(l string) string {
	base, _, _ := strings.Cut(strings.ReplaceAll(l, "_", "-"), "-")
	for _, s := range Supported {
		if s == base {
			return s
		}
	}
	return "en"
}
