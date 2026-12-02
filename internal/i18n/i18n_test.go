package i18n

import (
	"regexp"
	"sort"
	"strings"
	"testing"
)

func TestPickLanguage(t *testing.T) {
	for out, want := range map[string]string{
		"(\n    \"de-DE\",\n    \"en-DE\"\n)\n": "de",
		"(\n    \"fr-FR\",\n    \"de-DE\"\n)\n": "en", // macOS frames the dialog in French: English fits better than German
		"(\n    \"en-GB\"\n)\n":                 "en",
		"(\n    \"ja-JP\"\n)\n":                 "en", // unsupported: English
		"":                                      "en",
		"(\n    de\n)\n":                        "de", // unquoted
	} {
		if got := pick(out); got != want {
			t.Errorf("%q: %s, want %s", out, got, want)
		}
	}
}

func TestOverride(t *testing.T) {
	t.Setenv("SSHVAULT_LANG", "de")
	if Detect() != "de" {
		t.Fatal("SSHVAULT_LANG=de not used")
	}
	t.Setenv("SSHVAULT_LANG", "xx")
	if Detect() != "en" {
		t.Fatal("unsupported override must fall back to English")
	}
}

func TestTranslate(t *testing.T) {
	if got := T("en", RemoveKey, "github"); got != "remove the key “github” from the vault" {
		t.Fatalf("en: %q", got)
	}
	if got := T("de", RemoveKey, "github"); got != "den Schlüssel „github“ aus dem Tresor entfernen" {
		t.Fatalf("de: %q", got)
	}
	if got := T("xx", RemoveKey, "github"); !strings.HasPrefix(got, "remove") {
		t.Fatalf("unknown language: %q", got)
	}
	if got := T("de", UseKey, "github", "git@github.com", "git (iTerm)"); got != "den Schlüssel „github“ für git@github.com aus git (iTerm) verwenden" {
		t.Fatalf("use key: %q", got)
	}
}

// Every message exists in every language with the same placeholders, so no translation can
// drop an argument (e.g. the key name in a Touch ID dialog).
func TestCatalogComplete(t *testing.T) {
	verbs := regexp.MustCompile(`%(\[\d+\])?[sd]`)
	placeholders := func(s string) string {
		var v []string
		for i, m := range verbs.FindAllString(s, -1) {
			if m == "%s" || m == "%d" {
				m = "%[" + string(rune('1'+i)) + "]" + m[1:]
			}
			v = append(v, m)
		}
		sort.Strings(v)
		return strings.Join(v, ",")
	}
	for id, en := range catalog["en"] {
		for _, lang := range Supported {
			tr, ok := catalog[lang][id]
			if !ok {
				t.Errorf("%s: %q missing", lang, id)
				continue
			}
			if placeholders(tr) != placeholders(en) {
				t.Errorf("%s %q: placeholders %s, English has %s", lang, id, placeholders(tr), placeholders(en))
			}
		}
	}
	for _, lang := range Supported {
		for id := range catalog[lang] {
			if _, ok := catalog["en"][id]; !ok {
				t.Errorf("%s: %q has no English text", lang, id)
			}
		}
	}
}
