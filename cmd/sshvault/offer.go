package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"sshvault/internal/approve"
	"sshvault/internal/control"
	"sshvault/internal/enclave"
	"sshvault/internal/i18n"
)

// Approving a tool from the notification of a signature (DESIGN.md, "Approving from the
// notification"). The agent shows the notification through the helper, which reports the click;
// the rule is saved by the CLI, with the same checks and Touch ID dialog as from the app.

// offerNotice is how long a notification with buttons stays: long enough to open its options.
const offerNotice = 30 * time.Second

// Actions of the notification; the durations are values of sshvault config --allow.
const (
	offerMinutes   = "15m"
	offerUntilLock = "until-lock"
	offerCustomize = "customize"
)

type offers struct {
	env    *env
	lang   string
	log    *slog.Logger
	save   func(duration string, cr approve.Criteria) error
	open   func(cr approve.Criteria) error // the app's sheet
	failed func()                          // tells the user that the click changed nothing
	extend func(cr approve.Criteria)
}

// extend makes a saved rule count for the login of the notification.
func newOffers(e *env, hub *control.Hub, lang string, log *slog.Logger, extend func(approve.Criteria)) *offers {
	return &offers{env: e, lang: lang, log: log, save: saveOffer, extend: extend,
		open:   func(cr approve.Criteria) error { return openAllowSheet(hub, cr) },
		failed: func() { e.notify("sshvault", i18n.T(lang, i18n.NoteOfferFailed), false) }}
}

// show returns at once; the signature does not wait for the notification.
func (o *offers) show(title, text string, cr approve.Criteria) {
	go func() {
		click, err := o.env.helper.NotifyActions("", text, offerNotice, []enclave.Action{
			{ID: offerMinutes, Title: i18n.T(o.lang, i18n.OfferMinutes)},
			{ID: offerUntilLock, Title: i18n.T(o.lang, i18n.OfferUntilLock)},
			{ID: offerCustomize, Title: i18n.T(o.lang, i18n.OfferCustomize)},
		})
		switch {
		case errors.Is(err, enclave.ErrNotificationsOff):
		case err != nil:
			approve.NotifyMacOS(title, text) // ad-hoc builds: no buttons
		default:
			o.clicked(<-click, cr)
		}
	}()
}

func (o *offers) clicked(id string, cr approve.Criteria) {
	var err error
	switch id {
	case offerMinutes, offerUntilLock:
		if err = o.save(id, cr); err == nil {
			o.extend(cr)
		}
	case offerCustomize:
		err = o.open(cr)
	default:
		return // gone without a click
	}
	if err != nil {
		o.log.Warn("approval from the notification failed", "action", id, "rule", cr.ID(), "err", err)
		// The error comes from the CLI as text; a dialog the user cancelled needs no notice.
		if !strings.Contains(err.Error(), enclave.ErrCanceled.Error()) {
			o.failed()
		}
		return
	}
	o.log.Info("approval from the notification", "action", id, "rule", cr.ID())
}

// saveOffer runs sshvault config --allow, which asks for Touch ID for until-lock and makes this
// agent reload the config.
func saveOffer(duration string, cr approve.Criteria) error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	in, err := json.Marshal(cr)
	if err != nil {
		return err
	}
	cmd := exec.Command(exe, "config", "--allow", duration)
	cmd.Stdin = bytes.NewReader(in)
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("%w: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

// openAllowSheet asks the app over the events stream to show "Allow This Tool" for cr, and starts
// the app first if it does not follow the events. No URL scheme: a web page could open it.
func openAllowSheet(hub *control.Hub, cr approve.Criteria) error {
	if !hub.WaitForSubscriber(0) {
		exe, err := os.Executable()
		if err != nil {
			return err
		}
		if exe, err = filepath.EvalSymlinks(exe); err != nil {
			return err
		}
		app := appBundle(exe)
		if app == "" {
			return errors.New("the agent does not run from sshvault.app")
		}
		if err := exec.Command("/usr/bin/open", app).Run(); err != nil {
			return fmt.Errorf("open %s: %w", app, err)
		}
		if !hub.WaitForSubscriber(15 * time.Second) {
			return errors.New("the app did not connect")
		}
	}
	hub.Publish(control.Event{Type: "allow", Allow: &cr})
	return nil
}

// appBundle is the .app that contains exe in Contents/Helpers, or "".
func appBundle(exe string) string {
	app, ok := strings.CutSuffix(filepath.Dir(exe), "/Contents/Helpers")
	if !ok || !strings.HasSuffix(app, ".app") {
		return ""
	}
	return app
}

// allowRule is sshvault config --allow: one rule with the criteria from in.
func allowRule(e *env, duration string, in io.Reader) error {
	d, err := approve.ParseAllowFor(duration)
	if err != nil {
		return fmt.Errorf("sshvault config: %w", err)
	}
	dec := json.NewDecoder(io.LimitReader(in, 64*1024))
	dec.DisallowUnknownFields()
	var cr approve.Criteria
	if err := dec.Decode(&cr); err != nil {
		return fmt.Errorf("sshvault config: invalid JSON: %w", err)
	}
	cfg, err := approve.LoadConfig(e.configFile())
	if err != nil {
		return err
	}
	if err := cfg.Allow(cr, d); err != nil {
		return fmt.Errorf("sshvault config: %w", err)
	}
	return saveConfig(e, cfg, false, true)
}
