package approve

import (
	"context"
	"log/slog"
	"time"
)

// LockWatcher hält `sshvault-se watch` am Laufen. Bei Sperre, Bildschirmschoner, Ruhezustand
// und Benutzerwechsel ruft er OnLock (Freigaben und Vault Key verwerfen). Läuft der Helfer
// nicht, ist der Agent im sicheren Modus (SetDegraded): Ohne Sperr-Überwachung merkt er sich
// keine Freigaben, bis der Helfer wieder „ready“ meldet.
type LockWatcher struct {
	Start       func(ctx context.Context, events func(string)) error
	OnLock      func()
	SetDegraded func(bool)
	Log         *slog.Logger
	Backoff     time.Duration
}

func (w *LockWatcher) Run(ctx context.Context) {
	for {
		w.SetDegraded(true)
		err := w.Start(ctx, func(ev string) {
			switch ev {
			case "ready":
				w.SetDegraded(false)
				w.Log.Debug("Sperr-Überwachung aktiv")
			case "unlocked":
			default:
				w.Log.Info("gesperrt: Freigaben und Vault Key verworfen", "ereignis", ev)
				w.OnLock()
			}
		})
		w.SetDegraded(true)
		w.OnLock()
		if ctx.Err() != nil {
			return
		}
		w.Log.Warn("Sperr-Überwachung beendet, sicherer Modus bis zum Neustart", "err", err)
		select {
		case <-ctx.Done():
			return
		case <-time.After(w.Backoff):
		}
	}
}
