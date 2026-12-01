package approve

import (
	"context"
	"log/slog"
	"time"
)

// LockWatcher keeps `sshvault-se watch` running. On screen lock, screen saver, sleep
// and user switch it calls OnLock (drop approvals and the vault key). If the helper is not
// running, the agent is in safe mode (SetDegraded): without the lock watcher it remembers
// no approvals until the helper reports “ready” again.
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
				w.Log.Debug("lock watcher active")
			case "unlocked":
			default:
				w.Log.Info("locked: approvals and vault key dropped", "event", ev)
				w.OnLock()
			}
		})
		w.SetDegraded(true)
		w.OnLock()
		if ctx.Err() != nil {
			return
		}
		w.Log.Warn("lock watcher stopped, safe mode until restart", "err", err)
		select {
		case <-ctx.Done():
			return
		case <-time.After(w.Backoff):
		}
	}
}
