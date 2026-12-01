// sshvault – SSH-Agent mit iCloud-Tresor (DESIGN.md).
//
// M1: `sshvault agent --key PATH` stellt einen OpenSSH-Schlüssel aus einer Datei über den
// Agent-Socket bereit. Ohne Tresor und ohne Touch ID; das kommt in M2 und M3.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	stdlog "log"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"

	"golang.org/x/crypto/ssh"
	"golang.org/x/term"

	"sshvault/internal/agent"
	"sshvault/internal/server"
)

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	switch os.Args[1] {
	case "agent":
		if err := runAgent(os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
	default:
		usage()
	}
}

func usage() {
	fmt.Fprint(os.Stderr, `sshvault – SSH-Agent mit iCloud-Tresor

  sshvault agent --key PATH [--socket PATH] [-v]
      Agent starten (M1: ein Schlüssel aus einer OpenSSH-Datei, Passphrase wird abgefragt)

Einbinden in ~/.ssh/config (SSH_AUTH_SOCK bleibt unverändert):
  Host *
    IdentityAgent "~/Library/Application Support/sshvault/agent.sock"
`)
	os.Exit(2)
}

func defaultSocket() string {
	home, err := os.UserHomeDir()
	if err != nil {
		return "agent.sock"
	}
	return filepath.Join(home, "Library", "Application Support", "sshvault", "agent.sock")
}

func runAgent(args []string) error {
	fs := flag.NewFlagSet("agent", flag.ExitOnError)
	keyPath := fs.String("key", "", "OpenSSH-Schlüsseldatei (privat)")
	socket := fs.String("socket", defaultSocket(), "Pfad des Agent-Sockets")
	verbose := fs.Bool("v", false, "auch List und Erweiterungen protokollieren")
	fs.Parse(args)
	if *keyPath == "" {
		usage()
	}

	level := slog.LevelInfo
	if *verbose {
		level = slog.LevelDebug
	}
	log := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: level}))
	// x/crypto/ssh/agent schreibt abgelehnte Anfragen zusätzlich ins Standard-Log;
	// das protokolliert die Session schon selbst.
	stdlog.SetOutput(io.Discard)

	signer, comment, err := loadKey(*keyPath)
	if err != nil {
		return err
	}
	keys := agent.NewMemoryKeys()
	keys.Add(signer, comment)

	l, err := server.Listen(*socket)
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go func() {
		<-ctx.Done()
		l.Close()
	}()

	log.Info("bereit", "socket", *socket, "key", ssh.FingerprintSHA256(signer.PublicKey()), "comment", comment)
	srv := &server.Server{Agent: agent.New(keys, agent.AllowAll{}, log), Log: log}
	err = srv.Serve(l)
	log.Info("beendet")
	return err
}

// loadKey liest einen OpenSSH-Schlüssel; ist er verschlüsselt, wird die Passphrase
// ohne Echo vom Terminal gelesen. Kommentar aus PATH.pub, sonst der Dateiname.
func loadKey(path string) (ssh.Signer, string, error) {
	pem, err := os.ReadFile(path)
	if err != nil {
		return nil, "", err
	}
	raw, err := ssh.ParseRawPrivateKey(pem)
	var missing *ssh.PassphraseMissingError
	if errors.As(err, &missing) {
		raw, err = parseWithPassphrase(path, pem)
	}
	if err != nil {
		return nil, "", fmt.Errorf("sshvault: %s: %w", path, err)
	}
	signer, err := ssh.NewSignerFromKey(raw)
	if err != nil {
		return nil, "", err
	}
	comment := filepath.Base(path)
	if pub, err := os.ReadFile(path + ".pub"); err == nil {
		if f := strings.Fields(string(pub)); len(f) >= 3 {
			comment = strings.Join(f[2:], " ")
		}
	}
	return signer, comment, nil
}

func parseWithPassphrase(path string, pem []byte) (any, error) {
	tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		return nil, fmt.Errorf("Schlüssel ist verschlüsselt, aber kein Terminal für die Passphrase: %w", err)
	}
	defer tty.Close()
	fmt.Fprintf(tty, "Passphrase für %s: ", path)
	pass, err := term.ReadPassword(int(tty.Fd()))
	fmt.Fprintln(tty)
	if err != nil {
		return nil, err
	}
	defer clear(pass)
	return ssh.ParseRawPrivateKeyWithPassphrase(pem, pass)
}
