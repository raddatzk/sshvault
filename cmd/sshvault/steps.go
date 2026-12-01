package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"

	"sshvault/internal/vault"
)

// Interactive commands (pair, pair approve, rebind, recovery setup, recover, rotate) talk to a
// person through an interaction: the terminal, or with --steps the app (M6.3). In steps mode each
// step is one JSON line on stdout and each answer one line on stdin:
//
//	{"step":"show","kind":"pairing-code","value":"…"}            display only
//	{"step":"confirm","kind":"fingerprint","value":"…","text":"…"} answer "yes" or anything else
//	{"step":"secret","kind":"recovery-passphrase"}               answer: the secret (one line)
//	{"step":"show-secret","kind":"recovery-passphrase","value":"…"} shown once, then a "secret" step to type it back
//	{"step":"waiting","text":"…"}                                 display only
//	{"step":"done","kind":"…","value":"…"}                        success; exit code 0 follows
//
// Errors end the command with a message on stderr and exit code 1. Normal output goes to stderr
// in steps mode, so stdout carries only steps. Secrets are never echoed.
type interaction interface {
	show(kind, value, terminal string)
	confirm(kind, value, question string) bool
	secret(kind, prompt string) ([]byte, error)
	showSecret(kind, value, terminal string)
	waiting(text string)
	done(kind, value string)
}

// stepsFlag registers --steps; call useSteps after parsing.
func stepsFlag(fs *flag.FlagSet) *bool {
	return fs.Bool("steps", false, "drive this command from the app: JSON steps on stdout, answers on stdin")
}

var (
	ui      interaction = terminalIO{}
	uiMutex sync.Mutex
)

// useSteps switches to steps mode: stdout carries only steps, everything else goes to stderr.
func useSteps(on bool) {
	if !on {
		return
	}
	uiMutex.Lock()
	defer uiMutex.Unlock()
	ui = &stepIO{out: os.Stdout, in: stdinReader}
	os.Stdout = os.Stderr
}

// --- terminal

type terminalIO struct{}

func (terminalIO) show(_, _, terminal string)       { fmt.Print(terminal) }
func (terminalIO) showSecret(_, _, terminal string) { fmt.Print(terminal) }
func (terminalIO) waiting(text string)              { fmt.Println(text) }
func (terminalIO) done(string, string)              {}
func (terminalIO) confirm(_, _, question string) bool {
	return confirm(question)
}
func (terminalIO) secret(_, prompt string) ([]byte, error) { return readLine(prompt, true) }

// --- steps

type stepIO struct {
	out io.Writer
	in  *bufio.Reader
	mu  sync.Mutex
}

type step struct {
	Step  string `json:"step"`
	Kind  string `json:"kind,omitempty"`
	Value string `json:"value,omitempty"`
	Text  string `json:"text,omitempty"`
}

func (s *stepIO) emit(st step) {
	s.mu.Lock()
	defer s.mu.Unlock()
	raw, _ := json.Marshal(st)
	s.out.Write(append(raw, '\n'))
}

func (s *stepIO) answer() ([]byte, error) {
	line, err := s.in.ReadBytes('\n')
	if err != nil && (len(line) == 0 || !errors.Is(err, io.EOF)) {
		return nil, errors.New("sshvault: no answer from the app")
	}
	out := []byte(strings.TrimRight(string(line), "\r\n"))
	clear(line)
	return out, nil
}

func (s *stepIO) show(kind, value, _ string) { s.emit(step{Step: "show", Kind: kind, Value: value}) }
func (s *stepIO) showSecret(kind, value, _ string) {
	s.emit(step{Step: "show-secret", Kind: kind, Value: value})
}
func (s *stepIO) waiting(text string)     { s.emit(step{Step: "waiting", Text: text}) }
func (s *stepIO) done(kind, value string) { s.emit(step{Step: "done", Kind: kind, Value: value}) }

func (s *stepIO) confirm(kind, value, question string) bool {
	s.emit(step{Step: "confirm", Kind: kind, Value: value, Text: question})
	a, err := s.answer()
	return err == nil && strings.EqualFold(string(a), "yes")
}

func (s *stepIO) secret(kind, _ string) ([]byte, error) {
	s.emit(step{Step: "secret", Kind: kind})
	return s.answer()
}

// --- shared steps

// newRecoveryPassphrase creates a recovery passphrase, shows it once and has it typed back.
func newRecoveryPassphrase(io interaction, intro string) ([]byte, error) {
	pass := vault.NewRecoveryPassphrase()
	io.showSecret("recovery-passphrase", pass, fmt.Sprintf(`%s recovery passphrase (shown only now):

    %s

With it, a new Mac gets to all keys without a paired device. Store it where you will
find it in an emergency and nobody else will: paper in a safe, Apple Passwords, or both.
Not in the same iCloud account as the vault if you want to guard against a compromised
Apple Account.

`, intro, pass))
	typed, err := io.secret("recovery-passphrase-repeat", "Type it back to confirm: ")
	if err != nil {
		return nil, err
	}
	got, err := vault.NormalizePassphrase(string(typed))
	clear(typed)
	want, _ := vault.NormalizePassphrase(pass)
	if err != nil || string(got) != string(want) {
		clear(got)
		clear(want)
		return nil, errors.New("sshvault: does not match – nothing changed")
	}
	clear(got)
	return want, nil
}
