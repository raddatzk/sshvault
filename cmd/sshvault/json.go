package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
	"text/tabwriter"

	"golang.org/x/crypto/ssh"

	"sshvault/internal/approve"
	"sshvault/internal/control"
	"sshvault/internal/vault"
)

// Machine-readable output for the app (DESIGN.md, M6 "Architecture"). The field names are an
// interface: json_test.go pins them.

type keyJSON struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	Comment     string   `json:"comment"`
	Type        string   `json:"type"`
	Fingerprint string   `json:"fingerprint"`
	PublicKey   string   `json:"public_key"` // authorized_keys line with comment
	Created     string   `json:"created"`
	Hosts       []string `json:"hosts"` // [] = any host
	// A list in host order rather than an object: host names are data, not field names
	// (the app's snake_case key conversion would otherwise rewrite them).
	Aliases []aliasJSON `json:"aliases,omitempty"`
}

func toKeyJSON(i vault.Info) keyJSON {
	line := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(i.PublicKey)))
	if i.Comment != "" {
		line += " " + i.Comment
	}
	hosts := i.Hosts
	if hosts == nil {
		hosts = []string{}
	}
	return keyJSON{
		ID: i.ID, Name: i.Name, Comment: i.Comment, Type: i.PublicKey.Type(),
		Fingerprint: ssh.FingerprintSHA256(i.PublicKey), PublicKey: line, Created: i.Created,
		Hosts: hosts, Aliases: aliasesJSON(i),
	}
}

type aliasJSON struct {
	Host    string   `json:"host"`
	Aliases []string `json:"aliases"`
}

func aliasesJSON(i vault.Info) []aliasJSON {
	var out []aliasJSON
	for _, h := range i.Hosts {
		if a := i.Aliases[h]; len(a) > 0 {
			out = append(out, aliasJSON{Host: h, Aliases: a})
		}
	}
	return out
}

type deviceJSON struct {
	ID    string `json:"id"`
	Name  string `json:"name"`
	Added string `json:"added,omitempty"`
	This  bool   `json:"this"` // this Mac
}

type statusJSON struct {
	Vault           string         `json:"vault"`
	VaultExists     bool           `json:"vault_exists"` // a vault is in the vault folder (maybe not yet joined)
	Bound           bool           `json:"bound"`        // this Mac is set up and bound; false: the rest is mostly empty
	Device          deviceJSON     `json:"device"`
	Binding         string         `json:"binding"` // vault fingerprint; "" = not bound
	Keys            int            `json:"keys"`
	Recovery        bool           `json:"recovery"`
	Devices         []deviceJSON   `json:"devices"`
	PairingRequests []pairingJSON  `json:"pairing_requests"` // open requests of new Macs (unverified until approved)
	SSHConfig       sshConfigJSON  `json:"ssh_config"`
	Agent           *control.State `json:"agent"` // null = agent not running
}

// sshConfigJSON: the generated ~/.ssh/sshvault/config and whether ~/.ssh/config includes it.
type sshConfigJSON struct {
	File     string `json:"file"`
	Exists   bool   `json:"exists"`
	Included bool   `json:"included"`
}

type pairingJSON struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Created string `json:"created"`
	Code    string `json:"code"` // pairing code, to compare with the new Mac
}

func printJSON(v any) error {
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

// printLog prints sign.log entries as a table.
func printLog(w io.Writer, lines []approve.LogLine) {
	if len(lines) == 0 {
		fmt.Fprintln(w, "(no entries in the signature log)")
		return
	}
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "TIME\tRESULT\tKEY\tHOST\tPROGRAM\tNOTE")
	for _, l := range lines {
		host := l.Host
		if host == "" && l.HostFP != "" {
			host = l.HostFP
			if len(host) > 18 {
				host = host[:18] + "…"
			}
		}
		if l.User != "" && host != "" {
			host = l.User + "@" + host
		}
		program := l.Program
		if l.App != "" && l.App != program {
			program += " (" + l.App + ")"
		}
		t := strings.Replace(l.Time, "T", " ", 1)
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\n", t, l.Result, l.Key, host, program, l.Error)
	}
	tw.Flush()
}
