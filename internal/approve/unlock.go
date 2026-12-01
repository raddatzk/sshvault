package approve

// VaultNotices shows a short notification when the agent unlocks the vault and when a screen
// lock closes it again (config notify-unlock). It only sees the agent's own unlocks: a process
// that unwraps the vault key on its own does not trigger it (DESIGN.md, threat model).
type VaultNotices struct {
	Enabled bool
	Notify  func(title, text string)
}

func (n *VaultNotices) Unlocked() {
	if n.Enabled && n.Notify != nil {
		n.Notify("sshvault", "SSH vault unlocked – it stays open until the screen locks")
	}
}

// Locked is called on screen lock or sleep; wasUnlocked says whether the vault was open.
func (n *VaultNotices) Locked(wasUnlocked bool) {
	if n.Enabled && n.Notify != nil && wasUnlocked {
		n.Notify("sshvault", "SSH vault locked")
	}
}
