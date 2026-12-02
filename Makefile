# Build sshvault: Go CLI/agent and Swift helper side by side in bin/.
# Both are signed ad hoc with Hardened Runtime, without entitlements (M0): without
# get-task-allow, no other process of the user can read the agent's memory.

VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)

.PHONY: build test test-hw install clean

build:
	go build -ldflags "-X main.version=$(VERSION) $(GOLDFLAGS)" -o bin/sshvault ./cmd/sshvault
	codesign --force --sign - --options runtime --identifier sshvault bin/sshvault
	swift build -c release --package-path se
	mkdir -p bin
	/bin/cp -f se/.build/release/sshvault-se bin/sshvault-se
	codesign --force --sign - --options runtime --identifier sshvault-se bin/sshvault-se

# Without Secure Enclave and Touch ID.
test:
	go vet ./...
	go test ./...
	swift test --package-path se
	app/l10n/check.sh

# With the real Secure Enclave (policy none, no dialog).
test-hw: build
	SSHVAULT_SE=$(CURDIR)/bin/sshvault-se go test -count=1 ./internal/enclave

# Programs to ~/Library/Application Support/sshvault/bin, LaunchAgent (if bound).
install:
	scripts/install.sh

clean:
	rm -rf bin se/.build
