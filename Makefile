# sshvault bauen: Go-CLI/Agent und Swift-Helfer nebeneinander in bin/.
# Der Helfer wird ad-hoc mit Hardened Runtime signiert, ohne Entitlements (M0).

.PHONY: build test test-hw clean

build:
	go build -o bin/sshvault ./cmd/sshvault
	swift build -c release --package-path se
	mkdir -p bin
	/bin/cp -f se/.build/release/sshvault-se bin/sshvault-se
	codesign --force --sign - --options runtime --identifier sshvault-se bin/sshvault-se

# Ohne Secure Enclave und Touch ID.
test:
	go vet ./...
	go test ./...
	swift test --package-path se

# Mit echter Secure Enclave (Policy none, kein Dialog).
test-hw: build
	SSHVAULT_SE=$(CURDIR)/bin/sshvault-se go test -count=1 ./internal/enclave

clean:
	rm -rf bin se/.build
