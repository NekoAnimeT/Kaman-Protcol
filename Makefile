VERSION := 0.2.0
GO ?= go
LDFLAGS := -s -w

.PHONY: build test dist clean
build:
	mkdir -p bin
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 $(GO) build -trimpath -ldflags='$(LDFLAGS)' -o bin/kaman-linux-amd64 ./cmd/kaman
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 $(GO) build -trimpath -ldflags='$(LDFLAGS)' -o bin/kaman-linux-arm64 ./cmd/kaman

test:
	$(GO) vet ./...
	$(GO) test ./...

dist: build test
	mkdir -p dist/kaman-v$(VERSION)/bin dist/kaman-v$(VERSION)/scripts dist/kaman-v$(VERSION)/docs
	cp bin/kaman-linux-amd64 bin/kaman-linux-arm64 dist/kaman-v$(VERSION)/bin/
	cp install.sh uninstall.sh README.md LICENSE go.mod go.sum dist/kaman-v$(VERSION)/
	cp scripts/kamanctl.sh scripts/nat.sh dist/kaman-v$(VERSION)/scripts/
	cp docs/PROTOCOL-fa.md dist/kaman-v$(VERSION)/docs/
	cp -r cmd dist/kaman-v$(VERSION)/
	chmod +x dist/kaman-v$(VERSION)/install.sh dist/kaman-v$(VERSION)/uninstall.sh dist/kaman-v$(VERSION)/scripts/*.sh dist/kaman-v$(VERSION)/bin/*
	tar -czf dist/kaman-v$(VERSION).tar.gz -C dist kaman-v$(VERSION)
	sha256sum dist/kaman-v$(VERSION).tar.gz

clean:
	rm -rf bin dist
