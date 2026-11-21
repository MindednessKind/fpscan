# fpscan — 根构建入口
# 源码: src/    产物: dist/
# Windows 上用 mingw32-make；Go 不在 PATH 时: mingw32-make GO=D:/Tools/go/bin/go.exe

GO      ?= go
DIST    := dist
LDFLAGS := -s -w
GOFLAGS ?= -trimpath

ifeq ($(OS),Windows_NT)
BINEXT := .exe
else
BINEXT :=
endif

export CGO_ENABLED := 0

.PHONY: all build test cross windows windows-amd64 linux-amd64 linux-arm64 \
        linux-386 darwin-arm64 darwin-amd64

all: build

build:
	cd src && $(GO) build $(GOFLAGS) -ldflags "$(LDFLAGS)" -o ../$(DIST)/fpscan$(BINEXT) .

test:
	cd src && $(GO) test ./...

cross: windows-amd64 linux-amd64 linux-arm64 linux-386 darwin-arm64 darwin-amd64

windows: windows-amd64

windows-amd64: export GOOS := windows
windows-amd64: export GOARCH := amd64
windows-amd64:
	cd src && $(GO) build $(GOFLAGS) -ldflags "$(LDFLAGS)" -o ../$(DIST)/fpscan_windows_amd64.exe .

linux-amd64: export GOOS := linux
linux-amd64: export GOARCH := amd64
linux-amd64:
	cd src && $(GO) build $(GOFLAGS) -ldflags "$(LDFLAGS)" -o ../$(DIST)/fpscan_linux_amd64 .

linux-arm64: export GOOS := linux
linux-arm64: export GOARCH := arm64
linux-arm64:
	cd src && $(GO) build $(GOFLAGS) -ldflags "$(LDFLAGS)" -o ../$(DIST)/fpscan_linux_arm64 .

linux-386: export GOOS := linux
linux-386: export GOARCH := 386
linux-386:
	cd src && $(GO) build $(GOFLAGS) -ldflags "$(LDFLAGS)" -o ../$(DIST)/fpscan_linux_386 .

darwin-arm64: export GOOS := darwin
darwin-arm64: export GOARCH := arm64
darwin-arm64:
	cd src && $(GO) build $(GOFLAGS) -ldflags "$(LDFLAGS)" -o ../$(DIST)/fpscan_darwin_arm64 .

darwin-amd64: export GOOS := darwin
darwin-amd64: export GOARCH := amd64
darwin-amd64:
	cd src && $(GO) build $(GOFLAGS) -ldflags "$(LDFLAGS)" -o ../$(DIST)/fpscan_darwin_amd64 .
