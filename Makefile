MODULE := github.com/Asutorufa/yuhaiin

BUILD_COMMIT  := $(shell git rev-parse --short HEAD)
BUILD_VERSION := $(shell git describe --tags)
ifneq ($(RELEASE_VERSION),)
BUILD_VERSION := $(RELEASE_VERSION)
endif
ifeq ($(OS),Windows_NT)
	BUILD_ARCH	:= Windows_NT
	BUILD_TIME	:= $(shell powershell Get-Date)
else
	BUILD_ARCH	:= $(shell uname -a)
	BUILD_TIME	:= $(shell date)
endif

GOOS ?= $(shell go env GOOS)
GOARCH ?= $(shell go env GOARCH)
SQLITE_PUREGO_TARGETS = linux/amd64 linux/arm64 darwin/amd64 darwin/arm64 windows/amd64 windows/arm64 freebsd/amd64
CGO_ENABLED ?= $(if $(filter $(GOOS)/$(GOARCH),$(SQLITE_PUREGO_TARGETS)),0,1)
STATIC_LINK ?= 0

GO=$(shell command -v go | head -n1)
GO_MOBILE=$(shell command -v gomobile | head -n1)

GO_LDFLAGS= -s -w -buildid=
GO_LDFLAGS += -X "$(MODULE)/internal/version.Version=$(BUILD_VERSION)"
GO_LDFLAGS += -X "$(MODULE)/internal/version.GitCommit=$(BUILD_COMMIT)"
GO_LDFLAGS += -X "$(MODULE)/internal/version.BuildArch=$(BUILD_ARCH)"
GO_LDFLAGS += -X "$(MODULE)/internal/version.ReleaseArch=$(RELEASE_ARCH)"
GO_LDFLAGS += -X "$(MODULE)/internal/version.ReleaseChannel=$(RELEASE_CHANNEL)"
GO_LDFLAGS += -X "$(MODULE)/internal/version.ReleaseTimestamp=$(RELEASE_TIMESTAMP)"
GO_LDFLAGS += -X "$(MODULE)/internal/version.BuildTime=$(BUILD_TIME)"
ifeq ($(STATIC_LINK),1)
GO_LDFLAGS += -linkmode external -extldflags "-static"
endif

GO_GCFLAGS ?=
# GO_GCFLAGS= -m

GOHOSTOS := $(shell $(GO) env GOHOSTOS)
GOHOSTARCH := $(shell $(GO) env GOHOSTARCH)
# The host tag generator must run even when the release targets a higher CPU level.
GO_TAGS=$(shell GOOS=$(GOHOSTOS) GOARCH=$(GOHOSTARCH) GOAMD64=v1 $(GO) run ./tools/buildtags/...),stdlibjson,debug,fts5
ifneq ($(strip $(EXTRA_GO_TAGS)),)
GO_TAGS := $(GO_TAGS),$(EXTRA_GO_TAGS)
endif
GO_BUILD_ARGS=-ldflags='$(GO_LDFLAGS)' -gcflags='$(GO_GCFLAGS)' -tags='$(GO_TAGS)' -trimpath
GO_BUILD_CMD=CGO_ENABLED=$(CGO_ENABLED) $(GO) build $(GO_BUILD_ARGS)

GO_MOBILE_BIND_CMD=$(GO_MOBILE) bind $(GO_BUILD_ARGS)


# AMD64v3 https://github.com/golang/go/wiki/MinimumRequirements#amd64
LINUX_AMD64=GOOS=linux GOARCH=amd64
LINUX_AMD64v3=GOOS=linux GOARCH=amd64 GOAMD64=v3
DARWIN_AMD64=GOOS=darwin GOARCH=amd64
DARWIN_AMD64v3=GOOS=darwin GOARCH=amd64 GOAMD64=v3
WINDOWS_AMD64=GOOS=windows GOARCH=amd64
WINDOWS_AMD64v3=GOOS=windows GOARCH=amd64 GOAMD64=v3
LINUX_MIPSLE=GOOS=linux GOARCH=mipsle GOMIPS=softfloat
ANDROID_ARM64=GOOS=android GOARCH=arm64 CGO_ENABLED=1 CC=${ANDROID_NDK_HOME}/toolchains/llvm/prebuilt/linux-x86_64/bin/aarch64-linux-android21-clang
ANDROID_AMD64=GOOS=android GOARCH=amd64 CGO_ENABLED=1 CC=${ANDROID_NDK_HOME}/toolchains/llvm/prebuilt/linux-x86_64/bin/x86_64-linux-android21-clang

# Build one command so Go emits the executable even when it has internal subpackages.
YUHAIIN=-v ./cmd/yuhaiin
CLI=-v ./cmd/cli/...
DNSRELAY= -v ./cmd/dnsrelay/...

.PHONY: test
test:
	@echo "test"
	@echo ${GO_CMD}

.PHONY: vet
vet:
	$(GO) vet $(shell go list ./... | grep -v '/scripts/' | grep -v 'pkg/net/proxy/tun/tun2socket/checksum')

.PHONY: yuhaiin
yuhaiin:
	$(GO_BUILD_CMD) $(YUHAIIN)

.PHONY: yuubinsya-http2
yuubinsya-http2:
	$(GO_BUILD_CMD) -v -o yuubinsya ./example/yuubinsya/...

define build 
	$(eval ARGS := $(subst -, ,$@))
	$(eval OS := $(word 2, $(ARGS)))
	$(eval ARCH := $(word 3, $(ARGS)))
	$(eval MODE := $(word 4, $(ARGS)))
	$(if $(RELEASE_ARCH),,$(eval RELEASE_ARCH := $(word 3, $(ARGS))))

	$(if $(filter amd64v3, $(ARCH)),$(eval AMD64V := v3),)
	$(if $(filter amd64v3, $(ARCH)),$(eval ARCH := amd64),)
	$(if $(filter amd64v4, $(ARCH)),$(eval AMD64V := v4),)
	$(if $(filter amd64v4, $(ARCH)),$(eval ARCH := amd64),)
	$(if $(filter mipsle, $(ARCH)),$(eval MIPS := softfloat),)
	$(if $(filter lite, $(MODE)),$(eval SUFFIX := _lite),)
	$(if $(filter windows, $(OS)),$(if $(SUFFIX), $(eval SUFFIX := $(addsuffix .exe, $(SUFFIX))), $(eval SUFFIX := .exe)),)
	$(eval GOOS := $(OS))
	$(eval GOARCH := $(ARCH))
	$(eval BUILD_OUTPUT := yuhaiin_$(OS)_$(ARCH)$(AMD64V)$(SUFFIX))

	$(info OS: $(OS), ARCH: $(ARCH), MODE: $(if $(MODE),$(MODE),full), SUFFIX: $(SUFFIX))
endef

.PHONY: yuhaiin-%
yuhaiin-%:
	$(build)
	GOOS=$(OS) GOARCH=$(ARCH) GOMIPS=$(MIPS) GOAMD64=$(AMD64V) $(GO_BUILD_CMD) -o "$(BUILD_OUTPUT)" $(YUHAIIN)

	@set -e; if [ "$(OS)" = "darwin" ]; then \
		if [ -n "$(shell command -v codesign)" ]; then \
			echo "codesign found, signing..."; \
			codesign -s - --force --preserve-metadata=entitlements,requirements,flags,runtime "$(BUILD_OUTPUT)"; \
			codesign -dv --verbose=4 "$(BUILD_OUTPUT)"; \
		fi \
	fi

# Android core: cmd/androidlib built with -buildmode=c-shared, one libyuhaiin.so
# per ABI (JNI bridge included) plus the C header that defines the ABI. gomobile is not used.
# Needs ANDROID_NDK_HOME (r28+ links 16 KB aligned by default; the flag keeps
# older NDKs correct). Output: $(ANDROID_DIST)/<abi>/libyuhaiin.so
ANDROID_API ?= 24
ANDROID_DIST ?= dist/android
NDK_HOST_TAG ?= linux-x86_64
ANDROID_CLANG_DIR = $(ANDROID_NDK_HOME)/toolchains/llvm/prebuilt/$(NDK_HOST_TAG)/bin
ANDROID_SO_LDFLAGS = $(GO_LDFLAGS) -extldflags=-Wl,-soname,libyuhaiin.so
ANDROID_SO_BUILD = CGO_ENABLED=1 CGO_LDFLAGS="-Wl,-z,max-page-size=16384" $(GO) build -buildmode=c-shared -trimpath \
	-ldflags='$(ANDROID_SO_LDFLAGS)' -gcflags='$(GO_GCFLAGS)' -tags='$(GO_TAGS)'

.PHONY: yuhaiin_android_so
yuhaiin_android_so:
	@test -n "$(ANDROID_NDK_HOME)" || { echo "ANDROID_NDK_HOME is not set"; exit 1; }
	mkdir -p $(ANDROID_DIST)/arm64-v8a $(ANDROID_DIST)/x86_64
	GOOS=android GOARCH=arm64 CC=$(ANDROID_CLANG_DIR)/aarch64-linux-android$(ANDROID_API)-clang \
		$(ANDROID_SO_BUILD) -o $(ANDROID_DIST)/arm64-v8a/libyuhaiin.so ./cmd/androidlib
	GOOS=android GOARCH=amd64 CC=$(ANDROID_CLANG_DIR)/x86_64-linux-android$(ANDROID_API)-clang \
		$(ANDROID_SO_BUILD) -o $(ANDROID_DIST)/x86_64/libyuhaiin.so ./cmd/androidlib
	cp cmd/androidlib/yuhaiin_abi.h $(ANDROID_DIST)/yuhaiin_abi.h
	rm -f $(ANDROID_DIST)/*/libyuhaiin.h

# C conformance test of the ABI on the host (cgo and a C compiler required).
.PHONY: test_android_abi
test_android_abi:
	cmd/androidlib/abi_test.sh

# sudo Xcode-select --switch /Applications/Xcode.app/Contents/Developer/
.PHONY: yuhaiin_macos
yuhaiin_macos:
	$(GO_MOBILE_BIND_CMD) -target="macos" -o yuhaiin.xcframework -v ./cmd/macos/

.PHONY: license
GO_LICENSE_TAGS=android,cgo,darwin,freebsd,ios,js,linux,openbsd,wasm,windows,$(GO_TAGS)
license:
	GOFLAGS="-tags=$(GO_LICENSE_TAGS)" go-licenses report github.com/Asutorufa/yuhaiin/cmd/yuhaiin > licenses/yuhaiin.md --template .github/licenses.tmpl
	GOFLAGS="-tags=$(GO_LICENSE_TAGS)" go-licenses report github.com/Asutorufa/yuhaiin/cmd/android > licenses/android.md --template .github/licenses.tmpl

.PHONY: install
install: build cli
	install -s -b -v -m 644 yuhaiin ${HOME}/.local/bin/yuhaiin
	install -b -v -m 644 scripts/systemd/yuhaiin.service ${HOME}/.config/systemd/user/yuhaiin.service
	echo "add ${HOME}/.local/bin to PATH env"

.PHONY: gofmt
gofmt: ## Verify the source code gofmt
	find . -name '*.go' -type f \
		-not \( \
			-name '.golangci.yml' -o \
			-name 'Makefile' -o \
			-path './vendor/*' -prune -o \
			-path './contrib/*' -prune \
			-path './pkg/sysproxy/dll_windows/*' \
		\) -exec gofmt -d -e -s -w {} \+
	git diff --exit-code
