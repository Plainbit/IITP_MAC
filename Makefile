.PHONY: build clean install test gui-release gui-collect gui-analyze win-analyze

# The collector and the analyzer are separate binaries. The collector runs
# on the machine under examination and carries none of the parsing,
# scoring or reporting code; the analyzer runs where the examiner works and
# never touches the subject machine.
build:
	go build -o iitpmac-collect ./cmd/triagectl-collect
	go build -o iitpmac-analyze ./cmd/triagectl-analyze

release:
	go build -ldflags="-s -w" -o iitpmac-collect ./cmd/triagectl-collect
	go build -ldflags="-s -w" -o iitpmac-analyze ./cmd/triagectl-analyze
	strip iitpmac-collect iitpmac-analyze

# Minimum macOS version the GUI build must run on -- without this, Go/CGo's
# default MACOSX_DEPLOYMENT_TARGET is whatever macOS version the build
# machine itself is running, so a build made on a newer Mac can silently
# refuse to launch on an older one. Suspected (not yet independently
# confirmed via otool) contributor to a real "can't be opened" failure on a
# Ventura 13 test VM, where the build machine ran macOS 26 -- worth setting
# explicitly regardless, since it costs nothing and is exactly the kind of
# build-machine-specific default this project shouldn't depend on. Raise
# this only if the project's actual minimum supported macOS version changes.
MACOS_MIN_VERSION := 13.0

# Build the GUI (.app) as a universal binary (arm64 + x86_64, since Wails
# with no -platform flag only builds for the build machine's own
# architecture) targeting MACOS_MIN_VERSION. Must be run on a real Mac with
# Wails and Xcode command line tools installed -- this repo's Makefile is
# still usable from there even though day-to-day development happens
# elsewhere. Use this (not a plain `wails build`) for any copy meant to run
# on a Mac other than the one it was built on.
gui-release: gui-collect gui-analyze

gui-collect:
	cd cmd/triagectl-collect-gui && MACOSX_DEPLOYMENT_TARGET=$(MACOS_MIN_VERSION) wails build -platform darwin/universal

gui-analyze:
	cd cmd/triagectl-analyze-gui && MACOSX_DEPLOYMENT_TARGET=$(MACOS_MIN_VERSION) wails build -platform darwin/universal

# The analyzer for an examiner working on Windows -- the collector has no
# Windows build and should not have one.
#
# CGO_ENABLED=0 is not an optimization, it is the point: it selects the
# pure-Go SQLite driver (internal/sqlitedriver) so these run on a machine
# with no C toolchain and nothing installed. Built with cgo on a machine
# without gcc you get mattn/go-sqlite3's stub instead, which returns no
# error from sql.Open and then fails on the first query.
#
# No wails CLI needed: the frontend is embedded with //go:embed and Wails on
# Windows needs no cgo, so plain `go build` produces the .exe.
#
# -tags desktop,production is required, not optional. Without them Wails
# compiles its own stub and the program starts into a dialog reading
# "Wails applications will not build without the correct build tags" --
# it builds clean and fails at launch, which is only visible by running it.
# -H windowsgui keeps a console window from opening behind the app.
#
# These cross-build from a Mac as they are.
win-analyze:
	CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -ldflags="-s -w" \
		-o iitpmac-analyze.exe ./cmd/triagectl-analyze
	CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -tags desktop,production \
		-ldflags="-s -w -H windowsgui" -o IITP_MAC_Analyze.exe ./cmd/triagectl-analyze-gui

# Clean build artifacts
clean:
	rm -f iitpmac-collect iitpmac-analyze
	rm -rf triagectl-output/

# Install dependencies
install:
	go mod download

# Test (placeholder for when tests are added)
test:
	go test ./...

# List collectors
list: build
	./iitpmac-collect --list

# Show help
help:
	@echo "IITP_MAC Build System"
	@echo "========================"
	@echo "make build       - Build iitpmac-collect and iitpmac-analyze"
	@echo "make release     - Same, optimized and stripped"
	@echo "make gui-release - Build both .app bundles (Mac only)"
	@echo "make gui-collect - Build the collector .app only"
	@echo "make gui-analyze - Build the analyzer .app only"
	@echo "make clean       - Clean artifacts"
	@echo "make install     - Download dependencies"
	@echo "make list        - List available collectors"
	@echo "make gui-release - Build the GUI .app as a universal (arm64+x86_64) binary targeting macOS $(MACOS_MIN_VERSION)+ (run on a real Mac)"
