#!/usr/bin/env bash
set -euo pipefail

# Cross-builds one release target on Linux and verifies the result. Installs
# the pinned toolchain the target needs; the workflow provides the host packages
# (llvm for Windows inspection, clang and zstd for FreeBSD ARM64).
os="${1:?usage: build-release-target.sh OS ARCH OUTPUT_DIR}"
arch="${2:?usage: build-release-target.sh OS ARCH OUTPUT_DIR}"
output_dir="${3:?usage: build-release-target.sh OS ARCH OUTPUT_DIR}"
: "${RUNNER_TEMP:?RUNNER_TEMP must be set}"

compiler=""
case "$os/$arch" in
  linux/*-glibc) ;;
  linux/*) compiler=$(bash scripts/build/install-musl-toolchain.sh "$arch") ;;
  freebsd/arm64) compiler=$(bash scripts/build/install-freebsd-toolchain.sh "$arch") ;;
  openbsd/*) compiler=$(bash scripts/build/install-openbsd-toolchain.sh "$arch") ;;
esac
if [[ -n "$compiler" ]]; then export CC="$compiler"; fi

# Compilation/link qualification only: Linux cannot execute BSD binaries.
if [[ "$os" == openbsd || "$os/$arch" == freebsd/arm64 ]]; then
  goarch=amd64
  if [[ "$arch" == arm64 ]]; then goarch=arm64; fi
  for source in ./pkg/storage/sqlite ./pkg/net/dns/fakeip ./pkg/migrate; do
    test_binary="$RUNNER_TEMP/$(basename "$source")-$os-$goarch.test"
    GOOS="$os" GOARCH="$goarch" GOAMD64=v1 CGO_ENABLED=1 \
      go test -c -tags=sqlite_cgo -o "$test_binary" "$source"
    bash "scripts/build/check-$os-binary.sh" "$test_binary" "$goarch"
    rm "$test_binary"
  done
fi

# release.sh reports the path of the binary it names through GITHUB_OUTPUT.
result=$(mktemp "$RUNNER_TEMP/release-target.XXXXXX")
GITHUB_OUTPUT="$result" bash scripts/build/release.sh "$os" "$arch" "$output_dir"
binary=$(sed -n 's/^binary=//p' "$result")
rm "$result"
test -f "$binary"
test -f "$binary.update.json"

case "$os/$arch" in
  windows/*) bash scripts/build/check-windows-binary.sh "$binary" "$arch" ;;
  freebsd/arm64) bash scripts/build/check-freebsd-binary.sh "$binary" ;;
  openbsd/*) bash scripts/build/check-openbsd-binary.sh "$binary" "$arch" ;;
esac
