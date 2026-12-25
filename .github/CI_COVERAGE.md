# CI coverage

Keep ordinary package tests in `workflows/tests.yml`. Its network, gateway and
application groups have disjoint package lists; add a package to one group only.
MASQUE runs separately with `-p 1` because its PMTU tests depend on network timing.
The application group installs Node.js for the Web Crypto interoperability tests.

## Triggers

| Trigger | Workflows |
| --- | --- |
| Pull request | Every check below, limited by path. Changes to Markdown, `docs/` and `assets/` alone start nothing |
| Push to `main` | `tests.yml`, `go.yml` (representative targets), `codeql.yml`, `container.yaml`, `go-licenses.yml` |
| Nightly | `go.yml` builds all release targets and replaces the rolling `main` release if `main` moved |
| Tag `v*` | `go.yml` full release, `container.yaml` |
| Weekly and manual | Every path-limited check except `reliability.yml` (manual only) and `tests.yml` (main pushes and manual), plus `performance.yml` and native macOS/Windows tests |

Check-only workflows do not repeat on `main` what the pull request already ran;
their weekly run catches changes outside their path filters, dependency updates
and runner image changes. Protocol interop, macOS launchd, process path and the
lightweight stack do not run for `go.mod` updates. A dependency update still runs
the unit, SQLite, build and reliability workflows. Run the relevant workflow
manually for an update that targets one protocol.

Specialized coverage stays separate:

| Workflow | Coverage |
| --- | --- |
| `lint.yml` | Formatting, Go fixes, actionlint, shellcheck and golangci-lint, in one job |
| `tests.yml` | Default race tests, release-tag DNS and nil-connection tests, dependency boundaries |
| `test-sqlite.yml` | PureGo embedded and static CGO, embedded driver under the race detector, application persistence/identity/recovery, Linux ARM, desktop test cross-compilation; native macOS/Windows CPUs weekly or manually |
| `sqlite-linux-abi.yml` | MIPS QEMU, glibc/musl ABI and update selection; on PRs only for driver or toolchain changes |
| `go.yml` / `build-binary.yml` | Release cross-compilation and PE/ELF checks; FreeBSD ARM64 and OpenBSD also cross-link storage, FakeIP and migration regressions. Twelve targets on PRs and `main`, all 26 nightly and for tags |
| `lightweight-stack.yml` | Portable checksum fallback, Linux kernel peers, all eight portable core targets, three cross-platform test builds; ARM64 QEMU weekly, manually and for checksum changes |
| `reliability.yml` | Real installed-service recovery and protected-update drills for system and user services |
| `ssh-session.yml` | Native Linux SSH isolation: rootless as a normal user (no sudo), and rootful with TUN and cgroup v2 |
| `profiler.yml` | macOS/Windows amd64/arm64 test cross-compilation on PRs; native profiler behavior weekly or manually; Linux runtime coverage in the application group |
| Protocol interop workflows | Real independent protocol implementations and container fixtures |

`go.yml` cross-compiles Windows releases on Linux and checks PE architecture,
PureGo/embedded-library metadata and system DLL imports. It has no native Windows
release executable or CLI recovery/startup qualification job. Independent native
Windows SQLite/profiler regressions run weekly or manually, alongside the macOS
regressions. They do not request native desktop runners for PRs or main pushes.
PRs instead cross-compile the desktop regression executables on Linux for both
amd64 and arm64. Cross-compilation checks Go/platform compatibility and linking;
it cannot verify native library loading, filesystem behavior or profiler capture.
Optional performance workflows remain.

Do not repeat ordinary `go test -race` commands in interop workflows. Build tags,
CGO settings, native operating systems and privileged fixtures provide additional
coverage and must not be removed just because they exercise the same package.
When narrowing path filters, include shared dependencies and fixture data as well
as the protocol implementation, unless a weekly run covers them. Portable test
builds of the lightweight stack rely on that for shared application packages.

`performance.yml` runs weekly and can be dispatched manually. It owns scheduler,
application, recovery and Windows durability benchmarks, the complete stack
benchmark smoke suite, sustained BBR qualification, 100-run SACK stability,
25-run kernel device lifecycle checks and active parser/classifier fuzzing.
Ordinary PR race tests still execute regression tests and fuzz seed cases once.
Linux and Windows benchmark logs are retained as artifacts for 14 days.

Validate workflow edits with:

```sh
go run github.com/rhysd/actionlint/cmd/actionlint@v1.7.12 .github/workflows/*
git diff --check
```

To run a race group locally, use its `matrix.include[].packages` list from
`tests.yml` with `go test -race -count=1 -timeout=10m`. Native and privileged
checks require their matching operating system and kernel facilities.
