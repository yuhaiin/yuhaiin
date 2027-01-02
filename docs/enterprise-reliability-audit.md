# Enterprise reliability requirement evidence

This reconciles the three requested phases with the current implementation.
A named test proves its assertions at its fixture boundary, not arbitrary WAN,
physical-device or unsupported-service-host behavior. The two main-targeted PRs
remain the delivery entries: [backend #622](https://github.com/yuhaiin/yuhaiin/pull/622)
and [frontend #535](https://github.com/yuhaiin/yuhaiin-react/pull/535).
Exact-head remote CI must be checked before final delivery; current workflow
status on those PRs is authoritative. There are no remaining placeholder APIs or
static-only controls in the features listed below.

## Phase 1

| Requested item | Implementation and inspected evidence | Qualification |
| --- | --- | --- |
| 1.1 Modes, candidates, enabled/priority/weight, preferred/lock, automatic/manual, separate TCP/UDP, recovery and fallback; legacy `nodeId` | `pkg/contract/node/selector.go`, `pkg/node/selection.go`, `selector_runtime.go`; `TestSelectionStrategiesAndManualCompatibility`, `TestFailoverRecoveryFallbackAndNetworkSeparation`, `TestWeightedDistributionAndDisabledCandidates`, preferred-return tests; `pkg/store/selector_test.go` policy round trip/reference guards. | Six modes and manual compatibility; backend decisions do not need the browser. Selected/unknown fallback is explicit and never Direct. |
| 1.2 Chosen-Node TCP/HTTPS/DNS/UDP/native/STUN probes; distinct confidence; EWMA/history/failure/timeout/state thresholds | `monitoring.go`, `probe_policy.go`, `health_evidence.go`, `native_status.go`, `selection.go`; scheduled-target, complete-probe, native-session, construction/cancellation tests. `TestTimeoutRateUsesFreshHealthOutcomesWithoutDoubleCountingReplies` checks fresh timeout/outcome counts separately from RTT samples. | Existing bounded observations own the data. UDP creation/send alone is not remote success; optional jitter is from comparable samples. Timeout ratio is not packet loss. Native provider/chain limitations are enumerated in the selector guide. |
| 1.3 Enabled/interval/timeout/concurrency/thresholds/cooldown/jitter/target/bandwidth/cost defaults and overrides; cancellation/delete/network/Android/passive-only | `pkg/contract/node/monitoring.go`, shared heap scheduler and monitoring assembly; hard-bound/idle, dedup/change, timeout/class/cooldown and monitoring/network/mobile tests. `TestSelectorProbeTimeoutOverridesRemainIndependent` and `TestSelectorProbeResourceAndBackoffOverridesRemainIndependent` cover sharing and distinct execution settings. | At most 16 workers, no per-Node resident task/timer, no idle scheduler DB queries. Different execution settings can generate separate, globally bounded jobs; results share the Node's observation history. Explicit expensive/background admission cannot silently initiate VPN authentication. Native/admin network state controls metered/foreground policy. |
| 1.4 Minimum samples, EWMA/cohort/expiry/max RTT/failure ratio; absolute+relative improvement, hold/cooldown/preferred return | `scoreCandidate`/`evaluateSelector`; expiry, hysteresis, preferred recovery/runtime persistence tests. `TestLatencyAlternatingWinnerDoesNotFlapAndAllowsSustainedImprovement` alternates the small RTT winner 100 times, then tests large improvement and reverse hold. | Unknown RTT is not zero; old/other-target samples do not rank. Emergency failure bypasses a healthy-node hold. |
| 1.5 Passive load separate from active target/time capacity; verified bounded download/upload tests | Existing `TrafficWindow`/recent-dial summaries versus per-direction `ThroughputMeasurement`; `throughput.go`, `upload.go`, `speed.go`; range/non-range, compression/redirect/TLS, duration/cancellation, upload acknowledgement and durable shared-budget tests. `TestSelectorSpeedExecutionOverridesRemainIndependent` covers different concurrency, jitter and network-cost settings; `TestProbeSchedulerRespectsActiveJobConcurrency` checks admission with mixed limits. | Repeated samples smooth separately by direction/target. Distinct speed execution settings can generate separate tests, bounded by shared admission and budget; a running test's limit applies to its traffic class until it finishes. No archive-sized response buffer or automatic large test by default; upload requires consent plus server advertisement. Expiry/unknown capacity has explicit reject/fallback semantics. |
| 1.6 Bounded normalized RTT/download/upload/stability/jitter/load components and configurable weights | `SelectorWeights` and scoring formulas; mixed/upload-only/freshness/provenance strategy tests, policy editor custom-weight tests. | Raw metrics, sample provenance, components, eligibility, selected/suppressed reasons and history are visible. Presets are optional; custom weights are supported. |
| 1.7 Closed/Open/Half-open, failure/rate/cooldown/recovery/quota, neutral error taxonomy, pinned TCP/UDP and no replay | `circuit.go`, `circuit_binding.go`, `health_evidence.go`; circuit transition/quota/epoch/deadline tests and neutral generic/channel matrix; `TestUDPHalfOpenNeedsReplyAndPinsExistingSession`, established-stream test. The real local-HTTP POST/reset/403 test verifies one accepted ambiguous POST, no alternate execution, a separate next request failing over and business 4xx retaining a closed circuit. | Admission happens once per new flow. TCP is never silently moved/replayed; existing UDP remains pinned until explicit recreation, with changed NAT/session behavior documented. Existing Set semantics remain separate. |
| 1.8 Immutable atomic snapshots, no per-packet scoring/probes or per-dial SQL; share observations/probes; generation/cycles/dynamic changes | `selector_runtime.go`, `config_generation.go`, existing store dependency traversal; reserved-DB-connection, immutable read/expiry/reset, cycle/reference/subscription and 1,024-creator churn tests. | Ranking and snapshot updates are off forwarding paths. Actual no-SQL, concurrency, generation rejection and close behavior are tested. |
| 1.8 Required ranking/admission/concurrency/churn/heap/allocation/goroutine benchmarks | Selector guide and retained `selector-*`, `preferred-recovery-*` resource files. Manual/automatic TCP/UDP admission, 100/1,000-candidate ranking, 1,024 creators, 2,048 retained fake flows and before/after full-history snapshots are measured. | Fixtures explicitly separate policy/runtime cost, loopback transport and native VPN/WAN capacity. Read-cache retained-heap versus cumulative-allocation tradeoff is reported, including ten shared Selectors. |
| 1.9 Complete existing UI, raw evidence/history, manual tests/lock/resume and independent thresholds/schedules/budgets | Existing Selector policy, monitoring/circuit/speed editors and Node overview; component tests, generated contracts, EN/JA/KO and Chrome harness at 1440/360/320. Save/readback checks include preferred return, circuit settings, upload consent and independent local-copy settings. | Actual controls preserve legacy manual choice. Saved targets govern requests; business Bps and measured Mbps stay distinct. Timeout outcomes have their own denominator/hint. |

## Phase 2

| Requested item | Implementation and inspected evidence | Qualification |
| --- | --- | --- |
| 2.1 Configuration export versus complete required deployment inventory/history option | Existing app/store Backup and SQLite export; `recovery/create.go`, typed inventory/projection and protocol identity owners; coherent owned-set, external/missing dependency and original/clone tests. | Explicit allowlist includes config/management SQLite, CA/TLS/protocol identities and required quota/budget state. Logs/cache/temp/imports are excluded; optional history costs are documented. |
| 2.2 WAL-safe SQLite and coherent multi-database/file set | `SnapshotRecoveryDatabase`, closed-owner/lifecycle guards and coordinated service stop; WAL/live-owner/alias tests and actual maintenance drill. | SQLite VACUUM snapshots include committed WAL. Global consistency is quiescent offline maintenance with external-writer consent, not falsely advertised online cross-database atomicity. |
| Management schema compatibility with current main | The management migration executor and preflight catalog use the same versioned list, including main's SSTP verifier migration 6 and Passkey migration 7. Version 5/6 upgrade and snapshot tests and original-versus-clone credential tests exercise SQLite and archive restoration. | Preexisting SSTP verifiers are not invented; original restore preserves Passkeys and revocation while clone resets identities. These management features come from main. |
| 2.3 Versioned AEAD/KDF/external key, authenticated manifest/content, streaming/private/confined parsing | `pkg/backup/archive`; real age X25519 or capped scrypt, random nonces managed by age; encrypted round-trip, passphrase/KDF, corruption/truncation/missing/extra/path/growth and private-permission tests. Windows CI checks generated keys, archives and plaintext staging beneath a permissive parent. | Keys are transient/outside archive storage. Windows creates protected ACLs before writing backup artifacts and refuses filesystems without persistent ACLs; trusted parent and local administrator assumptions remain. Final AEAD authentication is consumed; bad key/data is rejected without logging private input. No compression bomb or arbitrary archive path extraction. |
| 2.4 Local/S3 schedule/count/age/status/retry/size/download validation/cleanup/cancellation | Existing Backup scheduler/store/S3 streaming; capture, schedule, transfer, retrieval and retention suites. Actual systemd/HTTPS/object-server drill covers upload/readback, local copy loss, authorized recovery and helper kill. | Active transfer/download/update points are pinned. SHA/size readback is distinguished from key-based archive authentication. Whole-object buffering is absent; partial upload/deletion resumes within owned namespaces. |
| Local plaintext pre-restore copy retention | `recovery/points.go`, configured references, CLI startup and `prune-points`; consent/age/count/batch, current/latest/committed, open SQLite, alias/symlink/tamper, interrupted removal and real startup tests. | Independent default-off policy, at most 32 deletions; no background timer. Unknown/unfinalized records are preserved; clones clear consent. |
| 2.5 Web and offline restore, manifest/version/schema/platform preview, original/clone/revocation consent, private staging, old state and actual startup/rollback | Existing import/admission owner plus durable recovery journal/startup; prepared/transaction/service tests and actual Web original/clone plus offline large restore. `TestRecoveryMaintenanceGuardValidatesNestedJournalDirectories` covers Windows path ownership and sibling rejection. | Closed writers are required before file replacement. Exact preview/backup/source/target identities bind consent; mismatches and unsupported schemas refuse. Failed startup rolls back owned originals or reports reviewed offline recovery. Native elevated-NTFS activation is separately qualified by flush-error, process-crash, encrypted-restore and real CLI/TLS startup drills. |
| 2.6 Verified update, target compatibility, configurable encrypted point/default on, space, source binary/schema, independent health and safe migration failure | `pkg/update/compatibility`, `maintenance`, app Backup update adapter and installed host; receipt/digest/catalog, pinned PID/HTTPS, point deletion protection and real 24→25 migration/readiness failure/SIGKILL/paired CLI recovery. | Source capture must succeed before binary swap. Space admission covers WAL-aware snapshots, copies and simultaneous plaintext/ciphertext. Old binaries cannot automatically open newer schemas; irreversible migration needs explicit paired restoration. |
| 2.7 Actual Backup/Update UI, permissions, confirmation, history/results and recovery point state | Backup recovery/import/update panels, API scopes/raw route guards, component tests, real Chrome and actual authenticated service tests. | Key inputs clear after use; private material has no read API. Confirmation and revision are enforced by backend, not only by buttons. |
| Performance and real failure recovery | Streaming transfer/codec/full create/restore/import/retrieval benchmarks, fresh CLI RSS fixture and actual 1/64/256 MiB systemd stop→CLI→HTTPS/commit samples. | Recorded resource figures state their boundaries. Test fixtures include real config+management databases and payload content checks; they do not establish arbitrary large production/slow-storage downtime. |

The configuration-only JSON export and legacy S3 SQLite snapshot omit managed
certificate and Gateway CA keys, ACME/provider secrets, S3 credentials and
recognized node/inbound credentials, including usernames even when their
password is empty. Unused historical `settings_json`, `nodes`,
`inbounds` and `node_tags` rows are omitted from new plaintext exports/snapshots.
Current settings/nodes/Sets/Selectors and the live database are preserved;
private historical import and encrypted full recovery retain the old rows, with
actual restore tests. Affected current nodes/listeners are disabled.
Automatic backup/maintenance consent is
disabled; subscription URLs are omitted and publish targets and credentials are
cleared. ShadowsocksR protocol and obfuscation parameters are also cleared,
because they can contain user keys or custom HTTP headers. REALITY client short
IDs and inbound short-ID allowlists are cleared in both plaintext formats;
redacted endpoints are disabled while public keys and names remain. Actual JSON
restore, a downloaded S3 snapshot and encrypted original recovery cover that
distinction. HTTP Mock payloads
are cleared because they can contain arbitrary sensitive bytes. Gateway header
and query values and URL userinfo, queries and fragments
are redacted, and affected policies, filters and Gateways disabled; selected routes reject connections until the Gateway is
explicitly re-enabled. This guard requires a version that understands the
`rejectWhenDisabled` property. Legacy S3 restore keeps the target's local backup settings.
Route-list and GeoIP refresh errors are omitted from both configuration backup
formats because they may contain full download URLs. New plaintext exports and
S3 configuration backups refuse route, registry, GeoIP, DNS, S3 endpoint,
health-probe and active-speed-test URLs with user credentials, queries or
fragments rather than silently changing the
resource. Historical SQLite objects remain locally restorable with their source
URLs. Opaque
URL paths and custom data may still contain secrets. Opaque inactive endpoint
records are no longer placed in new plaintext backups.
JSON export and S3 upload drop unknown fields of current-format Node, Inbound and
Gateway documents and disable the affected entries, except recognized credential
aliases already cleared by the sanitizer and retired settings. An unknown Gateway
field disables every Gateway. The current storage owners and typed credentials are
covered by the default projections; the [configuration material audit](backup-recovery.md)
maps the excluded identities, keys, verifiers and history to their source tests.
This is not a guarantee that arbitrary administrator-entered text or opaque URL
paths contain no secret. Those unencrypted configurations still require
protection; private values belong in encrypted full recovery.

Automatic disruptive service maintenance is qualified for root-owned Linux
systemd and lingering systemd user services. Standalone, launchd, Windows and embedded automatic
supervision are not claimed. Offline operations retain documented platform
limits. Windows offline restoration requires elevated local NTFS access; the
native qualification job includes flush errors, process crashes, encrypted
restoration and CLI/TLS startup/rollback. Inspect that job's exact-head result
before treating the Windows path as qualified. Optional periodic
automated restoration drills are not implemented; the original request made
that item optional. Actual deterministic and service fault drills above are
implemented independently of an unattended schedule.

## Phase 3

| Requested item | Implementation and inspected evidence | Qualification |
| --- | --- | --- |
| 3.1 Unified stable site resources and correct CA/listener ownership; legacy file TLS | Existing `pkg/cert/manager`, management TLS and Gateway integration; schema 24, reference/export/WAL and cache tests. | Public HTTPS, Management and Gateway site leaves remain separate from MITM/TLS Auto CAs. Multiple permitted listeners reference one ID; old file/self-signed defaults remain. |
| 3.2 Mature ACME HTTP-01/DNS-01, directories/SAN/accounts/status/chain validation, real automated Cloudflare and owned cleanup | Local HTTPS signing CA verifies actual ES256 JWS/nonces/CSR and HTTP-01; DNS issuance joins the same ACME client to real adapter and local provider/TXT. Provider/service tests cover TLS/origin/size, propagation, lost replies, cancellation, foreign ownership and durable retry. | HTTP-01 requires an existing opted-in port-80 Gateway and source ACL. DNS API tokens are private and scoped to an explicit zone; cleanup never deletes another owner's TXT. |
| 3.3 Lifetime/ARI scheduling, jitter/backoff/rate control/dedup, validation before atomic replacement, retain old cert, expiry/restart/manual renewal | Injected-clock manager/ARI suites, competing/expired leases and restart plans; local renewal/invalid replacement/SNI/SAN and actual TLS stream-continuity tests. | One bounded worker/timer, governed verified HTTPS and persisted refresh/attempt state. Failure retains old valid material and does not disable a healthy listener. Optional `newOrder replaces` is not claimed. |
| 3.4 Management self-signed/files/managed reference, migration, no plaintext fallback | Management binding tests and actual CLI managed-TLS startup/restart/routed ARI plus encrypted original/clone restoration; protected-update capability/readiness guards. | Host explicitly selects `-https-certificate-id` after issuing a valid pair. Existing TLS defaults are retained; invalid material refuses managed startup. Clones receive new self-signed management identity. |
| 3.5 Gateway multi-domain IDs, SNI/SAN/expiry, hot update, delete references/revision consistency | `TestManagedGatewayCertificateHotUpdateAndReferenceProtection`, explicit HTTP-01/ACL test, same-transaction guards and config-import repair. | Existing streams continue; wrong/missing/expired site material fails closed without touching MITM cache. |
| 3.6 Full EN/JA/KO certificate UI, source/domains/issuer/expiry/next renewal/failure/provider/manual renewal/references/alerts | Certificate/provider editor/card/renewal info tests, safe-link tests and actual paired Chrome/SQLite save/readback/background failure/redaction at 1440/360/320. | Write-only DNS tokens; no private-key reading/display. Browser local-CA failure is distinct from successful local protocol/TLS issuance tests. |

## Cross-cutting gates and limitations

- Existing routing/access/DNS/traffic policy is hydrated before probe/CA/provider
  traffic. Required-probe admission and actual CLI blocked/permitted CA tests
  exercise failure without Direct fallback. Probe/CA/provider HTTPS validates
  certificates, limits bodies/origins/redirects and requires management scopes.
- Management handler responses default to plain text with `nosniff` before
  committing a status, body or flush. Explicit JSON, binary, HTML and event-stream
  types remain unchanged. `TestManagementResponseContentTypes` uses real HTTP
  connections, including an informational response followed by JSON; untyped
  reflected input is not automatically served as HTML. This is independent of
  the final CodeQL result, which must still be inspected on the pushed head.
- The optional embedded `app.Auth` Basic API uses a random-salted, bounded
  PBKDF2 verifier; cancellation and valid/invalid credentials have local tests.
  Construct it with `NewAuth`, not historical manual SHA-256 fields. This does
  not enable Basic login in the standalone management identity middleware or
  change its database. The management guide records the verification cost.
- New metrics use finite result/network/mode/state labels, not arbitrary Node,
  user, domain or URL labels. Node/certificate events and backup registries have
  explicit retention bounds. Collectors read snapshots rather than SQLite on a
  scrape. Status/history APIs and corresponding UI expose individual resources.
- Existing React/TypeScript components/state/theme are retained. Generated
  contracts and EN/JA/KO checks accompany each API change. Main/manual defaults
  are covered, with no new dependency on unmerged enterprise-user PRs.
- Local gates: gofmt, go fix, pinned golangci-lint, full Go tests, relevant race
  suites and both SQLite drivers; frontend lint, TypeScript, tests, build,
  translations/style and native Chrome. Actual service tests require the
  disposable privileged systemd container; they never mount host service/data.
- Remaining delivery gate: inspect and resolve the **final pushed heads'** remote
  checks. The matrix and operator guides must be read with their stated host,
  fixture, native-provider and cryptographic-client limits; green checks cannot
  remove those limits or establish external CA/WAN/physical-device guarantees.
