# Backup transfers and disaster recovery

Enterprise reliability is implemented in [backend #622](https://github.com/yuhaiin/yuhaiin/pull/622)
and [frontend #535](https://github.com/yuhaiin/yuhaiin-react/pull/535).
Configuration export remains distinct from encrypted full deployment recovery.
Managed local/S3 jobs, history, verified downloads/retrieval, confirmed Web restore,
offline CLI and protected updates extend the existing owners. Automatic disruptive
service maintenance is qualified for root-owned Linux systemd and lingering
systemd user services; other host and
durability limitations are stated in the operator guides. See the
[requirement evidence](enterprise-reliability-audit.md),
[managed workflow](managed-recovery-backups.md) and [safe updates](update-rollback.md).

## Data ownership inventory

| Owner | Persistent state | Recovery implications |
| --- | --- | --- |
| Configuration storage | `state.db`, with active WAL/SHM | Node, routing, DNS, inbound, Gateway and settings configuration; persisted node evidence and statistics. Gateway CA signing material is also in this database. Take a SQLite snapshot rather than copying a live main file. |
| Optional management authentication | `management.db`, with active WAL/SHM | Accounts, verifier/credential state, upstream secrets and security events. Has its own schema and connection ownership. A separate snapshot is not a globally atomic snapshot with configuration. |
| Management TLS | `management-tls.pem` | Self-signed listener certificate and key, managed by `pkg/management/tls`. Explicit externally configured certificate/key paths require a manifest mapping and an explicit restore decision. |
| Tailnet nodes | `tailscale/v2-<opaque-identity>/tailscaled.state`, compatible `lite.json` and configured legacy files | Machine/node identity is tied to node configuration. Only original-instance restoration should reuse it automatically; cloning requires new enrollment. Do not collect unrelated caches/logs from the directory. |
| ZeroTier nodes | `zerotier/<configured-identity>/`, owned by the ZeroTier identity store | Persisted machine identity must be included by its owner, with explicit original/clone semantics. Do not recursively copy unrelated deployment data. |
| External node/protocol references | Configured certificate, key and identity files | Resolve actual references, record dependencies and reject missing required files. Configuration-only export cannot promise recovery of these files. |
| Software updater | `update/versions/<hash>.bin` and metadata sidecars | Existing executable history is not a database restore point. A previous executable must not silently open an incompatible migrated database. |

[Offline full creation](recovery-archive.md) now collects the multiple-database/
file set under a confirmed maintenance window, including protocol identity
owners. It must not be described as an atomic online cross-database snapshot
merely because individual SQLite snapshots pass.

The management database catalog includes main's version 6 SSTP verifier and
version 7 Passkey migrations. Original-instance recovery preserves Passkeys;
a clone resets management identities and requires Passkey enrollment again.
Original-instance recovery retains active and revoked verifier state from the
snapshot; a clone creates a separate management identity database and does not
reuse those credentials. A version 5 database upgrades without fabricating an
SSTP verifier for credentials issued before that migration; such credentials
still require rotation for SSTP as documented by the existing credential owner.

## Configuration export

The periodic upload of an unencrypted configuration snapshot to S3
(`<instanceName>-state.db`) and its restore operation were removed. Use
scheduled encrypted full backups for S3. Objects uploaded earlier stay in the
bucket, can still contain secrets, and should be deleted there. Yuhaiin logs a
warning at startup while the stored settings still contain the old schedule.

The JSON configuration export retains only the configuration tables. It excludes
managed certificate/ACME keys, DNS provider tokens, the Gateway CA, runtime data
and S3 access/secret keys. The
unused historical `settings_json`, `nodes`, `inbounds` and `node_tags` rows are
omitted too. Current owners use `settings_kv`, `nodes_v2`, `inbounds_v2` and Set
nodes; the inactive old copies can contain opaque identity material that a
credential-name sanitizer cannot safely classify. Their empty tables and schemas
remain compatible. Current nodes, Sets and manual/automatic Selector settings
remain included and are read back through the existing Store APIs in tests.
This does not change the live database, and encrypted full recovery retains the
old rows. The export also omits S3 credentials and disables backup and
maintenance consent; configure them again after importing it. Recognized inline
node/inbound credentials, including usernames, are removed, and affected
current nodes and listeners are disabled. A nonempty HTTP/SOCKS username with
an empty password is still an authentication credential. Administrators must re-enter
credentials and explicitly enable the affected entries after import. Both
ShadowsocksR protocol and obfuscation parameters are removed because they can
contain a user key or custom HTTP headers. REALITY client short IDs and inbound
short-ID allowlists are also removed; public keys and server names remain.
Re-enter those authentication identifiers before enabling an imported endpoint.
Encrypted full recovery preserves the original identifiers. HTTP Mock payloads are also removed
because they can contain arbitrary sensitive bytes. Reconfigure affected entries
after import. Opaque URL
paths and custom data may still contain secrets, so the export requires
protection.
The default projection is checked against the current storage owners and typed
credential contracts, rather than copying every database or application file:

| Material | Configuration JSON | Evidence |
| --- | --- | --- |
| Management users, verifiers, sessions, devices and Passkeys | The management database is outside the configuration projection. | Configuration-table allowlist. |
| Managed site/CA keys, ACME account keys, DNS-provider tokens | Material tables and private files are excluded; a file path or public trust key is not the private file contents. | `TestConfigurationExportDoesNotContainPrivateRuntimeMaterial`. |
| Node/inbound credentials | Usernames, passwords, UUIDs, REALITY short IDs, private/PSK/cookie/token fields, credential references and opaque credential containers are cleared; changed entries are disabled. | `TestConfigurationBackupsRemoveAuthenticationMaterial` and endpoint export tests. |
| S3 credentials and unattended-operation consent | Keys are cleared and automatic backup/maintenance consent is disabled. | `TestConfigurationExportOmitsS3SecretsAndDisablesAutomaticBackup`. |
| Gateway authentication conditions and rewrites | Sensitive header/query values are removed; affected policies reject until reviewed and enabled. | Gateway export/import and actual interception tests. |
| Traffic/node history, derived caches and retired endpoint copies | Runtime/history rows and inactive copies are excluded; policy settings remain. | Retired-copy export tests. |

Public keys, trust roots, server names, routing data and user-entered text can be
needed for configuration migration. Their inclusion is not a promise that
arbitrary custom strings or opaque URL paths contain no secret. Protect those
configurations and use encrypted full recovery when retaining private values.

Stored route-list and GeoIP refresh errors are omitted because failures can
include full credential-bearing URLs. Route sources and refresh settings are
retained; only the exported copy is changed.
New route refresh and activation diagnostics omit source URLs, source file
paths and response bodies; the backup cleanup also protects older stored errors.
Plaintext exports refuse route-list,
registry, GeoIP, DNS, S3 endpoint, health-probe and active-speed-test URLs
containing user credentials, a query or a fragment. Removing those parts could change the resource or routing policy, so
the operation fails before producing an export. Use an
encrypted full disaster-recovery backup for these configurations. Source paths
can still contain credentials; protect configuration exports with private paths.
This check includes global monitoring defaults, Selector overrides and nested
probe/download/upload test schedules. Public targets and legacy `null` Selector
policies retain their original values. Encrypted recovery retains private test
targets unchanged.
Members that the current Node and Inbound schema does not recognize are dropped,
and the affected endpoint is disabled. Inactive legacy endpoint copies are
excluded as whole rows, rather than relying on field-name guesses.
Subscription URLs are omitted because tokens may occur anywhere in their paths.
Publish passwords, paths and node lists are cleared so an imported publish
cannot expose nodes with an empty password. Recreate subscription links and
reconfigure publish targets and credentials after importing.
Gateway request/response header values, rewritten queries, header/query
condition values, and userinfo, query strings and fragments in Gateway backend,
health, filter and redirect URLs are also removed. Affected policies, filters and their Gateways are
disabled until an administrator restores the values and reviews the policy;
routes selecting such a Gateway reject connections while it is disabled, instead
of falling through to ordinary forwarding. An explicit re-enable clears this
import protection; unrelated, manually disabled Gateways retain their existing
behavior. Import these exports only into a version that understands the
`rejectWhenDisabled` Gateway property: older versions cannot enforce this guard.
JSON exports containing this guard use configuration format version 2, which
older JSON importers reject; other exports retain version 1. New importers
continue to accept version 1.
Other Gateways retain their enabled state. Import replaces existing subscription
links with the exported set, which is empty for new exports.
Previously uploaded snapshots are not rewritten or deleted by this change and
may contain the excluded secrets; review their storage and rotate exposed keys.

## S3 transfer

`pkg/s3` keeps its API and uses the AWS SDK v2 client instead of `simples3.FilePut`:
the latter allocates the complete object both before signing and during signing.
The SDK versions already present in the repository module graph are pinned;
there is no default/environment credential discovery. HTTPS verification stays
on, requests use the existing proxy, and HTTP redirects are rejected. Explicit
HTTP endpoints remain supported for existing local S3-compatible deployments.
Custom endpoint addressing preserves its previous path-style behavior.

Object requests have at most three attempts and at most two seconds retry
backoff. Uploads above 16 MiB use sequential 16 MiB multipart sections with one
in flight; no part-sized heap buffer is needed for the seekable source. Failed
or cancelled multipart uploads attempt abort with a separate five-second
cleanup deadline. A provider outage can prevent abort; remote orphan cleanup
still needs a provider lifecycle policy. Objects are capped at 100 GiB.

The application bounds a backup operation to ten minutes and cancels active
manual/periodic transfers when the Backup component closes. Its schedule has one
owner goroutine and at most one timer. Reconfiguration cancels the old periodic
operation; disabled schedules do not poll the database. Concurrent manual
backup/restore requests receive a busy error.

## Reproducible transfer measurements

Run the same checked-in `pkg/s3/upload_benchmark_test.go` against parent
`9c9acaf8` and the current implementation:

```sh
go test ./pkg/s3 -run '^$' -bench '^BenchmarkS3Upload$' -benchmem -benchtime=300ms -count=3
```

Linux/amd64, Go 1.27.2, Ryzen 5 5600G. Median allocation totals per operation:

| Object | Parent | Streaming implementation |
| --- | ---: | ---: |
| 1 MiB | 3,368,869 B | 110,009 B |
| 8 MiB | 25,556,785 B | 108,639 B |
| 32 MiB | 110,905,422 B | 316,730 B |

These are allocations from signing/hashing plus loopback HTTP transfer. The
preallocated input fixture is outside the measured loop. The 32 MiB upload now
uses multipart, so it has additional requests/allocations while avoiding whole
object buffers. This measures cumulative allocation, not peak RSS, SQLite
snapshot cost, archive encryption, disk capacity or public-network throughput.
A separate stripped Linux/amd64 default-tag build (`go build -trimpath
-ldflags='-s -w' ./cmd/yuhaiin`) grew from 59,177,312 to 65,017,024 bytes
(about 5.57 MiB) with the mature streaming S3 client. This is a measured binary
size cost, separate from the transfer allocation reduction. Platform/release-tag
sizes can differ. The [AWS SDK upload documentation](https://docs.aws.amazon.com/sdk-for-go/v2/developer-guide/sdk-utilities-s3.html)
describes seekable-source behavior; this component uses sequential SDK object
operations rather than a concurrently buffering upload manager.

Raw [parent](archive/benchmarks/backup-2026-10-26/parent.txt) and
[current](archive/benchmarks/backup-2026-10-26/current.txt) results are retained.

Tests use local HTTP/TLS servers and SQLite databases: exact upload/download,
finite retries, cancelled headers/transfers, chunked oversize and truncated
responses, untrusted TLS, multipart abort/complete failures, corrupt readback,
unchanged-upload suppression, concurrent settings changes, private staging,
repeated schedule changes and closure without goroutine leaks. Both supported
SQLite drivers must be tested with their required build tags (`fts5` for mattn).

The [encrypted archive and offline recovery commands](recovery-archive.md)
collect, validate, preview and activate deployment snapshots with crash rollback
and actual startup checks. Managed full-archive Web/S3 scheduling, retention and
paired update recovery points are implemented. Successful file activation alone
is not a successful service recovery.

The [managed full-backup workflow](managed-recovery-backups.md) extends this same
Backup/BackupStore/S3 owner with migration 21, bounded history, one scheduled
maintenance capture, post-restart verified upload and leased archive downloads.
Its Linux systemd system/user scope and remaining host limitations
are explicit; it does not make legacy executable rollback database-safe.
