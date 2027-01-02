package sqlite

import (
	"context"
	"database/sql"
)

type Migration struct {
	Version    int
	Name       string
	Statements []string
	Transform  func(context.Context, *sql.Tx) error
}

var migrations = []Migration{
	{
		Version: 1,
		Name:    "initial_schema",
		Statements: []string{
			`CREATE TABLE android_extra_preferences (
				key         TEXT PRIMARY KEY,
				value_json  TEXT NOT NULL,
				updated_at  INTEGER NOT NULL,
				CHECK (json_valid(value_json))
			)`,
			`CREATE INDEX android_extra_preferences_updated_at_idx
			ON android_extra_preferences(updated_at)`,
			`CREATE TABLE settings_kv (
				section      TEXT NOT NULL,
				key          TEXT NOT NULL,
				value_json   TEXT NOT NULL CHECK (json_valid(value_json)),
				updated_at   INTEGER NOT NULL,
				PRIMARY KEY (section, key)
			)`,
			`CREATE INDEX settings_kv_section_idx ON settings_kv(section)`,
			`CREATE TABLE dns_settings (
				id                       INTEGER PRIMARY KEY CHECK (id = 1),
				server                   TEXT NOT NULL DEFAULT '',
				fakedns_enabled          INTEGER NOT NULL,
				fakedns_ipv4_range       TEXT NOT NULL DEFAULT '',
				fakedns_ipv6_range       TEXT NOT NULL DEFAULT ''
			)`,
			`CREATE TABLE dns_resolvers (
				name             TEXT PRIMARY KEY,
				resolver_type    INTEGER NOT NULL,
				host             TEXT NOT NULL,
				subnet           TEXT NOT NULL DEFAULT '',
				tls_servername   TEXT NOT NULL DEFAULT '',
				data_json        TEXT NOT NULL CHECK (json_valid(data_json))
			)`,
			`CREATE TABLE dns_hosts (
				host    TEXT PRIMARY KEY,
				target  TEXT NOT NULL
			)`,
			`CREATE TABLE dns_fakedns_lists (
				kind    TEXT NOT NULL,
				value   TEXT NOT NULL,
				PRIMARY KEY (kind, value)
			)`,
			`CREATE TABLE inbound_settings (
				id                 INTEGER PRIMARY KEY CHECK (id = 1),
				hijack_dns         INTEGER NOT NULL,
				hijack_dns_fakeip  INTEGER NOT NULL,
				sniff_enabled      INTEGER NOT NULL
			)`,
			`CREATE TABLE inbounds (
				name          TEXT PRIMARY KEY,
				enabled       INTEGER NOT NULL,
				inbound_type  TEXT NOT NULL,
				listen_host   TEXT NOT NULL DEFAULT '',
				updated_at    INTEGER NOT NULL,
				data_json     TEXT NOT NULL CHECK (json_valid(data_json))
			)`,
			`CREATE INDEX inbounds_enabled_idx ON inbounds(enabled)`,
			`CREATE INDEX inbounds_type_idx ON inbounds(inbound_type)`,
			`CREATE TABLE nodes (
				id           INTEGER PRIMARY KEY,
				hash         TEXT NOT NULL UNIQUE,
				group_name   TEXT NOT NULL,
				name         TEXT NOT NULL,
				origin       INTEGER NOT NULL,
				selected_tcp INTEGER NOT NULL DEFAULT 0 CHECK (selected_tcp IN (0, 1)),
				selected_udp INTEGER NOT NULL DEFAULT 0 CHECK (selected_udp IN (0, 1)),
				search_text  TEXT NOT NULL DEFAULT '',
				updated_at   INTEGER NOT NULL,
				data_json    TEXT NOT NULL CHECK (json_valid(data_json))
			)`,
			`CREATE INDEX nodes_group_name_idx ON nodes(group_name, name)`,
			`CREATE INDEX nodes_origin_idx ON nodes(origin)`,
			`CREATE UNIQUE INDEX nodes_selected_tcp_one ON nodes(selected_tcp) WHERE selected_tcp = 1`,
			`CREATE UNIQUE INDEX nodes_selected_udp_one ON nodes(selected_udp) WHERE selected_udp = 1`,
			`CREATE VIRTUAL TABLE nodes_fts USING fts5(
				name,
				group_name,
				search_text,
				content='nodes',
				content_rowid='id'
			)`,
			`CREATE TABLE node_tags (
				tag_name      TEXT NOT NULL,
				target_kind   TEXT NOT NULL CHECK (target_kind IN ('node', 'tag')),
				target_id     TEXT NOT NULL,
				updated_at    INTEGER NOT NULL,
				PRIMARY KEY (tag_name, target_kind, target_id),
				CHECK (tag_name <> target_id OR target_kind <> 'tag')
			)`,
			`CREATE INDEX node_tags_target_idx ON node_tags(target_kind, target_id)`,
			`CREATE TABLE subscriptions (
				name          TEXT PRIMARY KEY,
				updated_at    INTEGER NOT NULL,
				data_json     TEXT NOT NULL CHECK (json_valid(data_json))
			)`,
			`CREATE TABLE publishes (
				name          TEXT PRIMARY KEY,
				updated_at    INTEGER NOT NULL,
				data_json     TEXT NOT NULL CHECK (json_valid(data_json))
			)`,
			`CREATE TABLE route_settings (
				id                INTEGER PRIMARY KEY CHECK (id = 1),
				direct_resolver   TEXT NOT NULL DEFAULT '',
				proxy_resolver    TEXT NOT NULL DEFAULT '',
				resolve_locally   INTEGER NOT NULL,
				udp_proxy_fqdn    INTEGER NOT NULL
			)`,
			`CREATE TABLE route_rules (
				id           INTEGER PRIMARY KEY AUTOINCREMENT,
				name         TEXT NOT NULL UNIQUE,
				priority     INTEGER NOT NULL,
				disabled     INTEGER NOT NULL,
				updated_at   INTEGER NOT NULL,
				data_json    TEXT NOT NULL CHECK (json_valid(data_json))
			)`,
			`CREATE UNIQUE INDEX route_rules_priority_idx ON route_rules(priority)`,
			`CREATE TABLE route_lists (
				name         TEXT PRIMARY KEY,
				kind         TEXT NOT NULL DEFAULT '',
				updated_at   INTEGER NOT NULL,
				data_json    TEXT NOT NULL CHECK (json_valid(data_json))
			)`,
			`CREATE TABLE route_list_refresh (
				name               TEXT PRIMARY KEY,
				refresh_interval   INTEGER NOT NULL,
				last_refresh_time  INTEGER NOT NULL DEFAULT 0,
				last_error         TEXT NOT NULL DEFAULT '',
				FOREIGN KEY (name) REFERENCES route_lists(name) ON DELETE CASCADE
			)`,
			`CREATE INDEX route_list_refresh_due_idx
			ON route_list_refresh(refresh_interval, last_refresh_time)`,
			`CREATE TABLE backup_settings (
				id          INTEGER PRIMARY KEY CHECK (id = 1),
				updated_at  INTEGER NOT NULL,
				data_json   TEXT NOT NULL CHECK (json_valid(data_json))
			)`,
			`CREATE TABLE statistics_kv (
				key         TEXT PRIMARY KEY CHECK (key IN ('total_download', 'total_upload')),
				value_int   INTEGER NOT NULL,
				updated_at  INTEGER NOT NULL
			)`,
			`CREATE TABLE traffic_hourly (
				bucket_start_utc  INTEGER PRIMARY KEY,
				upload_bytes      INTEGER NOT NULL DEFAULT 0,
				download_bytes    INTEGER NOT NULL DEFAULT 0,
				updated_at        INTEGER NOT NULL
			)`,
			`CREATE TABLE connection_sessions (
				id             INTEGER PRIMARY KEY,
				opened_at      INTEGER NOT NULL,
				last_seen_at   INTEGER NOT NULL,
				closed_at      INTEGER,
				state          TEXT NOT NULL CHECK (state IN ('open', 'closed', 'interrupted')),
				protocol       INTEGER NOT NULL,
				process_name   TEXT NOT NULL DEFAULT '',
				inbound        TEXT NOT NULL DEFAULT '',
				inbound_name   TEXT NOT NULL DEFAULT '',
				outbound       TEXT NOT NULL DEFAULT '',
				network        TEXT NOT NULL DEFAULT '',
				destination    TEXT NOT NULL DEFAULT '',
				host           TEXT NOT NULL DEFAULT '',
				upload_bytes   INTEGER NOT NULL DEFAULT 0,
				download_bytes INTEGER NOT NULL DEFAULT 0,
				summary_json   TEXT NOT NULL CHECK (json_valid(summary_json))
			)`,
			`CREATE INDEX connection_sessions_state_idx
			ON connection_sessions(state, last_seen_at DESC)`,
			`CREATE INDEX connection_sessions_opened_at_idx
			ON connection_sessions(opened_at DESC)`,
			`CREATE TABLE connection_history (
				protocol             INTEGER NOT NULL,
				addr                 TEXT NOT NULL,
				process_name         TEXT NOT NULL DEFAULT '',
				hit_count            INTEGER NOT NULL,
				last_seen_at         INTEGER NOT NULL,
				last_connection_json TEXT NOT NULL CHECK (json_valid(last_connection_json)),
				PRIMARY KEY (protocol, addr, process_name)
			)`,
			`CREATE INDEX connection_history_last_seen_idx
			ON connection_history(last_seen_at DESC)`,
			`CREATE TABLE failed_connection_history (
				protocol       INTEGER NOT NULL,
				host           TEXT NOT NULL,
				process_name   TEXT NOT NULL DEFAULT '',
				failed_count   INTEGER NOT NULL,
				last_seen_at   INTEGER NOT NULL,
				last_error     TEXT NOT NULL DEFAULT '',
				PRIMARY KEY (protocol, host, process_name)
			)`,
			`CREATE INDEX failed_connection_history_last_seen_idx
			ON failed_connection_history(last_seen_at DESC)`,
		},
	},
	{
		Version: 2,
		Name:    "fakeip_cache",
		Statements: []string{
			`CREATE TABLE fakeip_entries (
				family        INTEGER NOT NULL,
				prefix        TEXT NOT NULL,
				domain        TEXT NOT NULL,
				ip            BLOB NOT NULL,
				created_at    INTEGER NOT NULL,
				last_used_at  INTEGER NOT NULL,
				PRIMARY KEY (family, prefix, domain),
				UNIQUE (family, prefix, ip)
			)`,
			`CREATE INDEX fakeip_entries_ip_idx
			ON fakeip_entries(family, prefix, ip)`,
			`CREATE INDEX fakeip_entries_lru_idx
			ON fakeip_entries(family, prefix, last_used_at)`,
			`CREATE TABLE fakeip_cursors (
				family        INTEGER NOT NULL,
				prefix        TEXT NOT NULL,
				cursor_ip     BLOB NOT NULL,
				cursor_idx    INTEGER NOT NULL,
				updated_at    INTEGER NOT NULL,
				PRIMARY KEY (family, prefix)
			)`,
		},
	},
	{
		Version: 3,
		Name:    "plain_contract_model",
		Statements: []string{
			`CREATE TABLE settings_json (
				id          INTEGER PRIMARY KEY CHECK (id = 1),
				version     INTEGER NOT NULL,
				data_json   TEXT NOT NULL CHECK (json_valid(data_json)),
				updated_at  INTEGER NOT NULL
			)`,
			`CREATE TABLE inbounds_v2 (
				id                    TEXT PRIMARY KEY,
				name                  TEXT NOT NULL DEFAULT '',
				enabled               INTEGER NOT NULL,
				network_type          TEXT NOT NULL,
				protocol_type         TEXT NOT NULL,
				transport_types_json  TEXT NOT NULL CHECK (json_valid(transport_types_json)),
				updated_at            INTEGER NOT NULL,
				data_json             TEXT NOT NULL CHECK (json_valid(data_json))
			)`,
			`CREATE INDEX inbounds_v2_enabled_idx
			ON inbounds_v2(enabled)`,
			`CREATE INDEX inbounds_v2_protocol_idx
			ON inbounds_v2(protocol_type)`,
			`CREATE INDEX inbounds_v2_network_idx
			ON inbounds_v2(network_type)`,
			`CREATE TABLE nodes_v2 (
				id                TEXT PRIMARY KEY,
				name              TEXT NOT NULL,
				group_name        TEXT NOT NULL,
				origin            TEXT NOT NULL,
				enabled           INTEGER NOT NULL,
				chain_types_json  TEXT NOT NULL CHECK (json_valid(chain_types_json)),
				updated_at        INTEGER NOT NULL,
				data_json         TEXT NOT NULL CHECK (json_valid(data_json))
			)`,
			`CREATE INDEX nodes_v2_group_name_idx
			ON nodes_v2(group_name, name)`,
			`CREATE INDEX nodes_v2_origin_idx
			ON nodes_v2(origin)`,
			`CREATE TABLE node_tags_v2 (
				id            TEXT PRIMARY KEY,
				name          TEXT NOT NULL,
				members_json  TEXT NOT NULL CHECK (json_valid(members_json)),
				updated_at    INTEGER NOT NULL
			)`,
			`CREATE UNIQUE INDEX node_tags_v2_name_idx
			ON node_tags_v2(name)`,
			`CREATE TABLE resolvers_v2 (
				id             TEXT PRIMARY KEY,
				resolver_type  TEXT NOT NULL,
				host           TEXT NOT NULL,
				updated_at     INTEGER NOT NULL,
				data_json      TEXT NOT NULL CHECK (json_valid(data_json))
			)`,
			`CREATE INDEX resolvers_v2_type_idx
			ON resolvers_v2(resolver_type)`,
			`CREATE TABLE route_rules_v2 (
				id           TEXT PRIMARY KEY,
				name         TEXT NOT NULL,
				priority     INTEGER NOT NULL,
				disabled     INTEGER NOT NULL,
				action_mode  TEXT NOT NULL,
				match_type   TEXT NOT NULL,
				tag          TEXT NOT NULL DEFAULT '',
				updated_at   INTEGER NOT NULL,
				data_json    TEXT NOT NULL CHECK (json_valid(data_json))
			)`,
			`CREATE UNIQUE INDEX route_rules_v2_name_idx
			ON route_rules_v2(name)`,
			`CREATE UNIQUE INDEX route_rules_v2_priority_idx
			ON route_rules_v2(priority)`,
		},
	},
	{
		Version: 4,
		Name:    "plain_route_lists",
		Statements: []string{
			`CREATE TABLE route_lists_v2 (
				name         TEXT PRIMARY KEY,
				list_type    TEXT NOT NULL DEFAULT '',
				source_type  TEXT NOT NULL DEFAULT '',
				updated_at   INTEGER NOT NULL,
				data_json    TEXT NOT NULL CHECK (json_valid(data_json))
			)`,
			`CREATE INDEX route_lists_v2_type_idx
			ON route_lists_v2(list_type, source_type)`,
		},
	},
	{
		Version: 5,
		Name:    "telemetry_dimensions",
		Statements: []string{
			`CREATE TABLE traffic_dimension_hourly (
				bucket_start_utc  INTEGER NOT NULL,
				dimension         TEXT NOT NULL,
				value             TEXT NOT NULL,
				upload_bytes      INTEGER NOT NULL DEFAULT 0,
				download_bytes    INTEGER NOT NULL DEFAULT 0,
				updated_at        INTEGER NOT NULL,
				PRIMARY KEY (bucket_start_utc, dimension, value)
			)`,
			`CREATE INDEX traffic_dimension_hourly_lookup_idx
			ON traffic_dimension_hourly(dimension, bucket_start_utc DESC)`,
			`CREATE TABLE failure_dimension_hourly (
				bucket_start_utc  INTEGER NOT NULL,
				dimension         TEXT NOT NULL,
				value             TEXT NOT NULL,
				failed_count      INTEGER NOT NULL DEFAULT 0,
				updated_at        INTEGER NOT NULL,
				PRIMARY KEY (bucket_start_utc, dimension, value)
			)`,
			`CREATE INDEX failure_dimension_hourly_lookup_idx
			ON failure_dimension_hourly(dimension, bucket_start_utc DESC)`,
		},
	},
	{
		Version: 6,
		Name:    "compact_telemetry_dimensions",
		Statements: []string{
			`CREATE TABLE telemetry_dimension_values (
				id         INTEGER PRIMARY KEY,
				dimension  TEXT NOT NULL,
				value      TEXT NOT NULL,
				UNIQUE (dimension, value)
			)`,
			`CREATE TABLE traffic_dimension_hourly_v6 (
				bucket_start_utc  INTEGER NOT NULL,
				value_id          INTEGER NOT NULL,
				upload_bytes      INTEGER NOT NULL DEFAULT 0,
				download_bytes    INTEGER NOT NULL DEFAULT 0,
				PRIMARY KEY (bucket_start_utc, value_id),
				FOREIGN KEY (value_id) REFERENCES telemetry_dimension_values(id)
			) WITHOUT ROWID`,
			`CREATE TABLE traffic_dimension_daily_v6 (
				bucket_start_utc  INTEGER NOT NULL,
				value_id          INTEGER NOT NULL,
				upload_bytes      INTEGER NOT NULL DEFAULT 0,
				download_bytes    INTEGER NOT NULL DEFAULT 0,
				PRIMARY KEY (bucket_start_utc, value_id),
				FOREIGN KEY (value_id) REFERENCES telemetry_dimension_values(id)
			) WITHOUT ROWID`,
			`CREATE TABLE failure_dimension_hourly_v6 (
				bucket_start_utc  INTEGER NOT NULL,
				value_id          INTEGER NOT NULL,
				failed_count      INTEGER NOT NULL DEFAULT 0,
				PRIMARY KEY (bucket_start_utc, value_id),
				FOREIGN KEY (value_id) REFERENCES telemetry_dimension_values(id)
			) WITHOUT ROWID`,
			`CREATE TABLE failure_dimension_daily_v6 (
				bucket_start_utc  INTEGER NOT NULL,
				value_id          INTEGER NOT NULL,
				failed_count      INTEGER NOT NULL DEFAULT 0,
				PRIMARY KEY (bucket_start_utc, value_id),
				FOREIGN KEY (value_id) REFERENCES telemetry_dimension_values(id)
			) WITHOUT ROWID`,
			`CREATE TEMP VIEW telemetry_source_traffic_v6 AS
			SELECT
				bucket_start_utc,
				dimension,
				CASE
					WHEN dimension = 'source' AND substr(value, 1, 8) = 'http2.h-' AND instr(substr(value, 9), '-2') > 0
						THEN substr(value, 8 + instr(substr(value, 9), '-2') + 2)
					ELSE value
				END AS value,
				upload_bytes,
				download_bytes
			FROM traffic_dimension_hourly`,
			`CREATE TEMP VIEW telemetry_source_failure_v6 AS
			SELECT
				bucket_start_utc,
				dimension,
				CASE
					WHEN dimension = 'source' AND substr(value, 1, 8) = 'http2.h-' AND instr(substr(value, 9), '-2') > 0
						THEN substr(value, 8 + instr(substr(value, 9), '-2') + 2)
					ELSE value
				END AS value,
				failed_count
			FROM failure_dimension_hourly`,
			`CREATE TEMP VIEW telemetry_normalized_traffic_v6 AS
			SELECT
				bucket_start_utc,
				dimension,
				CASE
					WHEN dimension = 'source' AND instr(value, '[') > 0 AND instr(value, ']') > instr(value, '[')
						THEN substr(value, instr(value, '[') + 1, instr(value, ']') - instr(value, '[') - 1)
					WHEN dimension = 'source'
						AND (length(value) - length(replace(value, ':', ''))) = 1
						AND instr(value, ':') < length(value)
						AND substr(value, instr(value, ':') + 1) NOT GLOB '*[^0-9]*'
						THEN substr(value, 1, instr(value, ':') - 1)
					ELSE value
				END AS value,
				upload_bytes,
				download_bytes
			FROM telemetry_source_traffic_v6`,
			`CREATE TEMP VIEW telemetry_normalized_failure_v6 AS
			SELECT
				bucket_start_utc,
				dimension,
				CASE
					WHEN dimension = 'source' AND instr(value, '[') > 0 AND instr(value, ']') > instr(value, '[')
						THEN substr(value, instr(value, '[') + 1, instr(value, ']') - instr(value, '[') - 1)
					WHEN dimension = 'source'
						AND (length(value) - length(replace(value, ':', ''))) = 1
						AND instr(value, ':') < length(value)
						AND substr(value, instr(value, ':') + 1) NOT GLOB '*[^0-9]*'
						THEN substr(value, 1, instr(value, ':') - 1)
					ELSE value
				END AS value,
				failed_count
			FROM telemetry_source_failure_v6`,
			`INSERT INTO telemetry_dimension_values(dimension, value)
			SELECT dimension, value FROM telemetry_normalized_traffic_v6
			UNION
			SELECT dimension, value FROM telemetry_normalized_failure_v6`,
			`INSERT INTO traffic_dimension_hourly_v6(bucket_start_utc, value_id, upload_bytes, download_bytes)
			SELECT t.bucket_start_utc, v.id, SUM(t.upload_bytes), SUM(t.download_bytes)
			FROM telemetry_normalized_traffic_v6 t
			JOIN telemetry_dimension_values v ON v.dimension = t.dimension AND v.value = t.value
			WHERE t.bucket_start_utc >= CAST(strftime('%s', 'now') AS INTEGER) - 30 * 86400
			GROUP BY t.bucket_start_utc, v.id`,
			`INSERT INTO traffic_dimension_daily_v6(bucket_start_utc, value_id, upload_bytes, download_bytes)
			SELECT (t.bucket_start_utc / 86400) * 86400, v.id, SUM(t.upload_bytes), SUM(t.download_bytes)
			FROM telemetry_normalized_traffic_v6 t
			JOIN telemetry_dimension_values v ON v.dimension = t.dimension AND v.value = t.value
			WHERE t.bucket_start_utc < CAST(strftime('%s', 'now') AS INTEGER) - 30 * 86400
			GROUP BY (t.bucket_start_utc / 86400) * 86400, v.id`,
			`INSERT INTO failure_dimension_hourly_v6(bucket_start_utc, value_id, failed_count)
			SELECT t.bucket_start_utc, v.id, SUM(t.failed_count)
			FROM telemetry_normalized_failure_v6 t
			JOIN telemetry_dimension_values v ON v.dimension = t.dimension AND v.value = t.value
			WHERE t.bucket_start_utc >= CAST(strftime('%s', 'now') AS INTEGER) - 30 * 86400
			GROUP BY t.bucket_start_utc, v.id`,
			`INSERT INTO failure_dimension_daily_v6(bucket_start_utc, value_id, failed_count)
			SELECT (t.bucket_start_utc / 86400) * 86400, v.id, SUM(t.failed_count)
			FROM telemetry_normalized_failure_v6 t
			JOIN telemetry_dimension_values v ON v.dimension = t.dimension AND v.value = t.value
			WHERE t.bucket_start_utc < CAST(strftime('%s', 'now') AS INTEGER) - 30 * 86400
			GROUP BY (t.bucket_start_utc / 86400) * 86400, v.id`,
			`DROP VIEW telemetry_normalized_traffic_v6`,
			`DROP VIEW telemetry_normalized_failure_v6`,
			`DROP VIEW telemetry_source_traffic_v6`,
			`DROP VIEW telemetry_source_failure_v6`,
			`DROP TABLE traffic_dimension_hourly`,
			`DROP TABLE failure_dimension_hourly`,
			`ALTER TABLE traffic_dimension_hourly_v6 RENAME TO traffic_dimension_hourly`,
			`ALTER TABLE traffic_dimension_daily_v6 RENAME TO traffic_dimension_daily`,
			`ALTER TABLE failure_dimension_hourly_v6 RENAME TO failure_dimension_hourly`,
			`ALTER TABLE failure_dimension_daily_v6 RENAME TO failure_dimension_daily`,
			`CREATE INDEX traffic_dimension_hourly_lookup_idx
			ON traffic_dimension_hourly(value_id, bucket_start_utc DESC)`,
			`CREATE INDEX traffic_dimension_daily_lookup_idx
			ON traffic_dimension_daily(value_id, bucket_start_utc DESC)`,
			`CREATE INDEX failure_dimension_hourly_lookup_idx
			ON failure_dimension_hourly(value_id, bucket_start_utc DESC)`,
			`CREATE INDEX failure_dimension_daily_lookup_idx
			ON failure_dimension_daily(value_id, bucket_start_utc DESC)`,
		},
	},
	{
		Version: 7,
		Name:    "route_registries",
		Statements: []string{
			`CREATE TABLE route_registries (
				id          TEXT PRIMARY KEY,
				name        TEXT NOT NULL,
				url         TEXT NOT NULL,
				enabled     INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1)),
				builtin     INTEGER NOT NULL DEFAULT 0 CHECK (builtin IN (0, 1)),
				updated_at  INTEGER NOT NULL
			)`,
			`CREATE INDEX route_registries_enabled_name_idx
			ON route_registries(enabled, name COLLATE NOCASE)`,
			`INSERT INTO route_registries(id, name, url, enabled, builtin, updated_at)
			VALUES (
				'kitte',
				'Kitte',
				'https://raw.githubusercontent.com/yuhaiin/kitte/auto-update/manifest.json',
				1,
				1,
				0
			)`,
		},
	},
	{
		Version: 8,
		Name:    "route_identity_and_ownership",
		Statements: []string{
			`ALTER TABLE route_rules_v2 ADD COLUMN revision INTEGER NOT NULL DEFAULT 1`,
			`UPDATE route_rules_v2 SET data_json = json_set(data_json, '$.id', id, '$.revision', revision)`,
			`CREATE TABLE route_lists_owned (
				id TEXT PRIMARY KEY,
				name TEXT NOT NULL,
				owner_rule_id TEXT REFERENCES route_rules_v2(id) ON DELETE CASCADE,
				list_type TEXT NOT NULL,
				source_type TEXT NOT NULL,
				updated_at INTEGER NOT NULL,
				data_json TEXT NOT NULL CHECK (json_valid(data_json))
			)`,
			`INSERT INTO route_lists_owned(id, name, list_type, source_type, updated_at, data_json)
			 SELECT name, name, list_type, source_type, updated_at, json_set(data_json, '$.id', name)
			 FROM route_lists_v2`,
			`DROP TABLE route_lists_v2`,
			`ALTER TABLE route_lists_owned RENAME TO route_lists_v2`,
			`CREATE INDEX route_lists_owner_idx ON route_lists_v2(owner_rule_id)`,
			`CREATE INDEX route_lists_v2_type_idx ON route_lists_v2(list_type, source_type)`,
			`CREATE UNIQUE INDEX route_lists_shared_name_idx ON route_lists_v2(name) WHERE owner_rule_id IS NULL`,
		},
	},
	{
		Version: 9,
		Name:    "outbound_selectors",
		Statements: []string{
			`CREATE TABLE outbound_selectors (
				id TEXT PRIMARY KEY,
				name TEXT NOT NULL,
				node_id TEXT NOT NULL REFERENCES nodes_v2(id),
				revision INTEGER NOT NULL
			)`,
			`CREATE INDEX outbound_selectors_node_idx ON outbound_selectors(node_id)`,
		},
	},
	{Version: 10, Name: "replace_route_aliases", Transform: upgradeStoredRouteBindings},
	{Version: 11, Name: "route_configuration_versions", Transform: addRouteConfigurationVersions},
	{Version: 12, Name: "http_gateway", Statements: []string{
		`CREATE TABLE gateway_configuration (id INTEGER PRIMARY KEY CHECK(id=1), revision INTEGER NOT NULL, data_json TEXT NOT NULL CHECK(json_valid(data_json)))`,
		`CREATE TABLE gateway_references (owner_id TEXT NOT NULL, owner_name TEXT NOT NULL, node_id TEXT REFERENCES nodes_v2(id), selector_id TEXT REFERENCES outbound_selectors(id), inbound_id TEXT REFERENCES inbounds_v2(id))`,
		`CREATE INDEX gateway_node_ref ON gateway_references(node_id)`,
		`CREATE INDEX gateway_selector_ref ON gateway_references(selector_id)`,
		`CREATE INDEX gateway_inbound_ref ON gateway_references(inbound_id)`,
		`CREATE TABLE gateway_ca (id INTEGER PRIMARY KEY CHECK(id=1), revision INTEGER NOT NULL, certificate_pem BLOB NOT NULL, private_key_pem BLOB NOT NULL)`,
	}},
	{Version: 13, Name: "gateway_statistics", Statements: []string{
		`CREATE TABLE gateway_statistics (
			gateway_id TEXT PRIMARY KEY,
			requests INTEGER NOT NULL DEFAULT 0,
			blocked INTEGER NOT NULL DEFAULT 0,
			forwarded INTEGER NOT NULL DEFAULT 0,
			errors INTEGER NOT NULL DEFAULT 0,
			tls_failures INTEGER NOT NULL DEFAULT 0,
			protocol_failures INTEGER NOT NULL DEFAULT 0,
			duration_ns INTEGER NOT NULL DEFAULT 0,
			updated_at INTEGER NOT NULL
		)`,
	}},
	{Version: 14, Name: "inbound_ingress_statistics", Statements: []string{
		`CREATE TABLE inbound_statistics (
			inbound_id TEXT PRIMARY KEY,
			accepted_streams INTEGER NOT NULL DEFAULT 0 CHECK(accepted_streams >= 0),
			received_packets INTEGER NOT NULL DEFAULT 0 CHECK(received_packets >= 0),
			received_pings INTEGER NOT NULL DEFAULT 0 CHECK(received_pings >= 0),
			updated_at INTEGER NOT NULL
		)`,
	}},
	{Version: 15, Name: "outbound_observability", Statements: []string{
		`CREATE TABLE node_runtime_stats (
			node_id TEXT PRIMARY KEY REFERENCES nodes_v2(id) ON DELETE CASCADE,
			data_json TEXT NOT NULL CHECK(json_valid(data_json)),
			updated_at INTEGER NOT NULL
		)`,
	}},
	{Version: 16, Name: "fakeip_pool_counts", Statements: []string{
		`CREATE TABLE fakeip_pool_counts (
			family INTEGER NOT NULL,
			prefix TEXT NOT NULL,
			entry_count INTEGER NOT NULL CHECK(entry_count >= 0),
			PRIMARY KEY(family, prefix)
		)`,
		`INSERT INTO fakeip_pool_counts(family, prefix, entry_count)
		 SELECT family, prefix, COUNT(*) FROM fakeip_entries GROUP BY family, prefix`,
		`CREATE TRIGGER fakeip_count_insert AFTER INSERT ON fakeip_entries BEGIN
			INSERT INTO fakeip_pool_counts(family, prefix, entry_count) VALUES(NEW.family, NEW.prefix, 1)
			ON CONFLICT(family, prefix) DO UPDATE SET entry_count = entry_count + 1;
		END`,
		`CREATE TRIGGER fakeip_count_delete AFTER DELETE ON fakeip_entries BEGIN
			UPDATE fakeip_pool_counts SET entry_count = entry_count - 1
			WHERE family = OLD.family AND prefix = OLD.prefix;
		END`,
		`CREATE TRIGGER fakeip_count_move AFTER UPDATE OF family, prefix ON fakeip_entries
		 WHEN OLD.family != NEW.family OR OLD.prefix != NEW.prefix BEGIN
			UPDATE fakeip_pool_counts SET entry_count = entry_count - 1
			WHERE family = OLD.family AND prefix = OLD.prefix;
			INSERT INTO fakeip_pool_counts(family, prefix, entry_count) VALUES(NEW.family, NEW.prefix, 1)
			ON CONFLICT(family, prefix) DO UPDATE SET entry_count = entry_count + 1;
		END`,
	}},
	userUsageMigration,
	{Version: 18, Name: "intelligent_selectors", Statements: []string{
		`ALTER TABLE outbound_selectors ADD COLUMN policy_json TEXT NOT NULL DEFAULT 'null' CHECK(json_valid(policy_json))`,
		`CREATE TABLE node_speed_budget (id INTEGER PRIMARY KEY CHECK(id=1), day INTEGER NOT NULL, reserved_bytes INTEGER NOT NULL CHECK(reserved_bytes>=0))`,
	}},
	{Version: 19, Name: "node_monitoring", Statements: []string{
		`CREATE TABLE node_monitoring_settings(id INTEGER PRIMARY KEY CHECK(id=1), data_json TEXT NOT NULL CHECK(json_valid(data_json)))`,
	}},
	{Version: 20, Name: "measurement_transport_accounting", Statements: []string{
		`ALTER TABLE node_speed_budget ADD COLUMN accounting_version INTEGER NOT NULL DEFAULT 1 CHECK(accounting_version IN(1,2))`,
	}},
	{Version: 21, Name: "backup_recovery_history", Statements: []string{
		`CREATE TABLE backup_recovery_history (
			id TEXT PRIMARY KEY,
			created_at INTEGER NOT NULL,
			state TEXT NOT NULL,
			data_json TEXT NOT NULL CHECK (json_valid(data_json))
		)`,
		`CREATE INDEX backup_recovery_history_created ON backup_recovery_history(created_at DESC, id)`,
		`CREATE INDEX backup_recovery_history_state ON backup_recovery_history(state, created_at)`,
		`CREATE UNIQUE INDEX backup_recovery_single_capture ON backup_recovery_history((1)) WHERE state IN ('queued','capturing')`,
	}},
	{Version: 22, Name: "backup_recovery_imports", Statements: []string{
		`CREATE TABLE backup_recovery_imports (
			id TEXT PRIMARY KEY,
			expires_at INTEGER NOT NULL,
			state TEXT NOT NULL,
			data_json TEXT NOT NULL CHECK (json_valid(data_json))
		)`,
		`CREATE INDEX backup_recovery_imports_expiry ON backup_recovery_imports(expires_at,id)`,
	}},
	{Version: 23, Name: "backup_recovery_activation", Statements: []string{
		`CREATE UNIQUE INDEX backup_recovery_single_activation ON backup_recovery_imports((1)) WHERE state='activating'`,
	}},
	managedCertificatesMigration,
	configurationChangesMigration,
	fakeDNSSharedListsMigration,
	dnsQueryHistoryMigration,
	shareFeedsMigration,
	dropConfigurationChangesMigration,
	// Earlier versions created this table when they first used it.
	{Version: 30, Name: "inbound_traffic_control", Statements: []string{
		`CREATE TABLE IF NOT EXISTS inbound_traffic_control (id INTEGER PRIMARY KEY CHECK(id=1), config_json TEXT NOT NULL)`,
	}},
	// Every index costs a write per row.
	{Version: 31, Name: "drop_redundant_indexes", Statements: []string{
		// Prefixes of a primary key or a unique constraint.
		`DROP INDEX IF EXISTS fakeip_entries_ip_idx`,
		`DROP INDEX IF EXISTS settings_kv_section_idx`,
		// Few distinct values: reading the newest rows and filtering them is as good.
		`DROP INDEX IF EXISTS dns_query_history_qtype`,
		`DROP INDEX IF EXISTS dns_query_history_inbound`,
		`DROP INDEX IF EXISTS dns_query_history_source`,
	}},
}
