package backup

import (
	"bytes"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	testfixture "github.com/Asutorufa/yuhaiin/pkg/backup/internal/testfixture"
	contractbackup "github.com/Asutorufa/yuhaiin/pkg/contract/backup"
	contractnode "github.com/Asutorufa/yuhaiin/pkg/contract/node"
	storagesqlite "github.com/Asutorufa/yuhaiin/pkg/db/sqlite"
	"github.com/Asutorufa/yuhaiin/pkg/gateway"
	"github.com/Asutorufa/yuhaiin/pkg/net/netapi"
	"github.com/Asutorufa/yuhaiin/pkg/net/proxy/direct"
	"github.com/Asutorufa/yuhaiin/pkg/paths"
	"github.com/Asutorufa/yuhaiin/pkg/store"
	backupstore "github.com/Asutorufa/yuhaiin/pkg/store/backup"
	"go.uber.org/goleak"
)

func TestConfigurationExportDoesNotContainPrivateRuntimeMaterial(t *testing.T) {
	db, err := testfixture.OpenState(t.Context(), filepath.Join(t.TempDir(), "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := backupstore.New(db.DB()).Save(t.Context(), contractbackup.Option{S3: contractbackup.S3{Enabled: true, AccessKey: "s3-access-key-marker", SecretKey: "s3-secret-key-marker"}}); err != nil {
		t.Fatal(err)
	}
	activeNodes := []contractnode.Node{
		{ID: "current-direct", Name: "Current direct", Origin: "manual", Enabled: true, Chain: []contractnode.Protocol{{Type: "direct", Direct: &contractnode.Direct{}}}},
		{ID: "current-set", Name: "Current set", Origin: "manual", Enabled: true, Chain: []contractnode.Protocol{{Type: "set", Set: &contractnode.Set{Nodes: []string{"current-direct"}}}}},
	}
	for _, node := range activeNodes {
		if err := store.NewNodeStore(db.DB()).Save(t.Context(), node, 1); err != nil {
			t.Fatal(err)
		}
	}
	activeSelectors := []contractnode.Selector{
		{ID: "current-manual", Name: "Current manual", NodeID: "current-set"},
		{ID: "current-auto", Name: "Current auto", NodeID: "current-direct", Policy: &contractnode.SelectorPolicy{
			Mode: "weighted", Candidates: []contractnode.SelectorCandidate{{NodeID: "current-direct", Enabled: true, Weight: 3}, {NodeID: "current-set", Enabled: true, Weight: 1}},
			LatencyTarget: "https://example.org/probe", SpeedTarget: "https://example.org/download", UploadTarget: "https://example.org/upload",
			Probe: &contractnode.ProbeSchedule{LatencyTarget: "https://example.org/override"},
		}},
	}
	for i := range activeSelectors {
		activeSelectors[i], err = store.NewSelectorStore(db.DB()).Save(t.Context(), activeSelectors[i])
		if err != nil {
			t.Fatal(err)
		}
	}
	const publicMonitoring = `{"probe":{"enabled":false,"latencyTarget":"https://example.org/probe"},"speed":{"enabled":false,"test":{"url":"https://example.org/download"}},"uploadSpeed":{"enabled":false,"test":{"url":"https://example.org/upload"}}}`
	if _, err := db.DB().Write().ExecContext(t.Context(), `INSERT INTO node_monitoring_settings(id,data_json) VALUES(1,?)`, publicMonitoring); err != nil {
		t.Fatal(err)
	}
	checkActiveResources := func(restored *storagesqlite.Store) {
		t.Helper()
		for _, want := range activeNodes {
			got, err := store.NewNodeStore(restored.DB()).Get(t.Context(), want.ID)
			if err != nil || !reflect.DeepEqual(got, want) {
				t.Fatal("configuration migration changed current node or Set", want.ID, err)
			}
		}
		for _, want := range activeSelectors {
			got, err := store.NewSelectorStore(restored.DB()).Get(t.Context(), want.ID)
			if err != nil || !reflect.DeepEqual(got, want) {
				t.Fatal("configuration migration changed current selector", want.ID, err)
			}
		}
		var got string
		if err := restored.DB().Read().QueryRowContext(t.Context(), `SELECT data_json FROM node_monitoring_settings WHERE id=1`).Scan(&got); err != nil || got != publicMonitoring {
			t.Fatal("configuration migration changed public monitoring targets", err)
		}
	}
	for _, statement := range []string{
		`INSERT INTO settings_json(id,version,data_json,updated_at) VALUES(1,1,'{"privateKey":"legacy-root-private-marker","unknown":{"authorization":"legacy-root-credential-marker"}}',1)`,
		`INSERT INTO managed_certificates(id,revision,config_json,status_json) VALUES('cert',1,'{}','{}')`,
		`INSERT INTO managed_certificate_material VALUES('cert','certificate','site-private-key-marker')`,
		`INSERT INTO certificate_acme_accounts VALUES('https://ca.invalid','mail@example.com','acme-private-key-marker','')`,
		`INSERT INTO certificate_dns_providers VALUES('provider',1,'{}','dns-provider-token-marker')`,
		`INSERT INTO gateway_ca VALUES(1,1,'certificate','gateway-ca-private-key-marker')`,
		`INSERT INTO metadata(key,value) VALUES('private_runtime_marker','private-runtime-marker')`,
		`INSERT INTO nodes_v2(id,name,group_name,origin,enabled,chain_types_json,updated_at,data_json) VALUES('wg','WireGuard','','manual',1,'["wireguard"]',0,'{"id":"wg","name":"WireGuard","origin":"manual","enabled":true,"chain":[{"type":"wireguard","wireguard":{"secretKey":"wire-private-marker","peers":[{"preSharedKey":"wire-preshared-marker"}]}}]}')`,
		`INSERT INTO inbounds_v2(id,name,enabled,network_type,protocol_type,transport_types_json,updated_at,data_json) VALUES('inbound','Inbound',1,'tcp_udp','http','[]',0,'{"id":"inbound","name":"Inbound","enabled":true,"network":{"type":"tcp_udp","tcp_udp":{"host":"127.0.0.1:1080"}},"transports":[],"protocol":{"type":"http","http":{"username":"alice","password":"inbound-password-marker"}}}')`,
		`INSERT INTO nodes(hash,group_name,name,origin,selected_tcp,search_text,updated_at,data_json) VALUES('legacy','fixture','Legacy',1,1,'legacy-search-secret-marker',1,'{"name":"Legacy","identityRecord":"legacy-node-opaque-marker","wireguard":{"secretKey":"legacy-wire-key-marker"}}')`,
		`INSERT INTO nodes_fts(rowid,name,group_name,search_text) SELECT id,name,group_name,search_text FROM nodes WHERE hash='legacy'`,
		`INSERT INTO inbounds(name,enabled,inbound_type,listen_host,updated_at,data_json) VALUES('legacy-inbound',1,'http','127.0.0.1:1080',1,'{"name":"legacy-inbound","identityRecord":"legacy-inbound-opaque-marker","http":{"password":"legacy-password-marker"}}')`,
		`INSERT INTO node_tags(tag_name,target_kind,target_id,updated_at) VALUES('legacy-tag-marker','node','legacy',1)`,
		`INSERT INTO subscriptions(name,updated_at,data_json) VALUES('upstream',1,'{"name":"upstream","url":"https://example.com/subscription-path-marker","type":"reserve"}')`,
		`INSERT INTO share_feeds(id,updated_at,data_json) VALUES('publication',1,'{"name":"publication","enabled":true,"token":"share-token-marker","entries":[{"kind":"node","value":"wg"}]}')`,
		`INSERT INTO gateway_configuration(id,revision,data_json) VALUES(1,1,'{"version":2,"revision":1,"gateways":[{"id":"g1","name":"Protected","enabled":true,"revision":1,"policies":[{"id":"policy","name":"auth","enabled":true,"match":{"all":[{"field":"header","operator":"exact","key":"Authorization","values":["Bearer condition-secret-marker"]},{"not":{"field":"query","operator":"exact","key":"token","values":["query-secret-marker"]}}]},"action":{"type":"forward","rewrite":{"query":"token=rewrite-query-secret-marker","headers":{"Authorization":["Bearer rewrite-secret-marker"]}},"responseHeaders":{"Set-Cookie":["session=response-secret-marker"]}}}],"backendPools":[],"filters":[],"fallback":{"type":"block","rewrite":{}}},{"id":"g2","name":"Unchanged","enabled":true,"revision":1,"policies":[],"backendPools":[],"filters":[],"fallback":{"type":"block","rewrite":{}}}]}')`,
	} {
		if _, err := db.DB().Write().ExecContext(t.Context(), statement); err != nil {
			t.Fatal(err)
		}
	}
	jsonExport, err := storagesqlite.ExportConfig(t.Context(), db.DB().Write())
	if err != nil {
		t.Fatal(err)
	}
	importTarget, err := testfixture.OpenState(t.Context(), filepath.Join(t.TempDir(), "import.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer importTarget.Close()
	if err := storagesqlite.RestoreConfig(t.Context(), importTarget.DB().Write(), jsonExport); err != nil {
		t.Fatal("cannot import redacted JSON configuration", err)
	}
	checkActiveResources(importTarget)
	jsonGateway, err := store.NewGatewayStore(importTarget.DB()).Load(t.Context())
	if err != nil || len(jsonGateway.Gateways) != 2 || jsonGateway.Gateways[0].Enabled || !jsonGateway.Gateways[1].Enabled {
		t.Fatal("unsafe gateway state after JSON import", jsonGateway, err)
	}
	if rules := jsonGateway.Gateways[0].Policies; len(rules) != 1 || rules[0].Enabled {
		t.Fatal("redacted JSON gateway rule remained enabled", rules)
	}
	if _, err := gateway.CompilePolicy(jsonGateway.Gateways[0].Policies, jsonGateway.Gateways[0].Fallback); err != nil {
		t.Fatal("redacted JSON gateway policy cannot be compiled", err)
	}
	manager, err := gateway.NewManager(t.Context(), store.NewGatewayStore(importTarget.DB()), nil, nil)
	if err != nil {
		t.Fatal("cannot start imported Gateway configuration", err)
	}
	defer manager.Close()
	if status := manager.Status(); status.StartupError != "" {
		t.Fatal("cannot activate imported Gateway configuration", status.StartupError)
	}
	server, client := net.Pipe()
	defer server.Close()
	defer client.Close()
	if err := client.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if !manager.InterceptGateway(netapi.WithContext(t.Context()), &netapi.StreamMeta{Src: server}, "g1") {
		t.Fatal("routing through a redacted Gateway fell back to ordinary forwarding")
	}
	if _, err := client.Read(make([]byte, 1)); err != io.EOF {
		t.Fatalf("redacted Gateway did not reject selected traffic: %v", err)
	}
	// A client predating the safety marker can save other settings while the
	// Gateway is disabled; it must not accidentally remove the rejection guard.
	draft := manager.Config()
	draft.Gateways[0].RejectWhenDisabled = false
	saved, err := manager.Save(t.Context(), draft)
	if err != nil || !saved.Gateways[0].RejectWhenDisabled {
		t.Fatal("saving a disabled imported Gateway lost its safety guard", saved, err)
	}
	reloaded, err := store.NewGatewayStore(importTarget.DB()).Load(t.Context())
	if err != nil || !reloaded.Gateways[0].RejectWhenDisabled {
		t.Fatal("disabled Gateway safety guard was not persisted", reloaded, err)
	}
	saved.Gateways[0].Enabled = true
	saved, err = manager.Save(t.Context(), saved)
	if err != nil || !saved.Gateways[0].Enabled || saved.Gateways[0].RejectWhenDisabled {
		t.Fatal("explicitly enabling the reviewed Gateway did not release its guard", saved, err)
	}
	for _, marker := range []string{"legacy-root-private-marker", "legacy-root-credential-marker", "legacy-node-opaque-marker", "legacy-inbound-opaque-marker", "legacy-tag-marker", "site-private-key-marker", "acme-private-key-marker", "dns-provider-token-marker", "gateway-ca-private-key-marker", "private-runtime-marker", "s3-access-key-marker", "s3-secret-key-marker", "wire-private-marker", "wire-preshared-marker", "inbound-password-marker", "legacy-search-secret-marker", "legacy-wire-key-marker", "legacy-password-marker", "subscription-path-marker", "share-token-marker", "condition-secret-marker", "query-secret-marker", "rewrite-secret-marker", "response-secret-marker"} {
		if bytes.Contains(jsonExport, []byte(marker)) {
			t.Errorf("configuration export contains %s", marker)
		}
	}
	var count int
	if err := db.DB().Read().QueryRowContext(t.Context(), `SELECT count(*) FROM settings_json`).Scan(&count); err != nil || count != 1 {
		t.Fatal("sanitizing the export modified the live legacy document", count, err)
	}
	if err := db.DB().Read().QueryRowContext(t.Context(), `SELECT count(*) FROM managed_certificate_material`).Scan(&count); err != nil || count != 1 {
		t.Fatal("sanitizing the export modified the live certificate", count, err)
	}
	var liveEnabled int
	if err := db.DB().Read().QueryRowContext(t.Context(), `SELECT enabled FROM nodes_v2 WHERE id='wg'`).Scan(&liveEnabled); err != nil || liveEnabled != 1 {
		t.Fatal("sanitizing the export modified the live node", liveEnabled, err)
	}
	if err := db.DB().Read().QueryRowContext(t.Context(), `SELECT enabled FROM inbounds_v2 WHERE id='inbound'`).Scan(&liveEnabled); err != nil || liveEnabled != 1 {
		t.Fatal("sanitizing the export modified the live inbound", liveEnabled, err)
	}
	if err := db.DB().Read().QueryRowContext(t.Context(), `SELECT selected_tcp FROM nodes WHERE hash='legacy'`).Scan(&liveEnabled); err != nil || liveEnabled != 1 {
		t.Fatal("sanitizing the export changed the live legacy selection", liveEnabled, err)
	}
	if err := db.DB().Read().QueryRowContext(t.Context(), `SELECT json_extract(data_json,'$.gateways[0].enabled') FROM gateway_configuration WHERE id=1`).Scan(&liveEnabled); err != nil || liveEnabled != 1 {
		t.Fatal("sanitizing the export changed the live gateway", liveEnabled, err)
	}
	for _, table := range []string{"settings_json", "nodes", "inbounds", "node_tags", "nodes_fts"} {
		if err := importTarget.DB().Read().QueryRowContext(t.Context(), "SELECT count(*) FROM "+table).Scan(&count); err != nil || count != 0 {
			t.Fatal("export retained inactive historical data", table, count, err)
		}
	}
	if err := importTarget.DB().Read().QueryRowContext(t.Context(), `SELECT count(*) FROM subscriptions`).Scan(&count); err != nil || count != 0 {
		t.Fatal("export retained subscription URL", count, err)
	}
	var publication string
	if err := importTarget.DB().Read().QueryRowContext(t.Context(), `SELECT data_json FROM share_feeds WHERE id='publication'`).Scan(&publication); err != nil || bytes.Contains([]byte(publication), []byte(`share-token-marker`)) {
		t.Fatal("export retained the share feed token", publication, err)
	}
	if _, _, ok, err := store.NewSubscriptionStore(importTarget.DB()).ResolveShareFeed(t.Context(), ""); err != nil || ok {
		t.Fatal("redacted share feed exposes nodes with an empty token", ok, err)
	}
	var exportedEnabled int
	if err := importTarget.DB().Read().QueryRowContext(t.Context(), `SELECT enabled FROM nodes_v2 WHERE id='wg'`).Scan(&exportedEnabled); err != nil || exportedEnabled != 0 {
		t.Fatal("redacted node remained enabled in export", exportedEnabled, err)
	}
	if err := importTarget.DB().Read().QueryRowContext(t.Context(), `SELECT enabled FROM inbounds_v2 WHERE id='inbound'`).Scan(&exportedEnabled); err != nil || exportedEnabled != 0 {
		t.Fatal("redacted inbound remained enabled in export", exportedEnabled, err)
	}
}

func TestConfigurationBackupsOmitRouteRefreshErrors(t *testing.T) {
	db, err := testfixture.OpenState(t.Context(), filepath.Join(t.TempDir(), "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	for _, statement := range []string{
		`INSERT INTO route_lists(name,kind,updated_at,data_json) VALUES('legacy','remote',1,'{}')`,
		`INSERT INTO route_list_refresh(name,refresh_interval,last_refresh_time,last_error) VALUES('legacy',3600,42,'legacy-secret-marker')`,
		`INSERT INTO route_lists_v2(id,name,list_type,source_type,updated_at,data_json) VALUES('list','List','host','remote',1,'{"id":"list","name":"List","type":"host","source":{"type":"remote","remote":{"urls":["https://public.example/list"]}},"errorMsgs":["https://private.example/old-token-marker: failed"]}')`,
		`INSERT INTO settings_kv(section,key,value_json,updated_at) VALUES('route_extra','refresh_config','{"revision":3,"refresh_interval":3600,"last_refresh_time":42,"error":"refresh-secret-marker","host_index_disk":true}',1)`,
		`INSERT INTO settings_kv(section,key,value_json,updated_at) VALUES('route_extra','maxminddb_geoip','{"download_url":"https://public.example/geoip","error":"geoip-secret-marker"}',1)`,
		`INSERT INTO settings_kv(section,key,value_json,updated_at) VALUES('other','settings','{"error":"keep-unrelated-value"}',1)`,
	} {
		if _, err := db.DB().Write().ExecContext(t.Context(), statement); err != nil {
			t.Fatal(err)
		}
	}
	jsonExport, err := storagesqlite.ExportConfig(t.Context(), db.DB().Write())
	if err != nil {
		t.Fatal(err)
	}
	for _, data := range [][]byte{jsonExport} {
		for _, marker := range []string{"legacy-secret-marker", "old-token-marker", "refresh-secret-marker", "geoip-secret-marker"} {
			if bytes.Contains(data, []byte(marker)) {
				t.Fatal("configuration backup retained a route refresh error")
			}
		}
	}
	jsonTarget, err := testfixture.OpenState(t.Context(), filepath.Join(t.TempDir(), "json.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer jsonTarget.Close()
	if err := storagesqlite.RestoreConfig(t.Context(), jsonTarget.DB().Write(), jsonExport); err != nil {
		t.Fatal(err)
	}
	for _, restored := range []*storagesqlite.Store{jsonTarget} {
		var list, refresh, geo, unrelated, lastError string
		var interval, lastRefresh int
		if err := restored.DB().Read().QueryRowContext(t.Context(), `SELECT data_json FROM route_lists_v2 WHERE id='list'`).Scan(&list); err != nil {
			t.Fatal(err)
		}
		if err := restored.DB().Read().QueryRowContext(t.Context(), `SELECT value_json FROM settings_kv WHERE section='route_extra' AND key='refresh_config'`).Scan(&refresh); err != nil {
			t.Fatal(err)
		}
		if err := restored.DB().Read().QueryRowContext(t.Context(), `SELECT value_json FROM settings_kv WHERE section='route_extra' AND key='maxminddb_geoip'`).Scan(&geo); err != nil {
			t.Fatal(err)
		}
		if err := restored.DB().Read().QueryRowContext(t.Context(), `SELECT value_json FROM settings_kv WHERE section='other' AND key='settings'`).Scan(&unrelated); err != nil {
			t.Fatal(err)
		}
		if err := restored.DB().Read().QueryRowContext(t.Context(), `SELECT refresh_interval,last_refresh_time,last_error FROM route_list_refresh WHERE name='legacy'`).Scan(&interval, &lastRefresh, &lastError); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(list, "https://public.example/list") || !strings.Contains(refresh, `"refresh_interval":3600`) || !strings.Contains(geo, "https://public.example/geoip") || !strings.Contains(unrelated, "keep-unrelated-value") || interval != 3600 || lastRefresh != 42 || lastError != "" {
			t.Fatalf("route settings changed: list=%t refresh=%t geo=%t unrelated=%t interval=%d lastRefresh=%d cleared=%t", strings.Contains(list, "https://public.example/list"), strings.Contains(refresh, `"refresh_interval":3600`), strings.Contains(geo, "https://public.example/geoip"), strings.Contains(unrelated, "keep-unrelated-value"), interval, lastRefresh, lastError == "")
		}
	}
	var live string
	if err := db.DB().Read().QueryRowContext(t.Context(), `SELECT last_error FROM route_list_refresh WHERE name='legacy'`).Scan(&live); err != nil || live != "legacy-secret-marker" {
		t.Fatal("backup changed live route refresh status", err)
	}
	for _, query := range []string{
		`SELECT instr(data_json,'old-token-marker') FROM route_lists_v2 WHERE id='list'`,
		`SELECT instr(value_json,'refresh-secret-marker') FROM settings_kv WHERE section='route_extra' AND key='refresh_config'`,
		`SELECT instr(value_json,'geoip-secret-marker') FROM settings_kv WHERE section='route_extra' AND key='maxminddb_geoip'`,
	} {
		var position int
		if err := db.DB().Write().QueryRowContext(t.Context(), query).Scan(&position); err != nil || position == 0 {
			t.Fatal("backup changed live route refresh status", err)
		}
	}
}

func TestConfigurationBackupsRejectAmbiguousRouteRefreshErrors(t *testing.T) {
	db, err := testfixture.OpenState(t.Context(), filepath.Join(t.TempDir(), "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.DB().Write().ExecContext(t.Context(), `INSERT INTO route_lists_v2(id,name,list_type,source_type,updated_at,data_json) VALUES('list','List','host','remote',1,'{"errorMsgs":["first-secret"],"errorMsgs":["second-secret"]}')`); err != nil {
		t.Fatal(err)
	}
	if data, err := storagesqlite.ExportConfig(t.Context(), db.DB().Write()); err == nil || len(data) != 0 {
		t.Fatal("ambiguous route errors were exported")
	}
}

func TestConfigurationBackupsRejectCredentialBearingSourceURLs(t *testing.T) {
	for _, tc := range []struct{ name, query, document string }{
		{"list", `INSERT INTO route_lists_v2(id,name,list_type,source_type,updated_at,data_json) VALUES('list','List','host','remote',1,?)`, `{"id":"list","source":{"type":"remote","remote":{"urls":["https://example.org/list?token=private-source-marker"]}}}`},
		{"escaped list URL", `INSERT INTO route_lists_v2(id,name,list_type,source_type,updated_at,data_json) VALUES('list','List','host','remote',1,?)`, `{"source":{"remote":{"urls":["https:\u002f\u002fexample.org/list?token=private-source-marker"]}}}`},
		{"registry", `INSERT INTO route_registries(id,name,url,enabled,builtin,updated_at) VALUES('custom','Registry',?,1,0,1)`, `https://user:private-source-marker@example.org/manifest.json`},
		{"registry fragment", `INSERT INTO route_registries(id,name,url,enabled,builtin,updated_at) VALUES('custom','Registry',?,1,0,1)`, `https://example.org/manifest.json#private-source-marker`},
		{"GeoIP", `INSERT INTO settings_kv(section,key,value_json,updated_at) VALUES('route_extra','maxminddb_geoip',?,1)`, `{"download_url":"https://example.org/geoip?license_key=private-source-marker","error":""}`},
		{"resolver", `INSERT INTO resolvers_v2(id,resolver_type,host,updated_at,data_json) VALUES('private','doh',?,1,'{}')`, `https://example.org/dns-query?token=private-source-marker`},
		{"schemeless resolver", `INSERT INTO resolvers_v2(id,resolver_type,host,updated_at,data_json) VALUES('private','doh',?,1,'{}')`, `user:private-source-marker@example.org/dns-query`},
		{"resolver JSON copy", `INSERT INTO resolvers_v2(id,resolver_type,host,updated_at,data_json) VALUES('private','doh','https://example.org/dns-query',1,?)`, `{"host":"user:private-source-marker@example.org/dns-query"}`},
		{"selector latency", `INSERT INTO outbound_selectors(id,name,node_id,revision,policy_json) VALUES('s','Selector','n',1,?)`, `{"mode":"failover","candidates":[{"nodeId":"n","enabled":true,"weight":1}],"latencyTarget":"https://example.org/probe?token=private-source-marker"}`},
		{"selector download", `INSERT INTO outbound_selectors(id,name,node_id,revision,policy_json) VALUES('s','Selector','n',1,?)`, `{"mode":"failover","candidates":[{"nodeId":"n","enabled":true,"weight":1}],"speedTarget":"https://example.org/download?token=private-source-marker"}`},
		{"selector upload", `INSERT INTO outbound_selectors(id,name,node_id,revision,policy_json) VALUES('s','Selector','n',1,?)`, `{"mode":"failover","candidates":[{"nodeId":"n","enabled":true,"weight":1}],"uploadTarget":"https://example.org/upload?token=private-source-marker"}`},
		{"selector probe override", `INSERT INTO outbound_selectors(id,name,node_id,revision,policy_json) VALUES('s','Selector','n',1,?)`, `{"mode":"failover","candidates":[{"nodeId":"n","enabled":true,"weight":1}],"probe":{"enabled":true,"latencyTarget":"https://example.org/probe?token=private-source-marker"}}`},
		{"selector download test", `INSERT INTO outbound_selectors(id,name,node_id,revision,policy_json) VALUES('s','Selector','n',1,?)`, `{"mode":"failover","candidates":[{"nodeId":"n","enabled":true,"weight":1}],"speedTest":{"url":"https://example.org/download?token=private-source-marker"}}`},
		{"selector upload test", `INSERT INTO outbound_selectors(id,name,node_id,revision,policy_json) VALUES('s','Selector','n',1,?)`, `{"mode":"failover","candidates":[{"nodeId":"n","enabled":true,"weight":1}],"uploadTest":{"url":"https://example.org/upload?token=private-source-marker","direction":"upload","allowUpload":true}}`},
		{"selector periodic download", `INSERT INTO outbound_selectors(id,name,node_id,revision,policy_json) VALUES('s','Selector','n',1,?)`, `{"mode":"failover","candidates":[{"nodeId":"n","enabled":true,"weight":1}],"periodicSpeed":{"enabled":true,"test":{"url":"https://example.org/download?token=private-source-marker"}}}`},
		{"selector periodic upload", `INSERT INTO outbound_selectors(id,name,node_id,revision,policy_json) VALUES('s','Selector','n',1,?)`, `{"mode":"failover","candidates":[{"nodeId":"n","enabled":true,"weight":1}],"periodicUpload":{"enabled":true,"test":{"url":"https://example.org/upload?token=private-source-marker","direction":"upload","allowUpload":true}}}`},
		{"S3 endpoint", `INSERT OR REPLACE INTO backup_settings(id,updated_at,data_json) VALUES(1,1,?)`, `{"instanceName":"fixture","s3":{"enabled":true,"endpointUrl":"https://example.org/store?token=private-source-marker","bucket":"backups"}}`},
		{"global probe", `INSERT INTO node_monitoring_settings(id,data_json) VALUES(1,?)`, `{"probe":{"enabled":true,"latencyTarget":"https://example.org/probe?token=private-source-marker"}}`},
		{"global download", `INSERT INTO node_monitoring_settings(id,data_json) VALUES(1,?)`, `{"speed":{"enabled":true,"test":{"url":"https://example.org/download?token=private-source-marker"}}}`},
		{"global upload", `INSERT INTO node_monitoring_settings(id,data_json) VALUES(1,?)`, `{"uploadSpeed":{"enabled":true,"test":{"direction":"upload","allowUpload":true,"url":"https://example.org/upload?token=private-source-marker"}}}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db, err := testfixture.OpenState(t.Context(), filepath.Join(t.TempDir(), "state.db"))
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()
			if err := store.NewNodeStore(db.DB()).Save(t.Context(), contractnode.Node{ID: "n", Name: "Node", Origin: "manual", Enabled: true, Chain: []contractnode.Protocol{{Type: "direct", Direct: &contractnode.Direct{}}}}, 1); err != nil {
				t.Fatal(err)
			}
			if _, err := db.DB().Write().ExecContext(t.Context(), tc.query, tc.document); err != nil {
				t.Fatal(err)
			}
			if data, err := storagesqlite.ExportConfig(t.Context(), db.DB().Write()); err == nil || len(data) != 0 {
				t.Fatal("credential-bearing source URL was exported")
			} else if strings.Contains(err.Error(), "private-source-marker") {
				t.Fatal("backup refusal exposed a private source URL")
			}
		})
	}
}

func streamingBackup(t *testing.T, handler http.HandlerFunc) (*Backup, *backupstore.Store) {
	t.Helper()
	directory := t.TempDir()
	db, err := testfixture.OpenState(t.Context(), paths.PathGenerator.State(directory))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	store := backupstore.New(db.DB())
	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)
	if err := store.Save(t.Context(), contractbackup.Option{S3: contractbackup.S3{Enabled: true, EndpointURL: server.URL, Bucket: "backups", AccessKey: "access", SecretKey: "secret"}}); err != nil {
		t.Fatal(err)
	}
	b := New(store, directory, nil, direct.Default)
	t.Cleanup(func() { _ = b.Close() })
	return b, store
}

func TestBackupRepeatedScheduleChangesDoNotLeak(t *testing.T) {
	// Verify after the store closes: its open read pool owns a cleaner goroutine.
	defer goleak.VerifyNone(t, goleak.IgnoreCurrent())
	dir := t.TempDir()
	db, err := testfixture.OpenState(t.Context(), paths.PathGenerator.State(dir))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	store := backupstore.New(db.DB())
	b := New(store, dir, nil, direct.Default)
	for i := range 100 {
		if _, err := b.Save(t.Context(), contractbackup.Option{S3: contractbackup.S3{Enabled: i%2 == 0}}); err != nil {
			t.Fatal(err)
		}
	}
	if err := b.Close(); err != nil {
		t.Fatal(err)
	}
}
