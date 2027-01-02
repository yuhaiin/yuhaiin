package httpapi

import (
	"context"
	json "encoding/json/v2"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	contractinbound "github.com/Asutorufa/yuhaiin/pkg/contract/inbound"
	contractnode "github.com/Asutorufa/yuhaiin/pkg/contract/node"
	contractresolver "github.com/Asutorufa/yuhaiin/pkg/contract/resolver"
	contractroute "github.com/Asutorufa/yuhaiin/pkg/contract/route"
	storagesqlite "github.com/Asutorufa/yuhaiin/pkg/db/sqlite"
	"github.com/Asutorufa/yuhaiin/pkg/store"
)

func TestRegisterPatternsAreServeMuxCompatible(t *testing.T) {
	mux := http.NewServeMux()
	Register(func(pattern string, handler func(http.ResponseWriter, *http.Request) error) {
		mux.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
			_ = handler(w, r)
		})
	}, Services{})
}

type nodeExtraInfoControllerStub struct {
	NodeController
	info contractnode.NodeExtraInfo
	err  error
}

func (s nodeExtraInfoControllerStub) ExtraInfo(context.Context, string) (contractnode.NodeExtraInfo, error) {
	return s.info, s.err
}

func TestNodeExtraInfo(t *testing.T) {
	want := contractnode.NodeExtraInfo{GlobalProtect: &contractnode.GlobalProtectInfo{
		TunnelPrefix:     "192.0.2.8/32",
		AccessRoutesIPv4: []string{"198.51.100.0/24"},
	}}
	api := rpcAPI{services: Services{Node: nodeExtraInfoControllerStub{info: want}}}
	got, err := api.nodeExtraInfo(t.Context(), &idRequest{ID: "pa-node"})
	if err != nil {
		t.Fatalf("node extra info failed: %v", err)
	}
	if got.GlobalProtect == nil || got.GlobalProtect.TunnelPrefix != want.GlobalProtect.TunnelPrefix ||
		len(got.GlobalProtect.AccessRoutesIPv4) != 1 || got.GlobalProtect.AccessRoutesIPv4[0] != "198.51.100.0/24" {
		t.Fatalf("node extra info = %+v, want %+v", got, want)
	}

	api.services.Node = nodeExtraInfoControllerStub{err: store.ErrNotFound}
	if _, err := api.nodeExtraInfo(t.Context(), &idRequest{ID: "inactive-node"}); err == nil {
		t.Fatal("missing runtime extra info was accepted")
	} else if rpcErr, ok := err.(*rpcError); !ok || rpcErr.status != http.StatusNotFound {
		t.Fatalf("missing runtime extra info error = %v, want 404 rpc error", err)
	}
}

type resolverCacheAPIStub struct{}

func (resolverCacheAPIStub) Cache(context.Context) (contractresolver.DNSCacheList, error) {
	return contractresolver.DNSCacheList{Items: []contractresolver.DNSCacheEntry{{
		Resolver: "active", Domain: "example.com", QueryType: "A", Rcode: "NOERROR", ExpiresIn: 30,
	}}}, nil
}

func (resolverCacheAPIStub) ClearCache(_ context.Context, resolver, domain string) (contractresolver.DNSCacheClearResponse, error) {
	if resolver == "missing" {
		return contractresolver.DNSCacheClearResponse{}, contractresolver.ErrDNSCacheNotFound
	}
	if strings.Contains(domain, " ") {
		return contractresolver.DNSCacheClearResponse{}, errors.New("invalid domain")
	}
	return contractresolver.DNSCacheClearResponse{Removed: 2}, nil
}

func TestResolverCacheAPI(t *testing.T) {
	mux := http.NewServeMux()
	Register(func(pattern string, handler func(http.ResponseWriter, *http.Request) error) {
		mux.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
			if err := handler(w, r); err != nil {
				t.Errorf("handler %s: %v", pattern, err)
			}
		})
	}, Services{ResolverCache: resolverCacheAPIStub{}})

	listRecorder := httptest.NewRecorder()
	mux.ServeHTTP(listRecorder, httptest.NewRequest(http.MethodPost, "/api/v2/rpc/resolver.cache.get", strings.NewReader(`{}`)))
	if listRecorder.Code != http.StatusOK || !strings.Contains(listRecorder.Body.String(), `"domain":"example.com"`) {
		t.Fatalf("unexpected cache list response: code=%d body=%s", listRecorder.Code, listRecorder.Body.String())
	}

	clearRecorder := httptest.NewRecorder()
	mux.ServeHTTP(clearRecorder, httptest.NewRequest(http.MethodPost, "/api/v2/rpc/resolver.cache.delete", strings.NewReader(`{"resolver":"active","domain":"Example.com."}`)))
	if clearRecorder.Code != http.StatusOK || !strings.Contains(clearRecorder.Body.String(), `"removed":2`) {
		t.Fatalf("unexpected cache clear response: code=%d body=%s", clearRecorder.Code, clearRecorder.Body.String())
	}

	invalidRecorder := httptest.NewRecorder()
	mux.ServeHTTP(invalidRecorder, httptest.NewRequest(http.MethodPost, "/api/v2/rpc/resolver.cache.delete", strings.NewReader(`{"resolver":"active","domain":"not a domain"}`)))
	if invalidRecorder.Code != http.StatusBadRequest {
		t.Fatalf("invalid domain status=%d body=%s, want 400", invalidRecorder.Code, invalidRecorder.Body.String())
	}

	missingRecorder := httptest.NewRecorder()
	mux.ServeHTTP(missingRecorder, httptest.NewRequest(http.MethodPost, "/api/v2/rpc/resolver.cache.delete", strings.NewReader(`{"resolver":"missing","domain":"example.com"}`)))
	if missingRecorder.Code != http.StatusNotFound {
		t.Fatalf("missing resolver status=%d body=%s, want 404", missingRecorder.Code, missingRecorder.Body.String())
	}
}

type listConfigRuntimeStub struct {
	store *store.RouteSettingsStore
}

type routeRuntimeStub struct {
	applyAt int64
	applied *int
}

func (routeRuntimeStub) ScheduleApply() {}
func (s routeRuntimeStub) Apply(context.Context) error {
	*s.applied++
	return nil
}
func (s routeRuntimeStub) ActivationStatus(context.Context) (contractroute.RuleActivationStatus, error) {
	return contractroute.RuleActivationStatus{ApplyAt: s.applyAt}, nil
}
func (routeRuntimeStub) Test(context.Context, string) (contractroute.RuleTestResponse, error) {
	return contractroute.RuleTestResponse{}, nil
}
func (routeRuntimeStub) BlockHistory(context.Context) (contractroute.BlockHistoryList, error) {
	return contractroute.BlockHistoryList{}, nil
}

type activationListRuntimeStub struct {
	listConfigRuntimeStub
	refreshAt int64
	applied   *int
}

func (s activationListRuntimeStub) ApplyListChangesNow() error {
	*s.applied++
	return nil
}
func (s activationListRuntimeStub) ActivationStatus() contractroute.ListActivationStatus {
	return contractroute.ListActivationStatus{HostIndexRefreshAt: s.refreshAt}
}

func TestRouteActivationIsCombined(t *testing.T) {
	listApplied, ruleApplied := 0, 0
	mux := http.NewServeMux()
	Register(func(pattern string, handler func(http.ResponseWriter, *http.Request) error) {
		mux.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
			if err := handler(w, r); err != nil {
				t.Fatal(err)
			}
		})
	}, Services{
		Lists: activationListRuntimeStub{refreshAt: 123, applied: &listApplied},
		Rules: routeRuntimeStub{applyAt: 456, applied: &ruleApplied},
	})

	statusRecorder := httptest.NewRecorder()
	mux.ServeHTTP(statusRecorder, httptest.NewRequest(http.MethodPost, "/api/v2/rpc/route.activation", strings.NewReader(`{}`)))
	if statusRecorder.Code != http.StatusOK || !strings.Contains(statusRecorder.Body.String(), `"hostIndexRefreshAt":123`) || !strings.Contains(statusRecorder.Body.String(), `"ruleApplyAt":456`) {
		t.Fatalf("unexpected activation status: code=%d body=%s", statusRecorder.Code, statusRecorder.Body.String())
	}

	applyRecorder := httptest.NewRecorder()
	mux.ServeHTTP(applyRecorder, httptest.NewRequest(http.MethodPost, "/api/v2/rpc/route.apply", strings.NewReader(`{}`)))
	if applyRecorder.Code != http.StatusOK || applyRecorder.Body.String() != "{}" || listApplied != 0 || ruleApplied != 1 {
		t.Fatalf("combined apply failed: code=%d list=%d rule=%d", applyRecorder.Code, listApplied, ruleApplied)
	}
}

func TestRuleDraftOwnsListsAndRejectsStaleUpdates(t *testing.T) {
	ctx := t.Context()
	db, err := storagesqlite.Open(ctx, filepath.Join(t.TempDir(), "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	mux := http.NewServeMux()
	Register(func(pattern string, handler func(http.ResponseWriter, *http.Request) error) {
		mux.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
			if err := handler(w, r); err != nil {
				t.Fatal(err)
			}
		})
	}, Services{RouteRules: store.NewRouteRuleStore(db.DB()), RouteLists: store.NewRouteListStore(db.DB()), RouteEditor: store.NewRouteEditorStore(db.DB())})
	body := `{"rule":{"id":"rule-a","name":"Websites","mode":"direct","revision":0,"rules":[{"type":"host","host":{"list":"private-a"}}]},"lists":[{"id":"private-a","name":"Websites","type":"host","source":{"type":"local","local":{"lists":["example.com"]}}}]}`
	call := func(operation, data string) *httptest.ResponseRecorder {
		recorder := httptest.NewRecorder()
		mux.ServeHTTP(recorder, httptest.NewRequest(http.MethodPost, "/api/v2/rpc/"+operation, strings.NewReader(data)))
		return recorder
	}
	created := call("route.rules.post", body)
	if created.Code != http.StatusOK || !strings.Contains(created.Body.String(), `"revision":1`) {
		t.Fatalf("create: %d %s", created.Code, created.Body.String())
	}
	shared := call("route.lists.get", `{}`)
	if shared.Code != http.StatusOK || strings.Contains(shared.Body.String(), "private-a") {
		t.Fatalf("private data exposed: %s", shared.Body.String())
	}
	update := strings.Replace(body, `"revision":0`, `"revision":1`, 1)
	update = strings.Replace(update, `"name":"Websites"`, `"name":"Renamed"`, 1)
	update = `{"id":"rule-a",` + update[1:]
	saved := call("route.rule.put", update)
	if saved.Code != http.StatusOK || !strings.Contains(saved.Body.String(), `"name":"Renamed"`) || !strings.Contains(saved.Body.String(), `"revision":2`) {
		t.Fatalf("update: %d %s", saved.Code, saved.Body.String())
	}
	if stale := call("route.rule.put", update); stale.Code != http.StatusConflict {
		t.Fatalf("stale: %d %s", stale.Code, stale.Body.String())
	}
	if deleted := call("route.rule.delete", `{"id":"rule-a"}`); deleted.Code != http.StatusOK {
		t.Fatalf("delete: %d %s", deleted.Code, deleted.Body.String())
	}
	if _, err := store.NewRouteListStore(db.DB()).GetRouteList(ctx, "private-a"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("private data survived rule deletion: %v", err)
	}
}

func (listConfigRuntimeStub) Refresh(context.Context) error { return nil }
func (listConfigRuntimeStub) ApplyListChanges()             {}
func (listConfigRuntimeStub) ApplyListChangesNow() error    { return nil }
func (listConfigRuntimeStub) ActivationStatus() contractroute.ListActivationStatus {
	return contractroute.ListActivationStatus{}
}

func TestRouteListConfigDoesNotOverwriteRuntimeState(t *testing.T) {
	ctx := t.Context()
	sqliteStore, err := storagesqlite.Open(ctx, filepath.Join(t.TempDir(), "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer sqliteStore.Close()
	settings := store.NewRouteSettingsStore(sqliteStore.DB())
	if err := settings.SaveListSettings(ctx, contractroute.ListConfig{LastRefreshTime: 999}); err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	Register(func(pattern string, handler func(http.ResponseWriter, *http.Request) error) {
		mux.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) { _ = handler(w, r) })
	}, Services{Lists: listConfigRuntimeStub{store: settings}, RouteSettings: settings})
	body := `{"refreshInterval":"60","lastRefreshTime":"0","error":"NOT DOWNLOAD","hostIndexDisk":true,"maxMindDbGeoIp":{"downloadUrl":"https://example.com/geo.mmdb","error":"NOT DOWNLOAD"}}`
	req := httptest.NewRequest(http.MethodPost, "/api/v2/rpc/route.lists.config.put", strings.NewReader(body))
	recorder := httptest.NewRecorder()
	mux.ServeHTTP(recorder, req)
	if recorder.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", recorder.Code, recorder.Body.String())
	}
	if !strings.Contains(recorder.Body.String(), `"lastRefreshTime":"999"`) || !strings.Contains(recorder.Body.String(), `"hostIndexDisk":true`) || strings.Contains(recorder.Body.String(), "NOT DOWNLOAD") {
		t.Fatalf("response contains stale runtime state: %s", recorder.Body.String())
	}
	got, err := settings.ListSettings(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if got.LastRefreshTime != 999 || got.Error != "" || !got.HostIndexDisk || got.MaxMindDBGeoIP.Error != "" {
		t.Fatalf("runtime state overwritten: %+v", got)
	}
}

func TestRouteListConfigRequiresTheRefreshInterval(t *testing.T) {
	db, err := storagesqlite.Open(t.Context(), filepath.Join(t.TempDir(), "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	settings := store.NewRouteSettingsStore(db.DB())
	if err := settings.SaveListSettings(t.Context(), contractroute.ListConfig{RefreshInterval: 30, LastRefreshTime: 999}); err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	Register(func(pattern string, handler func(http.ResponseWriter, *http.Request) error) {
		mux.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) { _ = handler(w, r) })
	}, Services{Lists: listConfigRuntimeStub{store: settings}, RouteSettings: settings})
	for _, tc := range []struct {
		body     string
		status   int
		interval uint64
	}{
		{`{"lastRefreshTime":"0","hostIndexDisk":true,"revision":%d}`, http.StatusBadRequest, 30},
		{`{"refreshInterval":"","hostIndexDisk":true,"revision":%d}`, http.StatusBadRequest, 30},
		{`{"refreshInterval":null,"hostIndexDisk":true,"revision":%d}`, http.StatusBadRequest, 30},
		{`{"refreshInterval":"60","lastRefreshTime":"","hostIndexDisk":true,"revision":%d}`, http.StatusOK, 60},
		{`{"refreshInterval":"90","hostIndexDisk":true,"revision":%d}`, http.StatusOK, 90},
		{`{"refreshInterval":"0","lastRefreshTime":"0","hostIndexDisk":true,"revision":%d}`, http.StatusOK, 0},
	} {
		current, err := settings.ListSettings(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		body := fmt.Sprintf(tc.body, current.Revision)
		recorder := httptest.NewRecorder()
		mux.ServeHTTP(recorder, httptest.NewRequest(http.MethodPost, "/api/v2/rpc/route.lists.config.put", strings.NewReader(body)))
		if recorder.Code != tc.status {
			t.Errorf("%s: status=%d body=%s", body, recorder.Code, recorder.Body)
		}
		got, err := settings.ListSettings(t.Context())
		if err != nil || got.RefreshInterval != tc.interval || got.LastRefreshTime != 999 {
			t.Errorf("%s: stored %+v, %v", body, got, err)
		}
	}
}

func TestInboundCRUD(t *testing.T) {
	ctx := t.Context()
	sqliteStore, err := storagesqlite.Open(ctx, filepath.Join(t.TempDir(), "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = sqliteStore.Close() }()

	mux := http.NewServeMux()
	Register(func(pattern string, handler func(http.ResponseWriter, *http.Request) error) {
		mux.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
			if err := handler(w, r); err != nil {
				_ = writeError(w, http.StatusInternalServerError, "internal", err.Error())
			}
		})
	}, Services{Inbounds: store.NewInboundStore(sqliteStore.DB())})

	inbound := contractinbound.Inbound{
		ID:      "reversetcp",
		Name:    "Reverse TCP",
		Enabled: true,
		Network: contractinbound.NewTypedNetwork(contractinbound.TCPUDPNetwork{Host: ":9002", UDP: contractinbound.UDPTCPOnly}),
		Transports: []contractinbound.Transport{
			contractinbound.NewTypedTransport(contractinbound.NormalTransport{}),
		},
		Protocol: contractinbound.NewTypedProtocol(contractinbound.ReverseTCPProtocol{Target: "127.0.0.1:3000"}),
	}
	body, err := json.Marshal(inbound)
	if err != nil {
		t.Fatal(err)
	}

	post := httptest.NewRequest(http.MethodPost, "/api/v2/rpc/inbounds.post", strings.NewReader(string(body)))
	postRecorder := httptest.NewRecorder()
	mux.ServeHTTP(postRecorder, post)
	if postRecorder.Code != http.StatusOK {
		t.Fatalf("POST status = %d body = %s", postRecorder.Code, postRecorder.Body.String())
	}

	get := httptest.NewRequest(http.MethodPost, "/api/v2/rpc/inbound.get", strings.NewReader(`{"id":"reversetcp"}`))
	getRecorder := httptest.NewRecorder()
	mux.ServeHTTP(getRecorder, get)
	if getRecorder.Code != http.StatusOK {
		t.Fatalf("GET status = %d body = %s", getRecorder.Code, getRecorder.Body.String())
	}
	if !strings.Contains(getRecorder.Body.String(), `"reverse_tcp"`) {
		t.Fatalf("GET body missing reverse_tcp tagged field: %s", getRecorder.Body.String())
	}
	if strings.Contains(getRecorder.Body.String(), `"config"`) {
		t.Fatalf("GET body contains config wrapper: %s", getRecorder.Body.String())
	}

	list := httptest.NewRequest(http.MethodPost, "/api/v2/rpc/inbounds.get", strings.NewReader(`{"page":1,"page_size":10,"query":"reverse"}`))
	listRecorder := httptest.NewRecorder()
	mux.ServeHTTP(listRecorder, list)
	if listRecorder.Code != http.StatusOK {
		t.Fatalf("LIST status = %d body = %s", listRecorder.Code, listRecorder.Body.String())
	}
	if !strings.Contains(listRecorder.Body.String(), `"items"`) || strings.Contains(listRecorder.Body.String(), `"names"`) {
		t.Fatalf("LIST body is not v2 list shape: %s", listRecorder.Body.String())
	}
}

func TestTunAutoFakeIPRouteRoundTrip(t *testing.T) {
	ctx := t.Context()
	db, err := storagesqlite.Open(ctx, filepath.Join(t.TempDir(), "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	mux := http.NewServeMux()
	Register(func(pattern string, handler func(http.ResponseWriter, *http.Request) error) {
		mux.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
			if err := handler(w, r); err != nil {
				t.Fatal(err)
			}
		})
	}, Services{Inbounds: store.NewInboundStore(db.DB())})
	for _, flag := range []string{`,"autoFakeIpRoute":true`, `,"autoFakeIpRoute":false`, ""} {
		body := `{"id":"tun","name":"tun","enabled":false,"network":{"type":"empty","empty":{}},"protocol":{"type":"tun","tun":{"routes":["192.0.2.0/24"]` + flag + `}}}`
		saved := httptest.NewRecorder()
		mux.ServeHTTP(saved, httptest.NewRequest(http.MethodPost, "/api/v2/rpc/inbound.put", strings.NewReader(body)))
		if saved.Code != http.StatusOK {
			t.Fatalf("save: %d %s", saved.Code, saved.Body.String())
		}
		loaded := httptest.NewRecorder()
		mux.ServeHTTP(loaded, httptest.NewRequest(http.MethodPost, "/api/v2/rpc/inbound.get", strings.NewReader(`{"id":"tun"}`)))
		if loaded.Code != http.StatusOK {
			t.Fatalf("load: %d %s", loaded.Code, loaded.Body.String())
		}
		var value contractinbound.Inbound
		if err := json.Unmarshal(loaded.Body.Bytes(), &value); err != nil {
			t.Fatal(err)
		}
		if value.Protocol.Tun.AutoFakeIPRoute != strings.Contains(flag, "true") || len(value.Protocol.Tun.Routes) != 1 {
			t.Fatalf("bad route flag round trip: %s", loaded.Body.String())
		}
	}
}

type fakeDNSRouteSyncErrorStub struct{ ResolverConfigController }

func (fakeDNSRouteSyncErrorStub) SaveFakeDNS(_ context.Context, req contractresolver.FakeDNS) (contractresolver.FakeDNS, error) {
	return req, errors.New("update FakeIP routes for TUN: injected route failure")
}

func TestFakeDNSRouteSyncErrorIsReturned(t *testing.T) {
	mux := http.NewServeMux()
	Register(func(pattern string, handler func(http.ResponseWriter, *http.Request) error) {
		mux.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
			if err := handler(w, r); err != nil {
				t.Fatal(err)
			}
		})
	}, Services{ResolverConfig: fakeDNSRouteSyncErrorStub{}})
	recorder := httptest.NewRecorder()
	mux.ServeHTTP(recorder, httptest.NewRequest(http.MethodPost, "/api/v2/rpc/resolver.fakedns.put", strings.NewReader(`{"ipv4Range":"198.19.0.0/16","ipv6Range":"2001:2::/64"}`)))
	if recorder.Code == http.StatusOK || !strings.Contains(recorder.Body.String(), "injected route failure") {
		t.Fatalf("sync failure reported as success: %d %s", recorder.Code, recorder.Body.String())
	}
}

func (listConfigRuntimeStub) GeoIPCountries() (contractroute.GeoIPCountries, error) {
	return contractroute.GeoIPCountries{Codes: []string{"CN", "JP"}, Loaded: true}, nil
}
