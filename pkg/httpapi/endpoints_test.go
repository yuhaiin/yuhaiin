package httpapi

import (
	"net/http"
	"testing"

	"github.com/Asutorufa/yuhaiin/pkg/management/permission"
)

func serveEndpoint(services Services, name string, w http.ResponseWriter, r *http.Request) error {
	return endpointsByName[name].serveHTTP(rpcAPI{services: services}, w, r)
}

func TestEndpointTable(t *testing.T) {
	known := make(map[permission.Permission]bool)
	for _, definition := range permission.Catalog() {
		known[definition.ID] = true
	}
	for _, endpoint := range endpoints {
		if !known[endpoint.permission] {
			t.Errorf("%s uses permission %q missing from the catalog", endpoint.name, endpoint.permission)
		}
		if (endpoint.operation == nil) == (endpoint.serve == nil) {
			t.Errorf("%s must be either an operation or a stream", endpoint.name)
		}
	}
	if len(endpointsByName) != len(endpoints) || len(ManagementPermissions()) != len(endpoints) {
		t.Fatal("the endpoint table contains duplicates")
	}
}
