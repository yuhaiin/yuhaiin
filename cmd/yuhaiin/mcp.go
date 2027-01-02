package main

import (
	"net/http"

	"github.com/Asutorufa/yuhaiin/internal/version"
	"github.com/Asutorufa/yuhaiin/pkg/httpapi"
	managementauth "github.com/Asutorufa/yuhaiin/pkg/management/auth"
	"github.com/Asutorufa/yuhaiin/pkg/management/mcpserver"
	"github.com/Asutorufa/yuhaiin/pkg/management/permission"
)

// mcpResource serves MCP as an OAuth protected resource of the management
// listener. Android has neither the identity middleware nor MCP.
func mcpResource(operations *httpapi.Operations) (managementauth.ResourceServer, error) {
	server, err := mcpserver.New(operations, version.Version)
	if err != nil {
		return managementauth.ResourceServer{}, err
	}
	return managementauth.ResourceServer{
		Resource: server.Resource(), Handler: server, Permission: permission.MCPConnect,
		Methods: []string{http.MethodPost, http.MethodGet, http.MethodDelete},
	}, nil
}
