package auth

import (
	"net"
	"net/http"
	"net/netip"

	contract "github.com/Asutorufa/yuhaiin/pkg/contract/access"
	"github.com/Asutorufa/yuhaiin/pkg/management"
	"github.com/Asutorufa/yuhaiin/pkg/management/identity"
	permission "github.com/Asutorufa/yuhaiin/pkg/management/permission"
	"github.com/Asutorufa/yuhaiin/pkg/net/netapi"
)

type AccessPreviewRequest struct {
	CredentialID string `json:"credentialId"`
	InboundID    string `json:"inboundId"`
	Protocol     string `json:"protocol"`
	Destination  string `json:"destination"`
	ResolvedIP   string `json:"resolvedIp"`
}

func (s *Server) registerTrafficAccess(register func(string, permission.Permission, http.HandlerFunc)) {
	if s.Access == nil {
		return
	}
	register("GET /api/v2/auth/traffic-access", permission.TrafficAccessRead, func(w http.ResponseWriter, r *http.Request) { respond(w, s.Access.Controller.Config(), nil) })
	register("GET /api/v2/auth/traffic-access/status", permission.TrafficAccessRead, func(w http.ResponseWriter, r *http.Request) { respond(w, s.Access.Controller.Status(), nil) })
	register("POST /api/v2/auth/traffic-access/validate", permission.TrafficAccessWrite, func(w http.ResponseWriter, r *http.Request) {
		var config contract.Config
		if !decode(r, w, &config) {
			return
		}
		respond(w, s.Access.Validate(r.Context(), config), nil)
	})
	register("PUT /api/v2/auth/traffic-access", permission.TrafficAccessWrite, func(w http.ResponseWriter, r *http.Request) {
		var config contract.Config
		if !decode(r, w, &config) {
			return
		}
		actor, _ := identity.FromContext(r.Context())
		out, err := s.Access.Save(r.Context(), actor, config)
		respond(w, out, err)
	})
	register("POST /api/v2/auth/traffic-access/preview", permission.TrafficAccessRead, func(w http.ResponseWriter, r *http.Request) {
		var request AccessPreviewRequest
		if !decode(r, w, &request) {
			return
		}
		if s.Proxy == nil || (request.Protocol != "tcp" && request.Protocol != "udp") || request.InboundID == "" {
			respond(w, nil, management.ErrInvalid)
			return
		}
		original, err := netapi.ParseAddress(request.Protocol, request.Destination)
		if err != nil {
			respond(w, nil, management.ErrInvalid)
			return
		}
		ip, err := netip.ParseAddr(request.ResolvedIP)
		if err != nil || ip.Zone() != "" {
			respond(w, nil, management.ErrInvalid)
			return
		}
		actor, _ := identity.FromContext(r.Context())
		identity, owner, ok := s.Proxy.Identity(request.CredentialID)
		if !ok {
			respond(w, nil, management.ErrInvalid)
			return
		}
		if actor.UserID != owner && !actor.Allows(permission.UsersManage) {
			respond(w, nil, management.ErrForbidden)
			return
		}
		actual := netapi.ParseIPAddr(request.Protocol, net.IP(ip.Unmap().AsSlice()), original.Port())
		respond(w, s.Access.Controller.Preview(netapi.TrafficSubject{Identity: identity, InboundID: request.InboundID, External: true}, original, actual), nil)
	})
}
