package auth

import (
	"net/http"
	"strconv"

	"github.com/Asutorufa/yuhaiin/pkg/management"
	"github.com/Asutorufa/yuhaiin/pkg/management/identity"
	permission "github.com/Asutorufa/yuhaiin/pkg/management/permission"
)

func (s *Server) registerGroups(register func(string, permission.Permission, http.HandlerFunc)) {
	register("GET /api/v2/auth/groups", permission.UsersManage, func(w http.ResponseWriter, r *http.Request) {
		out, err := s.Store.Groups(r.Context())
		respond(w, out, err)
	})
	register("GET /api/v2/auth/groups/{id}", permission.UsersManage, func(w http.ResponseWriter, r *http.Request) {
		out, err := s.Store.Group(r.Context(), r.PathValue("id"))
		respond(w, out, err)
	})
	save := func(w http.ResponseWriter, r *http.Request) {
		var request identity.GroupRequest
		if !decode(r, w, &request) {
			return
		}
		p, _ := identity.FromContext(r.Context())
		out, err := s.Store.SaveGroup(r.Context(), p, r.PathValue("id"), request)
		if err == nil && s.Proxy != nil {
			err = s.Proxy.Reload()
		}
		respond(w, out, err)
	}
	register("POST /api/v2/auth/groups", permission.UsersManage, save)
	register("PUT /api/v2/auth/groups/{id}", permission.UsersManage, save)
	register("DELETE /api/v2/auth/groups/{id}", permission.UsersManage, func(w http.ResponseWriter, r *http.Request) {
		revision, err := strconv.ParseUint(r.URL.Query().Get("revision"), 10, 64)
		if err != nil {
			respond(w, nil, management.ErrInvalid)
			return
		}
		p, _ := identity.FromContext(r.Context())
		err = s.Store.DeleteGroup(r.Context(), p, r.PathValue("id"), revision)
		if err == nil && s.Proxy != nil {
			err = s.Proxy.Reload()
		}
		respond(w, struct{}{}, err)
	})
}
