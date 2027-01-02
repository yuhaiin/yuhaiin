//go:build linux && !android

package inbound

import (
	"context"
	"os"
	"testing"
	"time"

	contract "github.com/Asutorufa/yuhaiin/pkg/contract/inbound"
	"github.com/yuhaiin/sessionnet"
)

func TestDetectSSHEnvironment(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := sessionnet.Probe(ctx, sessionnet.Config{Mode: sessionnet.ModeRootless, IPv6: true}); err != nil {
		if os.Getenv("YUH_REQUIRE_ROOTLESS") == "1" {
			t.Fatalf("isolated SSH sessions are required but unavailable: %v", err)
		}
		t.Skipf("isolated SSH sessions are unavailable on this host: %v", err)
	}
	env := detectSSHEnvironment(ctx)
	t.Logf("environment: %+v session %+v", env, env.Session)
	ns, err := sessionnet.CurrentUserNamespace()
	if err != nil {
		t.Fatal(err)
	}
	wantOrigin := "inherited"
	if ns.Initial {
		wantOrigin = "host"
	}
	if env.UserNamespace.Origin != wantOrigin || env.UserNamespace.Depth != ns.Depth || !env.UserNamespace.NestedUserNamespaceSupported {
		t.Fatalf("user namespace %+v", env.UserNamespace)
	}
	if !ns.HostIDs() {
		// Deeper than Podman: only the namespace identity is verifiable.
		if env.UserNamespace.HostIDsResolved || env.Identity.HostUID != nil {
			t.Fatalf("host IDs must not be claimed at depth %d: %+v", ns.Depth, env.Identity)
		}
	}
	if env.Error != "" || env.Session == nil || !env.Session.FilesystemIdentityPreserved {
		t.Fatalf("probe session: %q %+v", env.Error, env.Session)
	}
	for name, status := range map[string]string{"user": env.Features.UserNamespace, "net": env.Features.NetworkNamespace,
		"mnt": env.Features.MountNamespace, "pid": env.Features.PIDNamespace, "idmap": env.Features.IDMapping,
		"tun": env.Features.TUN, "ipv4": env.Features.IPv4, "ipv6": env.Features.IPv6, "supervisor": env.Features.Supervisor,
		"host loopback ipv4": env.Features.HostLoopbackIPv4, "host loopback ipv6": env.Features.HostLoopbackIPv6} {
		if status != contract.SSHFeatureAvailable {
			t.Errorf("feature %s is %q", name, status)
		}
	}
	own, err := sessionnet.DefaultCredential()
	if err != nil {
		t.Fatal(err)
	}
	if env.Session.UID != own.UID || env.Session.GID != own.GID || env.Identity.NamespaceUID != uint32(os.Geteuid()) ||
		env.Session.NamespaceUID != uint32(os.Geteuid()) {
		t.Fatalf("identity %+v session %+v, want host %d:%d", env.Identity, env.Session, own.UID, own.GID)
	}
	if ns.HostIDs() && (env.Identity.HostUID == nil || *env.Identity.HostUID != own.UID) {
		t.Fatalf("host UID %v, want %d", env.Identity.HostUID, own.UID)
	}
	// A second call within the TTL is served from the cache.
	again := detectSSHEnvironment(ctx)
	if again.CheckedAt != env.CheckedAt {
		t.Fatal("detection was not cached")
	}
}
