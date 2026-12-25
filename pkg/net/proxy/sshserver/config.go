// Package sshserver provides Linux-only SSH session execution through
// Yuhaiin's normal inbound routing pipeline.
package sshserver

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Asutorufa/yuhaiin/pkg/net/proxy/processnet"
	ytls "github.com/Asutorufa/yuhaiin/pkg/net/proxy/tls"
	"github.com/yuhaiin/sessionnet"
	gossh "golang.org/x/crypto/ssh"
)

// Namespace modes. An empty mode is rootless, which is the default.
const (
	NamespaceModeRootless = "rootless"
	NamespaceModeRootful  = "rootful"
)

// Config deliberately uses a single SSH identity. User management and
// filesystem isolation are separate features and must not be inferred from
// authenticating a public key.
type Config struct {
	Listen    string
	InboundID string
	// NamespaceMode is "rootless" (default) or "rootful". Rootless sessions
	// are created inside a user namespace and need no host privilege; the
	// shell can then only run as Yuhaiin's own UID/GID unless the host
	// delegates subordinate IDs. Rootful requires root.
	NamespaceMode string
	CgroupRoot    string
	HostKey       string
	Username      string
	AuthorizedKey string
	// UID and GID are host IDs: IDs of the initial user namespace, also when
	// Yuhaiin runs inside a user namespace (for example `podman unshare`,
	// where host UID 1009 is UID 0 of Yuhaiin's namespace). In rootless mode
	// 0 selects Yuhaiin's own host identity.
	UID uint32
	GID uint32
	// ParentUID and ParentGID optionally override, in rootless mode, the
	// IDs of Yuhaiin's own user namespace that UID and GID map to (see
	// sessionnet.Credential). They never replace UID/GID.
	ParentUID         *uint32
	ParentGID         *uint32
	Shell             string
	Timezone          string
	SFTPReadOnlyPaths []string
	MTU               int
	GatewayIPv4       string
	SessionIPv4       string
	GatewayIPv6       string
	SessionIPv6       string
	FakeIPRanges      [2]netip.Prefix
	IPv6              bool
	MaxSessions       int
	AllowUnsafeShell  bool
	// HostLoopback lists the session loopback endpoints forwarded to host
	// loopback services (empty: forwarding is disabled).
	HostLoopback []processnet.HostLoopbackMapping
	// HostLoopbackDialer opens the host side of forwarded flows, recording
	// them in connection accounting. Nil dials directly.
	HostLoopbackDialer processnet.HostLoopbackDialer
	PQMode             string
}

// credential is the session credential: the target identity and, when set,
// the manual parent namespace IDs.
func (c Config) credential() *sessionnet.Credential {
	return &sessionnet.Credential{UID: c.UID, GID: c.GID, ParentUID: c.ParentUID, ParentGID: c.ParentGID}
}

// sessionMode converts the validated mode for sessionnet.
func (c Config) sessionMode() sessionnet.Mode {
	if c.NamespaceMode == NamespaceModeRootful {
		return sessionnet.ModeRootful
	}
	return sessionnet.ModeRootless
}

func (c *Config) validate() (gossh.Signer, gossh.PublicKey, error) {
	if !c.AllowUnsafeShell {
		return nil, nil, errors.New("ssh inbound: enable allowUnsafeShell only on a trusted host; network namespaces do not isolate the filesystem")
	}
	if c.Listen == "" {
		return nil, nil, errors.New("ssh inbound: listen address is required")
	}
	if _, _, err := net.SplitHostPort(c.Listen); err != nil {
		return nil, nil, fmt.Errorf("ssh inbound listen: %w", err)
	}
	if _, err := ytls.NormalizePQMode(c.PQMode); err != nil {
		return nil, nil, fmt.Errorf("ssh inbound: %w", err)
	}
	if strings.TrimSpace(c.Username) == "" || strings.ContainsAny(c.Username, "\x00\r\n") {
		return nil, nil, errors.New("ssh inbound: username is required")
	}
	switch c.NamespaceMode {
	case "":
		c.NamespaceMode = NamespaceModeRootless
	case NamespaceModeRootless, NamespaceModeRootful:
	default:
		return nil, nil, fmt.Errorf("ssh inbound: unknown namespaceMode %q; use rootless or rootful", c.NamespaceMode)
	}
	if c.ParentUID != nil || c.ParentGID != nil {
		if c.NamespaceMode != NamespaceModeRootless {
			return nil, nil, errors.New("ssh inbound: parent namespace UID/GID only apply to rootless mode")
		}
		// The override pairs an explicit target identity with parent IDs;
		// the default identity would make that pairing ambiguous.
		if c.ParentUID != nil && c.UID == 0 || c.ParentGID != nil && c.GID == 0 {
			return nil, nil, errors.New("ssh inbound: set uid/gid (the SSH target identity) explicitly when overriding the parent namespace UID/GID")
		}
	}
	if c.NamespaceMode == NamespaceModeRootless {
		// Rootless shells run as Yuhaiin's own account unless told otherwise,
		// which is UID/GID 0 when Yuhaiin itself runs as host root. The
		// account is named by its host IDs, not by the IDs of the user
		// namespace Yuhaiin may run in.
		if c.UID == 0 || c.GID == 0 {
			own, err := defaultIdentity()
			if err != nil {
				return nil, nil, fmt.Errorf("ssh inbound: %w", err)
			}
			if c.UID == 0 {
				c.UID = own.UID
			}
			if c.GID == 0 {
				c.GID = own.GID
			}
		}
	} else if c.UID == 0 || c.GID == 0 {
		return nil, nil, errors.New("ssh inbound: non-root UID and GID are required")
	}
	if c.Shell == "" {
		c.Shell = loginShell(c.UID)
	}
	if !strings.HasPrefix(c.Shell, "/") {
		return nil, nil, errors.New("ssh inbound: shell must be an absolute path")
	}
	if c.Timezone != "" {
		if len(c.Timezone) > 128 || strings.ContainsAny(c.Timezone, "\x00\r\n") {
			return nil, nil, errors.New("ssh inbound: invalid timezone")
		}
		if _, err := time.LoadLocation(c.Timezone); err != nil {
			return nil, nil, fmt.Errorf("ssh inbound: invalid timezone %q: %w", c.Timezone, err)
		}
	}
	for _, path := range c.SFTPReadOnlyPaths {
		if !filepath.IsAbs(path) || strings.ContainsRune(path, '\x00') {
			return nil, nil, errors.New("ssh inbound: sftpReadOnlyPaths must contain absolute paths")
		}
	}
	if err := processnet.ValidateHostLoopbackMappings(c.HostLoopback); err != nil {
		return nil, nil, fmt.Errorf("ssh inbound: %w", err)
	}
	if len(c.HostLoopback) > sessionnet.MaxLoopbackForwards {
		return nil, nil, fmt.Errorf("ssh inbound: at most %d host loopback mappings are supported", sessionnet.MaxLoopbackForwards)
	}
	if c.MTU == 0 {
		c.MTU = 1500
	}
	if c.MTU < 1280 || c.MTU > 9000 {
		return nil, nil, errors.New("ssh inbound: MTU must be 1280..9000")
	}
	if c.MaxSessions == 0 {
		c.MaxSessions = 8
	}
	if c.MaxSessions < 1 || c.MaxSessions > 128 {
		return nil, nil, errors.New("ssh inbound: maxSessions must be 1..128")
	}
	hostKey, err := gossh.ParsePrivateKey([]byte(c.HostKey))
	if err != nil {
		return nil, nil, fmt.Errorf("ssh inbound: invalid hostKey: %w", err)
	}
	key, _, _, _, err := gossh.ParseAuthorizedKey([]byte(c.AuthorizedKey))
	if err != nil {
		return nil, nil, fmt.Errorf("ssh inbound: invalid authorizedKey: %w", err)
	}
	return hostKey, key, nil
}

// defaultIdentity returns Yuhaiin's own identity as host IDs. Off Linux,
// where sessions are unavailable, it falls back to the process IDs.
func defaultIdentity() (sessionnet.Credential, error) {
	own, err := sessionnet.DefaultCredential()
	if errors.Is(err, sessionnet.ErrUnsupported) {
		return sessionnet.Credential{UID: uint32(os.Geteuid()), GID: uint32(os.Getegid())}, nil
	}
	return own, err
}

// resolveAddresses selects and validates non-overlapping session links.
func (c Config) resolveAddresses() (sessionnet.AddressConfig, error) {
	var addr sessionnet.AddressConfig
	var err error
	if c.GatewayIPv4 != "" {
		addr.GatewayIPv4, err = netip.ParseAddr(c.GatewayIPv4)
		if err != nil {
			return addr, fmt.Errorf("ssh inbound gatewayIPv4: %w", err)
		}
	}
	if c.SessionIPv4 != "" {
		addr.SessionIPv4, err = netip.ParsePrefix(c.SessionIPv4)
		if err != nil {
			return addr, fmt.Errorf("ssh inbound sessionIPv4: %w", err)
		}
	}
	if c.GatewayIPv6 != "" {
		addr.GatewayIPv6, err = netip.ParseAddr(c.GatewayIPv6)
		if err != nil {
			return addr, fmt.Errorf("ssh inbound gatewayIPv6: %w", err)
		}
	}
	if c.SessionIPv6 != "" {
		addr.SessionIPv6, err = netip.ParsePrefix(c.SessionIPv6)
		if err != nil {
			return addr, fmt.Errorf("ssh inbound sessionIPv6: %w", err)
		}
	}
	addr, err = addr.Resolve(c.IPv6)
	if err != nil {
		return addr, err
	}
	if err := checkFakeIPOverlap(addr, c.FakeIPRanges, c.IPv6); err != nil {
		return sessionnet.AddressConfig{}, err
	}
	return addr, nil
}

func checkFakeIPOverlap(addr sessionnet.AddressConfig, pools [2]netip.Prefix, ipv6 bool) error {
	if pools[0].IsValid() && addr.SessionIPv4.Masked().Overlaps(pools[0]) {
		return fmt.Errorf("ssh inbound IPv4 link %s overlaps active FakeIP pool %s", addr.SessionIPv4.Masked(), pools[0])
	}
	if ipv6 && pools[1].IsValid() && addr.SessionIPv6.Masked().Overlaps(pools[1]) {
		return fmt.Errorf("ssh inbound IPv6 link %s overlaps active FakeIP pool %s", addr.SessionIPv6.Masked(), pools[1])
	}
	return nil
}
