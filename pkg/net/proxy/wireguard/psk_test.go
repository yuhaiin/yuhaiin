package wireguard

import (
	"bytes"
	"encoding/base64"
	"log/slog"
	"strings"
	"testing"

	"github.com/Asutorufa/yuhaiin/pkg/log"
)

func TestMissingPreSharedKeyWarning(t *testing.T) {
	zero := base64.StdEncoding.EncodeToString(make([]byte, 32))
	valid := base64.StdEncoding.EncodeToString([]byte(strings.Repeat("k", 32)))
	for _, tt := range []struct {
		key      string
		warn, ok bool
	}{{"", true, true}, {zero, true, true}, {valid, false, true}, {"!", false, false}} {
		var logs bytes.Buffer
		previous := slog.Default().Handler()
		log.SetDefault(slog.NewTextHandler(&logs, nil))
		err := CheckPreSharedKey("wireguard", 0, tt.key)
		log.SetDefault(previous)
		if (err == nil) != tt.ok {
			t.Errorf("key %q: err = %v", tt.key, err)
		}
		if got := strings.Contains(logs.String(), "no preshared key"); got != tt.warn {
			t.Errorf("key %q: warning = %v, want %v", tt.key, got, tt.warn)
		}
	}
}
