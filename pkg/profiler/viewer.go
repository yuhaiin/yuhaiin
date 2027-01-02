package profiler

import (
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"time"

	"github.com/google/pprof/driver"
	"github.com/google/pprof/profile"
)

// google/pprof does not expose an http.Handler constructor. Its public
// HTTPServer hook supplies the official handlers without opening a listener.
// Serialize initialization because the upstream driver uses process-wide
// defaults and settings. All viewer instances share identical defaults;
// per-request UI filters remain URL-scoped.
var viewerInitMu sync.Mutex

// prepareViewerConfigDir runs once when the profiler is registered,
// never while serving HTTP requests. google/pprof calls os.UserConfigDir
// during Web UI initialization even if saving settings is disabled.
//
// Only when the platform's user config directory is unavailable, fall back
// to a private directory under yuhaiin's ConfigPath. Upstream pprof has no
// public way to specify the settings file path, so a process-wide environment
// fallback is required. Never override an existing usable config directory.
// On macOS/iOS this sets HOME if missing; on Windows AppData; on other
// supported platforms XDG_CONFIG_HOME. No environment changes occur per request.
func prepareViewerConfigDir(dataDir string) error {
	viewerInitMu.Lock()
	defer viewerInitMu.Unlock()

	_, lookupErr := os.UserConfigDir()
	if lookupErr == nil {
		return nil
	}

	var envName, subDir string
	switch runtime.GOOS {
	case "windows":
		envName = "AppData"
		subDir = "pprof-config"
	case "darwin", "ios":
		envName = "HOME"
		subDir = "pprof-home"
	default:
		envName = "XDG_CONFIG_HOME"
		subDir = "pprof-config"
	}
	if os.Getenv(envName) != "" {
		return fmt.Errorf("pprof viewer user config directory: %w", lookupErr)
	}
	if dataDir == "" {
		return fmt.Errorf("pprof viewer requires a data directory when %s is missing: %w", envName, lookupErr)
	}

	dir, err := filepath.Abs(filepath.Join(dataDir, subDir))
	if err != nil {
		return fmt.Errorf("resolve pprof viewer config directory: %w", err)
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create pprof viewer config directory: %w", err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		return fmt.Errorf("protect pprof viewer config directory: %w", err)
	}
	if err := os.Setenv(envName, dir); err != nil {
		return fmt.Errorf("set %s for pprof viewer: %w", envName, err)
	}
	if _, err := os.UserConfigDir(); err != nil {
		return fmt.Errorf("pprof viewer still cannot resolve config directory: %w", err)
	}
	return nil
}

type sessionView struct {
	once     sync.Once
	handlers map[string]http.Handler
	err      error
}

func (v *sessionView) handlersFor(raw []byte) (map[string]http.Handler, error) {
	v.once.Do(func() {
		viewerInitMu.Lock()
		defer viewerInitMu.Unlock()
		v.err = driver.PProf(&driver.Options{
			Flagset: &viewerFlags{},
			UI:      viewerUI{},
			Fetch:   viewerFetch{raw: raw},
			HTTPServer: func(args *driver.HTTPServerArgs) error {
				v.handlers = args.Handlers
				return nil // Handlers outlive the driver call; no extra socket.
			},
		})
		if v.err == nil && len(v.handlers) == 0 {
			v.err = errors.New("pprof did not register viewer handlers")
		}
	})
	return v.handlers, v.err
}

type viewerFetch struct{ raw []byte }

func (f viewerFetch) Fetch(_ string, _, _ time.Duration) (*profile.Profile, string, error) {
	p, err := profile.ParseData(f.raw)
	return p, "yuhaiin-session.pb.gz", err
}

type viewerFlags struct{ extra string }

func (f *viewerFlags) Bool(_ string, value bool, _ string) *bool { return &value }
func (f *viewerFlags) Int(_ string, value int, _ string) *int    { return &value }
func (f *viewerFlags) Float64(_ string, value float64, _ string) *float64 {
	return &value
}
func (f *viewerFlags) String(name, value, _ string) *string {
	if name == "http" {
		value = "127.0.0.1:1" // Only activates the HTTPServer callback.
	}
	return &value
}
func (f *viewerFlags) StringList(_ string, value, _ string) *[]*string {
	if value == "" {
		v := make([]*string, 0)
		return &v
	}
	v := []*string{&value}
	return &v
}
func (f *viewerFlags) ExtraUsage() string     { return f.extra }
func (f *viewerFlags) AddExtraUsage(s string) { f.extra += s }
func (f *viewerFlags) Parse(func()) []string  { return []string{"yuhaiin-session.pb.gz"} }

type viewerUI struct{}

func (viewerUI) ReadLine(string) (string, error) {
	return "", errors.New("interactive input disabled")
}
func (viewerUI) Print(...any)                        {}
func (viewerUI) PrintErr(...any)                     {}
func (viewerUI) IsTerminal() bool                    { return false }
func (viewerUI) WantBrowser() bool                   { return false }
func (viewerUI) SetAutoComplete(func(string) string) {}
