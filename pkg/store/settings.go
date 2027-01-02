package store

import (
	"context"
	"database/sql"
	json "encoding/json/v2"
	"errors"
	"fmt"
	"runtime"
	"runtime/debug"
	"time"

	"github.com/Asutorufa/yuhaiin/internal/version"
	contractsettings "github.com/Asutorufa/yuhaiin/pkg/contract/settings"
	"github.com/Asutorufa/yuhaiin/pkg/db/sqldb"
	"github.com/Asutorufa/yuhaiin/pkg/security/secret"
)

type SettingsStore struct {
	db *sqldb.DB
}

func NewSettingsStore(db *sqldb.DB) *SettingsStore {
	return &SettingsStore{db: db}
}

func (s *SettingsStore) Info(context.Context) (contractsettings.Info, error) {
	var build []string
	info, ok := debug.ReadBuildInfo()
	if ok {
		for _, v := range info.Settings {
			build = append(build, fmt.Sprintf("%s=%s", v.Key, v.Value))
		}
	}
	return contractsettings.Info{
		Version:   version.Version,
		Commit:    version.GitCommit,
		BuildTime: version.BuildTime,
		GoVersion: runtime.Version(),
		Platform:  runtime.GOOS + "/" + runtime.GOARCH,
		Compiler:  runtime.Compiler,
		Arch:      runtime.GOARCH,
		OS:        runtime.GOOS,
		Build:     build,
	}, nil
}

func (s *SettingsStore) Load(ctx context.Context) (contractsettings.Settings, error) {
	if s == nil || s.db == nil {
		return contractsettings.Settings{}, errors.New("settings store database is nil")
	}
	return loadSettings(ctx, s.db.Read())
}

// loadSettings reads every setting. Missing ones keep their defaults.
func loadSettings(ctx context.Context, q interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
}) (contractsettings.Settings, error) {
	// Pprof used to be enabled unless DISABLED_PPROF was set. Keep that default
	// for existing installations which do not yet have a persisted setting.
	out := contractsettings.Settings{Pprof: true}
	var logLevel int32
	fields := map[[2]string]any{
		{"general", "ipv6"}:                     &out.IPv6,
		{"general", "use_default_interface"}:    &out.UseDefaultInterface,
		{"general", "net_interface"}:            &out.NetInterface,
		{"general", "pprof"}:                    &out.Pprof,
		{"security", "trusted_origins"}:         &out.TrustedOrigins,
		{"local_wrap", "defaults"}:              &out.Wrap,
		{"system_proxy", "http"}:                &out.SystemProxy.HTTP,
		{"system_proxy", "socks5"}:              &out.SystemProxy.Socks5,
		{"logcat", "level"}:                     &logLevel,
		{"logcat", "save"}:                      &out.Logcat.Save,
		{"logcat", "ignore_dns_error"}:          &out.Logcat.IgnoreDNSError,
		{"logcat", "ignore_timeout_error"}:      &out.Logcat.IgnoreTimeoutError,
		{"advanced", "udp_buffer_size"}:         &out.Advanced.UDPBufferSize,
		{"advanced", "relay_buffer_size"}:       &out.Advanced.RelayBufferSize,
		{"advanced", "udp_ringbuffer_size"}:     &out.Advanced.UDPRingbufferSize,
		{"advanced", "happyeyeballs_semaphore"}: &out.Advanced.HappyEyeballsSemaphore,
	}
	rows, err := q.QueryContext(ctx, `
		SELECT section, key, value_json
		FROM settings_kv
		WHERE section IN ('general', 'security', 'local_wrap', 'system_proxy', 'logcat', 'advanced')
	`)
	if err != nil {
		return contractsettings.Settings{}, fmt.Errorf("query settings failed: %w", err)
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var section, key, data string
		if err := rows.Scan(&section, &key, &data); err != nil {
			return contractsettings.Settings{}, fmt.Errorf("query settings failed: %w", err)
		}
		field, ok := fields[[2]string{section, key}]
		if !ok {
			continue
		}
		if err := json.Unmarshal([]byte(data), field); err != nil {
			return contractsettings.Settings{}, fmt.Errorf("decode settings %s.%s failed: %w", section, key, err)
		}
	}
	if err := rows.Err(); err != nil {
		return contractsettings.Settings{}, fmt.Errorf("query settings failed: %w", err)
	}
	out.Logcat.Level = logLevelString(logLevel)
	return out, nil
}

func (s *SettingsStore) Save(ctx context.Context, settings contractsettings.Settings) (contractsettings.Settings, error) {
	if s == nil || s.db == nil {
		return contractsettings.Settings{}, errors.New("settings store database is nil")
	}
	tx, err := s.db.Write().BeginTx(ctx, nil)
	if err != nil {
		return contractsettings.Settings{}, fmt.Errorf("begin settings transaction failed: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	if _, managed := secret.FromContext(ctx); managed {
		previous, err := loadSettings(ctx, tx)
		if err != nil {
			return contractsettings.Settings{}, err
		}
		settings, err = secret.Merge(ctx, settings, previous)
		if err != nil {
			return contractsettings.Settings{}, err
		}
	}
	now := time.Now().Unix()
	values := []struct {
		section string
		key     string
		value   any
	}{
		{"general", "ipv6", settings.IPv6},
		{"general", "use_default_interface", settings.UseDefaultInterface},
		{"general", "net_interface", settings.NetInterface},
		{"general", "pprof", settings.Pprof},
		{"security", "trusted_origins", settings.TrustedOrigins},
		{"local_wrap", "defaults", settings.Wrap},
		{"system_proxy", "http", settings.SystemProxy.HTTP},
		{"system_proxy", "socks5", settings.SystemProxy.Socks5},
		{"logcat", "level", logLevelCode(settings.Logcat.Level)},
		{"logcat", "save", settings.Logcat.Save},
		{"logcat", "ignore_dns_error", settings.Logcat.IgnoreDNSError},
		{"logcat", "ignore_timeout_error", settings.Logcat.IgnoreTimeoutError},
		{"advanced", "udp_buffer_size", settings.Advanced.UDPBufferSize},
		{"advanced", "relay_buffer_size", settings.Advanced.RelayBufferSize},
		{"advanced", "udp_ringbuffer_size", settings.Advanced.UDPRingbufferSize},
		{"advanced", "happyeyeballs_semaphore", settings.Advanced.HappyEyeballsSemaphore},
	}
	for _, value := range values {
		if err := saveSettingsKV(ctx, tx, value.section, value.key, value.value, now); err != nil {
			return contractsettings.Settings{}, err
		}
	}
	if err := tx.Commit(); err != nil {
		return contractsettings.Settings{}, fmt.Errorf("commit settings transaction failed: %w", err)
	}
	return s.Load(ctx)
}

func logLevelString(code int32) string {
	switch code {
	case 0:
		return "verbose"
	case 1:
		return "debug"
	case 2:
		return "info"
	case 3:
		return "warning"
	case 4:
		return "error"
	case 5:
		return "fatal"
	default:
		return "info"
	}
}

func logLevelCode(level string) int32 {
	switch level {
	case "verbose":
		return 0
	case "debug":
		return 1
	case "warning", "warn":
		return 3
	case "error":
		return 4
	case "fatal":
		return 5
	default:
		return 2
	}
}
