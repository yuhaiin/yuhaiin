package main

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/Asutorufa/yuhaiin/cmd/yuhaiin/internal/servicehost"
	"github.com/Asutorufa/yuhaiin/cmd/yuhaiin/internal/startuphealth"
	updatecmd "github.com/Asutorufa/yuhaiin/cmd/yuhaiin/internal/update"
	"github.com/Asutorufa/yuhaiin/internal/version"
	"github.com/Asutorufa/yuhaiin/pkg/app"
	recovery "github.com/Asutorufa/yuhaiin/pkg/app/backup/recovery"
	"github.com/Asutorufa/yuhaiin/pkg/configuration"
	contractrecovery "github.com/Asutorufa/yuhaiin/pkg/contract/backup/recovery"
	contractsettings "github.com/Asutorufa/yuhaiin/pkg/contract/settings"
	"github.com/Asutorufa/yuhaiin/pkg/log"
	managementauth "github.com/Asutorufa/yuhaiin/pkg/management/auth"
	managementtls "github.com/Asutorufa/yuhaiin/pkg/management/tls"
	"github.com/Asutorufa/yuhaiin/pkg/migrate"
	"github.com/Asutorufa/yuhaiin/pkg/net/netapi"
	"github.com/Asutorufa/yuhaiin/pkg/net/netlink"
	"github.com/Asutorufa/yuhaiin/pkg/net/proxy/localwrap"
	ytls "github.com/Asutorufa/yuhaiin/pkg/net/proxy/tls"
	"github.com/Asutorufa/yuhaiin/pkg/paths"
	storagesqlite "github.com/Asutorufa/yuhaiin/pkg/storage/sqlite"
	updatemaintenance "github.com/Asutorufa/yuhaiin/pkg/update/maintenance"
	"github.com/Asutorufa/yuhaiin/pkg/utils/lockfile"
)

// Tests replace this only to terminate a subprocess at an actual startup boundary.
var recoveryStartupCheckpoint func(string)

// blockedStartupPoll is how often a refused startup checks whether the update
// journal, adoption record or executable changed. Tests shorten it.
var blockedStartupPoll = 5 * time.Second

// startedByServiceManager reports whether a restart supervisor owns this
// process: systemd sets INVOCATION_ID for every unit (system and user), and
// launchd daemons and system units are children of PID 1. A direct operator
// or test invocation must not wait; it exits nonzero with the next steps.
// Tests replace it to exercise the supervised path in-process.
var startedByServiceManager = func() bool {
	return os.Getenv("INVOCATION_ID") != "" || os.Getppid() == 1
}

var errBlockedStartupChanged = errors.New("update startup state changed; exiting so the service manager re-evaluates startup")

// waitBlockedStartup turns a terminal update refusal into one logged state
// instead of a KeepAlive/Restart loop that repeats the same error. No database,
// listener or lifecycle lock is held. A termination signal exits cleanly; a
// changed journal, adoption or executable exits nonzero so launchd KeepAlive
// and systemd Restart=on-failure start a fresh evaluation.
func waitBlockedStartup(blocked *updatemaintenance.StartupBlockedError, directory, executable string) error {
	log.Error("service startup is blocked by update maintenance; waiting for operator recovery", "detail", blocked.Error())
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGHUP, syscall.SIGINT, syscall.SIGTERM, syscall.SIGQUIT)
	defer stop()
	if err := updatemaintenance.WaitStartupChange(ctx, directory, executable, blockedStartupPoll); err != nil {
		log.Info("blocked service startup stopped by signal")
		return nil
	}
	return errBlockedStartupChanged
}

func run(args []string) (resultErr error) {
	flags := flag.NewFlagSet("yuhaiin", flag.ExitOnError)
	initialization := initializationOptions(flags)
	host := flags.String("host", "0.0.0.0:50051", "http listen host")
	https := flags.Bool("https", true, "enable HTTPS alongside HTTP on the same listen port")
	httpsCert := flags.String("https-cert", "", "TLS certificate PEM file (use with -https-key)")
	httpsKey := flags.String("https-key", "", "TLS private key PEM file (use with -https-cert)")
	httpsManaged := flags.String("https-certificate-id", "", "already issued managed HTTPS certificate ID (exclusive with -https-cert/-https-key/-https-names)")
	httpsNames := flags.String("https-names", "", "comma-separated hostnames or IPs for the generated TLS certificate")
	httpsPQMode := flags.String("https-pq-mode", "", "post-quantum key exchange for management HTTPS: prefer (default) or require, which refuses TLS 1.2 and clients without ML-KEM")
	username := flags.String("u", "", "username")
	password := flags.String("p", "", "password")
	path := flags.String("path", configuration.DataDir.Load(), "save data path")
	webdir := flags.String("eweb", "", "external web page")
	wrapSocket := flags.String("wrap-socket", "", "enable the Linux local wrap service on this Unix socket")
	wrapUID := flags.Uint("wrap-uid", 0, "non-root Unix UID allowed to use local wrap")
	wrapGID := flags.Uint("wrap-gid", 0, "non-root Unix GID owning the local wrap socket")
	wrapCgroup := flags.String("wrap-cgroup-root", "", "dedicated stable cgroup v2 root for local wrap")
	wrapTimezone := flags.String("wrap-timezone", "", "IANA timezone for wrapped child processes")
	wrapMaxSessions := flags.Int("wrap-max-sessions", 0, "maximum concurrent local wrap sessions (default 8)")
	nfsMode := flags.Bool("nfs-mode", false, "use SQLite settings for NFS/network filesystems")
	restoredStartup := flags.Bool("recovery-startup", true, "adopt explicitly restored startup inputs; disable only for reviewed host configuration changes")
	// pprof := flags.Bool("pgo", false, "enables CPU profiling")
	if err := flags.Parse(args); err != nil {
		return err
	}
	wrapFlagOverrides := make(map[string]bool)
	flags.Visit(func(value *flag.Flag) {
		if strings.HasPrefix(value.Name, "wrap-") {
			wrapFlagOverrides[value.Name] = true
		}
	})
	if *httpsManaged != "" && (!*https || *httpsCert != "" || *httpsKey != "" || *httpsNames != "") {
		return errors.New("-https-certificate-id requires HTTPS and excludes certificate file/generated-name flags")
	}
	if _, err := ytls.NormalizePQMode(*httpsPQMode); err != nil {
		return fmt.Errorf("-https-pq-mode: %w", err)
	}
	storagesqlite.SetNFSMode(*nfsMode)
	absolutePath, err := filepath.Abs(*path)
	if err != nil {
		return err
	}
	*path = absolutePath

	// Serialize the server with offline snapshot/restore before creating TLS
	// identity material or opening either database. Closing leaves the inode.
	lifecycle, err := lockfile.Acquire(filepath.Join(*path, ".configuration.lock"))
	if err != nil && !errors.Is(err, errors.ErrUnsupported) {
		return err
	}
	if lifecycle != nil {
		defer lifecycle.Close()
	} else {
		log.Warn("offline recovery coordination is unavailable on this platform")
	}

	if *webdir != "" && os.Getenv("EXTERNAL_WEB") == "" {
		os.Setenv("EXTERNAL_WEB", *webdir)
	}
	tlsMode := "disabled"
	if *https {
		tlsMode = "self_signed"
		if *httpsCert != "" {
			tlsMode = "files"
		}
		if *httpsManaged != "" {
			tlsMode = "managed"
		}
	}
	startupInputs := contractrecovery.Runtime{ManagementAuth: true, ManagementTLS: tlsMode,
		ManagedCertificateID: *httpsManaged, CertificateFile: *httpsCert, KeyFile: *httpsKey, ListenAddress: *host, ExternalWebDirectory: os.Getenv("EXTERNAL_WEB")}
	startupInputs.WorkingDirectory, err = os.Getwd()
	if err != nil {
		return err
	}
	if *restoredStartup && lifecycle != nil {
		resolved, adopted, err := recovery.ResolveStartupInputs(context.Background(), *path, lifecycle, startupInputs)
		if err != nil {
			return err
		}
		if adopted {
			if !resolved.ManagementAuth {
				return errors.New("restored startup requires a host supporting the archived management authentication mode")
			}
			if err := os.Chdir(resolved.WorkingDirectory); err != nil {
				return err
			}
			if err := os.Setenv("EXTERNAL_WEB", resolved.ExternalWebDirectory); err != nil {
				return err
			}
			*https = resolved.ManagementTLS != "disabled"
			*httpsCert, *httpsKey = resolved.CertificateFile, resolved.KeyFile
			*httpsManaged = resolved.ManagedCertificateID
			if resolved.ListenAddress != "" {
				*host = resolved.ListenAddress
			} else {
				resolved.ListenAddress = *host
			}
			startupInputs = resolved
		}
	}
	recoveryStartup, err := recovery.PrepareStartup(*path, lifecycle, startupInputs)
	if err != nil {
		return err
	}
	executable, err := os.Executable()
	if err != nil {
		return err
	}
	updateStartup, err := updatemaintenance.PrepareStartup(context.Background(), *path, executable, recoveryStartup.BackupID(), recoveryStartup.InstanceID())
	if err != nil {
		_ = recoveryStartup.Abort()
		if blocked, ok := updatemaintenance.IsStartupBlocked(err); ok && runtime.GOOS != "windows" && startedByServiceManager() {
			// Release the lifecycle owner so update-adopt or offline recovery can
			// run while this process keeps launchd/systemd from restart-looping.
			if lifecycle != nil {
				_ = lifecycle.Close()
			}
			return waitBlockedStartup(blocked, *path, executable)
		}
		return err
	}
	recoveryComplete := false
	defer func() {
		if !recoveryComplete {
			resultErr = errors.Join(resultErr, recoveryStartup.Abort())
		}
	}()

	lis, err := net.Listen("tcp", *host)
	if err != nil {
		return err
	}
	defer lis.Close()
	var tlsCertificate tls.Certificate
	var tlsFingerprint string
	var generatedTLSCertificate bool
	if *https && *httpsManaged == "" {
		tlsCertificate, tlsFingerprint, generatedTLSCertificate, err = loadManagementTLSCertificate(*path, *httpsCert, *httpsKey, *httpsNames)
		if err != nil {
			_ = lis.Close()
			return err
		}
	} else if !*https && ytls.IsStrictPQ(*httpsPQMode) {
		_ = lis.Close()
		return errors.New("-https-pq-mode=require needs HTTPS enabled")
	} else if !*https && (*httpsCert != "" || *httpsKey != "" || *httpsNames != "" || *httpsManaged != "") {
		_ = lis.Close()
		return errors.New("-https-cert, -https-key, and -https-names require -https")
	}

	setting := migrate.NewStateDB(paths.PathGenerator.State(*path))

	var auth *app.Auth
	if *username != "" || *password != "" {
		auth = app.NewAuth(*username, *password)
		log.Warn("legacy -u/-p management credentials are no longer accepted; use the web setup/login and remove these flags")
	}

	fmt.Println(version.Art)

	identities, err := managementauth.OpenRuntimeWithOptions(context.Background(), *path, *initialization)
	if err != nil {
		_ = lis.Close()
		return err
	}
	defer identities.Close()
	app, err := app.Start(&app.StartOptions{
		ConfigPath:            *path,
		DelayCertificateStart: true,
		Auth:                  auth,
		HTTPMiddleware:        identities.Middleware,
		ProxyAuthentication:   identities.Proxy,
		TrafficAccess:         identities.Access.Controller,
		TrafficControl:        identities.Resources.Control,
		UpstreamCredentials:   identities.Upstream,
		StateStore:            setting,
		ProcessDumper:         getPorcessDumper(),
		Updater:               updatecmd.NewInstaller(*path),
		RecoveryStartupID:     recoveryStartup.ID(),
		RecoveryMaintenance:   servicehost.NewRecoveryMaintainer(*path),
	})
	if err != nil {
		_ = lis.Close()
		return err
	}
	identities.Upstream.Changed = app.NodeRuntime.InvalidateCredential
	defer func() {
		if err := app.Close(); err != nil {
			log.Error("close app error", "err", err)
		}
	}()
	// Persisted UI defaults are read at daemon startup only. Explicit CLI flags
	// override their corresponding values, including an empty -wrap-socket to
	// disable a previously enabled wrap service.
	wrapSettings, err := app.Setting.Load(context.Background())
	if err != nil {
		return fmt.Errorf("load local wrap defaults: %w", err)
	}
	wrapConfig := wrapSettings.Wrap
	if wrapFlagOverrides["wrap-socket"] {
		wrapConfig.Socket = *wrapSocket
		wrapConfig.Enabled = *wrapSocket != ""
	}
	if wrapFlagOverrides["wrap-uid"] {
		if *wrapUID > 1<<32-1 {
			return errors.New("wrap: UID exceeds uint32")
		}
		wrapConfig.UID = uint32(*wrapUID)
	}
	if wrapFlagOverrides["wrap-gid"] {
		if *wrapGID > 1<<32-1 {
			return errors.New("wrap: GID exceeds uint32")
		}
		wrapConfig.GID = uint32(*wrapGID)
	}
	if wrapFlagOverrides["wrap-cgroup-root"] {
		wrapConfig.CgroupRoot = *wrapCgroup
	}
	if wrapFlagOverrides["wrap-timezone"] {
		wrapConfig.Timezone = *wrapTimezone
	}
	if wrapFlagOverrides["wrap-max-sessions"] {
		wrapConfig.MaxSessions = *wrapMaxSessions
	}
	if wrapConfig.Enabled {
		if wrapConfig.Socket == "" {
			wrapConfig.Socket = localwrap.DefaultSocket
		}
		if err := validateLocalWrapCLIConfig(wrapConfig); err != nil {
			return err
		}
		wrap, err := app.Inbound.StartLocalWrap(localwrap.Config{
			Socket: wrapConfig.Socket, UID: wrapConfig.UID, GID: wrapConfig.GID,
			CgroupRoot: wrapConfig.CgroupRoot, Timezone: wrapConfig.Timezone, MaxSessions: wrapConfig.MaxSessions,
			IPv6: configuration.IPv6.Load(),
		})
		if err != nil {
			return err
		}
		defer wrap.Close()
	}
	var managementTLSConfig *tls.Config
	if app.Certificates != nil {
		config, pair, bindErr := app.Certificates.BindManagement(context.Background(), *httpsManaged)
		if bindErr != nil {
			return bindErr
		}
		if pair != nil {
			managementTLSConfig, tlsCertificate = config, *pair
			tlsFingerprint = fmt.Sprintf("%x", sha256.Sum256(pair.Certificate[0]))
		}
	} else if *httpsManaged != "" {
		return errors.New("managed management HTTPS requires the SQLite certificate manager")
	}
	if recoveryStartup != nil && recoveryStartupCheckpoint != nil {
		recoveryStartupCheckpoint("after_application")
	}
	if err := startuphealth.RecordRuntime(context.Background(), setting, startupInputs); err != nil {
		if recoveryStartup != nil || *httpsManaged != "" {
			return err
		}
		log.Warn("recovery startup metadata unavailable; offline backup will require explicit inputs", "err", err)
	}

	// Prune only under this process's lifecycle owner, before management can
	// change policy. Current/pending and last-result copies remain pinned.
	if options, err := app.Backup.Get(context.Background()); err == nil && options.Recovery != nil && options.Recovery.LocalPoints != nil && options.Recovery.LocalPoints.Enabled {
		cleanupContext, stopCleanup := context.WithTimeout(context.Background(), 5*time.Second)
		_, cleanupErr := recovery.PrunePointsWithLifecycle(cleanupContext, *path, lifecycle, *options.Recovery.LocalPoints)
		stopCleanup()
		if cleanupErr != nil {
			log.Warn("local rollback-copy cleanup did not complete; retained data remains private")
		}
	}

	ctx, cancel := context.WithCancelCause(context.TODO())
	defer cancel(nil)

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		protocol := "http"
		if r.TLS != nil {
			protocol = "https"
		}
		log.Debug("management request", "protocol", protocol, "host", r.Host, "method", r.Method, "path", r.URL.Path)
		app.Mux.ServeHTTP(w, r)
	})
	httpHandler := http.Handler(handler)
	serverListener := net.Listener(lis)
	server := &http.Server{Handler: httpHandler}
	defer server.Close()
	if *https {
		httpHandler = redirectRemoteHTTPToHTTPS(handler, lis.Addr())
		server.Handler = httpHandler
		server.TLSConfig = managementTLSConfig
		if server.TLSConfig == nil {
			server.TLSConfig = managementtls.ServerConfig(tlsCertificate)
		}
		ytls.ApplyPQPolicy(server.TLSConfig, *httpsPQMode)
		serverListener = managementtls.NewProtocolListener(lis, server.TLSConfig)
		if generatedTLSCertificate {
			fmt.Fprintf(os.Stderr, "Management HTTPS generated a self-signed certificate; its private key is stored in %s/management-tls.pem.\n", *path)
		}
		fmt.Fprintln(os.Stderr, "Management HTTP and HTTPS share this listener:")
		addresses := managementHTTPSURLs(lis.Addr())
		if *httpsManaged != "" {
			addresses = nil
			for _, name := range tlsCertificate.Leaf.DNSNames {
				if !strings.HasPrefix(name, "*.") {
					addresses = append(addresses, "https://"+net.JoinHostPort(name, strconv.Itoa(lis.Addr().(*net.TCPAddr).Port)))
				}
			}
			fmt.Fprintf(os.Stderr, "Managed HTTPS requires a hostname covered by: %s\n", strings.Join(tlsCertificate.Leaf.DNSNames, ", "))
		}
		for _, address := range addresses {
			fmt.Fprintf(os.Stderr, "  %s\n", address)
		}
		fmt.Fprintf(os.Stderr, "TLS certificate SHA-256 fingerprint: %s\n", tlsFingerprint)
		if generatedTLSCertificate {
			fmt.Fprintln(os.Stderr, "If the browser warns about the self-signed certificate, compare this fingerprint before continuing.")
		}
	}
	go func() {
		if err := server.Serve(serverListener); err != nil {
			cancel(err)
		}
	}()
	if recoveryStartup != nil || updateStartup != nil {
		healthContext, healthCancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer healthCancel()
		if err := app.RecoveryStartupHealth(healthContext); err != nil {
			return err
		}
		var certificate *tls.Certificate
		if *https {
			certificate = &tlsCertificate
		}
		if err := startuphealth.CheckListener(healthContext, lis.Addr(), certificate); err != nil {
			return err
		}
		if err := recoveryStartup.Complete(); err != nil {
			return err
		}
		var leaf []byte
		if certificate != nil && len(certificate.Certificate) > 0 {
			leaf = certificate.Certificate[0]
		}
		if err := updateStartup.Complete(healthContext, lis.Addr().String(), leaf); err != nil {
			return err
		}
	}
	recoveryComplete = true
	if *httpsManaged != "" {
		verificationContext, stopVerification := context.WithTimeout(ctx, 65*time.Second)
		err := updateStartup.AwaitVerification(verificationContext)
		stopVerification()
		if err != nil {
			return err
		}
	}
	if app.Certificates != nil {
		if err := app.Certificates.Start(ctx); err != nil {
			return err
		}
	}

	// listen system signal
	ctx, ncancel := signal.NotifyContext(ctx, syscall.SIGHUP, syscall.SIGINT, syscall.SIGTERM, syscall.SIGQUIT)
	defer ncancel()

	return wait(ctx, serverListener)
}

var wait = func(ctx context.Context, listeners ...net.Listener) error {
	<-ctx.Done()
	var err error
	for _, listener := range listeners {
		if listener != nil {
			err = errors.Join(err, listener.Close())
		}
	}
	return errors.Join(err, ctx.Err())
}

func getPorcessDumper() netapi.ProcessDumper {
	if !configuration.ProcessDumper {
		return nil
	}

	switch runtime.GOOS {
	case "linux", "darwin", "windows":
		return processDumper()
	}

	return nil
}

// processDumper is shared by every app instance of this process, so the
// namespace index and its sockets are created once.
var processDumper = sync.OnceValue(netlink.NewProcessDumper)

func validateLocalWrapCLIConfig(cfg contractsettings.WrapSettings) error {
	if cfg.UID == 0 || cfg.GID == 0 {
		return errors.New("wrap: non-root UID and GID are required")
	}
	if !filepath.IsAbs(cfg.Socket) {
		return errors.New("wrap: socket must be an absolute path")
	}
	if cfg.CgroupRoot != "" && !filepath.IsAbs(cfg.CgroupRoot) {
		return errors.New("wrap: cgroup root must be an absolute path")
	}
	if cfg.MaxSessions < 0 || cfg.MaxSessions > 128 {
		return errors.New("wrap: max sessions must be 0..128")
	}
	if cfg.Timezone != "" {
		if len(cfg.Timezone) > 128 || strings.ContainsAny(cfg.Timezone, "\x00\r\n") {
			return errors.New("wrap: invalid timezone")
		}
		if _, err := time.LoadLocation(cfg.Timezone); err != nil {
			return fmt.Errorf("wrap: invalid timezone %q: %w", cfg.Timezone, err)
		}
	}
	return nil
}
