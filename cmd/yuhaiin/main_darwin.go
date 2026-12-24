// modified from https://github.com/tailscale/tailscale/blob/main/cmd/tailscaled/install_darwin.go
package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/xml"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/Asutorufa/yuhaiin/cmd/yuhaiin/internal/servicehost"
	"github.com/Asutorufa/yuhaiin/pkg/log"
	"github.com/Asutorufa/yuhaiin/pkg/sysnet/protection/helper"
	"github.com/Asutorufa/yuhaiin/pkg/sysnet/protection/pf"
)

const darwinLaunchdPlist = `
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>com.asutorufa.yuhaiin</string>
    
    <key>ProgramArguments</key>
    <array>
        <string>/usr/local/bin/yuhaiin</string>
%s
    </array>

    <key>RunAtLoad</key>
    <true/>

    <key>KeepAlive</key>
    <true/>

    <key>UserName</key>
    <string>root</string>

    <key>StandardOutPath</key>
    <string>/var/log/yuhaiin.log</string>
    <key>StandardErrorPath</key>
    <string>/var/log/yuhaiin.log</string>

</dict>
</plist>
`

const sysPlist = "/Library/LaunchDaemons/com.asutorufa.yuhaiin.plist"
const targetBin = "/usr/local/bin/yuhaiin"
const service = "com.asutorufa.yuhaiin"

func install(args []string) error {
	// Create the kill switch's socket group before the Yuhaiin service
	// starts: Yuhaiin joins it at startup, so every socket it opens,
	// including the web interface's listener, already passes when
	// protection is enabled later.
	if _, err := helper.EnsureGroup(context.Background()); err != nil {
		log.Warn("create the Network Protection socket group failed", "err", err)
	}
	if err := installSystemDaemonDarwin(args); err != nil {
		return err
	}
	// The Network Protection service runs as its own LaunchDaemon from the
	// same stable binary, so the kill switch and its recovery work while
	// the Yuhaiin service is stopped or broken. It is installed now but
	// only runs while the kill switch is on.
	if err := helper.InstallDaemon(context.Background(), targetBin); err != nil {
		log.Warn("install the Network Protection service failed; the kill switch is unavailable until it is installed", "err", err)
	}
	return nil
}

func uninstall(args []string) error {
	err := uninstallProtectionDarwin()
	return errors.Join(err, uninstallSystemDaemonDarwin(args))
}

// uninstallProtectionDarwin removes Network Protection completely: its rules
// (through the same steps as the emergency recovery), the managed pf.conf
// lines, the service, the socket group and the saved state. Only the
// uninstall command does this; reinstalling keeps protection as it is.
func uninstallProtectionDarwin() error {
	ctx := context.Background()
	report := helper.NewRecovery().Run(ctx)
	var err error
	if !report.Success {
		err = errors.New("network protection could not be removed completely; run: sudo yuhaiin protection disable --recovery")
	}
	err = errors.Join(err, helper.UninstallDaemon(ctx))
	if _, uerr := pf.NewEngine(helper.StateDir).Unregister(ctx); uerr != nil {
		err = errors.Join(err, fmt.Errorf("remove the Yuhaiin lines from /etc/pf.conf: %w", uerr))
	}
	err = errors.Join(err, helper.DeleteGroup(ctx))
	if err == nil {
		_ = os.RemoveAll(helper.StateDir)
	}
	return err
}

func restart(args []string) error {
	out, err := exec.Command("launchctl", "list", service).CombinedOutput()
	if err != nil {
		return fmt.Errorf("error running launchctl list %s: %v, %s", service, err, out)
	}
	pid := getPid(out)
	if err := servicehost.BootoutDarwin(); err != nil {
		return err
	}
	if pid > 0 {
		if err := servicehost.WaitDarwinExit(pid); err != nil {
			return err
		}
	}
	if err := servicehost.BootstrapDarwin(); err != nil {
		return err
	}
	_, err = servicehost.StartDarwin(service)
	return err
}

func stop(args []string) error {
	if out, err := exec.Command("launchctl", "kill", "TERM", "system/"+service).CombinedOutput(); err != nil {
		return fmt.Errorf("error running launchctl kill %s: %v, %s", service, err, out)
	}
	return nil
}

func start(args []string) error {
	_, err := servicehost.StartDarwin(service)
	return err
}

func uninstallSystemDaemonDarwin(args []string) (ret error) {
	if len(args) > 0 {
		return errors.New("uninstall subcommand takes no arguments")
	}

	running := exec.Command("launchctl", "print", "system/"+service).Run() == nil

	if running {
		if err := servicehost.BootoutDarwin(); err != nil {
			fmt.Printf("launchctl bootout %s: %v\n", sysPlist, err)
			ret = err
		}
	}

	if err := os.Remove(sysPlist); err != nil {
		if os.IsNotExist(err) {
			err = nil
		}
		if ret == nil {
			ret = err
		}
	}

	// Do not delete targetBin if it's a symlink, which happens if it was installed via
	// Homebrew.
	if isSymlink(targetBin) {
		return ret
	}

	if err := os.Remove(targetBin); err != nil {
		if os.IsNotExist(err) {
			err = nil
		}
		if ret == nil {
			ret = err
		}
	}
	return ret
}

func installSystemDaemonDarwin(args []string) (err error) {
	flag := flag.NewFlagSet("yuhaiin", flag.ExitOnError)
	host := flag.String("host", "0.0.0.0:50051", "HTTP listen host")
	https := flag.Bool("https", true, "serve HTTP and HTTPS on the same port")
	httpsCert := flag.String("https-cert", "", "TLS certificate PEM file")
	httpsKey := flag.String("https-key", "", "TLS private key PEM file")
	httpsNames := flag.String("https-names", "", "comma-separated hostnames/IPs for the generated TLS certificate")
	httpsPQMode := flag.String("https-pq-mode", "", "post-quantum key exchange for management HTTPS: prefer or require")
	path := flag.String("path", "/Library/Application Support/yuhaiin", "save data path")
	nfsMode := flag.Bool("nfs-mode", false, "use SQLite settings for NFS/network filesystems")
	if err := flag.Parse(args); err != nil {
		return err
	}

	defer func() {
		if err != nil && os.Getuid() != 0 {
			err = fmt.Errorf("%w; try running yuhaiin with sudo", err)
		}
	}()

	// Best effort:
	if err := uninstallSystemDaemonDarwin(nil); err != nil {
		log.Warn("uninstall system daemon", "err", err)
	}

	exe, err := os.Executable()
	if err != nil {
		return fmt.Errorf("failed to find our own executable path: %w", err)
	}

	if out, err := exec.Command("xattr", "-rd", "com.apple.quarantine", exe).CombinedOutput(); err != nil {
		log.Warn("remove com.apple.quarantine failed: %w, output: %s", err, out)
	}

	if out, _ := exec.Command("codesign", "-v", exe).CombinedOutput(); bytes.Contains(out, []byte("code object is not signed")) {
		if out, err := exec.Command("codesign", "-s", "-", exe).CombinedOutput(); err != nil {
			log.Warn("sign with ad-hoc failed: %w, output: %s", err, out)
		}
	}

	same, err := sameFile(exe, targetBin)
	if err != nil {
		return err
	}

	// Do not overwrite targetBin with the binary file if it it's already
	// pointing to it. This is primarily to handle Homebrew that writes
	// /usr/local/bin/yuhaiin is a symlink to the actual binary.
	if !same {
		if err := copyBinary(exe, targetBin); err != nil {
			return err
		}
	}
	serviceArgs := []string{"-host", *host, "-path", *path}
	if !*https {
		serviceArgs = append(serviceArgs, "-https=false")
	}
	if *httpsCert != "" {
		serviceArgs = append(serviceArgs, "-https-cert", *httpsCert)
	}
	if *httpsKey != "" {
		serviceArgs = append(serviceArgs, "-https-key", *httpsKey)
	}
	if *httpsNames != "" {
		serviceArgs = append(serviceArgs, "-https-names", *httpsNames)
	}
	if *httpsPQMode != "" {
		serviceArgs = append(serviceArgs, "-https-pq-mode", *httpsPQMode)
	}
	if *nfsMode {
		serviceArgs = append(serviceArgs, "-nfs-mode")
	}
	if err := os.WriteFile(sysPlist, fmt.Appendf(nil, darwinLaunchdPlist, launchdArgumentXML(serviceArgs)), 0700); err != nil {
		return err
	}

	if err := servicehost.BootstrapDarwin(); err != nil {
		return err
	}
	if _, err := servicehost.StartDarwin(service); err != nil {
		return err
	}

	return nil
}

func launchdArgumentXML(args []string) string {
	var builder strings.Builder
	for _, arg := range args {
		builder.WriteString("\t\t<string>")
		_ = xml.EscapeText(&builder, []byte(arg))
		builder.WriteString("</string>\n")
	}
	return builder.String()
}

// copyBinary copies binary file `src` into `dst`.
func copyBinary(src, dst string) error {
	if err := os.MkdirAll(filepath.Dir(dst), 0755); err != nil {
		return err
	}
	tmpBin := dst + ".tmp"
	f, err := os.Create(tmpBin)
	if err != nil {
		return err
	}
	srcf, err := os.Open(src)
	if err != nil {
		f.Close()
		return err
	}
	_, err = io.Copy(f, srcf)
	srcf.Close()
	if err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Chmod(tmpBin, 0755); err != nil {
		return err
	}
	if err := os.Rename(tmpBin, dst); err != nil {
		return err
	}

	return nil
}

func isSymlink(path string) bool {
	fi, err := os.Lstat(path)
	return err == nil && (fi.Mode()&os.ModeSymlink == os.ModeSymlink)
}

// sameFile returns true if both file paths exist and resolve to the same file.
func sameFile(path1, path2 string) (bool, error) {
	dst1, err := filepath.EvalSymlinks(path1)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return false, fmt.Errorf("EvalSymlinks(%s): %w", path1, err)
	}
	dst2, err := filepath.EvalSymlinks(path2)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return false, fmt.Errorf("EvalSymlinks(%s): %w", path2, err)
	}
	return dst1 == dst2, nil
}

func getPid(data []byte) int {
	scanner := bufio.NewScanner(bytes.NewReader(data))

	for scanner.Scan() {
		text := scanner.Text()
		text = strings.TrimSpace(text)
		text = strings.TrimSuffix(text, ";")
		fields := strings.Split(text, "=")
		if len(fields) != 2 {
			continue
		}
		key := strings.TrimSpace(fields[0])
		key = strings.TrimPrefix(key, "\"")
		key = strings.TrimSuffix(key, "\"")
		value := strings.TrimSpace(fields[1])
		value = strings.TrimPrefix(value, "\"")
		value = strings.TrimSuffix(value, "\"")

		if strings.ToLower(key) == "pid" {
			pid, err := strconv.Atoi(value)
			if err != nil {
				continue
			}
			return pid
		}
	}

	return -1
}
