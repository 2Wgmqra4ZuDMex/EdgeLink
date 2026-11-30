package nginx

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const installTimeout = 3 * time.Minute

func (m *HostManager) ensureInstalled(ctx context.Context, needStream bool) (bool, error) {
	installCtx, cancel := context.WithTimeout(ctx, installTimeout)
	defer cancel()

	autoInstalled := false
	aptUpdated := false

	nginxBin, err := m.lookPath(m.cfg.NginxBin)
	if err != nil || strings.TrimSpace(nginxBin) == "" {
		if !m.autoInstall {
			return false, fmt.Errorf("nginx binary %q not found and auto-install is disabled", m.cfg.NginxBin)
		}
		if m.goos != "linux" {
			return false, fmt.Errorf("nginx binary %q not found; automatic installation is only supported on linux (current OS: %s)", m.cfg.NginxBin, m.goos)
		}
		if err := m.installPackages(installCtx, true, needStream, &aptUpdated); err != nil {
			return false, err
		}
		nginxBin, err = m.lookPath(m.cfg.NginxBin)
		if err != nil || strings.TrimSpace(nginxBin) == "" {
			return false, fmt.Errorf("nginx binary %q still not found after installation", m.cfg.NginxBin)
		}
		if sysBin, sysErr := m.lookPath("systemctl"); sysErr == nil && strings.TrimSpace(sysBin) != "" {
			// Best-effort enable/start; container environments without PID 1 systemd may fail here
			// and Apply will validate & start/reload next.
			_, _ = m.runCmd(installCtx, nil, sysBin, "enable", "--now", "nginx")
		}
		autoInstalled = true
	}

	if needStream {
		hasStream, err := m.hasStreamModule(installCtx, nginxBin)
		if err != nil {
			return autoInstalled, fmt.Errorf("check nginx stream module: %w", err)
		}
		if !hasStream {
			if !m.autoInstall {
				return autoInstalled, fmt.Errorf("nginx stream module is missing and auto-install is disabled")
			}
			if m.goos != "linux" {
				return autoInstalled, fmt.Errorf("nginx stream module is missing; automatic installation is only supported on linux (current OS: %s)", m.goos)
			}
			if err := m.installPackages(installCtx, false, true, &aptUpdated); err != nil {
				return autoInstalled, err
			}
			autoInstalled = true
			hasStream, err = m.hasStreamModule(installCtx, nginxBin)
			if err != nil {
				return autoInstalled, fmt.Errorf("re-check nginx stream module after install: %w", err)
			}
			if !hasStream {
				return autoInstalled, fmt.Errorf("nginx stream module still missing after package installation")
			}
		}
	}

	return autoInstalled, nil
}

func (m *HostManager) installPackages(ctx context.Context, needNginx, needStream bool, aptUpdated *bool) error {
	pkgMgr, pkgBin, err := m.detectPackageManager()
	if err != nil {
		return err
	}

	var pkgs []string
	if needNginx {
		pkgs = append(pkgs, "nginx")
	}
	if needStream {
		if pkgMgr == "apt-get" {
			pkgs = append(pkgs, "libnginx-mod-stream")
		} else {
			pkgs = append(pkgs, "nginx-mod-stream")
		}
	}
	if len(pkgs) == 0 {
		return nil
	}

	switch pkgMgr {
	case "apt-get":
		env := []string{"DEBIAN_FRONTEND=noninteractive"}
		if aptUpdated != nil && !*aptUpdated {
			out, uerr := m.runCmd(ctx, env, pkgBin, "update", "-qq")
			if uerr != nil {
				return fmt.Errorf("apt-get update -qq failed: %w (%s)", uerr, strings.TrimSpace(out))
			}
			*aptUpdated = true
		}
		args := append([]string{"install", "-y", "--no-install-recommends"}, pkgs...)
		out, ierr := m.runCmd(ctx, env, pkgBin, args...)
		if ierr != nil {
			return fmt.Errorf("apt-get %s failed: %w (%s)", strings.Join(args, " "), ierr, strings.TrimSpace(out))
		}
		return nil
	case "dnf", "yum":
		args := append([]string{"install", "-y"}, pkgs...)
		out, ierr := m.runCmd(ctx, nil, pkgBin, args...)
		if ierr != nil {
			return fmt.Errorf("%s %s failed: %w (%s)", pkgMgr, strings.Join(args, " "), ierr, strings.TrimSpace(out))
		}
		return nil
	case "apk":
		args := append([]string{"add", "--no-cache"}, pkgs...)
		out, ierr := m.runCmd(ctx, nil, pkgBin, args...)
		if ierr != nil {
			return fmt.Errorf("apk %s failed: %w (%s)", strings.Join(args, " "), ierr, strings.TrimSpace(out))
		}
		return nil
	default:
		return fmt.Errorf("unsupported package manager %q", pkgMgr)
	}
}

func (m *HostManager) detectPackageManager() (name, path string, err error) {
	for _, candidate := range []string{"apt-get", "dnf", "yum", "apk"} {
		p, lerr := m.lookPath(candidate)
		if lerr == nil && strings.TrimSpace(p) != "" {
			return candidate, p, nil
		}
	}
	return "", "", fmt.Errorf("no supported linux package manager found (tried apt-get, dnf, yum, apk)")
}

func (m *HostManager) hasStreamModule(ctx context.Context, nginxBin string) (bool, error) {
	out, err := m.runCmd(ctx, nil, nginxBin, "-V")
	if err != nil && strings.TrimSpace(out) == "" {
		return false, fmt.Errorf("run %s -V: %w", nginxBin, err)
	}
	isDynamic := strings.Contains(out, "--with-stream=dynamic")
	if !isDynamic && strings.Contains(out, "--with-stream") {
		return true, nil
	}
	if !isDynamic {
		return false, nil
	}

	// Dynamic stream module: check modules-enabled, modules.d, modules, /usr/share/nginx/modules,
	// or active load_module directive in MainConfigPath.
	mainDir := filepath.Dir(m.cfg.MainConfigPath)
	for _, dir := range []string{
		m.modulesEnabledDir,
		filepath.Join(filepath.Dir(m.modulesEnabledDir), "modules.d"),
		filepath.Join(mainDir, "modules"),
		m.shareModulesDir,
	} {
		if strings.TrimSpace(dir) == "" {
			continue
		}
		entries, rerr := os.ReadDir(dir)
		if rerr != nil {
			continue
		}
		for _, entry := range entries {
			if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".conf") {
				continue
			}
			b, ferr := os.ReadFile(filepath.Join(dir, entry.Name()))
			if ferr == nil && hasActiveLoadModuleStream(string(b)) {
				return true, nil
			}
		}
	}

	if mainBytes, rerr := os.ReadFile(m.cfg.MainConfigPath); rerr == nil {
		if hasActiveLoadModuleStream(string(mainBytes)) {
			return true, nil
		}
	}
	return false, nil
}

func hasActiveLoadModuleStream(conf string) bool {
	found := false
	forEachNginxStatement(conf, func(tokens []nginxToken) bool {
		if len(tokens) >= 2 && !tokens[0].quoted && tokens[0].val == "load_module" && strings.Contains(tokens[1].val, "ngx_stream_module") {
			found = true
			return true
		}
		return false
	})
	return found
}
