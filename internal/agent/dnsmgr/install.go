package dnsmgr

import (
	"context"
	"fmt"
	"strings"
	"time"
)

const installTimeout = 3 * time.Minute

func (m *UnboundHostManager) ensureInstalled(ctx context.Context) (bool, error) {
	installCtx, cancel := context.WithTimeout(ctx, installTimeout)
	defer cancel()

	if bin, err := m.lookupTool(m.cfg.UnboundBin); err == nil && strings.TrimSpace(bin) != "" {
		return false, nil
	}

	if !m.autoInstall {
		return false, fmt.Errorf("unbound binary %q not found and auto-install is disabled", m.cfg.UnboundBin)
	}
	if m.goos != "linux" {
		return false, fmt.Errorf("unbound binary %q not found; automatic installation is only supported on linux (current OS: %s)", m.cfg.UnboundBin, m.goos)
	}

	if err := m.installUnboundPackage(installCtx); err != nil {
		return false, err
	}

	if bin, err := m.lookupTool(m.cfg.UnboundBin); err != nil || strings.TrimSpace(bin) == "" {
		return false, fmt.Errorf("unbound binary %q still not found after installation", m.cfg.UnboundBin)
	}

	if sysBin, sysErr := m.lookPath("systemctl"); sysErr == nil && strings.TrimSpace(sysBin) != "" {
		// Best-effort enable/start; container environments without PID 1 systemd may fail here
		// and Apply will validate & reload/start next.
		_, _ = m.runCmd(installCtx, nil, sysBin, "enable", "--now", "unbound")
	}
	return true, nil
}

func (m *UnboundHostManager) installUnboundPackage(ctx context.Context) error {
	pkgMgr, pkgBin, err := m.detectPackageManager()
	if err != nil {
		return err
	}

	switch pkgMgr {
	case "apt-get":
		env := []string{"DEBIAN_FRONTEND=noninteractive"}
		if out, uerr := m.runCmd(ctx, env, pkgBin, "update", "-qq"); uerr != nil {
			return fmt.Errorf("apt-get update -qq failed: %w (%s)", uerr, strings.TrimSpace(out))
		}
		if out, ierr := m.runCmd(ctx, env, pkgBin, "install", "-y", "--no-install-recommends", "unbound"); ierr != nil {
			return fmt.Errorf("apt-get install -y --no-install-recommends unbound failed: %w (%s)", ierr, strings.TrimSpace(out))
		}
		return nil
	case "dnf", "yum":
		if out, ierr := m.runCmd(ctx, nil, pkgBin, "install", "-y", "unbound"); ierr != nil {
			return fmt.Errorf("%s install -y unbound failed: %w (%s)", pkgMgr, ierr, strings.TrimSpace(out))
		}
		return nil
	case "apk":
		if out, ierr := m.runCmd(ctx, nil, pkgBin, "add", "--no-cache", "unbound"); ierr != nil {
			return fmt.Errorf("apk add --no-cache unbound failed: %w (%s)", ierr, strings.TrimSpace(out))
		}
		return nil
	default:
		return fmt.Errorf("unsupported package manager %q", pkgMgr)
	}
}

func (m *UnboundHostManager) detectPackageManager() (name, path string, err error) {
	for _, candidate := range []string{"apt-get", "dnf", "yum", "apk"} {
		p, lerr := m.lookPath(candidate)
		if lerr == nil && strings.TrimSpace(p) != "" {
			return candidate, p, nil
		}
	}
	return "", "", fmt.Errorf("no supported linux package manager found (tried apt-get, dnf, yum, apk)")
}
