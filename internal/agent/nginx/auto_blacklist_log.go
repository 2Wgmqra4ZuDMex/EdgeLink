package nginx

import (
	"bytes"
	"fmt"
	"io"
	"net/netip"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"edgelink/internal/pkg/protocol"
)

type AutoBlacklistLogBinding struct {
	protocol.NginxAutoBlacklistLog
	Since time.Time `json:"since"`
}

// ReadAutoBlacklistLog reads only the current managed log for one loaded site.
// Missing or rotated records are never inferred from another site's file.
func ReadAutoBlacklistLog(binding AutoBlacklistLogBinding, allowedDirs []string, now time.Time) ([]protocol.NginxAutoBlacklistLogCount, error) {
	name := binding.File
	if binding.Since.IsZero() || filepath.Base(name) != name || strings.ContainsAny(name, `/\`) || !strings.HasSuffix(name, ".access.log") {
		return nil, fmt.Errorf("invalid site access log binding")
	}
	const managedDir = "/var/log/edgelink/nginx"
	absAllowed, realAllowed, err := normalizeAllowedLogDirs(allowedDirs)
	if err != nil {
		return nil, err
	}
	dir, err := validateRequestedLogDir(managedDir, absAllowed, realAllowed)
	if err != nil {
		return nil, err
	}
	filename := filepath.Join(dir, name)
	info, err := os.Lstat(filename)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil || !info.Mode().IsRegular() {
		return nil, fmt.Errorf("site access log is not a regular file")
	}
	f, err := os.Open(filename)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	current, err := f.Stat()
	if err != nil || !os.SameFile(info, current) {
		return nil, fmt.Errorf("site access log changed while opening")
	}
	size := current.Size()
	start := max(0, size-MaxAccessLogTailBytes)
	data, err := io.ReadAll(io.NewSectionReader(f, start, size-start))
	if err != nil || int64(len(data)) != size-start {
		return nil, fmt.Errorf("could not read the site access log snapshot")
	}
	if start > 0 {
		firstLineEnd := bytes.IndexByte(data, '\n')
		if firstLineEnd < 0 {
			return nil, nil
		}
		data = data[firstLineEnd+1:]
	}
	if last := bytes.LastIndexByte(data, '\n'); last >= 0 {
		data = data[:last+1]
	} else {
		return nil, nil
	}
	return countAutoBlacklistLog(data, start > 0, binding.Since, now), nil
}

func countAutoBlacklistLog(data []byte, truncated bool, since, now time.Time) []protocol.NginxAutoBlacklistLogCount {
	cutoff := now.Add(-10 * time.Minute)
	if since.After(cutoff) {
		cutoff = since
	}
	lines := scanLinesReverse(data, MaxAccessLogLinesCap+1)
	if len(lines) > MaxAccessLogLinesCap {
		lines = lines[:MaxAccessLogLinesCap]
		truncated = true
	}
	counts := make(map[string]map[string]int)
	beforeWindow := false
	for _, line := range lines {
		entry, ok := parseAccessLogLine(line)
		if !ok || entry.ts.After(now) {
			continue
		}
		if entry.ts.Before(cutoff) {
			beforeWindow = true
			continue
		}
		if entry.status != 444 {
			continue
		}
		class := autoBlacklistPathClass(entry.path)
		ip, err := netip.ParseAddr(entry.clientIP)
		if class == "" || err != nil || ip.Zone() != "" {
			continue
		}
		address := ip.Unmap().String()
		if counts[address] == nil {
			counts[address] = make(map[string]int)
		}
		counts[address][class]++
	}
	if truncated && !beforeWindow {
		return nil
	}
	result := make([]protocol.NginxAutoBlacklistLogCount, 0, len(counts))
	for address, classes := range counts {
		result = append(result, protocol.NginxAutoBlacklistLogCount{IP: address, Classes: classes})
	}
	slices.SortFunc(result, func(a, b protocol.NginxAutoBlacklistLogCount) int { return strings.Compare(a.IP, b.IP) })
	return result
}

func autoBlacklistPathClass(raw string) string {
	decoded, err := url.PathUnescape(normalizeLogPath(raw))
	if err != nil || !strings.HasPrefix(decoded, "/") {
		return ""
	}
	clean := path.Clean(decoded)
	switch {
	case strings.HasPrefix(clean, "/.env"):
		return "environment"
	case strings.HasPrefix(clean, "/.git"):
		return "git"
	case strings.HasPrefix(clean, "/.htaccess"):
		return "htaccess"
	case strings.HasPrefix(clean, "/wp-login.php"), strings.HasPrefix(clean, "/wp-admin"), strings.HasPrefix(clean, "/xmlrpc.php"):
		return "wordpress"
	case strings.HasPrefix(clean, "/phpmyadmin"):
		return "phpmyadmin"
	default:
		return ""
	}
}
