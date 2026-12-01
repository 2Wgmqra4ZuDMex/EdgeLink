package nginx

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"edgelink/internal/domain"
)

func TestNginxSecurityPolicyAndBoundedLogAnalyzer(t *testing.T) {
	now := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)

	t.Run("aggregates combined and edgelink_access logs with window filtering", func(t *testing.T) {
		logDir := t.TempDir()

		fmtCombined := func(ip string, ts time.Time, req string, status int, ua string) string {
			return fmt.Sprintf("%s - - [%s] %q %d 128 \"-\" %q",
				ip, ts.Format("02/Jan/2006:15:04:05 -0700"), req, status, ua)
		}

		// Standard combined log with CRLF line endings, malformed line, old line, and suspicious hits.
		lines := []string{
			fmtCombined("198.51.100.99", now.Add(-2*time.Hour), "GET /old-outside-window HTTP/1.1", 200, "Mozilla/5.0"),
			"this is completely malformed and should be ignored",
			fmtCombined("203.0.113.10", now.Add(-30*time.Minute), "GET /index.html?v=1 HTTP/1.1", 200, "Mozilla/5.0"),
			fmtCombined("203.0.113.10", now.Add(-25*time.Minute), "GET /assets/app.js HTTP/1.1", 304, "Mozilla/5.0"),
			fmtCombined("198.51.100.5", now.Add(-20*time.Minute), "GET /.env HTTP/1.1", 444, "sqlmap/1.7"),
			fmtCombined("198.51.100.5", now.Add(-15*time.Minute), "POST /wp-login.php HTTP/1.1", 403, "Nikto/2.1.6"),
			fmtCombined("198.51.100.6", now.Add(-10*time.Minute), "GET /api/heavy HTTP/1.1", 429, "curl/8.4.0"),
			fmtCombined("198.51.100.7", now.Add(-5*time.Minute), "GET /missing-page HTTP/1.1", 404, "Mozilla/5.0"),
			fmtCombined("203.0.113.10", now.Add(-2*time.Minute), "GET /upstream-err HTTP/1.1", 502, "Mozilla/5.0"),
		}
		combinedPath := filepath.Join(logDir, "site.access.log")
		if err := os.WriteFile(combinedPath, []byte(strings.Join(lines, "\r\n")+"\r\n"), 0o644); err != nil {
			t.Fatalf("write combined log: %v", err)
		}

		// JSON edgelink_access log.
		jsonLine, _ := json.Marshal(map[string]any{
			"time_iso8601":    now.Add(-1 * time.Minute).Format(time.RFC3339),
			"remote_addr":     "198.51.100.5",
			"request_method":  "GET",
			"request_uri":     "/.git/config?raw=1",
			"status":          444,
			"http_user_agent": "nuclei/3.0",
		})
		if err := os.WriteFile(filepath.Join(logDir, "edgelink.access.log"), append(jsonLine, '\n'), 0o644); err != nil {
			t.Fatalf("write json log: %v", err)
		}

		// Ignored files: error.log and rotated .gz archive.
		if err := os.WriteFile(filepath.Join(logDir, "error.log"), []byte(fmtCombined("1.1.1.1", now, "GET /err HTTP/1.1", 500, "bad")+"\n"), 0o644); err != nil {
			t.Fatalf("write error.log: %v", err)
		}
		if err := os.WriteFile(filepath.Join(logDir, "site.access.log.1.gz"), []byte("binary"), 0o644); err != nil {
			t.Fatalf("write .gz: %v", err)
		}

		summary, err := AnalyzeAccessLogs(LogAnalyzeOptions{
			AllowedDirs:   []string{logDir},
			WindowMinutes: 60,
			MaxLines:      5000,
			Now:           now,
		})
		if err != nil {
			t.Fatalf("AnalyzeAccessLogs: %v", err)
		}

		if summary.WindowMinutes != 60 {
			t.Fatalf("WindowMinutes = %d, want 60", summary.WindowMinutes)
		}
		if summary.TotalRequests != 8 {
			t.Fatalf("TotalRequests = %d, want 8", summary.TotalRequests)
		}
		if summary.BlockedCount != 4 {
			t.Fatalf("BlockedCount = %d, want 4 (444+403+429+444)", summary.BlockedCount)
		}
		if summary.StatusCounts["2xx"] != 1 || summary.StatusCounts["3xx"] != 1 || summary.StatusCounts["4xx"] != 5 || summary.StatusCounts["5xx"] != 1 {
			t.Fatalf("unexpected StatusCounts: %+v", summary.StatusCounts)
		}
		if len(summary.FilesScanned) != 2 {
			t.Fatalf("FilesScanned = %v, want 2 files (excluding error.log and .gz)", summary.FilesScanned)
		}
		if len(summary.TopIPs) == 0 || summary.TopIPs[0].Value != "198.51.100.5" || summary.TopIPs[0].Count != 3 || summary.TopIPs[0].BlockedCount != 3 {
			t.Fatalf("unexpected TopIPs[0]: %+v", summary.TopIPs)
		}
		if len(summary.RecentSuspicious) != 5 {
			t.Fatalf("RecentSuspicious len = %d, want 5: %+v", len(summary.RecentSuspicious), summary.RecentSuspicious)
		}
		foundGit := false
		for _, item := range summary.RecentSuspicious {
			if item.Path == "/.git/config" && item.Status == 444 {
				foundGit = true
			}
		}
		if !foundGit {
			t.Fatalf("expected /.git/config in RecentSuspicious: %+v", summary.RecentSuspicious)
		}
	})

	t.Run("missing or empty log dir returns zeroed summary with required JSON keys", func(t *testing.T) {
		missingDir := filepath.Join(t.TempDir(), "does-not-exist")
		summary, err := AnalyzeAccessLogs(LogAnalyzeOptions{
			LogDir:      missingDir,
			AllowedDirs: []string{missingDir},
			Now:         now,
		})
		if err != nil {
			t.Fatalf("AnalyzeAccessLogs missing dir: %v", err)
		}
		raw, err := json.Marshal(summary)
		if err != nil {
			t.Fatalf("json.Marshal: %v", err)
		}
		var obj map[string]any
		if err := json.Unmarshal(raw, &obj); err != nil {
			t.Fatalf("json.Unmarshal: %v", err)
		}
		for _, key := range []string{
			"window_minutes",
			"total_requests",
			"blocked_count",
			"status_counts",
			"top_ips",
			"top_paths",
			"top_user_agents",
			"recent_suspicious",
			"files_scanned",
		} {
			val, exists := obj[key]
			if !exists {
				t.Fatalf("missing required JSON key %q in %s", key, string(raw))
			}
			if val == nil {
				t.Fatalf("JSON key %q must not be null in %s", key, string(raw))
			}
		}
	})

	t.Run("enforces 4 MiB tail bound and max_lines cap on >5 MiB log file", func(t *testing.T) {
		logDir := t.TempDir()
		bigFile := filepath.Join(logDir, "huge.access.log")

		// Head line clearly distinguishable; will fall outside the 4 MiB tail.
		headLine := fmt.Sprintf("192.0.2.1 - - [%s] \"GET /head-marker HTTP/1.1\" 200 10 \"-\" \"HeadAgent\"\n",
			now.Add(-5*time.Minute).Format("02/Jan/2006:15:04:05 -0700"))
		fillerLine := fmt.Sprintf("192.0.2.2 - - [%s] \"GET /filler-segment HTTP/1.1\" 200 10 \"-\" \"FillerAgent\"\n",
			now.Add(-4*time.Minute).Format("02/Jan/2006:15:04:05 -0700"))
		tailLine := fmt.Sprintf("203.0.113.88 - - [%s] \"GET /tail-marker HTTP/1.1\" 444 0 \"-\" \"TailScanner\"\n",
			now.Add(-1*time.Minute).Format("02/Jan/2006:15:04:05 -0700"))

		var buf bytes.Buffer
		buf.WriteString(headLine)
		for buf.Len() < 5*1024*1024+128*1024 {
			buf.WriteString(fillerLine)
		}
		for i := 0; i < 20; i++ {
			buf.WriteString(tailLine)
		}
		if err := os.WriteFile(bigFile, buf.Bytes(), 0o644); err != nil {
			t.Fatalf("write >5MiB log: %v", err)
		}

		summary, err := AnalyzeAccessLogs(LogAnalyzeOptions{
			AllowedDirs:   []string{logDir},
			WindowMinutes: 60,
			MaxLines:      20000, // should be capped at 10000
			Now:           now,
		})
		if err != nil {
			t.Fatalf("AnalyzeAccessLogs huge file: %v", err)
		}
		if summary.TotalRequests > MaxAccessLogLinesCap || summary.TotalRequests == 0 {
			t.Fatalf("TotalRequests = %d, want (0, %d]", summary.TotalRequests, MaxAccessLogLinesCap)
		}
		if summary.BlockedCount != 20 {
			t.Fatalf("BlockedCount = %d, want 20 from tail lines", summary.BlockedCount)
		}
		for _, p := range summary.TopPaths {
			if p.Value == "/head-marker" {
				t.Fatalf("head-marker outside 4 MiB tail should NOT have been scanned: %+v", summary.TopPaths)
			}
		}
		foundTail := false
		for _, p := range summary.TopPaths {
			if p.Value == "/tail-marker" && p.Count == 20 {
				foundTail = true
			}
		}
		if !foundTail {
			t.Fatalf("expected /tail-marker count=20 in TopPaths: %+v", summary.TopPaths)
		}

		// Also verify small max_lines only reads newest lines from tail.
		smallSummary, err := AnalyzeAccessLogs(LogAnalyzeOptions{
			AllowedDirs:   []string{logDir},
			WindowMinutes: 60,
			MaxLines:      5,
			Now:           now,
		})
		if err != nil {
			t.Fatalf("AnalyzeAccessLogs max_lines=5: %v", err)
		}
		if smallSummary.TotalRequests != 5 || smallSummary.BlockedCount != 5 {
			t.Fatalf("max_lines=5 summary = %+v, want TotalRequests=5 BlockedCount=5", smallSummary)
		}
	})

	t.Run("rejects path traversal, outside paths, symlink escapes, and invalid bounds", func(t *testing.T) {
		allowed := t.TempDir()
		outside := t.TempDir()

		badOpts := []struct {
			name string
			opts LogAnalyzeOptions
		}{
			{
				name: "dotdot traversal",
				opts: LogAnalyzeOptions{LogDir: "../../etc", AllowedDirs: []string{allowed}},
			},
			{
				name: "dotdot inside allowed",
				opts: LogAnalyzeOptions{LogDir: allowed + string(filepath.Separator) + ".." + string(filepath.Separator) + filepath.Base(allowed), AllowedDirs: []string{allowed}},
			},
			{
				name: "outside allowlist",
				opts: LogAnalyzeOptions{LogDir: outside, AllowedDirs: []string{allowed}},
			},
			{
				name: "null byte",
				opts: LogAnalyzeOptions{LogDir: allowed + "\x00", AllowedDirs: []string{allowed}},
			},
			{
				name: "negative window_minutes",
				opts: LogAnalyzeOptions{AllowedDirs: []string{allowed}, WindowMinutes: -1},
			},
			{
				name: "window_minutes exceeds max 43200",
				opts: LogAnalyzeOptions{AllowedDirs: []string{allowed}, WindowMinutes: MaxAccessLogWindowMinutes + 1},
			},
			{
				name: "window_minutes duration overflow",
				opts: LogAnalyzeOptions{AllowedDirs: []string{allowed}, WindowMinutes: 200000000},
			},
			{
				name: "negative max_lines",
				opts: LogAnalyzeOptions{AllowedDirs: []string{allowed}, MaxLines: -5},
			},
		}

		for _, tc := range badOpts {
			t.Run(tc.name, func(t *testing.T) {
				_, err := AnalyzeAccessLogs(tc.opts)
				if !errors.Is(err, domain.ErrInvalidInput) {
					t.Fatalf("%s: got err=%v, want domain.ErrInvalidInput", tc.name, err)
				}
			})
		}

		// Boundary: window_minutes == MaxAccessLogWindowMinutes (43200) is accepted.
		boundarySummary, err := AnalyzeAccessLogs(LogAnalyzeOptions{
			AllowedDirs:   []string{allowed},
			WindowMinutes: MaxAccessLogWindowMinutes,
			Now:           now,
		})
		if err != nil {
			t.Fatalf("AnalyzeAccessLogs window_minutes=%d: %v", MaxAccessLogWindowMinutes, err)
		}
		if boundarySummary.WindowMinutes != MaxAccessLogWindowMinutes {
			t.Fatalf("WindowMinutes = %d, want %d", boundarySummary.WindowMinutes, MaxAccessLogWindowMinutes)
		}

		// Symlink escape test (skip only if OS denies unprivileged symlink creation).
		linkDir := filepath.Join(allowed, "escape-link")
		if err := os.Symlink(outside, linkDir); err == nil {
			_, err := AnalyzeAccessLogs(LogAnalyzeOptions{
				LogDir:      linkDir,
				AllowedDirs: []string{allowed},
			})
			if !errors.Is(err, domain.ErrInvalidInput) {
				t.Fatalf("symlink escape dir: got err=%v, want domain.ErrInvalidInput", err)
			}
		}
	})
}
