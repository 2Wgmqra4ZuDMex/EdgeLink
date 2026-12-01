package nginx

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"edgelink/internal/domain"
)

const (
	DefaultAccessLogWindowMinutes = 60
	MaxAccessLogWindowMinutes     = 43200
	DefaultAccessLogMaxLines      = 5000
	MaxAccessLogLinesCap          = 10000
	MaxAccessLogTailBytes         = 4 * 1024 * 1024
	MaxAccessLogFiles             = 64
	MaxAccessLogTopEntries        = 20
	MaxAccessLogSuspicious        = 100
)

// DefaultAccessLogDirs defines the default allowlisted Nginx access log directories.
var DefaultAccessLogDirs = []string{
	"/var/log/edgelink/nginx",
	"/var/log/nginx",
}

// LogAnalyzeOptions configures bounded access log analysis.
type LogAnalyzeOptions struct {
	LogDir        string
	AllowedDirs   []string
	WindowMinutes int
	MaxLines      int
	Now           time.Time
}

// LogCountEntry represents an aggregated count entry (IP, path, or user agent).
type LogCountEntry struct {
	Value        string `json:"value"`
	Count        int    `json:"count"`
	BlockedCount int    `json:"blocked_count,omitempty"`
}

// SuspiciousLogEntry represents a recent suspicious or blocked HTTP request.
type SuspiciousLogEntry struct {
	Timestamp string `json:"timestamp"`
	ClientIP  string `json:"client_ip"`
	Method    string `json:"method"`
	Path      string `json:"path"`
	Status    int    `json:"status"`
	UserAgent string `json:"user_agent"`
	Reason    string `json:"reason"`
	File      string `json:"file,omitempty"`
}

// AccessLogSummary holds bounded analytics aggregated from Nginx access logs.
type AccessLogSummary struct {
	WindowMinutes    int                  `json:"window_minutes"`
	TotalRequests    int                  `json:"total_requests"`
	BlockedCount     int                  `json:"blocked_count"`
	StatusCounts     map[string]int       `json:"status_counts"`
	TopIPs           []LogCountEntry      `json:"top_ips"`
	TopPaths         []LogCountEntry      `json:"top_paths"`
	TopUserAgents    []LogCountEntry      `json:"top_user_agents"`
	RecentSuspicious []SuspiciousLogEntry `json:"recent_suspicious"`
	FilesScanned     []string             `json:"files_scanned"`
}

// AnalyzeAccessLogs safely scans allowlisted Nginx log directories using bounded tail reads.
func AnalyzeAccessLogs(opts LogAnalyzeOptions) (*AccessLogSummary, error) {
	if opts.WindowMinutes < 0 || opts.WindowMinutes > MaxAccessLogWindowMinutes {
		return nil, fmt.Errorf("%w: window_minutes must be between 0 and %d", domain.ErrInvalidInput, MaxAccessLogWindowMinutes)
	}
	windowMinutes := opts.WindowMinutes
	if windowMinutes == 0 {
		windowMinutes = DefaultAccessLogWindowMinutes
	}

	if opts.MaxLines < 0 {
		return nil, fmt.Errorf("%w: max_lines must be non-negative", domain.ErrInvalidInput)
	}
	maxLines := opts.MaxLines
	if maxLines == 0 {
		maxLines = DefaultAccessLogMaxLines
	}
	if maxLines > MaxAccessLogLinesCap {
		maxLines = MaxAccessLogLinesCap
	}

	now := opts.Now
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}
	cutoff := now.Add(-time.Duration(windowMinutes) * time.Minute)

	absAllowed, realAllowed, err := normalizeAllowedLogDirs(opts.AllowedDirs)
	if err != nil {
		return nil, err
	}

	scanDirs := absAllowed
	if rawDir := strings.TrimSpace(opts.LogDir); rawDir != "" {
		validatedDir, err := validateRequestedLogDir(rawDir, absAllowed, realAllowed)
		if err != nil {
			return nil, err
		}
		scanDirs = []string{validatedDir}
	}

	summary := &AccessLogSummary{
		WindowMinutes:    windowMinutes,
		StatusCounts:     map[string]int{},
		TopIPs:           []LogCountEntry{},
		TopPaths:         []LogCountEntry{},
		TopUserAgents:    []LogCountEntry{},
		RecentSuspicious: []SuspiciousLogEntry{},
		FilesScanned:     []string{},
	}

	candidates, err := discoverAccessLogFiles(scanDirs, realAllowed)
	if err != nil {
		return nil, err
	}
	if len(candidates) == 0 {
		return summary, nil
	}

	ipCounts := make(map[string]*LogCountEntry)
	pathCounts := make(map[string]*LogCountEntry)
	uaCounts := make(map[string]*LogCountEntry)

	linesRemaining := maxLines
	for _, cand := range candidates {
		if linesRemaining <= 0 {
			break
		}
		tailBuf, err := readBoundedTail(cand.path, MaxAccessLogTailBytes)
		if err != nil {
			if os.IsNotExist(err) {
				continue
			}
			return nil, err
		}
		summary.FilesScanned = append(summary.FilesScanned, filepath.ToSlash(cand.path))

		lines := scanLinesReverse(tailBuf, linesRemaining)
		linesRemaining -= len(lines)
		fileBase := filepath.Base(cand.path)

		for _, line := range lines {
			entry, ok := parseAccessLogLine(line)
			if !ok {
				continue
			}
			if entry.ts.Before(cutoff) {
				continue
			}

			summary.TotalRequests++
			summary.StatusCounts[statusBucket(entry.status)]++
			blocked := isBlockedStatus(entry.status)
			if blocked {
				summary.BlockedCount++
			}

			if entry.clientIP != "" {
				rec, exists := ipCounts[entry.clientIP]
				if !exists {
					rec = &LogCountEntry{Value: entry.clientIP}
					ipCounts[entry.clientIP] = rec
				}
				rec.Count++
				if blocked {
					rec.BlockedCount++
				}
			}

			if entry.path != "" {
				rec, exists := pathCounts[entry.path]
				if !exists {
					rec = &LogCountEntry{Value: entry.path}
					pathCounts[entry.path] = rec
				}
				rec.Count++
				if blocked {
					rec.BlockedCount++
				}
			}

			if entry.userAgent != "" && entry.userAgent != "-" {
				rec, exists := uaCounts[entry.userAgent]
				if !exists {
					rec = &LogCountEntry{Value: entry.userAgent}
					uaCounts[entry.userAgent] = rec
				}
				rec.Count++
				if blocked {
					rec.BlockedCount++
				}
			}

			if reason := classifySuspiciousEntry(entry); reason != "" && len(summary.RecentSuspicious) < MaxAccessLogSuspicious {
				summary.RecentSuspicious = append(summary.RecentSuspicious, SuspiciousLogEntry{
					Timestamp: entry.ts.UTC().Format(time.RFC3339),
					ClientIP:  entry.clientIP,
					Method:    entry.method,
					Path:      entry.path,
					Status:    entry.status,
					UserAgent: entry.userAgent,
					Reason:    reason,
					File:      fileBase,
				})
			}
		}
	}

	summary.TopIPs = topCountEntries(ipCounts, MaxAccessLogTopEntries)
	summary.TopPaths = topCountEntries(pathCounts, MaxAccessLogTopEntries)
	summary.TopUserAgents = topCountEntries(uaCounts, MaxAccessLogTopEntries)

	return summary, nil
}

func normalizeAllowedLogDirs(raw []string) (absDirs []string, realDirs []string, err error) {
	source := raw
	if len(source) == 0 {
		source = DefaultAccessLogDirs
	}
	seenAbs := make(map[string]struct{}, len(source))
	seenReal := make(map[string]struct{}, len(source))

	for _, dir := range source {
		trimmed := strings.TrimSpace(dir)
		if trimmed == "" {
			continue
		}
		abs, err := filepath.Abs(trimmed)
		if err != nil {
			return nil, nil, fmt.Errorf("%w: invalid allowed log dir %q: %v", domain.ErrInvalidInput, trimmed, err)
		}
		abs = filepath.Clean(abs)
		if _, dup := seenAbs[abs]; !dup {
			seenAbs[abs] = struct{}{}
			absDirs = append(absDirs, abs)
		}
		if realPath, err := filepath.EvalSymlinks(abs); err == nil {
			realPath = filepath.Clean(realPath)
			if _, dup := seenReal[realPath]; !dup {
				seenReal[realPath] = struct{}{}
				realDirs = append(realDirs, realPath)
			}
		}
	}
	if len(absDirs) == 0 {
		return nil, nil, fmt.Errorf("%w: no valid allowed log directories configured", domain.ErrInvalidInput)
	}
	return absDirs, realDirs, nil
}

func validateRequestedLogDir(raw string, absAllowed, realAllowed []string) (string, error) {
	if strings.ContainsRune(raw, 0) || hasDotDotSegment(raw) {
		return "", fmt.Errorf("%w: invalid log_dir %q: traversal not allowed", domain.ErrInvalidInput, raw)
	}
	absDir, err := filepath.Abs(raw)
	if err != nil {
		return "", fmt.Errorf("%w: invalid log_dir %q: %v", domain.ErrInvalidInput, raw, err)
	}
	absDir = filepath.Clean(absDir)
	if !isWithinAnyDir(absDir, absAllowed) {
		return "", fmt.Errorf("%w: log_dir %q is outside allowlisted directories", domain.ErrInvalidInput, raw)
	}

	info, err := os.Stat(absDir)
	if err != nil {
		if os.IsNotExist(err) {
			return absDir, nil
		}
		return "", err
	}
	if !info.IsDir() {
		return "", fmt.Errorf("%w: log_dir %q is not a directory", domain.ErrInvalidInput, raw)
	}

	realDir, err := filepath.EvalSymlinks(absDir)
	if err != nil {
		return "", fmt.Errorf("%w: resolve log_dir %q: %v", domain.ErrInvalidInput, raw, err)
	}
	realDir = filepath.Clean(realDir)
	if !isWithinAnyDir(realDir, realAllowed) {
		return "", fmt.Errorf("%w: log_dir %q resolves outside allowlisted directories", domain.ErrInvalidInput, raw)
	}
	return absDir, nil
}

func hasDotDotSegment(raw string) bool {
	if strings.Contains(raw, "..") {
		for _, seg := range strings.FieldsFunc(raw, func(r rune) bool {
			return r == '/' || r == '\\'
		}) {
			if seg == ".." {
				return true
			}
		}
	}
	return false
}

func isWithinAnyDir(target string, allowed []string) bool {
	for _, base := range allowed {
		rel, err := filepath.Rel(base, target)
		if err != nil {
			continue
		}
		if rel == "." {
			return true
		}
		if rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			return true
		}
	}
	return false
}

type logFileCandidate struct {
	path    string
	modTime time.Time
}

func discoverAccessLogFiles(dirs []string, realAllowed []string) ([]logFileCandidate, error) {
	seenReal := make(map[string]struct{})
	var out []logFileCandidate

	for _, dir := range dirs {
		entries, err := os.ReadDir(dir)
		if err != nil {
			if os.IsNotExist(err) {
				continue
			}
			return nil, err
		}
		for _, entry := range entries {
			if entry.IsDir() {
				continue
			}
			name := entry.Name()
			if !isCandidateAccessLogName(name) {
				continue
			}
			fullPath := filepath.Join(dir, name)
			realPath, err := filepath.EvalSymlinks(fullPath)
			if err != nil {
				continue
			}
			realPath = filepath.Clean(realPath)
			if !isWithinAnyDir(realPath, realAllowed) {
				continue
			}
			if _, dup := seenReal[realPath]; dup {
				continue
			}
			info, err := os.Stat(realPath)
			if err != nil || info.IsDir() {
				continue
			}
			seenReal[realPath] = struct{}{}
			out = append(out, logFileCandidate{
				path:    fullPath,
				modTime: info.ModTime(),
			})
		}
	}

	sort.Slice(out, func(i, j int) bool {
		if !out[i].modTime.Equal(out[j].modTime) {
			return out[i].modTime.After(out[j].modTime)
		}
		return out[i].path < out[j].path
	})
	if len(out) > MaxAccessLogFiles {
		out = out[:MaxAccessLogFiles]
	}
	return out, nil
}

func isCandidateAccessLogName(name string) bool {
	lower := strings.ToLower(strings.TrimSpace(name))
	if lower == "" || strings.HasPrefix(lower, ".") {
		return false
	}
	if strings.HasPrefix(lower, "error.log") || strings.Contains(lower, ".error.log") {
		return false
	}
	for _, ext := range []string{".gz", ".bz2", ".xz", ".zst", ".zip", ".tar"} {
		if strings.HasSuffix(lower, ext) {
			return false
		}
	}
	return strings.HasSuffix(lower, ".log") || strings.HasPrefix(lower, "access.log")
}

func readBoundedTail(path string, maxBytes int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	size := info.Size()
	if size == 0 {
		return nil, nil
	}

	truncated := false
	if size > maxBytes {
		if _, err := f.Seek(size-maxBytes, io.SeekStart); err != nil {
			return nil, err
		}
		truncated = true
	}

	buf, err := io.ReadAll(io.LimitReader(f, maxBytes))
	if err != nil {
		return nil, err
	}
	if truncated {
		idx := bytes.IndexByte(buf, '\n')
		if idx < 0 {
			return nil, nil
		}
		buf = buf[idx+1:]
	}
	return buf, nil
}

func scanLinesReverse(buf []byte, maxLines int) []string {
	if len(buf) == 0 || maxLines <= 0 {
		return nil
	}
	lines := make([]string, 0, min(maxLines, 256))
	end := len(buf)
	for end > 0 && len(lines) < maxLines {
		idx := bytes.LastIndexByte(buf[:end], '\n')
		var rawLine []byte
		if idx < 0 {
			rawLine = buf[:end]
			end = 0
		} else {
			rawLine = buf[idx+1 : end]
			end = idx
		}
		line := strings.TrimSpace(strings.TrimSuffix(string(rawLine), "\r"))
		if line == "" {
			continue
		}
		lines = append(lines, line)
	}
	return lines
}

type parsedAccessLog struct {
	ts        time.Time
	clientIP  string
	method    string
	path      string
	status    int
	userAgent string
}

func parseAccessLogLine(line string) (parsedAccessLog, bool) {
	if strings.HasPrefix(line, "{") {
		return parseEdgelinkJSONLogLine(line)
	}
	return parseNginxCombinedLogLine(line)
}

func parseEdgelinkJSONLogLine(line string) (parsedAccessLog, bool) {
	var raw struct {
		TimeISO8601   string `json:"time_iso8601"`
		Timestamp     string `json:"timestamp"`
		Time          string `json:"time"`
		TS            string `json:"ts"`
		RemoteAddr    string `json:"remote_addr"`
		ClientIP      string `json:"client_ip"`
		IP            string `json:"ip"`
		RequestMethod string `json:"request_method"`
		Method        string `json:"method"`
		RequestURI    string `json:"request_uri"`
		URI           string `json:"uri"`
		Path          string `json:"path"`
		Request       string `json:"request"`
		Status        any    `json:"status"`
		HTTPUserAgent string `json:"http_user_agent"`
		UserAgent     string `json:"user_agent"`
		UA            string `json:"ua"`
	}
	if err := json.Unmarshal([]byte(line), &raw); err != nil {
		return parsedAccessLog{}, false
	}
	tsRaw := firstNonEmptyStr(raw.TimeISO8601, raw.Timestamp, raw.Time, raw.TS)
	ts, ok := parseNginxTimestamp(tsRaw)
	if !ok {
		return parsedAccessLog{}, false
	}
	status, ok := parseJSONStatus(raw.Status)
	if !ok {
		return parsedAccessLog{}, false
	}
	method := strings.ToUpper(firstNonEmptyStr(raw.RequestMethod, raw.Method))
	pathStr := firstNonEmptyStr(raw.RequestURI, raw.URI, raw.Path)
	if raw.Request != "" {
		reqMethod, reqPath := splitRequestLine(raw.Request)
		if method == "" {
			method = reqMethod
		}
		if pathStr == "" {
			pathStr = reqPath
		}
	}
	pathStr = normalizeLogPath(pathStr)
	clientIP := firstNonEmptyStr(raw.RemoteAddr, raw.ClientIP, raw.IP)
	ua := firstNonEmptyStr(raw.HTTPUserAgent, raw.UserAgent, raw.UA)

	return parsedAccessLog{
		ts:        ts,
		clientIP:  clientIP,
		method:    method,
		path:      pathStr,
		status:    status,
		userAgent: ua,
	}, true
}

func parseNginxCombinedLogLine(line string) (parsedAccessLog, bool) {
	sp := strings.IndexByte(line, ' ')
	if sp <= 0 {
		return parsedAccessLog{}, false
	}
	clientIP := line[:sp]

	lbr := strings.IndexByte(line[sp+1:], '[')
	if lbr < 0 {
		return parsedAccessLog{}, false
	}
	tsStart := sp + 1 + lbr + 1
	rbrRel := strings.IndexByte(line[tsStart:], ']')
	if rbrRel < 0 {
		return parsedAccessLog{}, false
	}
	tsRaw := strings.TrimSpace(line[tsStart : tsStart+rbrRel])
	ts, ok := parseNginxTimestamp(tsRaw)
	if !ok {
		return parsedAccessLog{}, false
	}

	rest := strings.TrimSpace(line[tsStart+rbrRel+1:])
	reqLine, afterReq, ok := readQuotedNginxField(rest)
	if !ok {
		return parsedAccessLog{}, false
	}
	method, rawPath := splitRequestLine(reqLine)
	pathStr := normalizeLogPath(rawPath)

	fields := strings.Fields(afterReq)
	if len(fields) < 1 {
		return parsedAccessLog{}, false
	}
	status, err := strconv.Atoi(fields[0])
	if err != nil || status < 100 || status > 599 {
		return parsedAccessLog{}, false
	}

	// Optional referer and user-agent quoted fields after status + body_bytes_sent.
	ua := ""
	if quoteIdx := strings.IndexByte(afterReq, '"'); quoteIdx >= 0 {
		if _, afterRef, ok := readQuotedNginxField(afterReq[quoteIdx:]); ok {
			if parsedUA, _, ok := readQuotedNginxField(afterRef); ok {
				ua = parsedUA
			}
		}
	}

	return parsedAccessLog{
		ts:        ts,
		clientIP:  clientIP,
		method:    method,
		path:      pathStr,
		status:    status,
		userAgent: ua,
	}, true
}

func readQuotedNginxField(s string) (val string, rest string, ok bool) {
	trimmed := strings.TrimSpace(s)
	if !strings.HasPrefix(trimmed, "\"") {
		return "", "", false
	}
	var b strings.Builder
	escaped := false
	for i := 1; i < len(trimmed); i++ {
		c := trimmed[i]
		if escaped {
			b.WriteByte(c)
			escaped = false
			continue
		}
		if c == '\\' {
			escaped = true
			continue
		}
		if c == '"' {
			return b.String(), strings.TrimSpace(trimmed[i+1:]), true
		}
		b.WriteByte(c)
	}
	return "", "", false
}

func parseNginxTimestamp(raw string) (time.Time, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return time.Time{}, false
	}
	for _, layout := range []string{
		"02/Jan/2006:15:04:05 -0700",
		"02/Jan/2006:15:04:05",
		time.RFC3339Nano,
		time.RFC3339,
	} {
		if t, err := time.Parse(layout, s); err == nil {
			return t.UTC(), true
		}
	}
	return time.Time{}, false
}

func parseJSONStatus(v any) (int, bool) {
	switch t := v.(type) {
	case float64:
		s := int(t)
		return s, s >= 100 && s <= 599
	case int:
		return t, t >= 100 && t <= 599
	case string:
		s, err := strconv.Atoi(strings.TrimSpace(t))
		return s, err == nil && s >= 100 && s <= 599
	default:
		return 0, false
	}
}

func splitRequestLine(req string) (method, target string) {
	parts := strings.Fields(strings.TrimSpace(req))
	switch len(parts) {
	case 0:
		return "", ""
	case 1:
		return "", parts[0]
	default:
		return strings.ToUpper(parts[0]), parts[1]
	}
}

func normalizeLogPath(raw string) string {
	p := strings.TrimSpace(raw)
	if p == "" {
		return ""
	}
	if q := strings.IndexByte(p, '?'); q >= 0 {
		p = p[:q]
	}
	return p
}

func statusBucket(status int) string {
	switch {
	case status >= 200 && status < 300:
		return "2xx"
	case status >= 300 && status < 400:
		return "3xx"
	case status >= 400 && status < 500:
		return "4xx"
	case status >= 500 && status < 600:
		return "5xx"
	default:
		return "other"
	}
}

func isBlockedStatus(status int) bool {
	return status == 403 || status == 429 || status == 444
}

func classifySuspiciousEntry(e parsedAccessLog) string {
	switch e.status {
	case 444:
		return "blocked_444"
	case 429:
		return "rate_limited_429"
	case 403:
		return "forbidden_403"
	case 401:
		return "unauthorized_401"
	}

	lowerUA := strings.ToLower(e.userAgent)
	for _, sig := range []string{
		"sqlmap", "nikto", "nmap", "masscan", "zgrab", "gobuster", "dirbuster",
		"wpscan", "acunetix", "nessus", "nuclei", "feroxbuster", "ffuf", "havij",
		"jaeles", "openvas", "scrapy",
	} {
		if strings.Contains(lowerUA, sig) {
			return "scanner_ua"
		}
	}

	lowerPath := strings.ToLower(e.path)
	for _, p := range []string{
		"/.env", "/.git", "/.htaccess", "/wp-login", "/wp-admin",
		"/xmlrpc.php", "/phpmyadmin", "..", "/etc/passwd",
	} {
		if strings.Contains(lowerPath, p) {
			return "sensitive_path"
		}
	}

	switch e.status {
	case 404:
		return "not_found_404"
	case 400:
		return "bad_request_400"
	}
	return ""
}

func topCountEntries(m map[string]*LogCountEntry, limit int) []LogCountEntry {
	if len(m) == 0 {
		return []LogCountEntry{}
	}
	out := make([]LogCountEntry, 0, len(m))
	for _, item := range m {
		out = append(out, *item)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Count != out[j].Count {
			return out[i].Count > out[j].Count
		}
		if out[i].BlockedCount != out[j].BlockedCount {
			return out[i].BlockedCount > out[j].BlockedCount
		}
		return out[i].Value < out[j].Value
	})
	if len(out) > limit {
		out = out[:limit]
	}
	return out
}

func firstNonEmptyStr(vals ...string) string {
	for _, v := range vals {
		if trimmed := strings.TrimSpace(v); trimmed != "" {
			return trimmed
		}
	}
	return ""
}
