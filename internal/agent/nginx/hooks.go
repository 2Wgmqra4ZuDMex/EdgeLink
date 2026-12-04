package nginx

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"

	"edgelink/internal/pkg/protocol"
)

const (
	httpBridgeFilename  = "zz-edgelink-http.conf"
	beginHTTPMarker     = "# BEGIN EDGELINK MANAGED HTTP"
	endHTTPMarker       = "# END EDGELINK MANAGED HTTP"
	beginStreamMarker   = "# BEGIN EDGELINK MANAGED STREAM"
	endStreamMarker     = "# END EDGELINK MANAGED STREAM"
	inlineStreamComment = "# EDGELINK MANAGED STREAM"
)

var (
	managedSubdirs        = []string{"http", "stream", "snippets"}
	safeManagedFilenameRe = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}\.conf$`)
)

func validateManagedFilename(name string) error {
	if name == "" {
		return fmt.Errorf("nginx: managed filename must not be empty")
	}
	if strings.ContainsRune(name, '\x00') ||
		strings.ContainsRune(name, '/') ||
		strings.ContainsRune(name, '\\') ||
		strings.Contains(name, "..") {
		return fmt.Errorf("nginx: invalid managed filename %q (path traversal or separator not allowed)", name)
	}
	if !safeManagedFilenameRe.MatchString(name) {
		return fmt.Errorf("nginx: invalid managed filename %q (must match %s)", name, safeManagedFilenameRe.String())
	}
	return nil
}

func validateDesiredNginx(desired *protocol.DesiredNginx) error {
	if desired == nil {
		return nil
	}
	checkSlice := func(section string, files []protocol.DesiredNginxFile) error {
		seen := make(map[string]struct{}, len(files))
		for _, f := range files {
			if err := validateManagedFilename(f.Name); err != nil {
				return err
			}
			if _, dup := seen[f.Name]; dup {
				return fmt.Errorf("nginx: duplicate %s filename %q", section, f.Name)
			}
			seen[f.Name] = struct{}{}
		}
		return nil
	}
	if err := checkSlice("site", desired.Sites); err != nil {
		return err
	}
	if err := checkSlice("stream", desired.Streams); err != nil {
		return err
	}
	if err := checkSlice("snippet", desired.Snippets); err != nil {
		return err
	}
	return nil
}

func isDesiredEmpty(desired *protocol.DesiredNginx) bool {
	if desired == nil {
		return true
	}
	return len(desired.Sites) == 0 && len(desired.Streams) == 0 && len(desired.Snippets) == 0
}

func (m *HostManager) httpIncludeTarget() string {
	return filepath.ToSlash(filepath.Join(m.cfg.ManagedDir, "http", "*.conf"))
}

func (m *HostManager) streamIncludeTarget() string {
	return filepath.ToSlash(filepath.Join(m.cfg.ManagedDir, "stream", "*.conf"))
}

func (m *HostManager) httpBridgePath() string {
	return filepath.Join(m.cfg.ConfDDir, httpBridgeFilename)
}

func isNginxTempFile(name string) bool {
	return strings.HasPrefix(name, ".edgelink-nginx-") && strings.HasSuffix(name, ".tmp")
}

func (m *HostManager) hasManagedArtifacts() bool {
	for _, sub := range managedSubdirs {
		dir := filepath.Join(m.cfg.ManagedDir, sub)
		found := false
		_ = filepath.WalkDir(dir, func(_ string, d fs.DirEntry, err error) error {
			if err != nil {
				return nil
			}
			if !d.IsDir() && !isNginxTempFile(d.Name()) {
				found = true
				return fs.SkipAll
			}
			return nil
		})
		if found {
			return true
		}
	}

	if _, err := os.Stat(m.httpBridgePath()); err == nil {
		return true
	}

	if b, err := os.ReadFile(m.cfg.MainConfigPath); err == nil {
		s := string(b)
		if strings.Contains(s, beginHTTPMarker) ||
			strings.Contains(s, beginStreamMarker) ||
			strings.Contains(s, inlineStreamComment) ||
			hasActiveInclude(s, m.httpIncludeTarget()) ||
			hasActiveInclude(s, m.streamIncludeTarget()) {
			return true
		}
	}
	return false
}

func (m *HostManager) managedFilesMatchDisk(desired *protocol.DesiredNginx) bool {
	if desired == nil {
		return !m.hasManagedArtifacts()
	}
	pairs := []struct {
		sub   string
		files []protocol.DesiredNginxFile
	}{
		{"http", desired.Sites},
		{"stream", desired.Streams},
		{"snippets", desired.Snippets},
	}
	for _, p := range pairs {
		dir := filepath.Join(m.cfg.ManagedDir, p.sub)
		want := make(map[string]string, len(p.files))
		for _, f := range p.files {
			want[f.Name] = f.Content
		}
		entries, err := os.ReadDir(dir)
		if err != nil {
			if os.IsNotExist(err) && len(want) == 0 {
				continue
			}
			return false
		}
		fileCount := 0
		for _, entry := range entries {
			if entry.IsDir() {
				continue
			}
			fileCount++
			expected, ok := want[entry.Name()]
			if !ok {
				return false
			}
			got, rerr := os.ReadFile(filepath.Join(dir, entry.Name()))
			if rerr != nil || string(got) != expected {
				return false
			}
		}
		if fileCount != len(want) {
			return false
		}
	}

	mainBytes, mainErr := os.ReadFile(m.cfg.MainConfigPath)
	mainStr := string(mainBytes)

	if len(desired.Sites) > 0 {
		hasBridge := false
		if b, err := os.ReadFile(m.httpBridgePath()); err == nil && strings.Contains(string(b), m.httpIncludeTarget()) {
			hasBridge = true
		}
		if !hasBridge && (mainErr != nil || !hasActiveInclude(mainStr, m.httpIncludeTarget())) {
			return false
		}
	}
	if len(desired.Streams) > 0 {
		if mainErr != nil || !hasActiveInclude(mainStr, m.streamIncludeTarget()) {
			return false
		}
	}
	return true
}

type fileSnapshot struct {
	existed bool
	data    []byte
	mode    os.FileMode
}

type hostSnapshot struct {
	managedDir        string
	managedDirExisted bool
	subdirExisted     map[string]bool
	managedFiles      map[string]fileSnapshot
	bridgePath        string
	bridge            fileSnapshot
	mainPath          string
	mainConf          fileSnapshot
}

func readFileSnapshot(path string) (fileSnapshot, error) {
	info, err := os.Stat(path)
	if err != nil {
		if os.IsNotExist(err) {
			return fileSnapshot{existed: false}, nil
		}
		return fileSnapshot{}, err
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return fileSnapshot{}, err
	}
	return fileSnapshot{
		existed: true,
		data:    data,
		mode:    info.Mode().Perm(),
	}, nil
}

func (m *HostManager) takeSnapshot() (*hostSnapshot, error) {
	snap := &hostSnapshot{
		managedDir:    m.cfg.ManagedDir,
		subdirExisted: make(map[string]bool, len(managedSubdirs)),
		managedFiles:  make(map[string]fileSnapshot),
		bridgePath:    m.httpBridgePath(),
		mainPath:      m.cfg.MainConfigPath,
	}

	if _, err := os.Stat(m.cfg.ManagedDir); err == nil {
		snap.managedDirExisted = true
	} else if !os.IsNotExist(err) {
		return nil, err
	}

	for _, sub := range managedSubdirs {
		subDir := filepath.Join(m.cfg.ManagedDir, sub)
		if _, err := os.Stat(subDir); err != nil {
			if os.IsNotExist(err) {
				snap.subdirExisted[sub] = false
				continue
			}
			return nil, err
		}
		snap.subdirExisted[sub] = true
		err := filepath.WalkDir(subDir, func(path string, d fs.DirEntry, werr error) error {
			if werr != nil {
				return werr
			}
			if d.IsDir() || isNginxTempFile(d.Name()) {
				return nil
			}
			fsnap, rerr := readFileSnapshot(path)
			if rerr != nil {
				return rerr
			}
			snap.managedFiles[path] = fsnap
			return nil
		})
		if err != nil {
			return nil, err
		}
	}

	var err error
	if snap.bridge, err = readFileSnapshot(snap.bridgePath); err != nil {
		return nil, err
	}
	if snap.mainConf, err = readFileSnapshot(snap.mainPath); err != nil {
		return nil, err
	}
	return snap, nil
}

func (s *hostSnapshot) restore() error {
	var errs []error

	// Remove any files under ManagedDir/{http,stream,snippets} created after snapshot.
	for _, sub := range managedSubdirs {
		subDir := filepath.Join(s.managedDir, sub)
		_ = filepath.WalkDir(subDir, func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return nil
			}
			if _, existed := s.managedFiles[path]; !existed {
				if rerr := os.Remove(path); rerr != nil && !os.IsNotExist(rerr) {
					errs = append(errs, rerr)
				}
			}
			return nil
		})
	}

	// Restore every snapshotted managed file byte-for-byte.
	for path, fsSnap := range s.managedFiles {
		mode := fsSnap.mode
		if mode == 0 {
			mode = 0o644
		}
		if err := writeAtomicFile(path, fsSnap.data, mode, 0o755); err != nil {
			errs = append(errs, err)
		}
	}

	// Remove newly created managed subdirs/root if they didn't exist before.
	for _, sub := range managedSubdirs {
		if !s.subdirExisted[sub] {
			_ = os.RemoveAll(filepath.Join(s.managedDir, sub))
		}
	}
	if !s.managedDirExisted {
		if entries, err := os.ReadDir(s.managedDir); err == nil && len(entries) == 0 {
			_ = os.Remove(s.managedDir)
		}
	}

	// Restore bridge file.
	if err := restoreSingleFile(s.bridgePath, s.bridge); err != nil {
		errs = append(errs, err)
	}

	// Restore MainConfigPath.
	if err := restoreSingleFile(s.mainPath, s.mainConf); err != nil {
		errs = append(errs, err)
	}

	return errors.Join(errs...)
}

func restoreSingleFile(path string, snap fileSnapshot) error {
	if !snap.existed {
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			return err
		}
		return nil
	}
	mode := snap.mode
	if mode == 0 {
		mode = 0o644
	}
	return writeAtomicFile(path, snap.data, mode, 0o755)
}

func (m *HostManager) syncManagedFiles(desired *protocol.DesiredNginx) (bool, error) {
	var sites, streams, snippets []protocol.DesiredNginxFile
	if desired != nil {
		sites = desired.Sites
		streams = desired.Streams
		snippets = desired.Snippets
	}

	sections := []struct {
		sub   string
		files []protocol.DesiredNginxFile
	}{
		{"http", sites},
		{"stream", streams},
		{"snippets", snippets},
	}

	changed := false
	for _, sec := range sections {
		dir := filepath.Join(m.cfg.ManagedDir, sec.sub)
		if len(sec.files) == 0 {
			// Delete any stale files in dir if it exists; do not create ManagedDir unnecessarily when empty.
			entries, err := os.ReadDir(dir)
			if err != nil {
				if os.IsNotExist(err) {
					continue
				}
				return changed, err
			}
			for _, entry := range entries {
				if entry.IsDir() {
					continue
				}
				if rerr := os.Remove(filepath.Join(dir, entry.Name())); rerr != nil && !os.IsNotExist(rerr) {
					return changed, rerr
				}
				changed = true
			}
			continue
		}

		if err := os.MkdirAll(dir, 0o755); err != nil {
			return changed, err
		}

		want := make(map[string]string, len(sec.files))
		for _, f := range sec.files {
			want[f.Name] = f.Content
		}

		entries, err := os.ReadDir(dir)
		if err != nil {
			return changed, err
		}
		for _, entry := range entries {
			if entry.IsDir() {
				continue
			}
			if _, keep := want[entry.Name()]; !keep {
				if rerr := os.Remove(filepath.Join(dir, entry.Name())); rerr != nil && !os.IsNotExist(rerr) {
					return changed, rerr
				}
				changed = true
			}
		}

		for _, f := range sec.files {
			target := filepath.Join(dir, f.Name)
			existing, rerr := os.ReadFile(target)
			if rerr == nil && string(existing) == f.Content {
				continue
			}
			if werr := writeAtomicFile(target, []byte(f.Content), 0o644, 0o755); werr != nil {
				return changed, werr
			}
			changed = true
		}
	}
	return changed, nil
}

func (m *HostManager) ensureIncludeHooks(desired *protocol.DesiredNginx) (bool, error) {
	var sitesCount, streamsCount int
	if desired != nil {
		sitesCount = len(desired.Sites)
		streamsCount = len(desired.Streams)
	}

	changed := false
	httpTarget := m.httpIncludeTarget()
	streamTarget := m.streamIncludeTarget()
	bridgePath := m.httpBridgePath()

	mainSnap, err := readFileSnapshot(m.cfg.MainConfigPath)
	if err != nil {
		return false, err
	}
	mainContent := string(mainSnap.data)
	origMain := mainContent

	// 1. HTTP hook handling.
	if sitesCount > 0 {
		if !hasActiveInclude(mainContent, httpTarget) {
			if m.shouldUseConfDBridge(mainContent) {
				wantBridge := fmt.Sprintf("# Managed by EdgeLink Agent - DO NOT EDIT\ninclude %s;\n", httpTarget)
				if curBridge, rerr := os.ReadFile(bridgePath); rerr != nil || string(curBridge) != wantBridge {
					if werr := writeAtomicFile(bridgePath, []byte(wantBridge), 0o644, 0o755); werr != nil {
						return changed, werr
					}
					changed = true
				}
				mainContent = removeMarkerBlock(mainContent, beginHTTPMarker, endHTTPMarker)
			} else {
				if !mainSnap.existed {
					return changed, fmt.Errorf("nginx main config %q not found to attach HTTP include hook", m.cfg.MainConfigPath)
				}
				updated, ok := injectIntoTopLevelBlock(mainContent, "http", fmt.Sprintf("%s\n    include %s;\n%s\n", beginHTTPMarker, httpTarget, endHTTPMarker))
				if !ok {
					return changed, fmt.Errorf("nginx main config %q has no top-level http {} block and no conf.d include", m.cfg.MainConfigPath)
				}
				mainContent = updated
			}
		}
	} else {
		if _, statErr := os.Stat(bridgePath); statErr == nil {
			if rerr := os.Remove(bridgePath); rerr != nil && !os.IsNotExist(rerr) {
				return changed, rerr
			}
			changed = true
		}
		mainContent = removeMarkerBlock(mainContent, beginHTTPMarker, endHTTPMarker)
	}

	// 2. Stream hook handling.
	if streamsCount > 0 {
		if !hasActiveInclude(mainContent, streamTarget) {
			if openIdx, found := findTopLevelBlockOpenBrace(mainContent, "stream"); found {
				line := fmt.Sprintf("    include %s; %s\n", streamTarget, inlineStreamComment)
				mainContent = insertAfterOpenBrace(mainContent, openIdx, line)
			} else {
				if mainContent != "" && !strings.HasSuffix(mainContent, "\n") {
					mainContent += "\n"
				}
				mainContent += fmt.Sprintf("%s\nstream {\n    include %s;\n}\n%s\n", beginStreamMarker, streamTarget, endStreamMarker)
			}
		}
	} else {
		mainContent = removeMarkerBlock(mainContent, beginStreamMarker, endStreamMarker)
		mainContent = removeLinesContaining(mainContent, inlineStreamComment)
	}

	if mainContent != origMain {
		mode := mainSnap.mode
		if mode == 0 {
			mode = 0o644
		}
		if err := writeAtomicFile(m.cfg.MainConfigPath, []byte(mainContent), mode, 0o755); err != nil {
			return changed, err
		}
		changed = true
	}

	return changed, nil
}

type nginxToken struct {
	val    string
	quoted bool
}

func forEachNginxStatement(conf string, fn func(tokens []nginxToken) bool) {
	inSingle := false
	inDouble := false
	escaped := false
	inComment := false
	atTokenStart := true

	var tokBuf strings.Builder
	inTok := false
	tokQuoted := false
	var stmt []nginxToken

	flushTok := func() {
		if !inTok {
			return
		}
		stmt = append(stmt, nginxToken{
			val:    tokBuf.String(),
			quoted: tokQuoted,
		})
		tokBuf.Reset()
		inTok = false
		tokQuoted = false
	}

	flushStmt := func() bool {
		flushTok()
		if len(stmt) == 0 {
			return false
		}
		matched := fn(stmt)
		stmt = stmt[:0]
		return matched
	}

	for i := 0; i < len(conf); i++ {
		ch := conf[i]
		if inComment {
			if ch == '\n' {
				inComment = false
				atTokenStart = true
			}
			continue
		}
		if inSingle {
			if escaped {
				tokBuf.WriteByte(ch)
				escaped = false
			} else if ch == '\\' {
				escaped = true
			} else if ch == '\'' {
				inSingle = false
				flushTok()
			} else {
				tokBuf.WriteByte(ch)
			}
			continue
		}
		if inDouble {
			if escaped {
				tokBuf.WriteByte(ch)
				escaped = false
			} else if ch == '\\' {
				escaped = true
			} else if ch == '"' {
				inDouble = false
				flushTok()
			} else {
				tokBuf.WriteByte(ch)
			}
			continue
		}

		switch ch {
		case '#':
			if atTokenStart {
				flushTok()
				inComment = true
				continue
			}
			inTok = true
			tokBuf.WriteByte(ch)
			atTokenStart = false
		case '\'':
			flushTok()
			inSingle = true
			inTok = true
			tokQuoted = true
			atTokenStart = false
		case '"':
			flushTok()
			inDouble = true
			inTok = true
			tokQuoted = true
			atTokenStart = false
		case ' ', '\t', '\r', '\n':
			flushTok()
			atTokenStart = true
		case ';', '{', '}':
			if flushStmt() {
				return
			}
			atTokenStart = true
		default:
			inTok = true
			tokBuf.WriteByte(ch)
			atTokenStart = false
		}
	}
	flushStmt()
}

func (m *HostManager) shouldUseConfDBridge(mainContent string) bool {
	info, err := os.Stat(m.cfg.ConfDDir)
	if err != nil || !info.IsDir() {
		return false
	}
	confDSlash := strings.TrimRight(filepath.ToSlash(m.cfg.ConfDDir), "/")
	found := false
	forEachNginxStatement(mainContent, func(tokens []nginxToken) bool {
		if len(tokens) >= 2 && !tokens[0].quoted && tokens[0].val == "include" {
			inc := filepath.ToSlash(tokens[1].val)
			if strings.Contains(inc, confDSlash+"/") || strings.Contains(inc, "conf.d/") {
				found = true
				return true
			}
		}
		return false
	})
	return found
}

func hasActiveInclude(conf, target string) bool {
	found := false
	forEachNginxStatement(conf, func(tokens []nginxToken) bool {
		if len(tokens) >= 2 && !tokens[0].quoted && tokens[0].val == "include" && tokens[1].val == target {
			found = true
			return true
		}
		return false
	})
	return found
}

// CertificatePaths returns the literal TLS file paths referenced by managed Nginx configs.
func CertificatePaths(desired *protocol.DesiredNginx) map[string]struct{} {
	paths := make(map[string]struct{})
	for _, files := range [][]protocol.DesiredNginxFile{desired.Sites, desired.Streams, desired.Snippets} {
		for _, file := range files {
			forEachNginxStatement(file.Content, func(tokens []nginxToken) bool {
				if len(tokens) == 2 && !tokens[0].quoted {
					switch tokens[0].val {
					case "ssl_certificate", "ssl_certificate_key", "ssl_client_certificate", "ssl_trusted_certificate",
						"proxy_ssl_certificate", "proxy_ssl_certificate_key", "proxy_ssl_trusted_certificate",
						"grpc_ssl_certificate", "grpc_ssl_certificate_key", "grpc_ssl_trusted_certificate",
						"uwsgi_ssl_certificate", "uwsgi_ssl_certificate_key", "uwsgi_ssl_trusted_certificate":
						paths[filepath.ToSlash(filepath.Clean(tokens[1].val))] = struct{}{}
					}
				}
				return false
			})
		}
	}
	return paths
}

func stripLineComment(line string) string {
	inSingle := false
	inDouble := false
	escaped := false
	atTokenStart := true
	for i := 0; i < len(line); i++ {
		ch := line[i]
		if inSingle {
			if escaped {
				escaped = false
			} else if ch == '\\' {
				escaped = true
			} else if ch == '\'' {
				inSingle = false
			}
			continue
		}
		if inDouble {
			if escaped {
				escaped = false
			} else if ch == '\\' {
				escaped = true
			} else if ch == '"' {
				inDouble = false
			}
			continue
		}
		switch ch {
		case '#':
			if atTokenStart {
				return line[:i]
			}
			atTokenStart = false
		case '\'':
			inSingle = true
			atTokenStart = false
		case '"':
			inDouble = true
			atTokenStart = false
		case ' ', '\t', '\r', ';', '{', '}':
			atTokenStart = true
		default:
			atTokenStart = false
		}
	}
	return line
}

func isWordByte(b byte) bool {
	return (b >= 'a' && b <= 'z') ||
		(b >= 'A' && b <= 'Z') ||
		(b >= '0' && b <= '9') ||
		b == '_' || b == '-'
}

// findTopLevelBlockOpenBrace scans conf with full comment and quote awareness
// and returns the byte index of '{' for the first top-level "<keyword> {" block.
func findTopLevelBlockOpenBrace(conf, keyword string) (int, bool) {
	inSingle := false
	inDouble := false
	escaped := false
	inComment := false
	atTokenStart := true
	depth := 0
	sawKeyword := false
	var tok strings.Builder

	flushTok := func() {
		if tok.Len() == 0 {
			return
		}
		if depth == 0 {
			sawKeyword = tok.String() == keyword
		}
		tok.Reset()
	}

	for i := 0; i < len(conf); i++ {
		ch := conf[i]
		if inComment {
			if ch == '\n' {
				inComment = false
				atTokenStart = true
			}
			continue
		}
		if inSingle {
			if escaped {
				escaped = false
			} else if ch == '\\' {
				escaped = true
			} else if ch == '\'' {
				inSingle = false
			}
			continue
		}
		if inDouble {
			if escaped {
				escaped = false
			} else if ch == '\\' {
				escaped = true
			} else if ch == '"' {
				inDouble = false
			}
			continue
		}

		if ch == '#' && atTokenStart {
			flushTok()
			inComment = true
			continue
		}
		if ch == '\'' {
			flushTok()
			inSingle = true
			atTokenStart = false
			if depth == 0 {
				sawKeyword = false
			}
			continue
		}
		if ch == '"' {
			flushTok()
			inDouble = true
			atTokenStart = false
			if depth == 0 {
				sawKeyword = false
			}
			continue
		}

		if isWordByte(ch) {
			tok.WriteByte(ch)
			atTokenStart = false
			continue
		}

		flushTok()

		switch ch {
		case ' ', '\t', '\r', '\n':
			atTokenStart = true
		case '{':
			atTokenStart = true
			if depth == 0 && sawKeyword {
				return i, true
			}
			depth++
			sawKeyword = false
		case '}':
			atTokenStart = true
			if depth > 0 {
				depth--
			}
			sawKeyword = false
		default:
			atTokenStart = ch == ';'
			if depth == 0 {
				sawKeyword = false
			}
		}
	}
	return 0, false
}

func insertAfterOpenBrace(conf string, openIdx int, insertion string) string {
	afterBrace := conf[openIdx+1:]
	nl := strings.IndexByte(afterBrace, '\n')
	if nl >= 0 && strings.TrimSpace(stripLineComment(afterBrace[:nl])) == "" {
		pos := openIdx + 1 + nl + 1
		return conf[:pos] + insertion + conf[pos:]
	}
	return conf[:openIdx+1] + "\n" + insertion + conf[openIdx+1:]
}

func injectIntoTopLevelBlock(conf, keyword, insertion string) (string, bool) {
	openIdx, ok := findTopLevelBlockOpenBrace(conf, keyword)
	if !ok {
		return conf, false
	}
	return insertAfterOpenBrace(conf, openIdx, insertion), true
}

func removeMarkerBlock(conf, beginMarker, endMarker string) string {
	for {
		start := strings.Index(conf, beginMarker)
		if start < 0 {
			return conf
		}
		endRel := strings.Index(conf[start:], endMarker)
		if endRel < 0 {
			return conf
		}
		end := start + endRel + len(endMarker)
		if end < len(conf) && conf[end] == '\r' {
			end++
		}
		if end < len(conf) && conf[end] == '\n' {
			end++
		}
		conf = conf[:start] + conf[end:]
	}
}

func removeLinesContaining(conf, substr string) string {
	if !strings.Contains(conf, substr) {
		return conf
	}
	hadTrailingNewline := strings.HasSuffix(conf, "\n")
	lines := strings.Split(conf, "\n")
	kept := make([]string, 0, len(lines))
	for i, line := range lines {
		if i == len(lines)-1 && line == "" && hadTrailingNewline {
			continue
		}
		if strings.Contains(line, substr) {
			continue
		}
		kept = append(kept, line)
	}
	if len(kept) == 0 {
		return ""
	}
	out := strings.Join(kept, "\n")
	if hadTrailingNewline {
		out += "\n"
	}
	return out
}

func writeAtomicFile(targetPath string, data []byte, filePerm, dirPerm os.FileMode) error {
	dir := filepath.Dir(targetPath)
	if err := os.MkdirAll(dir, dirPerm); err != nil {
		return err
	}

	tmp, err := os.CreateTemp(dir, ".edgelink-nginx-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	keep := false
	defer func() {
		if !keep {
			_ = os.Remove(tmpName)
		}
	}()

	if err := tmp.Chmod(filePerm); err != nil {
		_ = tmp.Close()
		return err
	}
	if len(data) > 0 {
		if _, err := tmp.Write(data); err != nil {
			_ = tmp.Close()
			return err
		}
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := renameAtomic(tmpName, targetPath); err != nil {
		return err
	}
	keep = true
	return nil
}

func renameAtomic(src, dst string) error {
	err := os.Rename(src, dst)
	if err == nil || runtime.GOOS != "windows" {
		return err
	}
	for i := 0; i < 6; i++ {
		time.Sleep(5 * time.Millisecond)
		if err = os.Rename(src, dst); err == nil {
			return nil
		}
	}
	return err
}
