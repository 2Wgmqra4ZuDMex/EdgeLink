package api

import (
	"net/http"
	"net/url"
	"regexp"
	"strings"
)

const placeholderInstallOrigin = "https://your-center-server"

var (
	stableReleaseTagRe = regexp.MustCompile(`^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$`)
	githubRepoRe       = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9-]{0,38}/[A-Za-z0-9._-]{1,100}$`)
)

// agentInstallInfo tells the admin UI which GitHub release the install command
// downloads. ReleaseVersion is empty unless the Center Node runs a stable
// release tag, so dev builds never point at a release that does not exist.
type agentInstallInfo struct {
	GitHubRepo     string `json:"github_repo"`
	ReleaseVersion string `json:"release_version,omitempty"`
	CenterVersion  string `json:"center_version"`
}

func newAgentInstallInfo(centerVersion, repo string) agentInstallInfo {
	info := agentInstallInfo{CenterVersion: strings.TrimSpace(centerVersion)}
	repo = strings.Trim(strings.TrimSpace(repo), "/")
	if !githubRepoRe.MatchString(repo) {
		return info
	}
	info.GitHubRepo = repo
	if stableReleaseTagRe.MatchString(info.CenterVersion) {
		info.ReleaseVersion = info.CenterVersion
	}
	return info
}

func (s *Server) agentInstallInfo() agentInstallInfo {
	return newAgentInstallInfo(s.cfg.Version, s.releaseRepo)
}

// buildAgentInstallCommand returns one shell line. With a stable release it
// downloads that release's install-agent.sh (curl, else wget) and runs it only
// when the download fully succeeded; otherwise it is the manual command that
// expects install-agent.sh in the current directory.
func buildAgentInstallCommand(origin, token string, info agentInstallInfo) string {
	if origin == "" {
		origin = placeholderInstallOrigin
	}
	run := "sh install-agent.sh --server " + origin + " --token " + token
	if info.ReleaseVersion == "" || info.GitHubRepo == "" {
		return run
	}
	scriptURL := "https://github.com/" + info.GitHubRepo + "/releases/download/" + info.ReleaseVersion + "/install-agent.sh"
	return "curl -fsSL -o install-agent.sh " + scriptURL +
		" || wget -O install-agent.sh " + scriptURL +
		" && " + run +
		" --github-repo " + info.GitHubRepo +
		" --version " + info.ReleaseVersion +
		" --install-singbox"
}

// normalizeInstallOrigin accepts only scheme://host[:port] made of characters
// that need no shell quoting, because the origin is pasted into a root shell.
func normalizeInstallOrigin(raw string) string {
	trimmed := strings.TrimRight(strings.TrimSpace(raw), "/")
	u, err := url.Parse(trimmed)
	if err != nil || u.Opaque != "" || u.User != nil || u.Path != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return ""
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return ""
	}
	host := sanitizeAuthorityHost(u.Host)
	if host == "" || !isShellSafeAuthority(host) {
		return ""
	}
	return scheme + "://" + host
}

func isShellSafeAuthority(host string) bool {
	for i := 0; i < len(host); i++ {
		c := host[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		case c == '.', c == '-', c == ':', c == '[', c == ']':
		default:
			return false
		}
	}
	return true
}

// resolveInstallServerOrigin prefers the browser origin sent by the admin UI
// and falls back to the request host, then to a visible placeholder.
func resolveInstallServerOrigin(r *http.Request, override string) string {
	if origin := normalizeInstallOrigin(override); origin != "" {
		return origin
	}
	if r != nil {
		host := strings.TrimSpace(firstNonEmpty(firstCommaToken(r.Header.Get("X-Forwarded-Host")), r.Host))
		scheme := "http"
		if r.TLS != nil || strings.EqualFold(firstCommaToken(r.Header.Get("X-Forwarded-Proto")), "https") {
			scheme = "https"
		}
		if origin := normalizeInstallOrigin(scheme + "://" + host); origin != "" {
			return origin
		}
	}
	return placeholderInstallOrigin
}
