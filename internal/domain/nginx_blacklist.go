package domain

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"
	"time"
)

// NginxAutoLogKey ties a report to the site definition, independently of blacklist updates.
func (c NginxConfig) NginxAutoLogKey() string {
	data, _ := json.Marshal([]any{c.MachineID, c.Name, c.Domains, c.ListenPorts, c.TemplateID, c.TemplateVarsJSON})
	digest := sha256.Sum256(data)
	return hex.EncodeToString(digest[:])
}

type NginxAutoBlacklist struct {
	Enabled   bool                  `json:"enabled,omitempty"`
	Allowlist []string              `json:"allowlist,omitempty"`
	Entries   []NginxBlacklistEntry `json:"entries,omitempty"`
}

type NginxAutoBlacklistCandidates struct {
	SiteID      string
	SiteVersion int64
	Addresses   []string
}

type NginxBlacklistEntry struct {
	Address          string     `json:"address"`
	Source           string     `json:"source"`
	Actor            string     `json:"actor,omitempty"`
	Note             string     `json:"note,omitempty"`
	AddedAt          *time.Time `json:"added_at,omitempty"`
	ExpiresAt        *time.Time `json:"expires_at,omitempty"`
	OtherDenies      []string   `json:"other_denies,omitempty"`
	OutsideAllowlist bool       `json:"outside_allowlist,omitempty"`
}

type NginxBlacklistView struct {
	MachineID             string                `json:"machine_id"`
	SiteVersion           int64                 `json:"site_version"`
	ExpirationPending     int                   `json:"expiration_pending"`
	Entries               []NginxBlacklistEntry `json:"entries"`
	AllowOnly             bool                  `json:"allow_only"`
	Sync                  MachineSyncStatus     `json:"machine_sync"`
	Dispatched            bool                  `json:"dispatched,omitempty"`
	ManualSupported       bool                  `json:"manual_supported"`
	AutoEnabled           bool                  `json:"auto_enabled"`
	AutoSupported         bool                  `json:"-"`
	AutoLogEnabled        bool                  `json:"auto_log_enabled"`
	AutoStatus            string                `json:"auto_status"`
	AutoUnsupportedReason string                `json:"auto_unsupported_reason,omitempty"`
	AutoAllowlist         []string              `json:"auto_allowlist"`
}

// MachineSyncStatus describes the sync exchange for a machine. An edge report
// of an applied version makes no assertion about individual Nginx rules.
type MachineSyncStatus struct {
	State           string `json:"state"`
	ReportedVersion int64  `json:"reported_version,omitempty"`
	Message         string `json:"message,omitempty"`
	ConfigID        string `json:"config_id,omitempty"`
}

type NginxBlacklistChange struct {
	MachineID   string
	SiteVersion *int64
	Address     string
	Actor       string
	Note        string
	ExpiresAt   *time.Time
	Remove      bool
	Auto        bool
	AutoAllow   bool
}

func (c NginxConfig) SupportsNginxAutoBlacklist() bool {
	if !c.SupportsNginxBlacklist() || strings.TrimSpace(c.RawContent) != "" {
		return false
	}
	var vars struct {
		Snippets []string `json:"include_snippets"`
	}
	raw := strings.TrimSpace(c.TemplateVarsJSON)
	return (raw == "" || json.Unmarshal([]byte(raw), &vars) == nil) && len(vars.Snippets) == 0
}

func (c NginxConfig) NginxAutoBlacklistLogEnabled() bool {
	var vars struct {
		Security struct {
			AccessLogEnabled bool `json:"access_log_enabled"`
		} `json:"security"`
	}
	return json.Unmarshal([]byte(c.TemplateVarsJSON), &vars) == nil && vars.Security.AccessLogEnabled
}

func (c NginxConfig) SupportsNginxBlacklist() bool {
	return c.Kind == NginxKindHTTPSite && (c.TemplateID == "http_decoy" || c.TemplateID == "http_proxy_transport")
}
