package domain

import "time"

type NginxBlacklistEntry struct {
	Address          string     `json:"address"`
	Source           string     `json:"source"`
	Actor            string     `json:"actor,omitempty"`
	Note             string     `json:"note,omitempty"`
	AddedAt          *time.Time `json:"added_at,omitempty"`
	ExpiresAt        *time.Time `json:"expires_at,omitempty"`
	RemovedAt        *time.Time `json:"removed_at,omitempty"`
	State            string     `json:"state"`
	OtherDenies      []string   `json:"other_denies,omitempty"`
	OutsideAllowlist bool       `json:"outside_allowlist,omitempty"`
}

type NginxBlacklistView struct {
	MachineID         string                `json:"machine_id"`
	SiteVersion       int64                 `json:"site_version"`
	ExpirationPending int                   `json:"expiration_pending"`
	Entries           []NginxBlacklistEntry `json:"entries"`
	AllowOnly         bool                  `json:"allow_only"`
	MachineUp         bool                  `json:"machine_online"`
	SyncFailure       *NginxSyncFailure     `json:"sync_failure,omitempty"`
	PartialApply      bool                  `json:"partial_apply,omitempty"`
}

type NginxBlacklistChange struct {
	MachineID   string
	SiteVersion *int64
	Address     string
	Actor       string
	Note        string
	ExpiresAt   *time.Time
	Remove      bool
}

func (c NginxConfig) SupportsNginxBlacklist() bool {
	return c.Kind == NginxKindHTTPSite && (c.TemplateID == "http_decoy" || c.TemplateID == "http_proxy_transport")
}
