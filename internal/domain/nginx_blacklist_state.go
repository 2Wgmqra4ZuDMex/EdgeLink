package domain

// NginxBlacklistRuntime describes only the current authenticated connection.
// RunningVersion may be lower than the machine's historical AppliedVersion.
type NginxBlacklistRuntime struct {
	Online         bool
	RunningVersion int64
	CenterFailure  *NginxSyncFailure
	EdgeFailure    *NginxSyncFailure
}

type NginxSyncFailure struct {
	Version  int64  `json:"version"`
	State    string `json:"state"`
	Message  string `json:"message,omitempty"`
	ConfigID string `json:"config_id,omitempty"`
}

// State rules, in order:
//   - Confirmed runtime reached the change: the addition or removal is applied.
//   - Otherwise a failed compilation or delivery covering the change is shown.
//   - Otherwise a failed edge apply covering the change is shown. A successful
//     Nginx rollback is reported only if the edge confirms it.
//   - A tracked change is otherwise pending, including while offline. An
//     untracked historical entry is unknown without current configuration proof.
//
// The same version test applies to additions and removal receipts. Site disable
// changes the label for active entries only after its version has been applied.
func (runtime NginxBlacklistRuntime) EntryState(changeVersion, desiredVersion int64, enabled, removed bool) string {
	if !removed && !enabled && runtime.Online && runtime.RunningVersion >= desiredVersion {
		return "site_disabled"
	}
	if changeVersion == 0 {
		if runtime.Online && desiredVersion > 0 && runtime.RunningVersion == desiredVersion {
			return "applied"
		}
		return "unknown"
	}
	if !runtime.Online {
		return "pending"
	}
	if runtime.RunningVersion >= changeVersion {
		return "applied"
	}
	if failed := runtime.CenterFailure; failed != nil && failed.Version >= changeVersion {
		return failed.State
	}
	if failed := runtime.EdgeFailure; failed != nil && failed.Version >= changeVersion {
		return failed.State
	}
	return "pending"
}
