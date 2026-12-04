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

type NginxBlacklistVersions struct {
	Added   int64
	Removed int64
	Tracked bool
}

// State rules, in order:
//   - Confirmed runtime reached the change: the addition or removal is applied.
//   - Otherwise a failed compilation or delivery covering the change is shown.
//   - Otherwise a failed edge apply covering the change is shown. A successful
//     Nginx rollback is reported only if the edge confirms it.
//   - A tracked change is otherwise pending, including while offline. An
//     untracked historical entry is unknown without current configuration proof.
//
// The removal receipt tests its removal boundary independently of site activation.
func (runtime NginxBlacklistRuntime) EntryState(versions NginxBlacklistVersions, desiredVersion int64, disabledAtRuntime bool) string {
	if !runtime.Online || runtime.RunningVersion <= 0 {
		if versions.Tracked {
			return "pending"
		}
		return "unknown"
	}
	changeVersion := versions.Removed
	if changeVersion == 0 {
		if disabledAtRuntime {
			return "site_disabled"
		}
		changeVersion = versions.Added
		if changeVersion == 0 {
			if !versions.Tracked && runtime.RunningVersion == desiredVersion {
				return "applied"
			}
			if versions.Tracked {
				return "pending"
			}
			return "unknown"
		}
	}
	if runtime.RunningVersion >= changeVersion {
		return "applied"
	}
	if failed := runtime.CenterFailure; failed != nil && failed.Version > runtime.RunningVersion && failed.Version >= changeVersion {
		return failed.State
	}
	if failed := runtime.EdgeFailure; failed != nil && failed.Version > runtime.RunningVersion && failed.Version >= changeVersion {
		return failed.State
	}
	return "pending"
}
