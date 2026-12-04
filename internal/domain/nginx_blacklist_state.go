package domain

// NginxBlacklistRuntime describes only the current authenticated connection.
// RunningVersion may be lower than the machine's historical AppliedVersion.
type NginxBlacklistRuntime struct {
	Online           bool
	RunningVersion   int64
	ConfirmedVersion int64
	PartialVersion   int64
	CenterFailure    *NginxSyncFailure
	EdgeFailure      *NginxSyncFailure
}

type NginxSyncFailure struct {
	Version               int64  `json:"version"`
	State                 string `json:"state"`
	Message               string `json:"message,omitempty"`
	ConfigID              string `json:"config_id,omitempty"`
	UncertainNginxVersion int64  `json:"-"`
}

type NginxBlacklistVersions struct {
	Added               int64
	Removed             int64
	Tracked             bool
	SiteBoundaryUnknown bool
}

// Only confirmed configuration can be reported as applied. A relevant explicit
// failure remains visible even before the first running version is known.
// Otherwise, ambiguous results wait for edge confirmation. The existing wire
// protocol lacks a shared sequence for heartbeat and apply results and lacks a
// final per-component revision after partial applies. Exact reporting in those
// cases requires an edge upgrade with the second batch of protocol changes.
//
// The removal receipt tests its removal boundary independently of site activation.
func (runtime NginxBlacklistRuntime) EntryState(versions NginxBlacklistVersions, desiredVersion int64, disabledAtRuntime bool) string {
	changeVersion := versions.Removed
	if changeVersion == 0 {
		changeVersion = versions.Added
	}
	running := runtime.RunningVersion
	if !runtime.Online {
		running = 0
	}
	uncertain := runtime.PartialVersion > 0 || (versions.Removed == 0 && versions.SiteBoundaryUnknown)
	if running > 0 && !uncertain {
		if versions.Removed == 0 && disabledAtRuntime {
			return "site_disabled"
		}
		if changeVersion > 0 && running >= changeVersion {
			return "applied"
		}
		if changeVersion == 0 && !versions.Tracked && running == desiredVersion {
			return "applied"
		}
	}
	if changeVersion == 0 {
		changeVersion = desiredVersion
	}
	if failed := runtime.CenterFailure; failed != nil && failed.Version > running && failed.Version >= changeVersion {
		return failed.State
	}
	if failed := runtime.EdgeFailure; failed != nil && failed.Version > running && failed.Version >= changeVersion {
		return failed.State
	}
	if !versions.Tracked && !uncertain {
		return "unknown"
	}
	return "pending"
}
