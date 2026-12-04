package domain

import "testing"

func TestNginxBlacklistStateMatrix(t *testing.T) {
	rollback := &NginxSyncFailure{Version: 8, State: "rolled_back"}
	compile := &NginxSyncFailure{Version: 9, State: "compile_failed"}
	delivery := &NginxSyncFailure{Version: 9, State: "delivery_failed"}
	for _, tc := range []struct {
		name              string
		runtime           NginxBlacklistRuntime
		change, desired   int64
		disabled, removed bool
		want              string
	}{
		{name: "older_success_survives_new_rollback", runtime: NginxBlacklistRuntime{Online: true, RunningVersion: 7, EdgeFailure: rollback}, change: 7, desired: 8, want: "applied"},
		{name: "cold_start_reports_lower_version", runtime: NginxBlacklistRuntime{Online: true, RunningVersion: 6, EdgeFailure: rollback}, change: 7, desired: 8, want: "rolled_back"},
		{name: "center_compile_failure", runtime: NginxBlacklistRuntime{Online: true, RunningVersion: 7, CenterFailure: compile}, change: 9, desired: 9, want: "compile_failed"},
		{name: "center_delivery_failure", runtime: NginxBlacklistRuntime{Online: true, RunningVersion: 7, CenterFailure: delivery}, change: 9, desired: 9, removed: true, want: "delivery_failed"},
		{name: "already_applied_with_new_compile_failure", runtime: NginxBlacklistRuntime{Online: true, RunningVersion: 7, CenterFailure: compile}, change: 7, desired: 9, want: "applied"},
		{name: "older_failure_does_not_cover_new_change", runtime: NginxBlacklistRuntime{Online: true, RunningVersion: 6, EdgeFailure: rollback}, change: 9, desired: 9, want: "pending"},
		{name: "offline_editor_removal", runtime: NginxBlacklistRuntime{RunningVersion: 8}, change: 8, desired: 8, removed: true, want: "pending"},
		{name: "removal_confirmed_after_reconnect", runtime: NginxBlacklistRuntime{Online: true, RunningVersion: 8}, change: 8, desired: 8, removed: true, want: "applied"},
		{name: "historical_without_runtime_proof", runtime: NginxBlacklistRuntime{Online: true, RunningVersion: 7}, desired: 8, want: "unknown"},
		{name: "historical_current_configuration", runtime: NginxBlacklistRuntime{Online: true, RunningVersion: 8}, desired: 8, want: "applied"},
		{name: "disable_pending_does_not_hide_running_rule", runtime: NginxBlacklistRuntime{Online: true, RunningVersion: 7}, change: 7, desired: 8, want: "applied"},
		{name: "disable_applied", runtime: NginxBlacklistRuntime{Online: true, RunningVersion: 8}, change: 7, desired: 8, disabled: true, want: "site_disabled"},
		{name: "disabled_site_after_unapplied_machine_edit", runtime: NginxBlacklistRuntime{Online: true, RunningVersion: 8, EdgeFailure: &NginxSyncFailure{Version: 9, State: "rolled_back"}}, change: 7, desired: 9, disabled: true, want: "site_disabled"},
		{name: "disabled_historical_site_after_unapplied_machine_edit", runtime: NginxBlacklistRuntime{Online: true, RunningVersion: 8}, desired: 9, disabled: true, want: "site_disabled"},
		{name: "compile_failure_precedes_edge_failure", runtime: NginxBlacklistRuntime{Online: true, RunningVersion: 7, CenterFailure: compile, EdgeFailure: rollback}, change: 8, desired: 9, want: "compile_failed"},
		{name: "delivery_failure_precedes_edge_failure", runtime: NginxBlacklistRuntime{Online: true, RunningVersion: 7, CenterFailure: delivery, EdgeFailure: rollback}, change: 8, desired: 9, want: "delivery_failed"},
		{name: "first_apply_rollback_without_running_version", runtime: NginxBlacklistRuntime{Online: true, EdgeFailure: rollback}, change: 7, desired: 9, want: "rolled_back"},
		{name: "first_compile_failure_without_running_version", runtime: NginxBlacklistRuntime{Online: true, CenterFailure: compile}, change: 7, desired: 9, want: "compile_failed"},
		{name: "first_delivery_failure_without_running_version", runtime: NginxBlacklistRuntime{Online: true, CenterFailure: delivery}, change: 7, desired: 9, want: "delivery_failed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			versions := NginxBlacklistVersions{Added: tc.change, Tracked: tc.change > 0}
			if tc.removed {
				versions.Removed = tc.change
			}
			if got := tc.runtime.EntryState(versions, tc.desired, tc.disabled); got != tc.want {
				t.Fatalf("state = %q, want %q", got, tc.want)
			}
		})
	}
}
