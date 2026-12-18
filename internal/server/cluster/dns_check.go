package cluster

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"time"

	"edgelink/internal/domain"
	"edgelink/internal/pkg/protocol"
)

// DNS check view states. Available only means the latest samples on the
// current connection reached the bar for the method in effect.
const (
	DNSStateAvailable   = "available"
	DNSStateUnavailable = "unavailable"
	DNSStateUnchecked   = "unchecked"

	dnsCheckStaleAfter = 10 * time.Minute
)

// dnsNow is replaced in tests.
var dnsNow = time.Now

// DNSCheckView is the admin-facing DNS check result for one Machine, derived
// only from the current connection. CheckedAt is when the Center Node first
// received this result.
type DNSCheckView struct {
	protocol.DNSCheckReport
	AutoSupported bool       `json:"auto_supported"`
	State         string     `json:"state"`
	StatusReason  string     `json:"status_reason,omitempty"`
	CheckedAt     *time.Time `json:"checked_at,omitempty"`
}

var (
	dnsReportKinds   = setOf("apply", "reapply", "check")
	dnsReportMethods = setOf("standard", "tcp_only", "system", "none", "unknown")
	dnsChoiceReasons = setOf("", "udp_ok", "udp_failed", "standard_failed", "legacy")
	dnsPathResults   = setOf("", "ok", "timeout", "network_error", "servfail", "refused", "nxdomain", "no_answer", "invalid_reply", "truncated", "nodata", "unchecked")
	dnsFailReasons   = setOf("paths_failed", "install_failed", "config_write_failed", "config_conflict", "checkconf_failed",
		"reload_failed", "local_failed", "rollback_failed", "state_write_failed", "canceled", "apply_failed", "reapply_preempted")
	dnsLocalStatuses = setOf("", "ok", "failed", "unchecked")
	dnsDetailTokens  = setOf("ok", "timeout", "network_error", "servfail", "refused", "nxdomain", "no_answer", "invalid_reply",
		"truncated", "nodata", "unchecked", "aaaa_timeout", "slow", "canceled")
	dnsManagedOptions = setOf("discard-timeout")
)

func setOf(items ...string) map[string]bool {
	m := make(map[string]bool, len(items))
	for _, it := range items {
		m[it] = true
	}
	return m
}

// validDNSReport accepts only the enumerated values the Edge Node can send.
// Anything else drops the whole report rather than passing it through.
func validDNSReport(r *protocol.DNSCheckReport) bool {
	if r == nil || r.Version < 0 || !dnsReportKinds[r.Kind] || !dnsReportMethods[r.Method] || !dnsChoiceReasons[r.ChoiceReason] {
		return false
	}
	if !dnsPathResults[r.UDP] || !dnsPathResults[r.TCP] || !dnsLocalStatuses[r.Local] {
		return false
	}
	for _, cand := range []string{r.Standard, r.TCPOnly} {
		if cand != "" && cand != "ok" && !dnsFailReasons[cand] {
			return false
		}
	}
	if r.Reason != "" && !dnsFailReasons[r.Reason] {
		return false
	}
	if r.Detail != "" {
		for _, tok := range strings.Split(r.Detail, ",") {
			if !dnsDetailTokens[tok] {
				return false
			}
		}
	}
	if (r.Total != 0 && r.Total != 2) || r.Passed < 0 || r.Passed > r.Total || r.ElapsedMS < 0 || r.ElapsedMS > 120_000 {
		return false
	}
	seen := map[string]bool{}
	for _, list := range [][]string{r.AppliedOptions, r.OmittedOptions} {
		for _, o := range list {
			if !dnsManagedOptions[o] || seen[o] {
				return false
			}
			seen[o] = true
		}
	}
	return true
}

func cloneDNSReport(r *protocol.DNSCheckReport) *protocol.DNSCheckReport {
	cp := *r
	cp.AppliedOptions = append([]string(nil), r.AppliedOptions...)
	cp.OmittedOptions = append([]string(nil), r.OmittedOptions...)
	return &cp
}

func sameDNSMeasurement(a, b *protocol.DNSCheckReport) bool {
	if a.Version != b.Version || a.Kind != b.Kind || a.Method != b.Method || a.ChoiceReason != b.ChoiceReason ||
		a.UDP != b.UDP || a.TCP != b.TCP || a.Standard != b.Standard || a.TCPOnly != b.TCPOnly || a.Local != b.Local ||
		a.Detail != b.Detail || a.Reason != b.Reason || a.Passed != b.Passed || a.Total != b.Total || a.ElapsedMS != b.ElapsedMS {
		return false
	}
	return strings.Join(a.AppliedOptions, ",") == strings.Join(b.AppliedOptions, ",") &&
		strings.Join(a.OmittedOptions, ",") == strings.Join(b.OmittedOptions, ",")
}

// observeHeartbeatDNS records the heartbeat's applied version and DNS report.
// Only a new sequence refreshes the receipt time; a repeated one with the same
// values is kept as-is, older or altered ones are dropped. A heartbeat without
// a report clears the display but keeps the sequence watermark.
func (c *agentConn) observeHeartbeatDNS(applied int64, rep *protocol.DNSCheckReport) {
	c.runtimeMu.Lock()
	defer c.runtimeMu.Unlock()
	c.heartbeatApplied = applied
	if !c.supportsDNSAuto {
		return
	}
	if rep == nil {
		c.dnsReport = nil
		return
	}
	if !validDNSReport(rep) || rep.Seq == 0 {
		return
	}
	switch {
	case rep.Seq < c.dnsSeqMark:
		return
	case rep.Seq == c.dnsSeqMark:
		// The same result may follow a later, DNS-unrelated target on this
		// connection: identical measurements, higher version. The receipt time
		// is kept, so a repeated sequence never extends freshness.
		if cur := c.dnsReport; cur != nil && rep.Version > cur.Version {
			relabelled := cloneDNSReport(rep)
			relabelled.Version = cur.Version
			if sameDNSMeasurement(cur, relabelled) {
				cur.Version = rep.Version
			}
		}
		return
	}
	c.dnsSeqMark = rep.Seq
	c.dnsReport = cloneDNSReport(rep)
	c.dnsReportAt = dnsNow().UTC()
}

func dnsMethodMatchesPath(r *protocol.DNSCheckReport) bool {
	switch r.Method {
	case "standard":
		return r.UDP == "ok"
	case "tcp_only":
		return r.TCP == "ok"
	}
	return false
}

// dnsCheckView must be called without runtimeMu held.
func (c *agentConn) dnsCheckView(desired int64) DNSCheckView {
	c.runtimeMu.Lock()
	defer c.runtimeMu.Unlock()
	return c.dnsCheckViewLocked(desired)
}

func (c *agentConn) dnsCheckViewLocked(desired int64) DNSCheckView {
	v := DNSCheckView{AutoSupported: c.supportsDNSAuto, State: DNSStateUnchecked}
	if !c.supportsDNSAuto {
		v.StatusReason = "unsupported"
		return v
	}
	rep := c.dnsReport
	if rep == nil {
		v.StatusReason = "pending"
		return v
	}
	v.DNSCheckReport = *cloneDNSReport(rep)
	at := c.dnsReportAt
	v.CheckedAt = &at
	if dnsNow().Sub(c.dnsReportAt) > dnsCheckStaleAfter {
		v.StatusReason = "stale"
		return v
	}
	if rep.Version != desired {
		v.StatusReason = "version_mismatch"
		return v
	}
	if rep.Reason != "" || rep.Local == "failed" || rep.Method == "unknown" {
		v.State = DNSStateUnavailable
		return v
	}
	candidateOK := true
	if rep.Kind != "check" {
		candidateOK = (rep.Method == "standard" && rep.Standard == "ok") || (rep.Method == "tcp_only" && rep.TCPOnly == "ok")
	}
	if c.heartbeatApplied == desired && desired > 0 && rep.Local == "ok" && rep.Total == 2 && (rep.Passed == 1 || rep.Passed == 2) &&
		dnsMethodMatchesPath(rep) && candidateOK {
		v.State = DNSStateAvailable
		return v
	}
	v.StatusReason = "pending"
	return v
}

// MachineDNSCheck returns the DNS check view of the Machine's current
// connection for the given target version.
func (h *Hub) MachineDNSCheck(machineID string, desired int64) DNSCheckView {
	h.mu.RLock()
	defer h.mu.RUnlock()
	ac := h.conns[machineID]
	if ac == nil {
		return DNSCheckView{State: DNSStateUnchecked, StatusReason: "offline"}
	}
	return ac.dnsCheckView(desired)
}

func isDNSAutoAction(action string) bool {
	return action == protocol.DNSCheckAction || action == protocol.DNSReapplyAction
}

// SendDNSControl validates a check_dns / reapply_dns request against the
// current connection and sends it bound to that connection. The Center Node
// supplies expected_version itself; the admin cannot pass parameters.
func (h *Hub) SendDNSControl(ctx context.Context, machineID, action string, desired int64) (*protocol.ControlAckPayload, error) {
	if !isDNSAutoAction(action) {
		return nil, fmt.Errorf("%w: unsupported dns action", domain.ErrInvalidInput)
	}
	h.mu.RLock()
	ac := h.conns[machineID]
	h.mu.RUnlock()
	if ac == nil {
		return nil, ErrMachineOffline
	}
	ac.runtimeMu.Lock()
	supported := ac.supportsDNSAuto
	applied := ac.heartbeatApplied == desired || ac.confirmedVersion == desired
	var method string
	if ac.dnsReport != nil {
		method = ac.dnsReport.Method
	}
	ac.runtimeMu.Unlock()
	switch {
	case !supported:
		return nil, fmt.Errorf("%w: 自动选择不可用", domain.ErrConflict)
	case desired <= 0 || !applied:
		return nil, fmt.Errorf("%w: 本机配置尚未确认应用", domain.ErrConflict)
	case method != "standard" && method != "tcp_only":
		return nil, fmt.Errorf("%w: 当前没有可核对的本机 DNS 方式", domain.ErrConflict)
	}
	var params map[string]string
	if action == protocol.DNSReapplyAction {
		params = map[string]string{"expected_version": strconv.FormatInt(desired, 10)}
	}
	return h.sendControlToConn(ctx, ac, machineID, action, params)
}
