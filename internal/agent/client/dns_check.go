package client

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"edgelink/internal/agent/dnsmgr"
	"edgelink/internal/pkg/protocol"
)

const (
	defaultDNSCheckInterval     = 5 * time.Minute
	defaultDNSCheckInitialDelay = 10 * time.Second
	dnsFailureReuseWindow       = 30 * time.Second

	dnsKindApply   = "apply"
	dnsKindReapply = "reapply"
	dnsKindCheck   = "check"

	// dnsReasonApplyFailed: DNS passed, a later Desired State step failed and
	// the original DNS config was restored.
	dnsReasonApplyFailed = "apply_failed"
	// dnsReasonReapplyPreempted: a whole-machine apply cancelled a reapply;
	// the method it started from was restored and is still in use.
	dnsReasonReapplyPreempted = "reapply_preempted"

	// defaultDNSReloadYieldWait bounds how long reload_dns waits for a
	// cancelled read-only check to stop.
	defaultDNSReloadYieldWait = 2 * time.Second
)

// dnsRecord is the persisted selection actually in effect.
type dnsRecord struct {
	sha     string
	base    string
	method  string
	reason  string
	applied []string
	omitted []string
}

func (r dnsRecord) clone() dnsRecord {
	r.applied = append([]string(nil), r.applied...)
	r.omitted = append([]string(nil), r.omitted...)
	return r
}

func recordFromSelection(sel dnsmgr.Selection) dnsRecord {
	if sel.Method == dnsmgr.MethodSystem || sel.Method == "" {
		return dnsRecord{}
	}
	return dnsRecord{
		sha:     sel.EffectiveSHA,
		base:    sel.BaseSHA,
		method:  sel.Method,
		reason:  sel.ChoiceReason,
		applied: append([]string(nil), sel.AppliedOptions...),
		omitted: append([]string(nil), sel.OmittedOptions...),
	}
}

func (c *Client) dnsRecordLocked() dnsRecord {
	return dnsRecord{
		sha:     c.state.DNSSHA256,
		base:    c.state.DNSBaseSHA256,
		method:  c.state.DNSMethod,
		reason:  c.state.DNSChoiceReason,
		applied: append([]string(nil), c.state.DNSAppliedOptions...),
		omitted: append([]string(nil), c.state.DNSOmittedOptions...),
	}
}

func (c *Client) setDNSRecordLocked(r dnsRecord) {
	c.state.DNSSHA256 = r.sha
	c.state.DNSBaseSHA256 = r.base
	c.state.DNSMethod = r.method
	c.state.DNSChoiceReason = r.reason
	c.state.DNSAppliedOptions = append([]string(nil), r.applied...)
	c.state.DNSOmittedOptions = append([]string(nil), r.omitted...)
}

// dnsSelection returns the persisted selection. A record written by a release
// without automatic selection migrates as standard (reason legacy); the
// manager only trusts it when the managed file still matches its digest.
func (c *Client) dnsSelection() dnsmgr.Selection {
	c.stateMu.Lock()
	r := c.dnsRecordLocked()
	c.stateMu.Unlock()
	return selectionFromRecord(r)
}

func selectionFromRecord(r dnsRecord) dnsmgr.Selection {
	if r.sha == "" {
		return dnsmgr.Selection{}
	}
	sel := dnsmgr.Selection{
		BaseSHA:        r.base,
		EffectiveSHA:   r.sha,
		Method:         r.method,
		ChoiceReason:   r.reason,
		AppliedOptions: append([]string(nil), r.applied...),
		OmittedOptions: append([]string(nil), r.omitted...),
	}
	if sel.Method == "" {
		sel.Method = dnsmgr.MethodStandard
		sel.ChoiceReason = dnsmgr.ChoiceLegacy
		sel.BaseSHA = r.sha
	}
	return sel
}

func reportMethod(r dnsRecord) string {
	switch {
	case r.method != "":
		return r.method
	case r.sha != "":
		return dnsmgr.MethodStandard
	default:
		return dnsmgr.MethodNone
	}
}

// dnsAutoActive reports whether this connection negotiated dns_auto_v1.
func (c *Client) dnsAutoActive() bool {
	if c.dnsAuto == nil {
		return false
	}
	c.dnsMu.Lock()
	defer c.dnsMu.Unlock()
	return c.dnsPeerAuto
}

// beginDNSSession records the negotiated capability for a new connection and
// invalidates results that belong to the previous one.
func (c *Client) beginDNSSession(negotiated bool) {
	c.dnsMu.Lock()
	defer c.dnsMu.Unlock()
	c.dnsPeerAuto = negotiated && c.dnsAuto != nil
	c.dnsSession++
	c.dnsEpoch++
	c.dnsReport = nil
	c.dnsLastTrial = dnsTrial{}
	c.dnsLastApplyAt = time.Time{}
	c.dnsJobKind = ""
	c.dnsJobCh = make(chan dnsJob, 1)
	if c.dnsAuto != nil && !negotiated && !c.dnsCompatLogged {
		c.dnsCompatLogged = true
		c.logf("client: center did not confirm dns_auto_v1; applying delivered DNS config as standard recursion (compatibility mode)")
	}
}

func (c *Client) endDNSSession() {
	c.dnsMu.Lock()
	defer c.dnsMu.Unlock()
	c.dnsPeerAuto = false
	c.dnsSession++
	c.dnsEpoch++
	c.dnsReport = nil
	c.dnsJobKind = ""
	if c.dnsJobCancel != nil {
		c.dnsJobCancel()
		c.dnsJobCancel = nil
	}
}

// invalidateDNSChecks cancels the running DNS job (a read-only check or a
// reapply, which then restores what it started from) and makes any in-flight
// result stale. Whole-machine applies take priority over both.
func (c *Client) invalidateDNSChecks() {
	c.dnsMu.Lock()
	defer c.dnsMu.Unlock()
	c.dnsEpoch++
	if c.dnsJobCancel != nil {
		c.dnsJobCancel()
		c.dnsJobCancel = nil
	}
}

// lockDNSForReload takes dnsOpMu for reload_dns on the read loop. A running
// read-only check yields: it is cancelled (never reported) and waited for, at
// most dnsReloadYieldWait. Any other DNS work keeps it busy.
func (c *Client) lockDNSForReload() bool {
	deadline := time.NewTimer(c.dnsReloadYieldWait)
	defer deadline.Stop()
	for {
		if c.dnsOpMu.TryLock() {
			return true
		}
		c.dnsMu.Lock()
		kind, cancel, done := c.dnsJobKind, c.dnsJobCancel, c.dnsJobDone
		c.dnsMu.Unlock()
		if kind != dnsKindCheck || cancel == nil || done == nil {
			return false
		}
		// Whatever the cancelled check already measured is stale: a new
		// epoch makes publishDNSReport drop it.
		c.dnsMu.Lock()
		c.dnsEpoch++
		c.dnsMu.Unlock()
		cancel()
		select {
		case <-done:
		case <-deadline.C:
			return false
		}
	}
}

// publishDNSReport stores rep as the latest result if it still belongs to the
// current connection and state. A read-only check never hides the failure of
// a target that is not applied yet.
func (c *Client) publishDNSReport(session, epoch uint64, rep *protocol.DNSCheckReport) bool {
	applied := c.getAppliedVersion()
	c.dnsMu.Lock()
	defer c.dnsMu.Unlock()
	if !c.dnsPeerAuto || (session != 0 && session != c.dnsSession) || (epoch != 0 && epoch != c.dnsEpoch) {
		return false
	}
	if rep.Kind == dnsKindCheck {
		if cur := c.dnsReport; cur != nil && cur.Kind != dnsKindCheck && cur.Reason != "" && cur.Version > applied {
			return false
		}
	}
	if rep.Kind == dnsKindCheck {
		// A read-only check refreshes paths, samples and time; it keeps the
		// candidate trials of the last apply/reapply for the same method.
		if c.dnsLastTrial.method == rep.Method {
			rep.Standard, rep.TCPOnly = c.dnsLastTrial.standard, c.dnsLastTrial.tcpOnly
		}
	} else {
		// Only a successful apply/reapply produced the method in use; a failed
		// or cancelled one keeps the trials of the one before it.
		if rep.Reason == "" {
			c.dnsLastTrial = dnsTrial{method: rep.Method, standard: rep.Standard, tcpOnly: rep.TCPOnly}
		}
		c.dnsLastApplyAt = c.now()
	}
	c.dnsSeq++
	rep.Seq = c.dnsSeq
	c.dnsReport = rep
	return true
}

// dnsTrial is the candidate trial outcome of the last apply/reapply result.
type dnsTrial struct {
	method   string
	standard string
	tcpOnly  string
}

// dnsCheckSnapshot returns a copy of the latest report for heartbeats.
func (c *Client) dnsCheckSnapshot() *protocol.DNSCheckReport {
	c.dnsMu.Lock()
	defer c.dnsMu.Unlock()
	if !c.dnsPeerAuto || c.dnsReport == nil {
		return nil
	}
	cp := *c.dnsReport
	cp.AppliedOptions = append([]string(nil), c.dnsReport.AppliedOptions...)
	cp.OmittedOptions = append([]string(nil), c.dnsReport.OmittedOptions...)
	return &cp
}

func (c *Client) telemetryWithDNS(ctx context.Context) protocol.HeartbeatTelemetryPayload {
	p := c.telemetryFunc(ctx)
	p.DNSCheck = c.dnsCheckSnapshot()
	return p
}

func buildDNSReport(kind string, version int64, rec dnsRecord, method string, check *dnsmgr.Check, reason string) *protocol.DNSCheckReport {
	rep := &protocol.DNSCheckReport{
		Version:        version,
		Kind:           kind,
		Method:         method,
		ChoiceReason:   rec.reason,
		AppliedOptions: append([]string(nil), rec.applied...),
		OmittedOptions: append([]string(nil), rec.omitted...),
		Reason:         reason,
	}
	if rep.ChoiceReason == "" && rec.method == "" && rec.sha != "" && method == dnsmgr.MethodStandard {
		// Applied by a release without automatic selection: kept as standard.
		rep.ChoiceReason = dnsmgr.ChoiceLegacy
	}
	if method == dnsmgr.MethodUnknown || method == dnsmgr.MethodNone || method == dnsmgr.MethodSystem {
		rep.ChoiceReason = ""
		rep.AppliedOptions = nil
		rep.OmittedOptions = nil
	}
	if check != nil {
		rep.UDP = check.Paths.UDP
		rep.TCP = check.Paths.TCP
		rep.Standard = check.Standard
		rep.TCPOnly = check.TCPOnly
		rep.Local = check.Local.Status
		rep.Detail = check.Local.Detail
		rep.Passed = check.Local.Passed
		rep.Total = check.Local.Total
		rep.ElapsedMS = check.Local.ElapsedMS
		if rep.Reason == "" {
			rep.Reason = check.Reason
		}
	}
	return rep
}

func autoErrReason(err error) (string, bool) {
	var ae *dnsmgr.AutoError
	if errors.As(err, &ae) {
		return ae.Reason, ae.RollbackErr != nil
	}
	if errors.Is(err, context.Canceled) {
		return dnsmgr.ReasonCanceled, false
	}
	return dnsmgr.ReasonConfigConflict, false
}

const (
	// A failure's local log line is capped; a long cause keeps its head and
	// its tail (apt prints the failing URLs last).
	dnsFailureLogMax  = 2048
	dnsFailureLogHead = 512
	// The same reason and cause within this window logs one short line.
	dnsFailureLogRepeatWindow = time.Hour
)

// dnsFailureLogState remembers the last fully logged failure.
type dnsFailureLogState struct {
	key     string
	at      time.Time
	repeats int
}

// logDNSAutoFailure writes why automatic selection failed (the cause and, if
// any, the rollback error) to this Edge Node's own log. The Center Node only
// ever gets the reason code. One line per failure, bounded; a repeat of the
// same failure within an hour is a short line without the output.
func (c *Client) logDNSAutoFailure(kind string, version int64, err error) {
	if err == nil {
		return
	}
	reason, _ := autoErrReason(err)
	var cause, rollback error = err, nil
	var ae *dnsmgr.AutoError
	if errors.As(err, &ae) {
		cause, rollback = ae.Cause, ae.RollbackErr
	}
	if reason == dnsmgr.ReasonCanceled && rollback == nil {
		return // pre-empted or disconnected, not a failure to look into
	}
	var causeText, rollbackText string
	detail := "cause: -"
	if cause != nil {
		causeText = cause.Error()
		detail = "cause: " + oneLineLog(causeText)
	}
	if rollback != nil {
		rollbackText = rollback.Error()
		detail += "; rollback: " + oneLineLog(rollbackText)
	}
	detail = capLogText(detail, dnsFailureLogMax, dnsFailureLogHead)

	key := dnsFailureLogKey(reason, causeText, rollbackText)
	now := c.now()
	c.dnsMu.Lock()
	last := c.dnsFailLog
	repeat := last.key == key && now.Sub(last.at) < dnsFailureLogRepeatWindow
	if repeat {
		c.dnsFailLog.repeats++
		last = c.dnsFailLog
	} else {
		c.dnsFailLog = dnsFailureLogState{key: key, at: now}
	}
	c.dnsMu.Unlock()
	if repeat {
		c.logf("client: dns auto-select %s v%d failed: reason=%s (same cause as logged at %s, repeat %d)",
			kind, version, reason, last.at.Format(time.RFC3339), last.repeats)
		return
	}
	c.logf("client: dns auto-select %s v%d failed: reason=%s %s", kind, version, reason, detail)
}

// logVolatile matches runs of hex digits, dots and colons that contain a
// digit: addresses (IPv4/IPv6), sizes, rates, durations, versions, PIDs and
// timestamps.
var logVolatile = regexp.MustCompile(`[0-9A-Fa-f.:]*[0-9][0-9A-Fa-f.:]*`)

// dnsFailureLogKey decides which failures count as the same for the repeat
// window. It compares the reason code and, for the cause and the rollback
// error, only the first line (the command that failed) and the first error
// line ("E: …" from apt, "… error: …" from unbound-checkconf and others), with
// every number-like run masked. Progress, sizes, rates, the mirror address and
// timestamp prefixes therefore do not make a repeat look new; a different
// error does.
func dnsFailureLogKey(reason, cause, rollback string) string {
	return reason + "\x00" + failureKeyPart(cause) + "\x00" + failureKeyPart(rollback)
}

func failureKeyPart(text string) string {
	var lines []string
	for _, l := range strings.Split(oneLineLogLines(text), "\n") {
		if l = strings.TrimSpace(l); l != "" {
			lines = append(lines, l)
		}
	}
	if len(lines) == 0 {
		return ""
	}
	errLine := ""
	for _, l := range lines {
		if strings.HasPrefix(l, "E:") || strings.Contains(strings.ToLower(l), "error:") {
			errLine = l
			break
		}
	}
	if errLine == "" {
		errLine = strings.Join(lines[1:], "\n")
	}
	return logVolatile.ReplaceAllString(lines[0]+"\n"+errLine, "#")
}

// oneLineLogLines cleans control characters like oneLineLog but keeps the
// line structure.
func oneLineLogLines(s string) string {
	return strings.Map(func(r rune) rune {
		if r == '\n' {
			return r
		}
		if unicode.IsControl(r) || r == '\u2028' || r == '\u2029' {
			return ' '
		}
		return r
	}, s)
}

// oneLineLog joins non-empty lines with " | " and turns C0/C1 control
// characters and the Unicode line and paragraph separators into spaces.
func oneLineLog(s string) string {
	var parts []string
	for _, l := range strings.Split(oneLineLogLines(s), "\n") {
		if l = strings.TrimSpace(l); l != "" {
			parts = append(parts, l)
		}
	}
	return strings.Join(parts, " | ")
}

// capLogText keeps at most max bytes: the first head bytes and the tail, cut
// on UTF-8 boundaries, with the omitted size in between.
func capLogText(s string, max, head int) string {
	if len(s) <= max {
		return s
	}
	h := head
	for h > 0 && !utf8.RuneStart(s[h]) {
		h--
	}
	tail := max - head
	t := len(s) - tail
	for t < len(s) && !utf8.RuneStart(s[t]) {
		t++
	}
	return s[:h] + fmt.Sprintf(" …[%d bytes omitted]… ", t-h) + s[t:]
}

type dnsFailure struct {
	machineID string
	baseSHA   string
	version   int64
	at        time.Time
	step      protocol.ApplyStepResult
	message   string
}

type dnsAutoStep struct {
	next    dnsRecord
	restore func(context.Context) error
	report  *protocol.DNSCheckReport
	changed bool
	// sameSelection: the method record is exactly what was in effect before.
	sameSelection bool
}

func sameDNSRecord(a, b dnsRecord) bool {
	return a.sha == b.sha && a.base == b.base && a.method == b.method && a.reason == b.reason &&
		strings.Join(a.applied, ",") == strings.Join(b.applied, ",") && strings.Join(a.omitted, ",") == strings.Join(b.omitted, ",")
}

func (c *Client) hasNonSystemDNSReport() bool {
	c.dnsMu.Lock()
	defer c.dnsMu.Unlock()
	return c.dnsReport != nil && c.dnsReport.Method != dnsmgr.MethodSystem
}

// applyDNSAuto runs the DNS step of a Desired State on a dns_auto_v1
// connection. It returns false after enqueueing a failed apply.result.
func (c *Client) applyDNSAuto(ctx context.Context, payload protocol.SyncDesiredStatePayload, steps map[string]protocol.ApplyStepResult) (dnsAutoStep, bool) {
	baseSHA := hashDesiredDNS(payload.DNS)
	machineID := c.getMachineID()
	c.stateMu.Lock()
	prevRec := c.dnsRecordLocked()
	c.stateMu.Unlock()

	c.dnsMu.Lock()
	cached := c.dnsFail
	c.dnsMu.Unlock()
	if cached != nil && cached.machineID == machineID && cached.baseSHA == baseSHA && cached.version == payload.DesiredVersion &&
		c.now().Sub(cached.at) < dnsFailureReuseWindow {
		steps["dns"] = cached.step
		c.enqueueEnvelope(protocol.TypeApplyResult, protocol.ApplyResultPayload{
			DesiredVersion: payload.DesiredVersion,
			AppliedVersion: c.getAppliedVersion(),
			Status:         "rolled_back",
			Steps:          steps,
			ErrorMessage:   cached.message,
		})
		return dnsAutoStep{}, false
	}

	start := time.Now()
	out, err := c.dnsAuto.ApplyAuto(ctx, payload.DNS, selectionFromRecord(prevRec))
	dur := time.Since(start).Milliseconds()
	if err != nil {
		c.logDNSAutoFailure(dnsKindApply, payload.DesiredVersion, err)
		reason, rollbackFailed := autoErrReason(err)
		status := "failed"
		if out.RolledBack && !rollbackFailed {
			status = "rolled_back"
		}
		step := protocol.ApplyStepResult{Status: status, DurationMS: dur, Error: err.Error()}
		steps["dns"] = step
		method := reportMethod(prevRec)
		if rollbackFailed {
			method = dnsmgr.MethodUnknown
			c.markDNSUnknown()
		}
		c.publishDNSReport(0, 0, buildDNSReport(dnsKindApply, payload.DesiredVersion, prevRec, method, out.Check, reason))
		if reason != dnsmgr.ReasonCanceled {
			c.dnsMu.Lock()
			c.dnsFail = &dnsFailure{machineID: machineID, baseSHA: baseSHA, version: payload.DesiredVersion, at: c.now(), step: step, message: err.Error()}
			c.dnsMu.Unlock()
		}
		c.enqueueEnvelope(protocol.TypeApplyResult, protocol.ApplyResultPayload{
			DesiredVersion: payload.DesiredVersion,
			AppliedVersion: c.getAppliedVersion(),
			Status:         "rolled_back",
			Steps:          steps,
			ErrorMessage:   err.Error(),
		})
		return dnsAutoStep{}, false
	}

	c.dnsMu.Lock()
	c.dnsFail = nil
	c.dnsMu.Unlock()
	res := dnsAutoStep{next: prevRec.clone(), restore: out.Restore}
	if out.Selected != nil {
		res.next = recordFromSelection(*out.Selected)
	}
	stepStatus := "ok"
	if out.Skipped {
		stepStatus = "skipped"
	} else if !out.Changed && out.Reloaded {
		stepStatus = "reloaded"
	}
	steps["dns"] = protocol.ApplyStepResult{Status: stepStatus, DurationMS: dur}
	res.sameSelection = sameDNSRecord(prevRec, res.next)
	if out.Selected != nil && out.Selected.Method == dnsmgr.MethodSystem {
		// Leaving local recursion (or never having had it) replaces any
		// earlier Unbound result once; staying in system mode publishes nothing.
		if prevRec.sha != "" || c.hasNonSystemDNSReport() {
			res.changed = true
			res.report = buildDNSReport(dnsKindApply, payload.DesiredVersion, dnsRecord{}, dnsmgr.MethodSystem, nil, "")
		}
		return res, true
	}
	if !out.Skipped && out.Check != nil {
		res.changed = true
		res.report = buildDNSReport(dnsKindApply, payload.DesiredVersion, res.next, reportMethod(res.next), out.Check, "")
	} else if !out.Skipped {
		res.changed = true
	}
	return res, true
}

// compensateDNS restores the DNS change of this apply after a later step
// failed, before the failed apply.result is sent.
func (c *Client) compensateDNS(ctx context.Context, st *dnsAutoStep, steps map[string]protocol.ApplyStepResult, version int64) {
	if st == nil || st.restore == nil {
		return
	}
	c.stateMu.Lock()
	kept := c.dnsRecordLocked()
	c.stateMu.Unlock()
	step := steps["dns"]
	start := time.Now()
	var rep *protocol.DNSCheckReport
	if err := st.restore(ctx); err != nil {
		c.logDNSAutoFailure(dnsKindApply, version, &dnsmgr.AutoError{Reason: dnsmgr.ReasonRollbackFailed, RollbackErr: err})
		step.Status = "failed"
		step.Error = "dns rollback failed"
		c.markDNSUnknown()
		rep = buildDNSReport(dnsKindApply, version, kept, dnsmgr.MethodUnknown, nil, dnsmgr.ReasonRollbackFailed)
	} else {
		step.Status = "rolled_back"
		rep = buildDNSReport(dnsKindApply, version, kept, reportMethod(kept), nil, dnsReasonApplyFailed)
	}
	if st.report != nil {
		rep.UDP, rep.TCP, rep.Standard, rep.TCPOnly = st.report.UDP, st.report.TCP, st.report.Standard, st.report.TCPOnly
		rep.Local, rep.Detail, rep.Passed, rep.Total, rep.ElapsedMS = st.report.Local, st.report.Detail, st.report.Passed, st.report.Total, st.report.ElapsedMS
	}
	step.DurationMS += time.Since(start).Milliseconds()
	steps["dns"] = step
	st.restore = nil
	c.publishDNSReport(0, 0, rep)
}

// finishDNSAuto publishes the selection only after the whole Desired State
// succeeded. A selection that could not be persisted is never shown as green.
func (c *Client) finishDNSAuto(st *dnsAutoStep, prevApplied, version int64, persistErr error) {
	if st == nil {
		return
	}
	if !st.changed {
		if persistErr == nil && st.sameSelection {
			c.reassociateDNSReport(prevApplied, version)
		}
		return
	}
	st.restore = nil
	rep := st.report
	if rep == nil {
		rep = buildDNSReport(dnsKindApply, version, st.next, reportMethod(st.next), nil, "")
	}
	if persistErr != nil {
		c.logf("client: persist dns selection: %v", persistErr)
		rep.Reason = dnsmgr.ReasonStateWriteFailed
	}
	c.publishDNSReport(0, 0, rep)
}

// reassociateDNSReport keeps the current connection's result attached when a
// later target changed nothing in DNS (the DNS step was skipped and the
// selection is unchanged). Sequence and measurements stay as they were, so the
// Center Node keeps the original check time; no query or reload runs. Check
// and reapply results describe the method still in use and follow, failures
// included; a failed (or unsaved) whole-machine apply stays with its version.
func (c *Client) reassociateDNSReport(from, to int64) {
	c.dnsMu.Lock()
	defer c.dnsMu.Unlock()
	r := c.dnsReport
	if !c.dnsPeerAuto || r == nil || (r.Reason != "" && r.Kind == dnsKindApply) || from == to || r.Version != from {
		return
	}
	cp := *r
	cp.AppliedOptions = append([]string(nil), r.AppliedOptions...)
	cp.OmittedOptions = append([]string(nil), r.OmittedOptions...)
	cp.Version = to
	c.dnsReport = &cp
}

func (c *Client) markDNSUnknown() {
	c.stateMu.Lock()
	defer c.stateMu.Unlock()
	c.state.DNSMethod = dnsmgr.MethodUnknown
	c.state.DNSAppliedOptions = nil
	c.state.DNSOmittedOptions = nil
	if err := c.persistStateLocked(); err != nil {
		c.logf("client: persist unknown dns method: %v", err)
	}
}

type dnsJob struct {
	kind            string
	expectedVersion int64
}

// submitDNSJob validates a check_dns / reapply_dns request and hands it to
// the session worker. The ack only means the request was accepted.
func (c *Client) submitDNSJob(act protocol.ControlActionPayload) protocol.ControlAckPayload {
	ack := protocol.ControlAckPayload{RequestID: act.RequestID, Action: act.Action}
	fail := func(msg string) protocol.ControlAckPayload {
		ack.Success = false
		ack.Message = msg
		return ack
	}
	if !c.dnsAutoActive() {
		return fail("dns auto selection unavailable")
	}
	job := dnsJob{kind: dnsKindCheck}
	if act.Action == protocol.DNSReapplyAction {
		job.kind = dnsKindReapply
		if len(act.Params) != 1 {
			return fail("expected_version required")
		}
		raw, ok := act.Params["expected_version"]
		v, err := strconv.ParseInt(strings.TrimSpace(raw), 10, 64)
		if !ok || err != nil || v <= 0 {
			return fail("expected_version required")
		}
		if v != c.getAppliedVersion() {
			return fail("applied version changed")
		}
		job.expectedVersion = v
	} else if len(act.Params) != 0 {
		return fail("check_dns takes no parameters")
	}
	if !c.dnsSelection().Managed() {
		return fail("local dns not managed")
	}
	c.dnsMu.Lock()
	defer c.dnsMu.Unlock()
	if c.dnsJobKind != "" {
		if c.dnsJobKind == dnsKindCheck && job.kind == dnsKindCheck {
			ack.Success = true
			ack.Message = "accepted"
			return ack
		}
		return fail("dns busy")
	}
	select {
	case c.dnsJobCh <- job:
		c.dnsJobKind = job.kind
		ack.Success = true
		ack.Message = "accepted"
	default:
		return fail("dns busy")
	}
	return ack
}

// requestDNSCheck queues a read-only check if the worker is idle.
func (c *Client) requestDNSCheck() {
	if !c.dnsAutoActive() || !c.dnsSelection().Managed() {
		return
	}
	c.dnsMu.Lock()
	defer c.dnsMu.Unlock()
	if c.dnsJobKind != "" {
		return
	}
	select {
	case c.dnsJobCh <- dnsJob{kind: dnsKindCheck}:
		c.dnsJobKind = dnsKindCheck
	default:
	}
}

// dnsCheckLoop is the per-connection worker: a read-only check shortly after
// connecting and every interval, plus queued manual checks and reapplies.
func (c *Client) dnsCheckLoop(ctx context.Context) {
	c.dnsMu.Lock()
	ch := c.dnsJobCh
	c.dnsMu.Unlock()
	if ch == nil {
		return
	}
	timer := time.NewTimer(c.dnsInitialDelay)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
			c.dnsMu.Lock()
			if !c.dnsLastApplyAt.IsZero() {
				// Let a fresh apply/reapply result reach the Center Node (it
				// rides on the next heartbeat) before a check replaces it.
				if wait := c.dnsInterval - c.now().Sub(c.dnsLastApplyAt); wait > 0 {
					c.dnsMu.Unlock()
					timer.Reset(wait)
					continue
				}
			}
			idle := c.dnsJobKind == ""
			if idle {
				c.dnsJobKind = dnsKindCheck
			}
			c.dnsMu.Unlock()
			if idle {
				c.runDNSJob(ctx, dnsJob{kind: dnsKindCheck})
			}
			timer.Reset(c.dnsInterval)
		case job := <-ch:
			c.runDNSJob(ctx, job)
		}
	}
}

func (c *Client) runDNSJob(ctx context.Context, job dnsJob) {
	done := make(chan struct{})
	defer func() {
		c.dnsMu.Lock()
		c.dnsJobKind = ""
		c.dnsJobDone = nil
		c.dnsMu.Unlock()
		close(done)
	}()
	if ctx.Err() != nil || c.dnsAuto == nil {
		return
	}
	// Every job is cancellable: a whole-machine apply or a new connection
	// cancels it (invalidateDNSChecks / endDNSSession) and takes priority.
	jobCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	c.dnsMu.Lock()
	c.dnsJobCancel = cancel
	c.dnsJobDone = done
	c.dnsMu.Unlock()
	defer func() {
		c.dnsMu.Lock()
		c.dnsJobCancel = nil
		c.dnsMu.Unlock()
	}()
	switch job.kind {
	case dnsKindCheck:
		c.runDNSCheck(jobCtx)
	case dnsKindReapply:
		c.runDNSReapply(jobCtx, job)
	}
}

func (c *Client) runDNSCheck(ctx context.Context) {
	c.dnsOpMu.Lock()
	defer c.dnsOpMu.Unlock()
	c.dnsMu.Lock()
	epoch := c.dnsEpoch
	c.dnsMu.Unlock()
	if ctx.Err() != nil {
		return
	}

	c.stateMu.Lock()
	rec := c.dnsRecordLocked()
	version := c.state.AppliedVersion
	c.stateMu.Unlock()
	sel := selectionFromRecord(rec)
	if !sel.Managed() {
		return
	}
	check := c.dnsAuto.CheckDNS(ctx, sel)
	if check.Reason == dnsmgr.ReasonCanceled {
		return
	}
	// A result that started before a whole-machine apply or a reconnect is
	// stale: the epoch moved on, so publishDNSReport drops it.
	c.publishDNSReport(0, epoch, buildDNSReport(dnsKindCheck, version, rec, reportMethod(rec), &check, ""))
}

// runDNSReapply re-selects the method for the applied template. A whole-machine
// apply cancels it; the manager then restores the file and running config it
// started from, and a success that races the cancellation is undone here.
func (c *Client) runDNSReapply(ctx context.Context, job dnsJob) {
	c.dnsOpMu.Lock()
	defer c.dnsOpMu.Unlock()
	c.dnsMu.Lock()
	session := c.dnsSession
	c.dnsMu.Unlock()
	if ctx.Err() != nil {
		return
	}

	c.stateMu.Lock()
	prev := c.dnsRecordLocked()
	version := c.state.AppliedVersion
	c.stateMu.Unlock()
	sel := selectionFromRecord(prev)
	if version != job.expectedVersion || !sel.Managed() {
		return
	}
	base, err := c.dnsAuto.ReadBase(sel)
	if err != nil {
		c.logDNSAutoFailure(dnsKindReapply, version, &dnsmgr.AutoError{Reason: dnsmgr.ReasonConfigConflict, Cause: err})
		c.publishDNSReport(session, 0, buildDNSReport(dnsKindReapply, version, prev, reportMethod(prev), nil, dnsmgr.ReasonConfigConflict))
		return
	}
	out, err := c.dnsAuto.ApplyAuto(ctx, base, dnsmgr.Selection{})
	restoreCtx := context.WithoutCancel(ctx)
	if err != nil {
		c.logDNSAutoFailure(dnsKindReapply, version, err)
		reason, rollbackFailed := autoErrReason(err)
		method := reportMethod(prev)
		check := out.Check
		if rollbackFailed {
			method = dnsmgr.MethodUnknown
			c.markDNSUnknown()
			if reason == dnsmgr.ReasonCanceled {
				reason = dnsmgr.ReasonRollbackFailed
			}
		} else if reason == dnsmgr.ReasonCanceled {
			// Pre-empted: the original config is back and still in use. Say
			// so, without the partial trials of the cancelled attempt.
			reason, check = dnsReasonReapplyPreempted, nil
		}
		c.publishDNSReport(session, 0, buildDNSReport(dnsKindReapply, version, prev, method, check, reason))
		return
	}
	if ctx.Err() != nil {
		// Finished just as it was cancelled: undo it so the whole-machine apply
		// starts from the config this reapply found.
		if out.Restore != nil {
			if rerr := out.Restore(restoreCtx); rerr != nil {
				c.markDNSUnknown()
				c.logDNSAutoFailure(dnsKindReapply, version, &dnsmgr.AutoError{Reason: dnsmgr.ReasonRollbackFailed, RollbackErr: rerr})
				c.publishDNSReport(session, 0, buildDNSReport(dnsKindReapply, version, prev, dnsmgr.MethodUnknown, nil, dnsmgr.ReasonRollbackFailed))
				return
			}
		}
		c.publishDNSReport(session, 0, buildDNSReport(dnsKindReapply, version, prev, reportMethod(prev), nil, dnsReasonReapplyPreempted))
		return
	}
	next := prev.clone()
	if out.Selected != nil {
		next = recordFromSelection(*out.Selected)
	}
	c.stateMu.Lock()
	if c.state.AppliedVersion != version {
		c.stateMu.Unlock()
		if out.Restore != nil {
			_ = out.Restore(restoreCtx)
		}
		return
	}
	c.setDNSRecordLocked(next)
	persistErr := c.persistStateLocked()
	if persistErr != nil {
		c.setDNSRecordLocked(prev)
	}
	c.stateMu.Unlock()
	if persistErr != nil {
		c.logf("client: persist reapplied dns selection: %v", persistErr)
		method := reportMethod(prev)
		if out.Restore != nil {
			if rerr := out.Restore(restoreCtx); rerr != nil {
				method = dnsmgr.MethodUnknown
				c.markDNSUnknown()
				c.logDNSAutoFailure(dnsKindReapply, version, &dnsmgr.AutoError{Reason: dnsmgr.ReasonRollbackFailed, RollbackErr: rerr})
			}
		}
		c.publishDNSReport(session, 0, buildDNSReport(dnsKindReapply, version, prev, method, out.Check, dnsmgr.ReasonStateWriteFailed))
		return
	}
	c.publishDNSReport(session, 0, buildDNSReport(dnsKindReapply, version, next, reportMethod(next), out.Check, ""))
}
