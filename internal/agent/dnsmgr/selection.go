package dnsmgr

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"edgelink/internal/pkg/protocol"
)

// Recursion methods the Edge Node can report as actually in effect.
const (
	MethodStandard = "standard"
	MethodTCPOnly  = "tcp_only"
	MethodSystem   = "system"
	MethodNone     = "none"
	MethodUnknown  = "unknown"
)

// Why a method was chosen.
const (
	ChoiceUDPOK          = "udp_ok"
	ChoiceUDPFailed      = "udp_failed"
	ChoiceStandardFailed = "standard_failed"
	ChoiceLegacy         = "legacy"
)

// Short, safe failure reasons. Command output, config text and domains are
// never sent to the Center Node.
const (
	ReasonPathsFailed       = "paths_failed"
	ReasonInstallFailed     = "install_failed"
	ReasonConfigWriteFailed = "config_write_failed"
	ReasonConfigConflict    = "config_conflict"
	ReasonCheckconfFailed   = "checkconf_failed"
	ReasonReloadFailed      = "reload_failed"
	ReasonLocalFailed       = "local_failed"
	ReasonRollbackFailed    = "rollback_failed"
	ReasonStateWriteFailed  = "state_write_failed"
	ReasonCanceled          = "canceled"
)

// OptionDiscardTimeout is the only optional TCP-only tuning line shipped.
const OptionDiscardTimeout = "discard-timeout"

var (
	candidateConfigTimeout = 10 * time.Second
	localCheckTimeout      = 10 * time.Second
	restoreTimeout         = 10 * time.Second
	checkDNSTimeout        = 10 * time.Second
)

type managedOption struct {
	name  string
	value string
}

const tcpOnlyRequiredLine = "  tcp-upstream: yes\n"

// tcpOnlyOptional is tried in order; a line is dropped only when the local
// Unbound explicitly reports it as an unknown keyword.
var tcpOnlyOptional = []managedOption{
	{name: OptionDiscardTimeout, value: "9500"},
}

// Directives the Edge Node owns or that would change where/how queries leave
// the machine. A template that already carries any of them is refused.
var reservedTemplateKeys = map[string]bool{
	"tcp-upstream":           true,
	"discard-timeout":        true,
	"tcp-auth-query-timeout": true,
	"do-udp":                 true,
	"do-tcp":                 true,
	"outgoing-num-tcp":       true,
	"tls-upstream":           true,
	"ssl-upstream":           true,
	"interface-automatic":    true,
	"include":                true,
	"include-toplevel":       true,
}

// Check reports one automatic selection or read-only check.
type Check struct {
	Paths
	// Standard and TCPOnly hold the candidate trial outcome: "ok", a failure
	// reason, or "" when that candidate was not tried.
	Standard string       `json:"standard,omitempty"`
	TCPOnly  string       `json:"tcp_only,omitempty"`
	Reason   string       `json:"reason,omitempty"`
	Local    SampleResult `json:"local"`
}

// Selection is the persisted record of the method actually in effect.
type Selection struct {
	BaseSHA        string   `json:"base_sha256,omitempty"`
	EffectiveSHA   string   `json:"effective_sha256,omitempty"`
	Method         string   `json:"method,omitempty"`
	ChoiceReason   string   `json:"choice_reason,omitempty"`
	AppliedOptions []string `json:"applied_options,omitempty"`
	OmittedOptions []string `json:"omitted_options,omitempty"`
}

// Clone returns a deep copy.
func (s Selection) Clone() Selection {
	s.AppliedOptions = append([]string(nil), s.AppliedOptions...)
	s.OmittedOptions = append([]string(nil), s.OmittedOptions...)
	return s
}

// Managed reports whether the selection names an Unbound method this node manages.
func (s Selection) Managed() bool {
	return s.Method == MethodStandard || s.Method == MethodTCPOnly
}

// AutoError is a safe, short failure of automatic selection.
type AutoError struct {
	Reason      string
	Cause       error
	RollbackErr error
}

func (e *AutoError) Error() string {
	if e == nil {
		return ""
	}
	msg := "dns auto-select failed: " + e.Reason
	if e.RollbackErr != nil {
		msg += "; rollback failed, method unknown"
	}
	return msg
}

func (e *AutoError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Cause
}

// AutoResolver is implemented by managers that can pick the recursion method
// on the machine itself. The Client uses it only when both peers negotiated
// dns_auto_v1 on the current connection.
type AutoResolver interface {
	ApplyAuto(ctx context.Context, desired *protocol.DesiredDNS, prev Selection) (ApplyOutcome, error)
	CheckDNS(ctx context.Context, sel Selection) Check
	ReadBase(sel Selection) (*protocol.DesiredDNS, error)
}

var _ AutoResolver = (*UnboundHostManager)(nil)

func shaHexBytes(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// validateTemplate accepts only a single server: clause without any
// Edge-owned directive, ending with LF so the TCP-only suffix stays inside it.
func validateTemplate(text string) error {
	if !strings.HasSuffix(text, "\n") {
		return errors.New("template must end with a newline")
	}
	clauses := 0
	for _, raw := range strings.Split(text, "\n") {
		line := strings.TrimRight(raw, "\r")
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		key := trimmed
		if idx := strings.IndexByte(trimmed, ':'); idx >= 0 {
			key = trimmed[:idx]
		}
		key = strings.ToLower(strings.TrimSpace(key))
		if line[0] != ' ' && line[0] != '\t' {
			if key != "server" || strings.TrimSpace(trimmed[len("server:"):]) != "" {
				return fmt.Errorf("template clause %q is not allowed", key)
			}
			clauses++
			continue
		}
		if clauses == 0 {
			return errors.New("template directive outside server clause")
		}
		if reservedTemplateKeys[key] {
			return fmt.Errorf("template already sets edge-managed directive %q", key)
		}
	}
	if clauses != 1 {
		return errors.New("template must contain exactly one server clause")
	}
	return nil
}

func optionLine(o managedOption) string {
	return "  " + o.name + ": " + o.value + "\n"
}

func knownOption(name string) (managedOption, bool) {
	for _, o := range tcpOnlyOptional {
		if o.name == name {
			return o, true
		}
	}
	return managedOption{}, false
}

// tcpOnlySuffix rebuilds the exact generated suffix for applied options.
func tcpOnlySuffix(applied []string) (string, error) {
	var b strings.Builder
	b.WriteString(tcpOnlyRequiredLine)
	next := 0
	for _, name := range applied {
		found := false
		for next < len(tcpOnlyOptional) {
			o := tcpOnlyOptional[next]
			next++
			if o.name == name {
				b.WriteString(optionLine(o))
				found = true
				break
			}
		}
		if !found {
			return "", fmt.Errorf("unknown or out-of-order managed option %q", name)
		}
	}
	return b.String(), nil
}

type autoState struct {
	snap     *fileSnapshot
	wasAlive bool
	wrote    bool
	reloaded bool
	// loaded holds the bytes the running service is believed to have loaded.
	loaded []byte
	mode   os.FileMode
	// link is the resolver link change of this apply, nil if none.
	link *linkChange
}

type attempt struct {
	method  string
	content []byte
	applied []string
	omitted []string
	reason  string
	err     error
	local   SampleResult
}

func autoFail(reason string, err error) *AutoError {
	return &AutoError{Reason: reason, Cause: err}
}

func canceledReason(ctx context.Context, reason string) string {
	if errors.Is(ctx.Err(), context.Canceled) {
		return ReasonCanceled
	}
	return reason
}

// ApplyAuto picks between standard recursion and TCP-only recursion on this
// machine, installs Unbound if needed, verifies the merged effective config and
// real first-ask answers, and restores the original file and running config if
// no candidate works. prev is the persisted selection; a matching one is reused
// without probing, writing or reloading.
func (m *UnboundHostManager) ApplyAuto(ctx context.Context, desired *protocol.DesiredDNS, prev Selection) (ApplyOutcome, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return ApplyOutcome{}, err
	}
	m.applyMu.Lock()
	defer m.applyMu.Unlock()

	mode := ""
	if desired != nil {
		mode = strings.TrimSpace(desired.Mode)
	}
	switch mode {
	case "", "system":
		out, err := m.applySystemMode(ctx)
		if err == nil {
			out.Selected = &Selection{Method: MethodSystem}
		}
		return out, err
	case "knot_local":
		return KnotDriverStub{}.Apply(ctx, desired)
	case "unbound_local":
	default:
		return ApplyOutcome{}, fmt.Errorf("unsupported dns mode %q", mode)
	}

	base := desired.ConfigText
	baseSHA := shaHexBytes([]byte(base))
	if strings.TrimSpace(base) == "" {
		return ApplyOutcome{}, autoFail(ReasonConfigConflict, errors.New("empty template"))
	}
	if want := strings.ToLower(strings.TrimSpace(desired.SHA256)); want != "" && want != baseSHA {
		return ApplyOutcome{}, autoFail(ReasonConfigConflict, errors.New("template digest mismatch"))
	}
	listenAddr := strings.TrimSpace(desired.ListenAddr)
	if listenAddr == "" {
		listenAddr = defaultListenAddr
	}
	if listenAddr != defaultListenAddr {
		return ApplyOutcome{}, autoFail(ReasonConfigConflict, fmt.Errorf("dns listen_addr %q must be %s", listenAddr, defaultListenAddr))
	}
	if err := validateTemplate(base); err != nil {
		return ApplyOutcome{}, autoFail(ReasonConfigConflict, err)
	}

	repair := false
	if prev.BaseSHA == baseSHA && prev.Managed() && prev.EffectiveSHA != "" {
		// A host resolver link still on (a release before this one could not
		// turn it off) means Unbound may be forwarding: rebuild instead.
		if cur, err := os.ReadFile(m.cfg.ManagedConfPath); err == nil && shaHexBytes(cur) == prev.EffectiveSHA && m.IsAlive(ctx) && !m.linkActiveNow() {
			sel := prev.Clone()
			return ApplyOutcome{Skipped: true, SHA256: prev.EffectiveSHA, Selected: &sel}, nil
		}
		// Missing or drifted file with a trusted template: rebuild the method
		// already chosen and verify it, without re-running selection. A record
		// migrated from a release without selection is trusted only while the
		// file still matches it.
		repair = prev.ChoiceReason != ChoiceLegacy
	}

	check := &Check{Paths: Paths{UDP: ResultUnchecked, TCP: ResultUnchecked}, Local: SampleResult{Status: SampleUnchecked, Total: 2}}
	var candidates []string
	if repair {
		candidates = []string{prev.Method}
	} else {
		check.Paths = checkPaths(ctx, m.exchange)
		if err := ctx.Err(); err != nil {
			check.Reason = ReasonCanceled
			return ApplyOutcome{Check: check}, autoFail(ReasonCanceled, err)
		}
		switch {
		case check.Paths.UDP == ResultOK:
			candidates = []string{MethodStandard}
			if check.Paths.TCP == ResultOK {
				candidates = append(candidates, MethodTCPOnly)
			}
		case check.Paths.TCP == ResultOK:
			candidates = []string{MethodTCPOnly}
		default:
			check.Reason = ReasonPathsFailed
			return ApplyOutcome{Check: check}, autoFail(ReasonPathsFailed, errors.New("no authoritative path over udp or tcp"))
		}
	}

	autoInstalled, err := m.ensureInstalled(ctx)
	if err != nil {
		check.Reason = canceledReason(ctx, ReasonInstallFailed)
		return ApplyOutcome{Check: check}, autoFail(check.Reason, err)
	}

	// A global forward the Edge Node cannot turn off is a conflict that no
	// candidate can fix: stop before writing or reloading anything.
	tree, treeErr := readUnboundTree(m.cfg.MainConfigPath)
	if treeErr != nil {
		tree = nil
	}
	link := m.detectLink(tree)
	if tree != nil {
		for _, path := range tree.globalForwards {
			if filepath.Clean(path) == filepath.Clean(m.cfg.ManagedConfPath) || link.excludes(path) {
				continue
			}
			check.Reason = ReasonConfigConflict
			return ApplyOutcome{Check: check, AutoInstalled: autoInstalled}, autoFail(ReasonConfigConflict, fmt.Errorf("a global forward zone is configured in %s", path))
		}
	}

	snap, err := takeFileSnapshot(m.cfg.ManagedConfPath)
	if err != nil {
		check.Reason = ReasonConfigWriteFailed
		return ApplyOutcome{Check: check, AutoInstalled: autoInstalled}, autoFail(ReasonConfigWriteFailed, err)
	}
	st := &autoState{snap: snap, wasAlive: m.IsAlive(ctx), mode: 0o644}
	if snap.existed && snap.mode != 0 {
		st.mode = snap.mode
	}
	if st.wasAlive && snap.existed {
		st.loaded = snap.content
	}
	if link.active() {
		lc, err := m.disableLink(ctx, link)
		if err != nil {
			check.Reason = canceledReason(ctx, ReasonConfigWriteFailed)
			return ApplyOutcome{Check: check, AutoInstalled: autoInstalled}, autoFail(check.Reason, fmt.Errorf("turn off %s forwarding for unbound: %w", strings.Join(link.sources(), "+"), err))
		}
		st.link = lc
		// The running Unbound still has the forward: the candidate must load.
		st.loaded = nil
	}

	var last attempt
	success := false
	for i, method := range candidates {
		a := m.tryCandidate(ctx, st, base, method, localSampleSets[i%len(localSampleSets)])
		status := ResultOK
		if a.reason != "" {
			status = a.reason
		}
		if method == MethodStandard {
			check.Standard = status
		} else {
			check.TCPOnly = status
		}
		check.Local = a.local
		last = a
		if a.reason == "" {
			success = true
			break
		}
		if a.reason == ReasonLocalFailed && a.local.Status == SampleFailed && method == MethodStandard && i+1 < len(candidates) {
			continue
		}
		break
	}

	if !success {
		rolledBack := st.wrote || st.link != nil
		rbErr := m.rollbackLocked(ctx, st)
		check.Reason = last.reason
		out := ApplyOutcome{RolledBack: rolledBack, AutoInstalled: autoInstalled, Check: check}
		cause := last.err
		if last.reason == ReasonCanceled && ctx.Err() != nil {
			cause = ctx.Err()
		}
		return out, &AutoError{Reason: last.reason, Cause: cause, RollbackErr: rbErr}
	}

	choice := ChoiceUDPOK
	switch {
	case repair:
		choice = prev.ChoiceReason
	case last.method == MethodTCPOnly && candidates[0] == MethodStandard:
		choice = ChoiceStandardFailed
	case last.method == MethodTCPOnly:
		choice = ChoiceUDPFailed
	}
	sel := Selection{
		BaseSHA:        baseSHA,
		EffectiveSHA:   shaHexBytes(last.content),
		Method:         last.method,
		ChoiceReason:   choice,
		AppliedOptions: append([]string(nil), last.applied...),
		OmittedOptions: append([]string(nil), last.omitted...),
	}
	m.lastSHA = ""
	out := ApplyOutcome{
		Changed:       !snap.existed || !bytes.Equal(snap.content, last.content),
		Reloaded:      st.reloaded,
		AutoInstalled: autoInstalled,
		SHA256:        sel.EffectiveSHA,
		Check:         check,
		Selected:      &sel,
	}
	if st.wrote || st.link != nil {
		out.Restore = m.restoreOnce(st)
	}
	if lc := st.link; lc != nil {
		system := ""
		if lc.deregistered {
			system = "; the system resolver uses its own upstream DNS again"
		}
		m.logf("dns: Unbound now does its own recursion: turned off the %s forwarding link for Unbound%s (backup in %s, restored when this machine switches to system DNS)",
			strings.Join(lc.sources, " and "), system, lc.backupDir)
	}
	return out, nil
}

func (m *UnboundHostManager) restoreOnce(st *autoState) func(context.Context) error {
	var once sync.Once
	var res error
	return func(ctx context.Context) error {
		once.Do(func() {
			if ctx == nil {
				ctx = context.Background()
			}
			m.applyMu.Lock()
			defer m.applyMu.Unlock()
			res = m.rollbackLocked(ctx, st)
		})
		return res
	}
}

// rollbackLocked restores the very first snapshot of this apply and, when a
// candidate was loaded into a previously running service, reloads the
// original config. It runs on its own budget even if ctx was cancelled.
func (m *UnboundHostManager) rollbackLocked(ctx context.Context, st *autoState) error {
	if !st.wrote && st.link == nil {
		return nil
	}
	rctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), restoreTimeout)
	defer cancel()
	var err error
	if st.wrote {
		err = st.snap.restore()
	}
	if st.link != nil {
		err = errors.Join(err, st.link.restoreFiles())
	}
	if st.reloaded && st.wasAlive {
		if rerr := m.reloadOrStartLocked(rctx); rerr != nil {
			err = errors.Join(err, rerr)
		} else if st.snap.existed {
			st.loaded = st.snap.content
		}
	}
	if lc := st.link; lc != nil {
		st.link = nil
		err = errors.Join(err, m.reregisterLink(rctx, lc.deregistered, lc.debian && st.reloaded))
	}
	return err
}

func (m *UnboundHostManager) writeCandidate(st *autoState, content []byte) error {
	st.wrote = true
	return writeAtomicFile(m.cfg.ManagedConfPath, content, st.mode, 0o755)
}

func (m *UnboundHostManager) tryCandidate(ctx context.Context, st *autoState, base, method string, names [2]string) attempt {
	a := attempt{method: method, local: SampleResult{Status: SampleUnchecked, Total: len(names)}}
	cfgCtx, cancel := context.WithTimeout(ctx, candidateConfigTimeout)
	defer cancel()

	a.content, a.applied, a.omitted, a.reason, a.err = m.prepareCandidate(cfgCtx, st, base, method)
	if a.reason != "" {
		a.reason = canceledReason(ctx, a.reason)
		return a
	}
	controlEnabled, err := m.verifyEffective(cfgCtx, method, a.applied)
	if err != nil {
		a.reason, a.err = canceledReason(ctx, ReasonConfigConflict), err
		return a
	}

	if !(st.loaded != nil && bytes.Equal(st.loaded, a.content) && m.IsAlive(cfgCtx)) {
		firstTakeover := !st.snap.existed && !st.reloaded
		st.reloaded = true
		st.loaded = nil
		if err := m.loadConfigLocked(cfgCtx, firstTakeover); err != nil {
			a.reason, a.err = canceledReason(ctx, ReasonReloadFailed), err
			return a
		}
		st.loaded = a.content
	}
	if controlEnabled {
		if err := m.crossCheckControl(cfgCtx, method); err != nil {
			a.reason, a.err = canceledReason(ctx, ReasonConfigConflict), err
			return a
		}
	}

	a.local = checkLocalWith(ctx, m.exchange, defaultListenAddr, names, localProbeOptions{total: localCheckTimeout, slow: defaultLocalSlow, now: time.Now})
	switch a.local.Status {
	case SampleOK:
		return a
	case SampleUnchecked:
		a.reason, a.err = ReasonCanceled, ctx.Err()
	default:
		a.reason, a.err = ReasonLocalFailed, fmt.Errorf("local samples %d/%d", a.local.Passed, a.local.Total)
	}
	return a
}

// prepareCandidate writes the candidate and validates the main config. For
// TCP-only it adds each optional line one at a time and drops a line only when
// unbound-checkconf names exactly that newly added managed line as an unknown
// keyword. Nothing is reloaded here.
func (m *UnboundHostManager) prepareCandidate(ctx context.Context, st *autoState, base, method string) (content []byte, applied, omitted []string, reason string, err error) {
	check := func() (string, error) { return m.checkMainConf(ctx) }
	switch method {
	case MethodStandard:
		content = []byte(base)
	case MethodTCPOnly:
		content = []byte(base + tcpOnlyRequiredLine)
	default:
		return nil, nil, nil, ReasonConfigConflict, fmt.Errorf("unknown method %q", method)
	}
	if err := m.writeCandidate(st, content); err != nil {
		return nil, nil, nil, ReasonConfigWriteFailed, err
	}
	if _, err := check(); err != nil {
		return nil, nil, nil, ReasonCheckconfFailed, err
	}
	if method != MethodTCPOnly {
		return content, nil, nil, "", nil
	}
	for _, opt := range tcpOnlyOptional {
		lineNo := bytes.Count(content, []byte("\n")) + 1
		trial := append(append([]byte(nil), content...), optionLine(opt)...)
		if err := m.writeCandidate(st, trial); err != nil {
			return nil, nil, nil, ReasonConfigWriteFailed, err
		}
		out, cerr := check()
		if cerr == nil {
			content = trial
			applied = append(applied, opt.name)
			continue
		}
		if ctx.Err() != nil || !unknownKeywordOnly(out, m.cfg.ManagedConfPath, lineNo, opt.name) {
			return nil, nil, nil, ReasonCheckconfFailed, cerr
		}
		omitted = append(omitted, opt.name)
		if err := m.writeCandidate(st, content); err != nil {
			return nil, nil, nil, ReasonConfigWriteFailed, err
		}
		if _, err := check(); err != nil {
			return nil, nil, nil, ReasonCheckconfFailed, err
		}
	}
	return content, applied, omitted, "", nil
}

// unknownKeywordOnly reports whether every error in checkconf output points at
// the managed file's line lineNo and one of them names key as unknown.
func unknownKeywordOnly(out, managedPath string, lineNo int, key string) bool {
	found := false
	want := strconv.Itoa(lineNo)
	for _, raw := range strings.Split(out, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" {
			continue
		}
		if idx := strings.Index(line, ": error: "); idx > 0 {
			loc := line[:idx]
			colon := strings.LastIndexByte(loc, ':')
			if colon <= 0 {
				return false
			}
			file, n := loc[:colon], loc[colon+1:]
			if filepath.Clean(file) != filepath.Clean(managedPath) || n != want {
				return false
			}
			if line[idx+len(": error: "):] == "unknown keyword '"+key+"'" {
				found = true
			}
			continue
		}
		if strings.HasPrefix(line, "read ") && strings.HasSuffix(line, "errors in configuration file") {
			continue
		}
		if strings.Contains(strings.ToLower(line), "error") {
			return false
		}
	}
	return found
}

func (m *UnboundHostManager) effectiveOption(ctx context.Context, checkBin, opt string) ([]string, error) {
	out, err := m.runCmd(ctx, nil, checkBin, "-o", opt, m.cfg.MainConfigPath)
	if err != nil {
		return nil, fmt.Errorf("read effective %s: %w", opt, err)
	}
	var vals []string
	for _, l := range strings.Split(out, "\n") {
		if v := strings.TrimSpace(l); v != "" {
			vals = append(vals, v)
		}
	}
	return vals, nil
}

func (m *UnboundHostManager) effectiveScalar(ctx context.Context, checkBin, opt string) (string, error) {
	vals, err := m.effectiveOption(ctx, checkBin, opt)
	if err != nil {
		return "", err
	}
	if len(vals) != 1 {
		return "", fmt.Errorf("effective %s has %d values", opt, len(vals))
	}
	return vals[0], nil
}

// verifyEffective asks unbound-checkconf for the merged values of the main
// config so host overrides, a missing include or an unsafe listener are found
// before anything is loaded. It returns whether remote control is enabled.
func (m *UnboundHostManager) verifyEffective(ctx context.Context, method string, applied []string) (bool, error) {
	checkBin, err := m.lookupTool("unbound-checkconf")
	if err != nil {
		return false, err
	}
	ifaces, err := m.effectiveOption(ctx, checkBin, "interface")
	if err != nil {
		return false, err
	}
	if len(ifaces) == 0 {
		return false, errors.New("managed config is not included by the main config (no interface)")
	}
	for _, v := range ifaces {
		host := v
		if at := strings.IndexByte(host, '@'); at >= 0 {
			host = host[:at]
		}
		ip, perr := netip.ParseAddr(host)
		if perr != nil || !ip.IsLoopback() {
			return false, fmt.Errorf("effective interface %q is not loopback", v)
		}
	}
	acls, err := m.effectiveOption(ctx, checkBin, "access-control")
	if err != nil {
		return false, err
	}
	refusesAll := false
	for _, v := range acls {
		f := strings.Fields(v)
		if len(f) != 2 {
			return false, fmt.Errorf("unexpected access-control %q", v)
		}
		p, perr := netip.ParsePrefix(f[0])
		if perr != nil {
			return false, fmt.Errorf("unexpected access-control %q", v)
		}
		action := strings.ToLower(f[1])
		if strings.HasPrefix(action, "allow") && !(p.Addr().IsLoopback() && p.Bits() >= 8) {
			return false, fmt.Errorf("access-control allows non-loopback %s", p)
		}
		if p.Bits() == 0 && p.Addr().Is4() && (action == "refuse" || action == "deny" || action == "refuse_non_local" || action == "deny_non_local") {
			refusesAll = true
		}
	}
	if !refusesAll {
		return false, errors.New("access-control does not refuse non-loopback clients")
	}
	wantTCPUpstream := "no"
	if method == MethodTCPOnly {
		wantTCPUpstream = "yes"
	}
	expect := [][2]string{
		{"interface-automatic", "no"},
		{"port", "53"},
		{"do-udp", "yes"},
		{"tcp-upstream", wantTCPUpstream},
	}
	// Unbound 1.13 (Debian 11) prints this setting only under its older
	// alias "ssl-upstream"; both names set the same value.
	tlsUpstream, err := m.effectiveScalar(ctx, checkBin, "tls-upstream")
	if err != nil {
		if tlsUpstream, err = m.effectiveScalar(ctx, checkBin, "ssl-upstream"); err != nil {
			return false, err
		}
	}
	if tlsUpstream != "no" {
		return false, fmt.Errorf("effective tls-upstream is %q, want %q", tlsUpstream, "no")
	}
	if method == MethodTCPOnly {
		expect = append(expect, [2]string{"do-tcp", "yes"})
	}
	for _, name := range applied {
		o, ok := knownOption(name)
		if !ok {
			return false, fmt.Errorf("unknown managed option %q", name)
		}
		expect = append(expect, [2]string{o.name, o.value})
	}
	for _, e := range expect {
		got, err := m.effectiveScalar(ctx, checkBin, e[0])
		if err != nil {
			return false, err
		}
		if got != e[1] {
			return false, fmt.Errorf("effective %s is %q, want %q", e[0], got, e[1])
		}
	}
	if method == MethodTCPOnly {
		got, err := m.effectiveScalar(ctx, checkBin, "outgoing-num-tcp")
		if err != nil {
			return false, err
		}
		if n, perr := strconv.Atoi(got); perr != nil || n <= 0 {
			return false, fmt.Errorf("effective outgoing-num-tcp is %q", got)
		}
	}
	control, err := m.effectiveScalar(ctx, checkBin, "control-enable")
	return err == nil && control == "yes", nil
}

// crossCheckControl asks the running daemon, when remote control works, for
// the loaded tcp-upstream value and for a global forward zone. A failing
// control channel is not an error: it only means the cross-check is skipped.
func (m *UnboundHostManager) crossCheckControl(ctx context.Context, method string) error {
	ctrl, err := m.lookupTool("unbound-control")
	if err != nil || strings.TrimSpace(ctrl) == "" {
		return nil
	}
	want := "no"
	if method == MethodTCPOnly {
		want = "yes"
	}
	if out, err := m.runCmd(ctx, nil, ctrl, "-c", m.cfg.MainConfigPath, "get_option", "tcp-upstream"); err == nil {
		if got := strings.TrimSpace(out); got != want {
			return fmt.Errorf("running tcp-upstream is %q, want %q", got, want)
		}
	}
	if forwarding, _ := m.globalForwardRunning(ctx); forwarding {
		return errors.New("a global forward zone is configured")
	}
	return nil
}

// CheckDNS is the read-only check: it samples the authoritative paths and one
// round of local first-ask answers for the method in effect. It never writes,
// reloads or switches method. A running Unbound that forwards "." is not
// recursing at all and is reported as config_conflict without sampling.
func (m *UnboundHostManager) CheckDNS(ctx context.Context, sel Selection) Check {
	if ctx == nil {
		ctx = context.Background()
	}
	check := Check{Paths: Paths{UDP: ResultUnchecked, TCP: ResultUnchecked}, Local: SampleResult{Status: SampleUnchecked, Total: 2}}
	if !sel.Managed() {
		return check
	}
	cur, err := os.ReadFile(m.cfg.ManagedConfPath)
	if err != nil || shaHexBytes(cur) != sel.EffectiveSHA {
		check.Reason = ReasonConfigConflict
		return check
	}
	ctx, cancel := context.WithTimeout(ctx, checkDNSTimeout)
	defer cancel()
	forwarding, known := m.globalForwardRunning(ctx)
	if known && m.checkForward.Swap(forwarding) != forwarding {
		if forwarding {
			m.logf("dns check: the running Unbound forwards all queries (unbound-control list_forwards shows \".\"); reported as config_conflict until the forward is gone")
		} else {
			m.logf("dns check: the running Unbound no longer forwards all queries")
		}
	}
	if forwarding {
		check.Reason = ReasonConfigConflict
		return check
	}
	names := localSampleSets[m.checkRound.Add(1)%uint64(len(localSampleSets))]
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		check.Paths = checkPaths(ctx, m.exchange)
	}()
	local := checkLocalWith(ctx, m.exchange, defaultListenAddr, names, localProbeOptions{total: localCheckTimeout, slow: defaultLocalSlow, now: time.Now})
	wg.Wait()
	check.Local = local
	switch local.Status {
	case SampleFailed:
		check.Reason = ReasonLocalFailed
	case SampleUnchecked:
		check.Reason = ReasonCanceled
	}
	return check
}

// ReadBase rebuilds the Center Node template from the managed file by
// stripping exactly the suffix this node generated, verifying both digests.
func (m *UnboundHostManager) ReadBase(sel Selection) (*protocol.DesiredDNS, error) {
	if !sel.Managed() {
		return nil, errors.New("no managed dns selection")
	}
	data, err := os.ReadFile(m.cfg.ManagedConfPath)
	if err != nil {
		return nil, err
	}
	if shaHexBytes(data) != sel.EffectiveSHA {
		return nil, errors.New("managed dns file does not match the recorded selection")
	}
	base := data
	if sel.Method == MethodTCPOnly {
		suffix, err := tcpOnlySuffix(sel.AppliedOptions)
		if err != nil {
			return nil, err
		}
		if !bytes.HasSuffix(data, []byte(suffix)) {
			return nil, errors.New("managed dns file lacks the recorded tcp-only suffix")
		}
		base = data[:len(data)-len(suffix)]
	}
	if shaHexBytes(base) != sel.BaseSHA {
		return nil, errors.New("managed dns template digest mismatch")
	}
	return &protocol.DesiredDNS{
		Mode:       "unbound_local",
		ListenAddr: defaultListenAddr,
		ConfigText: string(base),
		SHA256:     sel.BaseSHA,
	}, nil
}
