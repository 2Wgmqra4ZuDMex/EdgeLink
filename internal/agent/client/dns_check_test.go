package client

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"edgelink/internal/agent/dnsmgr"
	"edgelink/internal/pkg/protocol"
)

// autoDNSMock is an in-memory AutoResolver: it "selects" a configured method,
// tracks the effective file digest and counts installs, reloads and restores.
type autoDNSMock struct {
	mockDNSManager

	amu         sync.Mutex
	method      string
	applied     []string
	omitted     []string
	failReason  string
	failCause   error
	rollbackErr error
	restoreErr  error
	fileSHA     string
	bases       map[string]string
	autoCalls   int
	reloads     int
	restores    int
	checkCalls  int
	readBases   int
	prevs       []dnsmgr.Selection
	block       chan struct{}
	checkBlock  chan struct{}
	checkResult dnsmgr.Check
	// blockNext blocks only the next unbound ApplyAuto call; started is
	// closed when that call begins. successOnCancel makes it finish
	// successfully even though its context was cancelled.
	blockNext       chan struct{}
	started         chan struct{}
	successOnCancel bool
	canceledCalls   int
	// checkIgnoresCtx makes CheckDNS finish with a normal result even after
	// its context was cancelled (a result that races a reconnect).
	checkIgnoresCtx bool
	// checkPartialOnCancel: a cancelled CheckDNS returns what it had done so
	// far (local samples finished, outside paths unchecked), not "canceled".
	checkPartialOnCancel bool
}

func newAutoDNSMock(method string) *autoDNSMock {
	return &autoDNSMock{
		mockDNSManager: mockDNSManager{version: "1.17.1", alive: true},
		method:         method,
		bases:          map[string]string{},
		checkResult: dnsmgr.Check{
			Paths: dnsmgr.Paths{UDP: "ok", TCP: "ok"},
			Local: dnsmgr.SampleResult{Status: "ok", Passed: 2, Total: 2, ElapsedMS: 40},
		},
	}
}

func (m *autoDNSMock) ApplyAuto(ctx context.Context, desired *protocol.DesiredDNS, prev dnsmgr.Selection) (dnsmgr.ApplyOutcome, error) {
	m.amu.Lock()
	m.autoCalls++
	m.prevs = append(m.prevs, prev.Clone())
	block := m.block
	m.amu.Unlock()
	if desired == nil || desired.Mode == "" || desired.Mode == "system" {
		return dnsmgr.ApplyOutcome{Skipped: true, Selected: &dnsmgr.Selection{Method: dnsmgr.MethodSystem}}, nil
	}
	m.amu.Lock()
	once := m.blockNext
	m.blockNext = nil
	successOnCancel := m.successOnCancel
	if m.started != nil {
		close(m.started)
		m.started = nil
	}
	m.amu.Unlock()
	if once != nil {
		select {
		case <-once:
		case <-ctx.Done():
			if !successOnCancel {
				m.amu.Lock()
				m.canceledCalls++
				rbErr := m.rollbackErr
				m.amu.Unlock()
				// Like the manager: the paths and the first candidate were tried.
				partial := &dnsmgr.Check{Paths: dnsmgr.Paths{UDP: "ok", TCP: "ok"}, Standard: dnsmgr.ReasonCanceled, Reason: dnsmgr.ReasonCanceled,
					Local: dnsmgr.SampleResult{Status: "unchecked", Total: 2}}
				return dnsmgr.ApplyOutcome{RolledBack: rbErr == nil, Check: partial}, &dnsmgr.AutoError{Reason: dnsmgr.ReasonCanceled, Cause: ctx.Err(), RollbackErr: rbErr}
			}
		}
	}
	if block != nil {
		select {
		case <-block:
		case <-ctx.Done():
			return dnsmgr.ApplyOutcome{RolledBack: true}, &dnsmgr.AutoError{Reason: dnsmgr.ReasonCanceled, Cause: ctx.Err()}
		}
	}
	m.amu.Lock()
	defer m.amu.Unlock()
	if m.failReason != "" {
		check := &dnsmgr.Check{Paths: dnsmgr.Paths{UDP: "timeout", TCP: "ok"}, TCPOnly: dnsmgr.ReasonLocalFailed, Reason: m.failReason,
			Local: dnsmgr.SampleResult{Status: "failed", Passed: 0, Total: 2, Detail: "servfail"}}
		return dnsmgr.ApplyOutcome{RolledBack: true, Check: check}, &dnsmgr.AutoError{Reason: m.failReason, Cause: m.failCause, RollbackErr: m.rollbackErr}
	}
	base := shaHex([]byte(desired.ConfigText))
	if prev.BaseSHA == base && prev.Managed() && prev.EffectiveSHA == m.fileSHA {
		sel := prev.Clone()
		return dnsmgr.ApplyOutcome{Skipped: true, SHA256: prev.EffectiveSHA, Selected: &sel}, nil
	}
	text := desired.ConfigText
	if m.method == dnsmgr.MethodTCPOnly {
		text += "  tcp-upstream: yes\n"
		for _, o := range m.applied {
			text += "  " + o + ": 9500\n"
		}
	}
	eff := shaHex([]byte(text))
	prevFile := m.fileSHA
	m.fileSHA = eff
	m.bases[eff] = desired.ConfigText
	m.reloads++
	reason := dnsmgr.ChoiceUDPOK
	if m.method == dnsmgr.MethodTCPOnly {
		reason = dnsmgr.ChoiceUDPFailed
	}
	sel := dnsmgr.Selection{BaseSHA: base, EffectiveSHA: eff, Method: m.method, ChoiceReason: reason,
		AppliedOptions: append([]string(nil), m.applied...), OmittedOptions: append([]string(nil), m.omitted...)}
	check := &dnsmgr.Check{Paths: dnsmgr.Paths{UDP: "ok", TCP: "ok"}, Local: dnsmgr.SampleResult{Status: "ok", Passed: 2, Total: 2, ElapsedMS: 80}}
	if m.method == dnsmgr.MethodTCPOnly {
		check.Paths.UDP = "timeout"
		check.TCPOnly = "ok"
	} else {
		check.Standard = "ok"
	}
	restore := func(context.Context) error {
		m.amu.Lock()
		defer m.amu.Unlock()
		m.restores++
		m.fileSHA = prevFile
		return m.restoreErr
	}
	return dnsmgr.ApplyOutcome{Changed: true, Reloaded: true, SHA256: eff, Selected: &sel, Check: check, Restore: restore}, nil
}

func (m *autoDNSMock) CheckDNS(ctx context.Context, sel dnsmgr.Selection) dnsmgr.Check {
	m.amu.Lock()
	m.checkCalls++
	block := m.checkBlock
	res := m.checkResult
	ignoreCtx := m.checkIgnoresCtx
	partial := m.checkPartialOnCancel
	m.amu.Unlock()
	if block != nil && ignoreCtx {
		<-block
		return res
	}
	if block != nil {
		select {
		case <-block:
		case <-ctx.Done():
			if partial {
				return dnsmgr.Check{Paths: dnsmgr.Paths{UDP: "unchecked", TCP: "unchecked"},
					Local: dnsmgr.SampleResult{Status: "ok", Passed: 2, Total: 2, ElapsedMS: 30}}
			}
			return dnsmgr.Check{Reason: dnsmgr.ReasonCanceled, Local: dnsmgr.SampleResult{Status: "unchecked", Total: 2}}
		}
	}
	return res
}

func (m *autoDNSMock) ReadBase(sel dnsmgr.Selection) (*protocol.DesiredDNS, error) {
	m.amu.Lock()
	defer m.amu.Unlock()
	m.readBases++
	text, ok := m.bases[sel.EffectiveSHA]
	if !ok || sel.EffectiveSHA != m.fileSHA {
		return nil, errors.New("no base")
	}
	return &protocol.DesiredDNS{Mode: "unbound_local", ListenAddr: "127.0.0.1:53", ConfigText: text, SHA256: shaHex([]byte(text))}, nil
}

func (m *autoDNSMock) counts() (auto, reloads, restores, checks int) {
	m.amu.Lock()
	defer m.amu.Unlock()
	return m.autoCalls, m.reloads, m.restores, m.checkCalls
}

const dnsTestTemplate = "# Managed by EdgeLink - do not edit manually\nserver:\n  interface: 127.0.0.1\n  port: 53\n"

func dnsTestDesired(text string) *protocol.DesiredDNS {
	return &protocol.DesiredDNS{Mode: "unbound_local", ListenAddr: "127.0.0.1:53", ConfigText: text, SHA256: shaHex([]byte(text))}
}

func newDNSTestClient(t *testing.T, statePath string, dns dnsmgr.Manager, drv *mockDriver) *Client {
	t.Helper()
	cl, err := NewClient(Config{
		ServerURL:    "http://127.0.0.1:1",
		MachineToken: "tok-dns-auto",
		StatePath:    statePath,
		DNS:          dns,
	}, drv)
	if err != nil {
		t.Fatal(err)
	}
	if err := cl.loadState(); err != nil && !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
	cl.setActiveConn(nil, make(chan []byte, 64))
	return cl
}

func drainEnvelopes(cl *Client) []*protocol.Envelope {
	var out []*protocol.Envelope
	for {
		select {
		case raw := <-cl.sendCh:
			if env, err := protocol.DecodeEnvelope(raw); err == nil {
				out = append(out, env)
			}
		default:
			return out
		}
	}
}

func applyDNSFrame(t *testing.T, cl *Client, frame protocol.SyncDesiredStatePayload) protocol.ApplyResultPayload {
	t.Helper()
	cl.handleDesiredState(t.Context(), frame)
	for _, env := range drainEnvelopes(cl) {
		if env.Type == protocol.TypeApplyResult {
			res, err := protocol.DecodePayload[protocol.ApplyResultPayload](env)
			if err != nil {
				t.Fatal(err)
			}
			return res
		}
	}
	t.Fatal("no apply.result")
	return protocol.ApplyResultPayload{}
}

func readState(t *testing.T, path string) LocalState {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var st LocalState
	if err := json.Unmarshal(raw, &st); err != nil {
		t.Fatal(err)
	}
	return st
}

func singboxFrame(version int64, dns *protocol.DesiredDNS, inbound string) protocol.SyncDesiredStatePayload {
	cfg := []byte(`{"inbounds":[{"tag":"` + inbound + `"}]}`)
	return protocol.SyncDesiredStatePayload{
		DesiredVersion: version,
		DNS:            dns,
		Singbox:        &protocol.DesiredSingbox{ConfigJSON: cfg, SHA256: shaHex(cfg)},
	}
}

func TestClient_DNSSelectionReplay(t *testing.T) {
	dir := t.TempDir()
	statePath := filepath.Join(dir, "state.json")
	mock := newAutoDNSMock(dnsmgr.MethodTCPOnly)
	mock.omitted = []string{dnsmgr.OptionDiscardTimeout}
	drv := &mockDriver{}
	cl := newDNSTestClient(t, statePath, mock, drv)
	cl.beginDNSSession(true)

	desired := dnsTestDesired(dnsTestTemplate)
	res := applyDNSFrame(t, cl, singboxFrame(1, desired, "a"))
	if res.Status != "applied" || res.Steps["dns"].Status != "ok" {
		t.Fatalf("v1 = %+v", res)
	}
	st := readState(t, statePath)
	if st.DNSBaseSHA256 != desired.SHA256 || st.DNSSHA256 == st.DNSBaseSHA256 || st.DNSMethod != dnsmgr.MethodTCPOnly ||
		st.DNSChoiceReason != dnsmgr.ChoiceUDPFailed || strings.Join(st.DNSOmittedOptions, ",") != dnsmgr.OptionDiscardTimeout {
		t.Fatalf("persisted selection = %+v", st)
	}
	rep := cl.dnsCheckSnapshot()
	if rep == nil || rep.Kind != "apply" || rep.Version != 1 || rep.Method != dnsmgr.MethodTCPOnly || rep.Local != "ok" || rep.Seq == 0 {
		t.Fatalf("report after v1 = %+v", rep)
	}

	// Restart: the selection and both digests survive.
	cl2 := newDNSTestClient(t, statePath, mock, drv)
	cl2.beginDNSSession(true)
	sel := cl2.dnsSelection()
	if sel.BaseSHA != st.DNSBaseSHA256 || sel.EffectiveSHA != st.DNSSHA256 || sel.Method != dnsmgr.MethodTCPOnly || sel.ChoiceReason != dnsmgr.ChoiceUDPFailed ||
		strings.Join(sel.OmittedOptions, ",") != dnsmgr.OptionDiscardTimeout {
		t.Fatalf("selection after restart = %+v", sel)
	}
	if cl2.dnsCheckSnapshot() != nil {
		t.Fatal("a new connection must not show the previous connection's report")
	}

	// Same-version replay (WSS/QUIC reconnect) and an unrelated version bump.
	_, reloadsBefore, _, _ := mock.counts()
	driverBefore, _, _, _ := drv.snapshot()
	res = applyDNSFrame(t, cl2, singboxFrame(1, desired, "a"))
	if res.Status != "applied" || res.Steps["dns"].Status != "skipped" {
		t.Fatalf("replay = %+v", res)
	}
	res = applyDNSFrame(t, cl2, singboxFrame(2, desired, "b"))
	if res.Status != "applied" || res.Steps["dns"].Status != "skipped" {
		t.Fatalf("non-DNS bump = %+v", res)
	}
	_, reloads, _, _ := mock.counts()
	if reloads != reloadsBefore {
		t.Fatalf("replay/unrelated bump must not reload DNS: %d -> %d", reloadsBefore, reloads)
	}
	if mock.installCountForTest() != 0 {
		t.Fatal("no installs expected")
	}
	if got, _, _, _ := drv.snapshot(); got != driverBefore+1 {
		t.Fatalf("only the bumped sing-box config should be applied, calls %d -> %d", driverBefore, got)
	}
	if rep2 := cl2.dnsCheckSnapshot(); rep2 != nil {
		t.Fatalf("a new connection without a result must not inherit one on a skipped DNS step: %+v", rep2)
	}

	// Same connection, unrelated bump: the existing result stays attached.
	// Sequence and measurements are unchanged; only the target version follows.
	before := cl.dnsCheckSnapshot()
	_, reloadsBefore, _, _ = mock.counts()
	res = applyDNSFrame(t, cl, singboxFrame(2, desired, "c"))
	if res.Status != "applied" || res.Steps["dns"].Status != "skipped" {
		t.Fatalf("unrelated bump on the first connection = %+v", res)
	}
	after := cl.dnsCheckSnapshot()
	if after == nil || after.Version != 2 || after.Seq != before.Seq || after.Kind != before.Kind || after.Method != before.Method ||
		after.Passed != before.Passed || after.ElapsedMS != before.ElapsedMS || after.Local != before.Local {
		t.Fatalf("result must follow an unrelated bump unchanged: before %+v after %+v", before, after)
	}
	if _, reloads, _, _ := mock.counts(); reloads != reloadsBefore {
		t.Fatal("re-associating a result must not reload")
	}

	// Downgrade: the Center Node no longer confirms dns_auto_v1. A standard
	// template must not be skipped just because the base digest matches.
	cl3 := newDNSTestClient(t, statePath, mock, drv)
	cl3.beginDNSSession(false)
	legacyBefore := mock.applyCallsForTest()
	res = applyDNSFrame(t, cl3, singboxFrame(3, desired, "b"))
	if res.Status != "applied" || mock.applyCallsForTest() != legacyBefore+1 {
		t.Fatalf("downgrade must apply the standard template via the legacy path: %+v (legacy calls %d->%d)", res, legacyBefore, mock.applyCallsForTest())
	}
	st = readState(t, statePath)
	if st.DNSMethod != dnsmgr.MethodStandard || st.DNSChoiceReason != dnsmgr.ChoiceLegacy || st.DNSSHA256 != desired.SHA256 || len(st.DNSOmittedOptions) != 0 {
		t.Fatalf("state after legacy apply = %+v", st)
	}
	if cl3.dnsCheckSnapshot() != nil {
		t.Fatal("legacy connections must not report dns_check")
	}
}

func TestClient_DNSCheckVersion(t *testing.T) {
	t.Run("failure_keeps_applied_version", func(t *testing.T) {
		dir := t.TempDir()
		statePath := filepath.Join(dir, "state.json")
		mock := newAutoDNSMock(dnsmgr.MethodStandard)
		drv := &mockDriver{}
		cl := newDNSTestClient(t, statePath, mock, drv)
		cl.beginDNSSession(true)
		desired := dnsTestDesired(dnsTestTemplate)
		if res := applyDNSFrame(t, cl, singboxFrame(1, desired, "a")); res.Status != "applied" {
			t.Fatalf("v1 = %+v", res)
		}
		driverBefore, _, _, _ := drv.snapshot()
		mock.amu.Lock()
		mock.failReason = dnsmgr.ReasonLocalFailed
		mock.amu.Unlock()
		res := applyDNSFrame(t, cl, singboxFrame(2, dnsTestDesired(dnsTestTemplate+"  verbosity: 2\n"), "b"))
		if res.Status != "rolled_back" || res.AppliedVersion != 1 || res.Steps["dns"].Status != "rolled_back" {
			t.Fatalf("v2 = %+v", res)
		}
		if strings.Contains(res.ErrorMessage, "server:") || !strings.Contains(res.ErrorMessage, dnsmgr.ReasonLocalFailed) {
			t.Fatalf("error must be a short safe reason: %q", res.ErrorMessage)
		}
		rep := cl.dnsCheckSnapshot()
		if rep == nil || rep.Version != 2 || rep.Kind != "apply" || rep.Reason != dnsmgr.ReasonLocalFailed || rep.Method != dnsmgr.MethodStandard {
			t.Fatalf("report = %+v", rep)
		}
		hb := cl.defaultTelemetry(t.Context())
		if hb.AppliedVersion != 1 {
			t.Fatalf("heartbeat applied = %d", hb.AppliedVersion)
		}
		if got, _, _, _ := drv.snapshot(); got != driverBefore {
			t.Fatalf("sing-box must not be applied after DNS failure: %d -> %d", driverBefore, got)
		}

		// The same failing target replayed within 30s reuses the failure.
		autoBefore, _, _, _ := mock.counts()
		seqBefore := rep.Seq
		res = applyDNSFrame(t, cl, singboxFrame(2, dnsTestDesired(dnsTestTemplate+"  verbosity: 2\n"), "b"))
		autoAfter, _, _, _ := mock.counts()
		if res.Status != "rolled_back" || autoAfter != autoBefore {
			t.Fatalf("replayed failure must be reused without a new attempt: %+v (calls %d->%d)", res, autoBefore, autoAfter)
		}
		if cl.dnsCheckSnapshot().Seq != seqBefore {
			t.Fatal("a reused failure must not refresh the report sequence")
		}

		// A later target that keeps the original DNS applies with the DNS step
		// skipped; the failure of v2 must not be relabelled as v3's result.
		mock.amu.Lock()
		mock.failReason = ""
		mock.amu.Unlock()
		res = applyDNSFrame(t, cl, singboxFrame(3, desired, "c"))
		if res.Status != "applied" || res.Steps["dns"].Status != "skipped" {
			t.Fatalf("v3 = %+v", res)
		}
		if r := cl.dnsCheckSnapshot(); r.Version != 2 || r.Reason == "" {
			t.Fatalf("a failure report must not follow a later bump: %+v", r)
		}
	})

	t.Run("state_write_failure_on_whole_machine_apply_is_not_green", func(t *testing.T) {
		dir := t.TempDir()
		statePath := filepath.Join(dir, "state.json")
		mock := newAutoDNSMock(dnsmgr.MethodStandard)
		cl := newDNSTestClient(t, statePath, mock, &mockDriver{})
		cl.beginDNSSession(true)
		blocker := filepath.Join(dir, "blocker")
		if err := os.WriteFile(blocker, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		cl.statePath = filepath.Join(blocker, "state.json")
		applyDNSFrame(t, cl, singboxFrame(1, dnsTestDesired(dnsTestTemplate), "a"))
		if r := cl.dnsCheckSnapshot(); r == nil || r.Reason != dnsmgr.ReasonStateWriteFailed {
			t.Fatalf("an unpersisted selection must not be reported green: %+v", r)
		}
	})

	blockState := func(t *testing.T, cl *Client) (restore func()) {
		t.Helper()
		orig := cl.statePath
		blocker := filepath.Join(filepath.Dir(orig), "blocker")
		if err := os.WriteFile(blocker, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		cl.statePath = filepath.Join(blocker, "state.json")
		return func() { cl.statePath = orig }
	}

	t.Run("unsaved_apply_report_does_not_follow_unrelated_bump", func(t *testing.T) {
		dir := t.TempDir()
		mock := newAutoDNSMock(dnsmgr.MethodStandard)
		cl := newDNSTestClient(t, filepath.Join(dir, "state.json"), mock, &mockDriver{})
		cl.beginDNSSession(true)
		applyDNSFrame(t, cl, singboxFrame(1, dnsTestDesired(dnsTestTemplate), "a"))
		unblock := blockState(t, cl)
		v2 := dnsTestDesired(dnsTestTemplate + "  verbosity: 2\n")
		applyDNSFrame(t, cl, singboxFrame(2, v2, "b"))
		failed := cl.dnsCheckSnapshot()
		if failed.Version != 2 || failed.Kind != "apply" || failed.Reason != dnsmgr.ReasonStateWriteFailed {
			t.Fatalf("unsaved apply report = %+v", failed)
		}
		unblock()
		res := applyDNSFrame(t, cl, singboxFrame(3, v2, "c"))
		if res.Status != "applied" || res.Steps["dns"].Status != "skipped" {
			t.Fatalf("v3 = %+v", res)
		}
		if r := cl.dnsCheckSnapshot(); r.Version != 2 || r.Seq != failed.Seq {
			t.Fatalf("a failed whole-machine apply result must not follow a later bump: %+v", r)
		}
	})

	t.Run("unrelated_bump_that_fails_to_save_does_not_relabel", func(t *testing.T) {
		dir := t.TempDir()
		mock := newAutoDNSMock(dnsmgr.MethodStandard)
		cl := newDNSTestClient(t, filepath.Join(dir, "state.json"), mock, &mockDriver{})
		cl.beginDNSSession(true)
		applyDNSFrame(t, cl, singboxFrame(1, dnsTestDesired(dnsTestTemplate), "a"))
		before := cl.dnsCheckSnapshot()
		blockState(t, cl)
		res := applyDNSFrame(t, cl, singboxFrame(2, dnsTestDesired(dnsTestTemplate), "b"))
		if res.Steps["dns"].Status != "skipped" {
			t.Fatalf("v2 = %+v", res)
		}
		if r := cl.dnsCheckSnapshot(); r.Version != 1 || r.Seq != before.Seq {
			t.Fatalf("a result must not follow a bump that could not be saved: %+v", r)
		}
	})

	t.Run("check_failure_follows_unrelated_bump", func(t *testing.T) {
		dir := t.TempDir()
		mock := newAutoDNSMock(dnsmgr.MethodStandard)
		cl := newDNSTestClient(t, filepath.Join(dir, "state.json"), mock, &mockDriver{})
		cl.beginDNSSession(true)
		applyDNSFrame(t, cl, singboxFrame(1, dnsTestDesired(dnsTestTemplate), "a"))
		mock.amu.Lock()
		mock.checkResult = dnsmgr.Check{Paths: dnsmgr.Paths{UDP: "ok", TCP: "ok"}, Reason: dnsmgr.ReasonLocalFailed,
			Local: dnsmgr.SampleResult{Status: "failed", Total: 2, Detail: "timeout"}}
		mock.amu.Unlock()
		cl.runDNSJob(t.Context(), dnsJob{kind: dnsKindCheck})
		failed := cl.dnsCheckSnapshot()
		if failed.Kind != "check" || failed.Reason != dnsmgr.ReasonLocalFailed || failed.Version != 1 {
			t.Fatalf("check failure = %+v", failed)
		}
		res := applyDNSFrame(t, cl, singboxFrame(2, dnsTestDesired(dnsTestTemplate), "b"))
		if res.Status != "applied" || res.Steps["dns"].Status != "skipped" {
			t.Fatalf("v2 = %+v", res)
		}
		r := cl.dnsCheckSnapshot()
		if r.Version != 2 || r.Seq != failed.Seq || r.Reason != dnsmgr.ReasonLocalFailed || r.Local != "failed" || r.Kind != "check" {
			t.Fatalf("a running failure of the method in use must stay visible after an unrelated bump: %+v", r)
		}
	})

	t.Run("first_failure_on_new_machine", func(t *testing.T) {
		dir := t.TempDir()
		mock := newAutoDNSMock(dnsmgr.MethodStandard)
		mock.failReason = dnsmgr.ReasonPathsFailed
		cl := newDNSTestClient(t, filepath.Join(dir, "state.json"), mock, &mockDriver{})
		cl.beginDNSSession(true)
		res := applyDNSFrame(t, cl, singboxFrame(1, dnsTestDesired(dnsTestTemplate), "a"))
		if res.Status != "rolled_back" || cl.getAppliedVersion() != 0 {
			t.Fatalf("first failure = %+v applied=%d", res, cl.getAppliedVersion())
		}
		rep := cl.dnsCheckSnapshot()
		if rep.Version != 1 || rep.Method != dnsmgr.MethodNone || rep.Reason != dnsmgr.ReasonPathsFailed {
			t.Fatalf("report = %+v", rep)
		}
	})

	t.Run("later_singbox_failure_restores_dns", func(t *testing.T) {
		dir := t.TempDir()
		statePath := filepath.Join(dir, "state.json")
		mock := newAutoDNSMock(dnsmgr.MethodStandard)
		drv := &mockDriver{}
		cl := newDNSTestClient(t, statePath, mock, drv)
		cl.beginDNSSession(true)
		if res := applyDNSFrame(t, cl, singboxFrame(1, dnsTestDesired(dnsTestTemplate), "a")); res.Status != "applied" {
			t.Fatalf("v1 = %+v", res)
		}
		before := readState(t, statePath)
		mock.amu.Lock()
		mock.method = dnsmgr.MethodTCPOnly
		mock.amu.Unlock()
		drv.mu.Lock()
		drv.applyErr = errors.New("sing-box check failed")
		drv.mu.Unlock()
		res := applyDNSFrame(t, cl, singboxFrame(2, dnsTestDesired(dnsTestTemplate+"  verbosity: 2\n"), "b"))
		if res.Status != "rolled_back" || res.Steps["dns"].Status != "rolled_back" {
			t.Fatalf("v2 = %+v", res)
		}
		_, _, restores, _ := mock.counts()
		if restores != 1 {
			t.Fatalf("DNS must be restored exactly once, got %d", restores)
		}
		after := readState(t, statePath)
		if after.DNSSHA256 != before.DNSSHA256 || after.DNSMethod != dnsmgr.MethodStandard || after.AppliedVersion != 1 {
			t.Fatalf("state changed after restore: %+v", after)
		}
		rep := cl.dnsCheckSnapshot()
		if rep.Version != 2 || rep.Method != dnsmgr.MethodStandard || rep.Reason == "" {
			t.Fatalf("report must show the kept method and a failure: %+v", rep)
		}
	})

	t.Run("restore_failure_marks_method_unknown", func(t *testing.T) {
		dir := t.TempDir()
		statePath := filepath.Join(dir, "state.json")
		mock := newAutoDNSMock(dnsmgr.MethodStandard)
		mock.restoreErr = errors.New("reload failed")
		drv := &mockDriver{applyErr: errors.New("boom")}
		cl := newDNSTestClient(t, statePath, mock, drv)
		cl.beginDNSSession(true)
		res := applyDNSFrame(t, cl, singboxFrame(1, dnsTestDesired(dnsTestTemplate), "a"))
		if res.Status != "rolled_back" || res.Steps["dns"].Status != "failed" {
			t.Fatalf("res = %+v", res)
		}
		if rep := cl.dnsCheckSnapshot(); rep.Method != dnsmgr.MethodUnknown || rep.Reason != dnsmgr.ReasonRollbackFailed {
			t.Fatalf("report = %+v", rep)
		}
		if st := readState(t, statePath); st.DNSMethod != dnsmgr.MethodUnknown {
			t.Fatalf("state must record unknown method: %+v", st)
		}
	})
}

func controlAck(t *testing.T, cl *Client, act protocol.ControlActionPayload) protocol.ControlAckPayload {
	t.Helper()
	cl.handleControlAction(t.Context(), act)
	for _, env := range drainEnvelopes(cl) {
		if env.Type == protocol.TypeControlAck {
			ack, err := protocol.DecodePayload[protocol.ControlAckPayload](env)
			if err != nil {
				t.Fatal(err)
			}
			return ack
		}
	}
	t.Fatal("no control.ack")
	return protocol.ControlAckPayload{}
}

func TestClient_DNSCheckLifecycle(t *testing.T) {
	setup := func(t *testing.T, method string) (*Client, *autoDNSMock, *mockDriver, string, context.Context) {
		t.Helper()
		dir := t.TempDir()
		statePath := filepath.Join(dir, "state.json")
		mock := newAutoDNSMock(method)
		drv := &mockDriver{}
		cl := newDNSTestClient(t, statePath, mock, drv)
		cl.dnsInitialDelay = time.Hour
		cl.dnsInterval = time.Hour
		cl.beginDNSSession(true)
		if res := applyDNSFrame(t, cl, singboxFrame(1, dnsTestDesired(dnsTestTemplate), "a")); res.Status != "applied" {
			t.Fatalf("v1 = %+v", res)
		}
		ctx, cancel := context.WithCancel(t.Context())
		var wg sync.WaitGroup
		wg.Add(1)
		go func() {
			defer wg.Done()
			cl.dnsCheckLoop(ctx)
		}()
		t.Cleanup(func() {
			cancel()
			wg.Wait()
		})
		return cl, mock, drv, statePath, ctx
	}

	t.Run("check_is_read_only_and_reported", func(t *testing.T) {
		cl, mock, drv, statePath, _ := setup(t, dnsmgr.MethodStandard)
		before := readState(t, statePath)
		seq := cl.dnsCheckSnapshot().Seq
		mock.amu.Lock()
		mock.checkResult = dnsmgr.Check{Paths: dnsmgr.Paths{UDP: "timeout", TCP: "ok"}, Reason: dnsmgr.ReasonLocalFailed,
			Local: dnsmgr.SampleResult{Status: "failed", Total: 2, Detail: "timeout"}}
		mock.amu.Unlock()
		ack := controlAck(t, cl, protocol.ControlActionPayload{RequestID: "r1", Action: protocol.DNSCheckAction})
		if !ack.Success {
			t.Fatalf("ack = %+v", ack)
		}
		waitCond(t, 2*time.Second, func() bool {
			r := cl.dnsCheckSnapshot()
			return r != nil && r.Kind == "check" && r.Seq > seq
		}, "check report")
		rep := cl.dnsCheckSnapshot()
		if rep.Method != dnsmgr.MethodStandard || rep.Local != "failed" || rep.Reason != dnsmgr.ReasonLocalFailed || rep.Version != 1 || rep.UDP != "timeout" {
			t.Fatalf("check report = %+v", rep)
		}
		auto, reloads, _, _ := mock.counts()
		if auto != 1 || reloads != 1 {
			t.Fatalf("a failing check must not reselect or reload: auto=%d reloads=%d", auto, reloads)
		}
		after := readState(t, statePath)
		if after.DNSMethod != before.DNSMethod || after.DNSSHA256 != before.DNSSHA256 {
			t.Fatal("a check must not change the method")
		}
		if c, _, _, _ := drv.snapshot(); c != 1 {
			t.Fatalf("a check must not touch sing-box, applyCalls=%d", c)
		}
	})

	t.Run("concurrent_requests_merge_or_are_rejected", func(t *testing.T) {
		cl, mock, _, _, _ := setup(t, dnsmgr.MethodStandard)
		block := make(chan struct{})
		mock.amu.Lock()
		mock.checkBlock = block
		mock.amu.Unlock()
		if ack := controlAck(t, cl, protocol.ControlActionPayload{RequestID: "c1", Action: protocol.DNSCheckAction}); !ack.Success {
			t.Fatalf("ack = %+v", ack)
		}
		waitCond(t, 2*time.Second, func() bool { _, _, _, c := mock.counts(); return c == 1 }, "check started")
		if ack := controlAck(t, cl, protocol.ControlActionPayload{RequestID: "c2", Action: protocol.DNSCheckAction}); !ack.Success {
			t.Fatalf("second check must be merged: %+v", ack)
		}
		ack := controlAck(t, cl, protocol.ControlActionPayload{RequestID: "a1", Action: protocol.DNSReapplyAction,
			Params: map[string]string{"expected_version": "1"}})
		if ack.Success {
			t.Fatalf("reapply while busy must be rejected: %+v", ack)
		}
		close(block)
		waitCond(t, 2*time.Second, func() bool { r := cl.dnsCheckSnapshot(); return r != nil && r.Kind == "check" }, "check done")
		time.Sleep(50 * time.Millisecond)
		if _, _, _, c := mock.counts(); c != 1 {
			t.Fatalf("merged requests must run once, got %d checks", c)
		}
	})

	t.Run("reapply_reselects_without_singbox_restart", func(t *testing.T) {
		cl, mock, drv, statePath, _ := setup(t, dnsmgr.MethodStandard)
		mock.amu.Lock()
		mock.method = dnsmgr.MethodTCPOnly
		mock.applied = []string{dnsmgr.OptionDiscardTimeout}
		mock.amu.Unlock()
		drvApply, _, _, _ := drv.snapshot()
		drvReload := drv.reloadCalls
		if ack := controlAck(t, cl, protocol.ControlActionPayload{RequestID: "r", Action: protocol.DNSReapplyAction,
			Params: map[string]string{"expected_version": "1"}}); !ack.Success {
			t.Fatalf("ack = %+v", ack)
		}
		waitCond(t, 2*time.Second, func() bool { r := cl.dnsCheckSnapshot(); return r != nil && r.Kind == "reapply" }, "reapply report")
		st := readState(t, statePath)
		if st.DNSMethod != dnsmgr.MethodTCPOnly || strings.Join(st.DNSAppliedOptions, ",") != dnsmgr.OptionDiscardTimeout || st.AppliedVersion != 1 {
			t.Fatalf("state after reapply = %+v", st)
		}
		mock.amu.Lock()
		lastPrev := mock.prevs[len(mock.prevs)-1]
		mock.amu.Unlock()
		if lastPrev.Managed() {
			t.Fatalf("explicit reapply must reselect (empty previous selection), got %+v", lastPrev)
		}
		if a, _, _, _ := drv.snapshot(); a != drvApply || drv.reloadCalls != drvReload {
			t.Fatal("reapply must not restart or reload sing-box")
		}
	})

	t.Run("reapply_requires_matching_version_and_no_params", func(t *testing.T) {
		cl, _, _, _, _ := setup(t, dnsmgr.MethodStandard)
		for _, p := range []map[string]string{nil, {"expected_version": "2"}, {"expected_version": "1", "target": "1.1.1.1"}} {
			if ack := controlAck(t, cl, protocol.ControlActionPayload{RequestID: "x", Action: protocol.DNSReapplyAction, Params: p}); ack.Success {
				t.Fatalf("params %v must be rejected", p)
			}
		}
		if ack := controlAck(t, cl, protocol.ControlActionPayload{RequestID: "y", Action: protocol.DNSCheckAction, Params: map[string]string{"domain": "x"}}); ack.Success {
			t.Fatal("check must not accept parameters")
		}
	})

	t.Run("reapply_state_write_failure_restores", func(t *testing.T) {
		cl, mock, _, statePath, _ := setup(t, dnsmgr.MethodStandard)
		before := readState(t, statePath)
		mock.amu.Lock()
		mock.method = dnsmgr.MethodTCPOnly
		mock.amu.Unlock()
		blocker := filepath.Join(filepath.Dir(statePath), "blocker")
		if err := os.WriteFile(blocker, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		cl.statePath = filepath.Join(blocker, "state.json")
		if ack := controlAck(t, cl, protocol.ControlActionPayload{RequestID: "r", Action: protocol.DNSReapplyAction,
			Params: map[string]string{"expected_version": "1"}}); !ack.Success {
			t.Fatalf("ack = %+v", ack)
		}
		waitCond(t, 2*time.Second, func() bool { r := cl.dnsCheckSnapshot(); return r != nil && r.Kind == "reapply" }, "reapply report")
		rep := cl.dnsCheckSnapshot()
		if rep.Reason != dnsmgr.ReasonStateWriteFailed || rep.Method != dnsmgr.MethodStandard {
			t.Fatalf("report = %+v", rep)
		}
		if _, _, restores, _ := mock.counts(); restores != 1 {
			t.Fatalf("expected disk restore, got %d", restores)
		}
		if sel := cl.dnsSelection(); sel.EffectiveSHA != before.DNSSHA256 || sel.Method != dnsmgr.MethodStandard {
			t.Fatalf("memory not restored: %+v", sel)
		}
	})

	t.Run("stale_result_after_reconnect_is_dropped", func(t *testing.T) {
		cl, mock, _, _, _ := setup(t, dnsmgr.MethodStandard)
		block := make(chan struct{})
		mock.amu.Lock()
		mock.checkBlock = block
		mock.checkIgnoresCtx = true
		mock.amu.Unlock()
		if ack := controlAck(t, cl, protocol.ControlActionPayload{RequestID: "c", Action: protocol.DNSCheckAction}); !ack.Success {
			t.Fatal(ack)
		}
		waitCond(t, 2*time.Second, func() bool { _, _, _, c := mock.counts(); return c == 1 }, "check started")
		cl.endDNSSession()
		cl.beginDNSSession(true)
		close(block)
		time.Sleep(100 * time.Millisecond)
		if r := cl.dnsCheckSnapshot(); r != nil {
			t.Fatalf("a result from the previous connection must be dropped: %+v", r)
		}
	})

	t.Run("check_success_does_not_hide_unapplied_failure", func(t *testing.T) {
		cl, mock, _, _, _ := setup(t, dnsmgr.MethodStandard)
		mock.amu.Lock()
		mock.failReason = dnsmgr.ReasonLocalFailed
		mock.amu.Unlock()
		applyDNSFrame(t, cl, singboxFrame(2, dnsTestDesired(dnsTestTemplate+"  verbosity: 2\n"), "b"))
		failed := cl.dnsCheckSnapshot()
		if failed.Version != 2 || failed.Reason == "" {
			t.Fatalf("failure report = %+v", failed)
		}
		if ack := controlAck(t, cl, protocol.ControlActionPayload{RequestID: "c", Action: protocol.DNSCheckAction}); !ack.Success {
			t.Fatal(ack)
		}
		waitCond(t, 2*time.Second, func() bool { _, _, _, c := mock.counts(); return c >= 1 }, "check ran")
		time.Sleep(50 * time.Millisecond)
		if r := cl.dnsCheckSnapshot(); r.Version != 2 || r.Reason == "" || r.Kind != "apply" {
			t.Fatalf("an in-use success must not replace the unapplied target failure: %+v", r)
		}
	})

	t.Run("system_mode_and_legacy_reject_actions", func(t *testing.T) {
		dir := t.TempDir()
		mock := newAutoDNSMock(dnsmgr.MethodStandard)
		cl := newDNSTestClient(t, filepath.Join(dir, "state.json"), mock, &mockDriver{})
		cl.beginDNSSession(true)
		applyDNSFrame(t, cl, singboxFrame(1, &protocol.DesiredDNS{Mode: "system"}, "a"))
		if ack := controlAck(t, cl, protocol.ControlActionPayload{RequestID: "c", Action: protocol.DNSCheckAction}); ack.Success {
			t.Fatal("system mode must reject check_dns")
		}
		cl.endDNSSession()
		cl.beginDNSSession(false)
		if ack := controlAck(t, cl, protocol.ControlActionPayload{RequestID: "c", Action: protocol.DNSCheckAction}); ack.Success {
			t.Fatal("legacy connection must reject check_dns")
		}
		if _, _, _, c := mock.counts(); c != 0 {
			t.Fatalf("no checks expected, got %d", c)
		}
	})

	t.Run("slow_apply_cancels_and_blocks_checks", func(t *testing.T) {
		cl, mock, _, _, ctx := setup(t, dnsmgr.MethodStandard)
		block := make(chan struct{})
		mock.amu.Lock()
		mock.block = block
		mock.amu.Unlock()
		done := make(chan struct{})
		go func() {
			defer close(done)
			cl.handleDesiredState(ctx, singboxFrame(2, dnsTestDesired(dnsTestTemplate+"  verbosity: 3\n"), "c"))
		}()
		waitCond(t, 2*time.Second, func() bool { a, _, _, _ := mock.counts(); return a == 2 }, "slow apply started")
		ack := controlAck(t, cl, protocol.ControlActionPayload{RequestID: "c", Action: protocol.DNSCheckAction})
		if ack.Success {
			time.Sleep(50 * time.Millisecond)
			if _, _, _, c := mock.counts(); c != 0 {
				t.Fatal("a check must not run while a whole-machine DNS apply is in progress")
			}
		}
		close(block)
		<-done
	})

	startBlockedReapply := func(t *testing.T, cl *Client, mock *autoDNSMock, successOnCancel bool) chan struct{} {
		t.Helper()
		release := make(chan struct{})
		started := make(chan struct{})
		mock.amu.Lock()
		mock.method = dnsmgr.MethodTCPOnly
		mock.blockNext = release
		mock.started = started
		mock.successOnCancel = successOnCancel
		mock.amu.Unlock()
		if ack := controlAck(t, cl, protocol.ControlActionPayload{RequestID: "re", Action: protocol.DNSReapplyAction,
			Params: map[string]string{"expected_version": "1"}}); !ack.Success {
			t.Fatalf("reapply ack = %+v", ack)
		}
		select {
		case <-started:
		case <-time.After(2 * time.Second):
			t.Fatal("reapply did not start")
		}
		return release
	}

	t.Run("whole_machine_apply_preempts_reapply", func(t *testing.T) {
		cl, mock, _, statePath, ctx := setup(t, dnsmgr.MethodStandard)
		before := readState(t, statePath)
		release := startBlockedReapply(t, cl, mock, false)
		defer close(release)
		done := make(chan struct{})
		go func() {
			defer close(done)
			cl.handleDesiredState(ctx, singboxFrame(2, dnsTestDesired(dnsTestTemplate), "z"))
		}()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Fatal("a whole-machine apply must not wait for a running reapply")
		}
		mock.amu.Lock()
		canceled := mock.canceledCalls
		prevs := append([]dnsmgr.Selection(nil), mock.prevs...)
		mock.amu.Unlock()
		if canceled != 1 {
			t.Fatalf("reapply must be cancelled (and roll back), canceled=%d", canceled)
		}
		last := prevs[len(prevs)-1]
		if last.EffectiveSHA != before.DNSSHA256 || last.Method != dnsmgr.MethodStandard {
			t.Fatalf("the whole-machine apply must start from the original selection, got %+v", last)
		}
		after := readState(t, statePath)
		if after.AppliedVersion != 2 || after.DNSSHA256 != before.DNSSHA256 || after.DNSMethod != dnsmgr.MethodStandard {
			t.Fatalf("state after preemption = %+v", after)
		}
		waitCond(t, time.Second, func() bool {
			cl.dnsMu.Lock()
			defer cl.dnsMu.Unlock()
			return cl.dnsJobKind == ""
		}, "worker idle")
		// The admin sees that the reapply was cancelled and the original method
		// is still in use; the unrelated target (DNS skipped) carries it along.
		r := cl.dnsCheckSnapshot()
		if r == nil || r.Kind != "reapply" || r.Reason != dnsReasonReapplyPreempted || r.Method != dnsmgr.MethodStandard ||
			r.Version != 2 || r.Standard != "" || r.TCPOnly != "" || r.UDP != "" || r.TCP != "" {
			t.Fatalf("a pre-empted reapply must be reported as cancelled with the kept method: %+v", r)
		}
	})

	t.Run("preempted_reapply_with_failed_rollback_reports_unknown", func(t *testing.T) {
		cl, mock, _, statePath, _ := setup(t, dnsmgr.MethodStandard)
		mock.amu.Lock()
		mock.rollbackErr = errors.New("restore failed")
		mock.amu.Unlock()
		release := startBlockedReapply(t, cl, mock, false)
		defer close(release)
		cl.invalidateDNSChecks()
		waitCond(t, 2*time.Second, func() bool { r := cl.dnsCheckSnapshot(); return r != nil && r.Kind == "reapply" }, "reapply report")
		r := cl.dnsCheckSnapshot()
		if r.Method != dnsmgr.MethodUnknown || r.Reason != dnsmgr.ReasonRollbackFailed {
			t.Fatalf("a cancelled reapply whose rollback failed must report the method as unknown: %+v", r)
		}
		if st := readState(t, statePath); st.DNSMethod != dnsmgr.MethodUnknown {
			t.Fatalf("state must record unknown method: %+v", st)
		}
	})

	t.Run("reapply_success_racing_cancel_is_restored", func(t *testing.T) {
		cl, mock, _, statePath, _ := setup(t, dnsmgr.MethodStandard)
		before := readState(t, statePath)
		release := startBlockedReapply(t, cl, mock, true)
		defer close(release)
		cl.invalidateDNSChecks()
		waitCond(t, 2*time.Second, func() bool { _, _, r, _ := mock.counts(); return r == 1 }, "restore after late success")
		waitCond(t, time.Second, func() bool {
			cl.dnsMu.Lock()
			defer cl.dnsMu.Unlock()
			return cl.dnsJobKind == ""
		}, "worker idle")
		after := readState(t, statePath)
		if after.DNSSHA256 != before.DNSSHA256 || after.DNSMethod != dnsmgr.MethodStandard {
			t.Fatalf("a cancelled reapply must not be persisted: %+v", after)
		}
		if sel := cl.dnsSelection(); sel.Method != dnsmgr.MethodStandard || sel.EffectiveSHA != before.DNSSHA256 {
			t.Fatalf("memory selection changed: %+v", sel)
		}
		if r := cl.dnsCheckSnapshot(); r.Kind != "reapply" || r.Reason != dnsReasonReapplyPreempted || r.Method != dnsmgr.MethodStandard || r.Version != 1 {
			t.Fatalf("a reapply undone after cancellation must be reported as cancelled: %+v", r)
		}
	})

	t.Run("reload_dns_preempts_a_running_check", func(t *testing.T) {
		cl, mock, _, _, _ := setup(t, dnsmgr.MethodStandard)
		block := make(chan struct{})
		defer close(block)
		mock.amu.Lock()
		mock.checkBlock = block
		mock.amu.Unlock()
		seq := cl.dnsCheckSnapshot().Seq
		if ack := controlAck(t, cl, protocol.ControlActionPayload{RequestID: "c", Action: protocol.DNSCheckAction}); !ack.Success {
			t.Fatalf("check ack = %+v", ack)
		}
		waitCond(t, 2*time.Second, func() bool { _, _, _, c := mock.counts(); return c == 1 }, "check started")
		start := time.Now()
		ack := controlAck(t, cl, protocol.ControlActionPayload{RequestID: "rl", Action: "reload_dns"})
		if !ack.Success || time.Since(start) > time.Second {
			t.Fatalf("reload_dns must not be refused because of a read-only check: %+v after %v", ack, time.Since(start))
		}
		if mock.reloadCallsForTest() != 1 {
			t.Fatalf("reload calls = %d", mock.reloadCallsForTest())
		}
		// The cancelled check is not reported; a fresh read-only check follows the reload.
		waitCond(t, 2*time.Second, func() bool { _, _, _, c := mock.counts(); return c == 2 }, "check after reload")
		if r := cl.dnsCheckSnapshot(); r.Seq != seq {
			t.Fatalf("a cancelled check must not publish: %+v", r)
		}
	})

	t.Run("check_cancelled_by_reload_never_publishes_partial_results", func(t *testing.T) {
		cl, mock, _, _, _ := setup(t, dnsmgr.MethodStandard)
		block := make(chan struct{})
		defer close(block)
		mock.amu.Lock()
		mock.checkBlock = block
		mock.checkPartialOnCancel = true
		mock.amu.Unlock()
		seq := cl.dnsCheckSnapshot().Seq
		if ack := controlAck(t, cl, protocol.ControlActionPayload{RequestID: "c", Action: protocol.DNSCheckAction}); !ack.Success {
			t.Fatalf("check ack = %+v", ack)
		}
		waitCond(t, 2*time.Second, func() bool { _, _, _, c := mock.counts(); return c == 1 }, "check started")
		if ack := controlAck(t, cl, protocol.ControlActionPayload{RequestID: "rl", Action: "reload_dns"}); !ack.Success {
			t.Fatalf("reload ack = %+v", ack)
		}
		// The follow-up check is blocked as well; only the cancelled one could have published.
		waitCond(t, 2*time.Second, func() bool { _, _, _, c := mock.counts(); return c == 2 }, "check after reload")
		if r := cl.dnsCheckSnapshot(); r.Seq != seq || r.UDP == "unchecked" {
			t.Fatalf("a check cancelled by reload_dns must not publish what it had done: %+v", r)
		}
	})

	t.Run("reload_dns_busy_when_check_does_not_stop", func(t *testing.T) {
		cl, mock, _, _, _ := setup(t, dnsmgr.MethodStandard)
		cl.dnsReloadYieldWait = 100 * time.Millisecond
		block := make(chan struct{})
		defer close(block)
		mock.amu.Lock()
		mock.checkBlock = block
		mock.checkIgnoresCtx = true
		mock.amu.Unlock()
		if ack := controlAck(t, cl, protocol.ControlActionPayload{RequestID: "c", Action: protocol.DNSCheckAction}); !ack.Success {
			t.Fatalf("check ack = %+v", ack)
		}
		waitCond(t, 2*time.Second, func() bool { _, _, _, c := mock.counts(); return c == 1 }, "check started")
		start := time.Now()
		ack := controlAck(t, cl, protocol.ControlActionPayload{RequestID: "rl", Action: "reload_dns"})
		if ack.Success || ack.Message != "dns busy" || time.Since(start) > time.Second {
			t.Fatalf("reload_dns must give up after the bounded wait: %+v after %v", ack, time.Since(start))
		}
		if mock.reloadCallsForTest() != 0 {
			t.Fatal("a refused reload must not run")
		}
	})

	t.Run("busy_dns_controls_answer_immediately", func(t *testing.T) {
		cl, mock, drv, _, _ := setup(t, dnsmgr.MethodStandard)
		release := startBlockedReapply(t, cl, mock, false)
		defer close(release)
		start := time.Now()
		ack := controlAck(t, cl, protocol.ControlActionPayload{RequestID: "rl", Action: "reload_dns"})
		if ack.Success || !strings.Contains(ack.Message, "busy") || time.Since(start) > 500*time.Millisecond {
			t.Fatalf("reload_dns while busy must be refused at once: %+v after %v", ack, time.Since(start))
		}
		if mock.reloadCallsForTest() != 0 {
			t.Fatal("a refused reload must not run")
		}
		start = time.Now()
		ack = controlAck(t, cl, protocol.ControlActionPayload{RequestID: "st", Action: "check_status"})
		if !ack.Success || time.Since(start) > 500*time.Millisecond {
			t.Fatalf("unrelated control must not wait for DNS work: %+v after %v", ack, time.Since(start))
		}
		cl.handleTrafficAck(protocol.TrafficAckPayload{ReportID: "none", Accepted: true})
		if c, _, _, _ := drv.snapshot(); c != 1 {
			t.Fatal("sing-box untouched")
		}
	})

	t.Run("queued_reapply_rechecks_expected_version", func(t *testing.T) {
		dir := t.TempDir()
		statePath := filepath.Join(dir, "state.json")
		mock := newAutoDNSMock(dnsmgr.MethodStandard)
		cl := newDNSTestClient(t, statePath, mock, &mockDriver{})
		cl.dnsInitialDelay = time.Hour
		cl.dnsInterval = time.Hour
		cl.beginDNSSession(true)
		applyDNSFrame(t, cl, singboxFrame(1, dnsTestDesired(dnsTestTemplate), "a"))
		if ack := controlAck(t, cl, protocol.ControlActionPayload{RequestID: "q", Action: protocol.DNSReapplyAction,
			Params: map[string]string{"expected_version": "1"}}); !ack.Success {
			t.Fatalf("ack = %+v", ack)
		}
		// The target moves on before the worker picks the job up.
		applyDNSFrame(t, cl, singboxFrame(2, dnsTestDesired(dnsTestTemplate), "b"))
		autoBefore, _, _, _ := mock.counts()
		ctx, cancel := context.WithCancel(t.Context())
		var wg sync.WaitGroup
		wg.Add(1)
		go func() { defer wg.Done(); cl.dnsCheckLoop(ctx) }()
		waitCond(t, 2*time.Second, func() bool {
			cl.dnsMu.Lock()
			defer cl.dnsMu.Unlock()
			return cl.dnsJobKind == ""
		}, "job consumed")
		cancel()
		wg.Wait()
		if auto, _, _, _ := mock.counts(); auto != autoBefore {
			t.Fatalf("a reapply for an outdated version must not run: ApplyAuto calls %d -> %d", autoBefore, auto)
		}
	})

	t.Run("heartbeat_carries_report_only_when_negotiated", func(t *testing.T) {
		cl, _, _, _, _ := setup(t, dnsmgr.MethodStandard)
		if hb := cl.telemetryWithDNS(t.Context()); hb.DNSCheck == nil || !hb.DNSAlive {
			t.Fatalf("heartbeat = %+v", hb)
		}
		cl.endDNSSession()
		cl.beginDNSSession(false)
		if hb := cl.telemetryWithDNS(t.Context()); hb.DNSCheck != nil {
			t.Fatal("legacy heartbeat must not carry dns_check")
		}
	})
}

func TestClient_DNSResultVisibility(t *testing.T) {
	newClient := func(t *testing.T, method string) (*Client, *autoDNSMock, string) {
		t.Helper()
		dir := t.TempDir()
		statePath := filepath.Join(dir, "state.json")
		mock := newAutoDNSMock(method)
		cl := newDNSTestClient(t, statePath, mock, &mockDriver{})
		cl.dnsInitialDelay = time.Hour
		cl.dnsInterval = time.Hour
		cl.beginDNSSession(true)
		return cl, mock, statePath
	}

	t.Run("check_keeps_last_candidate_trials_and_reason", func(t *testing.T) {
		cl, _, _ := newClient(t, dnsmgr.MethodTCPOnly)
		applyDNSFrame(t, cl, singboxFrame(1, dnsTestDesired(dnsTestTemplate), "a"))
		applied := cl.dnsCheckSnapshot()
		if applied.TCPOnly != "ok" || applied.ChoiceReason != dnsmgr.ChoiceUDPFailed {
			t.Fatalf("apply report = %+v", applied)
		}
		cl.runDNSJob(t.Context(), dnsJob{kind: dnsKindCheck})
		r := cl.dnsCheckSnapshot()
		if r.Kind != "check" || r.Seq <= applied.Seq {
			t.Fatalf("expected a new check result, got %+v", r)
		}
		if r.TCPOnly != "ok" || r.ChoiceReason != dnsmgr.ChoiceUDPFailed || r.Standard != applied.Standard {
			t.Fatalf("a read-only check must keep the last candidate trials and reason: %+v", r)
		}
	})

	t.Run("trials_not_carried_to_another_method", func(t *testing.T) {
		cl, mock, statePath := newClient(t, dnsmgr.MethodTCPOnly)
		applyDNSFrame(t, cl, singboxFrame(1, dnsTestDesired(dnsTestTemplate), "a"))
		// v2 switches to standard but cannot be saved: the method is in use,
		// the tcp_only trials of v1 no longer describe it.
		mock.amu.Lock()
		mock.method = dnsmgr.MethodStandard
		mock.amu.Unlock()
		blocker := filepath.Join(filepath.Dir(statePath), "blocker")
		if err := os.WriteFile(blocker, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		cl.statePath = filepath.Join(blocker, "state.json")
		applyDNSFrame(t, cl, singboxFrame(2, dnsTestDesired(dnsTestTemplate+"  verbosity: 2\n"), "b"))
		if r := cl.dnsCheckSnapshot(); r.Method != dnsmgr.MethodStandard || r.Reason != dnsmgr.ReasonStateWriteFailed {
			t.Fatalf("v2 report = %+v", r)
		}
		cl.runDNSJob(t.Context(), dnsJob{kind: dnsKindCheck})
		r := cl.dnsCheckSnapshot()
		if r.Kind != "check" || r.Method != dnsmgr.MethodStandard || r.Standard != "" || r.TCPOnly != "" {
			t.Fatalf("trials of another method must not be carried into a check: %+v", r)
		}
	})

	t.Run("trials_cleared_on_reconnect", func(t *testing.T) {
		cl, _, _ := newClient(t, dnsmgr.MethodTCPOnly)
		applyDNSFrame(t, cl, singboxFrame(1, dnsTestDesired(dnsTestTemplate), "a"))
		cl.endDNSSession()
		cl.beginDNSSession(true)
		cl.runDNSJob(t.Context(), dnsJob{kind: dnsKindCheck})
		r := cl.dnsCheckSnapshot()
		if r == nil || r.Kind != "check" || r.TCPOnly != "" || r.Standard != "" || r.ChoiceReason != dnsmgr.ChoiceUDPFailed {
			t.Fatalf("a new connection must not show the previous connection's trials: %+v", r)
		}
	})

	t.Run("failed_reapply_trials_not_carried", func(t *testing.T) {
		cl, mock, _ := newClient(t, dnsmgr.MethodStandard)
		applyDNSFrame(t, cl, singboxFrame(1, dnsTestDesired(dnsTestTemplate), "a"))
		mock.amu.Lock()
		mock.failReason = dnsmgr.ReasonLocalFailed
		mock.amu.Unlock()
		cl.runDNSJob(t.Context(), dnsJob{kind: dnsKindReapply, expectedVersion: 1})
		if r := cl.dnsCheckSnapshot(); r.Kind != "reapply" || r.Reason != dnsmgr.ReasonLocalFailed || r.TCPOnly != dnsmgr.ReasonLocalFailed {
			t.Fatalf("failed reapply report = %+v", r)
		}
		mock.amu.Lock()
		mock.failReason = ""
		mock.amu.Unlock()
		cl.runDNSJob(t.Context(), dnsJob{kind: dnsKindCheck})
		r := cl.dnsCheckSnapshot()
		if r.Kind != "check" || r.Method != dnsmgr.MethodStandard || r.ChoiceReason != dnsmgr.ChoiceUDPOK || r.Standard != "ok" || r.TCPOnly != "" {
			t.Fatalf("a check must carry the trials that produced the method in use, not the failed reapply's: %+v", r)
		}
	})

	t.Run("periodic_check_waits_after_an_apply_result", func(t *testing.T) {
		cl, mock, _ := newClient(t, dnsmgr.MethodStandard)
		cl.dnsInitialDelay = 20 * time.Millisecond
		cl.dnsInterval = 500 * time.Millisecond
		applyDNSFrame(t, cl, singboxFrame(1, dnsTestDesired(dnsTestTemplate), "a"))
		ctx, cancel := context.WithCancel(t.Context())
		var wg sync.WaitGroup
		wg.Add(1)
		go func() { defer wg.Done(); cl.dnsCheckLoop(ctx) }()
		defer func() { cancel(); wg.Wait() }()
		time.Sleep(200 * time.Millisecond)
		if _, _, _, c := mock.counts(); c != 0 {
			t.Fatalf("the first periodic check must not replace a fresh apply result before it is reported (checks=%d)", c)
		}
		if r := cl.dnsCheckSnapshot(); r.Kind != "apply" {
			t.Fatalf("apply result replaced: %+v", r)
		}
		waitCond(t, 3*time.Second, func() bool { _, _, _, c := mock.counts(); return c >= 1 }, "periodic check after the interval")
	})

	t.Run("upgraded_legacy_record_reports_legacy_reason", func(t *testing.T) {
		dir := t.TempDir()
		statePath := filepath.Join(dir, "state.json")
		sha := shaHex([]byte(dnsTestTemplate))
		if err := os.WriteFile(statePath, []byte(`{"machine_id":"m","applied_version":1,"singbox_sha256":"","dns_sha256":"`+sha+`"}`), 0o600); err != nil {
			t.Fatal(err)
		}
		mock := newAutoDNSMock(dnsmgr.MethodStandard)
		cl := newDNSTestClient(t, statePath, mock, &mockDriver{})
		cl.beginDNSSession(true)
		cl.runDNSJob(t.Context(), dnsJob{kind: dnsKindCheck})
		r := cl.dnsCheckSnapshot()
		if r == nil || r.Method != dnsmgr.MethodStandard || r.ChoiceReason != dnsmgr.ChoiceLegacy {
			t.Fatalf("an upgraded edge must report the kept standard method with reason legacy: %+v", r)
		}
	})

	t.Run("switch_to_system_replaces_old_result_once", func(t *testing.T) {
		cl, _, _ := newClient(t, dnsmgr.MethodStandard)
		applyDNSFrame(t, cl, singboxFrame(1, dnsTestDesired(dnsTestTemplate), "a"))
		applyDNSFrame(t, cl, singboxFrame(2, &protocol.DesiredDNS{Mode: "system"}, "a"))
		r := cl.dnsCheckSnapshot()
		if r == nil || r.Method != dnsmgr.MethodSystem || r.Version != 2 || r.UDP != "" || r.Local != "" || r.Standard != "" {
			t.Fatalf("system mode must replace the old Unbound result: %+v", r)
		}
		seq := r.Seq
		applyDNSFrame(t, cl, singboxFrame(3, &protocol.DesiredDNS{Mode: "system"}, "b"))
		if r := cl.dnsCheckSnapshot(); r.Seq != seq {
			t.Fatalf("staying in system mode must not publish new results: %+v", r)
		}
	})

	t.Run("system_after_first_failure_on_new_machine", func(t *testing.T) {
		cl, mock, _ := newClient(t, dnsmgr.MethodStandard)
		mock.failReason = dnsmgr.ReasonPathsFailed
		applyDNSFrame(t, cl, singboxFrame(1, dnsTestDesired(dnsTestTemplate), "a"))
		applyDNSFrame(t, cl, singboxFrame(2, &protocol.DesiredDNS{Mode: "system"}, "a"))
		if r := cl.dnsCheckSnapshot(); r.Method != dnsmgr.MethodSystem || r.Version != 2 || r.Reason != "" || r.UDP != "" {
			t.Fatalf("an earlier failure must not stay visible after switching to system DNS: %+v", r)
		}
	})
}

func TestClient_DNSAutoHandshakeWithoutWelcomeConfirmation(t *testing.T) {
	hub := newMockHub(t)
	mock := newAutoDNSMock(dnsmgr.MethodTCPOnly)
	drv := &mockDriver{}
	cl, err := NewClient(Config{
		ServerURL:         hub.url,
		MachineToken:      "tok-dns-handshake",
		StatePath:         filepath.Join(t.TempDir(), "state.json"),
		HeartbeatInterval: 50 * time.Millisecond,
		TrafficInterval:   5 * time.Second,
		ReconnectMin:      30 * time.Millisecond,
		ReconnectMax:      100 * time.Millisecond,
		Dialer:            hub.dialer(),
		DNS:               mock,
	}, drv)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	runDone := make(chan error, 1)
	go func() { runDone <- cl.Run(ctx) }()
	defer func() {
		cancel()
		<-runDone
	}()
	waitCond(t, 3*time.Second, func() bool { return len(hub.findEnvelopes(protocol.TypeHeartbeatTelemetry)) >= 2 }, "heartbeats")
	hello, err := protocol.DecodePayload[protocol.AuthHelloPayload](hub.findEnvelopes(protocol.TypeAuthHello)[0])
	if err != nil || !hello.DNSAutoV1 {
		t.Fatalf("hello must announce dns_auto_v1: %+v %v", hello, err)
	}
	// The mock Center Node (old release) does not echo the capability: the
	// delivered template goes through the standard path and no report is sent.
	desired := dnsTestDesired(dnsTestTemplate)
	hub.sendToLatest(t, protocol.TypeSyncDesiredState, singboxFrame(1, desired, "a"))
	waitCond(t, 3*time.Second, func() bool { return len(hub.findEnvelopes(protocol.TypeApplyResult)) >= 1 }, "apply.result")
	if auto, _, _, _ := mock.counts(); auto != 0 || mock.applyCallsForTest() != 1 {
		t.Fatalf("without welcome confirmation only the standard path may run: auto=%d legacy=%d", auto, mock.applyCallsForTest())
	}
	for _, env := range hub.findEnvelopes(protocol.TypeHeartbeatTelemetry) {
		if strings.Contains(string(env.Payload), "dns_check") {
			t.Fatalf("legacy center must not receive dns_check: %s", env.Payload)
		}
	}
}

func (m *mockDNSManager) applyCallsForTest() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.applyCalls
}

func (m *autoDNSMock) installCountForTest() int { return 0 }

func (m *mockDNSManager) reloadCallsForTest() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.reloadCalls
}

var _ = strconv.Itoa
