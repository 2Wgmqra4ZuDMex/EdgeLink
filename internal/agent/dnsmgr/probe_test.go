package dnsmgr

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"
)

type fakeDNSCall struct {
	network string
	addr    string
	name    string
	qtype   uint16
	rd      bool
	id      uint16
}

type fakeDNS struct {
	mu      sync.Mutex
	calls   []fakeDNSCall
	handler func(ctx context.Context, network, addr string, q *dns.Msg) (*dns.Msg, error)
}

func (f *fakeDNS) exchange(ctx context.Context, network, addr string, q *dns.Msg) (*dns.Msg, error) {
	f.mu.Lock()
	call := fakeDNSCall{network: network, addr: addr, rd: q.RecursionDesired, id: q.Id}
	if len(q.Question) == 1 {
		call.name = q.Question[0].Name
		call.qtype = q.Question[0].Qtype
	}
	f.calls = append(f.calls, call)
	h := f.handler
	f.mu.Unlock()
	return h(ctx, network, addr, q)
}

func (f *fakeDNS) snapshot() []fakeDNSCall {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]fakeDNSCall(nil), f.calls...)
}

func dnsReply(q *dns.Msg, rcode int, aa, ra bool, rrs ...dns.RR) *dns.Msg {
	r := new(dns.Msg)
	r.SetRcode(q, rcode)
	r.Authoritative = aa
	r.RecursionAvailable = ra
	r.Answer = append(r.Answer, rrs...)
	return r
}

func mustRR(t testing.TB, s string) dns.RR {
	t.Helper()
	rr, err := dns.NewRR(s)
	if err != nil {
		t.Fatalf("NewRR(%q): %v", s, err)
	}
	return rr
}

func soaFor(t testing.TB, zone string) dns.RR {
	return mustRR(t, zone+" 86400 IN SOA a.root-servers.net. nstld.verisign-grs.com. 2026121800 1800 900 604800 86400")
}

func authoritativeOK(t testing.TB, q *dns.Msg) *dns.Msg {
	return dnsReply(q, dns.RcodeSuccess, true, false, soaFor(t, q.Question[0].Name))
}

func blockUntilDone(ctx context.Context) (*dns.Msg, error) {
	<-ctx.Done()
	return nil, ctx.Err()
}

var errFakeTimeout = os.ErrDeadlineExceeded

func shrinkPathTimeouts(t *testing.T, attempt, total time.Duration) {
	t.Helper()
	prevAttempt, prevTotal := pathAttemptTimeout, pathTotalTimeout
	pathAttemptTimeout, pathTotalTimeout = attempt, total
	t.Cleanup(func() { pathAttemptTimeout, pathTotalTimeout = prevAttempt, prevTotal })
}

func TestDNSPaths(t *testing.T) {
	isAuthTarget := func(addr string) bool {
		for _, s := range append(append([]string(nil), rootServerAddrs...), comServerAddrs...) {
			if s == addr {
				return true
			}
		}
		return false
	}

	cases := []struct {
		name    string
		handler func(t *testing.T) func(ctx context.Context, network, addr string, q *dns.Msg) (*dns.Msg, error)
		want    Paths
	}{
		{
			// California: UDP to root/TLD silently dropped, TCP works, public resolvers answer UDP.
			name: "udp_blocked_tcp_ok_public_resolver_ignored",
			handler: func(t *testing.T) func(context.Context, string, string, *dns.Msg) (*dns.Msg, error) {
				return func(ctx context.Context, network, addr string, q *dns.Msg) (*dns.Msg, error) {
					if !isAuthTarget(addr) {
						return dnsReply(q, dns.RcodeSuccess, false, true, mustRR(t, "example.com. 60 IN A 1.2.3.4")), nil
					}
					if network == "udp" {
						return nil, errFakeTimeout
					}
					return authoritativeOK(t, q), nil
				}
			},
			want: Paths{UDP: ResultTimeout, TCP: ResultOK},
		},
		{
			name: "london_both_ok",
			handler: func(t *testing.T) func(context.Context, string, string, *dns.Msg) (*dns.Msg, error) {
				return func(_ context.Context, _ string, _ string, q *dns.Msg) (*dns.Msg, error) {
					return authoritativeOK(t, q), nil
				}
			},
			want: Paths{UDP: ResultOK, TCP: ResultOK},
		},
		{
			name: "reverse_udp_ok_tcp_refused",
			handler: func(t *testing.T) func(context.Context, string, string, *dns.Msg) (*dns.Msg, error) {
				return func(_ context.Context, network, _ string, q *dns.Msg) (*dns.Msg, error) {
					if network == "tcp" {
						return nil, &net.OpError{Op: "dial", Net: "tcp", Err: errors.New("connection refused")}
					}
					return authoritativeOK(t, q), nil
				}
			},
			want: Paths{UDP: ResultOK, TCP: ResultNetworkError},
		},
		{
			name: "both_fail",
			handler: func(t *testing.T) func(context.Context, string, string, *dns.Msg) (*dns.Msg, error) {
				return func(context.Context, string, string, *dns.Msg) (*dns.Msg, error) {
					return nil, errFakeTimeout
				}
			},
			want: Paths{UDP: ResultTimeout, TCP: ResultTimeout},
		},
		{
			name: "root_only",
			handler: func(t *testing.T) func(context.Context, string, string, *dns.Msg) (*dns.Msg, error) {
				return func(_ context.Context, _ string, _ string, q *dns.Msg) (*dns.Msg, error) {
					if q.Question[0].Name == "com." {
						return dnsReply(q, dns.RcodeServerFailure, false, false), nil
					}
					return authoritativeOK(t, q), nil
				}
			},
			want: Paths{UDP: ResultServfail, TCP: ResultServfail},
		},
		{
			name: "first_server_fails_second_answers",
			handler: func(t *testing.T) func(context.Context, string, string, *dns.Msg) (*dns.Msg, error) {
				return func(_ context.Context, _ string, addr string, q *dns.Msg) (*dns.Msg, error) {
					if addr == rootServerAddrs[0] || addr == comServerAddrs[0] {
						return nil, errFakeTimeout
					}
					return authoritativeOK(t, q), nil
				}
			},
			want: Paths{UDP: ResultOK, TCP: ResultOK},
		},
		{
			name: "non_authoritative_answer_rejected",
			handler: func(t *testing.T) func(context.Context, string, string, *dns.Msg) (*dns.Msg, error) {
				return func(_ context.Context, _ string, _ string, q *dns.Msg) (*dns.Msg, error) {
					return dnsReply(q, dns.RcodeSuccess, false, true, soaFor(t, q.Question[0].Name)), nil
				}
			},
			want: Paths{UDP: ResultInvalidReply, TCP: ResultInvalidReply},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := &fakeDNS{handler: tc.handler(t)}
			got := checkPaths(context.Background(), f.exchange)
			if got != tc.want {
				t.Fatalf("checkPaths = %+v, want %+v", got, tc.want)
			}
			calls := f.snapshot()
			sent := map[string]bool{}
			for _, c := range calls {
				if !isAuthTarget(c.addr) {
					t.Fatalf("path check queried non-authoritative target %s", c.addr)
				}
				if c.rd {
					t.Fatalf("authoritative path query must use RD=0: %+v", c)
				}
				if c.qtype != dns.TypeSOA {
					t.Fatalf("authoritative path query must ask SOA: %+v", c)
				}
				sent[c.network+" "+c.name] = true
			}
			if !sent["udp ."] || !sent["tcp ."] {
				t.Fatalf("both transports must send root questions, calls=%+v", calls)
			}
			if tc.want.UDP == ResultOK && !sent["udp com."] {
				t.Fatalf("udp path must also query com., calls=%+v", calls)
			}
			if tc.want.TCP == ResultOK && !sent["tcp com."] {
				t.Fatalf("tcp path must also query com., calls=%+v", calls)
			}
		})
	}

	t.Run("total_budget_and_parallel_paths", func(t *testing.T) {
		shrinkPathTimeouts(t, 150*time.Millisecond, 400*time.Millisecond)
		f := &fakeDNS{handler: func(ctx context.Context, _ string, _ string, _ *dns.Msg) (*dns.Msg, error) {
			return blockUntilDone(ctx)
		}}
		start := time.Now()
		got := checkPaths(context.Background(), f.exchange)
		elapsed := time.Since(start)
		if got != (Paths{UDP: ResultTimeout, TCP: ResultTimeout}) {
			t.Fatalf("checkPaths = %+v, want both timeout", got)
		}
		// Sequential paths would need 2x the budget; parallel paths finish within one budget.
		if elapsed > 700*time.Millisecond {
			t.Fatalf("checkPaths took %v, want <= total budget (parallel, capped)", elapsed)
		}
	})

	t.Run("parent_cancel_is_unchecked", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		f := &fakeDNS{handler: func(ctx context.Context, _ string, _ string, _ *dns.Msg) (*dns.Msg, error) {
			cancel()
			return blockUntilDone(ctx)
		}}
		got := checkPaths(ctx, f.exchange)
		if got != (Paths{UDP: ResultUnchecked, TCP: ResultUnchecked}) {
			t.Fatalf("checkPaths after cancel = %+v, want unchecked", got)
		}
	})
}

func TestDNSAnswers(t *testing.T) {
	newQ := func(name string, qtype uint16, rd bool) *dns.Msg {
		return newQuestion(name, qtype, rd)
	}

	t.Run("authoritative", func(t *testing.T) {
		cases := []struct {
			name string
			mk   func(q *dns.Msg) *dns.Msg
			want string
		}{
			{"ok", func(q *dns.Msg) *dns.Msg { return authoritativeOK(t, q) }, ResultOK},
			{"no_aa", func(q *dns.Msg) *dns.Msg {
				return dnsReply(q, dns.RcodeSuccess, false, false, soaFor(t, "."))
			}, ResultInvalidReply},
			{"wrong_owner", func(q *dns.Msg) *dns.Msg {
				return dnsReply(q, dns.RcodeSuccess, true, false, soaFor(t, "net."))
			}, ResultNoAnswer},
			{"empty", func(q *dns.Msg) *dns.Msg { return dnsReply(q, dns.RcodeSuccess, true, false) }, ResultNoData},
			{"id_mismatch", func(q *dns.Msg) *dns.Msg {
				r := authoritativeOK(t, q)
				r.Id++
				return r
			}, ResultInvalidReply},
			{"not_response", func(q *dns.Msg) *dns.Msg {
				r := authoritativeOK(t, q)
				r.Response = false
				return r
			}, ResultInvalidReply},
			{"opcode", func(q *dns.Msg) *dns.Msg {
				r := authoritativeOK(t, q)
				r.Opcode = dns.OpcodeNotify
				return r
			}, ResultInvalidReply},
			{"truncated", func(q *dns.Msg) *dns.Msg {
				r := authoritativeOK(t, q)
				r.Truncated = true
				return r
			}, ResultTruncated},
			{"servfail", func(q *dns.Msg) *dns.Msg { return dnsReply(q, dns.RcodeServerFailure, true, false) }, ResultServfail},
			{"refused", func(q *dns.Msg) *dns.Msg { return dnsReply(q, dns.RcodeRefused, false, false) }, ResultRefused},
			{"nxdomain", func(q *dns.Msg) *dns.Msg { return dnsReply(q, dns.RcodeNameError, true, false) }, ResultNXDomain},
			{"nil", func(*dns.Msg) *dns.Msg { return nil }, ResultInvalidReply},
		}
		for _, tc := range cases {
			q := newQ(".", dns.TypeSOA, false)
			if got := authoritativeResult(q, tc.mk(q)); got != tc.want {
				t.Errorf("%s: authoritativeResult = %q, want %q", tc.name, got, tc.want)
			}
		}
	})

	t.Run("local", func(t *testing.T) {
		cases := []struct {
			name  string
			qname string
			qtype uint16
			mk    func(q *dns.Msg) *dns.Msg
			want  string
		}{
			{"public_a", "example.com.", dns.TypeA, func(q *dns.Msg) *dns.Msg {
				return dnsReply(q, dns.RcodeSuccess, false, true, mustRR(t, "example.com. 60 IN A 1.2.3.4"))
			}, ResultOK},
			{"case_insensitive_owner", "example.com.", dns.TypeA, func(q *dns.Msg) *dns.Msg {
				return dnsReply(q, dns.RcodeSuccess, false, true, mustRR(t, "EXAMPLE.com. 60 IN A 1.2.3.4"))
			}, ResultOK},
			{"cname_chain", "www.debian.org.", dns.TypeA, func(q *dns.Msg) *dns.Msg {
				return dnsReply(q, dns.RcodeSuccess, false, true,
					mustRR(t, "www.debian.org. 60 IN CNAME a.cdn.example.net."),
					mustRR(t, "a.cdn.example.net. 60 IN CNAME b.cdn.example.net."),
					mustRR(t, "b.cdn.example.net. 60 IN A 5.6.7.8"))
			}, ResultOK},
			{"broken_cname_chain", "www.debian.org.", dns.TypeA, func(q *dns.Msg) *dns.Msg {
				return dnsReply(q, dns.RcodeSuccess, false, true,
					mustRR(t, "www.debian.org. 60 IN CNAME a.cdn.example.net."),
					mustRR(t, "other.example.net. 60 IN A 5.6.7.8"))
			}, ResultNoAnswer},
			{"cname_loop", "example.com.", dns.TypeA, func(q *dns.Msg) *dns.Msg {
				return dnsReply(q, dns.RcodeSuccess, false, true,
					mustRR(t, "example.com. 60 IN CNAME loop.example.net."),
					mustRR(t, "loop.example.net. 60 IN CNAME example.com."))
			}, ResultNoAnswer},
			{"unrelated_name", "example.com.", dns.TypeA, func(q *dns.Msg) *dns.Msg {
				return dnsReply(q, dns.RcodeSuccess, false, true, mustRR(t, "evil.example. 60 IN A 1.2.3.4"))
			}, ResultNoAnswer},
			{"private_a", "example.com.", dns.TypeA, func(q *dns.Msg) *dns.Msg {
				return dnsReply(q, dns.RcodeSuccess, false, true, mustRR(t, "example.com. 60 IN A 10.0.0.1"))
			}, ResultNoAnswer},
			{"loopback_a", "example.com.", dns.TypeA, func(q *dns.Msg) *dns.Msg {
				return dnsReply(q, dns.RcodeSuccess, false, true, mustRR(t, "example.com. 60 IN A 127.0.0.1"))
			}, ResultNoAnswer},
			{"test_net_a", "example.com.", dns.TypeA, func(q *dns.Msg) *dns.Msg {
				return dnsReply(q, dns.RcodeSuccess, false, true,
					mustRR(t, "example.com. 60 IN A 192.0.2.1"),
					mustRR(t, "example.com. 60 IN A 0.0.0.0"),
					mustRR(t, "example.com. 60 IN A 169.254.1.1"),
					mustRR(t, "example.com. 60 IN A 100.64.0.1"))
			}, ResultNoAnswer},
			{"mixed_private_and_public", "example.com.", dns.TypeA, func(q *dns.Msg) *dns.Msg {
				return dnsReply(q, dns.RcodeSuccess, false, true,
					mustRR(t, "example.com. 60 IN A 10.0.0.1"),
					mustRR(t, "example.com. 60 IN A 1.2.3.4"))
			}, ResultOK},
			{"no_ra", "example.com.", dns.TypeA, func(q *dns.Msg) *dns.Msg {
				return dnsReply(q, dns.RcodeSuccess, false, false, mustRR(t, "example.com. 60 IN A 1.2.3.4"))
			}, ResultInvalidReply},
			{"nodata", "example.com.", dns.TypeA, func(q *dns.Msg) *dns.Msg {
				return dnsReply(q, dns.RcodeSuccess, false, true)
			}, ResultNoData},
			{"servfail", "example.com.", dns.TypeA, func(q *dns.Msg) *dns.Msg {
				return dnsReply(q, dns.RcodeServerFailure, false, true)
			}, ResultServfail},
			{"refused", "example.com.", dns.TypeA, func(q *dns.Msg) *dns.Msg {
				return dnsReply(q, dns.RcodeRefused, false, true)
			}, ResultRefused},
			{"nxdomain", "example.com.", dns.TypeA, func(q *dns.Msg) *dns.Msg {
				return dnsReply(q, dns.RcodeNameError, false, true)
			}, ResultNXDomain},
			{"question_mismatch", "example.com.", dns.TypeA, func(q *dns.Msg) *dns.Msg {
				r := dnsReply(q, dns.RcodeSuccess, false, true, mustRR(t, "example.com. 60 IN A 1.2.3.4"))
				r.Question[0].Name = "example.org."
				return r
			}, ResultInvalidReply},
			{"qtype_mismatch", "example.com.", dns.TypeA, func(q *dns.Msg) *dns.Msg {
				r := dnsReply(q, dns.RcodeSuccess, false, true, mustRR(t, "example.com. 60 IN A 1.2.3.4"))
				r.Question[0].Qtype = dns.TypeAAAA
				return r
			}, ResultInvalidReply},
			{"qclass_mismatch", "example.com.", dns.TypeA, func(q *dns.Msg) *dns.Msg {
				r := dnsReply(q, dns.RcodeSuccess, false, true, mustRR(t, "example.com. 60 IN A 1.2.3.4"))
				r.Question[0].Qclass = dns.ClassCHAOS
				return r
			}, ResultInvalidReply},
			{"two_questions", "example.com.", dns.TypeA, func(q *dns.Msg) *dns.Msg {
				r := dnsReply(q, dns.RcodeSuccess, false, true, mustRR(t, "example.com. 60 IN A 1.2.3.4"))
				r.Question = append(r.Question, r.Question[0])
				return r
			}, ResultInvalidReply},
			{"aaaa_ok", "example.com.", dns.TypeAAAA, func(q *dns.Msg) *dns.Msg {
				return dnsReply(q, dns.RcodeSuccess, false, true, mustRR(t, "example.com. 60 IN AAAA 2606:4700::1"))
			}, ResultOK},
			{"aaaa_nodata", "example.com.", dns.TypeAAAA, func(q *dns.Msg) *dns.Msg {
				r := dnsReply(q, dns.RcodeSuccess, false, true)
				r.Ns = append(r.Ns, soaFor(t, "example.com."))
				return r
			}, ResultNoData},
		}
		for _, tc := range cases {
			q := newQ(tc.qname, tc.qtype, true)
			if got := localAnswerResult(q, tc.mk(q)); got != tc.want {
				t.Errorf("%s: localAnswerResult = %q, want %q", tc.name, got, tc.want)
			}
		}
	})
}

type fakeClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.now = c.now.Add(d)
	c.mu.Unlock()
}

func localOK(t testing.TB, q *dns.Msg) *dns.Msg {
	name := q.Question[0].Name
	if q.Question[0].Qtype == dns.TypeAAAA {
		return dnsReply(q, dns.RcodeSuccess, false, true, mustRR(t, name+" 60 IN AAAA 2606:4700::1"))
	}
	return dnsReply(q, dns.RcodeSuccess, false, true, mustRR(t, name+" 60 IN A 1.2.3.4"))
}

func TestDNSLocalUDPRequired(t *testing.T) {
	const local = "127.0.0.1:53"
	names := localSampleSets[0]

	run := func(t *testing.T, opts localProbeOptions, f *fakeDNS) SampleResult {
		t.Helper()
		return checkLocalWith(context.Background(), f.exchange, local, names, opts)
	}
	realOpts := func(total time.Duration) localProbeOptions {
		return localProbeOptions{total: total, slow: defaultLocalSlow, now: time.Now}
	}

	t.Run("parallel_single_udp_per_family", func(t *testing.T) {
		var arrived sync.WaitGroup
		arrived.Add(4)
		f := &fakeDNS{handler: func(_ context.Context, _ string, _ string, q *dns.Msg) (*dns.Msg, error) {
			arrived.Done()
			done := make(chan struct{})
			go func() { arrived.Wait(); close(done) }()
			select {
			case <-done:
			case <-time.After(2 * time.Second):
				return nil, errors.New("queries were not sent in parallel")
			}
			return localOK(t, q), nil
		}}
		got := run(t, realOpts(5*time.Second), f)
		if got.Status != SampleOK || got.Passed != 2 || got.Total != 2 || got.Detail != "" {
			t.Fatalf("result = %+v, want ok 2/2", got)
		}
		calls := f.snapshot()
		if len(calls) != 4 {
			t.Fatalf("expected exactly 4 UDP questions, got %+v", calls)
		}
		seen := map[string]int{}
		ids := map[uint16]bool{}
		for _, c := range calls {
			if c.network != "udp" || c.addr != local || !c.rd {
				t.Fatalf("local probe must be RD=1 UDP to %s: %+v", local, c)
			}
			seen[c.name+dns.TypeToString[c.qtype]]++
			ids[c.id] = true
		}
		for _, n := range names {
			if seen[n+"A"] != 1 || seen[n+"AAAA"] != 1 {
				t.Fatalf("expected one A and one AAAA for %s, got %v", n, seen)
			}
		}
		if len(ids) != 4 {
			t.Fatalf("expected independent IDs per question, got %v", ids)
		}
	})

	t.Run("silent_timeout_no_retry_no_tcp", func(t *testing.T) {
		f := &fakeDNS{handler: func(ctx context.Context, _ string, _ string, q *dns.Msg) (*dns.Msg, error) {
			if q.Question[0].Name == names[1] {
				return blockUntilDone(ctx)
			}
			return localOK(t, q), nil
		}}
		got := run(t, realOpts(300*time.Millisecond), f)
		if got.Status != SampleOK || got.Passed != 1 || !strings.Contains(got.Detail, ResultTimeout) {
			t.Fatalf("result = %+v, want ok 1/2 with timeout detail", got)
		}
		for _, c := range f.snapshot() {
			if c.network != "udp" {
				t.Fatalf("silent UDP must not fall back to TCP: %+v", c)
			}
		}
		if n := len(f.snapshot()); n != 4 {
			t.Fatalf("silent UDP must not be resent, got %d questions", n)
		}
	})

	t.Run("truncated_retries_same_type_over_tcp_once", func(t *testing.T) {
		f := &fakeDNS{handler: func(_ context.Context, network string, _ string, q *dns.Msg) (*dns.Msg, error) {
			if network == "udp" && q.Question[0].Name == names[0] && q.Question[0].Qtype == dns.TypeA {
				r := dnsReply(q, dns.RcodeSuccess, false, true, mustRR(t, names[0]+" 60 IN A 10.9.9.9"))
				r.Truncated = true
				return r, nil
			}
			return localOK(t, q), nil
		}}
		got := run(t, realOpts(2*time.Second), f)
		if got.Status != SampleOK || got.Passed != 2 {
			t.Fatalf("result = %+v, want 2/2 after TC fallback", got)
		}
		var tcp []fakeDNSCall
		for _, c := range f.snapshot() {
			if c.network == "tcp" {
				tcp = append(tcp, c)
			}
		}
		if len(tcp) != 1 || tcp[0].name != names[0] || tcp[0].qtype != dns.TypeA || tcp[0].addr != local {
			t.Fatalf("expected exactly one same-type TCP retry to %s, got %+v", local, tcp)
		}
	})

	t.Run("non_truncated_failures_never_fall_back_to_tcp", func(t *testing.T) {
		for _, rcode := range []int{dns.RcodeServerFailure, dns.RcodeRefused, dns.RcodeNameError} {
			f := &fakeDNS{handler: func(_ context.Context, _ string, _ string, q *dns.Msg) (*dns.Msg, error) {
				if q.Question[0].Qtype == dns.TypeA {
					return dnsReply(q, rcode, false, true), nil
				}
				return localOK(t, q), nil
			}}
			got := run(t, realOpts(2*time.Second), f)
			if got.Status != SampleFailed {
				t.Fatalf("rcode %d: result = %+v", rcode, got)
			}
			for _, c := range f.snapshot() {
				if c.network == "tcp" {
					t.Fatalf("rcode %d must not trigger a TCP retry (only TC does): %+v", rcode, c)
				}
			}
		}
		f := &fakeDNS{handler: func(_ context.Context, _ string, _ string, q *dns.Msg) (*dns.Msg, error) {
			return dnsReply(q, dns.RcodeSuccess, false, true), nil
		}}
		run(t, realOpts(2*time.Second), f)
		for _, c := range f.snapshot() {
			if c.network == "tcp" {
				t.Fatalf("NODATA must not trigger a TCP retry: %+v", c)
			}
		}
	})

	t.Run("truncated_tcp_reply_is_not_accepted", func(t *testing.T) {
		f := &fakeDNS{handler: func(_ context.Context, _ string, _ string, q *dns.Msg) (*dns.Msg, error) {
			r := localOK(t, q)
			if q.Question[0].Qtype == dns.TypeA {
				r.Truncated = true
			}
			return r, nil
		}}
		got := run(t, realOpts(2*time.Second), f)
		if got.Status != SampleFailed || got.Passed != 0 || !strings.Contains(got.Detail, ResultTruncated) {
			t.Fatalf("result = %+v, want failed with truncated", got)
		}
	})

	t.Run("shared_deadline", func(t *testing.T) {
		f := &fakeDNS{handler: func(ctx context.Context, network string, _ string, q *dns.Msg) (*dns.Msg, error) {
			if network == "udp" && q.Question[0].Qtype == dns.TypeA {
				r := localOK(t, q)
				r.Truncated = true
				time.Sleep(150 * time.Millisecond)
				return r, nil
			}
			return blockUntilDone(ctx)
		}}
		start := time.Now()
		got := run(t, realOpts(300*time.Millisecond), f)
		elapsed := time.Since(start)
		if got.Status != SampleFailed || got.Passed != 0 {
			t.Fatalf("result = %+v, want failed", got)
		}
		if elapsed > 600*time.Millisecond {
			t.Fatalf("TCP fallback must use the remaining shared budget, took %v", elapsed)
		}
	})

	t.Run("parent_cancel_is_unchecked", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		f := &fakeDNS{handler: func(ctx context.Context, _ string, _ string, _ *dns.Msg) (*dns.Msg, error) {
			cancel()
			return blockUntilDone(ctx)
		}}
		got := checkLocalWith(ctx, f.exchange, local, names, realOpts(5*time.Second))
		if got.Status != SampleUnchecked {
			t.Fatalf("result = %+v, want unchecked on parent cancel", got)
		}
	})

	t.Run("slow_a_counts_and_is_flagged", func(t *testing.T) {
		clock := &fakeClock{now: time.Unix(1_800_000_000, 0)}
		f := &fakeDNS{handler: func(_ context.Context, _ string, _ string, q *dns.Msg) (*dns.Msg, error) {
			if q.Question[0].Name == names[0] && q.Question[0].Qtype == dns.TypeA {
				clock.Advance(7600 * time.Millisecond)
			}
			return localOK(t, q), nil
		}}
		got := run(t, localProbeOptions{total: 10 * time.Second, slow: defaultLocalSlow, now: clock.Now}, f)
		if got.Status != SampleOK || got.Passed != 2 || got.ElapsedMS < 7600 || !strings.Contains(got.Detail, "slow") {
			t.Fatalf("result = %+v, want 2/2 slow with elapsed >= 7600ms", got)
		}
	})

	t.Run("aaaa_nodata_is_normal", func(t *testing.T) {
		f := &fakeDNS{handler: func(_ context.Context, _ string, _ string, q *dns.Msg) (*dns.Msg, error) {
			if q.Question[0].Qtype == dns.TypeAAAA {
				return dnsReply(q, dns.RcodeSuccess, false, true), nil
			}
			return localOK(t, q), nil
		}}
		got := run(t, realOpts(2*time.Second), f)
		if got.Status != SampleOK || got.Passed != 2 || got.Detail != "" {
			t.Fatalf("result = %+v, want clean 2/2", got)
		}
	})

	t.Run("aaaa_silent_a_ok_waits_for_pair", func(t *testing.T) {
		f := &fakeDNS{handler: func(ctx context.Context, _ string, _ string, q *dns.Msg) (*dns.Msg, error) {
			if q.Question[0].Qtype == dns.TypeAAAA {
				return blockUntilDone(ctx)
			}
			return localOK(t, q), nil
		}}
		got := run(t, realOpts(250*time.Millisecond), f)
		if got.Status != SampleOK || got.Passed != 2 || !strings.Contains(got.Detail, "aaaa_timeout") {
			t.Fatalf("result = %+v, want 2/2 with aaaa_timeout", got)
		}
		if got.ElapsedMS < 200 {
			t.Fatalf("elapsed must include the AAAA wait until the deadline, got %dms", got.ElapsedMS)
		}
	})

	t.Run("only_aaaa_succeeds_fails", func(t *testing.T) {
		f := &fakeDNS{handler: func(_ context.Context, _ string, _ string, q *dns.Msg) (*dns.Msg, error) {
			if q.Question[0].Qtype == dns.TypeA {
				return dnsReply(q, dns.RcodeSuccess, false, true), nil
			}
			return localOK(t, q), nil
		}}
		got := run(t, realOpts(2*time.Second), f)
		if got.Status != SampleFailed || got.Passed != 0 || !strings.Contains(got.Detail, ResultNoData) {
			t.Fatalf("result = %+v, want failed nodata", got)
		}
	})

	t.Run("one_of_two", func(t *testing.T) {
		f := &fakeDNS{handler: func(_ context.Context, _ string, _ string, q *dns.Msg) (*dns.Msg, error) {
			if q.Question[0].Name == names[0] {
				return dnsReply(q, dns.RcodeServerFailure, false, true), nil
			}
			return localOK(t, q), nil
		}}
		got := run(t, realOpts(2*time.Second), f)
		if got.Status != SampleOK || got.Passed != 1 || got.Total != 2 || got.Detail != ResultServfail {
			t.Fatalf("result = %+v, want ok 1/2 detail servfail", got)
		}
	})

	t.Run("cache_hit_on_next_round_does_not_rescue_first", func(t *testing.T) {
		round := 0
		var mu sync.Mutex
		f := &fakeDNS{handler: func(ctx context.Context, _ string, _ string, q *dns.Msg) (*dns.Msg, error) {
			mu.Lock()
			r := round
			mu.Unlock()
			if r == 0 {
				return blockUntilDone(ctx)
			}
			return localOK(t, q), nil
		}}
		first := run(t, realOpts(150*time.Millisecond), f)
		mu.Lock()
		round = 1
		mu.Unlock()
		second := run(t, realOpts(2*time.Second), f)
		if first.Status != SampleFailed || first.Passed != 0 {
			t.Fatalf("first round = %+v, want failed 0/2", first)
		}
		if second.Status != SampleOK || second.Passed != 2 {
			t.Fatalf("second round = %+v, want ok 2/2", second)
		}
		if first.Passed != 0 || first.Status != SampleFailed {
			t.Fatalf("second round must not rewrite the first round: %+v", first)
		}
		if n := len(f.snapshot()); n != 8 {
			t.Fatalf("each round sends exactly 4 questions, got %d total", n)
		}
	})

	t.Run("loopback_tc_then_split_tcp_frames", func(t *testing.T) {
		tcpLn, udpPC := listenMatchingLoopbackTCPAndUDP(t)
		defer tcpLn.Close()
		defer udpPC.Close()
		addr := tcpLn.Addr().String()

		go func() {
			buf := make([]byte, 1500)
			for {
				n, from, err := udpPC.ReadFrom(buf)
				if err != nil {
					return
				}
				q := new(dns.Msg)
				if q.Unpack(buf[:n]) != nil {
					continue
				}
				var r *dns.Msg
				if q.Question[0].Qtype == dns.TypeA {
					r = dnsReply(q, dns.RcodeSuccess, false, true)
					r.Truncated = true
				} else {
					r = dnsReply(q, dns.RcodeSuccess, false, true)
				}
				out, _ := r.Pack()
				_, _ = udpPC.WriteTo(out, from)
			}
		}()
		go func() {
			for {
				conn, err := tcpLn.Accept()
				if err != nil {
					return
				}
				go func(conn net.Conn) {
					defer conn.Close()
					hdr := make([]byte, 2)
					if _, err := io.ReadFull(conn, hdr); err != nil {
						return
					}
					body := make([]byte, binary.BigEndian.Uint16(hdr))
					if _, err := io.ReadFull(conn, body); err != nil {
						return
					}
					q := new(dns.Msg)
					if q.Unpack(body) != nil {
						return
					}
					out, _ := localOK(t, q).Pack()
					frame := make([]byte, 2+len(out))
					binary.BigEndian.PutUint16(frame, uint16(len(out)))
					copy(frame[2:], out)
					_, _ = conn.Write(frame[:3])
					time.Sleep(30 * time.Millisecond)
					_, _ = conn.Write(frame[3:])
				}(conn)
			}
		}()

		got := checkLocalWith(context.Background(), defaultExchange, addr, names, realOpts(3*time.Second))
		if got.Status != SampleOK || got.Passed != 2 {
			t.Fatalf("loopback result = %+v, want 2/2 via TC->TCP", got)
		}
	})
}
