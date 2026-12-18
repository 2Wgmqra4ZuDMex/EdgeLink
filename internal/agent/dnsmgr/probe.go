package dnsmgr

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"
)

// ExchangeFunc sends one DNS question over network ("udp" or "tcp") to addr and
// returns the raw reply. Tests inject loopback or in-memory replacements.
type ExchangeFunc func(ctx context.Context, network, addr string, q *dns.Msg) (*dns.Msg, error)

// Per-question outcomes. Unchecked means the question was never completed
// because the caller cancelled.
const (
	ResultOK           = "ok"
	ResultTimeout      = "timeout"
	ResultNetworkError = "network_error"
	ResultServfail     = "servfail"
	ResultRefused      = "refused"
	ResultNXDomain     = "nxdomain"
	ResultNoAnswer     = "no_answer"
	ResultInvalidReply = "invalid_reply"
	ResultTruncated    = "truncated"
	ResultNoData       = "nodata"
	ResultUnchecked    = "unchecked"
)

// Sample round outcomes.
const (
	SampleOK        = "ok"
	SampleFailed    = "failed"
	SampleUnchecked = "unchecked"
)

// Detail tokens reported alongside sample results.
const (
	DetailAAAATimeout = "aaaa_timeout"
	DetailSlow        = "slow"
	DetailCanceled    = "canceled"
)

// Paths reports whether this machine can reach authoritative servers directly
// over UDP and over TCP.
type Paths struct {
	UDP string `json:"udp"`
	TCP string `json:"tcp"`
}

// SampleResult reports one round of first-ask local samples.
type SampleResult struct {
	Status    string `json:"status"`
	Detail    string `json:"detail,omitempty"`
	Passed    int    `json:"passed"`
	Total     int    `json:"total"`
	ElapsedMS int64  `json:"elapsed_ms"`
}

// IANA root A/C and .com A/B server addresses. Preset so the path check never
// depends on the system resolver or follows addresses from replies.
var (
	rootServerAddrs = []string{"198.41.0.4:53", "192.33.4.12:53"}
	comServerAddrs  = []string{"192.5.6.30:53", "192.33.14.30:53"}
)

var (
	pathAttemptTimeout = 1500 * time.Millisecond
	pathTotalTimeout   = 6 * time.Second
)

const (
	defaultLocalTotal = 10 * time.Second
	defaultLocalSlow  = 5 * time.Second
	maxCNAMEHops      = 8
)

// localSampleSets alternate between candidates (and between read-only
// checks) so a second attempt never reuses an answer the first one warmed.
var localSampleSets = [2][2]string{
	{"example.com.", "www.debian.org."},
	{"example.org.", "github.com."},
}

func newQuestion(name string, qtype uint16, rd bool) *dns.Msg {
	q := new(dns.Msg)
	q.SetQuestion(dns.Fqdn(name), qtype)
	q.Id = dns.Id()
	q.RecursionDesired = rd
	return q
}

func defaultExchange(ctx context.Context, network, addr string, q *dns.Msg) (*dns.Msg, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	c := &dns.Client{Net: network, Timeout: 30 * time.Second}
	co, err := c.DialContext(ctx, addr)
	if err != nil {
		return nil, err
	}
	defer co.Close()
	stop := context.AfterFunc(ctx, func() { _ = co.SetDeadline(time.Now()) })
	defer stop()
	r, _, err := c.ExchangeWithConnContext(ctx, q, co)
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, ctxErr
		}
		return nil, err
	}
	return r, nil
}

func classifyExchangeErr(parent context.Context, err error) string {
	if errors.Is(parent.Err(), context.Canceled) {
		return ResultUnchecked
	}
	if errors.Is(err, context.Canceled) {
		return ResultUnchecked
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return ResultTimeout
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return ResultTimeout
	}
	return ResultNetworkError
}

// replyHeaderResult validates the parts of a reply shared by every probe.
// It returns "" when the reply is a usable NOERROR answer to q.
func replyHeaderResult(q, r *dns.Msg, wantAA, wantRA bool) string {
	if r == nil || q == nil || len(q.Question) != 1 {
		return ResultInvalidReply
	}
	if !r.Response || r.Id != q.Id || r.Opcode != q.Opcode {
		return ResultInvalidReply
	}
	if len(r.Question) != 1 {
		return ResultInvalidReply
	}
	want, got := q.Question[0], r.Question[0]
	if got.Qclass != dns.ClassINET || got.Qtype != want.Qtype || !strings.EqualFold(got.Name, want.Name) {
		return ResultInvalidReply
	}
	if r.Truncated {
		return ResultTruncated
	}
	switch r.Rcode {
	case dns.RcodeSuccess:
	case dns.RcodeServerFailure:
		return ResultServfail
	case dns.RcodeRefused:
		return ResultRefused
	case dns.RcodeNameError:
		return ResultNXDomain
	default:
		return ResultInvalidReply
	}
	if wantAA && !r.Authoritative {
		return ResultInvalidReply
	}
	if wantRA && !r.RecursionAvailable {
		return ResultInvalidReply
	}
	return ""
}

// authoritativeResult accepts only an AA answer carrying the asked zone's SOA.
func authoritativeResult(q, r *dns.Msg) string {
	if res := replyHeaderResult(q, r, true, false); res != "" {
		return res
	}
	if len(r.Answer) == 0 {
		return ResultNoData
	}
	zone := q.Question[0].Name
	for _, rr := range r.Answer {
		if soa, ok := rr.(*dns.SOA); ok && strings.EqualFold(soa.Hdr.Name, zone) && soa.Hdr.Class == dns.ClassINET {
			return ResultOK
		}
	}
	return ResultNoAnswer
}

// chainAddrs follows CNAMEs from the question name and returns addresses of
// the asked type owned by the final name. Unrelated records are ignored.
func chainAddrs(q, r *dns.Msg) []netip.Addr {
	name := strings.ToLower(q.Question[0].Name)
	qtype := q.Question[0].Qtype
	visited := map[string]bool{name: true}
	for hop := 0; hop <= maxCNAMEHops; hop++ {
		var addrs []netip.Addr
		next := ""
		for _, rr := range r.Answer {
			if !strings.EqualFold(rr.Header().Name, name) || rr.Header().Class != dns.ClassINET {
				continue
			}
			switch v := rr.(type) {
			case *dns.A:
				if qtype == dns.TypeA {
					if a, ok := netip.AddrFromSlice(v.A.To4()); ok {
						addrs = append(addrs, a)
					}
				}
			case *dns.AAAA:
				if qtype == dns.TypeAAAA {
					if a, ok := netip.AddrFromSlice(v.AAAA.To16()); ok {
						addrs = append(addrs, a)
					}
				}
			case *dns.CNAME:
				next = strings.ToLower(v.Target)
			}
		}
		if len(addrs) > 0 {
			return addrs
		}
		if next == "" || visited[next] {
			return nil
		}
		visited[next] = true
		name = next
	}
	return nil
}

var nonPublicPrefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("2001:db8::/32"),
	netip.MustParsePrefix("64:ff9b::/96"),
	netip.MustParsePrefix("100::/64"),
}

func isPublicAddr(a netip.Addr) bool {
	a = a.Unmap()
	if !a.IsValid() || a.IsUnspecified() || a.IsLoopback() || a.IsPrivate() ||
		a.IsLinkLocalUnicast() || a.IsLinkLocalMulticast() || a.IsMulticast() || a.IsInterfaceLocalMulticast() {
		return false
	}
	for _, p := range nonPublicPrefixes {
		if p.Contains(a) {
			return false
		}
	}
	return true
}

// localAnswerResult validates a recursive reply from the local resolver.
// A and AAAA succeed only with a public address for the asked name or the
// end of a valid CNAME chain.
func localAnswerResult(q, r *dns.Msg) string {
	if res := replyHeaderResult(q, r, false, true); res != "" {
		return res
	}
	if len(r.Answer) == 0 {
		return ResultNoData
	}
	for _, a := range chainAddrs(q, r) {
		if isPublicAddr(a) {
			return ResultOK
		}
	}
	return ResultNoAnswer
}

// checkPaths probes root and .com authoritative servers with RD=0 SOA
// questions, separately over UDP and TCP. It is an egress sample, not a
// proof of full recursion.
func checkPaths(ctx context.Context, exchange ExchangeFunc) Paths {
	parent := ctx
	ctx, cancel := context.WithTimeout(ctx, pathTotalTimeout)
	defer cancel()

	var out Paths
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		out.UDP = checkPath(parent, ctx, exchange, "udp")
	}()
	go func() {
		defer wg.Done()
		out.TCP = checkPath(parent, ctx, exchange, "tcp")
	}()
	wg.Wait()
	return out
}

func checkPath(parent, ctx context.Context, exchange ExchangeFunc, network string) string {
	layers := []struct {
		zone    string
		servers []string
	}{
		{".", rootServerAddrs},
		{"com.", comServerAddrs},
	}
	for _, layer := range layers {
		if res := firstAuthoritative(parent, ctx, exchange, network, layer.zone, layer.servers); res != ResultOK {
			return res
		}
	}
	return ResultOK
}

func firstAuthoritative(parent, ctx context.Context, exchange ExchangeFunc, network, zone string, servers []string) string {
	first := ""
	for _, srv := range servers {
		if errors.Is(parent.Err(), context.Canceled) {
			return ResultUnchecked
		}
		if ctx.Err() != nil {
			if first == "" {
				first = ResultTimeout
			}
			break
		}
		actx, cancel := context.WithTimeout(ctx, pathAttemptTimeout)
		q := newQuestion(zone, dns.TypeSOA, false)
		r, err := exchange(actx, network, srv, q)
		cancel()
		var res string
		if err != nil {
			res = classifyExchangeErr(parent, err)
		} else {
			res = authoritativeResult(q, r)
		}
		if res == ResultOK || res == ResultUnchecked {
			return res
		}
		if first == "" {
			first = res
		}
	}
	return first
}

type localProbeOptions struct {
	total time.Duration
	slow  time.Duration
	now   func() time.Time
}

func defaultLocalOptions() localProbeOptions {
	return localProbeOptions{total: defaultLocalTotal, slow: defaultLocalSlow, now: time.Now}
}

// checkLocal sends one round of first-ask samples to the local resolver the
// way sing-box does: per name, A and AAAA in parallel over UDP once each,
// TCP only after a truncated reply, all sharing one deadline.
func checkLocal(ctx context.Context, exchange ExchangeFunc, addr string, names [2]string) SampleResult {
	return checkLocalWith(ctx, exchange, addr, names, defaultLocalOptions())
}

type pairResult struct {
	a, aaaa string
	elapsed time.Duration
}

func checkLocalWith(parent context.Context, exchange ExchangeFunc, addr string, names [2]string, opts localProbeOptions) SampleResult {
	if opts.total <= 0 {
		opts.total = defaultLocalTotal
	}
	if opts.slow <= 0 {
		opts.slow = defaultLocalSlow
	}
	if opts.now == nil {
		opts.now = time.Now
	}
	ctx, cancel := context.WithTimeout(parent, opts.total)
	defer cancel()

	start := opts.now()
	var pairs [2]pairResult
	var wg sync.WaitGroup
	for i, name := range names {
		var famWG sync.WaitGroup
		var mu sync.Mutex
		famWG.Add(2)
		wg.Add(1)
		go func() {
			defer wg.Done()
			famWG.Wait()
		}()
		for _, qtype := range []uint16{dns.TypeA, dns.TypeAAAA} {
			go func() {
				defer famWG.Done()
				res := localQuery(parent, ctx, exchange, addr, name, qtype)
				elapsed := opts.now().Sub(start)
				mu.Lock()
				defer mu.Unlock()
				if qtype == dns.TypeA {
					pairs[i].a = res
				} else {
					pairs[i].aaaa = res
				}
				if elapsed > pairs[i].elapsed {
					pairs[i].elapsed = elapsed
				}
			}()
		}
	}
	wg.Wait()

	out := SampleResult{Total: len(names)}
	if errors.Is(parent.Err(), context.Canceled) {
		out.Status = SampleUnchecked
		out.Detail = DetailCanceled
		return out
	}
	var details []string
	add := func(tok string) {
		for _, d := range details {
			if d == tok {
				return
			}
		}
		details = append(details, tok)
	}
	var maxElapsed time.Duration
	aaaaTimeout := false
	for _, p := range pairs {
		if p.elapsed > maxElapsed {
			maxElapsed = p.elapsed
		}
		if p.a == ResultOK {
			out.Passed++
			if p.aaaa == ResultTimeout {
				aaaaTimeout = true
			}
			continue
		}
		add(p.a)
	}
	if aaaaTimeout {
		add(DetailAAAATimeout)
	}
	if maxElapsed >= opts.slow {
		add(DetailSlow)
	}
	out.ElapsedMS = maxElapsed.Milliseconds()
	out.Detail = strings.Join(details, ",")
	if out.Passed > 0 {
		out.Status = SampleOK
	} else {
		out.Status = SampleFailed
	}
	return out
}

func localQuery(parent, ctx context.Context, exchange ExchangeFunc, addr, name string, qtype uint16) string {
	q := newQuestion(name, qtype, true)
	r, err := exchange(ctx, "udp", addr, q)
	if err != nil {
		return classifyExchangeErr(parent, err)
	}
	res := localAnswerResult(q, r)
	if res != ResultTruncated {
		return res
	}
	q = newQuestion(name, qtype, true)
	r, err = exchange(ctx, "tcp", addr, q)
	if err != nil {
		return classifyExchangeErr(parent, err)
	}
	return localAnswerResult(q, r)
}
