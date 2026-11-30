package firewall

import (
	"context"
	"errors"
	"strings"
	"testing"

	"edgelink/internal/pkg/protocol"
)

type recordedCmd struct {
	bin   string
	args  []string
	stdin string
}

func TestLinuxPortHopManager_NonLinuxNoop(t *testing.T) {
	called := false
	mgr := &LinuxPortHopManager{
		goos: "windows",
		lookPath: func(file string) (string, error) {
			called = true
			return "/usr/sbin/" + file, nil
		},
		runCmd: func(ctx context.Context, stdin, bin string, args ...string) (string, error) {
			called = true
			return "", nil
		},
	}
	err := mgr.Reconcile(context.Background(), []protocol.DesiredPortHop{{
		Tag:        "hy2-in",
		TargetPort: 8443,
		PortRanges: []string{"20000:40000"},
	}})
	if err != nil {
		t.Fatalf("Reconcile on windows: %v", err)
	}
	if called {
		t.Fatalf("expected non-linux reconcile not to invoke host firewall binaries")
	}

	// Still validates bad input even on non-linux.
	if err := mgr.Reconcile(context.Background(), []protocol.DesiredPortHop{{
		Tag:        "bad",
		TargetPort: 0,
		PortRanges: []string{"20000:40000"},
	}}); err == nil {
		t.Fatalf("expected validation error for invalid target port")
	}
}

func TestLinuxPortHopManager_NFTRulesAndClear(t *testing.T) {
	var cmds []recordedCmd
	mgr := &LinuxPortHopManager{
		goos: "linux",
		lookPath: func(file string) (string, error) {
			if file == "nft" {
				return "/usr/sbin/nft", nil
			}
			return "", errors.New("not found")
		},
		runCmd: func(ctx context.Context, stdin, bin string, args ...string) (string, error) {
			cmds = append(cmds, recordedCmd{bin: bin, args: args, stdin: stdin})
			if len(args) >= 2 && args[0] == "delete" {
				return "Error: No such file or directory", errors.New("exit status 1")
			}
			return "", nil
		},
	}

	err := mgr.Reconcile(context.Background(), []protocol.DesiredPortHop{
		{
			Tag:        "hy2-a",
			TargetPort: 8443,
			PortRanges: []string{"20000:30000", "40000:40000"},
		},
	})
	if err != nil {
		t.Fatalf("Reconcile nft apply: %v", err)
	}
	if len(cmds) != 1 || cmds[0].bin != "/usr/sbin/nft" {
		t.Fatalf("unexpected nft commands: %+v", cmds)
	}
	script := cmds[0].stdin
	for _, want := range []string{
		"table inet edgelink_hy2_hop",
		"flush table inet edgelink_hy2_hop",
		"udp dport 20000-30000 redirect to :8443",
		"udp dport 40000 redirect to :8443",
	} {
		if !strings.Contains(script, want) {
			t.Fatalf("nft script missing %q:\n%s", want, script)
		}
	}

	// Clearing hops tolerates already-deleted table error.
	cmds = nil
	if err := mgr.Reconcile(context.Background(), nil); err != nil {
		t.Fatalf("Reconcile nft clear: %v", err)
	}
	if len(cmds) != 1 || strings.Join(cmds[0].args, " ") != "delete table inet edgelink_hy2_hop" {
		t.Fatalf("unexpected nft clear cmd: %+v", cmds)
	}
}

func TestLinuxPortHopManager_IPTablesFallback(t *testing.T) {
	var cmds []recordedCmd
	mgr := &LinuxPortHopManager{
		goos: "linux",
		lookPath: func(file string) (string, error) {
			switch file {
			case "iptables":
				return "/sbin/iptables", nil
			case "ip6tables":
				return "/sbin/ip6tables", nil
			default:
				return "", errors.New("not found")
			}
		},
		runCmd: func(ctx context.Context, stdin, bin string, args ...string) (string, error) {
			cmds = append(cmds, recordedCmd{bin: bin, args: args, stdin: stdin})
			if len(args) >= 4 && args[2] == "-C" && args[3] == "PREROUTING" {
				return "No chain/target/match by that name", errors.New("exit status 1")
			}
			return "", nil
		},
	}

	err := mgr.Reconcile(context.Background(), []protocol.DesiredPortHop{{
		Tag:        "hy2-in",
		TargetPort: 18444,
		PortRanges: []string{"20000:25000"},
	}})
	if err != nil {
		t.Fatalf("Reconcile iptables fallback: %v", err)
	}

	joined := make([]string, 0, len(cmds))
	for _, c := range cmds {
		joined = append(joined, c.bin+" "+strings.Join(c.args, " "))
	}
	all := strings.Join(joined, "\n")
	for _, want := range []string{
		"/sbin/iptables -t nat -N EDGELINK_HY2_HOP",
		"/sbin/iptables -t nat -A PREROUTING -j EDGELINK_HY2_HOP",
		"/sbin/iptables -t nat -F EDGELINK_HY2_HOP",
		"/sbin/iptables -t nat -A EDGELINK_HY2_HOP -p udp --dport 20000:25000 -j REDIRECT --to-ports 18444",
		"/sbin/ip6tables -t nat -A EDGELINK_HY2_HOP -p udp --dport 20000:25000 -j REDIRECT --to-ports 18444",
	} {
		if !strings.Contains(all, want) {
			t.Fatalf("iptables fallback missing %q:\n%s", want, all)
		}
	}
}
