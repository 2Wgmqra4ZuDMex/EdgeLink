package firewall

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os/exec"
	"runtime"
	"strconv"
	"strings"

	"edgelink/internal/pkg/porthop"
	"edgelink/internal/pkg/protocol"
)

const (
	nftTableName     = "edgelink_hy2_hop"
	iptablesChain    = "EDGELINK_HY2_HOP"
	nftMissingErrSub = "No such file or directory"
)

// PortHopManager reconciles edge UDP port-hopping NAT redirect rules for Hysteria2 inbounds.
type PortHopManager interface {
	Reconcile(ctx context.Context, hops []protocol.DesiredPortHop) error
}

type cmdRunner func(ctx context.Context, stdin, bin string, args ...string) (string, error)
type pathLookup func(file string) (string, error)

// LinuxPortHopManager manages an isolated nftables table (preferring nft -f -) or
// fallback iptables/ip6tables NAT chain on Linux edge hosts without touching unrelated rules.
type LinuxPortHopManager struct {
	goos     string
	lookPath pathLookup
	runCmd   cmdRunner
}

// NewLinuxPortHopManager constructs a LinuxPortHopManager backed by os/exec.
func NewLinuxPortHopManager() *LinuxPortHopManager {
	return &LinuxPortHopManager{
		goos:     runtime.GOOS,
		lookPath: exec.LookPath,
		runCmd:   execCmdRunner,
	}
}

func execCmdRunner(ctx context.Context, stdin, bin string, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, bin, args...)
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	var buf bytes.Buffer
	cmd.Stdout = &buf
	cmd.Stderr = &buf
	err := cmd.Run()
	return buf.String(), err
}

type normalizedHop struct {
	targetPort int
	ranges     []porthop.Range
}

// Reconcile atomically applies or clears isolated UDP REDIRECT rules for Hysteria2 port hopping.
func (m *LinuxPortHopManager) Reconcile(ctx context.Context, hops []protocol.DesiredPortHop) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return err
	}

	normalized, err := normalizePortHops(hops)
	if err != nil {
		return err
	}

	if m.goos != "linux" {
		return nil
	}

	if nftBin, err := m.lookPath("nft"); err == nil && nftBin != "" {
		return m.reconcileNFT(ctx, nftBin, normalized)
	}

	var errs []error
	hasAnyIPTables := false
	for _, binName := range []string{"iptables", "ip6tables"} {
		binPath, err := m.lookPath(binName)
		if err != nil || binPath == "" {
			continue
		}
		hasAnyIPTables = true
		if err := m.reconcileIPTables(ctx, binPath, normalized); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", binName, err))
		}
	}

	if !hasAnyIPTables {
		if len(normalized) == 0 {
			return nil
		}
		return errors.New("firewall: neither nft nor iptables found on host")
	}
	return errors.Join(errs...)
}

func normalizePortHops(hops []protocol.DesiredPortHop) ([]normalizedHop, error) {
	if len(hops) == 0 {
		return nil, nil
	}
	out := make([]normalizedHop, 0, len(hops))
	for _, h := range hops {
		if h.TargetPort < 1 || h.TargetPort > 65535 {
			return nil, fmt.Errorf("firewall: invalid target_port %d for tag %q", h.TargetPort, h.Tag)
		}
		joined := strings.Join(h.PortRanges, ",")
		ranges, err := porthop.Parse(joined)
		if err != nil {
			return nil, fmt.Errorf("firewall: invalid port ranges for tag %q: %w", h.Tag, err)
		}
		if len(ranges) == 0 {
			continue
		}
		out = append(out, normalizedHop{
			targetPort: h.TargetPort,
			ranges:     ranges,
		})
	}
	return out, nil
}

func (m *LinuxPortHopManager) reconcileNFT(ctx context.Context, nftBin string, hops []normalizedHop) error {
	if len(hops) == 0 {
		out, err := m.runCmd(ctx, "", nftBin, "delete", "table", "inet", nftTableName)
		if err != nil {
			combined := out + " " + err.Error()
			if strings.Contains(combined, nftMissingErrSub) || strings.Contains(strings.ToLower(combined), "does not exist") {
				return nil
			}
			return fmt.Errorf("firewall: nft delete table %s: %w (%s)", nftTableName, err, strings.TrimSpace(out))
		}
		return nil
	}

	var script strings.Builder
	script.WriteString("table inet " + nftTableName + "\n")
	script.WriteString("flush table inet " + nftTableName + "\n")
	script.WriteString("table inet " + nftTableName + " {\n")
	script.WriteString("\tchain prerouting {\n")
	script.WriteString("\t\ttype nat hook prerouting priority dstnat; policy accept;\n")
	for _, h := range hops {
		for _, r := range h.ranges {
			if r.Start == r.End {
				fmt.Fprintf(&script, "\t\tudp dport %d redirect to :%d\n", r.Start, h.targetPort)
			} else {
				fmt.Fprintf(&script, "\t\tudp dport %d-%d redirect to :%d\n", r.Start, r.End, h.targetPort)
			}
		}
	}
	script.WriteString("\t}\n")
	script.WriteString("}\n")

	out, err := m.runCmd(ctx, script.String(), nftBin, "-f", "-")
	if err != nil {
		return fmt.Errorf("firewall: apply nft port-hopping rules: %w (%s)", err, strings.TrimSpace(out))
	}
	return nil
}

func (m *LinuxPortHopManager) reconcileIPTables(ctx context.Context, iptBin string, hops []normalizedHop) error {
	if len(hops) == 0 {
		// If chain does not exist, return cleanly without creating it.
		if _, err := m.runCmd(ctx, "", iptBin, "-t", "nat", "-S", iptablesChain); err != nil {
			return nil
		}
		if out, err := m.runCmd(ctx, "", iptBin, "-t", "nat", "-F", iptablesChain); err != nil {
			return fmt.Errorf("flush chain %s: %w (%s)", iptablesChain, err, strings.TrimSpace(out))
		}
		return nil
	}

	// Ensure isolated chain exists (ignore "Chain already exists").
	if out, err := m.runCmd(ctx, "", iptBin, "-t", "nat", "-N", iptablesChain); err != nil {
		if !strings.Contains(strings.ToLower(out), "chain already exists") {
			return fmt.Errorf("create chain %s: %w (%s)", iptablesChain, err, strings.TrimSpace(out))
		}
	}

	// Ensure a single jump from PREROUTING to EDGELINK_HY2_HOP.
	if _, err := m.runCmd(ctx, "", iptBin, "-t", "nat", "-C", "PREROUTING", "-j", iptablesChain); err != nil {
		if out, err := m.runCmd(ctx, "", iptBin, "-t", "nat", "-A", "PREROUTING", "-j", iptablesChain); err != nil {
			return fmt.Errorf("attach jump PREROUTING -> %s: %w (%s)", iptablesChain, err, strings.TrimSpace(out))
		}
	}

	// Flush and populate isolated chain.
	if out, err := m.runCmd(ctx, "", iptBin, "-t", "nat", "-F", iptablesChain); err != nil {
		return fmt.Errorf("flush chain %s: %w (%s)", iptablesChain, err, strings.TrimSpace(out))
	}

	for _, h := range hops {
		target := strconv.Itoa(h.targetPort)
		for _, r := range h.ranges {
			dport := strconv.Itoa(r.Start)
			if r.Start != r.End {
				dport = fmt.Sprintf("%d:%d", r.Start, r.End)
			}
			out, err := m.runCmd(
				ctx, "", iptBin,
				"-t", "nat", "-A", iptablesChain,
				"-p", "udp", "--dport", dport,
				"-j", "REDIRECT", "--to-ports", target,
			)
			if err != nil {
				return fmt.Errorf("add udp redirect %s -> %s: %w (%s)", dport, target, err, strings.TrimSpace(out))
			}
		}
	}
	return nil
}
