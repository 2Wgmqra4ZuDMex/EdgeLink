package compiler

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"edgelink/internal/domain"
)

type HY2LineInput struct {
	Node  domain.Node
	Users []domain.User
}

// LoadInboundInputs supplies the same authorization data to previews and Desired State.
func LoadInboundInputs(ctx context.Context, store domain.Store, inbounds []domain.Inbound, nginx []domain.NginxConfig, now time.Time, prepare func(domain.Inbound) domain.Inbound) ([]InboundInput, error) {
	inputs := make([]InboundInput, 0, len(inbounds))
	groupNodes := make(map[string]map[string]bool)
	for _, original := range inbounds {
		input := InboundInput{Inbound: prepare(original)}
		if input.Inbound.Enabled && original.ID != "" {
			users, err := store.ListActiveUsersForInbound(ctx, original.ID, now)
			if err != nil {
				return nil, err
			}
			input.Users = users
			if original.Protocol == domain.ProtocolHysteria2 {
				nodes, err := store.ListOutboundNodesForInbound(ctx, original.ID)
				if err != nil {
					return nil, err
				}
				for _, node := range nodes {
					line := HY2LineInput{Node: node}
					for _, user := range users {
						bound, ok := groupNodes[user.GroupID]
						if !ok {
							group, err := store.ListNodesForGroup(ctx, user.GroupID)
							if err != nil {
								return nil, err
							}
							bound = make(map[string]bool, len(group))
							for _, node := range group {
								bound[node.ID] = true
							}
							groupNodes[user.GroupID] = bound
						}
						if bound[node.ID] {
							line.Users = append(line.Users, user)
						}
					}
					input.HY2Lines = append(input.HY2Lines, line)
				}
			}
		}
		if input.Inbound.Enabled {
			in, err := applyHY2Masquerade(input.Inbound, nginx)
			if err != nil {
				return nil, err
			}
			input.Inbound = in
		}
		inputs = append(inputs, input)
	}
	return inputs, nil
}

type hy2LineRoute struct {
	inbound  string
	outbound string
	users    []string
}

func compileHY2LineRules(lines []hy2LineRoute, outbounds []domain.Outbound, routable map[string]struct{}) []map[string]any {
	var rules []map[string]any
	for _, line := range lines {
		rule := map[string]any{
			"inbound":   []string{line.inbound},
			"auth_user": line.users,
			"action":    "reject",
		}
		_, available := routable[line.outbound]
		// An explicitly disabled direct entry must not fall back to the compiler's
		// implicit direct outbound, which remains available to existing routes.
		if available && line.outbound == "direct" {
			available = !slices.ContainsFunc(outbounds, func(out domain.Outbound) bool {
				return out.Tag == "direct" && !out.Enabled
			})
		}
		if available {
			rule["action"] = "route"
			rule["outbound"] = line.outbound
		}
		rules = append(rules, rule)
	}
	return rules
}

func hy2LineStatsName(tag, nodeID, uuid string) (string, error) {
	if nodeID == "" || strings.Contains(nodeID, "::") {
		return "", fmt.Errorf("%w: invalid HY2 line node ID", domain.ErrInvalidInput)
	}
	return ScopedStatsUserName(tag+"::"+nodeID, uuid), nil
}
