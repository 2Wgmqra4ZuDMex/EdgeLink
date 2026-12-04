package client

import (
	"context"
	"encoding/json"
	"maps"
	"time"

	"edgelink/internal/agent/nginx"
	"edgelink/internal/pkg/protocol"
)

func (c *Client) bindNginxAutoLogs(desired *protocol.DesiredNginx) {
	c.stateMu.Lock()
	defer c.stateMu.Unlock()
	var next map[string]nginx.AutoBlacklistLogBinding
	if desired != nil && len(desired.AutoBlacklistLogs) > 0 {
		next = make(map[string]nginx.AutoBlacklistLogBinding, len(desired.AutoBlacklistLogs))
		for siteID, log := range desired.AutoBlacklistLogs {
			binding := c.state.NginxAutoLogs[siteID]
			if binding.NginxAutoBlacklistLog != log {
				binding = nginx.AutoBlacklistLogBinding{NginxAutoBlacklistLog: log, Since: time.Now().Truncate(time.Second).Add(time.Second)}
			}
			next[siteID] = binding
		}
	}
	if !maps.Equal(c.state.NginxAutoLogs, next) {
		c.state.NginxAutoLogs = next
		if err := c.persistStateLocked(); err != nil {
			c.logf("client: persist site log bindings: %v", err)
		}
	}
}

func (c *Client) handleNginxAutoBlacklistLog(ctx context.Context, act protocol.ControlActionPayload) {
	ack := protocol.ControlAckPayload{RequestID: act.RequestID, Action: act.Action}
	siteID := act.Params["site_id"]
	c.stateMu.Lock()
	binding, exists := c.state.NginxAutoLogs[siteID]
	c.stateMu.Unlock()
	if exists && binding.Key == act.Params["log_key"] && ctx.Err() == nil && c.nginx != nil && c.nginx.IsAlive(ctx) {
		counts, err := nginx.ReadAutoBlacklistLog(binding, c.nginxLogDirs, time.Now())
		c.stateMu.Lock()
		unchanged := c.state.NginxAutoLogs[siteID] == binding
		c.stateMu.Unlock()
		if err == nil && unchanged {
			ack.Data, err = json.Marshal(counts)
			ack.Success = err == nil
		}
	}
	if ctx.Err() == nil {
		c.enqueueEnvelope(protocol.TypeControlAck, ack)
	}
}
