package compiler

import (
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"slices"
	"strconv"

	"edgelink/internal/domain"
)

// HY2MasqueradeOrigin returns the address used by sing-box's standard HTTPS reverse proxy.
func HY2MasqueradeOrigin(in domain.Inbound, site domain.NginxConfig) (host, origin string, err error) {
	settings, err := parseJSONObject(in.SettingsJSON, "settings_json")
	if err != nil {
		return "", "", err
	}
	obfs, err := parseHysteria2Obfs(settings, in.Tag)
	if err != nil {
		return "", "", err
	}
	if obfs != nil {
		return "", "", fmt.Errorf("%w: 开了混淆，普通浏览器打不开伪装站，二选一", domain.ErrInvalidInput)
	}
	if site.MachineID != in.MachineID || !site.Enabled || site.Kind != domain.NginxKindHTTPSite ||
		(site.TemplateID != NginxTemplateHTTPDecoy && site.TemplateID != NginxTemplateHTTPProxyTransport) {
		return "", "", fmt.Errorf("%w: 请选择同机启用的托管伪装站", domain.ErrInvalidInput)
	}
	for _, name := range site.Domains {
		if validateNginxHost(name, false, false) == nil {
			host = name
			break
		}
	}
	if host == "" {
		return "", "", fmt.Errorf("%w: 伪装站需要一个具体的域名", domain.ErrInvalidInput)
	}
	ports, err := validateListenPorts(site.ListenPorts, []int{443})
	if err != nil {
		return "", "", err
	}
	endpoint := url.URL{Scheme: "https", Host: host}
	if !slices.Contains(ports, 443) {
		endpoint.Scheme = "http"
		for _, port := range ports {
			if port != 80 {
				endpoint.Scheme = "https"
				endpoint.Host = net.JoinHostPort(host, strconv.Itoa(port))
				break
			}
		}
	}
	return host, endpoint.String(), nil
}

func applyHY2Masquerade(in domain.Inbound, configs []domain.NginxConfig) (domain.Inbound, error) {
	id := in.HY2MasqueradeSiteID()
	if id == "" {
		return in, nil
	}
	var site domain.NginxConfig
	for _, cfg := range configs {
		if cfg.ID == id {
			site = cfg
			break
		}
	}
	_, origin, err := HY2MasqueradeOrigin(in, site)
	if err != nil {
		return in, err
	}
	settings, err := parseJSONObject(in.SettingsJSON, "settings_json")
	if err != nil {
		return in, err
	}
	settings["masquerade"] = map[string]any{"type": "proxy", "url": origin, "rewrite_host": true}
	b, err := json.Marshal(settings)
	if err != nil {
		return in, err
	}
	in.SettingsJSON = string(b)
	return in, nil
}
