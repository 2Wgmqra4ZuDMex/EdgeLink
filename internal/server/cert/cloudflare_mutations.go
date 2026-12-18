package cert

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"

	"edgelink/internal/domain"
)

// Bounded stripes shared by all credentials and the wizard. A write attempt
// consumes the preview even on transport failure or delayed upstream visibility.
type cfGate struct {
	sync.Mutex
	generation uint64
}

func (s *Service) cfGate(zone string) *cfGate {
	return &s.cfZones[int(sha256.Sum256([]byte(strings.ToLower(zone)))[0])%len(s.cfZones)]
}

type CFChange struct {
	Action      string   `json:"action"`
	RecordID    string   `json:"record_id,omitempty"`
	Snapshot    string   `json:"snapshot,omitempty"`
	Draft       CFValues `json:"draft,omitempty"`
	Expected    string   `json:"expected,omitempty"`
	LinkVersion string   `json:"link_version,omitempty"`
	MachineID   string   `json:"machine_id,omitempty"`
	MachineIP   string   `json:"machine_ip,omitempty"`
	Unlink      bool     `json:"unlink,omitempty"`
}
type CFPreview struct {
	Zone        CFZone                 `json:"zone"`
	Before      *CFRecord              `json:"before,omitempty"`
	After       *CFValues              `json:"after,omitempty"`
	Related     []CFRecord             `json:"related"`
	Link        *domain.CloudflareLink `json:"link,omitempty"`
	MachineName string                 `json:"machine_name,omitempty"`
	Expected    string                 `json:"expected"`
}
type CFResult struct {
	Record  *CFRecord `json:"record,omitempty"`
	Deleted bool      `json:"deleted"`
}

func cfInvalid(reason string) error { return fmt.Errorf("%w: %s", domain.ErrInvalidInput, reason) }
func normalizeDraft(z CFZone, v CFValues, old *CFRecord) (CFValues, error) {
	v.Name = cfName(v.Name)
	v.Content = strings.TrimSpace(v.Content)
	if _, err := normalizeRecordFQDN(v.Name); err != nil || !inZone(v.Name, z.Name) || acmeLabel(v.Name) {
		return v, cfInvalid("请使用所选域名下的完整名称，ACME 验证记录只读")
	}
	switch v.Type {
	case "A", "AAAA":
		ip, err := netip.ParseAddr(v.Content)
		if err != nil || ip.Zone() != "" || ip.Is4In6() || ip.Is4() != (v.Type == "A") {
			return v, cfInvalid("IP 地址与记录类型不符")
		}
		v.Content = ip.String()
	case "CNAME":
		target, err := normalizeRecordFQDN(v.Content)
		if err != nil || target == v.Name {
			return v, cfInvalid("请输入有效的 CNAME 目标域名")
		}
		v.Content = target
	default:
		return v, cfInvalid("仅可写入 A、AAAA 或 CNAME")
	}
	if v.Proxied && (v.TTL != 1 || old != nil && !old.Proxiable) {
		return v, cfInvalid("橙云要求可代理且 TTL 自动")
	}
	if v.TTL != 1 && (v.TTL < 60 || v.TTL > 86400) && (old == nil || old.TTL != v.TTL) {
		return v, cfInvalid("TTL 应为自动或 60–86400 秒")
	}
	return v, nil
}

// Fail closed if pages shift, repeat, disappear or do not add up.
func cfAll[T any](get func(int) (CFPage[T], error), id func(T) string) ([]T, error) {
	out := []T{}
	seen := map[string]bool{}
	var pages int
	var total *int
	for i := 1; ; i++ {
		p, err := get(i)
		if err != nil {
			if errors.Is(err, cfIncompletePage) {
				return nil, cfChanged
			}
			return nil, err
		}
		if i == 1 {
			pages = p.TotalPages
			total = p.total
		} else if p.TotalPages != pages || (total != nil && (p.total == nil || *total != *p.total)) {
			return nil, cfChanged
		}
		for _, r := range p.Items {
			k := id(r)
			if seen[k] {
				return nil, cfChanged
			}
			seen[k] = true
			out = append(out, r)
		}
		if i == pages {
			break
		}
	}
	if total != nil && len(out) != *total {
		return nil, cfChanged
	}
	sort.Slice(out, func(i, j int) bool { return id(out[i]) < id(out[j]) })
	return out, nil
}
func (c *cfSession) related(ctx context.Context, z CFZone, name string) ([]CFRecord, error) {
	return cfAll(func(page int) (CFPage[CFRecord], error) { return c.records(ctx, z, page, name) }, func(r CFRecord) string { return r.ID })
}
func (s *Service) currentLink(ctx context.Context, zone string, in CFChange) (*domain.CloudflareLink, error) {
	links, err := s.store.ListCloudflareLinks(ctx, "")
	if err != nil {
		return nil, errors.New("本地关联读取失败")
	}
	for _, l := range links {
		if l.ZoneID == zone && l.RecordID == in.RecordID {
			if l.Version != in.LinkVersion {
				return nil, cfChanged
			}
			return &l, nil
		}
	}
	if in.LinkVersion != "" || in.Unlink {
		return nil, cfChanged
	}
	return nil, nil
}
func (s *Service) cfMachine(ctx context.Context, in CFChange) (string, error) {
	if in.MachineID == "" || in.Unlink {
		return "", cfInvalid("请明确选择关联服务器")
	}
	m, err := s.store.GetMachine(ctx, in.MachineID)
	if err != nil || m.PublicIP != in.MachineIP {
		return "", cfChanged
	}
	return m.Name, nil
}
func (s *Service) cfPlan(ctx context.Context, c *cfSession, z CFZone, in CFChange, gen uint64) (CFPreview, error) {
	p := CFPreview{Zone: z, Related: []CFRecord{}}
	if in.Action == "create" {
		if in.RecordID != "" || in.Snapshot != "" || in.LinkVersion != "" || in.Unlink {
			return p, domain.ErrInvalidInput
		}
	} else {
		if in.Action != "update" && in.Action != "delete" {
			return p, domain.ErrInvalidInput
		}
		r, err := c.record(ctx, z, in.RecordID)
		if err != nil {
			return p, err
		}
		if r.Snapshot != in.Snapshot {
			return p, cfChanged
		}
		if r.ReadOnly != "" {
			return p, cfInvalid(r.ReadOnly)
		}
		p.Before = &r
	}
	if in.Action != "delete" {
		v, err := normalizeDraft(z, in.Draft, p.Before)
		if err != nil {
			return p, err
		}
		p.After = &v
		if p.Before != nil && v == p.Before.CFValues {
			return p, cfInvalid("记录没有变化")
		}
	} else if in.MachineID != "" {
		return p, domain.ErrInvalidInput
	}
	names := []string{}
	if p.Before != nil {
		names = append(names, p.Before.Name)
	}
	if p.After != nil && (p.Before == nil || p.Before.Name != p.After.Name) {
		names = append(names, p.After.Name)
	}
	found := false
	for _, name := range names {
		rows, err := c.related(ctx, z, name)
		if err != nil {
			return p, err
		}
		for _, r := range rows {
			if r.ID == in.RecordID {
				if found || r.Snapshot != in.Snapshot {
					return p, cfChanged
				}
				found = true
				continue
			}
			p.Related = append(p.Related, r)
			if v := p.After; v != nil && r.Name == v.Name && (cfType(r.Type) || r.Type == "NS") && (r.Type == "NS" || r.Type == "CNAME" || v.Type == "CNAME" || r.Type == v.Type && r.Content == v.Content) {
				return p, fmt.Errorf("%w: 同名记录互斥或重复，请刷新核对", domain.ErrConflict)
			}
		}
	}
	if p.Before != nil && !found {
		return p, cfChanged
	}
	// Finish every remote pre-read before checking local ownership. Machine edits
	// and deletion are independent of the Zone gate and can happen during paging.
	var err error
	if p.Before != nil {
		p.Link, err = s.currentLink(ctx, z.ID, in)
		if err != nil {
			return p, err
		}
		if p.After != nil && p.Link != nil && !in.Unlink && in.MachineID == "" {
			return p, cfInvalid("请选择解除关联或重新确认服务器")
		}
	}
	if in.MachineID != "" {
		p.MachineName, err = s.cfMachine(ctx, in)
		if err != nil {
			return p, err
		}
	}
	p.Expected = cfHash(c.scope, gen, p, in.MachineID, in.MachineIP, in.Unlink)
	return p, nil
}

func (s *Service) PreviewCloudflare(ctx context.Context, access, zone string, in CFChange) (CFPreview, error) {
	s.credentialMu.RLock()
	defer s.credentialMu.RUnlock()
	g := s.cfGate(zone)
	g.Lock()
	defer g.Unlock()
	ctx, cancel := context.WithTimeout(ctx, 40*time.Second)
	defer cancel()
	c, z, err := s.cfZone(ctx, access, zone)
	if err != nil {
		return CFPreview{}, err
	}
	return s.cfPlan(ctx, c, z, in, g.generation)
}
func cfDiff(before, after CFValues) map[string]any {
	m := map[string]any{}
	if before.Name != after.Name {
		m["name"] = after.Name
	}
	if before.Type != after.Type {
		m["type"] = after.Type
	}
	if before.Content != after.Content {
		m["content"] = after.Content
	}
	if before.Proxied != after.Proxied {
		m["proxied"] = after.Proxied
	}
	if before.TTL != after.TTL {
		m["ttl"] = after.TTL
	}
	return m
}
func (c *cfSession) write(ctx context.Context, g *cfGate, p CFPreview) (CFResult, error) {
	method, path := "POST", cfPath(p.Zone)
	var body any = p.After
	if p.Before != nil {
		path += "/" + p.Before.ID
		if p.After == nil {
			method = "DELETE"
			body = nil
		} else {
			method = "PATCH"
			body = cfDiff(p.Before.CFValues, *p.After)
		}
	}
	var result struct {
		ID string `json:"id"`
	}
	g.generation++
	_, err := c.request(ctx, method, path, body, &result)
	if err != nil {
		return CFResult{}, err
	}
	if !cfID.MatchString(result.ID) || p.Before != nil && result.ID != p.Before.ID {
		return CFResult{}, cfUnknown
	}
	for _, peer := range p.Related {
		if peer.ID == result.ID {
			return CFResult{}, cfUnknown
		}
	}
	r, err := c.record(ctx, p.Zone, result.ID)
	if method == "DELETE" && errors.Is(err, cfMissing) {
		return CFResult{Deleted: true}, nil
	}
	if err != nil || p.After == nil || r.CFValues != *p.After || r.ReadOnly != "" {
		return CFResult{}, cfUnknown
	}
	return CFResult{Record: &r}, nil
}
func (s *Service) saveLink(ctx context.Context, z CFZone, access, name string, in CFChange, r CFRecord) error {
	return s.store.SaveCloudflareLink(ctx, domain.CloudflareLink{
		ZoneID: z.ID, ZoneName: z.Name, RecordID: r.ID, AccessID: access,
		OriginalID: in.MachineID, MachineName: name, MachineIP: in.MachineIP,
		Name: r.Name, Type: r.Type, Content: r.Content, Proxied: r.Proxied,
		TTL: r.TTL, ModifiedOn: r.ModifiedOn, Version: in.LinkVersion,
	})
}
func (s *Service) ApplyCloudflare(ctx context.Context, access, zone string, in CFChange) (CFResult, error) {
	if in.Expected == "" {
		return CFResult{}, cfChanged
	}
	s.credentialMu.RLock()
	defer s.credentialMu.RUnlock()
	g := s.cfGate(zone)
	g.Lock()
	defer g.Unlock()
	ctx, cancel := context.WithTimeout(ctx, 50*time.Second)
	defer cancel()
	c, z, err := s.cfZone(ctx, access, zone)
	if err != nil {
		return CFResult{}, err
	}
	p, err := s.cfPlan(ctx, c, z, in, g.generation)
	if err != nil {
		return CFResult{}, err
	}
	if p.Expected != in.Expected {
		return CFResult{}, cfChanged
	}
	out, err := c.write(ctx, g, p)
	if err != nil {
		return out, err
	}
	if p.Link != nil && (out.Deleted || in.Unlink) {
		err = s.store.DeleteCloudflareLink(ctx, z.ID, in.RecordID, in.LinkVersion)
	} else if in.MachineID != "" {
		err = s.saveLink(ctx, z, access, p.MachineName, in, *out.Record)
	}
	if err != nil {
		id := in.RecordID
		if out.Record != nil {
			id = out.Record.ID
		}
		return out, fmt.Errorf("Cloudflare 已成功，记录 ID %s；本地关联保存失败，请刷新核对，仅重试本地关联操作", id)
	}
	return out, nil
}
func (s *Service) LinkCloudflare(ctx context.Context, access, zone string, in CFChange) error {
	s.credentialMu.RLock()
	defer s.credentialMu.RUnlock()
	g := s.cfGate(zone)
	g.Lock()
	defer g.Unlock()
	c, z, err := s.cfZone(ctx, access, zone)
	if err != nil {
		return err
	}
	r, err := c.record(ctx, z, in.RecordID)
	if err != nil {
		return err
	}
	if r.Snapshot != in.Snapshot {
		return cfChanged
	}
	if r.ReadOnly != "" {
		return cfInvalid(r.ReadOnly)
	}
	if _, err := s.currentLink(ctx, zone, in); err != nil {
		return err
	}
	name, err := s.cfMachine(ctx, in)
	if err != nil {
		return err
	}
	if err := s.saveLink(ctx, z, access, name, in, r); err != nil {
		return cfChanged
	}
	return nil
}
func (s *Service) UnlinkCloudflare(ctx context.Context, zone, id, version string) error {
	if version == "" || !cfID.MatchString(zone) || !cfID.MatchString(id) {
		return domain.ErrInvalidInput
	}
	g := s.cfGate(zone)
	g.Lock()
	defer g.Unlock()
	return s.store.DeleteCloudflareLink(ctx, zone, id, version)
}
