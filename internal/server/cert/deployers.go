package cert

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"

	"edgelink/internal/domain"
)

// Registry manages registered certificate DeployProvider plugins.
type Registry struct {
	mu        sync.RWMutex
	providers map[string]domain.DeployProvider
}

// NewRegistry initializes a DeployProvider registry with optional providers.
func NewRegistry(initial ...domain.DeployProvider) *Registry {
	r := &Registry{
		providers: make(map[string]domain.DeployProvider),
	}
	for _, p := range initial {
		if p != nil && p.ID() != "" {
			r.providers[p.ID()] = p
		}
	}
	return r
}

// Register adds or replaces a DeployProvider by its ID.
func (r *Registry) Register(p domain.DeployProvider) {
	if p == nil || strings.TrimSpace(p.ID()) == "" {
		return
	}
	r.mu.Lock()
	r.providers[strings.ToLower(strings.TrimSpace(p.ID()))] = p
	r.mu.Unlock()
}

// Get retrieves a registered DeployProvider by ID.
func (r *Registry) Get(id string) (domain.DeployProvider, bool) {
	r.mu.RLock()
	p, ok := r.providers[strings.ToLower(strings.TrimSpace(id))]
	r.mu.RUnlock()
	return p, ok
}

// ListIDs returns sorted registered DeployProvider IDs.
func (r *Registry) ListIDs() []string {
	r.mu.RLock()
	ids := make([]string, 0, len(r.providers))
	for id := range r.providers {
		ids = append(ids, id)
	}
	r.mu.RUnlock()
	sort.Strings(ids)
	return ids
}

// EdgeMachineDeployer pushes updated certificates to an EdgeLink edge node via DesiredState sync.
type EdgeMachineDeployer struct {
	store  domain.Store
	notify func(ctx context.Context, machineID string) error
}

func (d *EdgeMachineDeployer) ID() string { return "edge_machine" }

func (d *EdgeMachineDeployer) Validate(_ context.Context, cfg map[string]any) error {
	mid, _ := cfg["target_machine_id"].(string)
	if strings.TrimSpace(mid) == "" {
		return fmt.Errorf("%w: edge_machine deployer requires target_machine_id", domain.ErrInvalidInput)
	}
	return nil
}

func (d *EdgeMachineDeployer) Deploy(ctx context.Context, _, _ []byte, meta domain.DeployMeta) error {
	mid := strings.TrimSpace(meta.TargetMachineID)
	if mid == "" {
		if v, ok := meta.Config["target_machine_id"].(string); ok {
			mid = strings.TrimSpace(v)
		}
	}
	if mid == "" {
		return fmt.Errorf("%w: target_machine_id is required", domain.ErrInvalidInput)
	}
	if _, err := d.store.BumpMachineDesiredVersion(ctx, mid); err != nil {
		return err
	}
	if d.notify != nil {
		return d.notify(ctx, mid)
	}
	return nil
}

// WebhookDeployer POSTs certificate/key PEM bundles to an external HTTP webhook target.
type WebhookDeployer struct {
	client *http.Client
}

func (d *WebhookDeployer) ID() string { return "webhook" }

func (d *WebhookDeployer) Validate(_ context.Context, cfg map[string]any) error {
	rawURL, _ := cfg["url"].(string)
	if strings.TrimSpace(rawURL) == "" {
		rawURL, _ = cfg["webhook_url"].(string)
	}
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return fmt.Errorf("%w: webhook deployer requires valid http(s) url", domain.ErrInvalidInput)
	}
	return nil
}

func (d *WebhookDeployer) Deploy(ctx context.Context, certPEM, keyPEM []byte, meta domain.DeployMeta) error {
	rawURL, _ := meta.Config["url"].(string)
	if strings.TrimSpace(rawURL) == "" {
		rawURL, _ = meta.Config["webhook_url"].(string)
	}
	rawURL = strings.TrimSpace(rawURL)
	if rawURL == "" {
		return fmt.Errorf("%w: webhook url is required", domain.ErrInvalidInput)
	}
	bearer, _ := meta.Config["bearer_token"].(string)

	payload, _ := json.Marshal(map[string]any{
		"certificate_id":   meta.CertificateID,
		"domains":          meta.Domains,
		"cert_pem":         string(certPEM),
		"key_pem":          string(keyPEM),
		"target_path_cert": meta.TargetPathCert,
		"target_path_key":  meta.TargetPathKey,
		"deployed_at":      time.Now().UTC().Format(time.RFC3339),
	})

	client := d.client
	if client == nil {
		client = newHTTPClient()
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, rawURL, bytes.NewReader(payload))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if strings.TrimSpace(bearer) != "" {
		req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(bearer))
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return fmt.Errorf("webhook deploy HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	return nil
}

// LocalFileDeployer writes cert/key PEM files atomically on the center node host filesystem.
type LocalFileDeployer struct{}

func (d *LocalFileDeployer) ID() string { return "local_file" }

func (d *LocalFileDeployer) Validate(_ context.Context, cfg map[string]any) error {
	certPath, _ := cfg["target_path_cert"].(string)
	keyPath, _ := cfg["target_path_key"].(string)
	if strings.TrimSpace(certPath) == "" || strings.TrimSpace(keyPath) == "" {
		return fmt.Errorf("%w: local_file deployer requires target_path_cert and target_path_key", domain.ErrInvalidInput)
	}
	return nil
}

func (d *LocalFileDeployer) Deploy(_ context.Context, certPEM, keyPEM []byte, meta domain.DeployMeta) error {
	if strings.TrimSpace(meta.TargetPathCert) == "" || strings.TrimSpace(meta.TargetPathKey) == "" {
		return fmt.Errorf("%w: target_path_cert and target_path_key are required", domain.ErrInvalidInput)
	}
	if err := writeAtomicPEM(meta.TargetPathCert, certPEM, 0o644); err != nil {
		return err
	}
	return writeAtomicPEM(meta.TargetPathKey, keyPEM, 0o600)
}

func writeAtomicPEM(targetPath string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(targetPath)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("local_file mkdir %s: %w", dir, err)
	}
	var suffix [6]byte
	_, _ = rand.Read(suffix[:])
	tmpPath := fmt.Sprintf("%s.tmp.%x", targetPath, suffix)
	if err := os.WriteFile(tmpPath, data, perm); err != nil {
		return fmt.Errorf("local_file write %s: %w", tmpPath, err)
	}
	if err := os.Rename(tmpPath, targetPath); err != nil {
		if runtime.GOOS == "windows" {
			_ = os.Remove(targetPath)
			if retryErr := os.Rename(tmpPath, targetPath); retryErr == nil {
				return nil
			}
		}
		_ = os.Remove(tmpPath)
		return fmt.Errorf("local_file rename %s -> %s: %w", tmpPath, targetPath, err)
	}
	return nil
}
