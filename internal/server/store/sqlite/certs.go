package sqlite

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"

	"edgelink/internal/domain"
)

// --- AccessCredentials ---

const credentialSelectCols = `id, name, provider_type, secret_enc, created_at`

func scanAccessCredential(sc scanner) (*domain.AccessCredential, error) {
	var (
		c         domain.AccessCredential
		createdNs int64
	)
	if err := sc.Scan(&c.ID, &c.Name, &c.ProviderType, &c.SecretEnc, &createdNs); err != nil {
		return nil, err
	}
	c.CreatedAt = int64ToTime(createdNs)
	return &c, nil
}

func (s *Store) CreateAccessCredential(ctx context.Context, cred *domain.AccessCredential) error {
	if cred == nil || strings.TrimSpace(cred.Name) == "" || strings.TrimSpace(cred.ProviderType) == "" || strings.TrimSpace(cred.SecretEnc) == "" {
		return fmt.Errorf("%w: credential name, provider_type, and secret_enc are required", domain.ErrInvalidInput)
	}
	if cred.ID == "" {
		cred.ID = uuid.NewString()
	}
	now := time.Now().UTC()
	if cred.CreatedAt.IsZero() {
		cred.CreatedAt = now
	}
	_, err := s.writeDB.ExecContext(
		ctx,
		`INSERT INTO access_credentials (id, name, provider_type, secret_enc, created_at) VALUES (?, ?, ?, ?, ?)`,
		cred.ID,
		strings.TrimSpace(cred.Name),
		strings.ToLower(strings.TrimSpace(cred.ProviderType)),
		cred.SecretEnc,
		toUnixNano(cred.CreatedAt),
	)
	return translateErr(err, false)
}

func (s *Store) GetAccessCredential(ctx context.Context, id string) (*domain.AccessCredential, error) {
	if strings.TrimSpace(id) == "" {
		return nil, fmt.Errorf("%w: credential id is required", domain.ErrInvalidInput)
	}
	cred, err := scanAccessCredential(s.readDB.QueryRowContext(
		ctx,
		`SELECT `+credentialSelectCols+` FROM access_credentials WHERE id = ?`,
		id,
	))
	if err != nil {
		return nil, translateErr(err, false)
	}
	return cred, nil
}

func (s *Store) ListAccessCredentials(ctx context.Context) ([]domain.AccessCredential, error) {
	rows, err := s.readDB.QueryContext(
		ctx,
		`SELECT `+credentialSelectCols+` FROM access_credentials ORDER BY created_at DESC, id ASC`,
	)
	if err != nil {
		return nil, translateErr(err, false)
	}
	defer rows.Close()

	out := []domain.AccessCredential{}
	for rows.Next() {
		c, err := scanAccessCredential(rows)
		if err != nil {
			return nil, translateErr(err, false)
		}
		out = append(out, *c)
	}
	if err := rows.Err(); err != nil {
		return nil, translateErr(err, false)
	}
	return out, nil
}

func (s *Store) UpdateAccessCredential(ctx context.Context, cred *domain.AccessCredential) error {
	if cred == nil || strings.TrimSpace(cred.ID) == "" || strings.TrimSpace(cred.Name) == "" || strings.TrimSpace(cred.ProviderType) == "" || strings.TrimSpace(cred.SecretEnc) == "" {
		return fmt.Errorf("%w: credential id, name, provider_type, and secret_enc are required", domain.ErrInvalidInput)
	}
	res, err := s.writeDB.ExecContext(
		ctx,
		`UPDATE access_credentials SET name = ?, provider_type = ?, secret_enc = ? WHERE id = ?`,
		strings.TrimSpace(cred.Name),
		strings.ToLower(strings.TrimSpace(cred.ProviderType)),
		cred.SecretEnc,
		cred.ID,
	)
	if err != nil {
		return translateErr(err, false)
	}
	return checkRowsAffected(res)
}

func (s *Store) DeleteAccessCredential(ctx context.Context, id string) error {
	if strings.TrimSpace(id) == "" {
		return fmt.Errorf("%w: credential id is required", domain.ErrInvalidInput)
	}
	tx, err := s.writeDB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var used string
	err = tx.QueryRowContext(ctx, `SELECT CASE
	 WHEN lower(provider_type) NOT IN ('cloudflare','cf') THEN ''
	 WHEN EXISTS(SELECT 1 FROM certificates WHERE access_id=a.id) THEN '证书'
	 WHEN EXISTS(SELECT 1 FROM cert_deployments WHERE access_id=a.id) THEN '证书分发'
	 WHEN EXISTS(SELECT 1 FROM cloudflare_record_links WHERE access_id=a.id) THEN 'DNS 关联'
	 ELSE '' END FROM access_credentials a WHERE id=?`, id).Scan(&used)
	if err != nil {
		return translateErr(err, false)
	}
	if used != "" {
		return fmt.Errorf("%w: 该授权正被%s引用，请先解除引用", domain.ErrConflict, used)
	}
	res, err := tx.ExecContext(ctx, `DELETE FROM access_credentials WHERE id = ?`, id)
	if err != nil {
		return translateErr(err, false)
	}
	if err := checkRowsAffected(res); err != nil {
		return err
	}
	return tx.Commit()
}

// --- Certificates ---

const certSelectCols = `
	id, domains, sans_hash, acme_provider, challenge_type, access_id,
	cert_pem, private_key_enc, issuer, not_before, not_after,
	auto_renew, last_renew_error, status, created_at, updated_at, cloudflare_zone_id`

func scanCertificate(sc scanner) (*domain.Certificate, error) {
	var (
		cert       domain.Certificate
		domainsRaw string
		accessID   sql.NullString
		notBefore  sql.NullInt64
		notAfter   sql.NullInt64
		autoRenew  int
		createdNs  int64
		updatedNs  int64
	)
	err := sc.Scan(
		&cert.ID,
		&domainsRaw,
		&cert.SANsHash,
		&cert.ACMEProvider,
		&cert.ChallengeType,
		&accessID,
		&cert.CertPEM,
		&cert.PrivateKeyEnc,
		&cert.Issuer,
		&notBefore,
		&notAfter,
		&autoRenew,
		&cert.LastRenewError,
		&cert.Status,
		&createdNs,
		&updatedNs,
		&cert.CloudflareZoneID,
	)
	if err != nil {
		return nil, err
	}
	domains, err := unmarshalStringSlice(domainsRaw)
	if err != nil {
		return nil, err
	}
	cert.Domains = domains
	cert.AccessID = strPtrFromNull(accessID)
	cert.NotBefore = nullInt64ToTimePtr(notBefore)
	cert.NotAfter = nullInt64ToTimePtr(notAfter)
	cert.AutoRenew = intToBool(autoRenew)
	cert.CreatedAt = int64ToTime(createdNs)
	cert.UpdatedAt = int64ToTime(updatedNs)
	return &cert, nil
}

func (s *Store) CreateCertificate(ctx context.Context, cert *domain.Certificate) error {
	if cert == nil || len(cert.Domains) == 0 {
		return fmt.Errorf("%w: certificate domains must not be empty", domain.ErrInvalidInput)
	}
	domainsRaw, err := marshalStringSlice(cert.Domains)
	if err != nil {
		return err
	}
	if cert.ID == "" {
		cert.ID = uuid.NewString()
	}
	if strings.TrimSpace(cert.Status) == "" {
		cert.Status = "pending"
	}
	now := time.Now().UTC()
	if cert.CreatedAt.IsZero() {
		cert.CreatedAt = now
	}
	if cert.UpdatedAt.IsZero() {
		cert.UpdatedAt = now
	}

	const q = `
		INSERT INTO certificates (
			id, domains, sans_hash, acme_provider, challenge_type, access_id,
			cert_pem, private_key_enc, issuer, not_before, not_after,
			auto_renew, last_renew_error, status, created_at, updated_at, cloudflare_zone_id
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
	_, err = s.writeDB.ExecContext(
		ctx, q,
		cert.ID,
		domainsRaw,
		cert.SANsHash,
		cert.ACMEProvider,
		cert.ChallengeType,
		nullStrFromPtr(cert.AccessID),
		cert.CertPEM,
		cert.PrivateKeyEnc,
		cert.Issuer,
		nullTimeToInt64(cert.NotBefore),
		nullTimeToInt64(cert.NotAfter),
		boolToInt(cert.AutoRenew),
		cert.LastRenewError,
		cert.Status,
		toUnixNano(cert.CreatedAt),
		toUnixNano(cert.UpdatedAt),
		cert.CloudflareZoneID,
	)
	return translateErr(err, false)
}

func (s *Store) GetCertificate(ctx context.Context, id string) (*domain.Certificate, error) {
	if strings.TrimSpace(id) == "" {
		return nil, fmt.Errorf("%w: certificate id is required", domain.ErrInvalidInput)
	}
	cert, err := scanCertificate(s.readDB.QueryRowContext(
		ctx,
		`SELECT `+certSelectCols+` FROM certificates WHERE id = ?`,
		id,
	))
	if err != nil {
		return nil, translateErr(err, false)
	}
	return cert, nil
}

func (s *Store) ListCertificates(ctx context.Context) ([]domain.Certificate, error) {
	rows, err := s.readDB.QueryContext(
		ctx,
		`SELECT `+certSelectCols+` FROM certificates ORDER BY created_at DESC, id ASC`,
	)
	if err != nil {
		return nil, translateErr(err, false)
	}
	defer rows.Close()

	out := []domain.Certificate{}
	for rows.Next() {
		c, err := scanCertificate(rows)
		if err != nil {
			return nil, translateErr(err, false)
		}
		out = append(out, *c)
	}
	if err := rows.Err(); err != nil {
		return nil, translateErr(err, false)
	}
	return out, nil
}

func (s *Store) UpdateCertificate(ctx context.Context, cert *domain.Certificate) error {
	if cert == nil || strings.TrimSpace(cert.ID) == "" || len(cert.Domains) == 0 {
		return fmt.Errorf("%w: certificate id and domains are required", domain.ErrInvalidInput)
	}
	domainsRaw, err := marshalStringSlice(cert.Domains)
	if err != nil {
		return err
	}
	cert.UpdatedAt = time.Now().UTC()

	const q = `
		UPDATE certificates SET
			domains          = ?,
			sans_hash        = ?,
			acme_provider    = ?,
			challenge_type   = ?,
			access_id        = ?,
			cert_pem         = ?,
			private_key_enc  = ?,
			issuer           = ?,
			not_before       = ?,
			not_after        = ?,
			auto_renew       = ?,
			last_renew_error = ?,
			status           = ?,
			updated_at       = ?
		WHERE id = ?`
	res, err := s.writeDB.ExecContext(
		ctx, q,
		domainsRaw,
		cert.SANsHash,
		cert.ACMEProvider,
		cert.ChallengeType,
		nullStrFromPtr(cert.AccessID),
		cert.CertPEM,
		cert.PrivateKeyEnc,
		cert.Issuer,
		nullTimeToInt64(cert.NotBefore),
		nullTimeToInt64(cert.NotAfter),
		boolToInt(cert.AutoRenew),
		cert.LastRenewError,
		cert.Status,
		toUnixNano(cert.UpdatedAt),
		cert.ID,
	)
	if err != nil {
		return translateErr(err, false)
	}
	return checkRowsAffected(res)
}

func (s *Store) DeleteCertificate(ctx context.Context, id string) error {
	if strings.TrimSpace(id) == "" {
		return fmt.Errorf("%w: certificate id is required", domain.ErrInvalidInput)
	}
	res, err := s.writeDB.ExecContext(ctx, `DELETE FROM certificates WHERE id = ?`, id)
	if err != nil {
		return translateErr(err, false)
	}
	return checkRowsAffected(res)
}

// --- CertDeployments ---

const certDeploySelectCols = `
	id, certificate_id, deployer_type, target_machine_id, target_path_cert,
	target_path_key, access_id, config_json, last_deployed_version,
	status, last_error, created_at, updated_at`

func scanCertDeployment(sc scanner) (*domain.CertDeployment, error) {
	var (
		dep        domain.CertDeployment
		targetMach sql.NullString
		accessID   sql.NullString
		createdNs  int64
		updatedNs  int64
	)
	err := sc.Scan(
		&dep.ID,
		&dep.CertificateID,
		&dep.DeployerType,
		&targetMach,
		&dep.TargetPathCert,
		&dep.TargetPathKey,
		&accessID,
		&dep.ConfigJSON,
		&dep.LastDeployedVersion,
		&dep.Status,
		&dep.LastError,
		&createdNs,
		&updatedNs,
	)
	if err != nil {
		return nil, err
	}
	dep.TargetMachineID = strPtrFromNull(targetMach)
	dep.AccessID = strPtrFromNull(accessID)
	dep.CreatedAt = int64ToTime(createdNs)
	dep.UpdatedAt = int64ToTime(updatedNs)
	return &dep, nil
}

func (s *Store) CreateCertDeployment(ctx context.Context, dep *domain.CertDeployment) error {
	if dep == nil || strings.TrimSpace(dep.CertificateID) == "" || strings.TrimSpace(dep.DeployerType) == "" {
		return fmt.Errorf("%w: certificate_id and deployer_type are required", domain.ErrInvalidInput)
	}
	if dep.ID == "" {
		dep.ID = uuid.NewString()
	}
	if strings.TrimSpace(dep.ConfigJSON) == "" {
		dep.ConfigJSON = "{}"
	}
	if strings.TrimSpace(dep.Status) == "" {
		dep.Status = "pending"
	}
	now := time.Now().UTC()
	if dep.CreatedAt.IsZero() {
		dep.CreatedAt = now
	}
	if dep.UpdatedAt.IsZero() {
		dep.UpdatedAt = now
	}

	const q = `
		INSERT INTO cert_deployments (
			id, certificate_id, deployer_type, target_machine_id, target_path_cert,
			target_path_key, access_id, config_json, last_deployed_version,
			status, last_error, created_at, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
	_, err := s.writeDB.ExecContext(
		ctx, q,
		dep.ID,
		dep.CertificateID,
		strings.ToLower(strings.TrimSpace(dep.DeployerType)),
		nullStrFromPtr(dep.TargetMachineID),
		dep.TargetPathCert,
		dep.TargetPathKey,
		nullStrFromPtr(dep.AccessID),
		dep.ConfigJSON,
		dep.LastDeployedVersion,
		dep.Status,
		dep.LastError,
		toUnixNano(dep.CreatedAt),
		toUnixNano(dep.UpdatedAt),
	)
	return translateErr(err, false)
}

func (s *Store) GetCertDeployment(ctx context.Context, id string) (*domain.CertDeployment, error) {
	if strings.TrimSpace(id) == "" {
		return nil, fmt.Errorf("%w: deployment id is required", domain.ErrInvalidInput)
	}
	dep, err := scanCertDeployment(s.readDB.QueryRowContext(
		ctx,
		`SELECT `+certDeploySelectCols+` FROM cert_deployments WHERE id = ?`,
		id,
	))
	if err != nil {
		return nil, translateErr(err, false)
	}
	return dep, nil
}

func (s *Store) ListCertDeployments(ctx context.Context, certID string) ([]domain.CertDeployment, error) {
	var (
		rows *sql.Rows
		err  error
	)
	if strings.TrimSpace(certID) != "" {
		rows, err = s.readDB.QueryContext(
			ctx,
			`SELECT `+certDeploySelectCols+` FROM cert_deployments WHERE certificate_id = ? ORDER BY created_at DESC, id ASC`,
			certID,
		)
	} else {
		rows, err = s.readDB.QueryContext(
			ctx,
			`SELECT `+certDeploySelectCols+` FROM cert_deployments ORDER BY created_at DESC, id ASC`,
		)
	}
	if err != nil {
		return nil, translateErr(err, false)
	}
	defer rows.Close()

	out := []domain.CertDeployment{}
	for rows.Next() {
		d, err := scanCertDeployment(rows)
		if err != nil {
			return nil, translateErr(err, false)
		}
		out = append(out, *d)
	}
	if err := rows.Err(); err != nil {
		return nil, translateErr(err, false)
	}
	return out, nil
}

func (s *Store) ListCertDeploymentsByMachine(ctx context.Context, machineID string) ([]domain.CertDeployment, error) {
	if strings.TrimSpace(machineID) == "" {
		return []domain.CertDeployment{}, nil
	}
	rows, err := s.readDB.QueryContext(
		ctx,
		`SELECT `+certDeploySelectCols+` FROM cert_deployments WHERE target_machine_id = ? ORDER BY created_at ASC, id ASC`,
		machineID,
	)
	if err != nil {
		return nil, translateErr(err, false)
	}
	defer rows.Close()

	out := []domain.CertDeployment{}
	for rows.Next() {
		d, err := scanCertDeployment(rows)
		if err != nil {
			return nil, translateErr(err, false)
		}
		out = append(out, *d)
	}
	if err := rows.Err(); err != nil {
		return nil, translateErr(err, false)
	}
	return out, nil
}

func (s *Store) UpdateCertDeployment(ctx context.Context, dep *domain.CertDeployment) error {
	if dep == nil || strings.TrimSpace(dep.ID) == "" || strings.TrimSpace(dep.CertificateID) == "" || strings.TrimSpace(dep.DeployerType) == "" {
		return fmt.Errorf("%w: deployment id, certificate_id, and deployer_type are required", domain.ErrInvalidInput)
	}
	if strings.TrimSpace(dep.ConfigJSON) == "" {
		dep.ConfigJSON = "{}"
	}
	dep.UpdatedAt = time.Now().UTC()

	const q = `
		UPDATE cert_deployments SET
			certificate_id        = ?,
			deployer_type         = ?,
			target_machine_id     = ?,
			target_path_cert      = ?,
			target_path_key       = ?,
			access_id             = ?,
			config_json           = ?,
			last_deployed_version = ?,
			status                = ?,
			last_error            = ?,
			updated_at            = ?
		WHERE id = ?`
	res, err := s.writeDB.ExecContext(
		ctx, q,
		dep.CertificateID,
		strings.ToLower(strings.TrimSpace(dep.DeployerType)),
		nullStrFromPtr(dep.TargetMachineID),
		dep.TargetPathCert,
		dep.TargetPathKey,
		nullStrFromPtr(dep.AccessID),
		dep.ConfigJSON,
		dep.LastDeployedVersion,
		dep.Status,
		dep.LastError,
		toUnixNano(dep.UpdatedAt),
		dep.ID,
	)
	if err != nil {
		return translateErr(err, false)
	}
	return checkRowsAffected(res)
}

func (s *Store) DeleteCertDeployment(ctx context.Context, id string) error {
	if strings.TrimSpace(id) == "" {
		return fmt.Errorf("%w: deployment id is required", domain.ErrInvalidInput)
	}
	res, err := s.writeDB.ExecContext(ctx, `DELETE FROM cert_deployments WHERE id = ?`, id)
	if err != nil {
		return translateErr(err, false)
	}
	return checkRowsAffected(res)
}

// --- Certificate Binding Lookups ---

func (s *Store) ListMachinesUsingCertificate(ctx context.Context, certID string) ([]string, error) {
	if strings.TrimSpace(certID) == "" {
		return []string{}, nil
	}
	const q = `
		SELECT DISTINCT machine_id FROM (
			SELECT machine_id FROM inbounds WHERE certificate_id = ?
			UNION
			SELECT machine_id FROM nginx_configs WHERE certificate_id = ?
			UNION
			SELECT entry_machine_id AS machine_id FROM reverse_tunnels WHERE certificate_id = ?
			UNION
			SELECT target_machine_id AS machine_id FROM cert_deployments WHERE certificate_id = ? AND target_machine_id IS NOT NULL
		)
		ORDER BY machine_id ASC`
	rows, err := s.readDB.QueryContext(ctx, q, certID, certID, certID, certID)
	if err != nil {
		return nil, translateErr(err, false)
	}
	defer rows.Close()

	out := []string{}
	for rows.Next() {
		var mid string
		if err := rows.Scan(&mid); err != nil {
			return nil, translateErr(err, false)
		}
		if mid != "" {
			out = append(out, mid)
		}
	}
	if err := rows.Err(); err != nil {
		return nil, translateErr(err, false)
	}
	return out, nil
}

func (s *Store) ListInboundsByCertificate(ctx context.Context, certID string) ([]domain.Inbound, error) {
	if strings.TrimSpace(certID) == "" {
		return []domain.Inbound{}, nil
	}
	rows, err := s.readDB.QueryContext(
		ctx,
		`SELECT `+inboundSelectCols+` FROM inbounds WHERE certificate_id = ? ORDER BY created_at ASC, id ASC`,
		certID,
	)
	if err != nil {
		return nil, translateErr(err, false)
	}
	defer rows.Close()

	out := []domain.Inbound{}
	for rows.Next() {
		in, err := scanInbound(rows)
		if err != nil {
			return nil, translateErr(err, false)
		}
		out = append(out, *in)
	}
	if err := rows.Err(); err != nil {
		return nil, translateErr(err, false)
	}
	return out, nil
}
