package store

import (
	"database/sql"
	"errors"
	"strings"
)

const domainCols = `id, hostname, admin_enabled, sub_enabled, is_primary_admin, is_primary_sub, tls_mode, cert_status, cert_error, last_check_at, created_at`

func scanDomain(sc interface{ Scan(...any) error }) (*Domain, error) {
	d := &Domain{}
	var admin, sub, primAdmin, primSub int
	var lastCheck sql.NullString
	err := sc.Scan(&d.ID, &d.Hostname, &admin, &sub, &primAdmin, &primSub, &d.TLSMode, &d.CertStatus, &d.CertError, &lastCheck, &d.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	d.AdminEnabled = admin != 0
	d.SubEnabled = sub != 0
	d.IsPrimaryAdmin = primAdmin != 0
	d.IsPrimarySub = primSub != 0
	d.LastCheckAt = nullStr(lastCheck)
	return d, nil
}

// NormalizeHostname lowercases and trims a hostname.
func NormalizeHostname(h string) string {
	h = strings.ToLower(strings.TrimSpace(h))
	h = strings.TrimSuffix(h, ".")
	return h
}

// CreateDomain inserts a hostname entry.
func (s *Store) CreateDomain(d *Domain) (*Domain, error) {
	d.Hostname = NormalizeHostname(d.Hostname)
	if d.TLSMode == "" {
		d.TLSMode = "acme"
	}
	res, err := s.DB.Exec(`INSERT INTO domains (hostname, admin_enabled, sub_enabled, is_primary_admin, is_primary_sub, tls_mode, cert_status, cert_error, created_at)
		VALUES (?,?,?,?,?,?,?,?,?)`,
		d.Hostname, boolInt(d.AdminEnabled), boolInt(d.SubEnabled), boolInt(d.IsPrimaryAdmin), boolInt(d.IsPrimarySub), d.TLSMode, "pending", "", Now())
	if err != nil {
		return nil, err
	}
	id, _ := res.LastInsertId()
	return s.GetDomain(id)
}

// GetDomain fetches a domain by id.
func (s *Store) GetDomain(id int64) (*Domain, error) {
	return scanDomain(s.DB.QueryRow(`SELECT `+domainCols+` FROM domains WHERE id=?`, id))
}

// GetDomainByHostname fetches a domain by hostname.
func (s *Store) GetDomainByHostname(hostname string) (*Domain, error) {
	return scanDomain(s.DB.QueryRow(`SELECT `+domainCols+` FROM domains WHERE hostname=?`, NormalizeHostname(hostname)))
}

// ListDomains returns all domains.
func (s *Store) ListDomains() ([]*Domain, error) {
	rows, err := s.DB.Query(`SELECT ` + domainCols + ` FROM domains ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*Domain{}
	for rows.Next() {
		d, err := scanDomain(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

// UpdateDomain persists mutable domain fields.
func (s *Store) UpdateDomain(d *Domain) error {
	_, err := s.DB.Exec(`UPDATE domains SET hostname=?, admin_enabled=?, sub_enabled=?, is_primary_admin=?, is_primary_sub=?, tls_mode=?, cert_status=?, cert_error=? WHERE id=?`,
		NormalizeHostname(d.Hostname), boolInt(d.AdminEnabled), boolInt(d.SubEnabled), boolInt(d.IsPrimaryAdmin), boolInt(d.IsPrimarySub), d.TLSMode, d.CertStatus, d.CertError, d.ID)
	return err
}

// DeleteDomain removes a domain entry.
func (s *Store) DeleteDomain(id int64) error {
	_, err := s.DB.Exec(`DELETE FROM domains WHERE id=?`, id)
	return err
}

// SetDomainCertStatus records certificate issuance state.
func (s *Store) SetDomainCertStatus(id int64, status, errMsg string) {
	_, _ = s.DB.Exec(`UPDATE domains SET cert_status=?, cert_error=?, last_check_at=? WHERE id=?`, status, errMsg, Now(), id)
}

// TLSHostnames returns every hostname the panel should be able to issue certificates for.
func (s *Store) TLSHostnames() []string {
	seen := map[string]bool{}
	out := []string{}
	add := func(h string) {
		h = NormalizeHostname(h)
		if h == "" || seen[h] {
			return
		}
		seen[h] = true
		out = append(out, h)
	}
	if rows, err := s.DB.Query(`SELECT hostname FROM domains WHERE admin_enabled=1 OR sub_enabled=1`); err == nil {
		for rows.Next() {
			var h string
			if rows.Scan(&h) == nil {
				add(h)
			}
		}
		rows.Close()
	}
	if rows, err := s.DB.Query(`SELECT address FROM nodes WHERE enabled=1 AND address <> ''`); err == nil {
		for rows.Next() {
			var h string
			if rows.Scan(&h) == nil {
				add(h)
			}
		}
		rows.Close()
	}
	return out
}

// IsPanelHostname reports whether hostname is served by the panel (admin or subscription).
func (s *Store) IsPanelHostname(hostname string) bool {
	d, err := s.GetDomainByHostname(hostname)
	if err != nil {
		return false
	}
	return d.AdminEnabled || d.SubEnabled
}
