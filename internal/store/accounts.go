package store

import (
	"database/sql"
	"errors"
)

const accountCols = `id, username, password_hash, role, enabled, max_clients, max_traffic_bytes, max_speed_mbps, created_at, updated_at`

func scanAccount(sc interface{ Scan(...any) error }) (*Account, error) {
	a := &Account{}
	var enabled int
	err := sc.Scan(&a.ID, &a.Username, &a.PasswordHash, &a.Role, &enabled, &a.MaxClients, &a.MaxTrafficBytes, &a.MaxSpeedMbps, &a.CreatedAt, &a.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	a.Enabled = enabled != 0
	return a, nil
}

// CreateAccount inserts a new admin or reseller account.
func (s *Store) CreateAccount(username, passwordHash, role string, maxClients int, maxTrafficBytes int64, maxSpeedMbps int) (*Account, error) {
	now := Now()
	res, err := s.DB.Exec(`INSERT INTO accounts (username, password_hash, role, enabled, max_clients, max_traffic_bytes, max_speed_mbps, created_at, updated_at) VALUES (?,?,?,1,?,?,?,?,?)`,
		username, passwordHash, role, maxClients, maxTrafficBytes, maxSpeedMbps, now, now)
	if err != nil {
		return nil, err
	}
	id, _ := res.LastInsertId()
	return s.GetAccount(id)
}

// GetAccount fetches an account by id.
func (s *Store) GetAccount(id int64) (*Account, error) {
	return scanAccount(s.DB.QueryRow(`SELECT `+accountCols+` FROM accounts WHERE id=?`, id))
}

// GetAccountByUsername fetches an account by login name.
func (s *Store) GetAccountByUsername(username string) (*Account, error) {
	return scanAccount(s.DB.QueryRow(`SELECT `+accountCols+` FROM accounts WHERE username=?`, username))
}

// ListAccounts returns all accounts ordered by id.
func (s *Store) ListAccounts() ([]*Account, error) {
	rows, err := s.DB.Query(`SELECT ` + accountCols + ` FROM accounts ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*Account{}
	for rows.Next() {
		a, err := scanAccount(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// CountAccounts returns the number of accounts.
func (s *Store) CountAccounts() (int, error) {
	var n int
	err := s.DB.QueryRow(`SELECT COUNT(*) FROM accounts`).Scan(&n)
	return n, err
}

// UpdateAccount persists mutable account fields and an optional new password hash.
func (s *Store) UpdateAccount(a *Account, newPasswordHash string) error {
	a.UpdatedAt = Now()
	if newPasswordHash != "" {
		a.PasswordHash = newPasswordHash
	}
	_, err := s.DB.Exec(`UPDATE accounts SET username=?, password_hash=?, enabled=?, max_clients=?, max_traffic_bytes=?, max_speed_mbps=?, updated_at=? WHERE id=?`,
		a.Username, a.PasswordHash, boolInt(a.Enabled), a.MaxClients, a.MaxTrafficBytes, a.MaxSpeedMbps, a.UpdatedAt, a.ID)
	return err
}

// DeleteAccount removes an account (clients owned by it are kept, unassigned).
func (s *Store) DeleteAccount(id int64) error {
	_, err := s.DB.Exec(`DELETE FROM accounts WHERE id=?`, id)
	return err
}

// ---------------- sessions ----------------

// CreateSession stores a hashed session token.
func (s *Store) CreateSession(tokenHash string, accountID int64, expiresAt string) error {
	_, err := s.DB.Exec(`INSERT INTO sessions (token_hash, account_id, expires_at, created_at) VALUES (?,?,?,?)`, tokenHash, accountID, expiresAt, Now())
	return err
}

// GetSessionAccount resolves a session token to an enabled account.
func (s *Store) GetSessionAccount(tokenHash string) (*Account, error) {
	row := s.DB.QueryRow(`SELECT a.id, a.username, a.password_hash, a.role, a.enabled, a.max_clients, a.max_traffic_bytes, a.max_speed_mbps, a.created_at, a.updated_at
		FROM sessions s JOIN accounts a ON a.id = s.account_id WHERE s.token_hash=? AND s.expires_at > ? AND a.enabled = 1`, tokenHash, Now())
	return scanAccount(row)
}

// DeleteSession removes a session.
func (s *Store) DeleteSession(tokenHash string) error {
	_, err := s.DB.Exec(`DELETE FROM sessions WHERE token_hash=?`, tokenHash)
	return err
}

// DeleteSessionsForAccount revokes all sessions of an account.
func (s *Store) DeleteSessionsForAccount(accountID int64) error {
	_, err := s.DB.Exec(`DELETE FROM sessions WHERE account_id=?`, accountID)
	return err
}

// CleanupSessions removes expired sessions.
func (s *Store) CleanupSessions() error {
	_, err := s.DB.Exec(`DELETE FROM sessions WHERE expires_at <= ?`, Now())
	return err
}
