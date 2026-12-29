package store

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	_ "modernc.org/sqlite"
)

// Store wraps the SQLite database.
type Store struct {
	DB *sql.DB
}

// ErrNotFound is returned when a row does not exist.
var ErrNotFound = errors.New("not found")

// Now returns the current UTC time in the storage format.
func Now() string { return time.Now().UTC().Format(time.RFC3339) }

const schema = `
CREATE TABLE IF NOT EXISTS accounts (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  username TEXT NOT NULL UNIQUE,
  password_hash TEXT NOT NULL,
  role TEXT NOT NULL CHECK(role IN ('admin','reseller')),
  enabled INTEGER NOT NULL DEFAULT 1,
  max_clients INTEGER NOT NULL DEFAULT 0,
  max_traffic_bytes INTEGER NOT NULL DEFAULT 0,
  max_speed_mbps INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS sessions (
  token_hash TEXT PRIMARY KEY,
  account_id INTEGER NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
  expires_at TEXT NOT NULL,
  created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS groups (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT NOT NULL UNIQUE,
  description TEXT NOT NULL DEFAULT '',
  speed_down_mbps INTEGER NOT NULL DEFAULT 0,
  speed_up_mbps INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS nodes (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT NOT NULL,
  address TEXT NOT NULL DEFAULT '',
  token_hash TEXT NOT NULL UNIQUE,
  token_hint TEXT NOT NULL DEFAULT '',
  enabled INTEGER NOT NULL DEFAULT 1,
  version TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'offline',
  last_seen_at TEXT,
  cores_json TEXT NOT NULL DEFAULT '[]',
  applied_revision TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS inbounds (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  node_id INTEGER NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
  tag TEXT NOT NULL,
  protocol TEXT NOT NULL,
  listen_port INTEGER NOT NULL,
  network TEXT NOT NULL DEFAULT 'tcp',
  security TEXT NOT NULL DEFAULT 'none',
  sni TEXT NOT NULL DEFAULT '',
  path TEXT NOT NULL DEFAULT '',
  flow TEXT NOT NULL DEFAULT '',
  settings_json TEXT NOT NULL DEFAULT '{}',
  enabled INTEGER NOT NULL DEFAULT 1,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  UNIQUE(node_id, tag)
);
CREATE TABLE IF NOT EXISTS clients (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  reseller_id INTEGER REFERENCES accounts(id) ON DELETE SET NULL,
  group_id INTEGER REFERENCES groups(id) ON DELETE SET NULL,
  name TEXT NOT NULL,
  email TEXT NOT NULL UNIQUE,
  uuid TEXT NOT NULL,
  password TEXT NOT NULL DEFAULT '',
  token TEXT NOT NULL UNIQUE,
  wg_private_key TEXT NOT NULL DEFAULT '',
  enabled INTEGER NOT NULL DEFAULT 1,
  expires_at TEXT,
  traffic_limit_bytes INTEGER NOT NULL DEFAULT 0,
  used_bytes INTEGER NOT NULL DEFAULT 0,
  speed_down_mbps INTEGER NOT NULL DEFAULT 0,
  speed_up_mbps INTEGER NOT NULL DEFAULT 0,
  note TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS traffic_daily (
  day TEXT NOT NULL,
  client_id INTEGER NOT NULL,
  node_id INTEGER NOT NULL,
  up_bytes INTEGER NOT NULL DEFAULT 0,
  down_bytes INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (day, client_id, node_id)
);
CREATE TABLE IF NOT EXISTS domains (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  hostname TEXT NOT NULL UNIQUE,
  admin_enabled INTEGER NOT NULL DEFAULT 0,
  sub_enabled INTEGER NOT NULL DEFAULT 0,
  is_primary_admin INTEGER NOT NULL DEFAULT 0,
  is_primary_sub INTEGER NOT NULL DEFAULT 0,
  tls_mode TEXT NOT NULL DEFAULT 'acme',
  cert_status TEXT NOT NULL DEFAULT 'pending',
  cert_error TEXT NOT NULL DEFAULT '',
  last_check_at TEXT,
  created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS settings (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS audit_log (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  account_id INTEGER,
  actor TEXT NOT NULL DEFAULT '',
  action TEXT NOT NULL,
  details TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_inbounds_node ON inbounds(node_id);
CREATE INDEX IF NOT EXISTS idx_clients_reseller ON clients(reseller_id);
CREATE INDEX IF NOT EXISTS idx_clients_group ON clients(group_id);
CREATE INDEX IF NOT EXISTS idx_sessions_account ON sessions(account_id);
CREATE INDEX IF NOT EXISTS idx_traffic_day ON traffic_daily(day);
CREATE INDEX IF NOT EXISTS idx_audit_created ON audit_log(created_at);
`

var defaultSettings = map[string]string{
	"panel_name":               "Flame",
	"acme_email":               "",
	"sub_base_url":             "",
	"panel_base_url":           "",
	"sub_title":                "Flame VPN",
	"sub_show_stats":           "1",
	"allow_ip_admin":           "1",
	"default_speed_down_mbps":  "0",
	"default_speed_up_mbps":    "0",
	"default_traffic_limit_gb": "0",
	"default_expiry_days":      "0",
	"default_group_id":         "0",
	"sstp_backend_enabled":     "0",
	"server_public_ip":         "",
}

// Open opens (and migrates) the SQLite database at path.
func Open(path string) (*Store, error) {
	memory := path == ":memory:" || strings.HasPrefix(path, "file:")
	if !memory {
		if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
			return nil, err
		}
	}
	var dsn string
	if memory {
		if path == ":memory:" {
			dsn = "file::memory:?cache=shared&_pragma=foreign_keys(1)&_pragma=busy_timeout(5000)"
		} else {
			dsn = path
		}
	} else {
		dsn = fmt.Sprintf("file:%s?_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)&_pragma=foreign_keys(1)", filepath.ToSlash(path))
	}
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	// SQLite handles one writer; a single connection keeps behaviour predictable.
	db.SetMaxOpenConns(1)
	if _, err := db.Exec(schema); err != nil {
		db.Close()
		return nil, fmt.Errorf("migrate: %w", err)
	}
	s := &Store{DB: db}
	for k, v := range defaultSettings {
		if _, err := db.Exec(`INSERT OR IGNORE INTO settings(key, value) VALUES(?, ?)`, k, v); err != nil {
			db.Close()
			return nil, err
		}
	}
	if err := s.migrate(); err != nil {
		db.Close()
		return nil, fmt.Errorf("migrate columns: %w", err)
	}
	return s, nil
}

// migrate adds columns that were introduced after the first release so that
// existing databases keep working without manual intervention.
func (s *Store) migrate() error {
	cols := []struct{ table, column, ddl string }{
		{"clients", "group_id", `ALTER TABLE clients ADD COLUMN group_id INTEGER REFERENCES groups(id) ON DELETE SET NULL`},
		{"clients", "wg_private_key", `ALTER TABLE clients ADD COLUMN wg_private_key TEXT NOT NULL DEFAULT ''`},
	}
	for _, c := range cols {
		var n int
		if err := s.DB.QueryRow(`SELECT COUNT(*) FROM pragma_table_info(?) WHERE name=?`, c.table, c.column).Scan(&n); err != nil {
			return err
		}
		if n == 0 {
			if _, err := s.DB.Exec(c.ddl); err != nil {
				return err
			}
		}
	}
	return nil
}

// Close closes the database.
func (s *Store) Close() error { return s.DB.Close() }

// --- settings ---

// GetSetting returns a setting value or "".
func (s *Store) GetSetting(key string) string {
	var v string
	_ = s.DB.QueryRow(`SELECT value FROM settings WHERE key = ?`, key).Scan(&v)
	return v
}

// SetSetting upserts a setting.
func (s *Store) SetSetting(key, value string) error {
	_, err := s.DB.Exec(`INSERT INTO settings(key, value) VALUES(?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value`, key, value)
	return err
}

// AllSettings returns every setting.
func (s *Store) AllSettings() map[string]string {
	out := map[string]string{}
	rows, err := s.DB.Query(`SELECT key, value FROM settings`)
	if err != nil {
		return out
	}
	defer rows.Close()
	for rows.Next() {
		var k, v string
		if rows.Scan(&k, &v) == nil {
			out[k] = v
		}
	}
	return out
}

// --- audit ---

// AddAudit writes an audit record. accountID <= 0 stores NULL.
func (s *Store) AddAudit(accountID int64, actor, action, details string) {
	if len(details) > 2000 {
		details = details[:2000]
	}
	var acc any
	if accountID > 0 {
		acc = accountID
	}
	_, _ = s.DB.Exec(`INSERT INTO audit_log(account_id, actor, action, details, created_at) VALUES(?,?,?,?,?)`,
		acc, actor, action, details, Now())
}

// ListAudit returns recent audit entries. resellerID > 0 scopes to that account.
func (s *Store) ListAudit(limit int, resellerID int64) ([]*AuditEntry, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	q := `SELECT id, account_id, actor, action, details, created_at FROM audit_log`
	args := []any{}
	if resellerID > 0 {
		q += ` WHERE account_id=?`
		args = append(args, resellerID)
	}
	q += ` ORDER BY id DESC LIMIT ?`
	args = append(args, limit)
	rows, err := s.DB.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*AuditEntry{}
	for rows.Next() {
		e := &AuditEntry{}
		var acc sql.NullInt64
		if err := rows.Scan(&e.ID, &acc, &e.Actor, &e.Action, &e.Details, &e.CreatedAt); err != nil {
			return nil, err
		}
		if acc.Valid {
			v := acc.Int64
			e.AccountID = &v
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// --- small helpers ---

func nullStr(ns sql.NullString) *string {
	if !ns.Valid {
		return nil
	}
	v := ns.String
	return &v
}

func nullInt(ni sql.NullInt64) *int64 {
	if !ni.Valid {
		return nil
	}
	v := ni.Int64
	return &v
}

func marshal(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}
