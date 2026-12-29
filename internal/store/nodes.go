package store

import (
	"database/sql"
	"encoding/json"
	"errors"
	"time"
)

const nodeSelect = `SELECT n.id, n.name, n.address, n.token_hash, n.token_hint, n.enabled, n.version, n.status,
	n.last_seen_at, n.applied_revision, n.cores_json, n.created_at, n.updated_at,
	(SELECT COUNT(*) FROM inbounds i WHERE i.node_id = n.id),
	(SELECT COUNT(*) FROM inbounds i WHERE i.node_id = n.id AND i.enabled = 1)
	FROM nodes n`

// NodeOnlineWindow is how long after the last report a node is still considered online.
const NodeOnlineWindow = 45 * time.Second

func scanNode(sc interface{ Scan(...any) error }) (*Node, error) {
	n := &Node{}
	var enabled int
	var lastSeen sql.NullString
	var coresJSON string
	err := sc.Scan(&n.ID, &n.Name, &n.Address, &n.TokenHash, &n.TokenHint, &enabled, &n.Version, &n.Status,
		&lastSeen, &n.AppliedRevision, &coresJSON, &n.CreatedAt, &n.UpdatedAt, &n.Inbounds, &n.Clients)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	n.Enabled = enabled != 0
	n.LastSeenAt = nullStr(lastSeen)
	n.Cores = []CoreStatus{}
	_ = json.Unmarshal([]byte(coresJSON), &n.Cores)
	if n.Status == "online" && !n.Online() {
		n.Status = "offline"
	}
	return n, nil
}

// Online reports whether the node reported recently.
func (n *Node) Online() bool {
	if n.LastSeenAt == nil {
		return false
	}
	t, err := time.Parse(time.RFC3339, *n.LastSeenAt)
	if err != nil {
		return false
	}
	return time.Since(t) < NodeOnlineWindow
}

// CreateNode inserts a node. tokenHash is sha256(token).
func (s *Store) CreateNode(name, address, tokenHash, tokenHint string) (*Node, error) {
	now := Now()
	res, err := s.DB.Exec(`INSERT INTO nodes (name, address, token_hash, token_hint, enabled, status, created_at, updated_at) VALUES (?,?,?,?,1,'offline',?,?)`,
		name, address, tokenHash, tokenHint, now, now)
	if err != nil {
		return nil, err
	}
	id, _ := res.LastInsertId()
	return s.GetNode(id)
}

// GetNode fetches a node by id.
func (s *Store) GetNode(id int64) (*Node, error) {
	return scanNode(s.DB.QueryRow(nodeSelect+` WHERE n.id=?`, id))
}

// GetNodeByToken fetches a node by the hash of its agent token.
func (s *Store) GetNodeByToken(tokenHash string) (*Node, error) {
	return scanNode(s.DB.QueryRow(nodeSelect+` WHERE n.token_hash=?`, tokenHash))
}

// ListNodes returns all nodes.
func (s *Store) ListNodes() ([]*Node, error) {
	rows, err := s.DB.Query(nodeSelect + ` ORDER BY n.id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*Node{}
	for rows.Next() {
		n, err := scanNode(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, n)
	}
	return out, rows.Err()
}

// CountNodes returns the number of nodes.
func (s *Store) CountNodes() (int, error) {
	var n int
	err := s.DB.QueryRow(`SELECT COUNT(*) FROM nodes`).Scan(&n)
	return n, err
}

// UpdateNode persists mutable node fields (not status/report fields).
func (s *Store) UpdateNode(n *Node) error {
	n.UpdatedAt = Now()
	_, err := s.DB.Exec(`UPDATE nodes SET name=?, address=?, enabled=?, updated_at=? WHERE id=?`,
		n.Name, n.Address, boolInt(n.Enabled), n.UpdatedAt, n.ID)
	return err
}

// UpdateNodeToken replaces the node token hash/hint.
func (s *Store) UpdateNodeToken(id int64, tokenHash, tokenHint string) error {
	_, err := s.DB.Exec(`UPDATE nodes SET token_hash=?, token_hint=?, updated_at=? WHERE id=?`, tokenHash, tokenHint, Now(), id)
	return err
}

// DeleteNode removes a node and its inbounds.
func (s *Store) DeleteNode(id int64) error {
	_, err := s.DB.Exec(`DELETE FROM nodes WHERE id=?`, id)
	return err
}

// NodeReport is the runtime state sent by an agent.
type NodeReport struct {
	Version         string       `json:"version"`
	AppliedRevision string       `json:"applied_revision"`
	Cores           []CoreStatus `json:"cores"`
	Usage           []UsageReport `json:"usage"`
	Message         string       `json:"message,omitempty"`
}

// ApplyNodeReport records an agent heartbeat and adds traffic usage.
func (s *Store) ApplyNodeReport(nodeID int64, r NodeReport) error {
	now := Now()
	if r.Cores == nil {
		r.Cores = []CoreStatus{}
	}
	_, err := s.DB.Exec(`UPDATE nodes SET version=?, status='online', last_seen_at=?, applied_revision=?, cores_json=?, updated_at=? WHERE id=?`,
		r.Version, now, r.AppliedRevision, marshal(r.Cores), now, nodeID)
	if err != nil {
		return err
	}
	day := time.Now().UTC().Format("2006-01-02")
	for _, u := range r.Usage {
		if u.Up < 0 {
			u.Up = 0
		}
		if u.Down < 0 {
			u.Down = 0
		}
		total := u.Up + u.Down
		if total == 0 {
			continue
		}
		c, err := s.GetClientByEmail(u.Email)
		if err != nil {
			continue
		}
		_, _ = s.DB.Exec(`UPDATE clients SET used_bytes = used_bytes + ? WHERE id=?`, total, c.ID)
		_, _ = s.DB.Exec(`INSERT INTO traffic_daily(day, client_id, node_id, up_bytes, down_bytes) VALUES (?,?,?,?,?)
			ON CONFLICT(day, client_id, node_id) DO UPDATE SET up_bytes = up_bytes + excluded.up_bytes, down_bytes = down_bytes + excluded.down_bytes`,
			day, c.ID, nodeID, u.Up, u.Down)
	}
	return nil
}

// TrafficSeries returns the last n daily traffic totals across all clients/nodes (oldest first).
func (s *Store) TrafficSeries(days int) ([]TrafficPoint, error) {
	if days <= 0 || days > 366 {
		days = 30
	}
	since := time.Now().UTC().AddDate(0, 0, -days).Format("2006-01-02")
	rows, err := s.DB.Query(`SELECT day, COALESCE(SUM(up_bytes),0), COALESCE(SUM(down_bytes),0) FROM traffic_daily WHERE day >= ? GROUP BY day ORDER BY day`, since)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []TrafficPoint{}
	for rows.Next() {
		var p TrafficPoint
		if err := rows.Scan(&p.Day, &p.UpBytes, &p.DownBytes); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// TotalTraffic returns lifetime up/down traffic summed from the daily table.
func (s *Store) TotalTraffic() (up, down int64, err error) {
	err = s.DB.QueryRow(`SELECT COALESCE(SUM(up_bytes),0), COALESCE(SUM(down_bytes),0) FROM traffic_daily`).Scan(&up, &down)
	return
}
