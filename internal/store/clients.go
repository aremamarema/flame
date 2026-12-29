package store

import (
	"database/sql"
	"errors"
	"strings"
	"time"
)

const clientSelect = `
SELECT c.id, c.reseller_id, c.group_id, COALESCE(r.username,''), COALESCE(g.name,''),
       c.name, c.email, c.uuid, c.password, c.token, c.wg_private_key, c.enabled,
       c.expires_at, c.traffic_limit_bytes, c.used_bytes, c.speed_down_mbps, c.speed_up_mbps,
       c.note, c.created_at, c.updated_at, COALESCE(g.speed_down_mbps,0), COALESCE(g.speed_up_mbps,0), COALESCE(r.max_speed_mbps,0), COALESCE(r.max_traffic_bytes,0)
FROM clients c
LEFT JOIN groups g ON g.id = c.group_id
LEFT JOIN accounts r ON r.id = c.reseller_id`

func scanClient(sc interface{ Scan(...any) error }) (*Client, error) {
	c := &Client{}
	var resellerID, groupID sql.NullInt64
	var enabled int
	var expires sql.NullString
	var gDown, gUp, resellerMax int
	var resellerQuota int64
	err := sc.Scan(&c.ID, &resellerID, &groupID, &c.ResellerName, &c.GroupName,
		&c.Name, &c.Email, &c.UUID, &c.Password, &c.Token, &c.WGPrivateKey, &enabled,
		&expires, &c.TrafficLimitBytes, &c.UsedBytes, &c.SpeedDownMbps, &c.SpeedUpMbps,
		&c.Note, &c.CreatedAt, &c.UpdatedAt, &gDown, &gUp, &resellerMax, &resellerQuota)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	c.ResellerID = nullInt(resellerID)
	c.GroupID = nullInt(groupID)
	c.Enabled = enabled != 0
	c.ExpiresAt = nullStr(expires)
	var g *Group
	if c.GroupID != nil {
		g = &Group{ID: *c.GroupID, SpeedDownMbps: gDown, SpeedUpMbps: gUp}
	}
	c.EffectiveDown, c.EffectiveUp = EffectiveSpeeds(c, g, resellerMax)
	// A reseller exhaustion check is applied by callers through decorateClient.
	c.Status = c.StatusAt(time.Now(), false)
	c.resellerQuota = resellerQuota
	return c, nil
}

// decorateClient fills reseller-quota exhaustion and reseller name for a client.
func (s *Store) decorateClient(c *Client) {
	exhausted := false
	if c.ResellerID != nil && c.resellerQuota > 0 {
		if used, err := s.ResellerUsage(*c.ResellerID); err == nil && used >= c.resellerQuota {
			exhausted = true
		}
	}
	c.Status = c.StatusAt(time.Now(), exhausted)
}

// CreateClient inserts a client row and returns it.
func (s *Store) CreateClient(c *Client) (*Client, error) {
	now := Now()
	res, err := s.DB.Exec(`INSERT INTO clients
		(reseller_id, group_id, name, email, uuid, password, token, wg_private_key, enabled, expires_at, traffic_limit_bytes, speed_down_mbps, speed_up_mbps, note, created_at, updated_at)
		VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		c.ResellerID, c.GroupID, c.Name, c.Email, c.UUID, c.Password, c.Token, c.WGPrivateKey, boolInt(c.Enabled),
		c.ExpiresAt, c.TrafficLimitBytes, c.SpeedDownMbps, c.SpeedUpMbps, c.Note, now, now)
	if err != nil {
		return nil, err
	}
	id, _ := res.LastInsertId()
	return s.GetClient(id)
}

// GetClient fetches a client by id.
func (s *Store) GetClient(id int64) (*Client, error) {
	c, err := scanClient(s.DB.QueryRow(clientSelect+` WHERE c.id=?`, id))
	if err != nil {
		return nil, err
	}
	s.decorateClient(c)
	return c, nil
}

// GetClientByEmail fetches a client by email.
func (s *Store) GetClientByEmail(email string) (*Client, error) {
	c, err := scanClient(s.DB.QueryRow(clientSelect+` WHERE c.email=?`, email))
	if err != nil {
		return nil, err
	}
	s.decorateClient(c)
	return c, nil
}

// GetClientByToken fetches a client by subscription token.
func (s *Store) GetClientByToken(token string) (*Client, error) {
	c, err := scanClient(s.DB.QueryRow(clientSelect+` WHERE c.token=?`, token))
	if err != nil {
		return nil, err
	}
	s.decorateClient(c)
	return c, nil
}

// ClientFilter narrows ListClients results.
type ClientFilter struct {
	ResellerID int64
	GroupID    int64
	Search     string
	Status     string
}

// ListClients returns clients matching the filter, newest first.
func (s *Store) ListClients(f ClientFilter) ([]*Client, error) {
	q := clientSelect + ` WHERE 1=1`
	args := []any{}
	if f.ResellerID > 0 {
		q += ` AND c.reseller_id=?`
		args = append(args, f.ResellerID)
	}
	if f.GroupID > 0 {
		q += ` AND c.group_id=?`
		args = append(args, f.GroupID)
	}
	if f.Search != "" {
		q += ` AND (c.email LIKE ? OR c.name LIKE ? OR c.note LIKE ?)`
		like := "%" + f.Search + "%"
		args = append(args, like, like, like)
	}
	q += ` ORDER BY c.id DESC`
	rows, err := s.DB.Query(q, args...)
	if err != nil {
		return nil, err
	}
	out := []*Client{}
	for rows.Next() {
		c, err := scanClient(rows)
		if err != nil {
			rows.Close()
			return nil, err
		}
		out = append(out, c)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, err
	}
	rows.Close() // release the single connection before decorating (which queries again)

	// Resolve reseller traffic quotas once per reseller instead of per client.
	quotaCache := map[int64]int64{}
	filtered := out[:0]
	for _, c := range out {
		exhausted := false
		if c.ResellerID != nil && c.resellerQuota > 0 {
			used, ok := quotaCache[*c.ResellerID]
			if !ok {
				used, _ = s.ResellerUsage(*c.ResellerID)
				quotaCache[*c.ResellerID] = used
			}
			exhausted = used >= c.resellerQuota
		}
		c.Status = c.StatusAt(time.Now(), exhausted)
		if f.Status != "" && c.Status != f.Status {
			continue
		}
		filtered = append(filtered, c)
	}
	return filtered, nil
}

// UpdateClient persists mutable client fields (not used_bytes, not token).
func (s *Store) UpdateClient(c *Client) error {
	c.UpdatedAt = Now()
	if c.GroupID != nil && *c.GroupID == 0 {
		c.GroupID = nil
	}
	_, err := s.DB.Exec(`UPDATE clients SET reseller_id=?, group_id=?, name=?, email=?, uuid=?, password=?, wg_private_key=?,
		enabled=?, expires_at=?, traffic_limit_bytes=?, speed_down_mbps=?, speed_up_mbps=?, note=?, updated_at=? WHERE id=?`,
		c.ResellerID, c.GroupID, c.Name, c.Email, c.UUID, c.Password, c.WGPrivateKey,
		boolInt(c.Enabled), c.ExpiresAt, c.TrafficLimitBytes, c.SpeedDownMbps, c.SpeedUpMbps, c.Note, c.UpdatedAt, c.ID)
	if err != nil {
		return err
	}
	return nil
}

// DeleteClient removes a client.
func (s *Store) DeleteClient(id int64) error {
	_, err := s.DB.Exec(`DELETE FROM clients WHERE id=?`, id)
	return err
}

// RotateClientToken issues a new subscription token for a client.
func (s *Store) RotateClientToken(id int64, token string) error {
	_, err := s.DB.Exec(`UPDATE clients SET token=?, updated_at=? WHERE id=?`, token, Now(), id)
	return err
}

// ResetClientTraffic zeroes a client's used traffic.
func (s *Store) ResetClientTraffic(id int64) error {
	_, err := s.DB.Exec(`UPDATE clients SET used_bytes=0, updated_at=? WHERE id=?`, Now(), id)
	return err
}

// AddClientUsage adds a traffic delta to a client's lifetime counter.
func (s *Store) AddClientUsage(clientID, up, down int64) error {
	if up < 0 {
		up = 0
	}
	if down < 0 {
		down = 0
	}
	_, err := s.DB.Exec(`UPDATE clients SET used_bytes = used_bytes + ? WHERE id=?`, up+down, clientID)
	return err
}

// CountClientsByReseller counts clients owned by a reseller.
func (s *Store) CountClientsByReseller(resellerID int64) (int, error) {
	var n int
	err := s.DB.QueryRow(`SELECT COUNT(*) FROM clients WHERE reseller_id=?`, resellerID).Scan(&n)
	return n, err
}

// ResellerUsage returns the total traffic of all clients owned by a reseller.
func (s *Store) ResellerUsage(resellerID int64) (int64, error) {
	var n int64
	err := s.DB.QueryRow(`SELECT COALESCE(SUM(used_bytes),0) FROM clients WHERE reseller_id=?`, resellerID).Scan(&n)
	return n, err
}

// Slugify converts a human name into a lowercase technical identifier.
func Slugify(v string) string {
	v = strings.ToLower(strings.TrimSpace(v))
	var b strings.Builder
	prevDash := false
	for _, r := range v {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9':
			b.WriteRune(r)
			prevDash = false
		default:
			if !prevDash && b.Len() > 0 {
				b.WriteByte('-')
				prevDash = true
			}
		}
	}
	return strings.Trim(b.String(), "-")
}

// UsageDelta accumulates queued traffic per client email (used by node reports).
type UsageDelta struct {
	Email string `json:"email"`
	Up    int64  `json:"up"`
	Down  int64  `json:"down"`
}
