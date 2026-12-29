package store

import (
	"database/sql"
	"encoding/json"
	"errors"
)

const inboundSelect = `SELECT i.id, i.node_id, COALESCE(n.name,''), i.tag, i.protocol, i.listen_port, i.network, i.security,
	i.sni, i.path, i.flow, i.settings_json, i.enabled, i.created_at, i.updated_at
	FROM inbounds i LEFT JOIN nodes n ON n.id = i.node_id`

func scanInbound(sc interface{ Scan(...any) error }) (*Inbound, error) {
	in := &Inbound{}
	var settingsJSON string
	var enabled int
	err := sc.Scan(&in.ID, &in.NodeID, &in.NodeName, &in.Tag, &in.Protocol, &in.ListenPort, &in.Network,
		&in.Security, &in.SNI, &in.Path, &in.Flow, &settingsJSON, &enabled, &in.CreatedAt, &in.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	in.Enabled = enabled != 0
	in.Settings = map[string]any{}
	if settingsJSON != "" {
		_ = json.Unmarshal([]byte(settingsJSON), &in.Settings)
	}
	return in, nil
}

func (in *Inbound) settingsJSON() string {
	if in.Settings == nil {
		return "{}"
	}
	return marshal(in.Settings)
}

// CreateInbound inserts an inbound.
func (s *Store) CreateInbound(in *Inbound) (*Inbound, error) {
	now := Now()
	res, err := s.DB.Exec(`INSERT INTO inbounds (node_id, tag, protocol, listen_port, network, security, sni, path, flow, settings_json, enabled, created_at, updated_at)
		VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		in.NodeID, in.Tag, in.Protocol, in.ListenPort, in.Network, in.Security, in.SNI, in.Path, in.Flow, in.settingsJSON(), boolInt(in.Enabled), now, now)
	if err != nil {
		return nil, err
	}
	id, _ := res.LastInsertId()
	return s.GetInbound(id)
}

// GetInbound fetches an inbound by id.
func (s *Store) GetInbound(id int64) (*Inbound, error) {
	return scanInbound(s.DB.QueryRow(inboundSelect+` WHERE i.id=?`, id))
}

// ListInbounds returns inbounds, optionally filtered by node.
func (s *Store) ListInbounds(nodeID int64) ([]*Inbound, error) {
	q := inboundSelect
	args := []any{}
	if nodeID > 0 {
		q += ` WHERE i.node_id=?`
		args = append(args, nodeID)
	}
	q += ` ORDER BY i.node_id, i.id`
	rows, err := s.DB.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*Inbound{}
	for rows.Next() {
		in, err := scanInbound(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, in)
	}
	return out, rows.Err()
}

// UpdateInbound persists mutable inbound fields.
func (s *Store) UpdateInbound(in *Inbound) error {
	in.UpdatedAt = Now()
	_, err := s.DB.Exec(`UPDATE inbounds SET tag=?, protocol=?, listen_port=?, network=?, security=?, sni=?, path=?, flow=?, settings_json=?, enabled=?, updated_at=? WHERE id=?`,
		in.Tag, in.Protocol, in.ListenPort, in.Network, in.Security, in.SNI, in.Path, in.Flow, in.settingsJSON(), boolInt(in.Enabled), in.UpdatedAt, in.ID)
	return err
}

// DeleteInbound removes an inbound.
func (s *Store) DeleteInbound(id int64) error {
	_, err := s.DB.Exec(`DELETE FROM inbounds WHERE id=?`, id)
	return err
}

// CountInbounds returns the total number of inbounds.
func (s *Store) CountInbounds() (int, error) {
	var n int
	err := s.DB.QueryRow(`SELECT COUNT(*) FROM inbounds`).Scan(&n)
	return n, err
}
