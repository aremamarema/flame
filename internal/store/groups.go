package store

import (
	"database/sql"
	"errors"
)

const groupSelect = `SELECT g.id, g.name, g.description, g.speed_down_mbps, g.speed_up_mbps,
	(SELECT COUNT(*) FROM clients c WHERE c.group_id = g.id), g.created_at, g.updated_at FROM groups g`

func scanGroup(sc interface{ Scan(...any) error }) (*Group, error) {
	g := &Group{}
	err := sc.Scan(&g.ID, &g.Name, &g.Description, &g.SpeedDownMbps, &g.SpeedUpMbps, &g.Members, &g.CreatedAt, &g.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return g, err
}

// CreateGroup inserts a client group.
func (s *Store) CreateGroup(g *Group) (*Group, error) {
	now := Now()
	res, err := s.DB.Exec(`INSERT INTO groups (name, description, speed_down_mbps, speed_up_mbps, created_at, updated_at) VALUES (?,?,?,?,?,?)`,
		g.Name, g.Description, g.SpeedDownMbps, g.SpeedUpMbps, now, now)
	if err != nil {
		return nil, err
	}
	id, _ := res.LastInsertId()
	return s.GetGroup(id)
}

// GetGroup fetches a group by id.
func (s *Store) GetGroup(id int64) (*Group, error) {
	return scanGroup(s.DB.QueryRow(groupSelect+` WHERE g.id=?`, id))
}

// ListGroups returns all groups with member counts.
func (s *Store) ListGroups() ([]*Group, error) {
	rows, err := s.DB.Query(groupSelect + ` ORDER BY g.id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*Group{}
	for rows.Next() {
		g, err := scanGroup(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, g)
	}
	return out, rows.Err()
}

// UpdateGroup persists mutable group fields.
func (s *Store) UpdateGroup(g *Group) error {
	g.UpdatedAt = Now()
	_, err := s.DB.Exec(`UPDATE groups SET name=?, description=?, speed_down_mbps=?, speed_up_mbps=?, updated_at=? WHERE id=?`,
		g.Name, g.Description, g.SpeedDownMbps, g.SpeedUpMbps, g.UpdatedAt, g.ID)
	return err
}

// DeleteGroup removes a group; its members become ungrouped.
func (s *Store) DeleteGroup(id int64) error {
	_, err := s.DB.Exec(`DELETE FROM groups WHERE id=?`, id)
	return err
}
