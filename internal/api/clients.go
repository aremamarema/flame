package api

import (
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"flame/internal/protocol"
	"flame/internal/store"
)

func (s *Server) subEntries() []protocol.SubEntry {
	inbounds, err := s.Store.ListInbounds(0)
	if err != nil {
		return nil
	}
	nodes, err := s.Store.ListNodes()
	if err != nil {
		return nil
	}
	byID := map[int64]*store.Node{}
	for _, n := range nodes {
		byID[n.ID] = n
	}
	out := []protocol.SubEntry{}
	for _, in := range inbounds {
		if !in.Enabled {
			continue
		}
		n := byID[in.NodeID]
		if n == nil || !n.Enabled || n.Address == "" {
			continue
		}
		out = append(out, protocol.SubEntry{
			Inbound: storeInboundSpec(in),
			Node:    protocol.SubNode{ID: n.ID, Name: n.Name, Address: n.Address},
		})
	}
	return out
}

func storeInboundSpec(in *store.Inbound) protocol.InboundSpec {
	return protocol.InboundSpec{
		ID: in.ID, Tag: in.Tag, Protocol: in.Protocol, ListenPort: in.ListenPort, Network: in.Network,
		Security: in.Security, SNI: in.SNI, Path: in.Path, Flow: in.Flow, Settings: in.Settings,
	}
}

func clientToSpec(c *store.Client) protocol.ClientSpec {
	var groupID int64
	if c.GroupID != nil {
		groupID = *c.GroupID
	}
	return protocol.ClientSpec{
		ID: c.ID, Email: c.Email, Name: c.Name, UUID: c.UUID, Password: c.Password,
		WGPrivateKey: c.WGPrivateKey, GroupID: groupID,
		SpeedDownMbps: c.EffectiveDown, SpeedUpMbps: c.EffectiveUp,
	}
}

func (s *Server) clientSubscriptionURL(c *store.Client) string {
	base := s.subBaseURL()
	if base == "" {
		return "/sub/" + c.Token
	}
	return base + "/sub/" + c.Token
}

func (s *Server) decorateClient(c *store.Client) {
	c.SubscriptionPath = "/sub/" + c.Token
}

func (s *Server) canAccessClient(acc *store.Account, c *store.Client) bool {
	if acc.IsAdmin() {
		return true
	}
	return c.ResellerID != nil && *c.ResellerID == acc.ID
}

func (s *Server) loadClientForAccount(w http.ResponseWriter, r *http.Request) (*store.Client, *store.Account, bool) {
	acc := accountFrom(r)
	id, ok := pathID(r)
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid id")
		return nil, nil, false
	}
	c, err := s.Store.GetClient(id)
	if err != nil {
		writeErr(w, http.StatusNotFound, "client not found")
		return nil, nil, false
	}
	if !s.canAccessClient(acc, c) {
		writeErr(w, http.StatusForbidden, "access denied")
		return nil, nil, false
	}
	return c, acc, true
}

func (s *Server) handleListClients(w http.ResponseWriter, r *http.Request) {
	acc := accountFrom(r)
	f := store.ClientFilter{Search: strings.TrimSpace(r.URL.Query().Get("search")), Status: r.URL.Query().Get("status")}
	if acc.IsAdmin() {
		if v, _ := parseInt64(r.URL.Query().Get("reseller_id")); v > 0 {
			f.ResellerID = v
		}
	} else {
		f.ResellerID = acc.ID
	}
	if v, _ := parseInt64(r.URL.Query().Get("group_id")); v > 0 {
		f.GroupID = v
	}
	clients, err := s.Store.ListClients(f)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	for _, c := range clients {
		s.decorateClient(c)
	}
	writeJSON(w, http.StatusOK, map[string]any{"clients": clients})
}

func (s *Server) handleGetClient(w http.ResponseWriter, r *http.Request) {
	c, _, ok := s.loadClientForAccount(w, r)
	if !ok {
		return
	}
	s.decorateClient(c)
	writeJSON(w, http.StatusOK, c)
}

type clientReq struct {
	Name              *string `json:"name"`
	Email             *string `json:"email"`
	GroupID           *int64  `json:"group_id"`
	Enabled           *bool   `json:"enabled"`
	ExpiresAt         *string `json:"expires_at"`
	TrafficLimitBytes *int64  `json:"traffic_limit_bytes"`
	SpeedDownMbps     *int    `json:"speed_down_mbps"`
	SpeedUpMbps       *int    `json:"speed_up_mbps"`
	Note              *string `json:"note"`
	ResellerID        *int64  `json:"reseller_id"`
}

func parseExpiry(v string) (*string, error) {
	v = strings.TrimSpace(v)
	if v == "" {
		return nil, nil
	}
	if t, err := time.Parse(time.RFC3339, v); err == nil {
		out := t.UTC().Format(time.RFC3339)
		return &out, nil
	}
	if t, err := time.Parse("2006-01-02", v); err == nil {
		// Expire at the end of the selected day (UTC).
		out := t.Add(24*time.Hour - time.Second).UTC().Format(time.RFC3339)
		return &out, nil
	}
	return nil, errors.New("expires_at must be an RFC3339 timestamp or YYYY-MM-DD date")
}

func validEmail(v string) bool {
	v = strings.TrimSpace(v)
	if len(v) < 3 || len(v) > 96 || !strings.Contains(v, "@") || strings.ContainsAny(v, " \t\r\n") {
		return false
	}
	parts := strings.SplitN(v, "@", 2)
	return parts[0] != "" && parts[1] != "" && !strings.HasPrefix(v, "@") && !strings.HasSuffix(v, "@")
}

func (s *Server) applyClientReq(c *store.Client, req *clientReq, acc *store.Account, creating bool) error {
	if req.Name != nil {
		c.Name = strings.TrimSpace(*req.Name)
	}
	if req.Email != nil {
		c.Email = strings.ToLower(strings.TrimSpace(*req.Email))
	}
	if creating && c.Email == "" {
		return errors.New("email is required")
	}
	if req.Email != nil || creating {
		if !validEmail(c.Email) {
			return errors.New("email must look like user@example.com (used as the VPN login)")
		}
	}
	if req.Note != nil {
		c.Note = strings.TrimSpace(*req.Note)
		if len(c.Note) > 500 {
			return errors.New("note is too long")
		}
	}
	if req.Enabled != nil {
		c.Enabled = *req.Enabled
	}
	if req.ExpiresAt != nil {
		exp, err := parseExpiry(*req.ExpiresAt)
		if err != nil {
			return err
		}
		c.ExpiresAt = exp
	}
	if req.TrafficLimitBytes != nil {
		if *req.TrafficLimitBytes < 0 {
			return errors.New("traffic_limit_bytes must be non-negative")
		}
		c.TrafficLimitBytes = *req.TrafficLimitBytes
	}
	if req.SpeedDownMbps != nil {
		if *req.SpeedDownMbps < 0 || *req.SpeedDownMbps > 1000000 {
			return errors.New("speed_down_mbps must be between 0 and 1000000 (0 = unlimited)")
		}
		c.SpeedDownMbps = *req.SpeedDownMbps
	}
	if req.SpeedUpMbps != nil {
		if *req.SpeedUpMbps < 0 || *req.SpeedUpMbps > 1000000 {
			return errors.New("speed_up_mbps must be between 0 and 1000000 (0 = unlimited)")
		}
		c.SpeedUpMbps = *req.SpeedUpMbps
	}
	if req.GroupID != nil {
		if *req.GroupID <= 0 {
			c.GroupID = nil
		} else {
			if _, err := s.Store.GetGroup(*req.GroupID); err != nil {
				return errors.New("group not found")
			}
			gid := *req.GroupID
			c.GroupID = &gid
		}
	}
	if acc.IsAdmin() {
		if req.ResellerID != nil {
			if *req.ResellerID <= 0 {
				c.ResellerID = nil
			} else {
				owner, err := s.Store.GetAccount(*req.ResellerID)
				if err != nil || owner.IsAdmin() {
					return errors.New("reseller not found")
				}
				rid := *req.ResellerID
				c.ResellerID = &rid
			}
		}
	}
	if c.Name == "" {
		c.Name = c.Email
	}
	return nil
}

func (s *Server) handleCreateClient(w http.ResponseWriter, r *http.Request) {
	acc := accountFrom(r)
	var req clientReq
	if err := decodeJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	priv, _, err := protocol.NewX25519Keypair()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "key generation failed")
		return
	}
	c := &store.Client{
		Name: "", Email: "", UUID: protocol.NewUUID(), Password: protocol.RandomPassword(),
		Token: protocol.RandomToken(24), WGPrivateKey: priv, Enabled: true,
	}
	// Apply panel-wide defaults for fields the caller did not specify.
	all := s.Store.AllSettings()
	if req.GroupID == nil {
		if gid, _ := parseInt64(all["default_group_id"]); gid > 0 {
			if _, err := s.Store.GetGroup(gid); err == nil {
				c.GroupID = &gid
			}
		}
	}
	if req.SpeedDownMbps == nil {
		if n, _ := parseInt64(all["default_speed_down_mbps"]); n > 0 {
			c.SpeedDownMbps = int(n)
		}
	}
	if req.SpeedUpMbps == nil {
		if n, _ := parseInt64(all["default_speed_up_mbps"]); n > 0 {
			c.SpeedUpMbps = int(n)
		}
	}
	if req.TrafficLimitBytes == nil {
		if gb, _ := parseInt64(all["default_traffic_limit_gb"]); gb > 0 {
			c.TrafficLimitBytes = gb << 30
		}
	}
	if req.ExpiresAt == nil {
		if days, _ := parseInt64(all["default_expiry_days"]); days > 0 {
			exp := time.Now().UTC().Add(time.Duration(days) * 24 * time.Hour).Format(time.RFC3339)
			c.ExpiresAt = &exp
		}
	}
	if !acc.IsAdmin() {
		// Resellers may only create clients they own.
		if req.ResellerID != nil && *req.ResellerID != acc.ID {
			writeErr(w, http.StatusForbidden, "resellers cannot assign clients to other accounts")
			return
		}
		rid := acc.ID
		c.ResellerID = &rid
	}
	if err := s.applyClientReq(c, &req, acc, true); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if _, err := s.Store.GetClientByEmail(c.Email); err == nil {
		writeErr(w, http.StatusConflict, "a client with this email already exists")
		return
	}
	if !acc.IsAdmin() {
		if acc.MaxClients > 0 {
			if n, _ := s.Store.CountClientsByReseller(acc.ID); n >= acc.MaxClients {
				writeErr(w, http.StatusForbidden, "reseller client limit reached")
				return
			}
		}
		if acc.MaxTrafficBytes > 0 {
			if used, _ := s.Store.ResellerUsage(acc.ID); used >= acc.MaxTrafficBytes {
				writeErr(w, http.StatusForbidden, "reseller traffic quota is exhausted")
				return
			}
		}
	}
	created, err := s.Store.CreateClient(c)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "could not create client: "+err.Error())
		return
	}
	s.decorateClient(created)
	s.Store.AddAudit(acc.ID, acc.Username, "client.create", created.Email)
	writeJSON(w, http.StatusCreated, created)
}

func (s *Server) handleUpdateClient(w http.ResponseWriter, r *http.Request) {
	c, acc, ok := s.loadClientForAccount(w, r)
	if !ok {
		return
	}
	var req clientReq
	if err := decodeJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if !acc.IsAdmin() && req.ResellerID != nil && *req.ResellerID != acc.ID {
		writeErr(w, http.StatusForbidden, "resellers cannot move clients to other accounts")
		return
	}
	oldEmail := c.Email
	if err := s.applyClientReq(c, &req, acc, false); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if c.Email != oldEmail {
		if other, err := s.Store.GetClientByEmail(c.Email); err == nil && other.ID != c.ID {
			writeErr(w, http.StatusConflict, "a client with this email already exists")
			return
		}
	}
	if err := s.Store.UpdateClient(c); err != nil {
		writeErr(w, http.StatusBadRequest, "could not update client: "+err.Error())
		return
	}
	updated, err := s.Store.GetClient(c.ID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.decorateClient(updated)
	details := "email=" + updated.Email
	if oldEmail != updated.Email {
		details += " (was " + oldEmail + ")"
	}
	s.Store.AddAudit(acc.ID, acc.Username, "client.update", details)
	writeJSON(w, http.StatusOK, updated)
}

func (s *Server) handleDeleteClient(w http.ResponseWriter, r *http.Request) {
	c, acc, ok := s.loadClientForAccount(w, r)
	if !ok {
		return
	}
	if err := s.Store.DeleteClient(c.ID); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.Store.AddAudit(acc.ID, acc.Username, "client.delete", c.Email)
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) handleResetClientTraffic(w http.ResponseWriter, r *http.Request) {
	c, acc, ok := s.loadClientForAccount(w, r)
	if !ok {
		return
	}
	if err := s.Store.ResetClientTraffic(c.ID); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.Store.AddAudit(acc.ID, acc.Username, "client.reset_traffic", c.Email)
	updated, _ := s.Store.GetClient(c.ID)
	writeJSON(w, http.StatusOK, updated)
}

func (s *Server) handleRotateClientToken(w http.ResponseWriter, r *http.Request) {
	c, acc, ok := s.loadClientForAccount(w, r)
	if !ok {
		return
	}
	token := protocol.RandomToken(24)
	if err := s.Store.RotateClientToken(c.ID, token); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.Store.AddAudit(acc.ID, acc.Username, "client.rotate_token", c.Email)
	updated, _ := s.Store.GetClient(c.ID)
	s.decorateClient(updated)
	writeJSON(w, http.StatusOK, updated)
}

func (s *Server) handleClientLinks(w http.ResponseWriter, r *http.Request) {
	c, _, ok := s.loadClientForAccount(w, r)
	if !ok {
		return
	}
	entries := s.subEntries()
	spec := clientToSpec(c)
	cfg, err := protocol.BuildClientConfig(entries, spec, protocol.ClientConfigOptions{MixedPort: 2080})
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	uris := protocol.BuildURIs(entries, spec)
	subURL := s.clientSubscriptionURL(c)
	writeJSON(w, http.StatusOK, map[string]any{
		"subscription_url": subURL,
		"subscription_base": s.subBaseURL(),
		"links":            uris,
		"sing_box_config":  json.RawMessage(cfg),
		"sing_box_url":     subURL + "/sing-box",
		"v2ray_url":        subURL + "/v2ray",
		"status":           c.Status,
		"token":            c.Token,
		"entries":          len(entries),
		"token_hint":       tokenHint(c.Token),
	})
}

func tokenHint(token string) string {
	if len(token) <= 6 {
		return "••••"
	}
	return token[:3] + "••••" + token[len(token)-3:]
}

func (s *Server) handleGroupClients(w http.ResponseWriter, r *http.Request) {
	acc := accountFrom(r)
	id, ok := pathID(r)
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid id")
		return
	}
	f := store.ClientFilter{GroupID: id}
	if !acc.IsAdmin() {
		f.ResellerID = acc.ID
	}
	clients, err := s.Store.ListClients(f)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	for _, c := range clients {
		s.decorateClient(c)
	}
	writeJSON(w, http.StatusOK, map[string]any{"clients": clients})
}

var _ = strconv.Itoa
