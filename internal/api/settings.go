package api

import (
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"flame/internal/protocol"
	"flame/internal/store"
	"flame/internal/version"
)

var hostnameRe = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$`)

// ValidHostname reports whether h is a syntactically valid DNS hostname.
func ValidHostname(h string) bool {
	h = store.NormalizeHostname(h)
	return len(h) <= 253 && hostnameRe.MatchString(h)
}

func (s *Server) panelName() string {
	if v := s.Store.GetSetting("panel_name"); v != "" {
		return v
	}
	return "Flame"
}

func portOf(addr string) string {
	_, port, err := netSplitHostPort(addr)
	if err != nil {
		return ""
	}
	return port
}

func netSplitHostPort(addr string) (string, string, error) {
	if strings.HasPrefix(addr, ":") {
		return "", strings.TrimPrefix(addr, ":"), nil
	}
	i := strings.LastIndex(addr, ":")
	if i < 0 {
		return addr, "", nil
	}
	return addr[:i], addr[i+1:], nil
}

func (s *Server) primaryHost(sub bool, fallback string) string {
	domains, _ := s.Store.ListDomains()
	for _, d := range domains {
		if sub && d.IsPrimarySub && d.SubEnabled {
			return d.Hostname
		}
		if !sub && d.IsPrimaryAdmin && d.AdminEnabled {
			return d.Hostname
		}
	}
	return store.NormalizeHostname(fallback)
}

// publicBase builds the externally reachable base URL for the panel/subscriptions.
func (s *Server) publicBase(sub bool) string {
	fallback := s.Cfg.DefaultDomain
	if sub {
		fallback = s.Cfg.DefaultSub
	}
	host := s.primaryHost(sub, fallback)
	if host == "" {
		return ""
	}
	scheme := "http"
	port := ""
	if s.TLS != nil && s.TLS.Enabled() {
		scheme = "https"
		p := portOf(s.Cfg.HTTPSAddr)
		if sub && s.Cfg.SubPort > 0 {
			p = strconv.Itoa(s.Cfg.SubPort)
		}
		if p != "" && p != "443" {
			port = ":" + p
		}
	} else {
		p := portOf(s.Cfg.Listen)
		if p != "" && p != "80" {
			port = ":" + p
		}
	}
	return scheme + "://" + host + port
}

func (s *Server) panelBaseURL() string {
	if v := strings.TrimRight(s.Store.GetSetting("panel_base_url"), "/"); v != "" {
		return v
	}
	if v := strings.TrimRight(s.Cfg.PanelURL, "/"); v != "" {
		return v
	}
	return s.publicBase(false)
}

func (s *Server) subBaseURL() string {
	if v := strings.TrimRight(s.Store.GetSetting("sub_base_url"), "/"); v != "" {
		return v
	}
	if v := strings.TrimRight(s.Cfg.SubURL, "/"); v != "" {
		return v
	}
	return s.publicBase(true)
}

// ---------- settings ----------

var settingKeys = []string{
	"panel_name", "acme_email", "sub_base_url", "panel_base_url", "sub_title",
	"sub_show_stats", "allow_ip_admin", "default_speed_down_mbps", "default_speed_up_mbps",
	"default_traffic_limit_gb", "default_expiry_days", "default_group_id",
	"sstp_backend_enabled", "server_public_ip",
}

func (s *Server) handleGetSettings(w http.ResponseWriter, r *http.Request) {
	all := s.Store.AllSettings()
	out := map[string]string{}
	for _, k := range settingKeys {
		out[k] = all[k]
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"settings":       out,
		"panel_base_url": s.panelBaseURL(),
		"sub_base_url":   s.subBaseURL(),
		"version":        version.Version,
	})
}

func (s *Server) handleUpdateSettings(w http.ResponseWriter, r *http.Request) {
	acc := accountFrom(r)
	var req map[string]any
	if err := decodeJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	allowed := map[string]bool{}
	for _, k := range settingKeys {
		allowed[k] = true
	}
	updates := map[string]string{}
	for k, v := range req {
		if !allowed[k] {
			continue
		}
		str := strings.TrimSpace(stringify(v))
		updates[k] = str
	}
	if v, ok := updates["panel_name"]; ok && (v == "" || len(v) > 40) {
		writeErr(w, http.StatusBadRequest, "panel_name must be 1..40 characters")
		return
	}
	for _, k := range []string{"default_speed_down_mbps", "default_speed_up_mbps", "default_traffic_limit_gb", "default_expiry_days", "default_group_id"} {
		if v, ok := updates[k]; ok {
			n, err := strconv.Atoi(v)
			if err != nil || n < 0 {
				writeErr(w, http.StatusBadRequest, k+" must be a non-negative integer")
				return
			}
		}
	}
	for _, k := range []string{"sub_show_stats", "allow_ip_admin", "sstp_backend_enabled"} {
		if v, ok := updates[k]; ok && v != "0" && v != "1" {
			writeErr(w, http.StatusBadRequest, k+" must be 0 or 1")
			return
		}
	}
	for _, k := range []string{"sub_base_url", "panel_base_url"} {
		if v, ok := updates[k]; ok && v != "" {
			u, err := url.Parse(v)
			if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
				writeErr(w, http.StatusBadRequest, k+" must be a valid http(s) URL")
				return
			}
			updates[k] = strings.TrimRight(v, "/")
		}
	}
	if v, ok := updates["acme_email"]; ok && v != "" && !strings.Contains(v, "@") {
		writeErr(w, http.StatusBadRequest, "acme_email is not a valid email")
		return
	}
	for k, v := range updates {
		if err := s.Store.SetSetting(k, v); err != nil {
			writeErr(w, http.StatusInternalServerError, "could not save setting "+k)
			return
		}
	}
	s.Store.AddAudit(acc.ID, acc.Username, "settings.update", strings.Join(sortedKeys(updates), ","))
	s.handleGetSettings(w, r)
}

func stringify(v any) string {
	switch t := v.(type) {
	case string:
		return t
	case float64:
		if t == float64(int64(t)) {
			return strconv.FormatInt(int64(t), 10)
		}
		return strconv.FormatFloat(t, 'f', -1, 64)
	case bool:
		if t {
			return "1"
		}
		return "0"
	case nil:
		return ""
	}
	return ""
}

func sortedKeys(m map[string]string) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// ---------- domains ----------

func (s *Server) handleListDomains(w http.ResponseWriter, r *http.Request) {
	domains, err := s.Store.ListDomains()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"domains":        domains,
		"panel_base_url": s.panelBaseURL(),
		"sub_base_url":   s.subBaseURL(),
	})
}

type domainReq struct {
	Hostname       *string `json:"hostname"`
	AdminEnabled   *bool   `json:"admin_enabled"`
	SubEnabled     *bool   `json:"sub_enabled"`
	IsPrimaryAdmin *bool   `json:"is_primary_admin"`
	IsPrimarySub   *bool   `json:"is_primary_sub"`
	TLSMode        *string `json:"tls_mode"`
}

func (s *Server) clearPrimary(admin bool, exceptID int64) {
	domains, _ := s.Store.ListDomains()
	for _, d := range domains {
		if d.ID == exceptID {
			continue
		}
		if admin && d.IsPrimaryAdmin {
			d.IsPrimaryAdmin = false
			_ = s.Store.UpdateDomain(d)
		}
		if !admin && d.IsPrimarySub {
			d.IsPrimarySub = false
			_ = s.Store.UpdateDomain(d)
		}
	}
}

func (s *Server) handleCreateDomain(w http.ResponseWriter, r *http.Request) {
	acc := accountFrom(r)
	var req domainReq
	if err := decodeJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if req.Hostname == nil || !ValidHostname(*req.Hostname) {
		writeErr(w, http.StatusBadRequest, "invalid hostname")
		return
	}
	d := &store.Domain{Hostname: store.NormalizeHostname(*req.Hostname), TLSMode: "acme"}
	if req.AdminEnabled != nil {
		d.AdminEnabled = *req.AdminEnabled
	}
	if req.SubEnabled != nil {
		d.SubEnabled = *req.SubEnabled
	}
	if req.IsPrimaryAdmin != nil {
		d.IsPrimaryAdmin = *req.IsPrimaryAdmin
	}
	if req.IsPrimarySub != nil {
		d.IsPrimarySub = *req.IsPrimarySub
	}
	if req.TLSMode != nil && *req.TLSMode != "" {
		d.TLSMode = *req.TLSMode
	}
	if _, err := s.Store.GetDomainByHostname(d.Hostname); err == nil {
		writeErr(w, http.StatusConflict, "domain already exists")
		return
	}
	created, err := s.Store.CreateDomain(d)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if created.IsPrimaryAdmin {
		s.clearPrimary(true, created.ID)
	}
	if created.IsPrimarySub {
		s.clearPrimary(false, created.ID)
	}
	s.Store.AddAudit(acc.ID, acc.Username, "domain.create", created.Hostname)
	writeJSON(w, http.StatusCreated, created)
}

func (s *Server) handleUpdateDomain(w http.ResponseWriter, r *http.Request) {
	acc := accountFrom(r)
	id, ok := pathID(r)
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid id")
		return
	}
	d, err := s.Store.GetDomain(id)
	if err != nil {
		writeErr(w, http.StatusNotFound, "domain not found")
		return
	}
	var req domainReq
	if err := decodeJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if req.Hostname != nil {
		if !ValidHostname(*req.Hostname) {
			writeErr(w, http.StatusBadRequest, "invalid hostname")
			return
		}
		d.Hostname = store.NormalizeHostname(*req.Hostname)
	}
	if req.AdminEnabled != nil {
		d.AdminEnabled = *req.AdminEnabled
	}
	if req.SubEnabled != nil {
		d.SubEnabled = *req.SubEnabled
	}
	if req.IsPrimaryAdmin != nil {
		d.IsPrimaryAdmin = *req.IsPrimaryAdmin
	}
	if req.IsPrimarySub != nil {
		d.IsPrimarySub = *req.IsPrimarySub
	}
	if req.TLSMode != nil && *req.TLSMode != "" {
		d.TLSMode = *req.TLSMode
	}
	if !d.AdminEnabled {
		d.IsPrimaryAdmin = false
	}
	if !d.SubEnabled {
		d.IsPrimarySub = false
	}
	if err := s.Store.UpdateDomain(d); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if d.IsPrimaryAdmin {
		s.clearPrimary(true, d.ID)
	}
	if d.IsPrimarySub {
		s.clearPrimary(false, d.ID)
	}
	s.Store.AddAudit(acc.ID, acc.Username, "domain.update", d.Hostname)
	writeJSON(w, http.StatusOK, d)
}

func (s *Server) handleDeleteDomain(w http.ResponseWriter, r *http.Request) {
	acc := accountFrom(r)
	id, ok := pathID(r)
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid id")
		return
	}
	d, err := s.Store.GetDomain(id)
	if err != nil {
		writeErr(w, http.StatusNotFound, "domain not found")
		return
	}
	if err := s.Store.DeleteDomain(id); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.Store.AddAudit(acc.ID, acc.Username, "domain.delete", d.Hostname)
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

// ---------- accounts (admins & resellers) ----------

func (s *Server) handleListAccounts(w http.ResponseWriter, r *http.Request) {
	accounts, err := s.Store.ListAccounts()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	type row struct {
		*store.Account
		Clients int   `json:"clients"`
		Used    int64 `json:"used_bytes"`
	}
	out := make([]row, 0, len(accounts))
	for _, a := range accounts {
		n, _ := s.Store.CountClientsByReseller(a.ID)
		used, _ := s.Store.ResellerUsage(a.ID)
		out = append(out, row{Account: a, Clients: n, Used: used})
	}
	writeJSON(w, http.StatusOK, map[string]any{"accounts": out})
}

type accountReq struct {
	Username        *string `json:"username"`
	Password        *string `json:"password"`
	Role            *string `json:"role"`
	Enabled         *bool   `json:"enabled"`
	MaxClients      *int    `json:"max_clients"`
	MaxTrafficBytes *int64  `json:"max_traffic_bytes"`
	MaxSpeedMbps    *int    `json:"max_speed_mbps"`
}

func (s *Server) handleCreateAccount(w http.ResponseWriter, r *http.Request) {
	acc := accountFrom(r)
	var req accountReq
	if err := decodeJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if req.Username == nil || strings.TrimSpace(*req.Username) == "" || req.Password == nil || len(*req.Password) < 8 {
		writeErr(w, http.StatusBadRequest, "username and a password of at least 8 characters are required")
		return
	}
	role := store.RoleReseller
	if req.Role != nil && *req.Role == store.RoleAdmin {
		role = store.RoleAdmin
	}
	hash, err := HashPassword(*req.Password)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "could not hash password")
		return
	}
	a := &store.Account{Username: strings.TrimSpace(*req.Username), Enabled: true}
	if req.MaxClients != nil {
		a.MaxClients = *req.MaxClients
	}
	if req.MaxTrafficBytes != nil {
		a.MaxTrafficBytes = *req.MaxTrafficBytes
	}
	if req.MaxSpeedMbps != nil {
		a.MaxSpeedMbps = *req.MaxSpeedMbps
	}
	if a.MaxClients < 0 || a.MaxTrafficBytes < 0 || a.MaxSpeedMbps < 0 {
		writeErr(w, http.StatusBadRequest, "limits must be non-negative")
		return
	}
	created, err := s.Store.CreateAccount(a.Username, hash, role, a.MaxClients, a.MaxTrafficBytes, a.MaxSpeedMbps)
	if err != nil {
		writeErr(w, http.StatusConflict, "could not create account: "+err.Error())
		return
	}
	s.Store.AddAudit(acc.ID, acc.Username, "account.create", created.Username+" ("+role+")")
	writeJSON(w, http.StatusCreated, created)
}

func (s *Server) handleUpdateAccount(w http.ResponseWriter, r *http.Request) {
	actor := accountFrom(r)
	id, ok := pathID(r)
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid id")
		return
	}
	a, err := s.Store.GetAccount(id)
	if err != nil {
		writeErr(w, http.StatusNotFound, "account not found")
		return
	}
	var req accountReq
	if err := decodeJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	newHash := ""
	if req.Username != nil && strings.TrimSpace(*req.Username) != "" {
		a.Username = strings.TrimSpace(*req.Username)
	}
	if req.Password != nil && *req.Password != "" {
		if len(*req.Password) < 8 {
			writeErr(w, http.StatusBadRequest, "password must be at least 8 characters")
			return
		}
		h, err := HashPassword(*req.Password)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, "could not hash password")
			return
		}
		newHash = h
	}
	if req.Enabled != nil {
		if a.ID == actor.ID && !*req.Enabled {
			writeErr(w, http.StatusBadRequest, "you cannot disable your own account")
			return
		}
		a.Enabled = *req.Enabled
	}
	if req.MaxClients != nil {
		a.MaxClients = *req.MaxClients
	}
	if req.MaxTrafficBytes != nil {
		a.MaxTrafficBytes = *req.MaxTrafficBytes
	}
	if req.MaxSpeedMbps != nil {
		a.MaxSpeedMbps = *req.MaxSpeedMbps
	}
	if a.MaxClients < 0 || a.MaxTrafficBytes < 0 || a.MaxSpeedMbps < 0 {
		writeErr(w, http.StatusBadRequest, "limits must be non-negative")
		return
	}
	if err := s.Store.UpdateAccount(a, newHash); err != nil {
		writeErr(w, http.StatusConflict, "could not update account: "+err.Error())
		return
	}
	if newHash != "" || (req.Enabled != nil && !a.Enabled) {
		_ = s.Store.DeleteSessionsForAccount(a.ID)
	}
	s.Store.AddAudit(actor.ID, actor.Username, "account.update", a.Username)
	writeJSON(w, http.StatusOK, a)
}

func (s *Server) handleDeleteAccount(w http.ResponseWriter, r *http.Request) {
	actor := accountFrom(r)
	id, ok := pathID(r)
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid id")
		return
	}
	if id == actor.ID {
		writeErr(w, http.StatusBadRequest, "you cannot delete your own account")
		return
	}
	target, err := s.Store.GetAccount(id)
	if err != nil {
		writeErr(w, http.StatusNotFound, "account not found")
		return
	}
	if target.IsAdmin() {
		accounts, _ := s.Store.ListAccounts()
		admins := 0
		for _, a := range accounts {
			if a.IsAdmin() {
				admins++
			}
		}
		if admins <= 1 {
			writeErr(w, http.StatusBadRequest, "cannot delete the last admin")
			return
		}
	}
	if err := s.Store.DeleteAccount(id); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.Store.AddAudit(actor.ID, actor.Username, "account.delete", target.Username)
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

// ---------- dashboard / traffic / audit ----------

func (s *Server) handleDashboard(w http.ResponseWriter, r *http.Request) {
	acc := accountFrom(r)
	filter := store.ClientFilter{}
	if !acc.IsAdmin() {
		filter.ResellerID = acc.ID
	}
	clients, _ := s.Store.ListClients(filter)
	byStatus := map[string]int{"active": 0, "disabled": 0, "expired": 0, "exhausted": 0}
	var usedTotal int64
	top := make([]*store.Client, 0, len(clients))
	for _, c := range clients {
		byStatus[c.Status]++
		usedTotal += c.UsedBytes
		top = append(top, c)
	}
	sort.Slice(top, func(i, j int) bool { return top[i].UsedBytes > top[j].UsedBytes })
	if len(top) > 5 {
		top = top[:5]
	}
	series, _ := s.Store.TrafficSeries(14)
	up, down, _ := s.Store.TotalTraffic()
	today := time.Now().UTC().Format("2006-01-02")
	todayUp, todayDown := int64(0), int64(0)
	for _, p := range series {
		if p.Day == today {
			todayUp, todayDown = p.UpBytes, p.DownBytes
		}
	}
	out := map[string]any{
		"clients": map[string]any{
			"total":     len(clients),
			"active":    byStatus["active"],
			"disabled":  byStatus["disabled"],
			"expired":   byStatus["expired"],
			"exhausted": byStatus["exhausted"],
		},
		"traffic": map[string]any{
			"used_total_bytes": usedTotal,
			"up_bytes":         up,
			"down_bytes":       down,
			"today_up_bytes":   todayUp,
			"today_down_bytes": todayDown,
		},
		"series":      series,
		"top_clients": top,
	}
	if acc.IsAdmin() {
		nodes, _ := s.Store.ListNodes()
		online := 0
		for _, n := range nodes {
			if n.Status == "online" && n.Enabled {
				online++
			}
		}
		groups, _ := s.Store.ListGroups()
		inbounds, _ := s.Store.CountInbounds()
		out["nodes"] = map[string]any{"total": len(nodes), "online": online}
		out["groups_total"] = len(groups)
		out["inbounds_total"] = inbounds
		out["node_list"] = nodes
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) handleTraffic(w http.ResponseWriter, r *http.Request) {
	days := 30
	if v := r.URL.Query().Get("days"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 && n <= 366 {
			days = n
		}
	}
	series, err := s.Store.TrafficSeries(days)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"series": series, "days": days})
}

func (s *Server) handleAudit(w http.ResponseWriter, r *http.Request) {
	acc := accountFrom(r)
	limit := 100
	if v := r.URL.Query().Get("limit"); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			limit = n
		}
	}
	var resellerID int64
	if !acc.IsAdmin() {
		resellerID = acc.ID
	}
	entries, err := s.Store.ListAudit(limit, resellerID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	// Hide agent-related noise from resellers.
	if !acc.IsAdmin() {
		filtered := entries[:0]
		for _, e := range entries {
			if !strings.HasPrefix(e.Action, "agent.") && !strings.HasPrefix(e.Action, "node.") {
				filtered = append(filtered, e)
			}
		}
		entries = filtered
	}
	writeJSON(w, http.StatusOK, map[string]any{"entries": entries})
}

// helper used by other handlers to resolve a client's reseller id.
func (s *Server) resellerIDFor(acc *store.Account) *int64 {
	if acc.IsAdmin() {
		return nil
	}
	id := acc.ID
	return &id
}

var _ = protocol.ProtoVLESS
