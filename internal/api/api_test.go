package api_test

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"flame/internal/api"
	"flame/internal/config"
	"flame/internal/protocol"
	"flame/internal/store"
)

type env struct {
	t      *testing.T
	st     *store.Store
	srv    *httptest.Server
	client *http.Client
	cfg    config.Panel
}

func newEnv(t *testing.T) *env {
	t.Helper()
	dir := t.TempDir()
	st, err := store.Open(filepath.Join(dir, "flame.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	cfg := config.Panel{
		DataDir: dir, Listen: ":8080",
		DefaultDomain: "panel.example.com", DefaultSub: "sub.example.com",
		AdminUser: "admin", AdminPass: "testpassword123",
	}
	if err := api.Bootstrap(st, cfg); err != nil {
		t.Fatal(err)
	}
	tlsMgr, err := api.NewTLSManager(cfg, st)
	if err != nil {
		t.Fatal(err)
	}
	s := api.New(st, cfg, "test", tlsMgr)
	ts := httptest.NewServer(s.Handler())
	t.Cleanup(ts.Close)
	jar, _ := cookiejar.New(nil)
	return &env{t: t, st: st, srv: ts, client: &http.Client{Jar: jar}, cfg: cfg}
}

func (e *env) call(method, path string, body any, hdr map[string]string) (int, []byte) {
	e.t.Helper()
	var rdr io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			e.t.Fatal(err)
		}
		rdr = bytes.NewReader(raw)
	}
	req, err := http.NewRequest(method, e.srv.URL+path, rdr)
	if err != nil {
		e.t.Fatal(err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if method != http.MethodGet && method != http.MethodHead {
		req.Header.Set("X-Requested-With", "flame")
	}
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := e.client.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, data
}

func (e *env) mustJSON(method, path string, body any, want int) map[string]any {
	e.t.Helper()
	status, data := e.call(method, path, body, nil)
	if status != want {
		e.t.Fatalf("%s %s: status %d (want %d): %s", method, path, status, want, data)
	}
	var out map[string]any
	if len(data) > 0 && data[0] == '{' {
		if err := json.Unmarshal(data, &out); err != nil {
			e.t.Fatalf("%s %s: invalid JSON: %v: %s", method, path, err, data)
		}
	}
	return out
}

func (e *env) login(user, pass string) int {
	e.t.Helper()
	status, _ := e.call(http.MethodPost, "/api/v1/auth/login", map[string]string{"username": user, "password": pass}, nil)
	return status
}

func num(v any) int64 {
	if f, ok := v.(float64); ok {
		return int64(f)
	}
	return 0
}

func TestAuthAndCSRF(t *testing.T) {
	e := newEnv(t)
	// Unauthenticated access is rejected.
	if status, _ := e.call(http.MethodGet, "/api/v1/clients", nil, nil); status != http.StatusUnauthorized {
		t.Fatalf("clients without session: %d", status)
	}
	// Bad password.
	if status := e.login("admin", "wrong-password"); status != http.StatusUnauthorized {
		t.Fatalf("bad login: %d", status)
	}
	if status := e.login("admin", "testpassword123"); status != http.StatusOK {
		t.Fatalf("login: %d", status)
	}
	me := e.mustJSON(http.MethodGet, "/api/v1/auth/me", nil, http.StatusOK)
	if me["panel_name"] != "Flame" {
		t.Errorf("me: %v", me)
	}
	if me["panel_base_url"] != "http://panel.example.com:8080" || me["sub_base_url"] != "http://sub.example.com:8080" {
		t.Errorf("base urls: %v / %v", me["panel_base_url"], me["sub_base_url"])
	}
	// State changing request without X-Requested-With is rejected.
	status, _ := e.call(http.MethodPost, "/api/v1/groups", map[string]any{"name": "x"}, map[string]string{"X-Requested-With": ""})
	if status != http.StatusForbidden {
		t.Fatalf("missing CSRF header: %d", status)
	}
	// Wrong current password.
	status, _ = e.call(http.MethodPost, "/api/v1/auth/password", map[string]string{"current_password": "nope", "new_password": "newpassword123"}, nil)
	if status != http.StatusBadRequest {
		t.Fatalf("change password with wrong current: %d", status)
	}
	if status, data := e.call(http.MethodPost, "/api/v1/auth/password", map[string]string{"current_password": "testpassword123", "new_password": "newpassword123"}, nil); status != http.StatusOK {
		t.Fatalf("change password: %d %s", status, data)
	}
	// Old password no longer works, new one does.
	if status := e.login("admin", "testpassword123"); status != http.StatusUnauthorized {
		t.Fatalf("old password still accepted: %d", status)
	}
	if status := e.login("admin", "newpassword123"); status != http.StatusOK {
		t.Fatalf("new password rejected: %d", status)
	}
	// Logout invalidates the session.
	e.mustJSON(http.MethodPost, "/api/v1/auth/logout", nil, http.StatusOK)
	if status, _ := e.call(http.MethodGet, "/api/v1/auth/me", nil, nil); status != http.StatusUnauthorized {
		t.Fatalf("session still valid after logout: %d", status)
	}
}

func TestGroupsAndSpeedLimits(t *testing.T) {
	e := newEnv(t)
	e.login("admin", "testpassword123")

	g := e.mustJSON(http.MethodPost, "/api/v1/groups", map[string]any{"name": "Throttled", "description": "20/10", "speed_down_mbps": 20, "speed_up_mbps": 10}, http.StatusCreated)
	gid := num(g["id"])
	if gid == 0 {
		t.Fatalf("group: %v", g)
	}
	// Duplicate name.
	status, _ := e.call(http.MethodPost, "/api/v1/groups", map[string]any{"name": "Throttled"}, nil)
	if status != http.StatusConflict {
		t.Fatalf("duplicate group status: %d", status)
	}
	// Invalid speeds.
	status, _ = e.call(http.MethodPost, "/api/v1/groups", map[string]any{"name": "Bad", "speed_down_mbps": -5}, nil)
	if status != http.StatusBadRequest {
		t.Fatalf("negative speed status: %d", status)
	}

	// Client inherits group limits.
	c := e.mustJSON(http.MethodPost, "/api/v1/clients", map[string]any{"email": "group@example.com", "group_id": gid}, http.StatusCreated)
	cid := num(c["id"])
	if num(c["effective_speed_down_mbps"]) != 20 || num(c["effective_speed_up_mbps"]) != 10 {
		t.Errorf("group limits not inherited: %v", c)
	}
	if c["group_name"] != "Throttled" || c["status"] != "active" {
		t.Errorf("client decoration: %v", c)
	}

	// Client override.
	c = e.mustJSON(http.MethodPatch, fmt.Sprintf("/api/v1/clients/%d", cid), map[string]any{"speed_down_mbps": 50}, http.StatusOK)
	if num(c["effective_speed_down_mbps"]) != 50 || num(c["effective_speed_up_mbps"]) != 10 {
		t.Errorf("override not applied: down=%v up=%v", c["effective_speed_down_mbps"], c["effective_speed_up_mbps"])
	}

	// Changing group limit affects clients without an override, capped by override.
	e.mustJSON(http.MethodPatch, fmt.Sprintf("/api/v1/groups/%d", gid), map[string]any{"speed_down_mbps": 30, "speed_up_mbps": 15}, http.StatusOK)
	c2 := e.mustJSON(http.MethodPost, "/api/v1/clients", map[string]any{"email": "inherit@example.com", "group_id": gid}, http.StatusCreated)
	if num(c2["effective_speed_down_mbps"]) != 30 || num(c2["effective_speed_up_mbps"]) != 15 {
		t.Errorf("updated group limits not inherited: %v", c2)
	}
	c = e.mustJSON(http.MethodGet, fmt.Sprintf("/api/v1/clients/%d", cid), nil, http.StatusOK)
	if num(c["effective_speed_down_mbps"]) != 50 || num(c["effective_speed_up_mbps"]) != 15 {
		t.Errorf("mixed override/group limits: down=%v up=%v", c["effective_speed_down_mbps"], c["effective_speed_up_mbps"])
	}

	// Members count and group clients listing.
	groups := e.mustJSON(http.MethodGet, "/api/v1/groups", nil, http.StatusOK)
	list := groups["groups"].([]any)
	if len(list) != 1 || num(list[0].(map[string]any)["members"]) != 2 {
		t.Errorf("groups: %v", groups)
	}
	gc := e.mustJSON(http.MethodGet, fmt.Sprintf("/api/v1/groups/%d/clients", gid), nil, http.StatusOK)
	if len(gc["clients"].([]any)) != 2 {
		t.Errorf("group clients: %v", gc)
	}

	// Deleting the group leaves clients without a group.
	e.mustJSON(http.MethodDelete, fmt.Sprintf("/api/v1/groups/%d", gid), nil, http.StatusOK)
	c = e.mustJSON(http.MethodGet, fmt.Sprintf("/api/v1/clients/%d", cid), nil, http.StatusOK)
	if c["group_id"] != nil || num(c["effective_speed_down_mbps"]) != 50 || num(c["effective_speed_up_mbps"]) != 0 {
		t.Errorf("after group delete: %v", c)
	}
}

func TestClientLifecycleAndDefaults(t *testing.T) {
	e := newEnv(t)
	e.login("admin", "testpassword123")

	// Configure defaults.
	e.mustJSON(http.MethodPut, "/api/v1/settings", map[string]any{
		"default_speed_down_mbps": 40, "default_speed_up_mbps": 20, "default_traffic_limit_gb": 100, "default_expiry_days": 30,
	}, http.StatusOK)

	c := e.mustJSON(http.MethodPost, "/api/v1/clients", map[string]any{"email": "Alice@Example.com"}, http.StatusCreated)
	cid := num(c["id"])
	if c["email"] != "alice@example.com" {
		t.Errorf("email not normalized: %v", c["email"])
	}
	if num(c["effective_speed_down_mbps"]) != 40 || num(c["effective_speed_up_mbps"]) != 20 {
		t.Errorf("speed defaults: %v", c)
	}
	if num(c["traffic_limit_bytes"]) != 100<<30 {
		t.Errorf("traffic default: %v", c["traffic_limit_bytes"])
	}
	if c["expires_at"] == nil {
		t.Errorf("expiry default not applied")
	}
	if c["uuid"] == "" || c["password"] == "" || c["token"] == "" || c["wg_private_key"] == "" {
		t.Errorf("credentials missing: %v", c)
	}
	if c["subscription_path"] == nil || !strings.HasPrefix(c["subscription_path"].(string), "/sub/") {
		t.Errorf("subscription path: %v", c["subscription_path"])
	}

	// Explicit values override defaults; invalid values rejected.
	status, _ := e.call(http.MethodPost, "/api/v1/clients", map[string]any{"email": "not-an-email"}, nil)
	if status != http.StatusBadRequest {
		t.Errorf("invalid email status: %d", status)
	}
	status, _ = e.call(http.MethodPost, "/api/v1/clients", map[string]any{"email": "alice@example.com"}, nil)
	if status != http.StatusConflict {
		t.Errorf("duplicate email status: %d", status)
	}
	status, _ = e.call(http.MethodPost, "/api/v1/clients", map[string]any{"email": "bad@example.com", "group_id": 999}, nil)
	if status != http.StatusBadRequest {
		t.Errorf("unknown group status: %d", status)
	}

	// Update: disable, limits, expiry.
	c = e.mustJSON(http.MethodPatch, fmt.Sprintf("/api/v1/clients/%d", cid), map[string]any{
		"enabled": false, "expires_at": "2030-01-02", "traffic_limit_bytes": 1234, "name": "Alice", "note": "vip",
	}, http.StatusOK)
	if c["enabled"] != false || c["status"] != "disabled" || num(c["traffic_limit_bytes"]) != 1234 || c["expires_at"] != "2030-01-02T23:59:59Z" {
		t.Errorf("updated client: %v", c)
	}
	// Expired client status.
	e.mustJSON(http.MethodPatch, fmt.Sprintf("/api/v1/clients/%d", cid), map[string]any{"enabled": true, "expires_at": "2020-01-01"}, http.StatusOK)
	c = e.mustJSON(http.MethodGet, fmt.Sprintf("/api/v1/clients/%d", cid), nil, http.StatusOK)
	if c["status"] != "expired" {
		t.Errorf("expired status: %v", c["status"])
	}

	// Traffic accounting via node report and reset.
	e.mustJSON(http.MethodPatch, fmt.Sprintf("/api/v1/clients/%d", cid), map[string]any{"expires_at": ""}, http.StatusOK)
	e.mustJSON(http.MethodPost, fmt.Sprintf("/api/v1/clients/%d/reset-traffic", cid), nil, http.StatusOK)
	c = e.mustJSON(http.MethodGet, fmt.Sprintf("/api/v1/clients/%d", cid), nil, http.StatusOK)
	if num(c["used_bytes"]) != 0 || c["status"] != "active" {
		t.Errorf("after reset: %v", c)
	}

	// Token rotation invalidates the old subscription.
	oldToken := c["token"].(string)
	rot := e.mustJSON(http.MethodPost, fmt.Sprintf("/api/v1/clients/%d/rotate-token", cid), nil, http.StatusOK)
	if rot["token"] == oldToken || rot["token"] == "" {
		t.Errorf("token not rotated")
	}
	if status, _ := e.call(http.MethodGet, "/sub/"+oldToken, nil, nil); status != http.StatusNotFound {
		t.Errorf("old subscription token still works: %d", status)
	}
	newToken := rot["token"].(string)

	// Subscription documents.
	for _, tc := range []struct{ path, ua string }{
		{"/sub/" + newToken, "v2rayN/6.0"},
		{"/sub/" + newToken, "sing-box 1.13"},
		{"/sub/" + newToken + "/sing-box", ""},
		{"/sub/" + newToken + "/v2ray", ""},
		{"/sub/" + newToken + "/links", ""},
	} {
		status, data := e.call(http.MethodGet, tc.path, nil, map[string]string{"User-Agent": tc.ua})
		if status != http.StatusOK {
			t.Fatalf("%s (%s): status %d: %s", tc.path, tc.ua, status, data)
		}
	}
	status, data := e.call(http.MethodGet, "/sub/"+newToken+"/sing-box", nil, nil)
	if status != http.StatusOK || !json.Valid(data) {
		t.Fatalf("sing-box sub invalid: %d %s", status, data)
	}
	var sb map[string]any
	_ = json.Unmarshal(data, &sb)
	if _, ok := sb["outbounds"]; !ok {
		t.Errorf("sing-box sub has no outbounds: %s", data)
	}
	_, data = e.call(http.MethodGet, "/sub/"+newToken+"/v2ray", nil, nil)
	decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(data)))
	if err != nil {
		t.Fatalf("v2ray sub is not base64: %v", err)
	}
	if !strings.Contains(string(decoded), "alice@example.com") {
		// Link names use node name + tag; with no nodes the list is empty.
		t.Logf("decoded sub (no nodes yet): %q", decoded)
	}
	// Subscription-Userinfo header present.
	resp, err := e.client.Get(e.srv.URL + "/sub/" + newToken + "/v2ray")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if ui := resp.Header.Get("Subscription-Userinfo"); !strings.Contains(ui, "total=1234") {
		t.Errorf("Subscription-Userinfo: %q", ui)
	}

	// Expired / disabled subscriptions are refused.
	e.mustJSON(http.MethodPatch, fmt.Sprintf("/api/v1/clients/%d", cid), map[string]any{"enabled": false}, http.StatusOK)
	if status, _ := e.call(http.MethodGet, "/sub/"+newToken+"/v2ray", nil, nil); status != http.StatusForbidden {
		t.Errorf("disabled subscription status: %d", status)
	}
	info := e.mustJSON(http.MethodGet, "/sub/"+newToken+"/info", nil, http.StatusOK)
	if info["status"] != "disabled" {
		t.Errorf("info: %v", info)
	}

	// Delete.
	e.mustJSON(http.MethodDelete, fmt.Sprintf("/api/v1/clients/%d", cid), nil, http.StatusOK)
	if status, _ := e.call(http.MethodGet, fmt.Sprintf("/api/v1/clients/%d", cid), nil, nil); status != http.StatusNotFound {
		t.Errorf("deleted client still accessible: %d", status)
	}
	e.mustJSON(http.MethodDelete, "/api/v1/clients/9999", nil, http.StatusNotFound)
}

func TestResellerPermissionsAndQuotas(t *testing.T) {
	e := newEnv(t)
	e.login("admin", "testpassword123")

	// Create a reseller with limits (max 1 client, 10 Mbps, 1000 bytes traffic).
	acc := e.mustJSON(http.MethodPost, "/api/v1/accounts", map[string]any{
		"username": "reseller1", "password": "resellerpass1", "role": "reseller",
		"max_clients": 1, "max_speed_mbps": 10, "max_traffic_bytes": 1000,
	}, http.StatusCreated)
	if acc["role"] != "reseller" {
		t.Fatalf("account: %v", acc)
	}

	// Admin-side data.
	g := e.mustJSON(http.MethodPost, "/api/v1/groups", map[string]any{"name": "Fast", "speed_down_mbps": 100, "speed_up_mbps": 100}, http.StatusCreated)
	gid := num(g["id"])
	adminClient := e.mustJSON(http.MethodPost, "/api/v1/clients", map[string]any{"email": "admin-own@example.com", "group_id": gid}, http.StatusCreated)
	adminClientID := num(adminClient["id"])

	// Switch to the reseller account.
	e.mustJSON(http.MethodPost, "/api/v1/auth/logout", nil, http.StatusOK)
	if status := e.login("reseller1", "resellerpass1"); status != http.StatusOK {
		t.Fatalf("reseller login: %d", status)
	}

	// Admin-only endpoints are forbidden.
	for _, path := range []string{"/api/v1/nodes", "/api/v1/inbounds", "/api/v1/accounts", "/api/v1/settings", "/api/v1/domains"} {
		if status, _ := e.call(http.MethodGet, path, nil, nil); status != http.StatusForbidden {
			t.Errorf("reseller GET %s: status %d, want 403", path, status)
		}
	}

	// The reseller only sees their own clients.
	list := e.mustJSON(http.MethodGet, "/api/v1/clients", nil, http.StatusOK)
	if n := len(list["clients"].([]any)); n != 0 {
		t.Fatalf("reseller sees %d clients, want 0", n)
	}
	if status, _ := e.call(http.MethodGet, fmt.Sprintf("/api/v1/clients/%d", adminClientID), nil, nil); status != http.StatusForbidden {
		t.Errorf("reseller reading admin client: %d", status)
	}
	if status, _ := e.call(http.MethodDelete, fmt.Sprintf("/api/v1/clients/%d", adminClientID), nil, nil); status != http.StatusForbidden {
		t.Errorf("reseller deleting admin client: %d", status)
	}

	// Reseller client is capped by the reseller speed ceiling.
	c := e.mustJSON(http.MethodPost, "/api/v1/clients", map[string]any{"email": "r-client@example.com", "group_id": gid}, http.StatusCreated)
	rcid := num(c["id"])
	if num(c["effective_speed_down_mbps"]) != 10 || num(c["effective_speed_up_mbps"]) != 10 {
		t.Errorf("reseller speed cap not applied: down=%v up=%v", c["effective_speed_down_mbps"], c["effective_speed_up_mbps"])
	}
	if c["reseller_name"] != "reseller1" {
		t.Errorf("reseller_name: %v", c["reseller_name"])
	}
	// Client quota (1) reached.
	status, data := e.call(http.MethodPost, "/api/v1/clients", map[string]any{"email": "r-client2@example.com"}, nil)
	if status != http.StatusForbidden {
		t.Errorf("reseller client quota: status %d: %s", status, data)
	}
	// Reseller cannot create clients owned by someone else.
	status, _ = e.call(http.MethodPost, "/api/v1/clients", map[string]any{"email": "x@example.com", "reseller_id": 1}, nil)
	if status != http.StatusForbidden {
		t.Errorf("reseller assigning other owner: %d", status)
	}

	// Reseller cannot manage nodes or create node tokens.
	if status, _ := e.call(http.MethodPost, "/api/v1/nodes", map[string]any{"name": "n1", "address": "node.example.com"}, nil); status != http.StatusForbidden {
		t.Errorf("reseller creating node: %d", status)
	}
	// Resellers can read groups (to assign clients) but cannot create them.
	if status, _ := e.call(http.MethodGet, "/api/v1/groups", nil, nil); status != http.StatusOK {
		t.Errorf("reseller listing groups: %d", status)
	}
	if status, _ := e.call(http.MethodPost, "/api/v1/groups", map[string]any{"name": "ResellerGroup"}, nil); status != http.StatusForbidden {
		t.Errorf("reseller creating group: %d", status)
	}

	// Admin creates a node, then reports usage that exceeds the reseller's
	// traffic quota (1000 bytes) for the reseller's client.
	e.mustJSON(http.MethodPost, "/api/v1/auth/logout", nil, http.StatusOK)
	e.login("admin", "testpassword123")
	node := e.mustJSON(http.MethodPost, "/api/v1/nodes", map[string]any{"name": "n1", "address": "node.example.com"}, http.StatusCreated)
	token := node["token"].(string)
	agentHdr := map[string]string{"Authorization": "Bearer " + token}
	report := map[string]any{"version": "test", "usage": []map[string]any{{"email": "r-client@example.com", "up": 600, "down": 600}}}
	if status, data := e.call(http.MethodPost, "/api/v1/agent/report", report, agentHdr); status != http.StatusOK {
		t.Fatalf("agent report: %d %s", status, data)
	}
	// The reseller's client is now exhausted...
	c = e.mustJSON(http.MethodGet, fmt.Sprintf("/api/v1/clients/%d", rcid), nil, http.StatusOK)
	if c["status"] != "exhausted" || num(c["used_bytes"]) != 1200 {
		t.Errorf("client after quota overrun: status=%v used=%v", c["status"], c["used_bytes"])
	}
	// ...and is excluded from the node's desired state and its subscription.
	status, data = e.call(http.MethodGet, "/api/v1/agent/config", nil, agentHdr)
	if status != http.StatusOK {
		t.Fatalf("agent config: %d", status)
	}
	var state struct {
		Clients []map[string]any `json:"clients"`
	}
	_ = json.Unmarshal(data, &state)
	for _, cl := range state.Clients {
		if cl["email"] == "r-client@example.com" {
			t.Errorf("exhausted reseller client still in desired state")
		}
	}
	rtok := c["token"].(string)
	if status, _ := e.call(http.MethodGet, "/sub/"+rtok+"/v2ray", nil, nil); status != http.StatusForbidden {
		t.Errorf("exhausted subscription status: %d", status)
	}

	// The reseller sees the exhausted status and cannot create more clients.
	e.mustJSON(http.MethodPost, "/api/v1/auth/logout", nil, http.StatusOK)
	e.login("reseller1", "resellerpass1")
	c = e.mustJSON(http.MethodGet, fmt.Sprintf("/api/v1/clients/%d", rcid), nil, http.StatusOK)
	if c["status"] != "exhausted" {
		t.Errorf("reseller view status: %v", c["status"])
	}
	// Free the client slot so only the traffic quota can block creation.
	e.mustJSON(http.MethodPost, "/api/v1/auth/logout", nil, http.StatusOK)
	e.login("admin", "testpassword123")
	e.mustJSON(http.MethodPatch, "/api/v1/accounts/2", map[string]any{"max_clients": 5}, http.StatusOK)
	e.mustJSON(http.MethodPost, "/api/v1/auth/logout", nil, http.StatusOK)
	e.login("reseller1", "resellerpass1")
	status, data = e.call(http.MethodPost, "/api/v1/clients", map[string]any{"email": "r-client3@example.com"}, nil)
	if status != http.StatusForbidden || !strings.Contains(string(data), "quota") {
		t.Errorf("reseller traffic quota not enforced: %d %s", status, data)
	}
	// Reseller audit log hides agent/node noise.
	audit := e.mustJSON(http.MethodGet, "/api/v1/audit?limit=100", nil, http.StatusOK)
	for _, raw := range audit["entries"].([]any) {
		action := raw.(map[string]any)["action"].(string)
		if strings.HasPrefix(action, "agent.") || strings.HasPrefix(action, "node.") || strings.HasPrefix(action, "account.") {
			t.Errorf("reseller audit leaked admin action %q", action)
		}
	}
}

func TestNodesInboundsAndAgentFlow(t *testing.T) {
	e := newEnv(t)
	e.login("admin", "testpassword123")

	// Node with default inbounds.
	created := e.mustJSON(http.MethodPost, "/api/v1/nodes", map[string]any{"name": "Germany", "address": "Node.Example.com"}, http.StatusCreated)
	nodeObj := created["node"].(map[string]any)
	nodeID := num(nodeObj["id"])
	token := created["token"].(string)
	if token == "" || nodeObj["address"] != "node.example.com" {
		t.Fatalf("node create: %v", created)
	}
	inbounds := created["inbounds"].([]any)
	if len(inbounds) != 5 { // vless, trojan, hysteria2, socks, wireguard (sstp disabled)
		t.Fatalf("want 5 default inbounds, got %d", len(inbounds))
	}
	if cmd := created["install_command"].(string); !strings.Contains(cmd, "--node-only") || !strings.Contains(cmd, token) {
		t.Errorf("install command: %s", cmd)
	}

	// Agent endpoints require token.
	agentHdr := map[string]string{"Authorization": "Bearer " + token}
	if status, _ := e.call(http.MethodGet, "/api/v1/agent/config", nil, nil); status != http.StatusUnauthorized {
		t.Errorf("agent config without token: %d", status)
	}
	if status, _ := e.call(http.MethodGet, "/api/v1/agent/config", nil, map[string]string{"Authorization": "Bearer wrong"}); status != http.StatusUnauthorized {
		t.Errorf("agent config with bad token: %d", status)
	}

	// Create a throttled group and an active client.
	g := e.mustJSON(http.MethodPost, "/api/v1/groups", map[string]any{"name": "Slow", "speed_down_mbps": 5, "speed_up_mbps": 2}, http.StatusCreated)
	gid := num(g["id"])
	client := e.mustJSON(http.MethodPost, "/api/v1/clients", map[string]any{"email": "vpn@example.com", "group_id": gid}, http.StatusCreated)
	cid := num(client["id"])

	status, data := e.call(http.MethodGet, "/api/v1/agent/config", nil, agentHdr)
	if status != http.StatusOK {
		t.Fatalf("agent config: %d %s", status, data)
	}
	var state struct {
		Revision string `json:"revision"`
		Node     struct {
			ID      int64  `json:"id"`
			Address string `json:"address"`
		} `json:"node"`
		Inbounds []map[string]any `json:"inbounds"`
		Clients  []map[string]any `json:"clients"`
	}
	if err := json.Unmarshal(data, &state); err != nil {
		t.Fatal(err)
	}
	if state.Revision == "" || state.Node.ID != nodeID || len(state.Inbounds) != 5 {
		t.Fatalf("desired state: %s", data)
	}
	if len(state.Clients) != 1 {
		t.Fatalf("desired clients: %d", len(state.Clients))
	}
	c0 := state.Clients[0]
	if c0["email"] != "vpn@example.com" || num(c0["speed_down_mbps"]) != 5 || num(c0["speed_up_mbps"]) != 2 {
		t.Errorf("client spec: %v", c0)
	}
	if c0["wg_private_key"] == "" || c0["uuid"] == "" || c0["password"] == "" {
		t.Errorf("client spec missing credentials: %v", c0)
	}
	rev1 := state.Revision

	// Changing the group's speed limit changes the desired-state revision.
	e.mustJSON(http.MethodPatch, fmt.Sprintf("/api/v1/groups/%d", gid), map[string]any{"speed_down_mbps": 7}, http.StatusOK)
	status, data = e.call(http.MethodGet, "/api/v1/agent/config", nil, agentHdr)
	if status != http.StatusOK {
		t.Fatalf("agent config 2: %d", status)
	}
	_ = json.Unmarshal(data, &state)
	if state.Revision == rev1 {
		t.Errorf("revision did not change after group speed update")
	}
	if num(state.Clients[0]["speed_down_mbps"]) != 7 || num(state.Clients[0]["speed_up_mbps"]) != 2 {
		t.Errorf("updated client spec: %v", state.Clients[0])
	}
	rev2 := state.Revision

	// Adding a second (expired) client must not change the revision.
	e.mustJSON(http.MethodPost, "/api/v1/clients", map[string]any{"email": "expired@example.com", "expires_at": "2020-01-01", "enabled": true}, http.StatusCreated)
	status, data = e.call(http.MethodGet, "/api/v1/agent/config", nil, agentHdr)
	if status != http.StatusOK {
		t.Fatalf("agent config 3: %d", status)
	}
	_ = json.Unmarshal(data, &state)
	if state.Revision != rev2 || len(state.Clients) != 1 {
		t.Errorf("expired client should not affect desired state (clients=%d)", len(state.Clients))
	}

	// Agent report requires the CSRF header.
	report := map[string]any{
		"version": "0.1.0", "applied_revision": rev2,
		"cores": []map[string]any{{"name": "sing-box", "running": true, "ports": []int{443}}},
		"usage": []map[string]any{
			{"email": "vpn@example.com", "up": 100, "down": 400},
			{"email": "ghost@example.com", "up": 10, "down": 10},
		},
	}
	raw, _ := json.Marshal(report)
	req, _ := http.NewRequest(http.MethodPost, e.srv.URL+"/api/v1/agent/report", bytes.NewReader(raw))
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Errorf("agent report without X-Requested-With: %d", resp.StatusCode)
	}
	if status, data := e.call(http.MethodPost, "/api/v1/agent/report", report, agentHdr); status != http.StatusOK {
		t.Fatalf("agent report: %d %s", status, data)
	}

	// Node is now online and the client usage was accounted.
	nodes := e.mustJSON(http.MethodGet, "/api/v1/nodes", nil, http.StatusOK)
	n0 := nodes["nodes"].([]any)[0].(map[string]any)
	if n0["status"] != "online" || n0["applied_revision"] != rev2 || n0["version"] != "0.1.0" {
		t.Errorf("node after report: %v", n0)
	}
	if cores, _ := n0["cores"].([]any); len(cores) != 1 {
		t.Errorf("node cores: %v", n0["cores"])
	}
	client = e.mustJSON(http.MethodGet, fmt.Sprintf("/api/v1/clients/%d", cid), nil, http.StatusOK)
	if num(client["used_bytes"]) != 500 {
		t.Errorf("used_bytes = %v, want 500", client["used_bytes"])
	}
	// Traffic series reflects the report.
	tr := e.mustJSON(http.MethodGet, "/api/v1/traffic?days=7", nil, http.StatusOK)
	series := tr["series"].([]any)
	if len(series) != 1 || num(series[0].(map[string]any)["up_bytes"]) != 100 || num(series[0].(map[string]any)["down_bytes"]) != 400 {
		t.Errorf("traffic series: %v", tr)
	}

	// Subscriptions now include the node's 5 inbounds.
	tok := client["token"].(string)
	_, linksData := e.call(http.MethodGet, "/sub/"+tok+"/links", nil, map[string]string{"User-Agent": "v2rayN"})
	links := strings.Split(strings.TrimSpace(string(linksData)), "\n")
	if len(links) != 4 { // vless, trojan, hysteria2, socks; wireguard only in sing-box; sstp absent
		t.Fatalf("want 4 links, got %d:\n%s", len(links), linksData)
	}
	joined := strings.Join(links, "\n")
	for _, want := range []string{"vless://", "trojan://", "hysteria2://", "socks://", "node.example.com:443", "node.example.com:8443", "node.example.com:1080"} {
		if !strings.Contains(joined, want) {
			t.Errorf("links missing %q:\n%s", want, joined)
		}
	}
	_, sbData := e.call(http.MethodGet, "/sub/"+tok+"/sing-box", nil, nil)
	var sb struct {
		Outbounds []map[string]any `json:"outbounds"`
		Endpoints []map[string]any `json:"endpoints"`
	}
	if err := json.Unmarshal(sbData, &sb); err != nil {
		t.Fatalf("sing-box subscription: %v", err)
	}
	types := map[string]int{}
	for _, o := range sb.Outbounds {
		types[o["type"].(string)]++
	}
	if types["vless"] != 1 || types["trojan"] != 1 || types["hysteria2"] != 1 || types["socks"] != 1 || types["selector"] != 1 {
		t.Errorf("sing-box outbound types: %v", types)
	}
	if len(sb.Endpoints) != 1 || sb.Endpoints[0]["type"] != "wireguard" {
		t.Errorf("sing-box endpoints: %v", sb.Endpoints)
	}
	// Per-client links endpoint.
	linksResp := e.mustJSON(http.MethodGet, fmt.Sprintf("/api/v1/clients/%d/links", cid), nil, http.StatusOK)
	if linksResp["subscription_url"] != "http://sub.example.com:8080/sub/"+tok {
		t.Errorf("subscription_url: %v", linksResp["subscription_url"])
	}
	if len(linksResp["links"].([]any)) != 4 {
		t.Errorf("client links count: %d", len(linksResp["links"].([]any)))
	}

	// Inbound management: add SSTP only when backend is enabled, port conflicts.
	status, _ = e.call(http.MethodPost, "/api/v1/inbounds", map[string]any{"node_id": nodeID, "protocol": "sstp", "listen_port": 8444}, nil)
	if status != http.StatusBadRequest {
		t.Errorf("sstp without backend: status %d", status)
	}
	e.mustJSON(http.MethodPut, "/api/v1/settings", map[string]any{"sstp_backend_enabled": 1}, http.StatusOK)
	in := e.mustJSON(http.MethodPost, "/api/v1/inbounds", map[string]any{"node_id": nodeID, "protocol": "sstp", "listen_port": 8444, "tag": "sstp-main"}, http.StatusCreated)
	inID := num(in["id"])
	if in["security"] != "tls" || in["network"] != "tcp" {
		t.Errorf("sstp inbound defaults: %v", in)
	}
	// Same port/proto conflict.
	status, _ = e.call(http.MethodPost, "/api/v1/inbounds", map[string]any{"node_id": nodeID, "protocol": "trojan", "listen_port": 8444, "tag": "trojan-x"}, nil)
	if status != http.StatusConflict {
		t.Errorf("tcp port conflict status: %d", status)
	}
	// UDP 8443 (hysteria2) and TCP 8443 (trojan) coexist; TCP 1080 conflict.
	status, _ = e.call(http.MethodPost, "/api/v1/inbounds", map[string]any{"node_id": nodeID, "protocol": "socks", "listen_port": 1080, "tag": "socks-x"}, nil)
	if status != http.StatusConflict {
		t.Errorf("tcp conflict status: %d", status)
	}
	// Custom inbound with explicit security none on vless.
	v := e.mustJSON(http.MethodPost, "/api/v1/inbounds", map[string]any{"node_id": nodeID, "protocol": "vless", "listen_port": 2087, "security": "none", "tag": "vless-plain"}, http.StatusCreated)
	if v["flow"] != "" {
		t.Errorf("vless none flow should be empty: %v", v["flow"])
	}
	// Update inbound to TLS and check cert-related fields stay intact.
	upd := e.mustJSON(http.MethodPatch, fmt.Sprintf("/api/v1/inbounds/%d", inID), map[string]any{"listen_port": 9443, "sni": "node.example.com", "enabled": false}, http.StatusOK)
	if num(upd["listen_port"]) != 9443 || upd["enabled"] != false || upd["sni"] != "node.example.com" {
		t.Errorf("updated inbound: %v", upd)
	}

	// Agent config excludes disabled inbound.
	status, data = e.call(http.MethodGet, "/api/v1/agent/config", nil, agentHdr)
	if status != http.StatusOK {
		t.Fatalf("agent config 4: %d", status)
	}
	_ = json.Unmarshal(data, &state)
	for _, ib := range state.Inbounds {
		if ib["tag"] == "sstp-main" {
			t.Errorf("disabled inbound still in desired state")
		}
	}

	// Cert endpoint: TLS is disabled on the panel in tests → 404.
	if status, _ := e.call(http.MethodGet, "/api/v1/agent/cert?domain=node.example.com", nil, agentHdr); status != http.StatusNotFound {
		t.Errorf("agent cert without TLS: %d", status)
	}
	// A node cannot request certificates for other domains.
	if status, _ := e.call(http.MethodGet, "/api/v1/agent/cert?domain=panel.example.com", nil, agentHdr); status != http.StatusForbidden {
		t.Errorf("agent cert for foreign domain: %d", status)
	}

	// Rotate node token invalidates the old one.
	rot := e.mustJSON(http.MethodPost, fmt.Sprintf("/api/v1/nodes/%d/rotate-token", nodeID), nil, http.StatusOK)
	newToken := rot["token"].(string)
	if newToken == "" || newToken == token {
		t.Fatalf("token rotation failed: %v", rot)
	}
	if status, _ := e.call(http.MethodGet, "/api/v1/agent/config", nil, agentHdr); status != http.StatusUnauthorized {
		t.Errorf("old node token still accepted: %d", status)
	}
	newHdr := map[string]string{"Authorization": "Bearer " + newToken}
	if status, _ := e.call(http.MethodGet, "/api/v1/agent/config", nil, newHdr); status != http.StatusOK {
		t.Errorf("new node token rejected: %d", status)
	}

	// Disabling the node blocks the agent and removes it from subscriptions.
	e.mustJSON(http.MethodPatch, fmt.Sprintf("/api/v1/nodes/%d", nodeID), map[string]any{"enabled": false}, http.StatusOK)
	if status, _ := e.call(http.MethodGet, "/api/v1/agent/config", nil, newHdr); status != http.StatusForbidden {
		t.Errorf("disabled node agent config: %d", status)
	}
	_, linksData = e.call(http.MethodGet, "/sub/"+tok+"/links", nil, nil)
	if strings.TrimSpace(string(linksData)) != "" {
		t.Errorf("disabled node still in subscription: %s", linksData)
	}

	// Delete node cascades its inbounds.
	e.mustJSON(http.MethodDelete, fmt.Sprintf("/api/v1/nodes/%d", nodeID), nil, http.StatusOK)
	ib := e.mustJSON(http.MethodGet, "/api/v1/inbounds", nil, http.StatusOK)
	if len(ib["inbounds"].([]any)) != 0 {
		t.Errorf("inbounds not removed with node: %v", ib)
	}
}

func TestBootstrapEnvAndBootstrapNode(t *testing.T) {
	dir := t.TempDir()
	st, err := store.Open(filepath.Join(dir, "flame.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	cfg := config.Panel{
		DataDir: dir, Listen: ":8080",
		DefaultDomain: "panel.example.com", DefaultSub: "sub.example.com", DefaultNode: "node.example.com",
		AdminUser: "root", AdminPass: "rootpassword1",
		BootstrapToken: "bootstrap-token-value", BootstrapName: "local", ACMEEmail: "ops@example.com",
	}
	if err := api.Bootstrap(st, cfg); err != nil {
		t.Fatal(err)
	}
	// Idempotent.
	if err := api.Bootstrap(st, cfg); err != nil {
		t.Fatalf("second bootstrap: %v", err)
	}
	accounts, _ := st.ListAccounts()
	if len(accounts) != 1 || accounts[0].Username != "root" || accounts[0].Role != store.RoleAdmin {
		t.Fatalf("accounts: %+v", accounts)
	}
	domains, _ := st.ListDomains()
	if len(domains) != 2 {
		t.Fatalf("domains: %d", len(domains))
	}
	var adminD, subD *store.Domain
	for _, d := range domains {
		if d.Hostname == "panel.example.com" {
			adminD = d
		}
		if d.Hostname == "sub.example.com" {
			subD = d
		}
	}
	if adminD == nil || !adminD.AdminEnabled || adminD.SubEnabled || !adminD.IsPrimaryAdmin || adminD.IsPrimarySub {
		t.Errorf("admin domain: %+v", adminD)
	}
	if subD == nil || subD.AdminEnabled || !subD.SubEnabled || subD.IsPrimaryAdmin || !subD.IsPrimarySub {
		t.Errorf("sub domain: %+v", subD)
	}
	nodes, _ := st.ListNodes()
	if len(nodes) != 1 || nodes[0].Name != "local" || nodes[0].Address != "node.example.com" {
		t.Fatalf("bootstrap node: %+v", nodes)
	}
	if _, err := st.GetNodeByToken("bootstrap-token-value"); err == nil {
		t.Errorf("node token stored in plaintext / hash mismatch")
	}
	if _, err := st.GetNodeByToken(protocol.HashToken("bootstrap-token-value")); err != nil {
		t.Errorf("bootstrap node token hash lookup failed: %v", err)
	}
	inbounds, _ := st.ListInbounds(nodes[0].ID)
	if len(inbounds) != 5 {
		t.Errorf("bootstrap inbounds: %d", len(inbounds))
	}
	hosts := st.TLSHostnames()
	wantHosts := map[string]bool{"panel.example.com": true, "sub.example.com": true, "node.example.com": true}
	for _, h := range hosts {
		delete(wantHosts, h)
	}
	if len(wantHosts) != 0 {
		t.Errorf("TLSHostnames missing: %v (got %v)", wantHosts, hosts)
	}
	if st.GetSetting("acme_email") != "ops@example.com" {
		t.Errorf("acme_email setting: %q", st.GetSetting("acme_email"))
	}
}

func TestAdminManagementEndpoints(t *testing.T) {
	e := newEnv(t)
	e.login("admin", "testpassword123")

	// Domains.
	d := e.mustJSON(http.MethodPost, "/api/v1/domains", map[string]any{"hostname": "Extra.Example.com", "admin_enabled": true, "is_primary_admin": true}, http.StatusCreated)
	did := num(d["id"])
	if d["hostname"] != "extra.example.com" || d["is_primary_admin"] != true {
		t.Errorf("domain: %v", d)
	}
	// Old primary cleared.
	domains := e.mustJSON(http.MethodGet, "/api/v1/domains", nil, http.StatusOK)["domains"].([]any)
	primaries := 0
	for _, raw := range domains {
		dm := raw.(map[string]any)
		if dm["is_primary_admin"] == true {
			primaries++
			if dm["hostname"] != "extra.example.com" {
				t.Errorf("wrong primary: %v", dm["hostname"])
			}
		}
	}
	if primaries != 1 {
		t.Errorf("primary admin count = %d", primaries)
	}
	if status, _ := e.call(http.MethodPost, "/api/v1/domains", map[string]any{"hostname": "extra.example.com"}, nil); status != http.StatusConflict {
		t.Errorf("duplicate domain status: %d", status)
	}
	if status, _ := e.call(http.MethodPost, "/api/v1/domains", map[string]any{"hostname": "not a domain"}, nil); status != http.StatusBadRequest {
		t.Errorf("invalid domain status: %d", status)
	}
	e.mustJSON(http.MethodPatch, fmt.Sprintf("/api/v1/domains/%d", did), map[string]any{"admin_enabled": false}, http.StatusOK)
	domains = e.mustJSON(http.MethodGet, "/api/v1/domains", nil, http.StatusOK)["domains"].([]any)
	for _, raw := range domains {
		dm := raw.(map[string]any)
		if dm["hostname"] == "extra.example.com" && dm["is_primary_admin"] == true {
			t.Errorf("disabled domain kept primary flag")
		}
	}
	e.mustJSON(http.MethodDelete, fmt.Sprintf("/api/v1/domains/%d", did), nil, http.StatusOK)

	// Accounts.
	a := e.mustJSON(http.MethodPost, "/api/v1/accounts", map[string]any{"username": "ops", "password": "opspassword1", "role": "admin"}, http.StatusCreated)
	aid := num(a["id"])
	status, _ := e.call(http.MethodPost, "/api/v1/accounts", map[string]any{"username": "ops", "password": "opspassword1"}, nil)
	if status != http.StatusConflict {
		t.Errorf("duplicate account status: %d", status)
	}
	status, _ = e.call(http.MethodPost, "/api/v1/accounts", map[string]any{"username": "short", "password": "123"}, nil)
	if status != http.StatusBadRequest {
		t.Errorf("short password status: %d", status)
	}
	// Cannot demote/disable self or delete self.
	me := e.mustJSON(http.MethodGet, "/api/v1/auth/me", nil, http.StatusOK)["account"].(map[string]any)
	myID := num(me["id"])
	if status, _ := e.call(http.MethodPatch, fmt.Sprintf("/api/v1/accounts/%d", myID), map[string]any{"enabled": false}, nil); status != http.StatusBadRequest {
		t.Errorf("self-disable status: %d", status)
	}
	if status, _ := e.call(http.MethodDelete, fmt.Sprintf("/api/v1/accounts/%d", myID), nil, nil); status != http.StatusBadRequest {
		t.Errorf("self-delete status: %d", status)
	}
	// Disabling another account invalidates its sessions and blocks login.
	if status := e.login("ops", "opspassword1"); status != http.StatusOK {
		t.Fatalf("ops login failed")
	}
	if status := e.login("admin", "testpassword123"); status != http.StatusOK {
		t.Fatalf("admin login failed")
	}
	e.mustJSON(http.MethodPatch, fmt.Sprintf("/api/v1/accounts/%d", aid), map[string]any{"enabled": false}, http.StatusOK)
	if status := e.login("ops", "opspassword1"); status != http.StatusForbidden {
		t.Errorf("disabled account login status: %d", status)
	}
	e.mustJSON(http.MethodDelete, fmt.Sprintf("/api/v1/accounts/%d", aid), nil, http.StatusOK)
	accounts := e.mustJSON(http.MethodGet, "/api/v1/accounts", nil, http.StatusOK)["accounts"].([]any)
	if len(accounts) != 1 {
		t.Errorf("accounts after delete: %d", len(accounts))
	}

	// Settings validation and persistence.
	status, _ = e.call(http.MethodPut, "/api/v1/settings", map[string]any{"sub_base_url": "not-a-url"}, nil)
	if status != http.StatusBadRequest {
		t.Errorf("bad sub_base_url status: %d", status)
	}
	out := e.mustJSON(http.MethodPut, "/api/v1/settings", map[string]any{"panel_name": "MyFlame", "sub_show_stats": 1, "sub_base_url": "https://sub.example.com/"}, http.StatusOK)
	settings := out["settings"].(map[string]any)
	if settings["panel_name"] != "MyFlame" || settings["sub_show_stats"] != "1" || settings["sub_base_url"] != "https://sub.example.com" {
		t.Errorf("settings: %v", settings)
	}
	if out["sub_base_url"] != "https://sub.example.com" {
		t.Errorf("derived sub_base_url: %v", out["sub_base_url"])
	}
	// Unknown keys are ignored.
	out = e.mustJSON(http.MethodPut, "/api/v1/settings", map[string]any{"evil_key": "x"}, http.StatusOK)
	if _, exists := out["settings"].(map[string]any)["evil_key"]; exists {
		t.Errorf("unknown setting key persisted")
	}

	// Dashboard, audit, traffic.
	dash := e.mustJSON(http.MethodGet, "/api/v1/dashboard", nil, http.StatusOK)
	for _, k := range []string{"clients", "traffic", "series", "top_clients", "nodes", "groups_total", "inbounds_total"} {
		if _, ok := dash[k]; !ok {
			t.Errorf("dashboard missing %q", k)
		}
	}
	audit := e.mustJSON(http.MethodGet, "/api/v1/audit?limit=50", nil, http.StatusOK)
	entries := audit["entries"].([]any)
	if len(entries) == 0 {
		t.Errorf("audit log is empty")
	}
	found := false
	for _, raw := range entries {
		if raw.(map[string]any)["action"] == "settings.update" {
			found = true
		}
	}
	if !found {
		t.Errorf("settings.update not audited")
	}
}

func TestHostMiddleware(t *testing.T) {
	e := newEnv(t)
	// Direct request with foreign Host header and registered domains is rejected.
	req, _ := http.NewRequest(http.MethodGet, e.srv.URL+"/api/v1/health", nil)
	req.Host = "evil.example.net"
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusMisdirectedRequest {
		t.Errorf("unknown host status: %d", resp.StatusCode)
	}
	// Panel host reaches the API.
	req, _ = http.NewRequest(http.MethodGet, e.srv.URL+"/api/v1/health", nil)
	req.Host = "panel.example.com"
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Errorf("panel host status: %d", resp.StatusCode)
	}
	// Subscription host reaches the API but not the panel API.
	req, _ = http.NewRequest(http.MethodGet, e.srv.URL+"/api/v1/health", nil)
	req.Host = "sub.example.com"
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusMisdirectedRequest {
		t.Errorf("sub host on panel API status: %d", resp.StatusCode)
	}
	// SPA is served on any host.
	req, _ = http.NewRequest(http.MethodGet, e.srv.URL+"/", nil)
	req.Host = "sub.example.com"
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), "html") {
		t.Errorf("SPA on unknown host: %d", resp.StatusCode)
	}
}

// TestConcurrentReports ensures usage accounting is consistent under
// concurrent agent reports (store is single-writer, API must not lose updates).
func TestConcurrentReports(t *testing.T) {
	e := newEnv(t)
	e.login("admin", "testpassword123")
	created := e.mustJSON(http.MethodPost, "/api/v1/nodes", map[string]any{"name": "n", "address": "node.example.com"}, http.StatusCreated)
	token := created["token"].(string)
	client := e.mustJSON(http.MethodPost, "/api/v1/clients", map[string]any{"email": "conc@example.com"}, http.StatusCreated)
	cid := num(client["id"])
	hdr := map[string]string{"Authorization": "Bearer " + token}

	var wg sync.WaitGroup
	const n = 20
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			report := map[string]any{"version": "test", "usage": []map[string]any{{"email": "conc@example.com", "up": 10, "down": 20}}}
			if status, data := e.call(http.MethodPost, "/api/v1/agent/report", report, hdr); status != http.StatusOK {
				t.Errorf("report failed: %d %s", status, data)
			}
		}()
	}
	wg.Wait()
	client = e.mustJSON(http.MethodGet, fmt.Sprintf("/api/v1/clients/%d", cid), nil, http.StatusOK)
	if want := int64(n * 30); num(client["used_bytes"]) != want {
		t.Errorf("used_bytes = %v, want %d", client["used_bytes"], want)
	}
}

func TestInstallerAndDownloadEndpoints(t *testing.T) {
	e := newEnv(t)

	// The embedded installer is served on any host, without authentication.
	req, _ := http.NewRequest(http.MethodGet, e.srv.URL+"/install.sh", nil)
	req.Host = "panel.example.com"
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("install.sh status: %d", resp.StatusCode)
	}
	for _, want := range []string{"--node-only", "--panel-plus-node", "--panel-only", "--admin-domain", "--sub-domain", "--node-domain", "FLAME_BOOTSTRAP_NODE_TOKEN", "FLAME_NODE_ACME"} {
		if !strings.Contains(string(body), want) {
			t.Errorf("install.sh does not mention %q", want)
		}
	}
	if ct := resp.Header.Get("Content-Type"); !strings.Contains(ct, "shellscript") {
		t.Errorf("install.sh content-type: %q", ct)
	}

	// Binaries are only served from the bin directory and only from the allow-list.
	binDir := filepath.Join(e.cfg.DataDir, "bin")
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(binDir, "flame-node-linux-amd64"), []byte("#!/bin/fake-node-binary"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(binDir, "secret.txt"), []byte("nope"), 0o600); err != nil {
		t.Fatal(err)
	}
	status, data := e.call(http.MethodGet, "/download/flame-node-linux-amd64", nil, nil)
	if status != http.StatusOK || string(data) != "#!/bin/fake-node-binary" {
		t.Errorf("download published binary: status=%d body=%q", status, data)
	}
	if status, _ := e.call(http.MethodGet, "/download/secret.txt", nil, nil); status != http.StatusNotFound {
		t.Errorf("non allow-listed download status: %d", status)
	}
	if status, _ := e.call(http.MethodGet, "/download/flame-linux-amd64", nil, nil); status != http.StatusNotFound {
		t.Errorf("missing binary status: %d", status)
	}
	if status, _ := e.call(http.MethodGet, "/download/..%2Fflame.db", nil, nil); status != http.StatusNotFound {
		t.Errorf("path traversal download status: %d", status)
	}
}

var _ = base64.StdEncoding
