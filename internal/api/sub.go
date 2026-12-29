package api

import (
	"encoding/base64"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"

	"flame/internal/protocol"
	"flame/internal/store"
)

func (s *Server) handleSub(w http.ResponseWriter, r *http.Request) {
	s.serveSubscription(w, r, "")
}

func (s *Server) handleSubFormat(w http.ResponseWriter, r *http.Request) {
	format := strings.ToLower(chi.URLParam(r, "format"))
	switch format {
	case "sing-box", "singbox", "json":
		format = "sing-box"
	case "v2ray", "base64", "b64":
		format = "v2ray"
	case "links", "uri", "raw":
		format = "links"
	case "info":
		format = "info"
	default:
		writeErr(w, http.StatusNotFound, "unknown subscription format (use sing-box, v2ray, links or info)")
		return
	}
	s.serveSubscription(w, r, format)
}

func formatFromRequest(r *http.Request) string {
	switch strings.ToLower(r.URL.Query().Get("format")) {
	case "sing-box", "singbox", "json":
		return "sing-box"
	case "v2ray", "base64", "b64":
		return "v2ray"
	case "links", "uri", "raw":
		return "links"
	}
	ua := strings.ToLower(r.UserAgent())
	switch {
	case strings.Contains(ua, "sing-box"), strings.Contains(ua, "singbox"):
		return "sing-box"
	}
	return "v2ray"
}

func (s *Server) writeSubHeaders(w http.ResponseWriter, c *store.Client, title string) {
	w.Header().Set("Profile-Title", "base64:"+base64.StdEncoding.EncodeToString([]byte(title)))
	w.Header().Set("Profile-Update-Interval", "12")
	w.Header().Set("Support-Url", s.panelBaseURL())
	// Subscription-Userinfo: upload=..; download=..; total=..; expire=..
	parts := []string{fmt.Sprintf("upload=0"), fmt.Sprintf("download=%d", c.UsedBytes)}
	if c.TrafficLimitBytes > 0 {
		parts = append(parts, fmt.Sprintf("total=%d", c.TrafficLimitBytes))
	}
	if c.ExpiresAt != nil {
		if t, err := time.Parse(time.RFC3339, *c.ExpiresAt); err == nil {
			parts = append(parts, fmt.Sprintf("expire=%d", t.Unix()))
		}
	}
	w.Header().Set("Subscription-Userinfo", strings.Join(parts, "; "))
}

func (s *Server) serveSubscription(w http.ResponseWriter, r *http.Request, format string) {
	token := chi.URLParam(r, "token")
	c, err := s.Store.GetClientByToken(token)
	if err != nil {
		writeErr(w, http.StatusNotFound, "subscription not found")
		return
	}
	if format == "" {
		format = formatFromRequest(r)
	}
	title := s.Store.GetSetting("sub_title")
	if title == "" {
		title = s.panelName() + " VPN"
	}
	if format == "info" {
		writeJSON(w, http.StatusOK, map[string]any{
			"name": c.Name, "email": c.Email, "status": c.Status, "enabled": c.Enabled,
			"expires_at": c.ExpiresAt, "traffic_limit_bytes": c.TrafficLimitBytes, "used_bytes": c.UsedBytes,
			"speed_down_mbps": c.EffectiveDown, "speed_up_mbps": c.EffectiveUp, "group": c.GroupName,
			"subscription_url": s.clientSubscriptionURL(c),
		})
		return
	}
	if c.Status != "active" {
		writeErr(w, http.StatusForbidden, "subscription is "+c.Status)
		return
	}
	entries := s.subEntries()
	spec := clientToSpec(c)
	s.writeSubHeaders(w, c, title)
	switch format {
	case "sing-box":
		cfg, err := protocol.BuildClientConfig(entries, spec, protocol.ClientConfigOptions{MixedPort: 2080})
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.Header().Set("Content-Disposition", `attachment; filename="flame-sing-box.json"`)
		_, _ = w.Write(cfg)
	case "links":
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		uris := protocol.BuildURIs(entries, spec)
		_, _ = w.Write([]byte(strings.Join(uris, "\n") + "\n"))
	default:
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		uris := protocol.BuildURIs(entries, spec)
		_, _ = w.Write([]byte(protocol.EncodeBase64Sub(uris)))
	}
}
