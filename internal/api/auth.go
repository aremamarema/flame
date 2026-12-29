package api

import (
	"log"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/bcrypt"

	"flame/internal/protocol"
	"flame/internal/store"
)

const (
	sessionCookie = "flame_session"
	sessionTTL    = 7 * 24 * time.Hour
)

func storeHash(v string) string { return protocol.HashToken(v) }

func parseInt64(s string) (int64, error) { return strconv.ParseInt(strings.TrimSpace(s), 10, 64) }

func sessionToken(r *http.Request) string {
	if c, err := r.Cookie(sessionCookie); err == nil && c.Value != "" {
		return c.Value
	}
	if h := r.Header.Get("Authorization"); strings.HasPrefix(strings.ToLower(h), "bearer ") {
		return strings.TrimSpace(h[7:])
	}
	return ""
}

func agentToken(r *http.Request) string {
	if h := r.Header.Get("Authorization"); strings.HasPrefix(strings.ToLower(h), "bearer ") {
		return strings.TrimSpace(h[7:])
	}
	if v := r.Header.Get("X-Node-Token"); v != "" {
		return strings.TrimSpace(v)
	}
	if v := r.URL.Query().Get("token"); v != "" {
		return strings.TrimSpace(v)
	}
	return ""
}

func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

func (s *Server) setSessionCookie(w http.ResponseWriter, r *http.Request, token string, maxAge int) {
	secure := r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https")
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookie,
		Value:    token,
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   secure,
		MaxAge:   maxAge,
	})
}

func (s *Server) tooManyLogins(ip string) bool {
	s.loginMu.Lock()
	defer s.loginMu.Unlock()
	cutoff := time.Now().Add(-5 * time.Minute)
	kept := s.logins[ip][:0]
	for _, t := range s.logins[ip] {
		if t.After(cutoff) {
			kept = append(kept, t)
		}
	}
	s.logins[ip] = kept
	return len(kept) >= 10
}

func (s *Server) recordLoginFailure(ip string) {
	s.loginMu.Lock()
	s.logins[ip] = append(s.logins[ip], time.Now())
	s.loginMu.Unlock()
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	ip := clientIP(r)
	if s.tooManyLogins(ip) {
		writeErr(w, http.StatusTooManyRequests, "too many login attempts, try again later")
		return
	}
	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	req.Username = strings.TrimSpace(req.Username)
	acc, err := s.Store.GetAccountByUsername(req.Username)
	if err != nil || bcrypt.CompareHashAndPassword([]byte(acc.PasswordHash), []byte(req.Password)) != nil {
		s.recordLoginFailure(ip)
		writeErr(w, http.StatusUnauthorized, "invalid username or password")
		return
	}
	if !acc.Enabled {
		writeErr(w, http.StatusForbidden, "account is disabled")
		return
	}
	token := protocol.RandomToken(32)
	if err := s.Store.CreateSession(protocol.HashToken(token), acc.ID, time.Now().UTC().Add(sessionTTL).Format(time.RFC3339)); err != nil {
		writeErr(w, http.StatusInternalServerError, "could not create session")
		return
	}
	s.setSessionCookie(w, r, token, int(sessionTTL.Seconds()))
	s.Store.AddAudit(acc.ID, acc.Username, "auth.login", "ip="+ip)
	writeJSON(w, http.StatusOK, map[string]any{"account": acc, "token": token})
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	if token := sessionToken(r); token != "" {
		_ = s.Store.DeleteSession(protocol.HashToken(token))
	}
	s.setSessionCookie(w, r, "", -1)
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) handleMe(w http.ResponseWriter, r *http.Request) {
	acc := accountFrom(r)
	writeJSON(w, http.StatusOK, map[string]any{
		"account":         acc,
		"panel_name":      s.panelName(),
		"version":         s.Version,
		"panel_base_url":  s.panelBaseURL(),
		"sub_base_url":    s.subBaseURL(),
		"acme_enabled":    s.Cfg.ACME,
		"default_domain":  s.Cfg.DefaultDomain,
		"default_sub":     s.Cfg.DefaultSub,
		"default_node":    s.Cfg.DefaultNode,
		"server_time":     store.Now(),
		"has_sub_port":    s.Cfg.SubPort > 0,
	})
}

func (s *Server) handleChangePassword(w http.ResponseWriter, r *http.Request) {
	acc := accountFrom(r)
	var req struct {
		CurrentPassword string `json:"current_password"`
		NewPassword     string `json:"new_password"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if bcrypt.CompareHashAndPassword([]byte(acc.PasswordHash), []byte(req.CurrentPassword)) != nil {
		writeErr(w, http.StatusBadRequest, "current password is incorrect")
		return
	}
	if len(req.NewPassword) < 8 {
		writeErr(w, http.StatusBadRequest, "new password must be at least 8 characters")
		return
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(req.NewPassword), bcrypt.DefaultCost)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "could not hash password")
		return
	}
	acc.PasswordHash = string(hash)
	if err := s.Store.UpdateAccount(acc, string(hash)); err != nil {
		writeErr(w, http.StatusInternalServerError, "could not update password")
		return
	}
	s.Store.AddAudit(acc.ID, acc.Username, "auth.password_changed", "")
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

// HashPassword hashes a plaintext password for storage.
func HashPassword(pw string) (string, error) {
	b, err := bcrypt.GenerateFromPassword([]byte(pw), bcrypt.DefaultCost)
	return string(b), err
}

// LogGeneratedAdminPassword logs a generated admin password once (first start).
func LogGeneratedAdminPassword(user, pass string) {
	log.Printf("==============================================================")
	log.Printf(" Flame admin account created")
	log.Printf("   username: %s", user)
	log.Printf("   password: %s", pass)
	log.Printf(" Change it after the first login!")
	log.Printf("==============================================================")
}
