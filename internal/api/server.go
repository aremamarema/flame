// Package api implements the Flame panel HTTP API, subscription server, node
// agent endpoints and serves the embedded web interface.
package api

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"log"
	"net"
	"net/http"
	"path"
	"strings"
	"sync"
	"time"

	"github.com/go-chi/chi/v5"

	"flame/internal/config"
	"flame/internal/store"
	"flame/internal/web"
)

type ctxKey string

const (
	ctxAccount ctxKey = "flame.account"
	ctxNode    ctxKey = "flame.node"
)

// Server is the panel HTTP server.
type Server struct {
	Store   *store.Store
	Cfg     config.Panel
	Version string
	TLS     *TLSManager

	startedAt time.Time
	mux       http.Handler
	assets    fs.FS

	loginMu sync.Mutex
	logins  map[string][]time.Time
}

// New constructs the API server and wires all routes.
func New(st *store.Store, cfg config.Panel, version string, tlsMgr *TLSManager) *Server {
	s := &Server{
		Store:     st,
		Cfg:       cfg,
		Version:   version,
		TLS:       tlsMgr,
		startedAt: time.Now(),
		logins:    map[string][]time.Time{},
		assets:    web.FS(),
	}
	s.mux = s.routes()
	return s
}

// Handler returns the root HTTP handler.
func (s *Server) Handler() http.Handler { return s.mux }

func (s *Server) routes() http.Handler {
	r := chi.NewRouter()
	r.Use(s.middlewareRecover)
	r.Use(s.middlewareSecurityHeaders)
	r.Use(s.middlewareHost)

	r.Route("/api/v1", func(r chi.Router) {
		r.Get("/health", s.handleHealth)
		r.Post("/auth/login", s.handleLogin)
		r.Post("/auth/logout", s.handleLogout)

		// Node agent endpoints (token authenticated).
		r.Group(func(r chi.Router) {
			r.Use(s.requireAgent)
			r.Use(s.requireCSRFHeader)
			r.Get("/agent/config", s.handleAgentConfig)
			r.Post("/agent/report", s.handleAgentReport)
			r.Get("/agent/cert", s.handleAgentCert)
		})

		// Panel API (session authenticated).
		r.Group(func(r chi.Router) {
			r.Use(s.requireAuth)
			r.Use(s.requireCSRFHeader)

			r.Get("/auth/me", s.handleMe)
			r.Post("/auth/password", s.handleChangePassword)
			r.Get("/dashboard", s.handleDashboard)
			r.Get("/traffic", s.handleTraffic)
			r.Get("/audit", s.handleAudit)

			r.Get("/groups", s.handleListGroups)
			r.Get("/groups/{id}/clients", s.handleGroupClients)

			r.Get("/clients", s.handleListClients)
			r.Post("/clients", s.handleCreateClient)
			r.Get("/clients/{id}", s.handleGetClient)
			r.Patch("/clients/{id}", s.handleUpdateClient)
			r.Delete("/clients/{id}", s.handleDeleteClient)
			r.Get("/clients/{id}/links", s.handleClientLinks)
			r.Post("/clients/{id}/reset-traffic", s.handleResetClientTraffic)
			r.Post("/clients/{id}/rotate-token", s.handleRotateClientToken)

			r.Group(func(r chi.Router) {
				r.Use(s.requireAdmin)

				r.Post("/groups", s.handleCreateGroup)
				r.Patch("/groups/{id}", s.handleUpdateGroup)
				r.Delete("/groups/{id}", s.handleDeleteGroup)

				r.Get("/nodes", s.handleListNodes)
				r.Post("/nodes", s.handleCreateNode)
				r.Get("/nodes/{id}", s.handleGetNode)
				r.Patch("/nodes/{id}", s.handleUpdateNode)
				r.Delete("/nodes/{id}", s.handleDeleteNode)
				r.Post("/nodes/{id}/rotate-token", s.handleRotateNodeToken)

				r.Get("/inbounds", s.handleListInbounds)
				r.Post("/inbounds", s.handleCreateInbound)
				r.Get("/inbounds/{id}", s.handleGetInbound)
				r.Patch("/inbounds/{id}", s.handleUpdateInbound)
				r.Delete("/inbounds/{id}", s.handleDeleteInbound)

				r.Get("/settings", s.handleGetSettings)
				r.Put("/settings", s.handleUpdateSettings)

				r.Get("/domains", s.handleListDomains)
				r.Post("/domains", s.handleCreateDomain)
				r.Patch("/domains/{id}", s.handleUpdateDomain)
				r.Delete("/domains/{id}", s.handleDeleteDomain)

				r.Get("/accounts", s.handleListAccounts)
				r.Post("/accounts", s.handleCreateAccount)
				r.Patch("/accounts/{id}", s.handleUpdateAccount)
				r.Delete("/accounts/{id}", s.handleDeleteAccount)
			})
		})
	})

	// Public subscription endpoints.
	r.Get("/sub/{token}", s.handleSub)
	r.Get("/sub/{token}/{format}", s.handleSubFormat)

	// Installer and node binaries for remote node installs.
	r.Get("/install.sh", s.serveInstallScript)
	r.Get("/download/{name}", s.serveDownload)

	// Embedded web UI (SPA).
	r.Get("/*", s.serveSPA)
	r.Head("/*", s.serveSPA)
	return r
}

// ---------- middleware ----------

func (s *Server) middlewareRecover(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if rec := recover(); rec != nil {
				log.Printf("panic serving %s %s: %v", r.Method, r.URL.Path, rec)
				writeErr(w, http.StatusInternalServerError, "internal server error")
			}
		}()
		next.ServeHTTP(w, r)
	})
}

func (s *Server) middlewareSecurityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		if strings.HasPrefix(r.URL.Path, "/api/") || strings.HasPrefix(r.URL.Path, "/sub/") {
			h.Set("Cache-Control", "no-store")
		}
		next.ServeHTTP(w, r)
	})
}

func requestHost(r *http.Request) string {
	h := r.Host
	if host, _, err := net.SplitHostPort(h); err == nil {
		h = host
	}
	h = strings.Trim(h, "[]")
	return store.NormalizeHostname(h)
}

func isLoopbackHost(h string) bool {
	return h == "localhost" || h == "127.0.0.1" || h == "::1" || strings.HasSuffix(h, ".localhost")
}

// middlewareHost enforces that requests arrive on a hostname configured for
// the requested service once at least one domain is registered.
func (s *Server) middlewareHost(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := r.URL.Path
		if !strings.HasPrefix(p, "/api/") && !strings.HasPrefix(p, "/sub/") {
			next.ServeHTTP(w, r) // SPA shell is static; API enforces access
			return
		}
		if isLoopbackHost(requestHost(r)) {
			next.ServeHTTP(w, r)
			return
		}
		domains, err := s.Store.ListDomains()
		if err != nil || len(domains) == 0 {
			next.ServeHTTP(w, r)
			return
		}
		host := requestHost(r)
		d, err := s.Store.GetDomainByHostname(host)
		if err != nil {
			writeErr(w, http.StatusMisdirectedRequest, "unknown host: "+host)
			return
		}
		if strings.HasPrefix(p, "/sub/") {
			if !d.SubEnabled && !d.AdminEnabled {
				writeErr(w, http.StatusMisdirectedRequest, "host is not enabled for subscriptions")
				return
			}
		} else if !d.AdminEnabled {
			writeErr(w, http.StatusMisdirectedRequest, "host is not enabled for the panel API")
			return
		}
		next.ServeHTTP(w, r)
	})
}

// requireCSRFHeader blocks cross-site state changing requests: browsers cannot
// send custom headers cross-origin without a CORS preflight (which we deny).
func (s *Server) requireCSRFHeader(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet, http.MethodHead, http.MethodOptions:
			next.ServeHTTP(w, r)
			return
		}
		if r.Header.Get("X-Requested-With") != "flame" {
			writeErr(w, http.StatusForbidden, "missing X-Requested-With header")
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) requireAuth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		token := sessionToken(r)
		if token == "" {
			writeErr(w, http.StatusUnauthorized, "authentication required")
			return
		}
		acc, err := s.Store.GetSessionAccount(storeHash(token))
		if err != nil {
			writeErr(w, http.StatusUnauthorized, "session expired")
			return
		}
		ctx := context.WithValue(r.Context(), ctxAccount, acc)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func (s *Server) requireAdmin(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		acc := accountFrom(r)
		if acc == nil || !acc.IsAdmin() {
			writeErr(w, http.StatusForbidden, "admin access required")
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) requireAgent(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		token := agentToken(r)
		if token == "" {
			writeErr(w, http.StatusUnauthorized, "node token required")
			return
		}
		node, err := s.Store.GetNodeByToken(storeHash(token))
		if err != nil {
			writeErr(w, http.StatusUnauthorized, "invalid node token")
			return
		}
		if !node.Enabled {
			writeErr(w, http.StatusForbidden, "node is disabled")
			return
		}
		ctx := context.WithValue(r.Context(), ctxNode, node)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func accountFrom(r *http.Request) *store.Account {
	a, _ := r.Context().Value(ctxAccount).(*store.Account)
	return a
}

func nodeFrom(r *http.Request) *store.Node {
	n, _ := r.Context().Value(ctxNode).(*store.Node)
	return n
}

// ---------- handlers: health, SPA ----------

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"status":  "ok",
		"name":    "Flame",
		"version": s.Version,
		"uptime":  int64(time.Since(s.startedAt).Seconds()),
	})
}

func (s *Server) serveSPA(w http.ResponseWriter, r *http.Request) {
	if strings.HasPrefix(r.URL.Path, "/api/") || strings.HasPrefix(r.URL.Path, "/sub/") {
		writeErr(w, http.StatusNotFound, "not found")
		return
	}
	clean := path.Clean("/" + r.URL.Path)
	name := strings.TrimPrefix(clean, "/")
	if name == "" {
		name = "index.html"
	}
	if info, err := fs.Stat(s.assets, name); err == nil && !info.IsDir() {
		if strings.HasPrefix(name, "assets/") {
			w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
		} else {
			w.Header().Set("Cache-Control", "no-cache")
		}
		data, err := fs.ReadFile(s.assets, name)
		if err != nil {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", contentTypeFor(name))
		if r.Method != http.MethodHead {
			_, _ = w.Write(data)
		}
		return
	}
	// SPA fallback.
	data, err := fs.ReadFile(s.assets, "index.html")
	if err != nil {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache")
	if r.Method != http.MethodHead {
		_, _ = w.Write(data)
	}
}

func contentTypeFor(name string) string {
	switch strings.ToLower(path.Ext(name)) {
	case ".html":
		return "text/html; charset=utf-8"
	case ".js", ".mjs":
		return "text/javascript; charset=utf-8"
	case ".css":
		return "text/css; charset=utf-8"
	case ".svg":
		return "image/svg+xml"
	case ".png":
		return "image/png"
	case ".ico":
		return "image/x-icon"
	case ".json":
		return "application/json"
	case ".woff2":
		return "font/woff2"
	}
	return "application/octet-stream"
}

// ---------- JSON helpers ----------

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	if v != nil {
		_ = json.NewEncoder(w).Encode(v)
	}
}

func writeErr(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

// decodeJSON decodes a size-limited JSON request body.
func decodeJSON(r *http.Request, dst any) error {
	body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		return err
	}
	if len(strings.TrimSpace(string(body))) == 0 {
		return errors.New("empty request body")
	}
	dec := json.NewDecoder(strings.NewReader(string(body)))
	if err := dec.Decode(dst); err != nil {
		return errors.New("invalid JSON: " + err.Error())
	}
	return nil
}

func pathID(r *http.Request) (int64, bool) {
	id, err := parseInt64(chi.URLParam(r, "id"))
	return id, err == nil && id > 0
}
