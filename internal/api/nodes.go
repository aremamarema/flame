package api

import (
	"fmt"
	"net/http"
	"strings"

	"flame/internal/protocol"
	"flame/internal/store"
)

func (s *Server) handleListNodes(w http.ResponseWriter, r *http.Request) {
	nodes, err := s.Store.ListNodes()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"nodes": nodes})
}

func (s *Server) handleGetNode(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(r)
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid id")
		return
	}
	n, err := s.Store.GetNode(id)
	if err != nil {
		writeErr(w, http.StatusNotFound, "node not found")
		return
	}
	writeJSON(w, http.StatusOK, n)
}

type nodeReq struct {
	Name         *string `json:"name"`
	Address      *string `json:"address"`
	Enabled      *bool   `json:"enabled"`
	AutoInbounds *bool   `json:"auto_inbounds"`
}

func (s *Server) installCommand(node *store.Node, token string) string {
	base := s.panelBaseURL()
	if base == "" {
		base = "<panel-url>"
	}
	email := s.Store.GetSetting("acme_email")
	if email == "" {
		email = "admin@" + node.Address
	}
	cmd := fmt.Sprintf("curl -fsSL %s/install.sh | sudo bash -s -- --node-only --panel-url %q --token %q --node-domain %q --acme-email %q",
		base, base, token, node.Address, email)
	return cmd
}

func (s *Server) handleCreateNode(w http.ResponseWriter, r *http.Request) {
	acc := accountFrom(r)
	var req nodeReq
	if err := decodeJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	name := ""
	if req.Name != nil {
		name = strings.TrimSpace(*req.Name)
	}
	address := ""
	if req.Address != nil {
		address = store.NormalizeHostname(*req.Address)
	}
	if name == "" || len(name) > 64 {
		writeErr(w, http.StatusBadRequest, "node name must be 1..64 characters")
		return
	}
	if !ValidHostname(address) {
		writeErr(w, http.StatusBadRequest, "node address must be a valid domain name (e.g. node.example.com)")
		return
	}
	token := protocol.RandomToken(32)
	node, err := s.Store.CreateNode(name, address, protocol.HashToken(token), tokenHint(token))
	if err != nil {
		writeErr(w, http.StatusConflict, "could not create node: "+err.Error())
		return
	}
	s.Store.AddAudit(acc.ID, acc.Username, "node.create", name+" -> "+address)
	auto := true
	if req.AutoInbounds != nil {
		auto = *req.AutoInbounds
	}
	created := []*store.Inbound{}
	if auto {
		inbounds, err := s.createDefaultInbounds(node)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, "node created but default inbounds failed: "+err.Error())
			return
		}
		created = inbounds
	}
	node, _ = s.Store.GetNode(node.ID)
	writeJSON(w, http.StatusCreated, map[string]any{
		"node":            node,
		"token":           token,
		"install_command": s.installCommand(node, token),
		"inbounds":        created,
	})
}

func (s *Server) handleUpdateNode(w http.ResponseWriter, r *http.Request) {
	acc := accountFrom(r)
	id, ok := pathID(r)
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid id")
		return
	}
	n, err := s.Store.GetNode(id)
	if err != nil {
		writeErr(w, http.StatusNotFound, "node not found")
		return
	}
	var req nodeReq
	if err := decodeJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if req.Name != nil {
		v := strings.TrimSpace(*req.Name)
		if v == "" || len(v) > 64 {
			writeErr(w, http.StatusBadRequest, "node name must be 1..64 characters")
			return
		}
		n.Name = v
	}
	if req.Address != nil {
		v := store.NormalizeHostname(*req.Address)
		if !ValidHostname(v) {
			writeErr(w, http.StatusBadRequest, "node address must be a valid domain name")
			return
		}
		n.Address = v
	}
	if req.Enabled != nil {
		n.Enabled = *req.Enabled
	}
	if err := s.Store.UpdateNode(n); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.Store.AddAudit(acc.ID, acc.Username, "node.update", n.Name)
	updated, _ := s.Store.GetNode(id)
	writeJSON(w, http.StatusOK, updated)
}

func (s *Server) handleDeleteNode(w http.ResponseWriter, r *http.Request) {
	acc := accountFrom(r)
	id, ok := pathID(r)
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid id")
		return
	}
	n, err := s.Store.GetNode(id)
	if err != nil {
		writeErr(w, http.StatusNotFound, "node not found")
		return
	}
	if err := s.Store.DeleteNode(id); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.Store.AddAudit(acc.ID, acc.Username, "node.delete", n.Name)
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) handleRotateNodeToken(w http.ResponseWriter, r *http.Request) {
	acc := accountFrom(r)
	id, ok := pathID(r)
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid id")
		return
	}
	n, err := s.Store.GetNode(id)
	if err != nil {
		writeErr(w, http.StatusNotFound, "node not found")
		return
	}
	token := protocol.RandomToken(32)
	if err := s.Store.UpdateNodeToken(id, protocol.HashToken(token), tokenHint(token)); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.Store.AddAudit(acc.ID, acc.Username, "node.rotate_token", n.Name)
	writeJSON(w, http.StatusOK, map[string]any{
		"node":            n,
		"token":           token,
		"install_command": s.installCommand(n, token),
	})
}
