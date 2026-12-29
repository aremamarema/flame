package api

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"sort"
	"time"

	"flame/internal/protocol"
	"flame/internal/store"
)

// desiredState builds the node's desired configuration and its revision hash.
// The revision changes whenever inbounds, active clients, their effective speed
// limits or the node address change, which triggers an agent re-apply.
func (s *Server) desiredState(node *store.Node) (*protocol.DesiredState, error) {
	inbounds, err := s.Store.ListInbounds(node.ID)
	if err != nil {
		return nil, err
	}
	clients, err := s.Store.ListClients(store.ClientFilter{})
	if err != nil {
		return nil, err
	}
	ds := &protocol.DesiredState{
		Node: protocol.NodeInfo{ID: node.ID, Name: node.Name, Address: node.Address},
		Settings: protocol.StateSettings{
			ACMEEmail: s.Store.GetSetting("acme_email"),
			PanelName: s.panelName(),
		},
		Inbounds: []protocol.InboundSpec{},
		Clients:  []protocol.ClientSpec{},
	}
	for _, in := range inbounds {
		if !in.Enabled {
			continue
		}
		ds.Inbounds = append(ds.Inbounds, storeInboundSpec(in))
	}
	sort.Slice(ds.Inbounds, func(i, j int) bool { return ds.Inbounds[i].ID < ds.Inbounds[j].ID })
	for _, c := range clients {
		if c.Status != "active" {
			continue
		}
		ds.Clients = append(ds.Clients, clientToSpec(c))
	}
	sort.Slice(ds.Clients, func(i, j int) bool { return ds.Clients[i].Email < ds.Clients[j].Email })
	ds.Revision = revisionOf(ds)
	return ds, nil
}

func revisionOf(ds *protocol.DesiredState) string {
	// The revision covers everything that affects the rendered node config.
	payload := struct {
		Address  string                 `json:"address"`
		Settings protocol.StateSettings `json:"settings"`
		Inbounds []protocol.InboundSpec `json:"inbounds"`
		Clients  []protocol.ClientSpec  `json:"clients"`
	}{ds.Node.Address, ds.Settings, ds.Inbounds, ds.Clients}
	raw, _ := json.Marshal(payload)
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:8])
}

func (s *Server) handleAgentConfig(w http.ResponseWriter, r *http.Request) {
	node := nodeFrom(r)
	ds, err := s.desiredState(node)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, ds)
}

func (s *Server) handleAgentReport(w http.ResponseWriter, r *http.Request) {
	node := nodeFrom(r)
	var report store.NodeReport
	if err := decodeJSON(r, &report); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if len(report.Cores) > 64 {
		report.Cores = report.Cores[:64]
	}
	if len(report.Usage) > 100000 {
		report.Usage = report.Usage[:100000]
	}
	if err := s.Store.ApplyNodeReport(node.ID, report); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	rev := ""
	if ds, err := s.desiredState(node); err == nil {
		rev = ds.Revision
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "revision": rev, "server_time": store.Now()})
}

func (s *Server) handleAgentCert(w http.ResponseWriter, r *http.Request) {
	node := nodeFrom(r)
	domain := store.NormalizeHostname(r.URL.Query().Get("domain"))
	if domain == "" {
		domain = node.Address
	}
	if domain != node.Address {
		writeErr(w, http.StatusForbidden, "nodes may only request certificates for their own address")
		return
	}
	if s.TLS == nil || !s.TLS.Enabled() {
		writeErr(w, http.StatusNotFound, "TLS certificate management is not enabled on the panel")
		return
	}
	if !s.TLS.CanIssue(domain) {
		writeErr(w, http.StatusForbidden, "domain is not allowed for certificate issuance")
		return
	}
	certPEM, keyPEM, notAfter, err := s.TLS.CertPEM(domain)
	if err != nil {
		if d, derr := s.Store.GetDomainByHostname(domain); derr == nil {
			s.Store.SetDomainCertStatus(d.ID, "error", err.Error())
		}
		writeErr(w, http.StatusBadGateway, "certificate issuance failed: "+err.Error())
		return
	}
	if d, derr := s.Store.GetDomainByHostname(domain); derr == nil {
		s.Store.SetDomainCertStatus(d.ID, "issued", "")
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"domain":    domain,
		"cert_pem":  string(certPEM),
		"key_pem":   string(keyPEM),
		"not_after": notAfter.UTC().Format(time.RFC3339),
	})
}
