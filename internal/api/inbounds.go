package api

import (
	"fmt"
	"net/http"
	"strings"

	"flame/internal/protocol"
	"flame/internal/store"
)

func (s *Server) handleListInbounds(w http.ResponseWriter, r *http.Request) {
	nodeID, _ := parseInt64(r.URL.Query().Get("node_id"))
	inbounds, err := s.Store.ListInbounds(nodeID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"inbounds": inbounds})
}

func (s *Server) handleGetInbound(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(r)
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid id")
		return
	}
	in, err := s.Store.GetInbound(id)
	if err != nil {
		writeErr(w, http.StatusNotFound, "inbound not found")
		return
	}
	writeJSON(w, http.StatusOK, in)
}

// portConflict reports whether another inbound on the node already uses the
// same transport+port. Ports are namespaced per network (tcp/udp).
func (s *Server) portConflict(nodeID int64, network string, port int, exceptID int64) bool {
	inbounds, err := s.Store.ListInbounds(nodeID)
	if err != nil {
		return true
	}
	for _, in := range inbounds {
		if in.ID == exceptID {
			continue
		}
		if in.Network == network && in.ListenPort == port {
			return true
		}
	}
	return false
}

func (s *Server) tagConflict(nodeID int64, tag string, exceptID int64) bool {
	inbounds, err := s.Store.ListInbounds(nodeID)
	if err != nil {
		return true
	}
	for _, in := range inbounds {
		if in.ID != exceptID && strings.EqualFold(in.Tag, tag) {
			return true
		}
	}
	return false
}

type inboundReq struct {
	NodeID     *int64         `json:"node_id"`
	Tag        *string        `json:"tag"`
	Protocol   *string        `json:"protocol"`
	ListenPort *int           `json:"listen_port"`
	Security   *string        `json:"security"`
	SNI        *string        `json:"sni"`
	Path       *string        `json:"path"`
	Flow       *string        `json:"flow"`
	Settings   map[string]any `json:"settings"`
	Enabled    *bool          `json:"enabled"`
}

func (s *Server) handleCreateInbound(w http.ResponseWriter, r *http.Request) {
	acc := accountFrom(r)
	var req inboundReq
	if err := decodeJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if req.NodeID == nil || req.Protocol == nil {
		writeErr(w, http.StatusBadRequest, "node_id and protocol are required")
		return
	}
	node, err := s.Store.GetNode(*req.NodeID)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "node not found")
		return
	}
	spec := protocol.InboundSpec{Protocol: *req.Protocol, Settings: map[string]any{}}
	if req.Tag != nil {
		spec.Tag = *req.Tag
	}
	if req.ListenPort != nil {
		spec.ListenPort = *req.ListenPort
	}
	if req.Security != nil {
		spec.Security = *req.Security
	}
	if req.SNI != nil {
		spec.SNI = *req.SNI
	}
	if req.Path != nil {
		spec.Path = *req.Path
	}
	if req.Flow != nil {
		spec.Flow = *req.Flow
	}
	for k, v := range req.Settings {
		spec.Settings[k] = v
	}
	if err := protocol.NormalizeInbound(&spec); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if spec.Protocol == protocol.ProtoSSTP && s.Store.GetSetting("sstp_backend_enabled") != "1" {
		writeErr(w, http.StatusBadRequest, "SSTP backend is disabled: enable sstp_backend_enabled in settings and install sstpd on the node")
		return
	}
	if s.portConflict(node.ID, spec.Network, spec.ListenPort, 0) {
		writeErr(w, http.StatusConflict, fmt.Sprintf("port %d/%s is already used by another inbound on this node", spec.ListenPort, spec.Network))
		return
	}
	if s.tagConflict(node.ID, spec.Tag, 0) {
		writeErr(w, http.StatusConflict, "an inbound with this tag already exists on the node")
		return
	}
	enabled := true
	if req.Enabled != nil {
		enabled = *req.Enabled
	}
	created, err := s.Store.CreateInbound(&store.Inbound{
		NodeID: node.ID, Tag: spec.Tag, Protocol: spec.Protocol, ListenPort: spec.ListenPort,
		Network: spec.Network, Security: spec.Security, SNI: spec.SNI, Path: spec.Path, Flow: spec.Flow,
		Settings: spec.Settings, Enabled: enabled,
	})
	if err != nil {
		writeErr(w, http.StatusBadRequest, "could not create inbound: "+err.Error())
		return
	}
	s.Store.AddAudit(acc.ID, acc.Username, "inbound.create", fmt.Sprintf("%s/%s %s:%d", node.Name, created.Tag, created.Protocol, created.ListenPort))
	writeJSON(w, http.StatusCreated, created)
}

func (s *Server) handleUpdateInbound(w http.ResponseWriter, r *http.Request) {
	acc := accountFrom(r)
	id, ok := pathID(r)
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid id")
		return
	}
	in, err := s.Store.GetInbound(id)
	if err != nil {
		writeErr(w, http.StatusNotFound, "inbound not found")
		return
	}
	var req inboundReq
	if err := decodeJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	spec := storeInboundSpec(in)
	if req.Tag != nil {
		spec.Tag = strings.TrimSpace(*req.Tag)
	}
	if req.ListenPort != nil {
		spec.ListenPort = *req.ListenPort
	}
	if req.Security != nil {
		spec.Security = *req.Security
	}
	if req.SNI != nil {
		spec.SNI = *req.SNI
	}
	if req.Path != nil {
		spec.Path = *req.Path
	}
	if req.Flow != nil {
		spec.Flow = *req.Flow
	}
	if spec.Settings == nil {
		spec.Settings = map[string]any{}
	}
	// Merge settings; null deletes a key.
	for k, v := range req.Settings {
		if v == nil {
			delete(spec.Settings, k)
		} else {
			spec.Settings[k] = v
		}
	}
	if spec.Tag == "" {
		spec.Tag = in.Tag
	}
	if err := protocol.NormalizeInbound(&spec); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if s.portConflict(in.NodeID, spec.Network, spec.ListenPort, in.ID) {
		writeErr(w, http.StatusConflict, fmt.Sprintf("port %d/%s is already used by another inbound on this node", spec.ListenPort, spec.Network))
		return
	}
	if s.tagConflict(in.NodeID, spec.Tag, in.ID) {
		writeErr(w, http.StatusConflict, "an inbound with this tag already exists on the node")
		return
	}
	in.Tag = spec.Tag
	in.ListenPort = spec.ListenPort
	in.Security = spec.Security
	in.SNI = spec.SNI
	in.Path = spec.Path
	in.Flow = spec.Flow
	in.Settings = spec.Settings
	if req.Enabled != nil {
		in.Enabled = *req.Enabled
	}
	if err := s.Store.UpdateInbound(in); err != nil {
		writeErr(w, http.StatusBadRequest, "could not update inbound: "+err.Error())
		return
	}
	s.Store.AddAudit(acc.ID, acc.Username, "inbound.update", in.Tag)
	updated, _ := s.Store.GetInbound(id)
	writeJSON(w, http.StatusOK, updated)
}

func (s *Server) handleDeleteInbound(w http.ResponseWriter, r *http.Request) {
	acc := accountFrom(r)
	id, ok := pathID(r)
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid id")
		return
	}
	in, err := s.Store.GetInbound(id)
	if err != nil {
		writeErr(w, http.StatusNotFound, "inbound not found")
		return
	}
	if err := s.Store.DeleteInbound(id); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.Store.AddAudit(acc.ID, acc.Username, "inbound.delete", in.Tag)
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

type defaultInbound struct {
	protocol string
	port     int
	security string
	sni      string
	flow     string
}

var defaultInbounds = []defaultInbound{
	{protocol.ProtoVLESS, protocol.DefaultPortVLESS, protocol.SecurityReality, protocol.DefaultRealitySNI, protocol.DefaultFlow},
	{protocol.ProtoTrojan, protocol.DefaultPortTrojan, protocol.SecurityTLS, "", ""},
	{protocol.ProtoHysteria2, protocol.DefaultPortHysteria2, protocol.SecurityTLS, "", ""},
	{protocol.ProtoSOCKS, protocol.DefaultPortSOCKS, protocol.SecurityNone, "", ""},
	{protocol.ProtoWireGuard, protocol.DefaultPortWireGuard, protocol.SecurityNone, "", ""},
}

// createDefaultInbounds provisions the standard protocol set on a node,
// skipping protocols whose ports are already taken or whose backend is off.
func (s *Server) createDefaultInbounds(node *store.Node) ([]*store.Inbound, error) {
	defs := append([]defaultInbound{}, defaultInbounds...)
	if s.Store.GetSetting("sstp_backend_enabled") == "1" {
		defs = append(defs, defaultInbound{protocol.ProtoSSTP, protocol.DefaultPortSSTP, protocol.SecurityTLS, "", ""})
	}
	created := []*store.Inbound{}
	for _, d := range defs {
		spec := protocol.InboundSpec{Protocol: d.protocol, ListenPort: d.port, Security: d.security, SNI: d.sni, Flow: d.flow, Tag: d.protocol}
		if err := protocol.NormalizeInbound(&spec); err != nil {
			return created, err
		}
		if s.portConflict(node.ID, spec.Network, spec.ListenPort, 0) || s.tagConflict(node.ID, spec.Tag, 0) {
			continue
		}
		in, err := s.Store.CreateInbound(&store.Inbound{
			NodeID: node.ID, Tag: spec.Tag, Protocol: spec.Protocol, ListenPort: spec.ListenPort,
			Network: spec.Network, Security: spec.Security, SNI: spec.SNI, Path: spec.Path, Flow: spec.Flow,
			Settings: spec.Settings, Enabled: true,
		})
		if err != nil {
			return created, err
		}
		created = append(created, in)
	}
	return created, nil
}
