package api

import (
	"net/http"
	"strconv"
	"strings"

	"flame/internal/store"
)

func (s *Server) handleListGroups(w http.ResponseWriter, r *http.Request) {
	groups, err := s.Store.ListGroups()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"groups": groups})
}

type groupReq struct {
	Name          *string `json:"name"`
	Description   *string `json:"description"`
	SpeedDownMbps *int    `json:"speed_down_mbps"`
	SpeedUpMbps   *int    `json:"speed_up_mbps"`
}

func applyGroupReq(g *store.Group, req *groupReq, creating bool) error {
	if req.Name != nil {
		g.Name = strings.TrimSpace(*req.Name)
	}
	if (creating || req.Name != nil) && (g.Name == "" || len(g.Name) > 64) {
		return errBadRequest("group name must be 1..64 characters")
	}
	if req.Description != nil {
		g.Description = strings.TrimSpace(*req.Description)
		if len(g.Description) > 500 {
			return errBadRequest("description is too long")
		}
	}
	if req.SpeedDownMbps != nil {
		if *req.SpeedDownMbps < 0 || *req.SpeedDownMbps > 1000000 {
			return errBadRequest("speed_down_mbps must be between 0 and 1000000 (0 = unlimited)")
		}
		g.SpeedDownMbps = *req.SpeedDownMbps
	}
	if req.SpeedUpMbps != nil {
		if *req.SpeedUpMbps < 0 || *req.SpeedUpMbps > 1000000 {
			return errBadRequest("speed_up_mbps must be between 0 and 1000000 (0 = unlimited)")
		}
		g.SpeedUpMbps = *req.SpeedUpMbps
	}
	return nil
}

type badRequestError string

func (e badRequestError) Error() string { return string(e) }
func errBadRequest(msg string) error    { return badRequestError(msg) }

func (s *Server) handleCreateGroup(w http.ResponseWriter, r *http.Request) {
	acc := accountFrom(r)
	var req groupReq
	if err := decodeJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	g := &store.Group{}
	if err := applyGroupReq(g, &req, true); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	created, err := s.Store.CreateGroup(g)
	if err != nil {
		writeErr(w, http.StatusConflict, "could not create group (name must be unique): "+err.Error())
		return
	}
	s.Store.AddAudit(acc.ID, acc.Username, "group.create", created.Name)
	writeJSON(w, http.StatusCreated, created)
}

func (s *Server) handleUpdateGroup(w http.ResponseWriter, r *http.Request) {
	acc := accountFrom(r)
	id, ok := pathID(r)
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid id")
		return
	}
	g, err := s.Store.GetGroup(id)
	if err != nil {
		writeErr(w, http.StatusNotFound, "group not found")
		return
	}
	var req groupReq
	if err := decodeJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := applyGroupReq(g, &req, false); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := s.Store.UpdateGroup(g); err != nil {
		writeErr(w, http.StatusConflict, "could not update group: "+err.Error())
		return
	}
	s.Store.AddAudit(acc.ID, acc.Username, "group.update", g.Name)
	updated, _ := s.Store.GetGroup(id)
	writeJSON(w, http.StatusOK, updated)
}

func (s *Server) handleDeleteGroup(w http.ResponseWriter, r *http.Request) {
	acc := accountFrom(r)
	id, ok := pathID(r)
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid id")
		return
	}
	g, err := s.Store.GetGroup(id)
	if err != nil {
		writeErr(w, http.StatusNotFound, "group not found")
		return
	}
	if err := s.Store.DeleteGroup(id); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if s.Store.GetSetting("default_group_id") == strconv.FormatInt(id, 10) {
		_ = s.Store.SetSetting("default_group_id", "0")
	}
	s.Store.AddAudit(acc.ID, acc.Username, "group.delete", g.Name)
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}
