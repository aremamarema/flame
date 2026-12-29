package protocol

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
)

// ShaperEndpoint describes a local shaping proxy the agent runs for one speed profile.
type ShaperEndpoint struct {
	Port     int
	Username string
	Password string
}

// ShaperProfile is a distinct (download, upload) speed limit shared by clients.
type ShaperProfile struct {
	Key      string   `json:"key"`
	DownMbps int      `json:"down_mbps"`
	UpMbps   int      `json:"up_mbps"`
	Users    []string `json:"users"`
}

// ServerRenderOptions controls node-side sing-box rendering.
type ServerRenderOptions struct {
	ClashAddr string
	V2RayAddr string
	// HasCert is true when certificate files for the node domain are available.
	HasCert bool
	// CertFile/KeyFile are the default certificate paths for ACME-mode TLS inbounds.
	CertFile string
	KeyFile  string
	// Shapers maps a profile key to the running local shaping proxy endpoint.
	Shapers map[string]ShaperEndpoint
}

// ServerRender is the result of rendering the node sing-box config.
type ServerRender struct {
	JSON     []byte         `json:"-"`
	Hash     string         `json:"hash"`
	Profiles []ShaperProfile `json:"profiles"`
	Skipped  []string       `json:"skipped,omitempty"`
	Ports    []int          `json:"ports"`
}

// ComputeShaperProfiles groups clients by their effective (down, up) Mbps limits.
// Clients without limits are omitted. Only sing-box handled protocols use profiles.
func ComputeShaperProfiles(state DesiredState) []ShaperProfile {
	hasBoxInbound := false
	for _, in := range state.Inbounds {
		if in.Protocol != ProtoWireGuard && in.Protocol != ProtoSSTP {
			hasBoxInbound = true
			break
		}
	}
	if !hasBoxInbound {
		return nil
	}
	byKey := map[string]*ShaperProfile{}
	for _, c := range state.Clients {
		if c.SpeedDownMbps <= 0 && c.SpeedUpMbps <= 0 {
			continue
		}
		key := fmt.Sprintf("%d-%d", c.SpeedDownMbps, c.SpeedUpMbps)
		p := byKey[key]
		if p == nil {
			p = &ShaperProfile{Key: key, DownMbps: c.SpeedDownMbps, UpMbps: c.SpeedUpMbps}
			byKey[key] = p
		}
		p.Users = append(p.Users, c.Email)
	}
	out := make([]ShaperProfile, 0, len(byKey))
	for _, p := range byKey {
		out = append(out, *p)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Key < out[j].Key })
	return out
}

// ---- sing-box config structs (only the fields Flame emits) ----

type sbLog struct {
	Level     string `json:"level"`
	Timestamp bool   `json:"timestamp"`
}

type sbClashAPI struct {
	ExternalController string `json:"external_controller"`
	Secret             string `json:"secret,omitempty"`
}

type sbV2RayAPI struct {
	Listen string       `json:"listen"`
	Stats  sbV2RayStats `json:"stats"`
}

type sbV2RayStats struct {
	Enabled bool     `json:"enabled"`
	Users   []string `json:"users"`
}

type sbExperimental struct {
	ClashAPI *sbClashAPI `json:"clash_api,omitempty"`
	V2RayAPI *sbV2RayAPI `json:"v2ray_api,omitempty"`
}

type sbListen struct {
	Type       string `json:"type"`
	Tag        string `json:"tag"`
	Listen     string `json:"listen,omitempty"`
	ListenPort int    `json:"listen_port"`
}

type sbReality struct {
	Enabled    bool        `json:"enabled"`
	Handshake  sbHandshake `json:"handshake"`
	PrivateKey string      `json:"private_key"`
	ShortID    []string    `json:"short_id"`
}

type sbHandshake struct {
	Server     string `json:"server"`
	ServerPort int    `json:"server_port"`
}

type sbTLS struct {
	Enabled         bool       `json:"enabled"`
	ServerName      string     `json:"server_name,omitempty"`
	CertificatePath string     `json:"certificate_path,omitempty"`
	KeyPath         string     `json:"key_path,omitempty"`
	ALPN            []string   `json:"alpn,omitempty"`
	Reality         *sbReality `json:"reality,omitempty"`
}

type sbUser struct {
	Name     string `json:"name,omitempty"`
	Username string `json:"username,omitempty"`
	UUID     string `json:"uuid,omitempty"`
	Password string `json:"password,omitempty"`
	Flow     string `json:"flow,omitempty"`
}

type sbVLESSInbound struct {
	sbListen
	Users []sbUser `json:"users"`
	TLS   *sbTLS   `json:"tls,omitempty"`
}

type sbTrojanInbound struct {
	sbListen
	Users []sbUser `json:"users"`
	TLS   *sbTLS   `json:"tls,omitempty"`
}

type sbHysteria2Obfs struct {
	Type     string `json:"type"`
	Password string `json:"password"`
}

type sbHysteria2Inbound struct {
	sbListen
	Users []sbUser         `json:"users"`
	TLS   *sbTLS           `json:"tls,omitempty"`
	Obfs  *sbHysteria2Obfs `json:"obfs,omitempty"`
}

type sbSOCKSInbound struct {
	sbListen
	Users []sbUser `json:"users"`
}

type sbDirectOutbound struct {
	Type string `json:"type"`
	Tag  string `json:"tag"`
}

type sbSOCKSOutbound struct {
	Type       string `json:"type"`
	Tag        string `json:"tag"`
	Server     string `json:"server"`
	ServerPort int    `json:"server_port"`
	Version    string `json:"version"`
	Username   string `json:"username"`
	Password   string `json:"password"`
}

type sbRule struct {
	AuthUser []string `json:"auth_user,omitempty"`
	Outbound string   `json:"outbound"`
}

type sbRoute struct {
	Rules []sbRule `json:"rules,omitempty"`
	Final string   `json:"final"`
}

type sbServerConfig struct {
	Log          sbLog          `json:"log"`
	Experimental sbExperimental `json:"experimental"`
	Inbounds     []any          `json:"inbounds"`
	Outbounds    []any          `json:"outbounds"`
	Route        sbRoute        `json:"route"`
}

// RenderServer renders the sing-box server configuration for a node.
func RenderServer(state DesiredState, opts ServerRenderOptions) (*ServerRender, error) {
	res := &ServerRender{Profiles: ComputeShaperProfiles(state)}

	cfg := sbServerConfig{
		Log: sbLog{Level: "warn", Timestamp: true},
		Experimental: sbExperimental{
			// No API secret: the controller is bound to loopback by the agent.
			ClashAPI: &sbClashAPI{ExternalController: opts.ClashAddr},
		},
		Inbounds:  []any{},
		Outbounds: []any{},
		Route:     sbRoute{Final: "direct"},
	}
	if opts.V2RayAddr != "" {
		users := make([]string, 0, len(state.Clients))
		for _, c := range state.Clients {
			users = append(users, c.Email)
		}
		sort.Strings(users)
		cfg.Experimental.V2RayAPI = &sbV2RayAPI{
			Listen: opts.V2RayAddr,
			Stats:  sbV2RayStats{Enabled: true, Users: users},
		}
	}

	tlsBase := func(in InboundSpec) (*sbTLS, error) {
		switch in.Security {
		case SecurityNone:
			return nil, nil
		case SecurityReality:
			sni := in.SNI
			if sni == "" {
				sni = DefaultRealitySNI
			}
			priv := Str(in.Settings, "reality_private_key", "")
			if priv == "" {
				return nil, fmt.Errorf("inbound %s: missing reality_private_key", in.Tag)
			}
			hs := Str(in.Settings, "handshake_server", sni)
			hp := Int(in.Settings, "handshake_port", 443)
			sid := Str(in.Settings, "short_id", "")
			if sid == "" {
				return nil, fmt.Errorf("inbound %s: missing short_id", in.Tag)
			}
			return &sbTLS{
				Enabled:    true,
				ServerName: sni,
				Reality: &sbReality{
					Enabled:    true,
					Handshake:  sbHandshake{Server: hs, ServerPort: hp},
					PrivateKey: priv,
					ShortID:    []string{sid},
				},
			}, nil
		case SecurityTLS:
			certFile, keyFile := opts.CertFile, opts.KeyFile
			if CertMode(in) == "files" {
				certFile = Str(in.Settings, "cert_path", "")
				keyFile = Str(in.Settings, "key_path", "")
			}
			if certFile == "" || keyFile == "" {
				return nil, fmt.Errorf("inbound %s: no certificate configured", in.Tag)
			}
			sni := in.SNI
			if sni == "" {
				sni = state.Node.Address
			}
			return &sbTLS{Enabled: true, ServerName: sni, CertificatePath: certFile, KeyPath: keyFile}, nil
		}
		return nil, fmt.Errorf("inbound %s: unsupported security %q", in.Tag, in.Security)
	}

	for _, in := range state.Inbounds {
		if in.Protocol == ProtoWireGuard || in.Protocol == ProtoSSTP {
			continue // handled by dedicated node managers
		}
		if NeedsCert(in) && CertMode(in) == "acme" && !opts.HasCert {
			res.Skipped = append(res.Skipped, in.Tag+": certificate is not available yet")
			continue
		}
		tls, err := tlsBase(in)
		if err != nil {
			return nil, err
		}
		listen := sbListen{Type: in.Protocol, Tag: in.Tag, Listen: "::", ListenPort: in.ListenPort}
		switch in.Protocol {
		case ProtoVLESS:
			users := make([]sbUser, 0, len(state.Clients))
			flow := in.Flow
			if in.Security == SecurityNone {
				flow = ""
			}
			for _, c := range state.Clients {
				users = append(users, sbUser{Name: c.Email, UUID: c.UUID, Flow: flow})
			}
			cfg.Inbounds = append(cfg.Inbounds, sbVLESSInbound{sbListen: listen, Users: users, TLS: tls})
			res.Ports = append(res.Ports, in.ListenPort)
		case ProtoTrojan:
			users := make([]sbUser, 0, len(state.Clients))
			for _, c := range state.Clients {
				users = append(users, sbUser{Name: c.Email, Password: c.Password})
			}
			cfg.Inbounds = append(cfg.Inbounds, sbTrojanInbound{sbListen: listen, Users: users, TLS: tls})
			res.Ports = append(res.Ports, in.ListenPort)
		case ProtoHysteria2:
			users := make([]sbUser, 0, len(state.Clients))
			for _, c := range state.Clients {
				users = append(users, sbUser{Name: c.Email, Password: c.Password})
			}
			hib := sbHysteria2Inbound{sbListen: listen, Users: users, TLS: tls}
			if t := Str(in.Settings, "obfs_type", ""); t != "" {
				hib.Obfs = &sbHysteria2Obfs{Type: t, Password: Str(in.Settings, "obfs_password", "")}
			}
			cfg.Inbounds = append(cfg.Inbounds, hib)
			res.Ports = append(res.Ports, in.ListenPort)
		case ProtoSOCKS:
			users := make([]sbUser, 0, len(state.Clients))
			for _, c := range state.Clients {
				users = append(users, sbUser{Username: c.Email, Password: c.Password})
			}
			cfg.Inbounds = append(cfg.Inbounds, sbSOCKSInbound{sbListen: listen, Users: users})
			res.Ports = append(res.Ports, in.ListenPort)
		default:
			return nil, fmt.Errorf("inbound %s: protocol %q is not supported by sing-box", in.Tag, in.Protocol)
		}
	}

	// Shaper outbounds + routing rules.
	cfg.Outbounds = append(cfg.Outbounds, sbDirectOutbound{Type: "direct", Tag: "direct"})
	for _, p := range res.Profiles {
		ep, ok := opts.Shapers[p.Key]
		if !ok {
			return nil, fmt.Errorf("no shaper endpoint for profile %s", p.Key)
		}
		cfg.Outbounds = append(cfg.Outbounds, sbSOCKSOutbound{
			Type: "socks", Tag: "shaper-" + p.Key, Server: "127.0.0.1", ServerPort: ep.Port,
			Version: "5", Username: ep.Username, Password: ep.Password,
		})
		cfg.Route.Rules = append(cfg.Route.Rules, sbRule{AuthUser: p.Users, Outbound: "shaper-" + p.Key})
	}

	raw, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(raw)
	res.JSON = raw
	res.Hash = hex.EncodeToString(sum[:])
	res.Ports = uniqueInts(res.Ports)
	return res, nil
}

func uniqueInts(in []int) []int {
	seen := map[int]bool{}
	out := make([]int, 0, len(in))
	for _, v := range in {
		if !seen[v] {
			seen[v] = true
			out = append(out, v)
		}
	}
	sort.Ints(out)
	return out
}

// TagFor produces a safe inbound tag from a protocol and port.
func TagFor(proto string, port int) string {
	return strings.ToLower(fmt.Sprintf("%s-%d", proto, port))
}
