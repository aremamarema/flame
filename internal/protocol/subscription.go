package protocol

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"sort"
	"strconv"
	"strings"
)

// SubNode is the node part of a subscription entry.
type SubNode struct {
	ID      int64  `json:"id"`
	Name    string `json:"name"`
	Address string `json:"address"`
}

// SubEntry is one enabled inbound on an enabled node.
type SubEntry struct {
	Inbound InboundSpec `json:"inbound"`
	Node    SubNode     `json:"node"`
}

// ---- sing-box client config ----

type sbMixedInbound struct {
	Type       string `json:"type"`
	Tag        string `json:"tag"`
	Listen     string `json:"listen"`
	ListenPort int    `json:"listen_port"`
}

type sbSelectorOutbound struct {
	Type      string   `json:"type"`
	Tag       string   `json:"tag"`
	Outbounds []string `json:"outbounds"`
	Default   string   `json:"default,omitempty"`
}

type sbDirectTag struct {
	Type string `json:"type"`
	Tag  string `json:"tag"`
}

type sbUTLS struct {
	Enabled     bool   `json:"enabled"`
	Fingerprint string `json:"fingerprint"`
}

type sbOutReality struct {
	Enabled   bool   `json:"enabled"`
	PublicKey string `json:"public_key"`
	ShortID   string `json:"short_id"`
}

type sbOutTLS struct {
	Enabled    bool          `json:"enabled"`
	ServerName string        `json:"server_name,omitempty"`
	Insecure   bool          `json:"insecure,omitempty"`
	UTLS       *sbUTLS       `json:"utls,omitempty"`
	Reality    *sbOutReality `json:"reality,omitempty"`
}

type sbVLESSOutbound struct {
	Type       string    `json:"type"`
	Tag        string    `json:"tag"`
	Server     string    `json:"server"`
	ServerPort int       `json:"server_port"`
	UUID       string    `json:"uuid"`
	Flow       string    `json:"flow,omitempty"`
	TLS        *sbOutTLS `json:"tls,omitempty"`
}

type sbTrojanOutbound struct {
	Type       string    `json:"type"`
	Tag        string    `json:"tag"`
	Server     string    `json:"server"`
	ServerPort int       `json:"server_port"`
	Password   string    `json:"password"`
	TLS        *sbOutTLS `json:"tls,omitempty"`
}

type sbHysteria2Outbound struct {
	Type       string         `json:"type"`
	Tag        string         `json:"tag"`
	Server     string         `json:"server"`
	ServerPort int            `json:"server_port"`
	Password   string         `json:"password"`
	Obfs       *sbHysteria2Obfs `json:"obfs,omitempty"`
	TLS        *sbOutTLS      `json:"tls,omitempty"`
}

type sbSocksOutbound struct {
	Type       string `json:"type"`
	Tag        string `json:"tag"`
	Server     string `json:"server"`
	ServerPort int    `json:"server_port"`
	Version    string `json:"version"`
	Username   string `json:"username"`
	Password   string `json:"password"`
}

type sbWGPeer struct {
	Address                     string   `json:"address"`
	Port                        uint16   `json:"port"`
	PublicKey                   string   `json:"public_key"`
	AllowedIPs                  []string `json:"allowed_ips"`
	PersistentKeepaliveInterval uint16   `json:"persistent_keepalive_interval"`
}

type sbWGEndpoint struct {
	Type       string     `json:"type"`
	Tag        string     `json:"tag"`
	Address    []string   `json:"address"`
	PrivateKey string     `json:"private_key"`
	MTU        int        `json:"mtu"`
	Peers      []sbWGPeer `json:"peers"`
}

type sbClientRoute struct {
	AutoDetectInterface bool   `json:"auto_detect_interface"`
	Final               string `json:"final"`
}

type sbClientConfig struct {
	Log       sbLog        `json:"log"`
	Inbounds  []any        `json:"inbounds"`
	Endpoints []any        `json:"endpoints,omitempty"`
	Outbounds []any        `json:"outbounds"`
	Route     sbClientRoute `json:"route"`
}

// ClientConfigOptions tunes the generated sing-box client profile.
type ClientConfigOptions struct {
	MixedPort int
}

// ProxyTag builds a human-friendly, unique outbound tag for an entry.
func ProxyTag(e SubEntry) string {
	return fmt.Sprintf("%s-%s", e.Inbound.Protocol, e.Inbound.Tag)
}

func outTLS(e SubEntry, client ClientSpec) *sbOutTLS {
	in := e.Inbound
	switch in.Security {
	case SecurityReality:
		sni := in.SNI
		if sni == "" {
			sni = DefaultRealitySNI
		}
		return &sbOutTLS{
			Enabled:    true,
			ServerName: sni,
			UTLS:       &sbUTLS{Enabled: true, Fingerprint: "chrome"},
			Reality: &sbOutReality{
				Enabled:   true,
				PublicKey: Str(in.Settings, "reality_public_key", ""),
				ShortID:   Str(in.Settings, "short_id", ""),
			},
		}
	case SecurityTLS:
		sni := in.SNI
		if sni == "" {
			sni = e.Node.Address
		}
		return &sbOutTLS{Enabled: true, ServerName: sni, UTLS: &sbUTLS{Enabled: true, Fingerprint: "chrome"}}
	}
	return nil
}

// BuildClientConfig generates a ready-to-use sing-box client configuration.
func BuildClientConfig(entries []SubEntry, client ClientSpec, opts ClientConfigOptions) ([]byte, error) {
	if opts.MixedPort == 0 {
		opts.MixedPort = 2080
	}
	cfg := sbClientConfig{
		Log: sbLog{Level: "info", Timestamp: true},
		Inbounds: []any{sbMixedInbound{
			Type: "mixed", Tag: "mixed-in", Listen: "127.0.0.1", ListenPort: opts.MixedPort,
		}},
		Outbounds: []any{},
		Route:     sbClientRoute{AutoDetectInterface: true, Final: "proxy"},
	}
	proxyTags := []string{}
	used := map[string]int{}
	uniq := func(tag string) string {
		used[tag]++
		if used[tag] > 1 {
			return fmt.Sprintf("%s-%d", tag, used[tag])
		}
		return tag
	}

	for _, e := range entries {
		in := e.Inbound
		tag := uniq(ProxyTag(e))
		switch in.Protocol {
		case ProtoVLESS:
			ob := sbVLESSOutbound{
				Type: "vless", Tag: tag, Server: e.Node.Address, ServerPort: in.ListenPort,
				UUID: client.UUID, TLS: outTLS(e, client),
			}
			if in.Security != SecurityNone {
				ob.Flow = in.Flow
			}
			cfg.Outbounds = append(cfg.Outbounds, ob)
			proxyTags = append(proxyTags, tag)
		case ProtoTrojan:
			cfg.Outbounds = append(cfg.Outbounds, sbTrojanOutbound{
				Type: "trojan", Tag: tag, Server: e.Node.Address, ServerPort: in.ListenPort,
				Password: client.Password, TLS: outTLS(e, client),
			})
			proxyTags = append(proxyTags, tag)
		case ProtoHysteria2:
			ob := sbHysteria2Outbound{
				Type: "hysteria2", Tag: tag, Server: e.Node.Address, ServerPort: in.ListenPort,
				Password: client.Password, TLS: outTLS(e, client),
			}
			if t := Str(in.Settings, "obfs_type", ""); t != "" {
				ob.Obfs = &sbHysteria2Obfs{Type: t, Password: Str(in.Settings, "obfs_password", "")}
			}
			cfg.Outbounds = append(cfg.Outbounds, ob)
			proxyTags = append(proxyTags, tag)
		case ProtoSOCKS:
			cfg.Outbounds = append(cfg.Outbounds, sbSocksOutbound{
				Type: "socks", Tag: tag, Server: e.Node.Address, ServerPort: in.ListenPort,
				Version: "5", Username: client.Email, Password: client.Password,
			})
			proxyTags = append(proxyTags, tag)
		case ProtoWireGuard:
			if client.WGPrivateKey == "" {
				continue
			}
			host, portStr, err := net.SplitHostPort(e.Node.Address)
			_ = host
			peerAddr := e.Node.Address
			peerPort := in.ListenPort
			if err == nil {
				peerAddr = host
				if p, e2 := strconv.Atoi(portStr); e2 == nil {
					peerPort = p
				}
			}
			ep := sbWGEndpoint{
				Type: "wireguard", Tag: tag,
				Address:    []string{WGClientAddress(in.ID, client.ID)},
				PrivateKey: client.WGPrivateKey,
				MTU:        Int(in.Settings, "mtu", DefaultWGMTU),
				Peers: []sbWGPeer{{
					Address: peerAddr, Port: uint16(peerPort),
					PublicKey:  Str(in.Settings, "public_key", ""),
					AllowedIPs: []string{"0.0.0.0/0", "::/0"},
					PersistentKeepaliveInterval: 25,
				}},
			}
			cfg.Endpoints = append(cfg.Endpoints, ep)
			proxyTags = append(proxyTags, tag)
		case ProtoSSTP:
			// sing-box has no SSTP support; SSTP is published through URI links only.
		}
	}

	selector := sbSelectorOutbound{Type: "selector", Tag: "proxy", Outbounds: append([]string{}, proxyTags...), Default: ""}
	if len(proxyTags) > 0 {
		selector.Default = proxyTags[0]
	} else {
		selector.Outbounds = []string{"direct"}
	}
	selector.Outbounds = append(selector.Outbounds, "direct")
	out := []any{selector}
	out = append(out, cfg.Outbounds...)
	out = append(out, sbDirectTag{Type: "direct", Tag: "direct"})
	cfg.Outbounds = out

	raw, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return nil, err
	}
	return raw, nil
}

// ---- URI links (v2rayN / Hiddify / Streisand style) ----

func qesc(s string) string { return url.QueryEscape(s) }

func linkName(e SubEntry) string {
	return fmt.Sprintf("%s · %s", e.Node.Name, e.Inbound.Tag)
}

// BuildURIs returns share links for every entry supported by URI-based clients.
// WireGuard is delivered through the sing-box profile (no standard URI exists).
func BuildURIs(entries []SubEntry, client ClientSpec) []string {
	out := make([]string, 0, len(entries))
	for _, e := range entries {
		in := e.Inbound
		addr := e.Node.Address
		name := url.PathEscape(linkName(e))
		var b strings.Builder
		switch in.Protocol {
		case ProtoVLESS:
			sec := in.Security
			if sec == "" {
				sec = SecurityNone
			}
			fmt.Fprintf(&b, "vless://%s@%s:%d?encryption=none&type=tcp&security=%s", client.UUID, addr, in.ListenPort, sec)
			if sec != SecurityNone && in.Flow != "" {
				b.WriteString("&flow=" + qesc(in.Flow))
			}
			if sec == SecurityReality {
				sni := in.SNI
				if sni == "" {
					sni = DefaultRealitySNI
				}
				b.WriteString("&sni=" + qesc(sni) + "&fp=chrome")
				b.WriteString("&pbk=" + qesc(Str(in.Settings, "reality_public_key", "")))
				b.WriteString("&sid=" + qesc(Str(in.Settings, "short_id", "")))
			} else if sec == SecurityTLS {
				sni := in.SNI
				if sni == "" {
					sni = addr
				}
				b.WriteString("&sni=" + qesc(sni) + "&fp=chrome")
			}
			fmt.Fprintf(&b, "#%s", name)
		case ProtoTrojan:
			sec := in.Security
			if sec == "" {
				sec = SecurityTLS
			}
			fmt.Fprintf(&b, "trojan://%s@%s:%d?type=tcp&security=%s", url.User(client.Password).String(), addr, in.ListenPort, sec)
			if sec == SecurityTLS {
				sni := in.SNI
				if sni == "" {
					sni = addr
				}
				b.WriteString("&sni=" + qesc(sni) + "&fp=chrome&alpn=h2%2Chttp%2F1.1")
			}
			fmt.Fprintf(&b, "#%s", name)
		case ProtoHysteria2:
			fmt.Fprintf(&b, "hysteria2://%s@%s:%d/?sni=%s", url.User(client.Password).String(), addr, in.ListenPort, qesc(sniOr(in.SNI, addr)))
			if t := Str(in.Settings, "obfs_type", ""); t != "" {
				b.WriteString("&obfs=" + qesc(t) + "&obfs-password=" + qesc(Str(in.Settings, "obfs_password", "")))
			}
			fmt.Fprintf(&b, "#%s", name)
		case ProtoSOCKS:
			userinfo := base64.RawURLEncoding.EncodeToString([]byte(client.Email + ":" + client.Password))
			fmt.Fprintf(&b, "socks://%s@%s:%d#%s", userinfo, addr, in.ListenPort, name)
		case ProtoSSTP:
			sni := sniOr(in.SNI, addr)
			fmt.Fprintf(&b, "sstp://%s:%s@%s:%d?sni=%s#%s", url.QueryEscape(client.Email), url.QueryEscape(client.Password), addr, in.ListenPort, qesc(sni), name)
		default:
			continue
		}
		out = append(out, b.String())
	}
	return out
}

func sniOr(sni, fallback string) string {
	if sni != "" {
		return sni
	}
	return fallback
}

// EncodeBase64Sub encodes URI lines into a base64 subscription document.
func EncodeBase64Sub(uris []string) string {
	return base64.StdEncoding.EncodeToString([]byte(strings.Join(uris, "\n") + "\n"))
}

// SortedEmails returns client emails sorted alphabetically.
func SortedEmails(clients []ClientSpec) []string {
	out := make([]string, 0, len(clients))
	for _, c := range clients {
		out = append(out, c.Email)
	}
	sort.Strings(out)
	return out
}
