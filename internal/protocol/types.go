// Package protocol holds the data exchanged between the panel and node agents
// as well as config rendering for the node cores (sing-box, WireGuard, SSTP)
// and client subscription generation.
package protocol

// Supported inbound protocols.
const (
	ProtoVLESS     = "vless"
	ProtoTrojan    = "trojan"
	ProtoHysteria2 = "hysteria2"
	ProtoWireGuard = "wireguard"
	ProtoSOCKS     = "socks"
	ProtoSSTP      = "sstp"
)

// Protocols is the ordered list of supported protocols.
var Protocols = []string{ProtoVLESS, ProtoTrojan, ProtoHysteria2, ProtoWireGuard, ProtoSOCKS, ProtoSSTP}

// Security modes.
const (
	SecurityNone    = "none"
	SecurityTLS     = "tls"
	SecurityReality = "reality"
)

// Default ports used when provisioning inbounds.
const (
	DefaultPortVLESS     = 443
	DefaultPortTrojan    = 8443
	DefaultPortHysteria2 = 8443
	DefaultPortSOCKS     = 1080
	DefaultPortWireGuard = 51820
	DefaultPortSSTP      = 8444
	DefaultRealitySNI    = "www.microsoft.com"
	DefaultFlow          = "xtls-rprx-vision"
	DefaultWGMTU         = 1408
)

// ValidProtocol reports whether p is a supported protocol.
func ValidProtocol(p string) bool {
	for _, v := range Protocols {
		if v == p {
			return true
		}
	}
	return false
}

// ValidSecurity reports whether s is a valid security mode for the protocol.
func ValidSecurity(proto, sec string) bool {
	switch sec {
	case SecurityNone:
		return true
	case SecurityTLS:
		return proto != ProtoWireGuard && proto != ProtoSOCKS
	case SecurityReality:
		return proto == ProtoVLESS
	}
	return false
}

// NodeInfo identifies the node in the desired state.
type NodeInfo struct {
	ID      int64  `json:"id"`
	Name    string `json:"name"`
	Address string `json:"address"`
}

// StateSettings carries panel-wide settings the agent needs.
type StateSettings struct {
	ACMEEmail string `json:"acme_email"`
	PanelName string `json:"panel_name"`
}

// InboundSpec is the agent-facing view of an inbound.
type InboundSpec struct {
	ID         int64          `json:"id"`
	Tag        string         `json:"tag"`
	Protocol   string         `json:"protocol"`
	ListenPort int            `json:"listen_port"`
	Network    string         `json:"network"`
	Security   string         `json:"security"`
	SNI        string         `json:"sni"`
	Path       string         `json:"path"`
	Flow       string         `json:"flow"`
	Settings   map[string]any `json:"settings"`
}

// ClientSpec is the agent-facing view of an active client.
type ClientSpec struct {
	ID            int64  `json:"id"`
	Email         string `json:"email"`
	Name          string `json:"name"`
	UUID          string `json:"uuid"`
	Password      string `json:"password"`
	WGPrivateKey  string `json:"wg_private_key"`
	GroupID       int64  `json:"group_id"`
	SpeedDownMbps int    `json:"speed_down_mbps"`
	SpeedUpMbps   int    `json:"speed_up_mbps"`
}

// DesiredState is the complete configuration a node should apply.
type DesiredState struct {
	Revision string        `json:"revision"`
	Node     NodeInfo      `json:"node"`
	Settings StateSettings `json:"settings"`
	Inbounds []InboundSpec `json:"inbounds"`
	Clients  []ClientSpec  `json:"clients"`
}

// Str returns a string value from settings, or the fallback.
func Str(m map[string]any, key, fallback string) string {
	if m == nil {
		return fallback
	}
	if v, ok := m[key]; ok {
		if s, ok := v.(string); ok && s != "" {
			return s
		}
	}
	return fallback
}

// Int returns an integer value from settings, or the fallback.
func Int(m map[string]any, key string, fallback int) int {
	if m == nil {
		return fallback
	}
	switch v := m[key].(type) {
	case float64:
		return int(v)
	case int:
		return v
	case int64:
		return int(v)
	}
	return fallback
}

// Bool returns a boolean value from settings, or the fallback.
func Bool(m map[string]any, key string, fallback bool) bool {
	if m == nil {
		return fallback
	}
	if v, ok := m[key].(bool); ok {
		return v
	}
	return fallback
}
