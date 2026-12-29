package protocol

import (
	"fmt"
	"strings"
)

// NormalizeInbound validates an inbound definition, applies protocol defaults
// and generates any missing cryptographic material (Reality keys, WG keys, ...).
func NormalizeInbound(in *InboundSpec) error {
	in.Protocol = strings.ToLower(strings.TrimSpace(in.Protocol))
	in.Tag = strings.TrimSpace(in.Tag)
	in.Security = strings.ToLower(strings.TrimSpace(in.Security))
	in.SNI = strings.TrimSpace(in.SNI)
	in.Flow = strings.TrimSpace(in.Flow)
	in.Path = strings.TrimSpace(in.Path)
	if !ValidProtocol(in.Protocol) {
		return fmt.Errorf("unsupported protocol %q", in.Protocol)
	}
	if in.Settings == nil {
		in.Settings = map[string]any{}
	}
 switch in.Protocol {
	case ProtoVLESS:
		in.Network = "tcp"
		if in.Security == "" {
			in.Security = SecurityReality
		}
	case ProtoTrojan, ProtoSSTP:
		in.Network = "tcp"
		if in.Security == "" {
			in.Security = SecurityTLS
		}
		if in.Security != SecurityTLS {
			return fmt.Errorf("security %q is not supported for %s (TLS is required)", in.Security, in.Protocol)
		}
	case ProtoHysteria2:
		in.Network = "udp"
		if in.Security == "" {
			in.Security = SecurityTLS
		}
		if in.Security != SecurityTLS {
			return fmt.Errorf("security %q is not supported for %s (TLS is required)", in.Security, in.Protocol)
		}
	case ProtoWireGuard:
		in.Network = "udp"
		if in.Security != "" && in.Security != SecurityNone {
			return fmt.Errorf("security %q is not supported for %s", in.Security, in.Protocol)
		}
		in.Security = SecurityNone
	case ProtoSOCKS:
		in.Network = "tcp"
		if in.Security != "" && in.Security != SecurityNone {
			return fmt.Errorf("security %q is not supported for %s", in.Security, in.Protocol)
		}
		in.Security = SecurityNone
	}
	if !ValidSecurity(in.Protocol, in.Security) {
		return fmt.Errorf("security %q is not supported for %s", in.Security, in.Protocol)
	}
	if in.ListenPort == 0 {
		switch in.Protocol {
		case ProtoVLESS:
			in.ListenPort = DefaultPortVLESS
		case ProtoTrojan:
			in.ListenPort = DefaultPortTrojan
		case ProtoHysteria2:
			in.ListenPort = DefaultPortHysteria2
		case ProtoSOCKS:
			in.ListenPort = DefaultPortSOCKS
		case ProtoWireGuard:
			in.ListenPort = DefaultPortWireGuard
		case ProtoSSTP:
			in.ListenPort = DefaultPortSSTP
		}
	}
	if in.ListenPort < 1 || in.ListenPort > 65535 {
		return fmt.Errorf("listen_port must be between 1 and 65535")
	}
	if in.Tag == "" {
		in.Tag = fmt.Sprintf("%s-%d", in.Protocol, in.ListenPort)
	}
	if len(in.Tag) > 64 {
		return fmt.Errorf("tag is too long")
	}

	switch in.Protocol {
	case ProtoVLESS:
		switch in.Security {
		case SecurityReality:
			if in.SNI == "" {
				in.SNI = DefaultRealitySNI
			}
			if in.Flow == "" {
				in.Flow = DefaultFlow
			}
			if Str(in.Settings, "reality_private_key", "") == "" {
				priv, pub, err := NewX25519Keypair()
				if err != nil {
					return err
				}
				in.Settings["reality_private_key"] = priv
				in.Settings["reality_public_key"] = pub
			} else if Str(in.Settings, "reality_public_key", "") == "" {
				pub, err := X25519Public(Str(in.Settings, "reality_private_key", ""))
				if err != nil {
					return err
				}
				in.Settings["reality_public_key"] = pub
			}
			if Str(in.Settings, "short_id", "") == "" {
				in.Settings["short_id"] = NewShortID()
			}
			if Str(in.Settings, "handshake_server", "") == "" {
				in.Settings["handshake_server"] = in.SNI
			}
			if Int(in.Settings, "handshake_port", 0) == 0 {
				in.Settings["handshake_port"] = 443
			}
		case SecurityTLS:
			if in.SNI == "" {
				in.SNI = ""
			}
		case SecurityNone:
			in.Flow = ""
		}
	case ProtoTrojan:
		in.Flow = ""
	case ProtoHysteria2:
		in.Flow = ""
		if t := Str(in.Settings, "obfs_type", ""); t != "" && Str(in.Settings, "obfs_password", "") == "" {
			in.Settings["obfs_password"] = RandomPassword()
		}
	case ProtoWireGuard:
		in.Flow = ""
		if Str(in.Settings, "private_key", "") == "" {
			priv, pub, err := NewX25519Keypair()
			if err != nil {
				return err
			}
			in.Settings["private_key"] = priv
			in.Settings["public_key"] = pub
		} else if Str(in.Settings, "public_key", "") == "" {
			pub, err := X25519Public(Str(in.Settings, "private_key", ""))
			if err != nil {
				return err
			}
			in.Settings["public_key"] = pub
		}
		if Int(in.Settings, "mtu", 0) == 0 {
			in.Settings["mtu"] = DefaultWGMTU
		}
	case ProtoSOCKS, ProtoSSTP:
		in.Flow = ""
	}
	return nil
}

// CertMode returns how TLS certificates for this inbound are obtained:
// "acme" (cert files of the node domain delivered by the panel/agent) or "files".
func CertMode(in InboundSpec) string {
	if Str(in.Settings, "cert_path", "") != "" && Str(in.Settings, "key_path", "") != "" {
		return "files"
	}
	return "acme"
}

// NeedsCert reports whether an inbound terminates TLS with a real certificate.
func NeedsCert(in InboundSpec) bool {
	switch in.Protocol {
	case ProtoTrojan, ProtoHysteria2, ProtoSSTP:
		return in.Security == SecurityTLS
	case ProtoVLESS:
		return in.Security == SecurityTLS
	}
	return false
}
