package config

import (
	"os"
	"strconv"
	"strings"
	"time"
)

// Panel is the runtime configuration for the Flame panel.
type Panel struct {
	DataDir        string
	BinDir         string // directory served under /download/ (node binaries for remote installs)
	Listen         string // plain HTTP listen address (dev / behind reverse proxy)
	HTTPAddr       string // HTTP listen address used for ACME HTTP-01 + redirects
	HTTPSAddr      string // HTTPS listen address when TLS is enabled
	ACME           bool
	ACMEEmail      string
	Staging        bool
	SSLCert        string
	SSLKey         string
	DefaultDomain  string // primary admin domain
	DefaultSub     string // primary subscription domain
	DefaultNode    string // node domain for local bootstrap
	AdminUser      string
	AdminPass      string
	PanelURL       string
	SubURL         string
	SubPort        int // public HTTPS port appended to subscription URL when not 443
	BootstrapToken string
	BootstrapName  string
	BootstrapSSTP  bool
}

// Node is the runtime configuration for the Flame node agent.
type Node struct {
	PanelURL     string
	Token        string
	DataDir      string
	PollInterval time.Duration
	Insecure     bool
	ACME         bool // obtain the node domain certificate directly (node-only installs)
	ACMEEmail    string
	ACMEPort     string
	CertDomain   string
	SingBoxBin   string
	SSTPBin      string
	WgBin        string
	WgQuickBin   string
	IPBin        string
	PPPDPeerFile string
	ClashAddr    string
	V2RayAddr    string
	NoWireGuard  bool
	NoSSTP       bool
}

func env(k, def string) string {
	if v := strings.TrimSpace(os.Getenv(k)); v != "" {
		return v
	}
	return def
}

func envBool(k string, def bool) bool {
	v := strings.TrimSpace(os.Getenv(k))
	if v == "" {
		return def
	}
	b, err := strconv.ParseBool(v)
	if err != nil {
		return def
	}
	return b
}

func envDur(k string, def time.Duration) time.Duration {
	v := strings.TrimSpace(os.Getenv(k))
	if v == "" {
		return def
	}
	d, err := time.ParseDuration(v)
	if err != nil {
		return def
	}
	return d
}

func envInt(k string, def int) int {
	v := strings.TrimSpace(os.Getenv(k))
	if v == "" {
		return def
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		return def
	}
	return n
}

// PanelFromEnv builds panel config from FLAME_* environment variables.
func PanelFromEnv() Panel {
	return Panel{
		DataDir:        env("FLAME_DATA_DIR", "./data"),
		BinDir:         env("FLAME_BIN_DIR", ""),
		Listen:         env("FLAME_LISTEN", ":8080"),
		HTTPAddr:       env("FLAME_HTTP_ADDR", ":80"),
		HTTPSAddr:      env("FLAME_HTTPS_ADDR", ":2053"),
		ACME:           envBool("FLAME_ACME", false),
		ACMEEmail:      env("FLAME_ACME_EMAIL", ""),
		Staging:        envBool("FLAME_ACME_STAGING", false),
		SSLCert:        env("FLAME_SSL_CERT", ""),
		SSLKey:         env("FLAME_SSL_KEY", ""),
		DefaultDomain:  env("FLAME_DOMAIN", ""),
		DefaultSub:     env("FLAME_SUB_DOMAIN", ""),
		DefaultNode:    env("FLAME_NODE_DOMAIN", ""),
		AdminUser:      env("FLAME_ADMIN_USER", ""),
		AdminPass:      env("FLAME_ADMIN_PASSWORD", ""),
		PanelURL:       env("FLAME_PANEL_URL", ""),
		SubURL:         env("FLAME_SUB_URL", ""),
		SubPort:        envInt("FLAME_SUB_PORT", 0),
		BootstrapToken: env("FLAME_BOOTSTRAP_NODE_TOKEN", ""),
		BootstrapName:  env("FLAME_BOOTSTRAP_NODE_NAME", "local"),
		BootstrapSSTP:  envBool("FLAME_BOOTSTRAP_SSTP", false),
	}
}

// NodeFromEnv builds node config from FLAME_* environment variables.
func NodeFromEnv() Node {
	return Node{
		PanelURL:     env("FLAME_PANEL_URL", ""),
		Token:        env("FLAME_NODE_TOKEN", ""),
		DataDir:      env("FLAME_NODE_DATA_DIR", "./node-data"),
		PollInterval: envDur("FLAME_NODE_POLL_INTERVAL", 8*time.Second),
		Insecure:     envBool("FLAME_NODE_INSECURE", false),
		ACME:         envBool("FLAME_NODE_ACME", false),
		ACMEEmail:    env("FLAME_NODE_ACME_EMAIL", env("FLAME_ACME_EMAIL", "")),
		ACMEPort:     env("FLAME_NODE_ACME_PORT", ":80"),
		CertDomain:   env("FLAME_NODE_CERT_DOMAIN", ""),
		SingBoxBin:   env("FLAME_SINGBOX_BIN", "sing-box"),
		SSTPBin:      env("FLAME_SSTP_BIN", "sstpd"),
		WgBin:        env("FLAME_WG_BIN", "wg"),
		WgQuickBin:   env("FLAME_WG_QUICK_BIN", "wg-quick"),
		IPBin:        env("FLAME_IP_BIN", "ip"),
		PPPDPeerFile: env("FLAME_PPPD_PEER_FILE", "/etc/ppp/chap-secrets"),
		ClashAddr:    env("FLAME_NODE_CLASH_ADDR", "127.0.0.1:19090"),
		V2RayAddr:    env("FLAME_NODE_V2RAY_ADDR", "127.0.0.1:19091"),
		NoWireGuard:  envBool("FLAME_NODE_NO_WIREGUARD", false),
		NoSSTP:       envBool("FLAME_NODE_NO_SSTP", false),
	}
}
