package store

import "time"

// Roles for panel accounts.
const (
	RoleAdmin    = "admin"
	RoleReseller = "reseller"
)

// Account is an admin or reseller login for the panel.
type Account struct {
	ID              int64  `json:"id"`
	Username        string `json:"username"`
	PasswordHash    string `json:"-"`
	Role            string `json:"role"`
	Enabled         bool   `json:"enabled"`
	MaxClients      int    `json:"max_clients"`
	MaxTrafficBytes int64  `json:"max_traffic_bytes"`
	MaxSpeedMbps    int    `json:"max_speed_mbps"`
	CreatedAt       string `json:"created_at"`
	UpdatedAt       string `json:"updated_at"`
}

// IsAdmin reports whether the account has the admin role.
func (a *Account) IsAdmin() bool { return a.Role == RoleAdmin }

// Group bundles clients that share traffic policies (speed limits).
type Group struct {
	ID            int64  `json:"id"`
	Name          string `json:"name"`
	Description   string `json:"description"`
	SpeedDownMbps int    `json:"speed_down_mbps"`
	SpeedUpMbps   int    `json:"speed_up_mbps"`
	Members       int    `json:"members"`
	CreatedAt     string `json:"created_at"`
	UpdatedAt     string `json:"updated_at"`
}

// CoreStatus is a runtime report for one managed core on a node.
type CoreStatus struct {
	Name    string `json:"name"`
	Running bool   `json:"running"`
	Version string `json:"version,omitempty"`
	Error   string `json:"error,omitempty"`
	Ports   []int  `json:"ports,omitempty"`
}

// Node is a VPN server managed by the panel.
type Node struct {
	ID              int64        `json:"id"`
	Name            string       `json:"name"`
	Address         string       `json:"address"`
	TokenHash       string       `json:"-"`
	TokenHint       string       `json:"token_hint"`
	Enabled         bool         `json:"enabled"`
	Version         string       `json:"version"`
	Status          string       `json:"status"`
	LastSeenAt      *string      `json:"last_seen_at"`
	AppliedRevision string       `json:"applied_revision"`
	Cores           []CoreStatus `json:"cores"`
	Inbounds        int          `json:"inbounds"`
	Clients         int          `json:"clients"`
	CreatedAt       string       `json:"created_at"`
	UpdatedAt       string       `json:"updated_at"`
}

// Inbound is a listening proxy endpoint on a node.
type Inbound struct {
	ID         int64          `json:"id"`
	NodeID     int64          `json:"node_id"`
	NodeName   string         `json:"node_name,omitempty"`
	Tag        string         `json:"tag"`
	Protocol   string         `json:"protocol"`
	ListenPort int            `json:"listen_port"`
	Network    string         `json:"network"`
	Security   string         `json:"security"`
	SNI        string         `json:"sni"`
	Path       string         `json:"path"`
	Flow       string         `json:"flow"`
	Settings   map[string]any `json:"settings"`
	Enabled    bool           `json:"enabled"`
	CreatedAt  string         `json:"created_at"`
	UpdatedAt  string         `json:"updated_at"`
}

// Client is a VPN user issued by the panel.
type Client struct {
	ID                 int64   `json:"id"`
	ResellerID         *int64  `json:"reseller_id"`
	ResellerName       string  `json:"reseller_name,omitempty"`
	GroupID            *int64  `json:"group_id"`
	GroupName          string  `json:"group_name,omitempty"`
	Name               string  `json:"name"`
	Email              string  `json:"email"`
	UUID               string  `json:"uuid"`
	Password           string  `json:"password"`
	Token              string  `json:"token"`
	WGPrivateKey       string  `json:"-"`
	Enabled            bool    `json:"enabled"`
	ExpiresAt          *string `json:"expires_at"`
	TrafficLimitBytes  int64   `json:"traffic_limit_bytes"`
	UsedBytes          int64   `json:"used_bytes"`
	SpeedDownMbps      int     `json:"speed_down_mbps"`
	SpeedUpMbps        int     `json:"speed_up_mbps"`
	Note               string  `json:"note"`
	CreatedAt          string  `json:"created_at"`
	UpdatedAt          string  `json:"updated_at"`

	// Computed, not stored.
	Status           string `json:"status,omitempty"`
	EffectiveDown    int    `json:"effective_speed_down_mbps"`
	EffectiveUp      int    `json:"effective_speed_up_mbps"`
	SubscriptionPath string `json:"subscription_path,omitempty"`

	resellerQuota int64
}

// StatusAt computes the effective status at the given time.
// resellerExhausted is true when the owning reseller ran out of quota.
func (c *Client) StatusAt(now time.Time, resellerExhausted bool) string {
	if !c.Enabled {
		return "disabled"
	}
	if c.ExpiresAt != nil {
		if t, err := time.Parse(time.RFC3339, *c.ExpiresAt); err == nil && now.After(t) {
			return "expired"
		}
	}
	if c.TrafficLimitBytes > 0 && c.UsedBytes >= c.TrafficLimitBytes {
		return "exhausted"
	}
	if resellerExhausted {
		return "exhausted"
	}
	return "active"
}

// IsActive reports whether the client may connect right now.
func (c *Client) IsActive(now time.Time) bool { return c.StatusAt(now, false) == "active" }

// Domain is a hostname served by the panel (admin UI and/or subscriptions).
type Domain struct {
	ID             int64   `json:"id"`
	Hostname       string  `json:"hostname"`
	AdminEnabled   bool    `json:"admin_enabled"`
	SubEnabled     bool    `json:"sub_enabled"`
	IsPrimaryAdmin bool    `json:"is_primary_admin"`
	IsPrimarySub   bool    `json:"is_primary_sub"`
	TLSMode        string  `json:"tls_mode"`
	CertStatus     string  `json:"cert_status"`
	CertError      string  `json:"cert_error"`
	LastCheckAt    *string `json:"last_check_at"`
	CreatedAt      string  `json:"created_at"`
}

// AuditEntry is a single admin action record.
type AuditEntry struct {
	ID        int64  `json:"id"`
	AccountID *int64 `json:"account_id"`
	Actor     string `json:"actor"`
	Action    string `json:"action"`
	Details   string `json:"details"`
	CreatedAt string `json:"created_at"`
}

// TrafficPoint is a daily traffic aggregate.
type TrafficPoint struct {
	Day       string `json:"day"`
	UpBytes   int64  `json:"up_bytes"`
	DownBytes int64  `json:"down_bytes"`
}

// UsageReport is a traffic delta reported by a node for one client.
type UsageReport struct {
	Email string `json:"email"`
	Up    int64  `json:"up"`
	Down  int64  `json:"down"`
}

// EffectiveSpeeds resolves a client's speed limit in Mbps (0 = unlimited).
// The client's own value overrides the group's; a reseller ceiling caps both.
func EffectiveSpeeds(c *Client, g *Group, resellerMaxMbps int) (down, up int) {
	if c.SpeedDownMbps > 0 {
		down = c.SpeedDownMbps
	} else if g != nil && g.SpeedDownMbps > 0 {
		down = g.SpeedDownMbps
	}
	if c.SpeedUpMbps > 0 {
		up = c.SpeedUpMbps
	} else if g != nil && g.SpeedUpMbps > 0 {
		up = g.SpeedUpMbps
	}
	if resellerMaxMbps > 0 {
		if down == 0 || down > resellerMaxMbps {
			down = resellerMaxMbps
		}
		if up == 0 || up > resellerMaxMbps {
			up = resellerMaxMbps
		}
	}
	return down, up
}

func nowStr() string { return time.Now().UTC().Format(time.RFC3339) }

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}
