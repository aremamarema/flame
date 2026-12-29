package api

import (
	"fmt"
	"log"
	"strings"

	"flame/internal/config"
	"flame/internal/protocol"
	"flame/internal/store"
)

// Bootstrap performs idempotent first-start provisioning driven by environment
// configuration: admin account, panel domains, base URLs and (for panel+node
// installs) the local node with its default inbounds.
func Bootstrap(st *store.Store, cfg config.Panel) error {
	// 1. Admin account.
	if n, err := st.CountAccounts(); err != nil {
		return err
	} else if n == 0 {
		user := cfg.AdminUser
		if user == "" {
			user = "admin"
		}
		pass := cfg.AdminPass
		generated := false
		if pass == "" {
			pass = protocol.RandomToken(12)
			generated = true
		}
		hash, err := HashPassword(pass)
		if err != nil {
			return fmt.Errorf("hash admin password: %w", err)
		}
		if _, err := st.CreateAccount(user, hash, store.RoleAdmin, 0, 0, 0); err != nil {
			return fmt.Errorf("create admin account: %w", err)
		}
		if generated {
			LogGeneratedAdminPassword(user, pass)
		} else {
			log.Printf("Flame admin account %q created from environment", user)
		}
	}

	// 2. Domains.
	adminHost := store.NormalizeHostname(cfg.DefaultDomain)
	subHost := store.NormalizeHostname(cfg.DefaultSub)
	if adminHost != "" && !ValidHostname(adminHost) {
		return fmt.Errorf("FLAME_DOMAIN %q is not a valid hostname", cfg.DefaultDomain)
	}
	if subHost != "" && !ValidHostname(subHost) {
		return fmt.Errorf("FLAME_SUB_DOMAIN %q is not a valid hostname", cfg.DefaultSub)
	}
	if adminHost == "" && subHost != "" {
		adminHost = subHost
	}
	if subHost == "" && adminHost != "" {
		subHost = adminHost
	}
	if adminHost != "" {
		if err := ensureDomain(st, adminHost, true, subHost == adminHost, adminHost != subHost, subHost == adminHost); err != nil {
			return err
		}
	}
	if subHost != "" && subHost != adminHost {
		if err := ensureDomain(st, subHost, false, true, false, true); err != nil {
			return err
		}
	}

	// 3. Panel-wide settings derived from environment (only when unset).
	setIfEmpty := func(key, value string) {
		if value != "" && st.GetSetting(key) == "" {
			_ = st.SetSetting(key, value)
		}
	}
	setIfEmpty("acme_email", cfg.ACMEEmail)
	setIfEmpty("panel_base_url", strings.TrimRight(cfg.PanelURL, "/"))
	setIfEmpty("sub_base_url", strings.TrimRight(cfg.SubURL, "/"))

	// 4. Local bootstrap node (panel+node installation mode).
	if cfg.BootstrapToken != "" {
		n, err := st.CountNodes()
		if err != nil {
			return err
		}
		if n == 0 {
			addr := store.NormalizeHostname(cfg.DefaultNode)
			if addr == "" {
				addr = adminHost
			}
			if !ValidHostname(addr) {
				return fmt.Errorf("FLAME_NODE_DOMAIN %q is not a valid hostname", addr)
			}
			name := cfg.BootstrapName
			if name == "" {
				name = "local"
			}
			node, err := st.CreateNode(name, addr, protocol.HashToken(cfg.BootstrapToken), tokenHint(cfg.BootstrapToken))
			if err != nil {
				return fmt.Errorf("create bootstrap node: %w", err)
			}
			helper := &Server{Store: st}
			created, err := helper.createDefaultInbounds(node)
			if err != nil {
				return fmt.Errorf("create default inbounds: %w", err)
			}
			log.Printf("Bootstrap node %q (%s) created with %d default inbounds", node.Name, node.Address, len(created))
		}
	}
	return nil
}

func ensureDomain(st *store.Store, host string, admin, sub, primaryAdmin, primarySub bool) error {
	d, err := st.GetDomainByHostname(host)
	if err == store.ErrNotFound {
		_, err = st.CreateDomain(&store.Domain{
			Hostname: host, AdminEnabled: admin, SubEnabled: sub,
			IsPrimaryAdmin: primaryAdmin, IsPrimarySub: primarySub, TLSMode: "acme",
		})
		if err != nil {
			return fmt.Errorf("create domain %s: %w", host, err)
		}
		// Make sure only one primary exists.
		if primaryAdmin {
			clearPrimaryExcept(st, true, host)
		}
		if primarySub {
			clearPrimaryExcept(st, false, host)
		}
		return nil
	}
	if err != nil {
		return err
	}
	// Rows already exist in the DB (restart): keep certificate fields, but make
	// sure the flags requested by the environment are reflected.
	d.AdminEnabled = d.AdminEnabled || admin
	d.SubEnabled = d.SubEnabled || sub
	if primaryAdmin && !d.IsPrimaryAdmin {
		d.IsPrimaryAdmin = true
		clearPrimaryExcept(st, true, host)
	}
	if primarySub && !d.IsPrimarySub {
		d.IsPrimarySub = true
		clearPrimaryExcept(st, false, host)
	}
	return st.UpdateDomain(d)
}

func clearPrimaryExcept(st *store.Store, admin bool, host string) {
	domains, _ := st.ListDomains()
	for _, d := range domains {
		if d.Hostname == host {
			continue
		}
		if admin && d.IsPrimaryAdmin {
			d.IsPrimaryAdmin = false
			_ = st.UpdateDomain(d)
		}
		if !admin && d.IsPrimarySub {
			d.IsPrimarySub = false
			_ = st.UpdateDomain(d)
		}
	}
}
