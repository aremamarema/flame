package node

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"

	"flame/internal/protocol"
)

// wgManager provisions WireGuard interfaces through the kernel module and the
// `wg` / `ip` command line tools. sing-box 1.12+ no longer supports WireGuard
// inbounds, so the agent manages WireGuard directly.
type wgManager struct {
	run      runFunc
	wgBin    string
	ipBin    string
	iptables string
	dir      string

	mu       sync.Mutex
	ifaces   map[int64]*wgIface // keyed by inbound ID
	lastRx   map[string]int64   // keyed by iface|pubkey
	lastTx   map[string]int64
	lastErr  string
	ready    bool
}

type wgIface struct {
	name     string
	private  string
	port     int
	subnet   string
	sig      string
}

func newWGManager(run runFunc, wgBin, ipBin, dir string) *wgManager {
	if run == nil {
		run = execRun
	}
	return &wgManager{
		run: run, wgBin: wgBin, ipBin: ipBin, iptables: "iptables", dir: dir,
		ifaces: map[int64]*wgIface{}, lastRx: map[string]int64{}, lastTx: map[string]int64{},
	}
}

func wgIfaceName(inboundID int64) string {
	return fmt.Sprintf("flamewg%d", inboundID%100000)
}

// Sync reconciles WireGuard interfaces and peers with the desired state.
func (m *wgManager) Sync(ctx context.Context, state protocol.DesiredState) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := os.MkdirAll(m.dir, 0o700); err != nil {
		return err
	}
	desired := map[int64]bool{}
	var firstErr error
	for _, in := range state.Inbounds {
		if in.Protocol != protocol.ProtoWireGuard {
			continue
		}
		desired[in.ID] = true
		if err := m.syncInbound(ctx, state, in); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	for id, existing := range m.ifaces {
		if desired[id] {
			continue
		}
		_, _ = m.run(ctx, "", m.ipBin, "link", "del", "dev", existing.name)
		delete(m.ifaces, id)
	}
	m.ready = firstErr == nil
	if firstErr != nil {
		m.lastErr = firstErr.Error()
	} else {
		m.lastErr = ""
	}
	return firstErr
}

func (m *wgManager) syncInbound(ctx context.Context, state protocol.DesiredState, in protocol.InboundSpec) error {
	priv := protocol.Str(in.Settings, "private_key", "")
	if priv == "" {
		return fmt.Errorf("wireguard inbound %s: missing private_key", in.Tag)
	}
	name := wgIfaceName(in.ID)
	addr, prefix := protocol.WGServerAddress(in.ID)
	subnet := fmt.Sprintf("%d.%d.%d.0/24", prefix[0], prefix[1], prefix[2])
	mtu := protocol.Int(in.Settings, "mtu", protocol.DefaultWGMTU)

	type peer struct {
		pub  string
		addr string
	}
	peers := []peer{}
	for _, c := range state.Clients {
		if c.WGPrivateKey == "" {
			continue
		}
		pub, err := protocol.X25519Public(c.WGPrivateKey)
		if err != nil {
			continue
		}
		ip := protocol.WGClientAddress(in.ID, c.ID)
		ip = strings.TrimSuffix(ip, "/32")
		peers = append(peers, peer{pub: pub, addr: ip})
	}
	sort.Slice(peers, func(i, j int) bool { return peers[i].pub < peers[j].pub })
	var sigB strings.Builder
	fmt.Fprintf(&sigB, "%s|%d|%s|%d|", priv, in.ListenPort, addr, mtu)
	for _, p := range peers {
		sigB.WriteString(p.pub + "=" + p.addr + ";")
	}
	sig := sigB.String()

	existing := m.ifaces[in.ID]
	if existing == nil || existing.sig != sig {
		// Ensure the interface exists.
		if _, err := m.run(ctx, "", m.ipBin, "link", "show", "dev", name); err != nil {
			if _, err := m.run(ctx, "", m.ipBin, "link", "add", "dev", name, "type", "wireguard"); err != nil {
				return fmt.Errorf("create %s: %w", name, err)
			}
			if _, err := m.run(ctx, "", m.ipBin, "addr", "add", addr, "dev", name); err != nil {
				return fmt.Errorf("address %s: %w", name, err)
			}
		} else {
			if _, err := m.run(ctx, "", m.ipBin, "addr", "replace", addr, "dev", name); err != nil {
				return fmt.Errorf("address %s: %w", name, err)
			}
		}
		if mtu > 0 {
			_, _ = m.run(ctx, "", m.ipBin, "link", "set", "dev", name, "mtu", strconv.Itoa(mtu))
		}
		if _, err := m.run(ctx, "", m.ipBin, "link", "set", "dev", name, "up"); err != nil {
			return fmt.Errorf("up %s: %w", name, err)
		}
		keyFile := filepath.Join(m.dir, name+".key")
		if err := os.WriteFile(keyFile, []byte(priv+"\n"), 0o600); err != nil {
			return err
		}
		if _, err := m.run(ctx, "", m.wgBin, "set", name, "private-key", keyFile, "listen-port", strconv.Itoa(in.ListenPort)); err != nil {
			return fmt.Errorf("wg set %s: %w", name, err)
		}
		// Remove peers that are no longer allowed.
		wantPeer := map[string]bool{}
		for _, p := range peers {
			wantPeer[p.pub] = true
		}
		if out, err := m.run(ctx, "", m.wgBin, "show", name, "peers"); err == nil {
			for _, pub := range strings.Fields(out) {
				if !wantPeer[pub] {
					_, _ = m.run(ctx, "", m.wgBin, "set", name, "peer", pub, "remove")
					delete(m.lastRx, name+"|"+pub)
					delete(m.lastTx, name+"|"+pub)
				}
			}
		}
		for _, p := range peers {
			if _, err := m.run(ctx, "", m.wgBin, "set", name, "peer", p.pub, "allowed-ips", p.addr+"/32", "persistent-keepalive", "25"); err != nil {
				return fmt.Errorf("wg peer %s: %w", p.pub, err)
			}
		}
		m.ensureNAT(ctx, name, subnet)
		m.ifaces[in.ID] = &wgIface{name: name, private: priv, port: in.ListenPort, subnet: subnet, sig: sig}
	} else if _, err := m.run(ctx, "", m.ipBin, "link", "show", "dev", name); err != nil {
		// Interface disappeared (e.g. reboot): force a full reconcile.
		delete(m.ifaces, in.ID)
		return m.syncInbound(ctx, state, in)
	}
	return nil
}

// ensureNAT turns on IPv4 forwarding and adds a MASQUERADE rule for the
// tunnel subnet on the default-route interface. Failures are non-fatal: some
// hosts use nftables or have forwarding handled externally.
func (m *wgManager) ensureNAT(ctx context.Context, iface, subnet string) {
	_, _ = m.run(ctx, "", "sysctl", "-w", "net.ipv4.ip_forward=1")
	out, err := m.run(ctx, "", m.ipBin, "route", "show", "default")
	if err != nil {
		return
	}
	outIface := ""
	for _, line := range strings.Split(out, "\n") {
		fields := strings.Fields(line)
		for i := 0; i+1 < len(fields); i++ {
			if fields[i] == "dev" {
				outIface = fields[i+1]
				break
			}
		}
		if outIface != "" {
			break
		}
	}
	if outIface == "" || outIface == iface {
		return
	}
	args := []string{"-t", "nat", "-C", "POSTROUTING", "-s", subnet, "-o", outIface, "-j", "MASQUERADE"}
	if _, err := m.run(ctx, "", m.iptables, args...); err != nil {
		args[2] = "-A"
		_, _ = m.run(ctx, "", m.iptables, args...)
	}
}

// CollectUsage reads per-peer transfer counters and returns the per-client
// deltas since the previous call. rx is client upload, tx is client download.
// Clients are mapped from peer public key to email using the state.
func (m *wgManager) CollectUsage(ctx context.Context, state protocol.DesiredState) []usageDelta {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := []usageDelta{}
	for _, in := range state.Inbounds {
		if in.Protocol != protocol.ProtoWireGuard {
			continue
		}
		iface := m.ifaces[in.ID]
		if iface == nil {
			continue
		}
		pubToEmail := map[string]string{}
		for _, c := range state.Clients {
			if c.WGPrivateKey == "" {
				continue
			}
			if pub, err := protocol.X25519Public(c.WGPrivateKey); err == nil {
				pubToEmail[pub] = c.Email
			}
		}
		outStr, err := m.run(ctx, "", m.wgBin, "show", iface.name, "dump")
		if err != nil {
			continue
		}
		peers := parseWGDump(outStr)
		for _, p := range peers {
			email, ok := pubToEmail[p.pub]
			if !ok {
				continue
			}
			key := iface.name + "|" + p.pub
			upDelta := counterDelta(m.lastRx, key, p.rx)
			downDelta := counterDelta(m.lastTx, key, p.tx)
			if upDelta > 0 || downDelta > 0 {
				out = append(out, usageDelta{Email: email, Up: upDelta, Down: downDelta})
			}
		}
	}
	return out
}

// counterDelta computes the increase of a monotonic counter, handling resets
// (e.g. when the interface was recreated).
func counterDelta(store map[string]int64, key string, cur int64) int64 {
	prev, seen := store[key]
	store[key] = cur
	if !seen || cur < prev {
		return cur
	}
	return cur - prev
}

type wgDumpPeer struct {
	pub       string
	rx, tx    int64
	handshake int64
}

// parseWGDump parses `wg show <iface> dump` output. The first line describes
// the interface; each following line describes one peer:
// pubkey preshared-key endpoint allowed-ips latest-handshake transfer-rx transfer-tx persistent-keepalive
func parseWGDump(out string) []wgDumpPeer {
	lines := strings.Split(strings.TrimSpace(out), "\n")
	if len(lines) < 2 {
		return nil
	}
	peers := make([]wgDumpPeer, 0, len(lines)-1)
	for _, line := range lines[1:] {
		f := strings.Fields(line)
		if len(f) < 8 {
			continue
		}
		rx, _ := strconv.ParseInt(f[5], 10, 64)
		tx, _ := strconv.ParseInt(f[6], 10, 64)
		hs, _ := strconv.ParseInt(f[4], 10, 64)
		peers = append(peers, wgDumpPeer{pub: f[0], rx: rx, tx: tx, handshake: hs})
	}
	return peers
}

// Status reports the wireguard core state for node reports.
func (m *wgManager) Status() (running bool, errMsg string, ifaces int) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.ifaces) > 0 {
		running = true
	}
	return running, m.lastErr, len(m.ifaces)
}
