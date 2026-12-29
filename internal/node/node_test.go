package node

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"flame/internal/protocol"
)

func TestParseUserCounters(t *testing.T) {
	stats := map[string]int64{
		"user>>>alice@example.com>>>traffic>>>uplink":   100,
		"user>>>alice@example.com>>>traffic>>>downlink": 900,
		"user>>>bob@example.com>>>traffic>>>uplink":     5,
		"inbound>>>vless>>>traffic>>>uplink":            12345,
		"user>>>zero@example.com>>>traffic>>>uplink":    0,
	}
	got := ParseUserCounters(stats)
	if len(got) != 2 {
		t.Fatalf("want 2 deltas, got %+v", got)
	}
	byEmail := map[string]usageDelta{}
	for _, d := range got {
		byEmail[d.Email] = d
	}
	if a := byEmail["alice@example.com"]; a.Up != 100 || a.Down != 900 {
		t.Errorf("alice: %+v", a)
	}
	if b := byEmail["bob@example.com"]; b.Up != 5 || b.Down != 0 {
		t.Errorf("bob: %+v", b)
	}
}

func appendVarint(b []byte, v uint64) []byte {
	for v >= 0x80 {
		b = append(b, byte(v)|0x80)
		v >>= 7
	}
	return append(b, byte(v))
}

func appendBytesField(b []byte, field uint64, data []byte) []byte {
	b = appendVarint(b, field<<3|2)
	b = appendVarint(b, uint64(len(data)))
	return append(b, data...)
}

func encodeStat(name string, value int64) []byte {
	var b []byte
	b = appendBytesField(b, 1, []byte(name))
	b = appendVarint(b, 2<<3|0)
	b = appendVarint(b, uint64(value))
	return b
}

func TestDecodeQueryStatsResponse(t *testing.T) {
	var msg []byte
	msg = appendBytesField(msg, 1, encodeStat("user>>>alice@example.com>>>traffic>>>uplink", 1234))
	msg = appendBytesField(msg, 1, encodeStat("user>>>alice@example.com>>>traffic>>>downlink", 5678))
	stats, err := decodeQueryStatsResponse(msg)
	if err != nil {
		t.Fatal(err)
	}
	if stats["user>>>alice@example.com>>>traffic>>>uplink"] != 1234 || stats["user>>>alice@example.com>>>traffic>>>downlink"] != 5678 {
		t.Errorf("decoded stats: %v", stats)
	}
}

func TestUsageAccumulator(t *testing.T) {
	a := newUsageAccumulator()
	a.add([]usageDelta{{Email: "a@x", Up: 1, Down: 2}})
	a.add([]usageDelta{{Email: "a@x", Up: 10, Down: 20}, {Email: "b@x", Up: 3}})
	snap := a.snapshot()
	if len(snap) != 2 {
		t.Fatalf("snapshot: %+v", snap)
	}
	if len(a.snapshot()) != 0 {
		t.Fatal("snapshot did not clear accumulator")
	}
	a.restore(snap)
	if got := len(a.snapshot()); got != 2 {
		t.Fatalf("restore failed: %d", got)
	}
}

// ---- shaper ----

func dialShaper(t *testing.T, ep protocol.ShaperEndpoint, user, pass string) (net.Conn, error) {
	t.Helper()
	c, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", ep.Port), 3*time.Second)
	if err != nil {
		return nil, err
	}
	// Greeting: version 5, 1 method: username/password (0x02).
	if _, err := c.Write([]byte{5, 1, 2}); err != nil {
		c.Close()
		return nil, err
	}
	reply := make([]byte, 2)
	if _, err := io.ReadFull(c, reply); err != nil {
		c.Close()
		return nil, err
	}
	if reply[0] != 5 || reply[1] != 2 {
		c.Close()
		return nil, fmt.Errorf("auth method rejected: %v", reply)
	}
	auth := []byte{1, byte(len(user))}
	auth = append(auth, user...)
	auth = append(auth, byte(len(pass)))
	auth = append(auth, pass...)
	if _, err := c.Write(auth); err != nil {
		c.Close()
		return nil, err
	}
	if _, err := io.ReadFull(c, reply); err != nil {
		c.Close()
		return nil, err
	}
	if reply[0] != 1 || reply[1] != 0 {
		c.Close()
		return nil, fmt.Errorf("auth failed: %v", reply)
	}
	return c, nil
}

func socksConnect(t *testing.T, c net.Conn, host string, port int) error {
	t.Helper()
	req := []byte{5, 1, 0, 1, 127, 0, 0, 1, byte(port >> 8), byte(port)}
	if host != "" {
		req = []byte{5, 1, 0, 3, byte(len(host))}
		req = append(req, host...)
		req = append(req, byte(port>>8), byte(port))
	}
	if _, err := c.Write(req); err != nil {
		return err
	}
	head := make([]byte, 4)
	if _, err := io.ReadFull(c, head); err != nil {
		return err
	}
	if head[0] != 5 || head[1] != 0 {
		return fmt.Errorf("connect failed: rep=%d", head[1])
	}
	var skip int
	switch head[3] {
	case 1:
		skip = 4 + 2
	case 4:
		skip = 16 + 2
	case 3:
		l := make([]byte, 1)
		if _, err := io.ReadFull(c, l); err != nil {
			return err
		}
		skip = int(l[0]) + 2
	}
	_, err := io.ReadFull(c, make([]byte, skip))
	return err
}

func TestShaperAuthAndConnect(t *testing.T) {
	srv, err := startShaper(protocol.ShaperProfile{Key: "test", DownMbps: 0, UpMbps: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.stop()
	ep := srv.endpoint()

	// Wrong credentials must be rejected.
	c, err := dialShaper(t, ep, ep.Username, "wrong")
	if err == nil {
		c.Close()
		t.Fatal("expected auth failure")
	}

	// Echo server.
	echo, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer echo.Close()
	go func() {
		for {
			conn, err := echo.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}()
		}
	}()

	c, err = dialShaper(t, ep, ep.Username, ep.Password)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	port := echo.Addr().(*net.TCPAddr).Port
	if err := socksConnect(t, c, "localhost", port); err != nil {
		t.Fatal(err)
	}
	payload := bytes.Repeat([]byte("flame"), 4096) // 20 KB
	done := make(chan error, 1)
	go func() {
		_, err := c.Write(payload)
		done <- err
	}()
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(c, got); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatal("echo payload mismatch")
	}
}

func TestShaperRateLimit(t *testing.T) {
	srv, err := startShaper(protocol.ShaperProfile{Key: "2-0", DownMbps: 2, UpMbps: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.stop()
	ep := srv.endpoint()

	// Server that sends 96 KB immediately.
	src, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer src.Close()
	data := bytes.Repeat([]byte("x"), 96*1024)
	go func() {
		conn, err := src.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		_, _ = conn.Write(data)
	}()

	c, err := dialShaper(t, ep, ep.Username, ep.Password)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if err := socksConnect(t, c, "", src.Addr().(*net.TCPAddr).Port); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	got, err := io.ReadAll(c)
	elapsed := time.Since(start)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != len(data) {
		t.Fatalf("got %d bytes, want %d", len(got), len(data))
	}
	// 2 Mbps = 250 KB/s. Burst is 62500 bytes; the remaining ~34 KB need
	// ~0.13s. Require at least 80ms and no more than 2s.
	if elapsed < 80*time.Millisecond {
		t.Errorf("download was not rate limited: %s", elapsed)
	}
	if elapsed > 2*time.Second {
		t.Errorf("download took too long: %s", elapsed)
	}
}

func TestShaperUDPAssociate(t *testing.T) {
	srv, err := startShaper(protocol.ShaperProfile{Key: "udp", DownMbps: 0, UpMbps: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.stop()
	ep := srv.endpoint()

	// UDP echo server.
	echo, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer echo.Close()
	go func() {
		buf := make([]byte, 2048)
		for {
			n, from, err := echo.ReadFromUDP(buf)
			if err != nil {
				return
			}
			_, _ = echo.WriteToUDP(buf[:n], from)
		}
	}()

	c, err := dialShaper(t, ep, ep.Username, ep.Password)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	// UDP ASSOCIATE request with 0.0.0.0:0.
	if _, err := c.Write([]byte{5, 3, 0, 1, 0, 0, 0, 0, 0, 0}); err != nil {
		t.Fatal(err)
	}
	head := make([]byte, 4)
	if _, err := io.ReadFull(c, head); err != nil {
		t.Fatal(err)
	}
	if head[1] != 0 || head[3] != 1 {
		t.Fatalf("associate failed: %v", head)
	}
	rest := make([]byte, 6)
	if _, err := io.ReadFull(c, rest); err != nil {
		t.Fatal(err)
	}
	relay := &net.UDPAddr{IP: net.IP(rest[0:4]), Port: int(binary.BigEndian.Uint16(rest[4:6]))}

	uc, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer uc.Close()
	port := echo.LocalAddr().(*net.UDPAddr).Port
	pkt := []byte{0, 0, 0, 1, 127, 0, 0, 1, byte(port >> 8), byte(port)}
	payload := []byte("hello flame udp")
	pkt = append(pkt, payload...)
	if _, err := uc.WriteToUDP(pkt, relay); err != nil {
		t.Fatal(err)
	}
	_ = uc.SetReadDeadline(time.Now().Add(3 * time.Second))
	buf := make([]byte, 2048)
	n, _, err := uc.ReadFromUDP(buf)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.HasSuffix(buf[:n], payload) {
		t.Fatalf("udp reply mismatch: %q", buf[:n])
	}
}

// ---- wireguard ----

func TestParseWGDump(t *testing.T) {
	dump := "priv pub 51820 off\n" +
		"peerA (none) 1.2.3.4:1234 10.66.1.2/32 1700000000 111 222 25\n" +
		"peerB (none) (none) 10.66.1.3/32 0 333 444 off\n"
	peers := parseWGDump(dump)
	if len(peers) != 2 {
		t.Fatalf("want 2 peers, got %d", len(peers))
	}
	if peers[0].pub != "peerA" || peers[0].rx != 111 || peers[0].tx != 222 {
		t.Errorf("peer 0: %+v", peers[0])
	}
	if peers[1].pub != "peerB" || peers[1].rx != 333 || peers[1].tx != 444 {
		t.Errorf("peer 1: %+v", peers[1])
	}
}

func TestCounterDelta(t *testing.T) {
	store := map[string]int64{}
	if d := counterDelta(store, "k", 100); d != 100 {
		t.Errorf("first delta = %d", d)
	}
	if d := counterDelta(store, "k", 150); d != 50 {
		t.Errorf("second delta = %d", d)
	}
	if d := counterDelta(store, "k", 20); d != 20 {
		t.Errorf("reset delta = %d", d)
	}
	if d := counterDelta(store, "k", 20); d != 0 {
		t.Errorf("unchanged delta = %d", d)
	}
}

type fakeRunner struct {
	mu    sync.Mutex
	calls []string
	fn    func(name string, args []string) (string, error)
}

func (f *fakeRunner) run(_ context.Context, _ string, name string, args ...string) (string, error) {
	f.mu.Lock()
	f.calls = append(f.calls, name+" "+strings.Join(args, " "))
	f.mu.Unlock()
	return f.fn(name, args)
}

func TestWGSyncAndUsage(t *testing.T) {
	priv1, pub1, _ := protocol.NewX25519Keypair()
	priv2, pub2, _ := protocol.NewX25519Keypair()
	in := protocol.InboundSpec{ID: 1, Tag: "wg", Protocol: protocol.ProtoWireGuard, ListenPort: 51820}
	if err := protocol.NormalizeInbound(&in); err != nil {
		t.Fatal(err)
	}
	state := protocol.DesiredState{
		Node:     protocol.NodeInfo{ID: 1, Name: "n", Address: "node.example.com"},
		Inbounds: []protocol.InboundSpec{in},
		Clients: []protocol.ClientSpec{
			{ID: 1, Email: "alice@example.com", WGPrivateKey: priv1},
			{ID: 2, Email: "bob@example.com", WGPrivateKey: priv2},
		},
	}
	created := false
	dump := ""
	runner := &fakeRunner{}
	runner.fn = func(name string, args []string) (string, error) {
		switch {
		case name == "ip" && len(args) >= 3 && args[0] == "link" && args[1] == "show":
			if !created {
				return "", fmt.Errorf("not found")
			}
			return "iface", nil
		case name == "ip" && args[0] == "link" && args[1] == "add":
			created = true
			return "", nil
		case name == "ip" && args[0] == "route":
			return "default via 10.0.0.1 dev eth0 proto dhcp", nil
		case name == "iptables" && args[2] == "-C":
			return "", fmt.Errorf("no rule")
		case name == "wg" && len(args) >= 3 && args[0] == "show" && args[2] == "peers":
			return "", nil
		case name == "wg" && len(args) >= 3 && args[0] == "show" && args[2] == "dump":
			return dump, nil
		}
		return "", nil
	}
	m := newWGManager(runner.run, "wg", "ip", t.TempDir())
	if err := m.Sync(context.Background(), state); err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(runner.calls, "\n")
	for _, want := range []string{
		"ip link add dev flamewg1 type wireguard",
		"ip addr add 10.66.2.1/24 dev flamewg1",
		"ip link set dev flamewg1 up",
		"wg set flamewg1 private-key",
		"wg set flamewg1 peer " + pub1 + " allowed-ips 10.66.2.3/32 persistent-keepalive 25",
		"wg set flamewg1 peer " + pub2 + " allowed-ips 10.66.2.4/32 persistent-keepalive 25",
		"iptables -t nat -A POSTROUTING -s 10.66.2.0/24 -o eth0 -j MASQUERADE",
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("missing command %q in:\n%s", want, joined)
		}
	}
	if !strings.Contains(joined, "listen-port 51820") {
		t.Errorf("listen port not set:\n%s", joined)
	}

	// Second sync with unchanged state must not re-run creation commands.
	runner.calls = nil
	if err := m.Sync(context.Background(), state); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(strings.Join(runner.calls, "\n"), "link add") {
		t.Errorf("interface recreated on unchanged sync:\n%s", strings.Join(runner.calls, "\n"))
	}

	// Usage deltas across two polls.
	// client 1 address: 10.66.2.<clientID%253+2> = .3; client 2 = .4
	dump = "priv pub 51820 off\n" +
		pub1 + " (none) 1.2.3.4:1 10.66.2.3/32 1700000000 1000 5000 25\n" +
		pub2 + " (none) (none) 10.66.2.4/32 0 10 20 off\n"
	got := m.CollectUsage(context.Background(), state)
	if len(got) != 2 {
		t.Fatalf("usage entries: %+v", got)
	}
	byEmail := map[string]usageDelta{}
	for _, d := range got {
		byEmail[d.Email] = d
	}
	if a := byEmail["alice@example.com"]; a.Up != 1000 || a.Down != 5000 {
		t.Errorf("alice usage: %+v", a)
	}
	if b := byEmail["bob@example.com"]; b.Up != 10 || b.Down != 20 {
		t.Errorf("bob usage: %+v", b)
	}
	dump = "priv pub 51820 off\n" +
		pub1 + " (none) 1.2.3.4:1 10.66.2.3/32 1700000000 1600 9000 25\n" +
		pub2 + " (none) (none) 10.66.2.4/32 0 10 20 off\n"
	got = m.CollectUsage(context.Background(), state)
	if len(got) != 1 || got[0].Email != "alice@example.com" || got[0].Up != 600 || got[0].Down != 4000 {
		t.Errorf("second usage delta: %+v", got)
	}
}

func TestWGRemovesStalePeersAndInterfaces(t *testing.T) {
	runner := &fakeRunner{}
	created := false
	runner.fn = func(name string, args []string) (string, error) {
		switch {
		case name == "ip" && len(args) >= 3 && args[0] == "link" && args[1] == "show":
			if !created {
				return "", fmt.Errorf("not found")
			}
			return "iface", nil
		case name == "ip" && args[0] == "link" && args[1] == "add":
			created = true
			return "", nil
		case name == "ip" && args[0] == "route":
			return "default via 10.0.0.1 dev eth0", nil
		case name == "iptables":
			return "", nil
		case name == "wg" && args[0] == "show" && args[2] == "peers":
			return "stalePeer", nil
		default:
			return "", nil
		}
	}
	in := protocol.InboundSpec{ID: 7, Tag: "wg", Protocol: protocol.ProtoWireGuard, ListenPort: 51820}
	if err := protocol.NormalizeInbound(&in); err != nil {
		t.Fatal(err)
	}
	m := newWGManager(runner.run, "wg", "ip", t.TempDir())
	state := protocol.DesiredState{Inbounds: []protocol.InboundSpec{in}}
	if err := m.Sync(context.Background(), state); err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(runner.calls, "\n")
	if !strings.Contains(joined, "wg set flamewg7 peer stalePeer remove") {
		t.Errorf("stale peer not removed:\n%s", joined)
	}
	// Removing the inbound removes the interface.
	runner.calls = nil
	if err := m.Sync(context.Background(), protocol.DesiredState{}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(runner.calls, "\n"), "ip link del dev flamewg7") {
		t.Errorf("interface not removed:\n%s", strings.Join(runner.calls, "\n"))
	}
}
