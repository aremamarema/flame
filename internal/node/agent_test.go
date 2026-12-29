package node

import (
	"context"
	"encoding/json"
	"net"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"flame/internal/api"
	"flame/internal/config"
	"flame/internal/protocol"
	"flame/internal/store"
)

// buildStubCore compiles a tiny stand-in for the sing-box binary. It answers
// `version` and otherwise sleeps while validating that the config file exists.
func buildStubCore(t *testing.T) string {
	t.Helper()
	goBin, err := exec.LookPath("go")
	if err != nil {
		t.Skip("go toolchain not on PATH; skipping agent integration test")
	}
	dir := t.TempDir()
	src := `package main

import (
	"encoding/json"
	"fmt"
	"os"
	"time"
)

func main() {
	if len(os.Args) > 1 && os.Args[1] == "version" {
		fmt.Println("{\"version\":\"stub-1.0\"}")
		return
	}
	cfg := ""
	for i, a := range os.Args {
		if a == "-c" && i+1 < len(os.Args) {
			cfg = os.Args[i+1]
		}
	}
	if cfg == "" {
		os.Exit(3)
	}
	data, err := os.ReadFile(cfg)
	if err != nil {
		os.Exit(4)
	}
	var v map[string]any
	if err := json.Unmarshal(data, &v); err != nil {
		os.Exit(5)
	}
	time.Sleep(10 * time.Minute)
}
`
	if err := os.WriteFile(filepath.Join(dir, "main.go"), []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}
	exe := filepath.Join(dir, "stub-core")
	if os.PathSeparator == '\\' {
		exe += ".exe"
	}
	cmd := exec.Command(goBin, "build", "-o", exe, filepath.Join(dir, "main.go"))
	cmd.Env = append(os.Environ(), "GOFLAGS=-mod=mod")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Skipf("could not build stub core: %v: %s", err, out)
	}
	return exe
}

func TestAgentIntegration(t *testing.T) {
	stub := buildStubCore(t)

	// --- Panel ---
	panelDir := t.TempDir()
	st, err := store.Open(filepath.Join(panelDir, "flame.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	panelCfg := config.Panel{
		DataDir: panelDir, Listen: ":8080",
		DefaultDomain: "panel.example.com", DefaultSub: "sub.example.com", DefaultNode: "node.example.com",
		AdminUser: "admin", AdminPass: "testpassword123",
		BootstrapToken: "test-node-token", BootstrapName: "local",
	}
	if err := api.Bootstrap(st, panelCfg); err != nil {
		t.Fatal(err)
	}
	tlsMgr, err := api.NewTLSManager(panelCfg, st)
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(api.New(st, panelCfg, "test", tlsMgr).Handler())
	defer ts.Close()

	// Speed-limited group and active client.
	group, err := st.CreateGroup(&store.Group{Name: "Limited", SpeedDownMbps: 5, SpeedUpMbps: 2})
	if err != nil {
		t.Fatal(err)
	}
	gid := group.ID
	priv, _, err := protocol.NewX25519Keypair()
	if err != nil {
		t.Fatal(err)
	}
	client, err := st.CreateClient(&store.Client{
		Name: "Alice", Email: "alice@example.com", UUID: protocol.NewUUID(), Password: "client-password",
		Token: "client-token", WGPrivateKey: priv, Enabled: true, GroupID: &gid,
	})
	if err != nil {
		t.Fatal(err)
	}

	// --- Agent ---
	nodeDir := t.TempDir()
	nodeCfg := config.Node{
		PanelURL:     ts.URL,
		Token:        "test-node-token",
		DataDir:      nodeDir,
		PollInterval: 300 * time.Millisecond,
		SingBoxBin:   stub,
		ClashAddr:    "127.0.0.1:19998",
		V2RayAddr:    "127.0.0.1:19999",
		NoWireGuard:  true,
		NoSSTP:       true,
		PPPDPeerFile: filepath.Join(nodeDir, "ppp", "chap-secrets"),
		WgBin:        "wg",
		IPBin:        "ip",
		SSTPBin:      "sstpd",
	}
	agent, err := New(nodeCfg)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		_ = agent.Run(ctx)
		close(done)
	}()
	defer func() {
		cancel()
		select {
		case <-done:
		case <-time.After(10 * time.Second):
			t.Errorf("agent did not stop in time")
		}
	}()

	// Wait for the node to come online with an applied revision.
	var node *store.Node
	deadline := time.Now().Add(15 * time.Second)
	for {
		node, err = st.GetNodeByToken(protocol.HashToken("test-node-token"))
		if err == nil && node.Status == "online" && node.AppliedRevision != "" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("node did not come online: %+v, err=%v", node, err)
		}
		time.Sleep(100 * time.Millisecond)
	}

	// sing-box core reported as running with the stub version.
	var sbCore *store.CoreStatus
	for i := range node.Cores {
		if node.Cores[i].Name == "sing-box" {
			sbCore = &node.Cores[i]
		}
	}
	if sbCore == nil || !sbCore.Running {
		t.Fatalf("sing-box core not reported running: %+v", node.Cores)
	}
	if sbCore.Version != "stub-1.0" {
		t.Errorf("core version = %q, want stub-1.0", sbCore.Version)
	}

	// Rendered config checks.
	cfgPath := filepath.Join(nodeDir, "sing-box", "config.json")
	raw, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatalf("read rendered config: %v", err)
	}
	var rendered struct {
		Inbounds []map[string]any `json:"inbounds"`
		Outbounds []map[string]any `json:"outbounds"`
		Route     struct {
			Rules []map[string]any `json:"rules"`
			Final string           `json:"final"`
		} `json:"route"`
		Experimental map[string]any `json:"experimental"`
	}
	if err := json.Unmarshal(raw, &rendered); err != nil {
		t.Fatalf("rendered config is invalid JSON: %v", err)
	}
	inTypes := map[string]bool{}
	for _, in := range rendered.Inbounds {
		inTypes[in["type"].(string)] = true
	}
	if !inTypes["vless"] || !inTypes["socks"] {
		t.Errorf("expected vless+socks inbounds, got %v", inTypes)
	}
	if inTypes["trojan"] || inTypes["hysteria2"] {
		t.Errorf("TLS inbounds must be skipped without a certificate: %v", inTypes)
	}
	// Shaper outbound and routing rule for the limited client.
	var shaperOut map[string]any
	for _, o := range rendered.Outbounds {
		if o["tag"] == "shaper-5-2" {
			shaperOut = o
		}
	}
	if shaperOut == nil {
		t.Fatalf("no shaper-5-2 outbound in %v", rendered.Outbounds)
	}
	if len(rendered.Route.Rules) != 1 {
		t.Fatalf("route rules: %v", rendered.Route.Rules)
	}
	rule := rendered.Route.Rules[0]
	users, _ := rule["auth_user"].([]any)
	if rule["outbound"] != "shaper-5-2" || len(users) != 1 || users[0] != "alice@example.com" {
		t.Errorf("route rule: %v", rule)
	}
	if rendered.Route.Final != "direct" {
		t.Errorf("route final: %v", rendered.Route.Final)
	}
	// v2ray stats enabled with the client list.
	va, _ := rendered.Experimental["v2ray_api"].(map[string]any)
	if va == nil {
		t.Fatalf("v2ray_api missing")
	}
	stats := va["stats"].(map[string]any)
	if stats["enabled"] != true {
		t.Errorf("stats: %v", stats)
	}

	// The shaper proxy referenced by the rendered config must accept the
	// rendered credentials and proxy traffic.
	port := int(shaperOut["server_port"].(float64))
	ep := protocol.ShaperEndpoint{Port: port, Username: shaperOut["username"].(string), Password: shaperOut["password"].(string)}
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
				buf := make([]byte, 1024)
				n, err := conn.Read(buf)
				if err == nil {
					_, _ = conn.Write(buf[:n])
				}
			}()
		}
	}()
	sc, err := dialShaper(t, ep, ep.Username, ep.Password)
	if err != nil {
		t.Fatalf("dial shaper from rendered config: %v", err)
	}
	if err := socksConnect(t, sc, "", echo.Addr().(*net.TCPAddr).Port); err != nil {
		t.Fatalf("socks connect through shaper: %v", err)
	}
	if _, err := sc.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	reply := make([]byte, 4)
	if _, err := sc.Read(reply); err != nil {
		t.Fatalf("read echo: %v", err)
	}
	sc.Close()
	if string(reply) != "ping" {
		t.Fatalf("echo reply %q", reply)
	}

	// Changing the group's speed limit must be picked up without restarting
	// the panel: the rendered config moves the client to shaper-9-3.
	group.SpeedDownMbps = 9
	group.SpeedUpMbps = 3
	if err := st.UpdateGroup(group); err != nil {
		t.Fatal(err)
	}
	deadline = time.Now().Add(10 * time.Second)
	for {
		raw, _ = os.ReadFile(cfgPath)
		if err := json.Unmarshal(raw, &rendered); err != nil {
			t.Fatal(err)
		}
		found := false
		for _, o := range rendered.Outbounds {
			if o["tag"] == "shaper-9-3" {
				found = true
			}
		}
		if found {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("shaper profile change was not applied; config:\n%s", raw)
		}
		time.Sleep(100 * time.Millisecond)
	}
	// Old shaper profile must be gone.
	for _, o := range rendered.Outbounds {
		if o["tag"] == "shaper-5-2" {
			t.Errorf("old shaper outbound still present")
		}
	}

	// Traffic usage reported by the agent is accounted on the panel.
	report := store.NodeReport{Version: "0.1.0", Usage: nil}
	_ = report
	// (Usage from sing-box requires a live core; covered by API tests.)

	// Make sure the client still exists and is active.
	c, err := st.GetClient(client.ID)
	if err != nil || c.Status != "active" {
		t.Errorf("client status: %+v, err=%v", c, err)
	}
}
