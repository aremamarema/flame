package protocol

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
)

func TestX25519KeypairRoundTrip(t *testing.T) {
	priv, pub, err := NewX25519Keypair()
	if err != nil {
		t.Fatal(err)
	}
	if len(priv) != 43 || len(pub) != 43 {
		t.Fatalf("unexpected key lengths %d/%d", len(priv), len(pub))
	}
	derived, err := X25519Public(priv)
	if err != nil {
		t.Fatal(err)
	}
	if derived != pub {
		t.Fatalf("derived public key %q != %q", derived, pub)
	}
}

func TestNormalizeInboundDefaults(t *testing.T) {
	cases := []struct {
		proto, sec, network string
		port                int
	}{
		{ProtoVLESS, SecurityReality, "tcp", 443},
		{ProtoTrojan, SecurityTLS, "tcp", 8443},
		{ProtoHysteria2, SecurityTLS, "udp", 8443},
		{ProtoSOCKS, SecurityNone, "tcp", 1080},
		{ProtoWireGuard, SecurityNone, "udp", 51820},
		{ProtoSSTP, SecurityTLS, "tcp", 8444},
	}
	for _, tc := range cases {
		in := InboundSpec{Protocol: tc.proto}
		if err := NormalizeInbound(&in); err != nil {
			t.Fatalf("%s: %v", tc.proto, err)
		}
		if in.Security != tc.sec || in.Network != tc.network || in.ListenPort != tc.port {
			t.Errorf("%s: got sec=%s net=%s port=%d", tc.proto, in.Security, in.Network, in.ListenPort)
		}
		if in.Tag == "" {
			t.Errorf("%s: empty tag", tc.proto)
		}
		switch tc.proto {
		case ProtoVLESS:
			if Str(in.Settings, "reality_private_key", "") == "" || Str(in.Settings, "reality_public_key", "") == "" || Str(in.Settings, "short_id", "") == "" {
				t.Errorf("vless reality keys not generated: %+v", in.Settings)
			}
			if in.Flow != DefaultFlow || in.SNI != DefaultRealitySNI {
				t.Errorf("vless defaults: flow=%q sni=%q", in.Flow, in.SNI)
			}
		case ProtoWireGuard:
			if Str(in.Settings, "private_key", "") == "" || Str(in.Settings, "public_key", "") == "" {
				t.Errorf("wg keys not generated: %+v", in.Settings)
			}
		}
		// Idempotent: normalizing again must not regenerate keys.
		before, _ := json.Marshal(in.Settings)
		if err := NormalizeInbound(&in); err != nil {
			t.Fatal(err)
		}
		after, _ := json.Marshal(in.Settings)
		if string(before) != string(after) {
			t.Errorf("%s: NormalizeInbound is not idempotent", tc.proto)
		}
	}
}

func TestNormalizeInboundRejects(t *testing.T) {
	bad := []InboundSpec{
		{Protocol: "vmess"},
		{Protocol: ProtoSOCKS, Security: SecurityTLS},
		{Protocol: ProtoTrojan, Security: SecurityReality},
		{Protocol: ProtoVLESS, Security: "bogus"},
		{Protocol: ProtoVLESS, ListenPort: 70000},
	}
	for _, in := range bad {
		in := in
		if err := NormalizeInbound(&in); err == nil {
			t.Errorf("expected error for %+v", in)
		}
	}
}

func testState(t *testing.T) DesiredState {
	t.Helper()
	inbounds := []InboundSpec{
		{Protocol: ProtoVLESS, ListenPort: 443, Security: SecurityReality, SNI: DefaultRealitySNI, Flow: DefaultFlow},
		{Protocol: ProtoTrojan, ListenPort: 8443, Security: SecurityTLS},
		{Protocol: ProtoHysteria2, ListenPort: 8443, Security: SecurityTLS, Settings: map[string]any{"obfs_type": "salamander"}},
		{Protocol: ProtoSOCKS, ListenPort: 1080},
		{Protocol: ProtoWireGuard, ListenPort: 51820},
		{Protocol: ProtoSSTP, ListenPort: 8444, Security: SecurityTLS},
	}
	for i := range inbounds {
		if err := NormalizeInbound(&inbounds[i]); err != nil {
			t.Fatal(err)
		}
		inbounds[i].ID = int64(i + 1)
	}
	clients := []ClientSpec{
		{ID: 1, Email: "fast@example.com", UUID: NewUUID(), Password: "pw1", WGPrivateKey: mustWGKey(t), SpeedDownMbps: 100, SpeedUpMbps: 50},
		{ID: 2, Email: "slow@example.com", UUID: NewUUID(), Password: "pw2", WGPrivateKey: mustWGKey(t), SpeedDownMbps: 5, SpeedUpMbps: 2},
		{ID: 3, Email: "slow2@example.com", UUID: NewUUID(), Password: "pw3", WGPrivateKey: mustWGKey(t), SpeedDownMbps: 5, SpeedUpMbps: 2},
	}
	return DesiredState{
		Revision: "rev1",
		Node:     NodeInfo{ID: 1, Name: "n1", Address: "node.example.com"},
		Settings: StateSettings{PanelName: "Flame"},
		Inbounds: inbounds,
		Clients:  clients,
	}
}

func mustWGKey(t *testing.T) string {
	t.Helper()
	priv, _, err := NewX25519Keypair()
	if err != nil {
		t.Fatal(err)
	}
	return priv
}

func TestComputeShaperProfiles(t *testing.T) {
	st := testState(t)
	profiles := ComputeShaperProfiles(st)
	if len(profiles) != 2 {
		t.Fatalf("want 2 profiles, got %d: %+v", len(profiles), profiles)
	}
	if profiles[0].Key != "100-50" || len(profiles[0].Users) != 1 {
		t.Errorf("profile 0: %+v", profiles[0])
	}
	if profiles[1].Key != "5-2" || len(profiles[1].Users) != 2 {
		t.Errorf("profile 1: %+v", profiles[1])
	}
}

func TestRenderServerWithoutCert(t *testing.T) {
	st := testState(t)
	shapers := map[string]ShaperEndpoint{
		"100-50": {Port: 30001, Username: "u100-50", Password: "p1"},
		"5-2":    {Port: 30002, Username: "u5-2", Password: "p2"},
	}
	res, err := RenderServer(st, ServerRenderOptions{
		ClashAddr: "127.0.0.1:19090", V2RayAddr: "127.0.0.1:19091",
		HasCert: false, CertFile: "/data/cert.pem", KeyFile: "/data/key.pem", Shapers: shapers,
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Skipped) != 2 {
		t.Errorf("expected 2 skipped sing-box TLS inbounds (trojan, hysteria2), got %v", res.Skipped)
	}
	var cfg map[string]any
	if err := json.Unmarshal(res.JSON, &cfg); err != nil {
		t.Fatal(err)
	}
	inbounds := cfg["inbounds"].([]any)
	if len(inbounds) != 2 {
		t.Fatalf("want 2 sing-box inbounds (vless, socks), got %d", len(inbounds))
	}
	types := map[string]bool{}
	for _, raw := range inbounds {
		in := raw.(map[string]any)
		types[in["type"].(string)] = true
	}
	if !types["vless"] || !types["socks"] {
		t.Errorf("unexpected inbound types: %v", types)
	}

	route := cfg["route"].(map[string]any)
	if route["final"] != "direct" {
		t.Errorf("final = %v", route["final"])
	}
	rules := route["rules"].([]any)
	if len(rules) != 2 {
		t.Fatalf("want 2 shaper rules, got %d", len(rules))
	}
	for _, raw := range rules {
		r := raw.(map[string]any)
		if r["outbound"] == "direct" || r["outbound"] == nil || len(r["auth_user"].([]any)) == 0 {
			t.Errorf("bad rule: %v", r)
		}
	}
	outbounds := cfg["outbounds"].([]any)
	if len(outbounds) != 3 {
		t.Fatalf("want direct + 2 shaper outbounds, got %d", len(outbounds))
	}

	exp := cfg["experimental"].(map[string]any)
	va := exp["v2ray_api"].(map[string]any)
	stats := va["stats"].(map[string]any)
	if stats["enabled"] != true || len(stats["users"].([]any)) != 3 {
		t.Errorf("v2ray stats: %v", stats)
	}

	// Deterministic output.
	res2, err := RenderServer(st, ServerRenderOptions{
		ClashAddr: "127.0.0.1:19090", V2RayAddr: "127.0.0.1:19091",
		HasCert: false, CertFile: "/data/cert.pem", KeyFile: "/data/key.pem", Shapers: shapers,
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.Hash != res2.Hash {
		t.Errorf("render hash is not deterministic")
	}
}

func TestRenderServerWithCert(t *testing.T) {
	st := testState(t)
	shapers := map[string]ShaperEndpoint{
		"100-50": {Port: 30001, Username: "u100-50", Password: "p1"},
		"5-2":    {Port: 30002, Username: "u5-2", Password: "p2"},
	}
	res, err := RenderServer(st, ServerRenderOptions{
		HasCert: true, CertFile: "/data/cert.pem", KeyFile: "/data/key.pem", Shapers: shapers,
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Skipped) != 0 {
		t.Errorf("unexpected skipped: %v", res.Skipped)
	}
	var cfg map[string]any
	if err := json.Unmarshal(res.JSON, &cfg); err != nil {
		t.Fatal(err)
	}
	// vless, trojan, hysteria2, socks (WireGuard and SSTP handled elsewhere).
	if got := len(cfg["inbounds"].([]any)); got != 4 {
		t.Fatalf("want 4 inbounds, got %d", got)
	}
	// Ports: 443, 8443, 1080 (8443 once).
	if len(res.Ports) != 3 || res.Ports[0] != 443 || res.Ports[1] != 1080 || res.Ports[2] != 8443 {
		t.Errorf("ports = %v", res.Ports)
	}
	// VLESS inbound must contain 3 users with flow.
	for _, raw := range cfg["inbounds"].([]any) {
		in := raw.(map[string]any)
		if in["type"] == "vless" {
			users := in["users"].([]any)
			if len(users) != 3 {
				t.Fatalf("vless users = %d", len(users))
			}
			u := users[0].(map[string]any)
			if u["flow"] != DefaultFlow || u["name"] == "" || u["uuid"] == "" {
				t.Errorf("vless user = %v", u)
			}
		}
	}
}

func TestRenderServerMissingShaper(t *testing.T) {
	st := testState(t)
	_, err := RenderServer(st, ServerRenderOptions{HasCert: true, CertFile: "c", KeyFile: "k", Shapers: map[string]ShaperEndpoint{"100-50": {Port: 1}}})
	if err == nil {
		t.Fatal("expected error for missing shaper endpoint")
	}
}

func TestBuildClientConfigAndURIs(t *testing.T) {
	st := testState(t)
	client := st.Clients[0]
	entries := make([]SubEntry, 0, len(st.Inbounds))
	for _, in := range st.Inbounds {
		entries = append(entries, SubEntry{Inbound: in, Node: SubNode{ID: 1, Name: "Germany", Address: "node.example.com"}})
	}
	raw, err := BuildClientConfig(entries, client, ClientConfigOptions{MixedPort: 2090})
	if err != nil {
		t.Fatal(err)
	}
	var cfg map[string]any
	if err := json.Unmarshal(raw, &cfg); err != nil {
		t.Fatal(err)
	}
	outTypes := map[string]int{}
	for _, o := range cfg["outbounds"].([]any) {
		outTypes[o.(map[string]any)["type"].(string)]++
	}
	if outTypes["selector"] != 1 || outTypes["vless"] != 1 || outTypes["trojan"] != 1 || outTypes["hysteria2"] != 1 || outTypes["socks"] != 1 || outTypes["direct"] != 1 {
		t.Errorf("unexpected outbounds: %v", outTypes)
	}
	eps := cfg["endpoints"].([]any)
	if len(eps) != 1 {
		t.Fatalf("want 1 wireguard endpoint, got %d", len(eps))
	}
	ep := eps[0].(map[string]any)
	if ep["type"] != "wireguard" || ep["private_key"] != client.WGPrivateKey {
		t.Errorf("wg endpoint: %v", ep)
	}
	peer := ep["peers"].([]any)[0].(map[string]any)
	if peer["public_key"] == "" || peer["port"].(float64) != 51820 {
		t.Errorf("wg peer: %v", peer)
	}
	// vless outbound must carry reality public key and short id.
	for _, o := range cfg["outbounds"].([]any) {
		m := o.(map[string]any)
		if m["type"] == "vless" {
			tls := m["tls"].(map[string]any)
			reality := tls["reality"].(map[string]any)
			if reality["public_key"] == "" || reality["short_id"] == "" || m["flow"] != DefaultFlow {
				t.Errorf("vless outbound: %v", m)
			}
		}
	}

	uris := BuildURIs(entries, client)
	if len(uris) != 5 { // vless, trojan, hysteria2, socks, sstp (no URI for WG)
		t.Fatalf("want 5 URIs, got %d: %v", len(uris), uris)
	}
	joined := strings.Join(uris, "\n")
	for _, prefix := range []string{"vless://", "trojan://", "hysteria2://", "socks://", "sstp://"} {
		if !strings.Contains(joined, prefix) {
			t.Errorf("missing %s link", prefix)
		}
	}
	if !strings.Contains(joined, "security=reality") || !strings.Contains(joined, "pbk=") || !strings.Contains(joined, "sid=") {
		t.Errorf("vless reality link incomplete: %v", uris[0])
	}
	decoded, err := base64.StdEncoding.DecodeString(EncodeBase64Sub(uris))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Count(strings.TrimSpace(string(decoded)), "\n") != 4 {
		t.Errorf("base64 sub should contain 5 lines: %q", decoded)
	}
}
