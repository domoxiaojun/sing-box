package sbctlagent

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/sbctlstats"
	"github.com/sagernet/sing-box/common/trafficcontrol"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
)

type fakeInbound struct {
	adapter.Inbound
	tag   string
	users []option.AnyTLSUser
	mu    sync.Mutex
}

func (f *fakeInbound) Type() string { return "anytls" }
func (f *fakeInbound) Tag() string  { return f.tag }
func (f *fakeInbound) UpdateSBCTLUsers(u []option.AnyTLSUser) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.users = append([]option.AnyTLSUser(nil), u...)
	return nil
}

type fakeInboundMgr struct {
	adapter.InboundManager
	items map[string]adapter.Inbound
}

func (m *fakeInboundMgr) Inbounds() []adapter.Inbound {
	var out []adapter.Inbound
	for _, v := range m.items {
		out = append(out, v)
	}
	return out
}
func (m *fakeInboundMgr) Get(tag string) (adapter.Inbound, bool) {
	v, ok := m.items[tag]
	return v, ok
}

type fakeBox struct {
	inMgr   *fakeInboundMgr
	stats   *sbctlstats.Service
	tm      *trafficcontrol.Manager
	scope   *adapter.Scope
	closed  atomic.Bool
}

func (b *fakeBox) Close() error {
	b.closed.Store(true)
	if b.scope == nil {
		return nil
	}
	return b.scope.Close()
}
func (b *fakeBox) Inbound() adapter.InboundManager   { return b.inMgr }
func (b *fakeBox) SBCTLStats() *sbctlstats.Service   { return b.stats }

type noopOutbound struct{ adapter.Outbound }

func (noopOutbound) Tag() string  { return "direct" }
func (noopOutbound) Type() string { return "direct" }

func TestSupervisorHotUsersRollbackAndSeamlessLedger(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")
	stateDir := filepath.Join(dir, "state")

	initialCfg := `{"inbounds":[{"type":"anytls","tag":"anytls-in","listen":"127.0.0.1","listen_port":18443,"tls":{"enabled":true,"server_name":"hk.example.com"},"users":[{"name":"local_keep","password":"local_password_123456"}]}],"outbounds":[{"type":"direct","tag":"direct"}]}`
	if err := os.WriteFile(cfgPath, []byte(initialCfg), 0640); err != nil {
		t.Fatal(err)
	}

	var factoryCalls atomic.Int32
	var activeBox *fakeBox
	var boxMu sync.Mutex

	factory := func(raw []byte) (BoxInstance, context.CancelFunc, error) {
		cfg, err := decodeObject(raw)
		if err != nil {
			return nil, nil, err
		}
		if cfg["invalid_trigger"] != nil {
			return nil, nil, errors.New("simulated invalid runtime configuration")
		}
		factoryCalls.Add(1)
		tm := trafficcontrol.NewManager()
		st := sbctlstats.New(tm, sbctlstats.Options{NodeID: "node_hk"})
		scope := adapter.NewScope(context.Background(), log.NewNOPFactory().Logger())
		_ = scope.Start(tm.Name(), tm, adapter.StartStateInitialize)
		_ = scope.Start(st.Name(), st, adapter.StartStateInitialize)

		inMap := map[string]adapter.Inbound{}
		for _, rv := range sliceVal(cfg["inbounds"]) {
			in := mapVal(rv)
			if strVal(in["type"]) == "anytls" {
				inMap[strVal(in["tag"])] = &fakeInbound{tag: strVal(in["tag"])}
			}
		}
		fb := &fakeBox{inMgr: &fakeInboundMgr{items: inMap}, stats: st, tm: tm, scope: scope}
		boxMu.Lock()
		activeBox = fb
		boxMu.Unlock()
		_, cancel := context.WithCancel(context.Background())
		return fb, cancel, nil
	}

	var registered atomic.Bool
	var telemetryCount atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/agent/register":
			registered.Store(true)
			_ = json.NewEncoder(w).Encode(M{"node_id": "node_hk", "agent_token": "tok_test_123456"})
		case "/api/v1/agent/telemetry":
			telemetryCount.Add(1)
			var body M
			_ = json.NewDecoder(r.Body).Decode(&body)
			_ = json.NewEncoder(w).Encode(M{"accepted": true, "acked_connection_seq": body["connection_next"], "live_subscribers": 1})
		case "/api/v1/agent/poll":
			_ = json.NewEncoder(w).Encode(M{"node_id": "node_hk", "poll_after_seconds": 1, "command": nil})
		case "/api/v1/agent/receipt":
			_ = json.NewEncoder(w).Encode(M{"accepted": true})
		}
	}))
	defer srv.Close()

	buildID := sha256Hex([]byte("test-engine"))
	sup, err := NewSupervisor(SupervisorConfig{
		ControlURL:       srv.URL,
		NodeID:           "node_hk",
		RegistrationCode: "reg_12345678901234567890123456789012",
		StateDir:         stateDir,
		ConfigPath:       cfgPath,
		Version:          "1.14.4-sbctl.2",
		BuildID:          buildID,
		Factory:          factory,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := sup.StartInitial(); err != nil {
		t.Fatal(err)
	}
	defer sup.StopInstance()

	if factoryCalls.Load() != 1 {
		t.Fatalf("expected 1 factory call, got %d", factoryCalls.Load())
	}

	// 1. Inspect and Configure (adopt node)
	insp, err := sup.HandleRPC(M{"action": "inspect", "public_host": "hk.example.com", "server_name": "hk.example.com"})
	if err != nil {
		t.Fatalf("inspect failed: %v", err)
	}
	cfgRes, err := sup.HandleRPC(M{
		"action":     "configure",
		"node_id":    "node_hk",
		"request_id": "njob_adopt01",
		"inspection": insp,
	})
	if err != nil || !boolVal(cfgRes["ready"]) {
		t.Fatalf("configure failed: %v, %+v", err, cfgRes)
	}
	callsAfterConfigure := factoryCalls.Load()

	// 2. Simulate traffic before user update
	boxMu.Lock()
	curBox := activeBox
	boxMu.Unlock()
	c1, s1 := net.Pipe()
	out := noopOutbound{}
	tr := curBox.tm.RoutedConnection(context.Background(), s1, adapter.InboundContext{
		Inbound: "anytls-in", User: "local_keep", OutboundChain: []adapter.Outbound{out},
	}, nil, out)
	go func() { _, _ = c1.Write([]byte("hello-world-12bytes")); c1.Close() }()
	_, _ = tr.Read(make([]byte, 64))
	tr.Close()

	// 3. Submit user credential update -> MUST hot-update in-place WITHOUT recreating Box!
	var eps []Endpoint
	_ = json.Unmarshal(canonicalBytes(cfgRes["endpoints"]), &eps)
	req := NodeRequest{
		SchemaVersion: 1,
		NodeID:        "node_hk",
		RequestID:     "req_hot001",
		NodeRevision:  1,
		TemplateHash:  strVal(cfgRes["template_hash"]),
		EngineBuildID: buildID,
		Users: []Credential{{
			UserID:       "usr_alice",
			Protocol:     "anytls",
			CredentialID: "cred_alice1",
			Generation:   1,
			Password:     "alice_secret_password_123",
			InboundID:    eps[0].InboundID,
		}},
		Revoked: []string{},
	}
	reqMap, _ := decodeObject(canonicalBytes(req))
	delete(reqMap, "payload_hash")
	req.PayloadHash = digestValue(reqMap)

	subRes, err := sup.HandleRPC(M{"action": "submit", "request": req})
	if err != nil {
		t.Fatalf("submit failed: %v", err)
	}
	if strVal(mapVal(subRes["latest"])["state"]) != "verified" {
		t.Fatalf("expected immediate verified receipt, got %+v", subRes)
	}
	if factoryCalls.Load() != callsAfterConfigure {
		t.Fatalf("expected zero-downtime in-place user update without recreating box, factoryCalls=%d want=%d", factoryCalls.Load(), callsAfterConfigure)
	}
	inb, _ := curBox.inMgr.Get("anytls-in")
	fi := inb.(*fakeInbound)
	if len(fi.users) != 2 {
		t.Fatalf("expected preserved local user + usr_alice = 2 users, got %+v", fi.users)
	}

	// 4. Controlled restart -> flushes ledger seamlessly with 0 gap_count!
	_, err = sup.HandleRPC(M{"action": "restart", "request_id": "njob_restart01"})
	if err != nil {
		t.Fatalf("restart failed: %v", err)
	}
	snap, ok := sup.ledger.Snapshot()
	if !ok || snap.Quality.Gaps != 0 || len(snap.Inbounds) != 1 || snap.Inbounds[0].Upload != "19" {
		t.Fatalf("expected seamless zero-gap ledger across controlled reload, got ok=%v snap=%+v", ok, snap)
	}

	// 5. Failed reload automatically rolls back to working instance!
	err = sup.applyNewConfigBytes([]byte(`{"invalid_trigger":true}`))
	if err == nil || !sup.isRunning() {
		t.Fatalf("expected reload error with automatic rollback keeping instance running, err=%v running=%v", err, sup.isRunning())
	}

	// 6. Auto-registration and telemetry push
	delay, err := sup.PushTelemetryOnce(context.Background())
	if err != nil || !registered.Load() || telemetryCount.Load() != 1 {
		t.Fatalf("telemetry push failed: err=%v registered=%v count=%d", err, registered.Load(), telemetryCount.Load())
	}
	if delay > 2*time.Second {
		t.Fatalf("expected fast live interval when live_subscribers>0, got %v", delay)
	}

	// 7. Rolling binary upgrade: different/empty EngineBuildID must NOT stall authorization submit.
	sup.buildID = strings.Repeat("d", 64)
	reqAfterUpgrade := NodeRequest{
		SchemaVersion: 1,
		NodeID:        "node_hk",
		RequestID:     "req_hot002",
		NodeRevision:  2,
		TemplateHash:  strVal(cfgRes["template_hash"]),
		EngineBuildID: buildID, // stale build ID from before container upgrade
		Users: []Credential{{
			UserID:       "usr_alice",
			Protocol:     "anytls",
			CredentialID: "cred_alice1",
			Generation:   1,
			Password:     "alice_secret_password_123",
			InboundID:    eps[0].InboundID,
		}},
		Revoked: []string{},
	}
	upMap, _ := decodeObject(canonicalBytes(reqAfterUpgrade))
	delete(upMap, "payload_hash")
	reqAfterUpgrade.PayloadHash = digestValue(upMap)
	subRes2, err := sup.HandleRPC(M{"action": "submit", "request": reqAfterUpgrade})
	if err != nil || strVal(mapVal(subRes2["latest"])["state"]) != "verified" {
		t.Fatalf("expected submit to succeed across image upgrade without rebind, err=%v res=%+v", err, subRes2)
	}
}

func TestSupervisorClusterJoinWithoutNodeID(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")
	if err := os.WriteFile(cfgPath, []byte(`{"outbounds":[{"type":"direct","tag":"direct"}]}`), 0640); err != nil {
		t.Fatal(err)
	}
	var joinedPayload M
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/agent/join":
			_ = json.NewDecoder(r.Body).Decode(&joinedPayload)
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(M{"node_id": "auto_node_9f2a", "agent_token": "tok-joined-123456"})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	sup, err := NewSupervisor(SupervisorConfig{
		ControlURL: srv.URL,
		JoinToken:  strings.Repeat("j", 40),
		NodeName:   "Tokyo Edge",
		NodeRegion: "jp",
		StateDir:   filepath.Join(dir, "state"),
		ConfigPath: cfgPath,
		Version:    "1.14.4-sbctl.12",
		BuildID:    strings.Repeat("e", 64),
		Factory: func(raw []byte) (BoxInstance, context.CancelFunc, error) {
			tm := trafficcontrol.NewManager()
			st := sbctlstats.New(tm, sbctlstats.Options{NodeID: "node_auto_tls"})
			scope := adapter.NewScope(context.Background(), log.NewNOPFactory().Logger())
			_ = scope.Start(tm.Name(), tm, adapter.StartStateInitialize)
			_ = scope.Start(st.Name(), st, adapter.StartStateInitialize)
			return &fakeBox{inMgr: &fakeInboundMgr{items: map[string]adapter.Inbound{}}, stats: st, tm: tm, scope: scope}, func() {}, nil
		},
	})
	if err != nil {
		t.Fatalf("NewSupervisor with JoinToken only failed: %v", err)
	}
	if err := sup.ensureRegistered(context.Background()); err != nil {
		t.Fatalf("ensureRegistered via join failed: %v", err)
	}
	if sup.nodeID() != "auto_node_9f2a" || sup.token() != "tok-joined-123456" {
		t.Fatalf("unexpected assigned identity after join: id=%q tok=%q", sup.nodeID(), sup.token())
	}
	if strVal(joinedPayload["join_token"]) != strings.Repeat("j", 40) || strVal(joinedPayload["region"]) != "jp" {
		t.Fatalf("unexpected join payload sent to controller: %+v", joinedPayload)
	}
	credRaw, err := os.ReadFile(sup.agentCredPath())
	if err != nil || !strings.Contains(string(credRaw), "auto_node_9f2a") {
		t.Fatalf("expected persisted agent.json with assigned node_id, err=%v raw=%s", err, string(credRaw))
	}
}

func TestRPCInspectFallsBackToInboundTLSServerName(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")
	cfg := `{
		"inbounds": [
			{
				"type": "vless",
				"tag": "vless-tls",
				"listen": "::",
				"listen_port": 443,
				"users": [{"name": "alice", "uuid": "11111111-1111-1111-1111-111111111111"}],
				"tls": {"enabled": true, "server_name": "edge.example.com"}
			},
			{
				"type": "vless",
				"tag": "vless-reality",
				"listen": "::",
				"listen_port": 444,
				"users": [{"name": "charlie", "uuid": "22222222-2222-2222-2222-222222222222"}],
				"tls": {"enabled": true, "server_name": "www.microsoft.com", "reality": {"enabled": true, "handshake": {"server": "www.microsoft.com", "server_port": 443}}}
			},
			{
				"type": "hysteria2",
				"tag": "hy2-acme",
				"listen": "::",
				"listen_port": 8443,
				"users": [{"name": "bob", "password": "secret"}],
				"tls": {"enabled": true, "acme": {"domain": ["hy2.example.com"]}}
			}
		],
		"outbounds": [{"type": "direct", "tag": "direct"}]
	}`
	if err := os.WriteFile(cfgPath, []byte(cfg), 0o640); err != nil {
		t.Fatal(err)
	}
	sup, err := NewSupervisor(SupervisorConfig{
		ControlURL: "https://panel.example.com",
		NodeID:     "node_auto_tls",
		StateDir:   filepath.Join(dir, "state"),
		ConfigPath: cfgPath,
		Version:    "1.14.4-sbctl.12",
		BuildID:    strings.Repeat("a", 64),
		Factory: func(raw []byte) (BoxInstance, context.CancelFunc, error) {
			tm := trafficcontrol.NewManager()
			st := sbctlstats.New(tm, sbctlstats.Options{NodeID: "node_auto_tls"})
			scope := adapter.NewScope(context.Background(), log.NewNOPFactory().Logger())
			_ = scope.Start(tm.Name(), tm, adapter.StartStateInitialize)
			_ = scope.Start(st.Name(), st, adapter.StartStateInitialize)
			return &fakeBox{inMgr: &fakeInboundMgr{items: map[string]adapter.Inbound{}}, stats: st, tm: tm, scope: scope}, func() {}, nil
		},
	})
	if err != nil {
		t.Fatalf("NewSupervisor failed: %v", err)
	}
	if err := sup.StartInitial(); err != nil {
		t.Fatalf("StartInitial failed: %v", err)
	}
	defer sup.StopInstance()

	// Empty public_host on an unbound container must still discover both managed inbounds via TLS server_name / ACME domain.
	insp, err := sup.HandleRPC(M{"action": "inspect", "public_host": "", "server_name": ""})
	if err != nil {
		t.Fatalf("rpcInspect failed: %v", err)
	}
	if !boolVal(insp["can_adopt"]) {
		t.Fatalf("expected can_adopt=true, got %+v", insp)
	}
	var eps []Endpoint
	if err := json.Unmarshal(canonicalBytes(insp["endpoints"]), &eps); err != nil {
		t.Fatalf("unmarshal endpoints: %v", err)
	}
	if len(eps) != 2 {
		t.Fatalf("expected 2 discovered endpoints when public_host is empty, got %d: %+v", len(eps), eps)
	}
	gotByTag := map[string]string{}
	for _, ep := range eps {
		gotByTag[ep.Tag] = ep.Server
	}
	if gotByTag["vless-tls"] != "edge.example.com" || gotByTag["hy2-acme"] != "hy2.example.com" {
		t.Fatalf("unexpected fallback server hosts: %+v", gotByTag)
	}
	if _, leaked := gotByTag["vless-reality"]; leaked {
		t.Fatalf("reality inbound must NOT use masquerade server_name as server host: %+v", gotByTag)
	}

	// Follow-up rpcConfigure with empty inspection.public_host must NOT fail with INSPECTION_CHANGED.
	cfgRes, err := sup.HandleRPC(M{
		"action":     "configure",
		"node_id":    "node_auto_tls",
		"request_id": "njob_auto_tls_01",
		"inspection": insp,
	})
	if err != nil || !boolVal(cfgRes["ready"]) {
		t.Fatalf("rpcConfigure failed for empty public_host multi-SNI adopt: err=%v res=%+v", err, cfgRes)
	}
	var cfgEps []Endpoint
	if err := json.Unmarshal(canonicalBytes(cfgRes["endpoints"]), &cfgEps); err != nil {
		t.Fatalf("unmarshal configured endpoints: %v", err)
	}
	if len(cfgEps) != 2 {
		t.Fatalf("expected 2 configured endpoints, got %d: %+v", len(cfgEps), cfgEps)
	}
}

func TestAutoAdoptHandlesEmptyTagUnsupportedProtocolsAndIPv6AnyTLS(t *testing.T) {
	dir := t.TempDir()
	// Generate a self-signed certificate with DNSName to verify cert SAN SNI extraction.
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "cert-auto.example.com"},
		DNSNames:     []string{"cert-auto.example.com"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	certPath := filepath.Join(dir, "fullchain.pem")
	if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}

	cfgPath := filepath.Join(dir, "config.json")
	cfg := `{
		"inbounds": [
			{
				"type": "anytls",
				"listen": "::",
				"listen_port": 443,
				"users": [{"name": "local_u", "password": "secret"}],
				"tls": {"enabled": true}
			},
			{
				"type": "hysteria2",
				"tag": "hy2-cert",
				"listen": "::",
				"listen_port": 8443,
				"users": [{"name": "bob", "password": "secret"}],
				"tls": {"enabled": true, "certificate_path": ` + string(canonicalBytes(certPath)) + `}
			},
			{"type": "socks", "tag": "local-socks", "listen": "127.0.0.1", "listen_port": 1080},
			{"type": "http", "tag": "local-http", "listen": "127.0.0.1", "listen_port": 8080},
			{"type": "shadowtls", "tag": "stls-in", "listen": "::", "listen_port": 9443, "version": 3, "users": [{"name": "u1", "password": "p1"}]}
		],
		"outbounds": [{"type": "direct", "tag": "direct"}]
	}`
	if err := os.WriteFile(cfgPath, []byte(cfg), 0o640); err != nil {
		t.Fatal(err)
	}
	sup, err := NewSupervisor(SupervisorConfig{
		ControlURL: "https://panel.example.com",
		NodeID:     "node_v6_dirty",
		StateDir:   filepath.Join(dir, "state"),
		ConfigPath: cfgPath,
		Version:    "1.14.4-sbctl.13",
		BuildID:    strings.Repeat("b", 64),
		Factory: func(raw []byte) (BoxInstance, context.CancelFunc, error) {
			tm := trafficcontrol.NewManager()
			st := sbctlstats.New(tm, sbctlstats.Options{NodeID: "node_v6_dirty"})
			scope := adapter.NewScope(context.Background(), log.NewNOPFactory().Logger())
			_ = scope.Start(tm.Name(), tm, adapter.StartStateInitialize)
			_ = scope.Start(st.Name(), st, adapter.StartStateInitialize)
			return &fakeBox{inMgr: &fakeInboundMgr{items: map[string]adapter.Inbound{}}, stats: st, tm: tm, scope: scope}, func() {}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := sup.StartInitial(); err != nil {
		t.Fatal(err)
	}
	defer sup.StopInstance()

	// Simulate polluted state from an older release containing an empty tag + unsupported socks entry.
	sup.state.NodeID = "node_v6_dirty"
	sup.state.TemplateHash = strings.Repeat("1", 64)
	sup.state.Endpoints = []Endpoint{
		{Protocol: "anytls", Tag: "", Server: "2400:6180:0:d0::123:4567", Port: 443, SNI: "2400:6180:0:d0::123:4567"},
		{Protocol: "socks", Tag: "local-socks", Server: "2400:6180:0:d0::123:4567", Port: 1080},
	}

	insp, err := sup.HandleRPC(M{"action": "inspect", "public_host": "2400:6180:0:d0::123:4567", "server_name": ""})
	if err != nil {
		t.Fatalf("rpcInspect failed: %v", err)
	}
	var eps []Endpoint
	if err := json.Unmarshal(canonicalBytes(insp["endpoints"]), &eps); err != nil {
		t.Fatal(err)
	}
	if len(eps) != 2 {
		t.Fatalf("expected exactly 2 controller-supported endpoints (anytls + hy2-cert), got %d: %+v", len(eps), eps)
	}
	byProto := map[string]Endpoint{}
	for _, ep := range eps {
		byProto[ep.Protocol] = ep
	}
	anyEp, ok := byProto["anytls"]
	if !ok {
		t.Fatalf("missing anytls endpoint: %+v", eps)
	}
	if anyEp.Tag != "sbctl-in-anytls-443" {
		t.Fatalf("expected deterministic non-empty tag sbctl-in-anytls-443, got %q", anyEp.Tag)
	}
	if anyEp.SNI != "" {
		t.Fatalf("IPv6 server must NEVER be copied into SNI, got %q", anyEp.SNI)
	}
	for _, a := range anyEp.ALPN {
		if a == "h3" {
			t.Fatalf("anytls must not default ALPN to h3, got %v", anyEp.ALPN)
		}
	}
	hyEp, ok := byProto["hysteria2"]
	if !ok || hyEp.SNI != "cert-auto.example.com" {
		t.Fatalf("expected hysteria2 SNI extracted from certificate_path, got %+v", hyEp)
	}

	cfgRes, err := sup.HandleRPC(M{
		"action":     "configure",
		"node_id":    "node_v6_dirty",
		"request_id": "njob_v6_dirty_01",
		"inspection": insp,
	})
	if err != nil || !boolVal(cfgRes["ready"]) {
		t.Fatalf("rpcConfigure failed: err=%v res=%+v", err, cfgRes)
	}
	if len(sup.state.Endpoints) != 2 {
		t.Fatalf("expected clean state.Endpoints of len 2, got %+v", sup.state.Endpoints)
	}
	for _, ep := range sup.state.Endpoints {
		if ep.Tag == "" || ep.Protocol == "socks" || ep.Protocol == "http" || ep.Protocol == "shadowtls" || strings.Contains(ep.SNI, ":") {
			t.Fatalf("polluted endpoint remained in state: %+v", ep)
		}
	}
}

func TestCertExtractionSkipsIntermediateCAAndSupportsInlineArray(t *testing.T) {
	// 1. Wildcard leaf certificate + Intermediate CA with CN="R10" (Let's Encrypt style fullchain)
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTpl := &x509.Certificate{
		SerialNumber:          big.NewInt(10),
		Subject:               pkix.Name{CommonName: "R10"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTpl, caTpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	leafTpl := &x509.Certificate{
		SerialNumber: big.NewInt(11),
		Subject:      pkix.Name{CommonName: "*.example.org"},
		DNSNames:     []string{"*.example.org"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTpl, caTpl, &leafKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	fullchain := append(
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER}),
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})...,
	)
	if got := extractCertDNSName(M{"certificate": string(fullchain)}); got != "" {
		t.Fatalf("wildcard fullchain must NEVER fall back to intermediate CA CN (e.g. R10), got %q", got)
	}
	if isValidSNIDomain("R10") || isValidSNIDomain(".example.com") || isValidSNIDomain("a..b.com") {
		t.Fatalf("invalid SNI hostnames must be rejected")
	}

	// 2. Inline certificate stored as []string / []any array of PEM lines
	concreteTpl := &x509.Certificate{
		SerialNumber: big.NewInt(12),
		DNSNames:     []string{"inline-edge.example.com"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
	}
	concreteDER, err := x509.CreateCertificate(rand.Reader, concreteTpl, concreteTpl, &leafKey.PublicKey, leafKey)
	if err != nil {
		t.Fatal(err)
	}
	concretePEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: concreteDER}))
	lines := strings.Split(strings.TrimSpace(concretePEM), "\n")
	anyLines := make([]any, 0, len(lines))
	for _, line := range lines {
		anyLines = append(anyLines, line)
	}
	if got := extractTLSFallbackHost(M{"enabled": true, "certificate": anyLines}); got != "inline-edge.example.com" {
		t.Fatalf("expected inline []any PEM certificate SNI inline-edge.example.com, got %q", got)
	}
}
