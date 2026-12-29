package sbctlagent

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/sbctlstats"
	"github.com/sagernet/sing-box/common/trafficcontrol"
	"github.com/sagernet/sing-box/log"
	"golang.org/x/crypto/curve25519"
)

func TestProtocolMatrixSevenProtocolsAndManagedUserStats(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")
	stateDir := filepath.Join(dir, "state")

	priv := make([]byte, 32)
	if _, err := rand.Read(priv); err != nil {
		t.Fatal(err)
	}
	privB64 := base64.RawURLEncoding.EncodeToString(priv)
	wantPubBytes, err := curve25519.X25519(priv, curve25519.Basepoint)
	if err != nil {
		t.Fatal(err)
	}
	wantPub := base64.RawURLEncoding.EncodeToString(wantPubBytes)
	ssServerKey := base64.StdEncoding.EncodeToString(make([]byte, 16))
	ssUserKey := base64.StdEncoding.EncodeToString(make([]byte, 16))

	initialCfg := canonicalBytes(M{
		"inbounds": []M{
			{"type": "anytls", "tag": "anytls-in", "listen": "::", "listen_port": 443, "tls": M{"enabled": true, "server_name": "any.example.com"}, "users": []M{}},
			{"type": "tuic", "tag": "tuic-in", "listen": "::", "listen_port": 8443, "tls": M{"enabled": true, "server_name": "tuic.example.com", "alpn": []string{"h3"}}, "users": []M{}},
			{"type": "vless", "tag": "vless-reality", "listen": "::", "listen_port": 9443, "users": []M{{"name": "local_vless", "uuid": "11111111-1111-1111-1111-111111111111", "flow": "xtls-rprx-vision"}}, "tls": M{"enabled": true, "server_name": "www.icloud.com", "reality": M{"enabled": true, "handshake": M{"server": "www.icloud.com", "server_port": 443}, "private_key": privB64, "short_id": []string{"01ab"}}}},
			{"type": "vmess", "tag": "vmess-ws", "listen": "::", "listen_port": 10443, "tls": M{"enabled": true, "server_name": "vm.example.com"}, "transport": M{"type": "ws", "path": "/vmws", "headers": M{"Host": "cdn.example.com"}}, "users": []M{}},
			{"type": "trojan", "tag": "trojan-in", "listen": "::", "listen_port": 11443, "tls": M{"enabled": true, "server_name": "tr.example.com"}, "users": []M{}},
			{"type": "hysteria2", "tag": "hy2-in", "listen": "::", "listen_port": 12443, "up_mbps": 100, "down_mbps": 200, "obfs": M{"type": "salamander", "password": "obfs-secret"}, "tls": M{"enabled": true, "server_name": "hy2.example.com"}, "users": []M{}},
			{"type": "shadowsocks", "tag": "ss-2022", "listen": "::", "listen_port": 13443, "method": "2022-blake3-aes-128-gcm", "password": ssServerKey, "users": []M{}},
		},
		"outbounds": []M{{"type": "direct", "tag": "direct"}},
	})
	if err := os.WriteFile(cfgPath, append(initialCfg, '\n'), 0640); err != nil {
		t.Fatal(err)
	}

	var curBox *fakeBox
	factory := func(raw []byte) (BoxInstance, context.CancelFunc, error) {
		tm := trafficcontrol.NewManager()
		st := sbctlstats.New(tm, sbctlstats.Options{NodeID: "node_hk"})
		scope := adapter.NewScope(context.Background(), log.NewNOPFactory().Logger())
		_ = scope.Start(tm.Name(), tm, adapter.StartStateInitialize)
		_ = scope.Start(st.Name(), st, adapter.StartStateInitialize)
		curBox = &fakeBox{inMgr: &fakeInboundMgr{items: map[string]adapter.Inbound{}}, stats: st, tm: tm, scope: scope}
		return curBox, func() {}, nil
	}

	buildID := sha256Hex([]byte("matrix-build"))
	sup, err := NewSupervisor(SupervisorConfig{
		NodeID:     "node_hk",
		StateDir:   stateDir,
		ConfigPath: cfgPath,
		Version:    "1.14.4-sbctl.2",
		BuildID:    buildID,
		Factory:    factory,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := sup.StartInitial(); err != nil {
		t.Fatal(err)
	}
	defer sup.StopInstance()

	insp, err := sup.HandleRPC(M{"action": "inspect", "public_host": "hk.example.com", "server_name": ""})
	if err != nil {
		t.Fatalf("inspect failed: %v", err)
	}
	var eps []Endpoint
	if err := json.Unmarshal(canonicalBytes(insp["endpoints"]), &eps); err != nil {
		t.Fatal(err)
	}
	if len(eps) != 7 {
		t.Fatalf("expected 7 endpoints, got %d (%+v)", len(eps), eps)
	}
	byProto := map[string]Endpoint{}
	for _, ep := range eps {
		byProto[ep.Protocol] = ep
	}
	if byProto["vless"].RealityPublicKey != wantPub || byProto["vless"].RealityShortID != "01ab" || byProto["vless"].Flow != "xtls-rprx-vision" {
		t.Fatalf("unexpected vless reality endpoint: %+v", byProto["vless"])
	}
	if strings.Contains(string(canonicalBytes(eps)), privB64) {
		t.Fatal("reality private key leaked into endpoints")
	}
	if byProto["vmess"].TransportType != "ws" || byProto["vmess"].TransportPath != "/vmws" || byProto["vmess"].TransportHost != "cdn.example.com" {
		t.Fatalf("unexpected vmess transport endpoint: %+v", byProto["vmess"])
	}
	if byProto["hysteria2"].ObfsType != "salamander" || byProto["hysteria2"].ObfsPassword != "obfs-secret" || byProto["hysteria2"].UpMbps != 100 || byProto["hysteria2"].DownMbps != 200 {
		t.Fatalf("unexpected hy2 endpoint: %+v", byProto["hysteria2"])
	}
	if byProto["shadowsocks"].Method != "2022-blake3-aes-128-gcm" || byProto["shadowsocks"].ServerPassword != ssServerKey {
		t.Fatalf("unexpected ss2022 endpoint: %+v", byProto["shadowsocks"])
	}

	cfgRes, err := sup.HandleRPC(M{"action": "configure", "node_id": "node_hk", "request_id": "njob_cfg01", "inspection": insp})
	if err != nil || !boolVal(cfgRes["ready"]) {
		t.Fatalf("configure failed: %v %+v", err, cfgRes)
	}

	uuidVLESS := "22222222-2222-2222-2222-222222222222"
	uuidVMess := "33333333-3333-3333-3333-333333333333"
	uuidTUIC := "44444444-4444-4444-4444-444444444444"
	req := NodeRequest{
		SchemaVersion: 1,
		NodeID:        "node_hk",
		RequestID:     "req_matrix01",
		NodeRevision:  1,
		TemplateHash:  strVal(cfgRes["template_hash"]),
		EngineBuildID: buildID,
		Users: []Credential{
			{UserID: "usr_alice", Protocol: "anytls", CredentialID: "cred_1", Generation: 1, Password: "any_pw_123456789012", InboundID: byProto["anytls"].InboundID},
			{UserID: "usr_alice", Protocol: "tuic", CredentialID: "cred_2", Generation: 1, Password: "tuic_pw_12345678901", UUID: &uuidTUIC, InboundID: byProto["tuic"].InboundID},
			{UserID: "usr_alice", Protocol: "vless", CredentialID: "cred_3", Generation: 1, UUID: &uuidVLESS, InboundID: byProto["vless"].InboundID},
			{UserID: "usr_alice", Protocol: "vmess", CredentialID: "cred_4", Generation: 1, UUID: &uuidVMess, InboundID: byProto["vmess"].InboundID},
			{UserID: "usr_alice", Protocol: "trojan", CredentialID: "cred_5", Generation: 1, Password: "trojan_pw_1234567890", InboundID: byProto["trojan"].InboundID},
			{UserID: "usr_alice", Protocol: "hysteria2", CredentialID: "cred_6", Generation: 1, Password: "hy2_pw_1234567890123", InboundID: byProto["hysteria2"].InboundID},
			{UserID: "usr_alice", Protocol: "shadowsocks", CredentialID: "cred_7", Generation: 1, Password: ssUserKey, InboundID: byProto["shadowsocks"].InboundID},
		},
		Revoked: []string{},
	}
	reqMap, _ := decodeObject(canonicalBytes(req))
	delete(reqMap, "payload_hash")
	req.PayloadHash = digestValue(reqMap)

	subRes, err := sup.HandleRPC(M{"action": "submit", "request": req})
	if err != nil || strVal(mapVal(subRes["latest"])["state"]) != "verified" {
		t.Fatalf("submit failed: err=%v res=%+v", err, subRes)
	}

	_, diskCfg, err := sup.readDiskConfig()
	if err != nil {
		t.Fatal(err)
	}
	vlessIn := findInboundByTag(diskCfg, "vless-reality")
	if len(sliceVal(vlessIn["users"])) != 2 {
		t.Fatalf("expected preserved local user + usr_alice on vless, got %+v", vlessIn["users"])
	}
	var aliceVLESS M
	for _, ru := range sliceVal(vlessIn["users"]) {
		m := mapVal(ru)
		if strVal(m["name"]) == "usr_alice" {
			aliceVLESS = m
		}
	}
	if strVal(aliceVLESS["uuid"]) != uuidVLESS || strVal(aliceVLESS["flow"]) != "xtls-rprx-vision" || aliceVLESS["password"] != nil {
		t.Fatalf("unexpected rendered vless user: %+v", aliceVLESS)
	}
	vmessIn := findInboundByTag(diskCfg, "vmess-ws")
	aliceVMess := mapVal(sliceVal(vmessIn["users"])[0])
	if strVal(aliceVMess["uuid"]) != uuidVMess || intVal(aliceVMess["alterId"]) != 0 || aliceVMess["password"] != nil {
		t.Fatalf("unexpected rendered vmess user: %+v", aliceVMess)
	}
	ssIn := findInboundByTag(diskCfg, "ss-2022")
	if strVal(ssIn["password"]) != ssServerKey || strVal(mapVal(sliceVal(ssIn["users"])[0])["password"]) != ssUserKey {
		t.Fatalf("unexpected rendered ss-2022 inbound: %+v", ssIn)
	}

	// Verify ManagedUsers and LocalUsers are tracked separately without mixing.
	out := noopOutbound{}
	routeTraffic := func(inboundTag, user, payload string) {
		c1, s1 := net.Pipe()
		tr := curBox.tm.RoutedConnection(context.Background(), s1, adapter.InboundContext{
			Inbound: inboundTag, User: user, OutboundChain: []adapter.Outbound{out},
		}, nil, out)
		go func() { _, _ = c1.Write([]byte(payload)); _ = c1.Close() }()
		_, _ = tr.Read(make([]byte, 64))
		_ = tr.Close()
	}
	routeTraffic("vless-reality", "usr_alice", "managed-14byte")
	routeTraffic("vless-reality", "local_vless", "local-9b")
	routeTraffic("anytls-in", "sys_probe", "probe")

	sup.rpcMu.Lock()
	err = sup.flushStatsLocked(false)
	sup.rpcMu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	snap, ok := sup.ledger.Snapshot()
	if !ok {
		t.Fatal("expected snapshot")
	}
	if len(snap.LocalUsers) != 1 || snap.LocalUsers[0].Name != "local_vless" || snap.LocalUsers[0].Upload != "8" {
		t.Fatalf("expected isolated local_users=[local_vless:8], got %+v", snap.LocalUsers)
	}
	if len(snap.ManagedUsers) != 1 || snap.ManagedUsers[0].Name != "usr_alice" || snap.ManagedUsers[0].Upload != "14" {
		t.Fatalf("expected isolated managed_users=[usr_alice:14], got %+v", snap.ManagedUsers)
	}

	// Test creating a new vless inbound via protocol_change and adding it to managed endpoints.
	cat := sup.buildCatalogLocked(diskCfg)
	_, err = sup.HandleRPC(M{
		"action":     "protocol_change",
		"request_id": "njob_proto01",
		"change": M{
			"action":            "create",
			"base_hash":         cat["hash"],
			"tag":               "vless-reality-2",
			"source_tag":        "vless-reality",
			"listen":            "::",
			"port":              19443,
			"username":          "local_new",
			"uuid":              "55555555-5555-5555-5555-555555555555",
			"subscription_host": "hk2.example.com",
		},
	})
	if err != nil {
		t.Fatalf("protocol_change create failed: %v", err)
	}
	if len(sup.state.Endpoints) != 8 {
		t.Fatalf("expected 8 managed endpoints after create, got %d", len(sup.state.Endpoints))
	}
	advertised, err := sup.HandleRPC(M{"action": "protocols", "include_features": true})
	if err != nil || !boolVal(advertised["supports_presets"]) {
		t.Fatal(advertised, err)
	}
	presetRequest := M{"action": "protocol_change", "request_id": "njob_preset01", "change": M{"action": "create", "base_hash": advertised["hash"], "tag": "vmess-fresh", "listen": "::", "port": 19447, "username": "local_guest", "uuid": "55555555-5555-5555-5555-555555555555", "preset": M{"kind": "vmess", "ws_path": "/test"}}}
	for range 2 {
		if _, err = sup.HandleRPC(presetRequest); err != nil {
			t.Fatal(err)
		}
	}
	_, fresh, err := sup.readDiskConfig()
	entry := findInboundByTag(fresh, "vmess-fresh")
	if err != nil || strVal(mapVal(entry["transport"])["path"]) != "/test" {
		t.Fatal(err, entry)
	}

}
