package sbctlagent

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/sbctlstats"
	"github.com/sagernet/sing-box/common/trafficcontrol"
	"github.com/sagernet/sing-box/log"
)

func TestRPCOutboundChangeCreateRawAndACMEStatus(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")
	stateDir := filepath.Join(dir, "state")
	acmeDir := filepath.Join(dir, "acme")
	if err := os.MkdirAll(acmeDir, 0755); err != nil {
		t.Fatal(err)
	}

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "acme.example.com"},
		DNSNames:     []string{"acme.example.com"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(60 * 24 * time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	if err := os.WriteFile(filepath.Join(acmeDir, "acme.example.com.crt"), certPEM, 0644); err != nil {
		t.Fatal(err)
	}

	initialCfg := M{
		"inbounds": []any{
			M{
				"type": "anytls", "tag": "anytls-in", "listen": "::", "listen_port": 443,
				"tls":   M{"enabled": true, "server_name": "acme.example.com", "acme": M{"domain": []string{"acme.example.com"}, "data_directory": acmeDir}},
				"users": []any{},
			},
		},
		"outbounds": []any{
			M{"type": "direct", "tag": "direct"},
			M{"type": "block", "tag": "block"},
		},
		"route": M{"final": "direct"},
	}
	rawBytes := append(canonicalBytes(initialCfg), '\n')
	if err := os.WriteFile(cfgPath, rawBytes, 0600); err != nil {
		t.Fatal(err)
	}

	factory := func(raw []byte) (BoxInstance, context.CancelFunc, error) {
		tm := trafficcontrol.NewManager()
		st := sbctlstats.New(tm, sbctlstats.Options{NodeID: "node_v10"})
		scope := adapter.NewScope(context.Background(), log.NewNOPFactory().Logger())
		_ = scope.Start(tm.Name(), tm, adapter.StartStateInitialize)
		_ = scope.Start(st.Name(), st, adapter.StartStateInitialize)
		fb := &fakeBox{inMgr: &fakeInboundMgr{items: map[string]adapter.Inbound{}}, stats: st, tm: tm, scope: scope}
		_, cancel := context.WithCancel(context.Background())
		return fb, cancel, nil
	}

	sup, err := NewSupervisor(SupervisorConfig{
		ControlURL:       "https://control.example.invalid",
		NodeID:           "node_v10",
		RegistrationCode: "reg_12345678901234567890123456789012",
		StateDir:         stateDir,
		ConfigPath:       cfgPath,
		Version:          "1.14.4-sbctl.10",
		BuildID:          sha256Hex([]byte("test-engine")),
		Factory:          factory,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := sup.StartInitial(); err != nil {
		t.Fatal(err)
	}
	if err := atomicWriteFile(sup.templatePath(), rawBytes, 0600); err != nil {
		t.Fatal(err)
	}

	// 1. Test outbound_change upsert & delete
	view, err := sup.HandleRPC(M{"action": "config"})
	if err != nil {
		t.Fatalf("config view failed: %v", err)
	}
	if _, err := sup.HandleRPC(M{
		"action":     "outbound_change",
		"request_id": "req-ob-1",
		"change": M{
			"action":    "upsert",
			"base_hash": strVal(view["hash"]),
			"tag":       "relay-us",
			"outbound":  M{"type": "socks", "tag": "relay-us", "server": "198.51.100.5", "server_port": 1080},
		},
	}); err != nil {
		t.Fatalf("outbound_change upsert failed: %v", err)
	}

	view2, _ := sup.HandleRPC(M{"action": "config"})
	foundRelay := false
	for _, ob := range view2["outbounds"].([]M) {
		if strVal(ob["tag"]) == "relay-us" {
			foundRelay = true
		}
	}
	if !foundRelay {
		t.Fatalf("expected relay-us in outbounds, got %#v", view2["outbounds"])
	}

	if _, err := sup.HandleRPC(M{
		"action":     "outbound_change",
		"request_id": "req-ob-bad",
		"change":     M{"action": "delete", "base_hash": strVal(view2["hash"]), "tag": "direct"},
	}); err == nil {
		t.Fatalf("expected error deleting built-in direct outbound")
	}

	if _, err := sup.HandleRPC(M{
		"action":     "outbound_change",
		"request_id": "req-ob-2",
		"change":     M{"action": "delete", "base_hash": strVal(view2["hash"]), "tag": "relay-us"},
	}); err != nil {
		t.Fatalf("outbound_change delete failed: %v", err)
	}

	// 2. Test protocol_change create_raw (socks5)
	protos, err := sup.HandleRPC(M{"action": "protocols"})
	if err != nil {
		t.Fatalf("protocols failed: %v", err)
	}
	if _, err := sup.HandleRPC(M{
		"action":     "protocol_change",
		"request_id": "req-raw-1",
		"change": M{
			"action":            "create_raw",
			"base_hash":         strVal(protos["hash"]),
			"tag":               "socks-relay-in",
			"subscription_host": "acme.example.com",
			"raw_inbound": M{
				"type": "socks", "tag": "socks-relay-in", "listen": "::", "listen_port": 10808,
			},
		},
	}); err != nil {
		t.Fatalf("create_raw failed: %v", err)
	}

	// 3. Test ACME certificate status in host_metrics
	metrics, err := sup.HandleRPC(M{"action": "host_metrics"})
	if err != nil {
		t.Fatalf("host_metrics failed: %v", err)
	}
	acmeList, _ := metrics["acme_status"].([]M)
	if len(acmeList) != 1 || strVal(acmeList[0]["status"]) != "valid" {
		t.Fatalf("expected valid ACME status, got %#v", metrics["acme_status"])
	}
}
