package sbctlagent

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

func TestDiscoveryIndexesWithoutReloadOrUserChanges(t *testing.T) {
	dir := t.TempDir()
	raw := []byte(`{"inbounds":[{"type":"vmess","tag":"one","listen_port":1010,"users":[{"name":"local"}]},{"type":"direct","tag":"direct","listen_port":1011},{"type":"tuic","tag":"two","listen_port":2020,"tls":{"enabled":true,"server_name":"two.example.test"}}]}`)
	s := &Supervisor{stateDir: dir, configPath: filepath.Join(dir, "config.json"), activeRaw: raw, instance: &fakeBox{}}
	s.state.TemplateHash = sha256Hex(raw)
	s.state.NodeID = "node_test"
	s.state.DisabledInboundIDs = map[string]string{"one": "inb_original"}
	for _, p := range []string{s.configPath, s.templatePath()} {
		if err := os.WriteFile(p, raw, 0600); err != nil {
			t.Fatal(err)
		}
	}
	cfg, _ := decodeObject(raw)
	plan := M{"semantic_hash": "stale", "template_hash": s.state.TemplateHash, "tags": []any{"one", "two", "direct"}, "server": "edge.example.test"}
	req := M{"action": "protocols", "discovery": plan, "include_features": true}
	if _, err := s.HandleRPC(req); err == nil || len(s.state.Endpoints) != 0 {
		t.Fatal("stale snapshot accepted")
	}
	plan["semantic_hash"] = digestValue(cfg)
	for range 2 {
		cat, err := s.HandleRPC(req)
		if err != nil {
			t.Fatal(err)
		}
		if len(s.state.Endpoints) != 2 || s.state.Endpoints[0].InboundID != "inb_original" || s.state.Endpoints[1].SNI != "two.example.test" || !boolVal(cat["supports_presets"]) {
			t.Fatalf("unexpected bindings: %+v", s.state.Endpoints)
		}
	}
	for _, p := range []string{s.configPath, s.templatePath()} {
		if b, err := os.ReadFile(p); err != nil || !bytes.Equal(b, raw) {
			t.Fatal("rewrote node files")
		}
	}
	if b, err := os.ReadFile(s.statePath()); err != nil || !bytes.Contains(b, []byte("inb_original")) {
		t.Fatal("binding metadata not persisted")
	}
}
