package sbctlagent

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"testing"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/sbctlstats"
	"github.com/sagernet/sing-box/common/trafficcontrol"
	"github.com/sagernet/sing-box/log"
)

func TestLegacyConnectionQueueMigration(t *testing.T) {
	cases := []struct {
		name        string
		queue       string
		after, next int64
		count       int
		gap         bool
	}{
		{"acknowledged", "null", 3, 3, 0, false},
		{"pending", `[{"seq":3,"item":{"id":"c3"}}]`, 2, 3, 1, false},
		{"missing queue", "", 0, 3, 0, true},
		{"lost tail", `[{"seq":2,"item":{"id":"c2"}}]`, 1, 3, 1, true},
		{"queue persisted first", `[{"seq":3,"item":{"id":"c3"}},{"seq":4,"item":{"id":"c4"}}]`, 2, 4, 2, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.WriteFile(filepath.Join(dir, "ledger.json"), []byte(`{"ledger_id":"old","node_id":"node_hk","conn_next_seq":3}`), 0600); err != nil {
				t.Fatal(err)
			}
			if tc.queue != "" {
				if err := os.WriteFile(filepath.Join(dir, "connections.json"), []byte(tc.queue), 0600); err != nil {
					t.Fatal(err)
				}
			}
			for range 2 {
				l, err := OpenLedger(dir, "node_hk")
				if err != nil {
					t.Fatal(err)
				}
				after, items, next, gap, more := l.pendingConnectionPage(128)
				if l.data.LedgerID != "old" || after != tc.after || next != tc.next || len(items) != tc.count || gap != tc.gap || more {
					t.Fatalf("ledger=%s after=%d next=%d count=%d gap=%t more=%t", l.data.LedgerID, after, next, len(items), gap, more)
				}
			}
		})
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "ledger.json"), []byte(`{"ledger_id":"old"}`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "connections.json"), []byte(`[{`), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenLedger(dir, "node_hk"); err == nil {
		t.Fatal("corrupt legacy spool silently accepted")
	}
}

func TestSampleAndAckRetryAfterWriteFailure(t *testing.T) {
	dir := t.TempDir()
	ledger, err := OpenLedger(dir, "node_hk")
	if err != nil {
		t.Fatal(err)
	}
	mgr := trafficcontrol.NewManager()
	service := sbctlstats.New(mgr, sbctlstats.Options{NodeID: "node_hk"})
	scope := adapter.NewScope(context.Background(), log.NewNOPFactory().Logger())
	defer scope.Close()
	if err := scope.Start(mgr.Name(), mgr, adapter.StartStateInitialize); err != nil {
		t.Fatal(err)
	}
	if err := scope.Start(service.Name(), service, adapter.StartStateInitialize); err != nil {
		t.Fatal(err)
	}
	peer, conn := net.Pipe()
	out := noopOutbound{}
	tr := mgr.RoutedConnection(context.Background(), conn, adapter.InboundContext{Inbound: "entry", OutboundChain: []adapter.Outbound{out}}, nil, out)
	go func() { _, _ = peer.Write([]byte("data")); peer.Close() }()
	if n, err := tr.Read(make([]byte, 4)); n != 4 || err != nil {
		t.Fatal(n, err)
	}
	if err := tr.Close(); err != nil {
		t.Fatal(err)
	}
	manifest := ManifestSpec{Inbounds: []InboundSpec{{Tag: "entry", Protocol: "anytls"}}, TotalInbounds: 1}
	path := ledger.path
	ledger.path = dir // Rename onto a directory fails even as root.
	if err := ledger.IngestStats(service, "hash", manifest, false); err == nil {
		t.Fatal("write failure hidden")
	}
	if _, ok := ledger.Snapshot(); ok {
		t.Fatal("uncommitted sample visible")
	}
	ledger.path = path
	if err := ledger.IngestStats(service, "hash", manifest, false); err != nil {
		t.Fatal(err)
	}
	check := func(l *DurableLedger, wantAfter int64) {
		t.Helper()
		after, items, next, gap, _ := l.pendingConnectionPage(128)
		snap, ok := l.Snapshot()
		if after != wantAfter || next != 1 || int64(len(items)) != 1-wantAfter || gap || !ok || snap.ConnectionSeq != 1 || len(snap.Inbounds) != 1 || snap.Inbounds[0].Upload != "4" {
			t.Fatalf("after=%d next=%d count=%d gap=%t snapshot=%+v", after, next, len(items), gap, snap)
		}
	}
	check(ledger, 0)
	ledger.path = dir
	if err := ledger.AckConnections(1); err == nil {
		t.Fatal("ack disk failure hidden")
	}
	check(ledger, 0)
	ledger, err = OpenLedger(dir, "node_hk")
	if err != nil {
		t.Fatal(err)
	}
	check(ledger, 0)
	if err := ledger.AckConnections(1); err != nil {
		t.Fatal(err)
	}
	if err := ledger.AckConnections(1); err != nil {
		t.Fatal(err)
	}
	ledger, err = OpenLedger(dir, "node_hk")
	if err != nil {
		t.Fatal(err)
	}
	check(ledger, 1)
	if err := ledger.AckConnections(2); err == nil {
		t.Fatal("out-of-range acknowledgement accepted")
	}
	// One more completed connection than the offline buffer can retain.
	d := ledger.data
	d.Pending = make([]queuedConn, maxQueuedConnections+1)
	for i := range d.Pending {
		d.ConnNextSeq++
		d.Pending[i] = queuedConn{Seq: d.ConnNextSeq, Item: TrafficConnection{ID: fmt.Sprint(d.ConnNextSeq)}}
	}
	if err := ledger.commit(d); err != nil {
		t.Fatal(err)
	}
	if err := ledger.IngestStats(service, "hash", manifest, false); err != nil {
		t.Fatal(err)
	}
	ledger, err = OpenLedger(dir, "node_hk")
	if err != nil {
		t.Fatal(err)
	}
	after, _, next, gap, more := ledger.pendingConnectionPage(1)
	if after != 1 || next != 3 || !gap || !more || len(ledger.data.Pending) != maxQueuedConnections {
		t.Fatalf("after=%d next=%d gap=%t more=%t", after, next, gap, more)
	}
}

type runningOnly struct{}

func (runningOnly) Close() error                    { return nil }
func (runningOnly) Inbound() adapter.InboundManager { return nil }
func (runningOnly) SBCTLStats() *sbctlstats.Service { return nil }

func TestReloadRecoveryReportsActualRuntime(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")
	initial := []byte(`{"outbounds":[]}`)
	if err := os.WriteFile(path, initial, 0640); err != nil {
		t.Fatal(err)
	}
	var failOriginal bool
	factory := func(raw []byte) (BoxInstance, context.CancelFunc, error) {
		if failOriginal || string(raw) != string(initial) {
			return nil, nil, errors.New("start failure")
		}
		return runningOnly{}, func() {}, nil
	}
	s, err := NewSupervisor(SupervisorConfig{StateDir: dir, ConfigPath: path, NodeID: "node_hk", BuildID: "test", Factory: factory})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.StartInitial(); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"desired_image", "desired_container"} {
		_, err := s.HandleRPC(M{"action": "configure", key: "changed"})
		expectRPCCode(t, err, "COMPOSE_CHANGE_REQUIRED")
	}
	expectRPCCode(t, s.applyNewConfigBytes([]byte(`{"invalid":1}`)), "PREFLIGHT_FAILED")
	if !s.isRunning() || s.activeConfigHash() != sha256Hex(initial) {
		t.Fatal("rollback did not restore runtime")
	}
	failOriginal = true
	expectRPCCode(t, s.applyNewConfigBytes([]byte(`{"invalid":2}`)), "ROLLBACK_FAILED")
	if s.isRunning() || s.activeConfigHash() != "" || s.activeEpoch() != "" {
		t.Fatal("failed rollback reported stale instance")
	}
	disk, err := os.ReadFile(path)
	if err != nil || string(disk) != string(initial) {
		t.Fatal(string(disk), err)
	}
}

func expectRPCCode(t *testing.T, err error, code string) {
	t.Helper()
	var fault *RPCFault
	if !errors.As(err, &fault) || fault.Code != code {
		t.Fatalf("want %s, got %v", code, err)
	}
}

type managedRuntime struct {
	runningOnly
	manager *fakeInboundMgr
}

func (r managedRuntime) Inbound() adapter.InboundManager { return r.manager }

func TestMixedNodeReloadsOnlyWhenTUICCredentialsChange(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")
	user := func(name, pass string) M { return M{"name": name, "password": pass} }
	first, second := user("first", "one"), user("second", "two")
	config := func(anyTLSUsers, tuicUsers []M) []byte {
		return canonicalBytes(M{"inbounds": []M{{"type": "anytls", "tag": "a", "users": anyTLSUsers}, {"type": "tuic", "tag": "t", "users": tuicUsers}}})
	}
	initial := config(nil, []M{first, second})
	if err := os.WriteFile(cfgPath, initial, 0640); err != nil {
		t.Fatal(err)
	}
	var starts int
	anyTLS := &fakeInbound{tag: "a"}
	factory := func(raw []byte) (BoxInstance, context.CancelFunc, error) {
		starts++
		return managedRuntime{manager: &fakeInboundMgr{items: map[string]adapter.Inbound{"a": anyTLS}}}, func() {}, nil
	}
	s, err := NewSupervisor(SupervisorConfig{StateDir: dir, ConfigPath: cfgPath, NodeID: "node_hk", BuildID: "test", Factory: factory})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.StartInitial(); err != nil {
		t.Fatal(err)
	}
	eps := []Endpoint{{Protocol: "anytls", Tag: "a"}, {Protocol: "tuic", Tag: "t"}}
	wanted := config([]M{first}, []M{second, first})
	if err := s.applyAuthorizationConfigLocked(eps, wanted); err != nil {
		t.Fatal(err)
	}
	if starts != 1 || len(anyTLS.users) != 1 {
		t.Fatalf("AnyTLS-only change: starts=%d users=%d", starts, len(anyTLS.users))
	}
	if err := s.applyAuthorizationConfigLocked(eps, wanted); err != nil {
		t.Fatal(err)
	}
	if starts != 1 {
		t.Fatal("unchanged request restarted mixed-protocol node")
	}
	wanted = config([]M{first}, []M{first})
	if err := s.applyAuthorizationConfigLocked(eps, wanted); err != nil {
		t.Fatal(err)
	}
	if starts != 2 || s.activeConfigHash() != sha256Hex(wanted) {
		t.Fatal("TUIC removal did not restart with the requested configuration")
	}
}

func TestInterruptedChangeRecoversBeforeStarting(t *testing.T) {
	oldConfig, newConfig := []byte(`{"inbounds":[]}`), []byte(`{"outbounds":[]}`)
	for _, tc := range []string{"config_written", "template_written", "receipt_written", "independent_edit"} {
		t.Run(tc, func(t *testing.T) {
			dir := t.TempDir()
			cfg := SupervisorConfig{ConfigPath: filepath.Join(dir, "config.json"), StateDir: dir, NodeID: "node_hk", BuildID: "test", Factory: func([]byte) (BoxInstance, context.CancelFunc, error) { return runningOnly{}, func() {}, nil }}
			if err := os.WriteFile(cfg.ConfigPath, oldConfig, 0640); err != nil {
				t.Fatal(err)
			}
			s, err := NewSupervisor(cfg)
			if err != nil {
				t.Fatal(err)
			}
			if err := s.StartInitial(); err != nil {
				t.Fatal(err)
			}
			s.state.Revoked["previously-revoked"] = true
			if err := s.saveStateLocked(); err != nil {
				t.Fatal(err)
			}
			if err := s.beginChange(newConfig, newConfig); err != nil {
				t.Fatal(err)
			}
			if err := s.applyNewConfigBytes(newConfig); err != nil {
				t.Fatal(err)
			}
			if tc != "config_written" {
				if err := atomicWriteFile(s.templatePath(), newConfig, 0600); err != nil {
					t.Fatal(err)
				}
			}
			if tc == "receipt_written" {
				s.state.LatestRequest = &RequestRecord{ID: "pending", State: "verified"}
				if err := s.saveStateLocked(); err != nil {
					t.Fatal(err)
				}
			}
			if tc == "independent_edit" {
				if err := os.WriteFile(cfg.ConfigPath, []byte(`{"log":{}}`), 0640); err != nil {
					t.Fatal(err)
				}
			}
			s.closeRuntime() // Simulate a process exit without returning the RPC receipt.
			restarted, err := NewSupervisor(cfg)
			if tc == "independent_edit" {
				expectRPCCode(t, err, "ROLLBACK_FAILED")
				data, _ := os.ReadFile(cfg.ConfigPath)
				if string(data) != `{"log":{}}` {
					t.Fatal("independent edit was lost")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if err := restarted.StartInitial(); err != nil {
				t.Fatal(err)
			}
			if restarted.activeConfigHash() != sha256Hex(oldConfig) || restarted.state.LatestRequest != nil || !restarted.state.Revoked["previously-revoked"] {
				t.Fatal("unacknowledged change survived recovery")
			}
			for _, path := range []string{s.templatePath(), s.journalPath()} {
				if _, err := os.Stat(path); !os.IsNotExist(err) {
					t.Fatalf("uncommitted file persisted: %s", filepath.Base(path))
				}
			}
		})
	}
}
