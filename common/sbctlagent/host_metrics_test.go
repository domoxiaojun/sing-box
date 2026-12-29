package sbctlagent

import (
	"os"
	"path/filepath"
	"testing"

	singlog "github.com/sagernet/sing-box/log"
)

func TestHostMetricsParsers(t *testing.T) {
	total1, idle1, ok1 := parseProcStat("cpu  100 0 50 800 50 0 0 0 0 0\ncpu0 50 0 25 400 25 0 0 0 0 0\n")
	total2, idle2, ok2 := parseProcStat("cpu  140 0 60 850 50 0 0 0 0 0\n")
	if !ok1 || !ok2 {
		t.Fatalf("expected parseProcStat ok, got %v %v", ok1, ok2)
	}
	if pct := computeCPUPercent(total1, idle1, total2, idle2); pct != 50 {
		t.Fatalf("expected 50%% cpu, got %v", pct)
	}

	if la := parseProcLoadavg("0.42 0.35 0.28 1/123 456\n"); la != 0.42 {
		t.Fatalf("expected loadavg 0.42, got %v", la)
	}

	meminfo := "MemTotal:       2000000 kB\nMemFree:         200000 kB\nMemAvailable:    500000 kB\n"
	used, total, pct := parseProcMeminfo(meminfo)
	if total != 2000000*1024 || used != 1500000*1024 || pct != 75 {
		t.Fatalf("unexpected meminfo parse: used=%d total=%d pct=%v", used, total, pct)
	}

	rss := parseProcStatusRSS("Name:\tsing-box\nVmSize:\t100000 kB\nVmRSS:\t  40960 kB\n")
	if rss != 40960*1024 {
		t.Fatalf("expected rss 40960*1024, got %d", rss)
	}

	if up := parseProcUptime("86400.75 12345.00\n"); up != 86400 {
		t.Fatalf("expected uptime 86400, got %d", up)
	}
}

func TestLogRingAndRPCHostMetricsAndLogs(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")
	if err := os.WriteFile(cfgPath, []byte(`{"outbounds":[{"type":"direct","tag":"direct"}]}`), 0600); err != nil {
		t.Fatal(err)
	}
	ring := NewLogRing(4)
	ring.WriteMessage(singlog.LevelInfo, "\x1b[32mboot complete\x1b[0m")
	ring.WriteMessage(singlog.LevelWarn, "tls cert expires soon")
	ring.WriteMessage(singlog.LevelError, "dial tcp timeout")
	ring.WriteMessage(singlog.LevelInfo, "inbound ready")
	ring.WriteMessage(singlog.LevelError, "upstream reset")

	sup, err := NewSupervisor(SupervisorConfig{
		ControlURL: "http://127.0.0.1:1",
		NodeID:     "node_test_diag",
		StateDir:   filepath.Join(dir, "state"),
		ConfigPath: cfgPath,
		Version:    "1.14.4-sbctl.7",
		LogRing:    ring,
	})
	if err != nil {
		t.Fatal(err)
	}

	res, err := sup.dispatchRPC(M{"action": "host_metrics", "node_id": "node_test_diag"})
	if err != nil {
		t.Fatalf("host_metrics rpc failed: %v", err)
	}
	if strVal(res["sampled_at"]) == "" || intVal(res["goroutines"]) <= 0 {
		t.Fatalf("unexpected host_metrics rpc result: %#v", res)
	}

	logRes, err := sup.dispatchRPC(M{"action": "logs", "node_id": "node_test_diag", "limit": 10, "level": "error", "q": "reset"})
	if err != nil {
		t.Fatalf("logs rpc failed: %v", err)
	}
	if intVal(logRes["total"]) != 1 {
		t.Fatalf("expected 1 matching error log, got %#v", logRes)
	}

	allLines, allTotal := ring.Query(10, "", "")
	if allTotal != 4 || len(allLines) != 4 || allLines[0].Message != "tls cert expires soon" {
		t.Fatalf("expected ring eviction keeping last 4 entries, got total=%d lines=%#v", allTotal, allLines)
	}

	payload, err := sup.buildTelemetryPayload()
	if err != nil {
		t.Fatalf("buildTelemetryPayload failed: %v", err)
	}
	if payload != nil {
		if payload["host_metrics"] == nil {
			t.Fatalf("expected host_metrics in telemetry payload")
		}
	}
}
