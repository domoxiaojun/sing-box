package sbctlagent

import (
	"encoding/json"

	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/sagernet/sing-box/common/sbctlstats"
)

func TestMinuteSpoolOfflineRestartAcrossMidnight(t *testing.T) {
	start := time.Date(2026, 11, 29, 23, 45, 0, 0, time.UTC)
	dir := t.TempDir()
	s, err := openMinutes(dir, start)
	if err != nil {
		t.Fatal(err)
	}
	var c sbctlstats.Counters
	c.ActiveConnections = 2
	for i := 0; i < 360; i++ {
		at := start.Add(time.Duration(i) * 5 * time.Second)
		if i == 6 {
			s, err = openMinutes(dir, at)
			if err != nil {
				t.Fatal(err)
			}
		}
		c.UploadBytes += 500
		c.DownloadBytes += 1000
		if err := s.observe(at, "engine", c); err != nil {
			t.Fatal(err)
		}
	}
	end := start.Add(30 * time.Minute)
	rows, err := s.page(end)
	if err != nil || len(rows) != 30 {
		t.Fatal(len(rows), err)
	}
	for i, row := range rows {
		want := int64(12)
		if i == 0 {
			want = 10
		} // Initial and post-restart samples establish rate baselines.
		if !row.Minute.Equal(start.Add(time.Duration(i)*time.Minute)) || row.Samples != want || row.UploadSum != 100*want || row.DownloadPeak != 200 || row.ActiveSum != 2*want {
			t.Fatal(i, row)
		}
	}
	if err := s.ack("", rows); err != nil {
		t.Fatal(err)
	} // A legacy controller does not acknowledge minute history.
	if err := s.ack(end.Format(time.RFC3339), rows); err == nil {
		t.Fatal("acknowledgement beyond offered page")
	}
	reopened, err := openMinutes(dir, end)
	if err != nil {
		t.Fatal(err)
	}
	resent, err := reopened.page(end)
	if err != nil || !slices.Equal(rows, resent) {
		t.Fatal("lost response changed immutable buckets", err)
	}
	if err := reopened.ack(rows[10].Minute.Format(time.RFC3339), rows); err != nil {
		t.Fatal(err)
	}
	remaining, err := reopened.page(end)
	if err != nil || !slices.Equal(remaining, rows[11:]) {
		t.Fatal("partial ACK deleted wrong interval", err)
	}
	if err := reopened.ack(rows[len(rows)-1].Minute.Format(time.RFC3339), remaining); err != nil {
		t.Fatal(err)
	}
	again, err := openMinutes(dir, end)
	if err != nil {
		t.Fatal(err)
	}
	page, err := again.page(end)
	if err != nil || len(page) != 0 {
		t.Fatal("confirmed minutes replayed after restart", err)
	}
}

func TestMinuteSpoolFailedWriteRetentionAndClockGaps(t *testing.T) {
	at := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
	dir := t.TempDir()
	s, err := openMinutes(dir, at)
	if err != nil {
		t.Fatal(err)
	}
	snapshot := func(sec int, up int64) {
		t.Helper()
		if err := s.observe(at.Add(time.Duration(sec)*time.Second), "x", sbctlstats.Counters{UploadBytes: up}); err != nil {
			t.Fatal(err)
		}
	}
	snapshot(0, 0)
	path := filepath.Join(s.dir, "current.json")
	before := *s.state.Current
	if err := os.Rename(path, path+".before"); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(path, 0700); err != nil {
		t.Fatal(err)
	}
	if err := s.observe(at.Add(5*time.Second), "x", sbctlstats.Counters{UploadBytes: 500}); err == nil || *s.state.Current != before {
		t.Fatal("uncommitted sample accepted")
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	snapshot(5, 500)
	snapshot(125, 100000)
	snapshot(130, 100000)
	rows, err := s.page(at.Add(3 * time.Minute))
	if err != nil || len(rows) != 2 || rows[0].UploadSum != 100 || rows[1].Samples != 1 || rows[1].UploadSum != 0 {
		t.Fatal("missing interval converted to a rate", rows, err)
	}
	rows, err = s.page(at.Add(minuteRetention + time.Minute))
	if err != nil || len(rows) != 1 || !rows[0].Minute.Equal(at.Add(2*time.Minute)) {
		t.Fatal("retention cutoff", rows, err)
	}
}

func TestMinuteProtocolUpgradeRetainsConnectionOnlySamples(t *testing.T) {
	at := time.Now().UTC().Truncate(time.Minute)
	dir := t.TempDir()
	s, err := openMinutes(dir, at)
	if err != nil {
		t.Fatal(err)
	}
	for _, seconds := range []int{0, 60, 65, 120, 125} {
		err = s.observe(at.Add(time.Duration(seconds)*time.Second), "epoch", sbctlstats.Counters{ActiveConnections: 4})
		if err != nil {
			t.Fatal(err)
		}
	}
	end := at.Add(3 * time.Minute)
	legacy := M{}
	if err = s.offer(end, legacy); err != nil {
		t.Fatal(err)
	}
	old := legacy["minute_history"].([]minuteBucket)
	if len(old) != 2 || old[0].Samples != 1 || old[0].BaselineSamples != 0 || old[0].ActiveSum != 4 || legacy["minute_history_v2"] != nil {
		t.Fatal("old controller was offered unmeasured rates", legacy)
	}
	var raw []M
	if err := json.Unmarshal(canonicalBytes(old), &raw); err != nil || raw[0]["baseline_samples"] != nil || raw[0]["baseline_active_sum"] != nil {
		t.Fatal("old strict decoder would reject bucket")
	}
	if err = s.accept(M{"acked_minute": old[1].Minute.Format(time.RFC3339)}, legacy); err != nil {
		t.Fatal(err)
	}
	s, err = openMinutes(dir, end)
	if err != nil {
		t.Fatal(err)
	}
	offer := M{}
	if err = s.offer(end, offer); err != nil || len(offer) != 0 {
		t.Fatal("old ACK cursor was lost", err, offer)
	}
	if err = s.accept(M{"minute_history_version": 2}, offer); err != nil {
		t.Fatal(err)
	}
	if err = s.offer(end, offer); err != nil {
		t.Fatal(err)
	}
	full := offer["minute_history_v2"].([]minuteBucket)
	if len(full) != 3 || full[0].Samples != 0 || full[0].BaselineSamples != 1 || full[0].BaselineActiveSum != 4 || full[1].Samples != 1 || full[1].BaselineSamples != 1 || offer["minute_history"] != nil {
		t.Fatal("upgrade failed to recover complete observations", offer)
	}
	if err = s.accept(M{"minute_history_version": 2, "acked_minute_v2": end.Format(time.RFC3339)}, offer); err == nil {
		t.Fatal("ack outside batch accepted")
	}
	if err = s.accept(M{"minute_history_version": 2, "acked_minute_v2": full[2].Minute.Format(time.RFC3339)}, offer); err != nil {
		t.Fatal(err)
	}
	page, err := s.page(end)
	if err != nil || len(page) != 0 {
		t.Fatal("rich ack did not release spool", page, err)
	}
}

func (m *minuteSpool) page(at time.Time) ([]minuteBucket, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.advance(at); err != nil {
		return nil, err
	}
	return slices.Clone(m.pending[:min(len(m.pending), minuteBatchLimit)]), nil
}

func (m *minuteSpool) ack(value string, sent []minuteBucket) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.ackLocked(value, sent)
}
