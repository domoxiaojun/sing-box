package sbctlagent

import (
	"encoding/json"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/sagernet/sing-box/common/sbctlstats"
)

const minuteRetention = 48 * time.Hour
const minuteBatchLimit = 60
const minuteFileFormat = "20060102T1504Z"

type minuteBucket struct {
	BaselineSamples   int64     `json:"baseline_samples,omitempty"`
	BaselineActiveSum int64     `json:"baseline_active_sum,omitempty"`
	Minute            time.Time `json:"minute"`
	Samples           int64     `json:"samples"`
	UploadSum         int64     `json:"upload_sum"`
	DownloadSum       int64     `json:"download_sum"`
	ActiveSum         int64     `json:"active_sum"`
	UploadPeak        int64     `json:"upload_peak"`
	DownloadPeak      int64     `json:"download_peak"`
}

type minuteState struct {
	LegacyAck  string        `json:"legacy_ack,omitempty"`
	LastClosed time.Time     `json:"last_closed"`
	Current    *minuteBucket `json:"current,omitempty"`
}

type minuteSpool struct {
	mu           sync.Mutex
	dir          string
	state        minuteState
	pending      []minuteBucket
	peerV2       bool
	lastEpoch    string
	lastAt       time.Time
	lastCounters sbctlstats.Counters
}

func openMinutes(stateDir string, at time.Time) (*minuteSpool, error) {
	dir := filepath.Join(stateDir, "minute-history")
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, err
	}
	m := &minuteSpool{dir: dir}
	raw, err := os.ReadFile(filepath.Join(dir, "current.json"))
	if err == nil {
		if err = json.Unmarshal(raw, &m.state); err != nil {
			return nil, err
		}
	} else if !os.IsNotExist(err) {
		return nil, err
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	for _, f := range entries {
		minute, err := time.Parse(minuteFileFormat, strings.TrimSuffix(f.Name(), ".json"))
		if err != nil || f.Name() != minute.Format(minuteFileFormat)+".json" {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(dir, f.Name()))
		if err != nil {
			return nil, err
		}
		var bucket minuteBucket
		if err := json.Unmarshal(raw, &bucket); err != nil {
			return nil, err
		}
		if bucket.Minute != minute || !bucket.valid() {
			return nil, fmt.Errorf("invalid minute file %s", f.Name())
		}
		m.pending = append(m.pending, bucket)
	}
	if len(m.pending) > 0 {
		latest := m.pending[len(m.pending)-1].Minute
		// Crash between committing the immutable bucket and advancing current.json.
		if latest.After(m.state.LastClosed) {
			next := m.state
			next.LastClosed = latest
			if next.Current != nil && !next.Current.Minute.After(latest) {
				next.Current = nil
			}
			if err := m.save(next); err != nil {
				return nil, err
			}
		}
	}
	if cur := m.state.Current; cur != nil && (!cur.valid() || !cur.Minute.After(m.state.LastClosed)) {
		return nil, fmt.Errorf("invalid current minute checkpoint")
	}
	if err := m.advance(at); err != nil {
		return nil, err
	}
	return m, nil
}

func (b minuteBucket) valid() bool {
	return !b.Minute.IsZero() && b.Minute.Equal(b.Minute.UTC().Truncate(time.Minute)) && b.Samples >= 0 && b.BaselineSamples >= 0 && (b.Samples > 0 || b.BaselineSamples > 0) && b.BaselineActiveSum >= 0 && b.UploadSum >= b.UploadPeak && b.DownloadSum >= b.DownloadPeak && b.ActiveSum >= 0 && b.UploadPeak >= 0 && b.DownloadPeak >= 0
}
func (m *minuteSpool) file(minute time.Time) string {
	return filepath.Join(m.dir, minute.UTC().Format(minuteFileFormat)+".json")
}
func (m *minuteSpool) save(s minuteState) error {
	if err := atomicWriteFile(filepath.Join(m.dir, "current.json"), canonicalBytes(s), 0600); err != nil {
		return err
	}
	m.state = s
	return nil
}
func (m *minuteSpool) remove(n int) error {
	if n == 0 {
		return nil
	}
	for _, b := range m.pending[:n] {
		if err := os.Remove(m.file(b.Minute)); err != nil && !os.IsNotExist(err) {
			return err
		}
	}
	d, err := os.Open(m.dir)
	if err != nil {
		return err
	}
	err = d.Sync()
	closeErr := d.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	m.pending = m.pending[n:]
	return nil
}
func (m *minuteSpool) advance(at time.Time) error {
	minute := at.UTC().Truncate(time.Minute)
	if cur := m.state.Current; cur != nil && cur.Minute.Before(minute) {
		if err := atomicWriteFile(m.file(cur.Minute), canonicalBytes(cur), 0600); err != nil {
			return err
		}
		if err := m.save(minuteState{LastClosed: cur.Minute, LegacyAck: m.state.LegacyAck}); err != nil {
			return err
		}
		m.pending = append(m.pending, *cur)
	}
	cutoff := minute.Add(-minuteRetention)
	n := 0
	for n < len(m.pending) && m.pending[n].Minute.Before(cutoff) {
		n++
	}
	return m.remove(n)
}

// One observation measures active connections. Rates require two observations.
func (m *minuteSpool) observe(at time.Time, epoch string, c sbctlstats.Counters) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.advance(at); err != nil {
		return err
	}
	elapsed := at.Sub(m.lastAt)
	minute := at.UTC().Truncate(time.Minute)
	if epoch != "" && c.ActiveConnections >= 0 && at.After(m.lastAt) && minute.After(m.state.LastClosed) && (m.state.Current == nil || m.state.Current.Minute.Equal(minute)) {
		bucket := minuteBucket{Minute: minute}
		if m.state.Current != nil {
			bucket = *m.state.Current
		}
		up, down, ok := c.RatesSince(m.lastCounters, elapsed)
		if ok && m.lastEpoch == epoch && !m.lastAt.IsZero() {
			if bucket.Samples == math.MaxInt64 || bucket.UploadSum > math.MaxInt64-up || bucket.DownloadSum > math.MaxInt64-down || bucket.ActiveSum > math.MaxInt64-int64(c.ActiveConnections) {
				return fmt.Errorf("minute counter overflow")
			}
			bucket.Samples++
			bucket.UploadSum += up
			bucket.DownloadSum += down
			bucket.ActiveSum += int64(c.ActiveConnections)
			bucket.UploadPeak = max(bucket.UploadPeak, up)
			bucket.DownloadPeak = max(bucket.DownloadPeak, down)
		} else {
			if bucket.BaselineSamples == math.MaxInt64 || bucket.BaselineActiveSum > math.MaxInt64-int64(c.ActiveConnections) {
				return fmt.Errorf("minute counter overflow")
			}
			bucket.BaselineSamples++
			bucket.BaselineActiveSum += int64(c.ActiveConnections)
		}
		if err := m.save(minuteState{LastClosed: m.state.LastClosed, Current: &bucket, LegacyAck: m.state.LegacyAck}); err != nil {
			return err
		}
	}
	m.lastAt, m.lastEpoch, m.lastCounters = at, epoch, c
	return nil
}

func (m *minuteSpool) offer(at time.Time, payload M) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.advance(at); err != nil {
		return err
	}
	if m.peerV2 {
		if len(m.pending) > 0 {
			payload["minute_history_v2"] = slices.Clone(m.pending[:min(len(m.pending), minuteBatchLimit)])
		}
		return nil
	}
	// Old controllers accept only buckets built from rate intervals. Keep the complete
	// buckets locally until an upgraded controller confirms them or retention expires.
	var rows []minuteBucket
	for _, row := range m.pending {
		if row.Minute.Format(time.RFC3339) <= m.state.LegacyAck || row.Samples == 0 {
			continue
		}
		row.BaselineSamples, row.BaselineActiveSum = 0, 0
		rows = append(rows, row)
		if len(rows) == minuteBatchLimit {
			break
		}
	}
	if len(rows) > 0 {
		payload["minute_history"] = rows
	}
	return nil
}

func (m *minuteSpool) accept(response, offered M) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.peerV2 = intVal(response["minute_history_version"]) >= 2
	if ack := strVal(response["acked_minute_v2"]); ack != "" {
		rows, _ := offered["minute_history_v2"].([]minuteBucket)
		return m.ackLocked(ack, rows)
	}
	if ack := strVal(response["acked_minute"]); ack != "" {
		rows, _ := offered["minute_history"].([]minuteBucket)
		if !slices.ContainsFunc(rows, func(b minuteBucket) bool { return b.Minute.Format(time.RFC3339) == ack }) {
			return fmt.Errorf("controller legacy minute acknowledgement is outside submitted batch")
		}
		state := m.state
		if ack > state.LegacyAck {
			state.LegacyAck = ack
			return m.save(state)
		}
	}
	return nil
}

func (m *minuteSpool) ackLocked(value string, sent []minuteBucket) error {
	if value == "" {
		return nil
	} // Controllers predating minute history omit the ACK.
	index := slices.IndexFunc(sent, func(b minuteBucket) bool { return b.Minute.Format(time.RFC3339) == value })
	if index < 0 {
		return fmt.Errorf("controller minute acknowledgement is outside submitted batch")
	}
	through := sent[index].Minute
	n := 0
	for n < len(m.pending) && !m.pending[n].Minute.After(through) {
		n++
	}
	return m.remove(n)
}
