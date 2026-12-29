package sbctlagent

import (
	"regexp"
	"strings"
	"sync"
	"time"

	singlog "github.com/sagernet/sing-box/log"
)

const (
	defaultLogRingCap   = 1000
	defaultLogQuerySize = 200
	maxLogQuerySize     = 1000
)

var ansiEscapeRE = regexp.MustCompile(`\x1b\[[0-9;]*[a-zA-Z]`)

type LogEntry struct {
	Timestamp string `json:"timestamp"`
	Level     string `json:"level"`
	Message   string `json:"message"`
}

type LogRing struct {
	mu      sync.RWMutex
	entries []LogEntry
	cap     int
	next    int
	full    bool
}

func NewLogRing(capacity int) *LogRing {
	if capacity <= 0 {
		capacity = defaultLogRingCap
	}
	return &LogRing{
		entries: make([]LogEntry, capacity),
		cap:     capacity,
	}
}

func (r *LogRing) WriteMessage(level singlog.Level, message string) {
	if r == nil {
		return
	}
	clean := strings.TrimSpace(ansiEscapeRE.ReplaceAllString(message, ""))
	if clean == "" {
		return
	}
	entry := LogEntry{
		Timestamp: time.Now().UTC().Format(time.RFC3339),
		Level:     normalizeLogLevel(singlog.FormatLevel(level)),
		Message:   clean,
	}
	r.mu.Lock()
	r.entries[r.next] = entry
	r.next++
	if r.next >= r.cap {
		r.next = 0
		r.full = true
	}
	r.mu.Unlock()
}

func normalizeLogLevel(lvl string) string {
	s := strings.ToLower(strings.TrimSpace(lvl))
	if s == "warning" {
		return "warn"
	}
	if s == "" {
		return "info"
	}
	return s
}

func (r *LogRing) Query(limit int, level, query string) ([]LogEntry, int) {
	if r == nil {
		return []LogEntry{}, 0
	}
	if limit <= 0 {
		limit = defaultLogQuerySize
	}
	if limit > maxLogQuerySize {
		limit = maxLogQuerySize
	}
	wantLevel := ""
	if strings.TrimSpace(level) != "" {
		wantLevel = normalizeLogLevel(level)
	}
	wantQuery := strings.ToLower(strings.TrimSpace(query))

	r.mu.RLock()
	var ordered []LogEntry
	if r.full {
		ordered = make([]LogEntry, 0, r.cap)
		ordered = append(ordered, r.entries[r.next:]...)
		ordered = append(ordered, r.entries[:r.next]...)
	} else {
		ordered = make([]LogEntry, r.next)
		copy(ordered, r.entries[:r.next])
	}
	r.mu.RUnlock()

	matched := make([]LogEntry, 0, len(ordered))
	for _, item := range ordered {
		if wantLevel != "" && item.Level != wantLevel {
			continue
		}
		if wantQuery != "" && !strings.Contains(strings.ToLower(item.Message), wantQuery) {
			continue
		}
		matched = append(matched, item)
	}
	total := len(matched)
	if total > limit {
		matched = matched[total-limit:]
	}
	return matched, total
}
