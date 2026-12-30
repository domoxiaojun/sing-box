package sbctlstats

import (
	"bytes"
	"cmp"
	"container/heap"
	"math"
	"math/bits"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/gofrs/uuid/v5"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/trafficcontrol"
	M "github.com/sagernet/sing/common/metadata"
)

const minRateWindow = 200 * time.Millisecond
const maxRateWindow = 30 * time.Second

type LiveTarget struct {
	Name              string `json:"name"`
	ActiveConnections int    `json:"active_connections"`
	UploadBytes       int64  `json:"upload_bytes,string"`
	DownloadBytes     int64  `json:"download_bytes,string"`
	UploadBps         int64  `json:"upload_bps"`
	DownloadBps       int64  `json:"download_bps"`
}

type LiveTargets struct {
	Domains           []LiveTarget `json:"domains"`
	IPs               []LiveTarget `json:"ips"`
	DomainCount       int          `json:"domain_count"`
	IPCount           int          `json:"ip_count"`
	DomainConnections int          `json:"domain_connections"`
	IPConnections     int          `json:"ip_connections"`
	RateWindowMs      int64        `json:"rate_window_ms"`
}

type targetIdentity struct {
	requested      M.Socksaddr
	ip             netip.Addr
	domain, source string
}

func targetsOf(m *adapter.InboundContext) targetIdentity {
	t := targetIdentity{requested: m.RequestedDestination, ip: m.Destination.Addr.Unmap()}
	if !t.requested.IsValid() {
		t.requested = m.Destination
	}
	if m.FakeIP && t.ip == m.OriginDestination.Addr.Unmap() {
		t.ip = netip.Addr{}
	}
	for _, candidate := range [...]struct{ value, source string }{{t.requested.Fqdn, "requested"}, {m.Destination.Fqdn, "routed"}, {m.Domain, "metadata"}} {
		name := strings.TrimSuffix(candidate.value, ".")
		if candidate.source != "requested" && m.DNSMappedDomain != "" && strings.EqualFold(name, strings.TrimSuffix(m.DNSMappedDomain, ".")) {
			continue
		}
		if name == "" || len(name) > 253 || !M.IsDomainName(name) {
			continue
		}
		t.domain = strings.ToLower(name)
		t.source = candidate.source
		break
	}
	return t
}

// The root is the worst retained item. Only the selected K items are sorted
// and expanded into wire records, even for very large active connection sets.
type bestN[T any] struct {
	items   []T
	compare func(T, T) int
}

func (h bestN[T]) Len() int           { return len(h.items) }
func (h bestN[T]) Less(i, j int) bool { return h.compare(h.items[i], h.items[j]) > 0 }
func (h bestN[T]) Swap(i, j int)      { h.items[i], h.items[j] = h.items[j], h.items[i] }
func (h *bestN[T]) Push(v any)        { h.items = append(h.items, v.(T)) }
func (h *bestN[T]) Pop() any          { i := len(h.items) - 1; v := h.items[i]; h.items = h.items[:i]; return v }
func (h *bestN[T]) add(v T) {
	if len(h.items) < maxActiveItems {
		heap.Push(h, v)
		return
	}
	if h.compare(v, h.items[0]) < 0 {
		h.items[0] = v
		heap.Fix(h, 0)
	}
}
func (h *bestN[T]) sorted() []T { slices.SortFunc(h.items, h.compare); return h.items }

func byteSum(up, down int64) uint64 { return uint64(up) + uint64(down) }

type activeDetail struct {
	item   *trafficcontrol.TrackerMetadata
	counts pair
}

func compareDetails(a, b activeDetail) int {
	if c := cmp.Compare(byteSum(b.counts.up, b.counts.down), byteSum(a.counts.up, a.counts.down)); c != 0 {
		return c
	}
	if c := b.item.CreatedAt.Compare(a.item.CreatedAt); c != 0 {
		return c
	}
	return bytes.Compare(a.item.ID[:], b.item.ID[:])
}

func compareTargets(a, b LiveTarget) int {
	return cmp.Or(cmp.Compare(byteSum(b.UploadBps, b.DownloadBps), byteSum(a.UploadBps, a.DownloadBps)), cmp.Compare(byteSum(b.UploadBytes, b.DownloadBytes), byteSum(a.UploadBytes, a.DownloadBytes)), strings.Compare(a.Name, b.Name))
}

type groupValues struct {
	count        int
	bytes, delta pair
}

func addGroup[K comparable](groups map[K]groupValues, key K, current, delta pair) {
	g := groups[key]
	g.count++
	g.bytes.up += current.up
	g.bytes.down += current.down
	g.delta.up += delta.up
	g.delta.down += delta.down
	groups[key] = g
}
func rankedGroups[K comparable](groups map[K]groupValues, name func(K) string, window time.Duration) []LiveTarget {
	top := bestN[LiveTarget]{items: make([]LiveTarget, 0, min(len(groups), maxActiveItems)), compare: compareTargets}
	for key, value := range groups {
		rate := computeBps(value.delta, pair{}, window)
		top.add(LiveTarget{Name: name(key), ActiveConnections: value.count, UploadBytes: value.bytes.up, DownloadBytes: value.bytes.down, UploadBps: rate.up, DownloadBps: rate.down})
	}
	return top.sorted()
}

type liveSampler struct {
	baseline     map[uuid.UUID]pair
	next         map[uuid.UUID]pair
	domainGroups map[string]groupValues
	ipGroups     map[netip.Addr]groupValues
}

func (s *liveSampler) collect(all *totals, manager *trafficcontrol.Manager, begin func(), baselineAt, at time.Time, r *Response) {
	elapsed := at.Sub(baselineAt)
	rotate := baselineAt.IsZero() || elapsed >= minRateWindow
	var window time.Duration
	if !baselineAt.IsZero() && elapsed >= minRateWindow && elapsed <= maxRateWindow {
		window = elapsed
	}
	if s.next == nil {
		s.next = make(map[uuid.UUID]pair)
		s.baseline = make(map[uuid.UUID]pair)
		s.domainGroups = make(map[string]groupValues)
		s.ipGroups = make(map[netip.Addr]groupValues)
	}
	clear(s.next)
	clear(s.domainGroups)
	clear(s.ipGroups)
	details := bestN[activeDetail]{compare: compareDetails}
	report := &LiveTargets{RateWindowMs: window.Milliseconds()}
	manager.VisitStats(begin, func(item *trafficcontrol.TrackerMetadata) {
		current := pair{item.Upload.Load(), item.Download.Load()}
		all.count(item, current.up, current.down)
		all.total.ActiveConnections++
		details.add(activeDetail{item, current})
		var delta pair
		if window > 0 {
			if old, ok := s.baseline[item.ID]; ok || !item.CreatedAt.Before(baselineAt) {
				delta = pair{max(0, current.up-old.up), max(0, current.down-old.down)}
			}
		}
		if rotate {
			s.next[item.ID] = current
		}
		// Skip L4 direct port-forward connections from live target rankings so
		// landing server addresses do not pollute real destination domain/IP leaderboards.
		if !strings.EqualFold(item.Metadata.InboundType, "direct") {
			target := targetsOf(&item.Metadata)
			if target.domain != "" {
				report.DomainConnections++
				addGroup(s.domainGroups, target.domain, current, delta)
			}
			if target.ip.IsValid() {
				report.IPConnections++
				addGroup(s.ipGroups, target.ip, current, delta)
			}
		}
	})
	if rotate {
		s.next, s.baseline = s.baseline, s.next
	}
	for _, d := range details.sorted() {
		r.ActiveConnections = append(r.ActiveConnections, buildConnection(d.item, d.counts.up, d.counts.down, false))
	}
	report.DomainCount, report.IPCount = len(s.domainGroups), len(s.ipGroups)
	report.Domains = rankedGroups(s.domainGroups, func(x string) string { return x }, window)
	report.IPs = rankedGroups(s.ipGroups, netip.Addr.String, window)
	r.Targets = report
}

func bytesPerSecond(delta int64, elapsed time.Duration) int64 {
	if delta <= 0 || elapsed <= 0 {
		return 0
	}
	hi, lo := bits.Mul64(uint64(delta), uint64(time.Second))
	if hi >= uint64(elapsed) {
		return math.MaxInt64
	}
	v, _ := bits.Div64(hi, lo, uint64(elapsed))
	return int64(min(v, uint64(math.MaxInt64)))
}

// InstantCounters reads the raw node totals without enumerating targets or updating live rate baselines.
func (s *Service) InstantCounters() Counters {
	var c Counters
	s.manager.VisitStats(func() { s.mutex.Lock(); c = s.closed.total; s.mutex.Unlock() }, func(t *trafficcontrol.TrackerMetadata) {
		c.ActiveConnections++
		c.UploadBytes += t.Upload.Load()
		c.DownloadBytes += t.Download.Load()
	})
	return c
}

func (c Counters) RatesSince(before Counters, elapsed time.Duration) (int64, int64, bool) {
	if elapsed < minRateWindow || elapsed > maxRateWindow || c.ActiveConnections < 0 || c.UploadBytes < before.UploadBytes || c.DownloadBytes < before.DownloadBytes {
		return 0, 0, false
	}
	return bytesPerSecond(c.UploadBytes-before.UploadBytes, elapsed), bytesPerSecond(c.DownloadBytes-before.DownloadBytes, elapsed), true
}
