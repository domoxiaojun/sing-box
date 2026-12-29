// Package sbctlstats exposes local sing-box statistics and in-process telemetry.
package sbctlstats

import (
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/trafficcontrol"
	M "github.com/sagernet/sing/common/metadata"
)

const (
	SchemaVersion  = 1
	historySize    = 16384
	maxBatch       = 256
	maxActiveItems = 100
)

type Options struct {
	SocketPath string
	NodeID     string
}

type Service struct {
	manager *trafficcontrol.Manager
	options Options
	epoch   string
	reads   atomic.Uint64

	mutex    sync.Mutex
	closed   totals
	history  []Connection
	sequence uint64

	targetSampler  liveSampler
	rateMutex      sync.Mutex
	rateAt         time.Time
	prevTotal      pair
	prevInbounds   map[string]pair
	prevOutbounds  map[string]pair
	curTotalBps    pair
	curRateValid   bool
	curInboundBps  map[string]pair
	curOutboundBps map[string]pair
}

func New(manager *trafficcontrol.Manager, options Options) *Service {
	s := &Service{
		manager: manager, options: options, epoch: time.Now().UTC().Format(time.RFC3339Nano),
		closed: newTotals(), history: make([]Connection, historySize),
		prevInbounds: map[string]pair{}, prevOutbounds: map[string]pair{},
		curInboundBps: map[string]pair{}, curOutboundBps: map[string]pair{},
	}
	// Installed before the router starts. The callback is synchronous so bursts
	// of short connections still contribute after the replay window fills.
	manager.OnClosed = s.recordClose
	return s
}

func (s *Service) Name() string  { return "sbctl statistics" }
func (s *Service) Epoch() string { return s.epoch }

func (s *Service) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	if stage != adapter.StartStateInitialize {
		return nil
	}
	path := s.options.SocketPath
	if path == "" {
		return nil
	}
	if info, err := os.Lstat(path); err == nil {
		if info.Mode()&os.ModeSocket == 0 {
			return errors.New("statistics socket path is occupied")
		}
		conn, dialErr := net.DialTimeout("unix", path, time.Second)
		if dialErr == nil {
			conn.Close()
			return errors.New("statistics socket already active")
		}
		if err := os.Remove(path); err != nil {
			return err
		}
	} else if !os.IsNotExist(err) {
		return err
	}
	listener, err := net.Listen("unix", path)
	if err != nil {
		return err
	}
	if err := os.Chmod(path, 0660); err != nil {
		listener.Close()
		return err
	}
	scope.Add(listener.Close)
	go s.accept(listener)
	return nil
}

func (s *Service) accept(listener net.Listener) {
	slots := make(chan struct{}, 8)
	for {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		select {
		case slots <- struct{}{}:
			go func() {
				defer func() { <-slots }()
				s.serve(conn)
			}()
		default:
			conn.Close()
		}
	}
}

type Request struct {
	Action        string `json:"action"`
	AfterSequence uint64 `json:"after_sequence,omitempty"`
	RuntimeEpoch  string `json:"runtime_epoch,omitempty"`
	Limit         int    `json:"limit,omitempty"`
}

type Response struct {
	SchemaVersion        int             `json:"schema_version"`
	NodeID               string          `json:"node_id"`
	RuntimeEpoch         string          `json:"runtime_epoch"`
	Sequence             uint64          `json:"sequence"`
	SampledAt            string          `json:"sampled_at"`
	Capabilities         map[string]bool `json:"capabilities,omitempty"`
	Targets              *LiveTargets    `json:"targets,omitempty"`
	Counters             *Counters       `json:"counters,omitempty"`
	Inbounds             []CounterItem   `json:"inbounds,omitempty"`
	Outbounds            []CounterItem   `json:"outbounds,omitempty"`
	LocalUsers           []CounterItem   `json:"local_users,omitempty"`
	ManagedUsers         []CounterItem   `json:"managed_users,omitempty"`
	ActiveConnections    []Connection    `json:"active_connections_list,omitempty"`
	Connections          []Connection    `json:"connections,omitempty"`
	ConnectionSequence   uint64          `json:"connection_sequence"`
	ConnectionsTruncated bool            `json:"connections_truncated,omitempty"`
	More                 bool            `json:"more,omitempty"`
	Error                string          `json:"error,omitempty"`
}

type Counters struct {
	RateValid         bool  `json:"rate_valid"`
	UploadBytes       int64 `json:"upload_bytes"`
	DownloadBytes     int64 `json:"download_bytes"`
	UploadBps         int64 `json:"upload_bps"`
	DownloadBps       int64 `json:"download_bps"`
	ActiveConnections int   `json:"active_connections"`
}

type CounterItem struct {
	RateValid     bool   `json:"rate_valid,omitempty"`
	Tag           string `json:"tag"`
	UploadBytes   int64  `json:"upload_bytes"`
	DownloadBytes int64  `json:"download_bytes"`
	UploadBps     int64  `json:"upload_bps,omitempty"`
	DownloadBps   int64  `json:"download_bps,omitempty"`
}

type Connection struct {
	RequestedDestination string   `json:"requested_destination,omitempty"`
	DestinationIP        string   `json:"destination_ip,omitempty"`
	DestinationPort      uint16   `json:"destination_port,omitempty"`
	DomainSource         string   `json:"domain_source,omitempty"`
	Sequence             uint64   `json:"sequence"`
	ID                   string   `json:"id"`
	User                 string   `json:"user,omitempty"`
	Inbound              string   `json:"inbound,omitempty"`
	InboundType          string   `json:"inbound_type,omitempty"`
	Network              string   `json:"network,omitempty"`
	Domain               string   `json:"domain,omitempty"`
	Destination          string   `json:"destination,omitempty"`
	Source               string   `json:"source,omitempty"`
	Outbound             string   `json:"outbound,omitempty"`
	OutboundType         string   `json:"outbound_type,omitempty"`
	Chain                []string `json:"chain,omitempty"`
	Rule                 string   `json:"rule,omitempty"`
	UploadBytes          int64    `json:"upload_bytes"`
	DownloadBytes        int64    `json:"download_bytes"`
	StartedAt            string   `json:"started_at"`
	ClosedAt             string   `json:"closed_at"`
}

type (
	request    = Request
	response   = Response
	counters   = Counters
	connection = Connection
)

func (s *Service) Query(req Request) Response {
	result := Response{SchemaVersion: SchemaVersion, NodeID: s.options.NodeID, RuntimeEpoch: s.epoch, Sequence: s.reads.Add(1)}
	switch req.Action {
	case "capabilities":
		result.Capabilities = map[string]bool{"counters": true, "connections": true, "active_connections": true, "rates": true, "target_rates": true, "domains": true, "rules": true, "outbounds": true}
	case "counters", "snapshot", "ledger_snapshot", "connections":
		if req.Action != "connections" {
			s.readCounters(&result, req.Action != "ledger_snapshot")
		}
		if req.Action != "counters" {
			s.readConnections(req, &result)
		}
	default:
		result.Error = "unsupported action"
	}
	result.SampledAt = time.Now().UTC().Format(time.RFC3339Nano)
	return result
}

func (s *Service) serve(conn net.Conn) {
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		return
	}
	var req Request
	if json.NewDecoder(io.LimitReader(conn, 1024)).Decode(&req) != nil {
		return
	}
	_ = json.NewEncoder(conn).Encode(s.Query(req))
}

func addrString(addr M.Socksaddr) string {
	if !addr.IsValid() {
		return ""
	}
	return addr.String()
}

func buildConnection(item *trafficcontrol.TrackerMetadata, up, down int64, closed bool) Connection {
	c := Connection{
		ID: item.ID.String(), User: item.Metadata.User, Inbound: item.Metadata.Inbound, InboundType: item.Metadata.InboundType,
		Network: item.Metadata.Network, Domain: item.Metadata.Domain, Destination: addrString(item.Metadata.Destination),
		Source: addrString(item.Metadata.Source), Outbound: item.Outbound, OutboundType: item.OutboundType,
		Chain: append([]string(nil), item.Chain[:min(16, len(item.Chain))]...), UploadBytes: up, DownloadBytes: down,
		StartedAt: item.CreatedAt.UTC().Format(time.RFC3339Nano),
	}
	target := targetsOf(&item.Metadata)
	c.Domain, c.DomainSource = target.domain, target.source
	c.RequestedDestination = addrString(target.requested)
	c.DestinationPort = item.Metadata.Destination.Port
	if target.ip.IsValid() {
		c.DestinationIP = target.ip.String()
	}
	if closed && !item.ClosedAt.IsZero() {
		c.ClosedAt = item.ClosedAt.UTC().Format(time.RFC3339Nano)
	}
	if item.Rule != nil {
		rule := item.Rule.String()
		c.Rule = strings.ToValidUTF8(rule[:min(512, len(rule))], "")
	}
	return c
}

func (s *Service) readCounters(r *Response, live bool) {
	all := newTotals()
	begin := func() { s.mutex.Lock(); all.copyFrom(s.closed); s.mutex.Unlock() }
	var inBps, outBps map[string]pair
	if live {
		s.rateMutex.Lock()
		at := time.Now()
		s.targetSampler.collect(&all, s.manager, begin, s.rateAt, at, r)
		var totalBps pair
		totalBps, inBps, outBps = s.sampleRates(at, pair{all.total.UploadBytes, all.total.DownloadBytes}, all.inbounds, all.outbounds)
		all.total.RateValid = s.curRateValid
		all.total.UploadBps, all.total.DownloadBps = totalBps.up, totalBps.down
		s.rateMutex.Unlock()
	} else {
		s.manager.VisitStats(begin, func(item *trafficcontrol.TrackerMetadata) {
			all.count(item, item.Upload.Load(), item.Download.Load())
			all.total.ActiveConnections++
		})
	}
	r.Counters = &all.total
	r.Inbounds = counterItems(all.inbounds, inBps)
	r.Outbounds = counterItems(all.outbounds, outBps)
	r.LocalUsers = counterItems(all.users, nil)
	r.ManagedUsers = counterItems(all.managedUsers, nil)
}

func computeBps(cur, prev pair, elapsed time.Duration) pair {
	return pair{bytesPerSecond(cur.up-prev.up, elapsed), bytesPerSecond(cur.down-prev.down, elapsed)}
}

func (s *Service) sampleRates(at time.Time, total pair, inbounds, outbounds map[string]pair) (pair, map[string]pair, map[string]pair) {
	if s.rateAt.IsZero() {
		s.rateAt = at
		s.prevTotal = total
		s.prevInbounds = clonePairs(inbounds)
		s.prevOutbounds = clonePairs(outbounds)
		return pair{}, nil, nil
	}
	elapsed := at.Sub(s.rateAt)
	if elapsed >= minRateWindow {
		s.curRateValid = elapsed <= maxRateWindow && total.up >= s.prevTotal.up && total.down >= s.prevTotal.down
		s.curTotalBps = pair{}
		if s.curRateValid {
			s.curTotalBps = computeBps(total, s.prevTotal, elapsed)
		}
		inRates := make(map[string]pair, len(inbounds))
		for k, v := range inbounds {
			if prev, ok := s.prevInbounds[k]; ok && s.curRateValid && v.up >= prev.up && v.down >= prev.down {
				inRates[k] = computeBps(v, prev, elapsed)
			}
		}
		outRates := make(map[string]pair, len(outbounds))
		for k, v := range outbounds {
			if prev, ok := s.prevOutbounds[k]; ok && s.curRateValid && v.up >= prev.up && v.down >= prev.down {
				outRates[k] = computeBps(v, prev, elapsed)
			}
		}
		s.curInboundBps = inRates
		s.curOutboundBps = outRates
		s.rateAt = at
		s.prevTotal = total
		s.prevInbounds = clonePairs(inbounds)
		s.prevOutbounds = clonePairs(outbounds)
	}
	return s.curTotalBps, clonePairs(s.curInboundBps), clonePairs(s.curOutboundBps)
}

func clonePairs(src map[string]pair) map[string]pair {
	if len(src) == 0 {
		return map[string]pair{}
	}
	dst := make(map[string]pair, len(src))
	for k, v := range src {
		dst[k] = v
	}
	return dst
}

func (s *Service) readConnections(req Request, r *Response) {
	s.mutex.Lock()
	defer s.mutex.Unlock()
	after := req.AfterSequence
	if req.RuntimeEpoch != s.epoch {
		after = 0
	}
	if after > s.sequence {
		r.Error = "invalid connection cursor"
		return
	}
	oldest := s.sequence - min(s.sequence, uint64(len(s.history)))
	if after < oldest {
		r.ConnectionsTruncated = true
		after = oldest
	}
	limit := req.Limit
	if limit <= 0 || limit > maxBatch {
		limit = maxBatch
	}
	r.ConnectionSequence = min(s.sequence, after+uint64(limit))
	r.More = r.ConnectionSequence < s.sequence
	for seq := after + 1; seq <= r.ConnectionSequence; seq++ {
		r.Connections = append(r.Connections, s.history[(seq-1)%uint64(len(s.history))])
	}
}

func (s *Service) recordClose(item *trafficcontrol.TrackerMetadata) {
	up, down := item.Upload.Load(), item.Download.Load()
	c := buildConnection(item, up, down, true)
	s.mutex.Lock()
	defer s.mutex.Unlock()
	s.closed.count(item, up, down)
	s.sequence++
	c.Sequence = s.sequence
	s.history[(s.sequence-1)%uint64(len(s.history))] = c
}

type pair struct{ up, down int64 }

type totals struct {
	total                                   Counters
	inbounds, outbounds, users, managedUsers map[string]pair
}

func newTotals() totals {
	return totals{inbounds: map[string]pair{}, outbounds: map[string]pair{}, users: map[string]pair{}, managedUsers: map[string]pair{}}
}

func (t *totals) copyFrom(closed totals) {
	t.total = closed.total
	for k, v := range closed.inbounds {
		t.inbounds[k] = v
	}
	for k, v := range closed.outbounds {
		t.outbounds[k] = v
	}
	for k, v := range closed.users {
		t.users[k] = v
	}
	for k, v := range closed.managedUsers {
		t.managedUsers[k] = v
	}
}

func (t *totals) count(item *trafficcontrol.TrackerMetadata, up, down int64) {
	t.total.UploadBytes += up
	t.total.DownloadBytes += down
	add := func(group map[string]pair, key string) {
		if key != "" {
			before := group[key]
			group[key] = pair{before.up + up, before.down + down}
		}
	}
	add(t.inbounds, item.Metadata.Inbound)
	add(t.outbounds, item.Outbound)
	name := item.Metadata.User
	if strings.HasPrefix(name, "usr_") {
		add(t.managedUsers, name)
	} else if name != "sys_probe" {
		add(t.users, name)
	}
}

func counterItems(values map[string]pair, rates map[string]pair) []CounterItem {
	result := make([]CounterItem, 0, len(values))
	for tag, value := range values {
		item := CounterItem{Tag: tag, UploadBytes: value.up, DownloadBytes: value.down}
		if r, ok := rates[tag]; ok {
			item.RateValid = true
			item.UploadBps = r.up
			item.DownloadBps = r.down
		}
		result = append(result, item)
	}
	sort.Slice(result, func(i, j int) bool { return result[i].Tag < result[j].Tag })
	return result
}

var _ adapter.LifecycleService = (*Service)(nil)
