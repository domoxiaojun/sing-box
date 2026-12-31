// Package sbctlagent embeds the zero-SSH node control supervisor, hot-reload
// coordinator and durable traffic ledger inside a single sing-box container.
package sbctlagent

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"sync"
	"time"

	"github.com/sagernet/sing-box/common/sbctlstats"
)

type M = map[string]any

func nowUTC() string { return time.Now().UTC().Format("2006-01-02T15:04:05.000000Z") }

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func randomID(prefix string) string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	return prefix + "_" + hex.EncodeToString(b[:])
}

func canonicalBytes(v any) []byte {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(v)
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n"))
}

// prettyJSONBytes renders a deterministic, human-readable 2-space indented JSON
// document with a single trailing newline for writing config.json to disk.
func prettyJSONBytes(v any) []byte {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	_ = enc.Encode(v)
	return buf.Bytes()
}

func digestValue(v any) string { return sha256Hex(canonicalBytes(v)) }

func decodeObject(b []byte) (M, error) {
	var m M
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	if err := dec.Decode(&m); err != nil {
		return nil, err
	}
	if m == nil {
		m = M{}
	}
	return m, nil
}

func atomicWriteFile(path string, data []byte, mode os.FileMode) error {
	staged, err := stageFile(path, data, mode)
	if err != nil {
		return err
	}
	defer os.Remove(staged)
	return commitFile(staged, path)
}

func stageFile(path string, data []byte, mode os.FileMode) (name string, err error) {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0755); err != nil {
		return "", err
	}
	f, err := os.CreateTemp(dir, "."+filepath.Base(path)+".")
	if err != nil {
		return "", err
	}
	defer func() {
		if err != nil {
			os.Remove(f.Name())
		}
	}()
	if err = f.Chmod(mode); err == nil {
		_, err = f.Write(data)
	}
	if err == nil {
		err = f.Sync()
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	return f.Name(), err
}

func commitFile(staged, path string) error {
	if err := os.Rename(staged, path); err != nil {
		return err
	}
	d, err := os.Open(filepath.Dir(path))
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

func legacyInboundID(protocol, tag string) string {
	return "inb_legacy_" + sha256Hex([]byte(protocol + ":" + tag))[:24]
}

type InboundSpec struct {
	Tag       string
	Protocol  string
	Port      int
	InboundID string
}

type ManifestSpec struct {
	Inbounds      []InboundSpec
	Outbounds     []string
	LocalUsers    []string
	ManagedUsers  []string
	TotalInbounds int
}

type LedgerInbound struct {
	Tag        string `json:"tag"`
	Protocol   string `json:"protocol"`
	Upload     string `json:"upload_bytes"`
	Download   string `json:"download_bytes"`
	Port       int    `json:"port"`
	StartedAt  string `json:"started_at"`
	Active     bool   `json:"active"`
	InboundID  string `json:"inbound_id,omitempty"`
	HistoryTag string `json:"history_tag,omitempty"`
}

type LedgerOutbound struct {
	Tag       string `json:"tag"`
	Upload    string `json:"upload_bytes"`
	Download  string `json:"download_bytes"`
	StartedAt string `json:"started_at"`
	Active    bool   `json:"active"`
}

type LedgerLocalUser struct {
	Name      string `json:"name"`
	Upload    string `json:"upload_bytes"`
	Download  string `json:"download_bytes"`
	StartedAt string `json:"started_at"`
	Active    bool   `json:"active"`
}

type DataQuality struct {
	Integrity string `json:"integrity_state"`
	HasGap    bool   `json:"has_historical_gap"`
	Gaps      int64  `json:"gap_count"`
}

type TrafficConnection struct {
	RequestedDestination string   `json:"requested_destination,omitempty"`
	DestinationIP        string   `json:"destination_ip,omitempty"`
	DestinationPort      uint16   `json:"destination_port,omitempty"`
	DomainSource         string   `json:"domain_source,omitempty"`
	Sequence             uint64   `json:"sequence,omitempty"`
	ID                   string   `json:"id"`
	User                 string   `json:"user,omitempty"`
	InboundID            string   `json:"inbound_id,omitempty"`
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
	Upload               string   `json:"upload_bytes"`
	Download             string   `json:"download_bytes"`
	StartedAt            string   `json:"started_at"`
	ClosedAt             string   `json:"closed_at,omitempty"`
}

type Snapshot struct {
	SchemaVersion  int                 `json:"schema_version"`
	NodeID         string              `json:"node_id"`
	LedgerID       string              `json:"ledger_id"`
	Seq            int64               `json:"snapshot_seq"`
	StartedAt      string              `json:"started_at"`
	SampledAt      *string             `json:"sampled_at"`
	SourceEpoch    *string             `json:"source_epoch"`
	ConfigHash     *string             `json:"config_hash"`
	Inbounds       []LedgerInbound     `json:"inbounds,omitempty"`
	Outbounds      []LedgerOutbound    `json:"outbounds,omitempty"`
	LocalUsers     []LedgerLocalUser   `json:"local_users,omitempty"`
	ManagedUsers   []LedgerLocalUser   `json:"managed_users,omitempty"`
	Connections    []TrafficConnection `json:"connections,omitempty"`
	ConnectionSeq  uint64              `json:"connection_sequence,omitempty"`
	ConnectionFeed bool                `json:"connection_feed,omitempty"`
	TotalInbounds  int                 `json:"total_inbounds,omitempty"`
	Quality        DataQuality         `json:"data_quality"`
	Checksum       string              `json:"checksum"`
}

func (s *Snapshot) Seal() {
	m, _ := decodeObject(canonicalBytes(s))
	delete(m, "checksum")
	s.Checksum = digestValue(m)
}

type seriesTotal struct {
	Scope      string `json:"scope"`
	Key        string `json:"key"`
	Protocol   string `json:"protocol,omitempty"`
	Port       int    `json:"port,omitempty"`
	Upload     int64  `json:"upload"`
	Download   int64  `json:"download"`
	StartedAt  string `json:"started_at"`
	Active     bool   `json:"active"`
	Tag        string `json:"tag,omitempty"`
	HistoryTag string `json:"history_tag,omitempty"`
}

type cursorEntry struct {
	Up   int64 `json:"up"`
	Down int64 `json:"down"`
	Seen bool  `json:"seen"`
}

type ledgerDisk struct {
	Format         int                    `json:"format"`
	AckedConn      int64                  `json:"acked_connection_seq"`
	Pending        []queuedConn           `json:"pending_connections,omitempty"`
	LedgerID       string                 `json:"ledger_id"`
	NodeID         string                 `json:"node_id"`
	StartedAt      string                 `json:"started_at"`
	Seq            int64                  `json:"snapshot_seq"`
	GapCount       int64                  `json:"gap_count"`
	Integrity      string                 `json:"integrity_state"`
	SourceEpoch    string                 `json:"source_epoch"`
	SampledAt      string                 `json:"sampled_at"`
	ConfigHash     string                 `json:"config_hash"`
	TotalInbounds  int                    `json:"total_inbounds"`
	Epoch          string                 `json:"cursor_epoch"`
	GracefulClosed bool                   `json:"graceful_closed,omitempty"`
	StatsConnSeq   uint64                 `json:"stats_conn_seq"`
	Series         map[string]seriesTotal `json:"series"`
	Cursors        map[string]cursorEntry `json:"cursors"`
	ConnNextSeq    int64                  `json:"conn_next_seq"`
	ConnGap        bool                   `json:"conn_gap"`
}

type queuedConn struct {
	Seq  int64             `json:"seq"`
	Item TrafficConnection `json:"item"`
}

const maxQueuedConnections = 16384

type DurableLedger struct {
	mu   sync.Mutex
	path string
	data ledgerDisk
}

const ledgerFormat = 2

func OpenLedger(dir, nodeID string) (*DurableLedger, error) {
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, err
	}
	l := &DurableLedger{path: filepath.Join(dir, "ledger.json")}
	legacyPath := filepath.Join(dir, "connections.json")
	raw, err := os.ReadFile(l.path)
	switch {
	case os.IsNotExist(err):
		if _, err := os.Stat(legacyPath); !os.IsNotExist(err) {
			return nil, fmt.Errorf("missing ledger for existing connection queue")
		}
		l.data = ledgerDisk{Format: ledgerFormat, LedgerID: randomID("ledger"), NodeID: nodeID, StartedAt: nowUTC(), Integrity: "ok"}
		if err := l.commit(l.data); err != nil {
			return nil, err
		}
	case err != nil:
		return nil, err
	default:
		if err := json.Unmarshal(raw, &l.data); err != nil {
			return nil, fmt.Errorf("parse ledger: %w", err)
		}
		if l.data.LedgerID == "" || l.data.ConnNextSeq < 0 {
			return nil, fmt.Errorf("invalid ledger identity or cursor")
		}
		if l.data.NodeID != "" && nodeID != "" && l.data.NodeID != nodeID {
			return nil, fmt.Errorf("ledger node_id mismatch: have %s want %s", l.data.NodeID, nodeID)
		}
		switch l.data.Format {
		case 0:
			if err := l.migrateQueue(legacyPath); err != nil {
				return nil, err
			}
		case ledgerFormat:
			if err := l.data.validateQueue(); err != nil {
				return nil, err
			}
		default:
			return nil, fmt.Errorf("unsupported ledger format %d", l.data.Format)
		}
	}
	if l.data.Series == nil {
		l.data.Series = map[string]seriesTotal{}
	}
	if l.data.Cursors == nil {
		l.data.Cursors = map[string]cursorEntry{}
	}
	return l, nil
}

func (d ledgerDisk) validateQueue() error {
	if d.AckedConn < 0 || d.AckedConn > d.ConnNextSeq {
		return fmt.Errorf("invalid confirmed connection sequence")
	}
	prev := d.AckedConn
	for _, e := range d.Pending {
		if e.Seq <= prev || e.Seq > d.ConnNextSeq || e.Item.ID == "" {
			return fmt.Errorf("invalid pending connection at sequence %d", e.Seq)
		}
		prev = e.Seq
	}
	return nil
}

func (l *DurableLedger) migrateQueue(path string) error {
	d := l.data
	raw, err := os.ReadFile(path)
	switch {
	case err == nil:
		if err := json.Unmarshal(raw, &d.Pending); err != nil {
			return fmt.Errorf("parse legacy connection queue: %w", err)
		}
		// Old agents removed confirmed entries from the front. Their queue could
		// reach disk before the ledger's watermark during an interrupted sample.
		if len(d.Pending) != 0 {
			d.AckedConn = d.Pending[0].Seq - 1
			last := d.Pending[len(d.Pending)-1].Seq
			if last < d.ConnNextSeq {
				d.ConnGap = true
			}
			d.ConnNextSeq = max(d.ConnNextSeq, last)
		} else {
			d.AckedConn = d.ConnNextSeq
		}
	case os.IsNotExist(err):
		d.ConnGap = d.ConnGap || d.ConnNextSeq > 0
	default:
		return err
	}
	if err := d.validateQueue(); err != nil {
		return err
	}
	d.Format = ledgerFormat
	if err := l.commit(d); err != nil {
		return err
	}
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}

func (l *DurableLedger) BindNodeID(nodeID string) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.data.NodeID == nodeID {
		return nil
	}
	if l.data.NodeID != "" {
		return fmt.Errorf("ledger already bound to %s", l.data.NodeID)
	}
	d := l.data
	d.NodeID = nodeID
	return l.commit(d)
}

// commit publishes a new in-memory snapshot only after the complete ledger,
// including the connection queue and its acknowledgement, reaches disk.
func (l *DurableLedger) commit(d ledgerDisk) error {
	if err := atomicWriteFile(l.path, canonicalBytes(d), 0600); err != nil {
		return fmt.Errorf("persist traffic ledger: %w", err)
	}
	l.data = d
	return nil
}

// IngestStats folds an in-process sbctlstats sample into the durable ledger.
// When gracefulFlush is true (before a controlled reload), the subsequent new
// box.Box epoch is recorded cleanly without incrementing gap_count.
func (l *DurableLedger) IngestStats(svc *sbctlstats.Service, configHash string, manifest ManifestSpec, gracefulFlush bool) error {
	if svc == nil {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.data.NodeID == "" {
		return nil
	}
	epoch := svc.Epoch()
	afterSeq := l.data.StatsConnSeq
	if l.data.Epoch != epoch {
		afterSeq = 0
	}

	resp := svc.Query(sbctlstats.Request{
		Action:        "ledger_snapshot",
		RuntimeEpoch:  epoch,
		AfterSequence: afterSeq,
		Limit:         256,
	})
	if resp.Error != "" || resp.Counters == nil {
		return fmt.Errorf("stats query failed: %s", resp.Error)
	}

	d := l.data
	d.Series = maps.Clone(d.Series)
	d.Cursors = maps.Clone(d.Cursors)
	d.Pending = slices.Clip(d.Pending)
	if d.SourceEpoch != "" && d.Epoch != "" && d.Epoch != epoch {
		if !d.GracefulClosed {
			d.GapCount++
		}
		d.Cursors = map[string]cursorEntry{}
	}
	d.Epoch = epoch
	d.GracefulClosed = gracefulFlush

	inMap := map[string]sbctlstats.CounterItem{}
	for _, it := range resp.Inbounds {
		inMap[it.Tag] = it
	}
	outMap := map[string]sbctlstats.CounterItem{}
	for _, it := range resp.Outbounds {
		outMap[it.Tag] = it
	}
	userMap := map[string]sbctlstats.CounterItem{}
	for _, it := range resp.LocalUsers {
		userMap[it.Tag] = it
	}
	managedUserMap := map[string]sbctlstats.CounterItem{}
	for _, it := range resp.ManagedUsers {
		managedUserMap[it.Tag] = it
	}

	for k, st := range d.Series {
		st.Active = false
		d.Series[k] = st
	}

	inboundIDByTag := map[string]string{}
	apply := func(scope, key, tag, protocol string, port int, curUp, curDown int64, found bool) {
		seriesKey := scope + ">>>" + key
		rec, exists := d.Series[seriesKey]
		if !exists {
			histTag := ""
			if scope == "inbound" && key == legacyInboundID(protocol, tag) {
				histTag = tag
			}
			rec = seriesTotal{
				Scope: scope, Key: key, Protocol: protocol, Port: port,
				StartedAt: nowUTC(), Active: true, Tag: tag, HistoryTag: histTag,
			}
		}
		cur := d.Cursors[seriesKey]
		if !found {
			curUp, curDown = cur.Up, cur.Down
		} else {
			cur.Seen = true
		}
		deltaUp := max(int64(0), curUp-cur.Up)
		deltaDown := max(int64(0), curDown-cur.Down)
		rec.Upload += deltaUp
		rec.Download += deltaDown
		rec.Port = port
		rec.Tag = tag
		rec.Active = true
		d.Series[seriesKey] = rec
		d.Cursors[seriesKey] = cursorEntry{Up: curUp, Down: curDown, Seen: cur.Seen}
	}

	for _, in := range manifest.Inbounds {
		id := in.InboundID
		if id == "" {
			id = legacyInboundID(in.Protocol, in.Tag)
		}
		inboundIDByTag[in.Tag] = id
		item, ok := inMap[in.Tag]
		apply("inbound", id, in.Tag, in.Protocol, in.Port, item.UploadBytes, item.DownloadBytes, ok)
	}
	for _, tag := range manifest.Outbounds {
		item, ok := outMap[tag]
		apply("outbound", tag, tag, "", 0, item.UploadBytes, item.DownloadBytes, ok)
	}
	for _, user := range manifest.LocalUsers {
		item, ok := userMap[user]
		apply("user", user, user, "", 0, item.UploadBytes, item.DownloadBytes, ok)
	}
	seenManaged := map[string]bool{}
	for _, user := range manifest.ManagedUsers {
		if user == "" || seenManaged[user] {
			continue
		}
		seenManaged[user] = true
		item, ok := managedUserMap[user]
		apply("managed_user", user, user, "", 0, item.UploadBytes, item.DownloadBytes, ok)
	}

	for {
		if resp.ConnectionsTruncated {
			d.ConnGap = true
		}
		for _, c := range resp.Connections {
			d.ConnNextSeq++
			tc := TrafficConnection{
				ID: c.ID, User: c.User, InboundID: inboundIDByTag[c.Inbound], Inbound: c.Inbound, InboundType: c.InboundType,
				Network: c.Network, Domain: c.Domain, Destination: c.Destination, Source: c.Source,
				RequestedDestination: c.RequestedDestination, DestinationIP: c.DestinationIP, DestinationPort: c.DestinationPort, DomainSource: c.DomainSource,
				Outbound: c.Outbound, OutboundType: c.OutboundType, Chain: c.Chain, Rule: c.Rule,
				Upload: strconv.FormatInt(c.UploadBytes, 10), Download: strconv.FormatInt(c.DownloadBytes, 10),
				StartedAt: c.StartedAt, ClosedAt: c.ClosedAt,
			}
			d.Pending = append(d.Pending, queuedConn{Seq: d.ConnNextSeq, Item: tc})
		}
		d.StatsConnSeq = resp.ConnectionSequence
		if !resp.More {
			break
		}
		resp = svc.Query(sbctlstats.Request{
			Action:        "connections",
			RuntimeEpoch:  epoch,
			AfterSequence: d.StatsConnSeq,
			Limit:         256,
		})
		if resp.Error != "" {
			return fmt.Errorf("read connection page: %s", resp.Error)
		}
	}
	if len(d.Pending) > maxQueuedConnections {
		d.Pending = append([]queuedConn(nil), d.Pending[len(d.Pending)-maxQueuedConnections:]...)
		d.ConnGap = true
	}

	d.SourceEpoch = epoch
	d.ConfigHash = configHash
	d.SampledAt = nowUTC()
	d.Integrity = "ok"
	d.TotalInbounds = manifest.TotalInbounds
	d.Seq++

	return l.commit(d)
}

func (l *DurableLedger) Snapshot() (Snapshot, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.data.Seq == 0 || l.data.NodeID == "" {
		return Snapshot{}, false
	}
	keys := make([]string, 0, len(l.data.Series))
	for k := range l.data.Series {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		a, b := l.data.Series[keys[i]], l.data.Series[keys[j]]
		if a.Scope != b.Scope {
			return a.Scope < b.Scope
		}
		if a.Tag != b.Tag {
			return a.Tag < b.Tag
		}
		return a.Key < b.Key
	})
	var inbounds []LedgerInbound
	var outbounds []LedgerOutbound
	var localUsers []LedgerLocalUser
	var managedUsers []LedgerLocalUser
	for _, k := range keys {
		r := l.data.Series[k]
		switch r.Scope {
		case "inbound":
			in := LedgerInbound{
				Tag: r.Tag, Protocol: r.Protocol,
				Upload: strconv.FormatInt(r.Upload, 10), Download: strconv.FormatInt(r.Download, 10),
				Port: r.Port, StartedAt: r.StartedAt, Active: r.Active,
			}
			if r.Key != legacyInboundID(r.Protocol, r.Tag) {
				in.InboundID, in.HistoryTag = r.Key, r.HistoryTag
			}
			inbounds = append(inbounds, in)
		case "outbound":
			outbounds = append(outbounds, LedgerOutbound{
				Tag: r.Tag, Upload: strconv.FormatInt(r.Upload, 10), Download: strconv.FormatInt(r.Download, 10),
				StartedAt: r.StartedAt, Active: r.Active,
			})
		case "user":
			localUsers = append(localUsers, LedgerLocalUser{
				Name: r.Key, Upload: strconv.FormatInt(r.Upload, 10), Download: strconv.FormatInt(r.Download, 10),
				StartedAt: r.StartedAt, Active: r.Active,
			})
		case "managed_user":
			managedUsers = append(managedUsers, LedgerLocalUser{
				Name: r.Key, Upload: strconv.FormatInt(r.Upload, 10), Download: strconv.FormatInt(r.Download, 10),
				StartedAt: r.StartedAt, Active: r.Active,
			})
		}
	}
	sampled := l.data.SampledAt
	srcEpoch := l.data.Epoch
	cfgHash := l.data.ConfigHash
	var sampledPtr, epochPtr, cfgPtr *string
	if sampled != "" {
		sampledPtr = &sampled
	}
	if srcEpoch != "" {
		epochPtr = &srcEpoch
	}
	if cfgHash != "" {
		cfgPtr = &cfgHash
	}
	snap := Snapshot{
		SchemaVersion:  1,
		NodeID:         l.data.NodeID,
		LedgerID:       l.data.LedgerID,
		Seq:            l.data.Seq,
		StartedAt:      l.data.StartedAt,
		SampledAt:      sampledPtr,
		SourceEpoch:    epochPtr,
		ConfigHash:     cfgPtr,
		Inbounds:       inbounds,
		Outbounds:      outbounds,
		LocalUsers:     localUsers,
		ManagedUsers:   managedUsers,
		ConnectionFeed: true,
		ConnectionSeq:  uint64(l.data.ConnNextSeq),
		TotalInbounds:  l.data.TotalInbounds,
		Quality: DataQuality{
			Integrity: l.data.Integrity,
			HasGap:    l.data.GapCount > 0,
			Gaps:      l.data.GapCount,
		},
	}
	snap.Seal()
	return snap, true
}

func (l *DurableLedger) ConnectionPage(after int64, limit int) (items []TrafficConnection, next int64, gap bool, more bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.connectionPageLocked(after, limit)
}

func (l *DurableLedger) pendingConnectionPage(limit int) (after int64, items []TrafficConnection, next int64, gap, more bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	after = l.data.AckedConn
	items, next, gap, more = l.connectionPageLocked(after, limit)
	return
}

func (l *DurableLedger) connectionPageLocked(after int64, limit int) (items []TrafficConnection, next int64, gap, more bool) {
	if limit <= 0 || limit > 256 {
		limit = 256
	}
	next = after
	gap = l.data.ConnGap
	if len(l.data.Pending) > 0 && l.data.Pending[0].Seq > after+1 {
		gap = true
	}

	for _, entry := range l.data.Pending {
		if entry.Seq <= after {
			continue
		}
		if len(items) >= limit {
			more = true
			break
		}
		if entry.Seq != next+1 {
			gap = true
		}
		items = append(items, entry.Item)
		next = entry.Seq
	}
	if !more && next < l.data.ConnNextSeq {
		gap = true
		next = l.data.ConnNextSeq
	}
	return items, next, gap, more
}

func (l *DurableLedger) AckConnections(ackedSeq int64) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if ackedSeq < 0 || ackedSeq > l.data.ConnNextSeq {
		return fmt.Errorf("invalid connection acknowledgement %d", ackedSeq)
	}
	if ackedSeq <= l.data.AckedConn {
		return nil
	}
	d := l.data
	cut := 0
	for cut < len(d.Pending) && d.Pending[cut].Seq <= ackedSeq {
		cut++
	}
	d.Pending = slices.Clone(d.Pending[cut:])
	d.AckedConn = ackedSeq
	return l.commit(d)
}
