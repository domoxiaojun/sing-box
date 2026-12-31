package sbctlagent

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/sbctlstats"
	"github.com/sagernet/sing-box/option"
)

type BoxInstance interface {
	Close() error
	Inbound() adapter.InboundManager
	SBCTLStats() *sbctlstats.Service
}

type InstanceFactory func(rawJSON []byte) (BoxInstance, context.CancelFunc, error)

type SupervisorConfig struct {
	TrafficInterface string
	ControlURL       string
	NodeID           string
	NodeName         string
	NodeRegion       string
	PublicHost       string
	AgentToken       string
	RegistrationCode string
	JoinToken        string
	StateDir         string
	ConfigPath       string
	Version          string
	BuildID          string
	Factory          InstanceFactory
	LogRing          *LogRing
}

type agentCredDisk struct {
	NodeID     string `json:"node_id"`
	ControlURL string `json:"control_url"`
	AgentToken string `json:"agent_token"`
}

type LiveRateItem struct {
	Tag         string `json:"tag"`
	UploadBps   int64  `json:"upload_bps"`
	DownloadBps int64  `json:"download_bps"`
}

type LivePayload struct {
	RateValid         bool                    `json:"rate_valid"`
	Targets           *sbctlstats.LiveTargets `json:"targets,omitempty"`
	SampledAt         string                  `json:"sampled_at"`
	UploadBps         int64                   `json:"upload_bps"`
	DownloadBps       int64                   `json:"download_bps"`
	ActiveConnections int                     `json:"active_connections"`
	Inbounds          []LiveRateItem          `json:"inbounds,omitempty"`
	Outbounds         []LiveRateItem          `json:"outbounds,omitempty"`
	ActiveItems       []TrafficConnection     `json:"active_items,omitempty"`
}

type Supervisor struct {
	cfg        SupervisorConfig
	configPath string
	stateDir   string
	version    string
	buildID    string
	httpClient *http.Client

	rpcMu             sync.Mutex
	stateWritePending bool
	pendingChange     *nodeChange
	state             nodeStateDisk
	ledger            *DurableLedger
	minutes           *minuteSpool
	hostMetrics       *hostMetricsSampler
	logRing           *LogRing

	instMu     sync.RWMutex
	instance   BoxInstance
	instCancel context.CancelFunc
	activeRaw  []byte
	startedAt  string
	epoch      string

	registerMu     sync.Mutex
	credMu         sync.RWMutex
	assignedNodeID string
	agentToken     string
}

func computeExecutableHash() string {
	if envHash := strings.TrimSpace(os.Getenv("SBCTL_ENGINE_BUILD_ID")); hashRE.MatchString(envHash) {
		return envHash
	}
	exe, err := os.Executable()
	if err == nil {
		if f, err := os.Open(exe); err == nil {
			defer f.Close()
			if data, err := io.ReadAll(io.LimitReader(f, 128<<20)); err == nil && len(data) > 0 {
				return sha256Hex(data)
			}
		}
	}
	return sha256Hex([]byte("sing-box-embedded"))
}

func NewSupervisor(cfg SupervisorConfig) (*Supervisor, error) {
	if cfg.StateDir == "" {
		cfg.StateDir = "/var/lib/sing-box/sbctl"
	}
	if err := os.MkdirAll(cfg.StateDir, 0700); err != nil {
		return nil, err
	}
	if cfg.BuildID == "" {
		cfg.BuildID = computeExecutableHash()
	}
	cfg.ControlURL = strings.TrimRight(strings.TrimSpace(cfg.ControlURL), "/")

	logRing := cfg.LogRing
	if logRing == nil {
		logRing = NewLogRing(defaultLogRingCap)
	}
	s := &Supervisor{
		cfg:         cfg,
		configPath:  cfg.ConfigPath,
		stateDir:    cfg.StateDir,
		version:     cfg.Version,
		buildID:     cfg.BuildID,
		agentToken:  strings.TrimSpace(cfg.AgentToken),
		httpClient:  &http.Client{Timeout: 35 * time.Second},
		hostMetrics: newHostMetricsSampler(cfg.StateDir),
		logRing:     logRing,
	}
	if err := s.recoverOnStartup(); err != nil {
		return nil, err
	}
	if raw, err := os.ReadFile(s.statePath()); err == nil {
		if err := json.Unmarshal(raw, &s.state); err != nil {
			return nil, fmt.Errorf("read node state: %w", err)
		}
	} else if !os.IsNotExist(err) {
		return nil, err
	}
	if s.state.Revoked == nil {
		s.state.Revoked = map[string]bool{}
	}
	if s.state.RetiringInbounds == nil {
		s.state.RetiringInbounds = map[string]string{}
	}
	if s.state.MaintenanceReceipts == nil {
		s.state.MaintenanceReceipts = map[string]MaintenanceReceipt{}
	}
	if raw, err := os.ReadFile(s.agentCredPath()); err == nil {
		var saved agentCredDisk
		if err := json.Unmarshal(raw, &saved); err != nil {
			return nil, fmt.Errorf("read agent credentials: %w", err)
		} else {
			if s.agentToken == "" && saved.ControlURL == cfg.ControlURL && (s.cfg.NodeID == "" || saved.NodeID == s.cfg.NodeID) {
				s.agentToken = saved.AgentToken
			}
			if s.cfg.NodeID == "" && saved.NodeID != "" {
				s.cfg.NodeID = saved.NodeID
			}
		}
	} else if !os.IsNotExist(err) {
		return nil, err
	}
	if s.cfg.NodeID == "" {
		s.cfg.NodeID = s.state.NodeID
	}
	if s.cfg.NodeID == "" && strings.TrimSpace(s.cfg.JoinToken) != "" {
		s.cfg.NodeID = sanitizeHostnameNodeID(s.containerLabel())
	}
	if !identityRE.MatchString(s.cfg.NodeID) || (s.state.NodeID != "" && s.state.NodeID != s.cfg.NodeID) {
		return nil, errors.New("invalid node ID or state belongs to another node")
	}
	s.assignedNodeID = s.cfg.NodeID
	ledgerNodeID := s.assignedNodeID
	if s.agentToken == "" && strings.TrimSpace(s.cfg.JoinToken) != "" && s.state.NodeID == "" {
		// Defer ledger identity binding until /api/v1/agent/join returns the final unique node_id.
		ledgerNodeID = ""
	}
	ledger, err := OpenLedger(cfg.StateDir, ledgerNodeID)
	if err != nil {
		return nil, err
	}
	s.ledger = ledger
	s.minutes, err = openMinutes(cfg.StateDir, time.Now())
	if err != nil {
		return nil, err
	}
	return s, nil
}

func sanitizeHostnameNodeID(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	var b strings.Builder
	prevSep := false
	for _, r := range s {
		switch {
		case (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9'):
			b.WriteRune(r)
			prevSep = false
		case r == '-' || r == '_' || r == '.' || r == ' ':
			if b.Len() > 0 && !prevSep {
				b.WriteByte('_')
				prevSep = true
			}
		}
		if b.Len() >= 36 {
			break
		}
	}
	out := strings.Trim(b.String(), "_-")
	if len(out) < 2 || !identityRE.MatchString(out) {
		return "node"
	}
	return out
}

func (s *Supervisor) statePath() string     { return filepath.Join(s.stateDir, "state.json") }
func (s *Supervisor) templatePath() string  { return filepath.Join(s.stateDir, "template.json") }
func (s *Supervisor) agentCredPath() string { return filepath.Join(s.stateDir, "agent.json") }

func (s *Supervisor) nodeID() string {
	s.credMu.RLock()
	id := s.assignedNodeID
	s.credMu.RUnlock()
	if id != "" {
		return id
	}
	return s.cfg.NodeID
}

func (s *Supervisor) containerLabel() string {
	if h, err := os.Hostname(); err == nil && h != "" {
		return h
	}
	return "sing-box"
}

func (s *Supervisor) saveStateLocked() error {
	err := atomicWriteFile(s.statePath(), canonicalBytes(s.state), 0600)
	s.stateWritePending = err != nil
	if err != nil {
		return rpcFail("IO_ERROR", "保存节点状态失败: "+err.Error())
	}
	return nil
}

func (s *Supervisor) readDiskConfig() ([]byte, M, error) {
	raw, err := os.ReadFile(s.configPath)
	if err != nil {
		return nil, nil, rpcFail("CONFIG_READ", "读取配置文件失败: "+err.Error())
	}
	cfg, err := decodeObject(raw)
	if err != nil {
		return nil, nil, rpcFail("INVALID_JSON", "配置文件 JSON 无效: "+err.Error())
	}
	return raw, cfg, nil
}

func (s *Supervisor) isRunning() bool {
	s.instMu.RLock()
	defer s.instMu.RUnlock()
	return s.instance != nil
}

func (s *Supervisor) activeConfigHash() string {
	s.instMu.RLock()
	defer s.instMu.RUnlock()
	if len(s.activeRaw) == 0 {
		return ""
	}
	return sha256Hex(s.activeRaw)
}

func (s *Supervisor) activeEpoch() string {
	s.instMu.RLock()
	defer s.instMu.RUnlock()
	return s.epoch
}

func (s *Supervisor) runtimeInfoLocked(rev int64) M {
	s.instMu.RLock()
	running := s.instance != nil
	started := s.startedAt
	cfgHash := ""
	semHash := ""
	if len(s.activeRaw) > 0 {
		cfgHash = sha256Hex(s.activeRaw)
		if obj, err := decodeObject(s.activeRaw); err == nil {
			semHash = digestValue(obj)
		}
	}
	s.instMu.RUnlock()
	var users []string
	if s.state.LatestRequest != nil {
		for _, u := range s.state.LatestRequest.Document.Users {
			users = append(users, u.UserID)
		}
	}
	if users == nil {
		users = []string{}
	}
	return M{
		"container_id":  s.containerLabel(),
		"started_at":    started,
		"running":       running,
		"paused":        false,
		"restarting":    false,
		"config_hash":   cfgHash,
		"semantic_hash": semHash,
		"node_revision": rev,
		"users":         users,
		"image_digest":  "sha256:" + s.buildID,
	}
}

func (s *Supervisor) recordControlledLocked(cfg M) {
	h := digestValue(cfg)
	if s.state.ConfigEventSeq == 0 || h != s.state.SemanticHash {
		s.state.ConfigEventSeq++
	}
	s.state.SemanticHash = h
	s.state.AdoptedHash = h
	s.state.PendingSync = false
}

func (s *Supervisor) refreshObservationLocked(cfg M) {
	h := digestValue(cfg)
	if s.state.ConfigEventSeq == 0 || h != s.state.SemanticHash {
		s.state.ConfigEventSeq++
		s.state.SemanticHash = h
	}
	if s.state.AdoptedHash != "" && h != s.state.AdoptedHash {
		s.state.PendingSync = true
	}
}

func (s *Supervisor) observedExternalChangeLocked() bool {
	if s.state.AdoptedHash == "" {
		return false
	}
	_, cfg, err := s.readDiskConfig()
	if err != nil {
		return false
	}
	return digestValue(cfg) != s.state.AdoptedHash || s.state.PendingSync
}

func (s *Supervisor) StartInitial() error {
	raw, cfg, err := s.readDiskConfig()
	if err != nil {
		return err
	}
	s.rpcMu.Lock()
	defer s.rpcMu.Unlock()
	if err := s.startRuntime(raw); err != nil {
		return err
	}
	s.refreshObservationLocked(cfg)
	if err := s.saveStateLocked(); err != nil {
		s.closeRuntime()
		return err
	}
	if err := s.flushStatsLocked(false); err != nil {
		s.closeRuntime()
		return err
	}
	return nil
}

func (s *Supervisor) startRuntime(raw []byte) error {
	inst, cancel, err := s.cfg.Factory(raw)
	if err != nil {
		return err
	}
	started := nowUTC()
	epoch := s.containerLabel() + "@" + started
	if st := inst.SBCTLStats(); st != nil {
		epoch = st.Epoch()
	}
	s.instMu.Lock()
	s.instance, s.instCancel, s.activeRaw, s.startedAt, s.epoch = inst, cancel, bytes.Clone(raw), started, epoch
	s.instMu.Unlock()
	return nil
}

func (s *Supervisor) closeRuntime() {
	s.instMu.Lock()
	inst, cancel := s.instance, s.instCancel
	s.instance, s.instCancel, s.activeRaw, s.startedAt, s.epoch = nil, nil, nil, "", ""
	s.instMu.Unlock()
	if cancel != nil {
		cancel()
	}
	if inst != nil {
		_ = inst.Close()
	}
}

func (s *Supervisor) StopInstance() error {
	s.rpcMu.Lock()
	defer s.rpcMu.Unlock()
	err := s.flushStatsLocked(true)
	s.closeRuntime()
	return err
}

func (s *Supervisor) flushStatsLocked(graceful bool) error {
	s.instMu.RLock()
	inst := s.instance
	raw := append([]byte(nil), s.activeRaw...)
	s.instMu.RUnlock()
	if inst == nil || inst.SBCTLStats() == nil || len(raw) == 0 {
		return nil
	}
	cfg, err := decodeObject(raw)
	if err != nil {
		return err
	}
	manifest := buildManifest(cfg, s.state)
	return s.ledger.IngestStats(inst.SBCTLStats(), sha256Hex(raw), manifest, graceful)
}

// reloadInProcessLocked flushes stats from the active instance, closes it to
// release bound sockets, starts the new instance, and automatically restores
// the previous configuration in memory if startup fails.
func (s *Supervisor) reloadInProcessLocked(newRaw []byte) error {
	if err := s.flushStatsLocked(true); err != nil {
		return rpcFail("LEDGER_WRITE_FAILED", err.Error())
	}
	oldRaw := s.activeRaw
	s.closeRuntime()
	if err := s.startRuntime(newRaw); err != nil {
		if len(oldRaw) == 0 {
			return rpcFail("PREFLIGHT_FAILED", "候选配置启动失败，当前没有运行实例: "+err.Error())
		}
		if restoreErr := s.startRuntime(oldRaw); restoreErr != nil {
			return rpcFail("ROLLBACK_FAILED", "候选配置和原配置都未能启动，节点已停止服务")
		}
		return rpcFail("PREFLIGHT_FAILED", "候选配置启动失败，原实例已用旧配置恢复: "+err.Error())
	}
	return nil
}

func (s *Supervisor) preserveOriginalConfigOnce(disk []byte) {
	if s == nil || s.stateDir == "" || len(disk) == 0 {
		return
	}
	origPath := filepath.Join(s.stateDir, "config.json.orig")
	if _, err := os.Stat(origPath); err == nil {
		return
	}
	_ = atomicWriteFile(origPath, disk, 0600)
}

// Pre-stage the file before disturbing live traffic, then commit it after
// activation. On a commit error restore the last running configuration.
func (s *Supervisor) activateConfig(raw []byte, activate func() error) error {
	disk, err := os.ReadFile(s.configPath)
	if err != nil {
		return rpcFail("IO_ERROR", err.Error())
	}
	s.preserveOriginalConfigOnce(disk)
	staged, err := stageFile(s.configPath, raw, 0640)
	if err != nil {
		return rpcFail("IO_ERROR", err.Error())
	}
	defer os.Remove(staged)
	oldRaw := s.activeRaw
	if err := activate(); err != nil {
		return err
	}
	if err := commitFile(staged, s.configPath); err != nil {
		s.closeRuntime()
		oldDisk, readErr := os.ReadFile(s.configPath)
		if readErr != nil || !bytes.Equal(oldDisk, disk) {
			if restoreErr := atomicWriteFile(s.configPath, disk, 0640); restoreErr != nil {
				return rpcFail("ROLLBACK_FAILED", "配置写入失败且磁盘配置未恢复，节点已停止服务")
			}
		}
		if len(oldRaw) > 0 {
			if err := s.startRuntime(oldRaw); err != nil {
				return rpcFail("ROLLBACK_FAILED", "配置写入失败且原实例未恢复，节点已停止服务")
			}
		}
		return rpcFail("IO_ERROR", err.Error())
	}
	return nil
}

func (s *Supervisor) applyNewConfigBytes(newRaw []byte) error {
	return s.activateConfig(newRaw, func() error { return s.reloadInProcessLocked(newRaw) })
}

func stripManagedUsers(cfg M, managedTags map[string]bool) M {
	cloned, _ := decodeObject(canonicalBytes(cfg))
	for _, rv := range sliceVal(cloned["inbounds"]) {
		in := mapVal(rv)
		if managedTags[strVal(in["tag"])] {
			delete(in, "users")
		}
	}
	return cloned
}

// User order has no effect on authentication. Retain duplicate entries when
// comparing so malformed or ambiguous changes still take the normal apply path.
func sameInboundUsers(left, right any) bool {
	sorted := func(raw any) []string {
		values := sliceVal(raw)
		keys := make([]string, len(values))
		for i, v := range values {
			keys[i] = string(canonicalBytes(v))
		}
		slices.Sort(keys)
		return keys
	}
	return slices.Equal(sorted(left), sorted(right))
}

func (s *Supervisor) applyAuthorizationConfigLocked(eps []Endpoint, newRaw []byte) error {
	inst, curRaw := s.instance, s.activeRaw // Caller owns rpcMu for the whole transition.
	if inst == nil || inst.Inbound() == nil {
		return s.applyNewConfigBytes(newRaw)
	}
	cur, err := decodeObject(curRaw)
	if err != nil {
		return err
	}
	next, err := decodeObject(newRaw)
	if err != nil {
		return err
	}
	tags := make(map[string]bool, len(eps))
	for _, ep := range eps {
		tags[ep.Tag] = true
	}
	if digestValue(stripManagedUsers(cur, tags)) != digestValue(stripManagedUsers(next, tags)) {
		return s.applyNewConfigBytes(newRaw)
	}
	type update struct {
		inbound adapter.ManagedAnyTLSInbound
		users   []option.AnyTLSUser
	}
	var updates []update
	for _, ep := range eps {
		from, to := findInboundByTag(cur, ep.Tag), findInboundByTag(next, ep.Tag)
		if sameInboundUsers(from["users"], to["users"]) {
			continue
		}
		inb, _ := inst.Inbound().Get(ep.Tag)
		anytls, ok := inb.(adapter.ManagedAnyTLSInbound)
		if ep.Protocol != "anytls" || !ok {
			return s.applyNewConfigBytes(newRaw)
		}
		var users []option.AnyTLSUser
		for _, raw := range sliceVal(to["users"]) {
			u := mapVal(raw)
			users = append(users, option.AnyTLSUser{Name: strVal(u["name"]), Password: strVal(u["password"])})
		}
		updates = append(updates, update{anytls, users})
	}
	return s.activateConfig(newRaw, func() error {
		for _, change := range updates {
			if err := change.inbound.UpdateSBCTLUsers(change.users); err != nil {
				// A preceding inbound may already be using the new list.
				s.closeRuntime()
				if restoreErr := s.startRuntime(curRaw); restoreErr != nil {
					return rpcFail("ROLLBACK_FAILED", "更新入口用户失败且原实例未恢复，节点已停止服务")
				}
				return rpcFail("APPLY_FAILED", err.Error())
			}
		}
		s.instMu.Lock()
		s.activeRaw = bytes.Clone(newRaw)
		s.instMu.Unlock()
		return nil
	})
}

func (s *Supervisor) handleStatsRPC(body M) (M, error) {
	s.rpcMu.Lock()
	if err := s.finishPending(); err != nil {
		s.rpcMu.Unlock()
		return nil, err
	}
	runningStats := s.instance != nil && s.instance.SBCTLStats() != nil
	err := s.flushStatsLocked(false)
	s.rpcMu.Unlock()
	if err != nil {
		return nil, rpcFail("LEDGER_WRITE_FAILED", err.Error())
	}

	if len(body) == 0 {
		snap, ok := s.ledger.Snapshot()
		if !ok {
			return nil, rpcFail("NO_SAMPLE", "账本尚无采样")
		}
		m, _ := decodeObject(canonicalBytes(snap))
		return m, nil
	}
	action := strVal(body["action"])
	switch action {
	case "inspect":
		return M{
			"ready":          runningStats,
			"version":        s.version,
			"schema_version": sbctlstats.SchemaVersion,
			"node_id":        s.nodeID(),
			"runtime_epoch":  s.activeEpoch(),
		}, nil
	case "connections":
		after := intVal(body["after"])
		if after < 0 {
			return nil, rpcFail("ACTION_REJECTED", "连接游标无效")
		}
		items, next, gap, more := s.ledger.ConnectionPage(after, 128)
		snap, _ := s.ledger.Snapshot()
		if items == nil {
			items = []TrafficConnection{}
		}
		return M{
			"node_id":   s.nodeID(),
			"ledger_id": snap.LedgerID,
			"next":      next,
			"gap":       gap,
			"more":      more,
			"items":     items,
		}, nil
	default:
		return nil, rpcFail("ACTION_REJECTED", "未知统计动作")
	}
}

func (s *Supervisor) token() string {
	s.credMu.RLock()
	defer s.credMu.RUnlock()
	return s.agentToken
}

func (s *Supervisor) ensureRegistered(ctx context.Context) error {
	if s.token() != "" {
		return nil
	}
	// Both loops start concurrently, but a registration code can be consumed only once.
	s.registerMu.Lock()
	defer s.registerMu.Unlock()
	if s.token() != "" {
		return nil
	}
	joinTok := strings.TrimSpace(s.cfg.JoinToken)
	if s.cfg.RegistrationCode == "" && joinTok == "" {
		return errors.New("missing SBCTL_AGENT_TOKEN, SBCTL_JOIN_TOKEN, or (SBCTL_NODE_ID + SBCTL_REGISTRATION_CODE)")
	}
	var rnd [16]byte
	_, _ = rand.Read(rnd[:])
	pubKey := "sbctl-singbox-" + hex.EncodeToString(rnd[:])
	caps := M{"embedded": true, "hot_reload": true, "hot_users": false, "hot_users_anytls": true, "hot_users_tuic": false, "live_telemetry": true, "stats": true, "host_metrics": true, "logs": true, "user_connection_audit": true, "outbound_change": true, "create_raw": true, "acme_status": true}

	var resp M
	var err error
	if s.cfg.RegistrationCode != "" && s.nodeID() != "" {
		resp, err = s.requestJSON(ctx, http.MethodPost, "/api/v1/agent/register", "", M{
			"node_id":           s.nodeID(),
			"registration_code": s.cfg.RegistrationCode,
			"public_key":        pubKey,
			"version":           s.version,
			"capabilities":      caps,
		}, 15*time.Second)
	} else {
		hostname, _ := os.Hostname()
		payload := M{
			"join_token":      joinTok,
			"node_id":         s.nodeID(),
			"name":            strings.TrimSpace(s.cfg.NodeName),
			"hostname":        strings.TrimSpace(hostname),
			"region":          strings.TrimSpace(s.cfg.NodeRegion),
			"public_host":     strings.TrimSpace(s.cfg.PublicHost),
			"public_key":      pubKey,
			"version":         s.version,
			"engine_build_id": s.buildID,
			"capabilities":    caps,
		}
		resp, err = s.requestJSON(ctx, http.MethodPost, "/api/v1/agent/join", "", payload, 15*time.Second)
	}
	if err != nil {
		return err
	}
	tok := strVal(resp["agent_token"])
	if tok == "" {
		return errors.New("controller returned empty agent_token")
	}
	assignedID := strVal(resp["node_id"])
	if assignedID == "" {
		assignedID = s.nodeID()
	}
	if bindErr := s.ledger.BindNodeID(assignedID); bindErr != nil {
		return bindErr
	}
	if err := atomicWriteFile(s.agentCredPath(), canonicalBytes(agentCredDisk{
		NodeID:     assignedID,
		ControlURL: s.cfg.ControlURL,
		AgentToken: tok,
	}), 0600); err != nil {
		return err
	}
	s.credMu.Lock()
	s.assignedNodeID = assignedID
	s.agentToken = tok
	s.credMu.Unlock()
	return nil
}

func (s *Supervisor) requestJSON(ctx context.Context, method, path, tok string, payload any, timeout time.Duration) (M, error) {
	var body io.Reader
	if payload != nil {
		body = bytes.NewReader(canonicalBytes(payload))
	}
	reqCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, method, s.cfg.ControlURL+path, body)
	if err != nil {
		return nil, err
	}
	if tok != "" {
		req.Header.Set("Authorization", "Bearer "+tok)
	}
	if payload != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := s.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode/100 != 2 {
		return nil, fmt.Errorf("status %d: %s", resp.StatusCode, strings.TrimSpace(string(data)))
	}
	return decodeObject(data)
}

func (s *Supervisor) BuildTelemetryPayload() (M, bool) {
	payload, err := s.buildTelemetryPayload()
	return payload, err == nil && payload != nil
}

func (s *Supervisor) buildTelemetryPayload() (M, error) {
	s.rpcMu.Lock()
	if err := s.finishPending(); err != nil {
		s.rpcMu.Unlock()
		return nil, err
	}
	if err := s.flushStatsLocked(false); err != nil {
		s.rpcMu.Unlock()
		return nil, rpcFail("LEDGER_WRITE_FAILED", err.Error())
	}

	raw, cfg, cfgErr := s.readDiskConfig()
	if cfgErr == nil {
		s.refreshObservationLocked(cfg)
	}
	eventSeq := s.state.ConfigEventSeq
	semHash := s.state.SemanticHash
	extDrift := s.observedExternalChangeLocked()
	var inboundIDMap = map[string]string{}
	for _, ep := range s.state.Endpoints {
		inboundIDMap[ep.Tag] = ep.InboundID
	}
	s.rpcMu.Unlock()

	snap, ok := s.ledger.Snapshot()
	if !ok {
		return nil, nil
	}
	after, conns, nextSeq, connGap, connMore := s.ledger.pendingConnectionPage(128)
	if conns == nil {
		conns = []TrafficConnection{}
	}

	var live LivePayload
	s.instMu.RLock()
	inst := s.instance
	s.instMu.RUnlock()
	if inst != nil && inst.SBCTLStats() != nil {
		q := inst.SBCTLStats().Query(sbctlstats.Request{Action: "counters"})
		live.SampledAt = q.SampledAt
		live.Targets = q.Targets
		if q.Counters != nil {
			live.RateValid = q.Counters.RateValid
			live.UploadBps = q.Counters.UploadBps
			live.DownloadBps = q.Counters.DownloadBps
			live.ActiveConnections = q.Counters.ActiveConnections
		}
		for _, in := range q.Inbounds {
			if !in.RateValid {
				continue
			}
			live.Inbounds = append(live.Inbounds, LiveRateItem{Tag: in.Tag, UploadBps: in.UploadBps, DownloadBps: in.DownloadBps})
		}
		for _, out := range q.Outbounds {
			if !out.RateValid {
				continue
			}
			live.Outbounds = append(live.Outbounds, LiveRateItem{Tag: out.Tag, UploadBps: out.UploadBps, DownloadBps: out.DownloadBps})
		}
		for _, ac := range q.ActiveConnections {
			live.ActiveItems = append(live.ActiveItems, TrafficConnection{
				ID: ac.ID, User: ac.User, InboundID: inboundIDMap[ac.Inbound], Inbound: ac.Inbound, InboundType: ac.InboundType,
				Network: ac.Network, Domain: ac.Domain, Destination: ac.Destination, Source: ac.Source,
				RequestedDestination: ac.RequestedDestination, DestinationIP: ac.DestinationIP, DestinationPort: ac.DestinationPort, DomainSource: ac.DomainSource,
				Outbound: ac.Outbound, OutboundType: ac.OutboundType, Chain: ac.Chain, Rule: ac.Rule,
				Upload: strconv.FormatInt(ac.UploadBytes, 10), Download: strconv.FormatInt(ac.DownloadBytes, 10),
				StartedAt: ac.StartedAt,
			})
		}
	}

	cfgHash := ""
	if cfgErr == nil {
		cfgHash = sha256Hex(raw)
	}
	payload := M{
		"node_id":          s.nodeID(),
		"version":          s.version,
		"engine_build_id":  s.buildID,
		"runtime_epoch":    s.activeEpoch(),
		"config_hash":      cfgHash,
		"config_event_seq": eventSeq,
		"semantic_hash":    semHash,
		"config_external":  extDrift,
		"snapshot":         snap,
		"connections":      conns,
		"connection_after": after,
		"connection_next":  nextSeq,
		"connection_gap":   connGap,
		"connection_more":  connMore,
		"live":             live,
	}
	if err := s.minutes.offer(time.Now(), payload); err != nil {
		return nil, rpcFail("LEDGER_WRITE_FAILED", err.Error())
	}
	if nic := observedHostInterface(s.cfg.TrafficInterface); nic != nil {
		payload["host_interface"] = nic
	}
	if s.hostMetrics != nil {
		if hm := s.hostMetrics.Sample(false); hm != nil {
			payload["host_metrics"] = hm
		}
	}
	return payload, nil
}

func (s *Supervisor) PushTelemetryOnce(ctx context.Context) (time.Duration, error) {
	if err := s.ensureRegistered(ctx); err != nil {
		return 5 * time.Second, err
	}
	payload, err := s.buildTelemetryPayload()
	if err != nil {
		return 5 * time.Second, err
	}
	if payload == nil {
		return 2 * time.Second, nil
	}
	resp, err := s.requestJSON(ctx, http.MethodPost, "/api/v1/agent/telemetry", s.token(), payload, 15*time.Second)
	if err != nil {
		return 5 * time.Second, err
	}
	acked := intVal(resp["acked_connection_seq"])
	if !boolVal(resp["accepted"]) || acked != intVal(payload["connection_next"]) {
		return 5 * time.Second, errors.New("controller did not confirm submitted connection page")
	}
	if err := s.ledger.AckConnections(acked); err != nil {
		return 5 * time.Second, rpcFail("LEDGER_WRITE_FAILED", err.Error())
	}
	if err := s.minutes.accept(resp, payload); err != nil {
		return 5 * time.Second, rpcFail("MINUTE_ACK_FAILED", err.Error())
	}
	if boolVal(payload["connection_more"]) {
		return 200 * time.Millisecond, nil
	}
	if ms := intVal(resp["next_interval_ms"]); ms >= 500 && ms <= 30000 {
		return time.Duration(ms) * time.Millisecond, nil
	}
	if intVal(resp["live_subscribers"]) > 0 {
		return 1500 * time.Millisecond, nil
	}
	return 5 * time.Second, nil
}

func (s *Supervisor) PollControlOnce(ctx context.Context, waitSec int) (time.Duration, error) {
	if err := s.ensureRegistered(ctx); err != nil {
		return 3 * time.Second, err
	}
	tok := s.token()
	poll, err := s.requestJSON(ctx, http.MethodGet, fmt.Sprintf("/api/v1/agent/poll?wait=%d", waitSec), tok, nil, time.Duration(waitSec+10)*time.Second)
	if err != nil {
		return 3 * time.Second, err
	}
	cmd := mapVal(poll["command"])
	if len(cmd) == 0 {
		delay := time.Duration(intVal(poll["poll_after_seconds"])) * time.Second
		if delay < 200*time.Millisecond || delay > 10*time.Second {
			delay = 500 * time.Millisecond
		}
		return delay, nil
	}
	cmdID := strVal(cmd["id"])
	req := mapVal(cmd["request"])
	var res M
	var execErr error
	if boolVal(req["stats"]) {
		res, execErr = s.handleStatsRPC(mapVal(req["body"]))
	} else {
		res, execErr = s.HandleRPC(mapVal(req["body"]))
	}
	receiptBody := M{"command_id": cmdID}
	if execErr != nil {
		var fault *RPCFault
		if errors.As(execErr, &fault) {
			receiptBody["error"] = fault
		} else {
			receiptBody["error"] = &RPCFault{Code: "AGENT_EXECUTION_FAILED", Message: execErr.Error()}
		}
	} else {
		if res == nil {
			res = M{}
		}
		receiptBody["result"] = res
	}
	_, err = s.requestJSON(ctx, http.MethodPost, "/api/v1/agent/receipt", tok, receiptBody, 15*time.Second)
	return 0, err
}

func sleepCtx(ctx context.Context, d time.Duration) bool {
	if d <= 0 {
		return ctx.Err() != nil
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return true
	case <-t.C:
		return false
	}
}

func (s *Supervisor) Run(ctx context.Context) (err error) {
	if err := s.StartInitial(); err != nil {
		return err
	}
	defer func() { err = errors.Join(err, s.StopInstance()) }()

	sigCtx, stopSig := signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM)
	defer stopSig()

	hupCh := make(chan os.Signal, 1)
	signal.Notify(hupCh, syscall.SIGHUP)
	defer signal.Stop(hupCh)

	var wg sync.WaitGroup
	wg.Add(3)
	go func() {
		defer wg.Done()
		timer := time.NewTicker(5 * time.Second)
		defer timer.Stop()
		failed := false
		for {
			s.instMu.RLock()
			var c sbctlstats.Counters
			epoch := ""
			if inst := s.instance; inst != nil && inst.SBCTLStats() != nil {
				c = inst.SBCTLStats().InstantCounters()
				epoch = inst.SBCTLStats().Epoch()
			}
			at := time.Now()
			s.instMu.RUnlock()
			err := s.minutes.observe(at, epoch, c)
			if err != nil && !failed {
				log.Printf("sbctl: persisting minute sample failed: %v", err)
			} else if err == nil && failed {
				log.Print("sbctl: minute sampling recovered")
			}
			failed = err != nil
			select {
			case <-sigCtx.Done():
				return
			case <-timer.C:
			}
		}
	}()
	go func() {
		defer wg.Done()
		backoff := time.Second
		for {
			if sigCtx.Err() != nil {
				return
			}
			delay, err := s.PollControlOnce(sigCtx, 20)
			if err != nil {
				if sleepCtx(sigCtx, backoff) {
					return
				}
				backoff = min(backoff*2, 15*time.Second)
				continue
			}
			backoff = time.Second
			if sleepCtx(sigCtx, delay) {
				return
			}
		}
	}()
	go func() {
		defer wg.Done()
		var failed bool
		for {
			if sigCtx.Err() != nil {
				return
			}
			delay, pushErr := s.PushTelemetryOnce(sigCtx)
			if pushErr != nil && !failed && sigCtx.Err() == nil {
				var fault *RPCFault
				if errors.As(pushErr, &fault) && fault.Code == "LEDGER_WRITE_FAILED" {
					log.Printf("sbctl: %s", fault)
				} else {
					log.Print("sbctl: telemetry delivery failed; retrying")
				}
			} else if pushErr == nil && failed {
				log.Print("sbctl: telemetry delivery recovered")
			}
			failed = pushErr != nil
			if sleepCtx(sigCtx, delay) {
				return
			}
		}
	}()

	for {
		select {
		case <-sigCtx.Done():
			wg.Wait()
			return nil
		case <-hupCh:
			s.rpcMu.Lock()
			if err := s.finishPending(); err != nil {
				s.rpcMu.Unlock()
				log.Print("sbctl: reload deferred during configuration recovery")
				continue
			}
			if raw, cfg, err := s.readDiskConfig(); err == nil {
				if err := s.reloadInProcessLocked(raw); err == nil {
					s.refreshObservationLocked(cfg)
					if err := s.saveStateLocked(); err != nil {
						log.Printf("sbctl: %s", err)
					}
				} else {
					log.Printf("sbctl: configuration reload failed (running=%t)", s.isRunning())
				}
			}
			s.rpcMu.Unlock()
		}
	}
}
