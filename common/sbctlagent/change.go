package sbctlagent

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

// A node acknowledges a change only after its runtime, configuration, template
// and receipt agree. A crash before the journal is durably removed rolls the
// unacknowledged files back before the next instance is started.
type nodeChange struct {
	Format        int             `json:"format"`
	NodeID        string          `json:"node_id"`
	ConfigPath    string          `json:"config_path"`
	Config        *previousFile   `json:"config,omitempty"`
	Template      *previousFile   `json:"template,omitempty"`
	State         json.RawMessage `json:"previous_state"`
	runtime       []byte
	committing    bool
	resumeRuntime bool
}

type previousFile struct {
	Exists     bool   `json:"exists"`
	Data       []byte `json:"data,omitempty"`
	TargetHash string `json:"target_hash"`
}

func (s *Supervisor) journalPath() string { return filepath.Join(s.stateDir, "pending-change.json") }

func captureFile(path string, target []byte) (*previousFile, error) {
	if target == nil {
		return nil, nil
	}
	raw, err := os.ReadFile(path)
	if err != nil && !os.IsNotExist(err) {
		return nil, err
	}
	return &previousFile{Exists: err == nil, Data: raw, TargetHash: sha256Hex(target)}, nil
}

func (s *Supervisor) beginChange(config, template []byte) error {
	var err error
	p := &nodeChange{Format: 1, NodeID: s.nodeID(), runtime: s.activeRaw}
	if p.ConfigPath, err = filepath.Abs(s.configPath); err != nil {
		return err
	}
	if p.Config, err = captureFile(s.configPath, config); err != nil {
		return err
	}
	if p.Template, err = captureFile(s.templatePath(), template); err != nil {
		return err
	}
	if p.State, err = os.ReadFile(s.statePath()); err != nil {
		return err
	}
	if !json.Valid(p.State) {
		return errors.New("invalid saved node state")
	}
	s.pendingChange = p
	return atomicWriteFile(s.journalPath(), canonicalBytes(p), 0600)
}

func removeDurable(path string) error {
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		return err
	}
	dir, err := os.Open(filepath.Dir(path))
	if err != nil {
		return err
	}
	defer dir.Close()
	return dir.Sync()
}

func (f *previousFile) restore(path string, mode os.FileMode) error {
	if f == nil {
		return nil
	}
	current, err := os.ReadFile(path)
	if os.IsNotExist(err) && !f.Exists {
		return nil
	}
	if err != nil {
		return err
	}
	if f.Exists && bytes.Equal(current, f.Data) {
		return nil
	}
	if sha256Hex(current) != f.TargetHash {
		return fmt.Errorf("%s was independently edited during an interrupted change", filepath.Base(path))
	}
	if !f.Exists {
		return removeDurable(path)
	}
	return atomicWriteFile(path, f.Data, mode)
}

func (s *Supervisor) finishPending() error {
	p := s.pendingChange
	if p == nil {
		return nil
	}
	if !p.committing {
		if err := s.restoreChange(p); err != nil {
			if s.isRunning() && len(p.runtime) > 0 {
				p.resumeRuntime = true
			}
			s.closeRuntime()
			return rpcFail("ROLLBACK_FAILED", "节点变更等待恢复: "+err.Error())
		}
	}
	if err := removeDurable(s.journalPath()); err != nil {
		return rpcFail("IO_ERROR", "清理节点变更记录失败: "+err.Error())
	}
	s.pendingChange = nil
	return nil
}

func (s *Supervisor) restoreChange(p *nodeChange) error {
	cfgPath, err := filepath.Abs(s.configPath)
	if err != nil {
		return err
	}
	if p.Format != 1 || !identityRE.MatchString(p.NodeID) || cfgPath != p.ConfigPath || (s.nodeID() != "" && s.nodeID() != p.NodeID) {
		return errors.New("node change recovery identity or configuration path mismatch")
	}
	var state nodeStateDisk
	if err := json.Unmarshal(p.State, &state); err != nil {
		return err
	}
	if state.NodeID != "" && state.NodeID != p.NodeID {
		return errors.New("saved node state identity mismatch")
	}
	if err := p.Config.restore(s.configPath, 0640); err != nil {
		return err
	}
	if err := p.Template.restore(s.templatePath(), 0600); err != nil {
		return err
	}
	// Preserve the on-disk prior state when possible, including on a full disk.
	prior, err := os.ReadFile(s.statePath())
	if err != nil || !bytes.Equal(prior, p.State) {
		if err := atomicWriteFile(s.statePath(), p.State, 0600); err != nil {
			return err
		}
	}
	s.state = state
	s.stateWritePending = false
	if p.resumeRuntime || (s.isRunning() && !bytes.Equal(s.activeRaw, p.runtime)) {
		s.closeRuntime()
		if len(p.runtime) > 0 {
			if err := s.startRuntime(p.runtime); err != nil {
				return fmt.Errorf("restart prior runtime: %w", err)
			}
		}
	}
	return nil
}

func (s *Supervisor) recoverOnStartup() error {
	raw, err := os.ReadFile(s.journalPath())
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	var p nodeChange
	if err := json.Unmarshal(raw, &p); err != nil {
		return err
	}
	s.pendingChange = &p
	return s.finishPending()
}
