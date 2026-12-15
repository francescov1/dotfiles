package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"
)

const (
	reasonNone          = ""
	reasonMachineReboot = "machine_reboot"
	reasonRexRestart    = "rex_restart"
)

// SavedAgent captures one live interactive agent process inside a Rex terminal block.
type SavedAgent struct {
	SessionID    string            `json:"session_id"`
	SessionLabel string            `json:"session_label,omitempty"`
	WindowID     string            `json:"window_id,omitempty"`
	WindowLabel  string            `json:"window_label,omitempty"`
	BlockID      string            `json:"block_id"`
	BlockName    string            `json:"block_name,omitempty"`
	Agent        string            `json:"agent"` // "agy", "claude", "codex"
	SessionUUID  string            `json:"session_uuid"`
	CWD          string            `json:"cwd"`
	Args         []string          `json:"args,omitempty"` // preserved interactive flags (excluding argv0 and resume/prompt flags)
	Env          map[string]string `json:"env,omitempty"`  // non-secret config dir overrides (CLAUDE_CONFIG_DIR, CODEX_HOME)
	PID          int               `json:"pid"`
	RootIsAgent  bool              `json:"root_is_agent,omitempty"`
	Source       string            `json:"source,omitempty"` // how session_uuid was resolved
	ObservedAt   string            `json:"observed_at"`
}

// Snapshot is the durable pre-reboot/pre-restart snapshot of all live agents in Rex.
type Snapshot struct {
	Version     int          `json:"version"`
	BootID      string       `json:"boot_id"`
	RexInstance string       `json:"rex_instance"`
	CapturedAt  string       `json:"captured_at"`
	Sessions    int          `json:"sessions"`
	Blocks      int          `json:"blocks"`
	Agents      []SavedAgent `json:"agents"`
}

// State tracks durable restore completion and per-block idempotency journal.
type State struct {
	Version          int               `json:"version"`
	RestoredBootID   string            `json:"restored_boot_id,omitempty"`
	RestoredInstance string            `json:"restored_instance,omitempty"`
	HandledBootID    string            `json:"handled_boot_id,omitempty"`
	HandledInstance  string            `json:"handled_instance,omitempty"`
	HandledBlocks    map[string]string `json:"handled_blocks,omitempty"` // block_id -> outcome
	UpdatedAt        string            `json:"updated_at,omitempty"`
}

// BlockRestoreResult records the restore outcome for a single Rex block.
type BlockRestoreResult struct {
	BlockID     string `json:"block_id"`
	BlockName   string `json:"block_name,omitempty"`
	Agent       string `json:"agent"`
	SessionUUID string `json:"session_uuid"`
	CWD         string `json:"cwd"`
	Status      string `json:"status"` // "restored", "notified_native", "already_handled", "skipped_busy", "skipped_missing", "failed", "dry_run"
	Detail      string `json:"detail,omitempty"`
	ManualCmd   string `json:"manual_cmd,omitempty"`
}

// RestoreReport summarizes a restore pass for observability and manual recovery.
type RestoreReport struct {
	Version       int                  `json:"version"`
	Reason        string               `json:"reason"`
	BootID        string               `json:"boot_id"`
	RexInstance   string               `json:"rex_instance"`
	PrevBootID    string               `json:"prev_boot_id,omitempty"`
	PrevInstance  string               `json:"prev_instance,omitempty"`
	StartedAt     string               `json:"started_at"`
	CompletedAt   string               `json:"completed_at"`
	DryRun        bool                 `json:"dry_run,omitempty"`
	Results       []BlockRestoreResult `json:"results"`
	RestoredCount int                  `json:"restored_count"`
	NotifiedCount int                  `json:"notified_count"`
	SkippedCount  int                  `json:"skipped_count"`
	FailedCount   int                  `json:"failed_count"`
}

// HookRecord is written by SessionStart hooks for fast, exact block -> session_id lookup.
type HookRecord struct {
	BlockID     string `json:"block_id"`
	Agent       string `json:"agent"`
	SessionUUID string `json:"session_uuid"`
	CWD         string `json:"cwd,omitempty"`
	PPID        int    `json:"ppid,omitempty"`
	UpdatedAt   string `json:"updated_at"`
}

func homeDir() string {
	if h := os.Getenv("HOME"); h != "" {
		return h
	}
	h, _ := os.UserHomeDir()
	return h
}

func stateDir() string {
	if d := strings.TrimSpace(os.Getenv("REX_RESUME_STATE_DIR")); d != "" {
		return d
	}
	if xdg := strings.TrimSpace(os.Getenv("XDG_STATE_HOME")); xdg != "" {
		return filepath.Join(xdg, "rex-resume")
	}
	return filepath.Join(homeDir(), ".local", "state", "rex-resume")
}

func snapshotPath() string    { return filepath.Join(stateDir(), "snapshot.json") }
func statePath() string       { return filepath.Join(stateDir(), "state.json") }
func lockPath() string        { return filepath.Join(stateDir(), "lock") }
func hooksDir() string        { return filepath.Join(stateDir(), "hooks") }
func historyDir() string      { return filepath.Join(stateDir(), "history") }
func lastRestorePath() string { return filepath.Join(stateDir(), "last-restore.json") }

func sanitizeBlockFilename(blockID string) string {
	var b strings.Builder
	for _, r := range blockID {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			b.WriteRune(r)
		} else {
			b.WriteByte('_')
		}
	}
	if b.Len() == 0 {
		return "unknown"
	}
	return b.String()
}

func hookRecordPath(blockID string) string {
	return filepath.Join(hooksDir(), sanitizeBlockFilename(blockID)+".json")
}

// acquireLock holds an exclusive advisory flock on stateDir/lock.
func acquireLock() (*os.File, error) {
	if err := os.MkdirAll(stateDir(), 0o700); err != nil {
		return nil, fmt.Errorf("mkdir state dir: %w", err)
	}
	f, err := os.OpenFile(lockPath(), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open lock: %w", err)
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil {
		f.Close()
		return nil, fmt.Errorf("flock: %w", err)
	}
	return f, nil
}

func releaseLock(f *os.File) {
	if f == nil {
		return
	}
	_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
	_ = f.Close()
}

func writeJSONAtomic(path string, v any) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	tmp := fmt.Sprintf("%s.tmp.%d.%d", path, os.Getpid(), time.Now().UnixNano())
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

func readSnapshot(path string) (*Snapshot, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	var s Snapshot
	if err := json.Unmarshal(raw, &s); err != nil {
		return nil, err
	}
	return &s, nil
}

func readState(path string) (*State, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return &State{Version: 1}, nil
		}
		return nil, err
	}
	var st State
	if err := json.Unmarshal(raw, &st); err != nil {
		return nil, err
	}
	if st.Version == 0 {
		st.Version = 1
	}
	return &st, nil
}

func readHookRecord(blockID string) *HookRecord {
	raw, err := os.ReadFile(hookRecordPath(blockID))
	if err != nil {
		return nil
	}
	var rec HookRecord
	if err := json.Unmarshal(raw, &rec); err != nil {
		return nil
	}
	if rec.SessionUUID == "" || rec.Agent == "" {
		return nil
	}
	return &rec
}

// ---- Pure state-machine predicates (matching spec/RexResume.tla) -----------

// restoreReason returns machine_reboot, rex_restart, or "" if no restore is needed.
func restoreReason(snap *Snapshot, st *State, curBoot, curInst string) string {
	if snap == nil || snap.BootID == "" {
		return reasonNone
	}
	if st != nil && st.RestoredBootID == curBoot && st.RestoredInstance == curInst {
		return reasonNone
	}
	if snap.BootID != curBoot {
		return reasonMachineReboot
	}
	if snap.RexInstance != "" && curInst != "" && snap.RexInstance != curInst {
		return reasonRexRestart
	}
	return reasonNone
}

// pendingRestore reports whether a snapshot from an older epoch awaits restoration.
// Mirrors PendingRestore in spec/RexResume.tla to prevent snapshot clobbering.
func pendingRestore(snap *Snapshot, st *State, curBoot, curInst string) bool {
	return restoreReason(snap, st, curBoot, curInst) != reasonNone
}

// handledForEpoch returns the durable per-block handled map for (curBoot, curInst),
// or a fresh empty map if the journal is from an older epoch.
func handledForEpoch(st *State, curBoot, curInst string) map[string]string {
	out := make(map[string]string)
	if st == nil {
		return out
	}
	if st.HandledBootID == curBoot && st.HandledInstance == curInst {
		for k, v := range st.HandledBlocks {
			out[k] = v
		}
	}
	return out
}

func archiveSnapshot(snap *Snapshot) {
	if snap == nil {
		return
	}
	dir := historyDir()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return
	}
	name := fmt.Sprintf("snapshot-%s.json", time.Now().UTC().Format("20060102T150405Z"))
	_ = writeJSONAtomic(filepath.Join(dir, name), snap)

	// Retain at most 20 historical snapshots.
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) <= 20 {
		return
	}
	var names []string
	for _, e := range entries {
		if !e.IsDir() && strings.HasPrefix(e.Name(), "snapshot-") && strings.HasSuffix(e.Name(), ".json") {
			names = append(names, e.Name())
		}
	}
	sort.Strings(names)
	for i := 0; i < len(names)-20; i++ {
		_ = os.Remove(filepath.Join(dir, names[i]))
	}
}
