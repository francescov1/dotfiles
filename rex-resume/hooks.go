package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const hookCommandMarker = "rex-resume hook"

// runHook handles Claude Code and Codex SessionStart hook payloads from stdin.
// Always exits 0 (fail-open) so hook issues can never disrupt an agent launch.
func runHook(agent string) int {
	blockID := strings.TrimSpace(os.Getenv("REX_BLOCK"))
	if blockID == "" {
		return 0
	}
	agent = strings.ToLower(strings.TrimSpace(agent))
	if agent != agentClaude && agent != agentCodex && agent != agentAgy {
		return 0
	}
	raw, err := io.ReadAll(io.LimitReader(os.Stdin, 1<<20))
	if err != nil || len(raw) == 0 {
		return 0
	}
	var payload struct {
		HookEventName string `json:"hook_event_name"`
		SessionID     string `json:"session_id"`
		CWD           string `json:"cwd"`
	}
	if err := json.Unmarshal(raw, &payload); err != nil {
		return 0
	}
	if strings.TrimSpace(payload.SessionID) == "" {
		return 0
	}
	rec := HookRecord{
		BlockID:     blockID,
		Agent:       agent,
		SessionUUID: strings.TrimSpace(payload.SessionID),
		CWD:         strings.TrimSpace(payload.CWD),
		PPID:        os.Getppid(),
		UpdatedAt:   time.Now().UTC().Format(time.RFC3339),
	}
	_ = writeJSONAtomic(hookRecordPath(blockID), rec)
	return 0
}

func hasHookCommand(path, agent string) bool {
	raw, err := os.ReadFile(path)
	if err != nil {
		return false
	}
	var root map[string]any
	if err := json.Unmarshal(raw, &root); err != nil {
		return false
	}
	hooks, ok := root["hooks"].(map[string]any)
	if !ok {
		return false
	}
	entries, ok := hooks["SessionStart"].([]any)
	if !ok {
		return false
	}
	wantSub := hookCommandMarker + " --agent " + agent
	for _, entry := range entries {
		em, ok := entry.(map[string]any)
		if !ok {
			continue
		}
		inner, ok := em["hooks"].([]any)
		if !ok {
			continue
		}
		for _, h := range inner {
			hm, ok := h.(map[string]any)
			if !ok {
				continue
			}
			cmd, _ := hm["command"].(string)
			if strings.Contains(cmd, wantSub) {
				return true
			}
		}
	}
	return false
}

func hasClaudeHook(home string) bool {
	return hasHookCommand(filepath.Join(home, ".claude", "settings.json"), agentClaude)
}

func hasCodexHook(home string) bool {
	return hasHookCommand(filepath.Join(home, ".codex", "hooks.json"), agentCodex)
}

// mergeSessionStartHook idempotently adds a SessionStart hook entry into a
// Claude settings.json or Codex hooks.json file, preserving every other key
// and hook entry and writing a timestamped backup before modifying an existing file.
func mergeSessionStartHook(path, binPath, agent string, dryRun bool) (changed bool, err error) {
	wantCmd := fmt.Sprintf("%s hook --agent %s", binPath, agent)
	wantSub := hookCommandMarker + " --agent " + agent

	var root map[string]any
	existed := false
	raw, readErr := os.ReadFile(path)
	if readErr == nil {
		existed = true
		if len(strings.TrimSpace(string(raw))) > 0 {
			if err := json.Unmarshal(raw, &root); err != nil {
				return false, fmt.Errorf("parse %s: %w", path, err)
			}
		}
	} else if !os.IsNotExist(readErr) {
		return false, readErr
	}
	if root == nil {
		root = map[string]any{}
	}

	hooks, ok := root["hooks"].(map[string]any)
	if !ok || hooks == nil {
		hooks = map[string]any{}
		root["hooks"] = hooks
	}

	var entries []any
	if existing, ok := hooks["SessionStart"].([]any); ok {
		entries = existing
	}

	// Check if already installed (update binary path if changed).
	for _, entry := range entries {
		em, ok := entry.(map[string]any)
		if !ok {
			continue
		}
		inner, ok := em["hooks"].([]any)
		if !ok {
			continue
		}
		for _, h := range inner {
			hm, ok := h.(map[string]any)
			if !ok {
				continue
			}
			cmd, _ := hm["command"].(string)
			if strings.Contains(cmd, wantSub) {
				if cmd == wantCmd {
					return false, nil
				}
				hm["command"] = wantCmd
				hm["timeout"] = 5
				changed = true
				break
			}
		}
		if changed {
			break
		}
	}

	if !changed {
		newEntry := map[string]any{
			"hooks": []any{
				map[string]any{
					"type":    "command",
					"command": wantCmd,
					"timeout": 5,
				},
			},
		}
		hooks["SessionStart"] = append(entries, newEntry)
		changed = true
	}

	if dryRun {
		return changed, nil
	}

	if existed {
		bak := fmt.Sprintf("%s.bak-%s", path, time.Now().UTC().Format("20060102T150405Z"))
		if err := os.WriteFile(bak, raw, 0o600); err != nil {
			return false, fmt.Errorf("backup %s: %w", path, err)
		}
	}
	if err := writeJSONAtomic(path, root); err != nil {
		return false, fmt.Errorf("write %s: %w", path, err)
	}
	return true, nil
}

func installAgentHooks(home, binPath string, dryRun bool) []string {
	var notes []string
	claudeDir := filepath.Join(home, ".claude")
	if info, err := os.Stat(claudeDir); err == nil && info.IsDir() {
		p := filepath.Join(claudeDir, "settings.json")
		changed, err := mergeSessionStartHook(p, binPath, agentClaude, dryRun)
		if err != nil {
			notes = append(notes, fmt.Sprintf("claude hook error: %v", err))
		} else if changed {
			notes = append(notes, fmt.Sprintf("claude hook updated (%s)", p))
		} else {
			notes = append(notes, "claude hook ok")
		}
	}

	codexDir := filepath.Join(home, ".codex")
	if info, err := os.Stat(codexDir); err == nil && info.IsDir() {
		p := filepath.Join(codexDir, "hooks.json")
		changed, err := mergeSessionStartHook(p, binPath, agentCodex, dryRun)
		if err != nil {
			notes = append(notes, fmt.Sprintf("codex hook error: %v", err))
		} else if changed {
			notes = append(notes, fmt.Sprintf("codex hook updated (%s)", p))
		} else {
			notes = append(notes, "codex hook ok")
		}
	}
	return notes
}
