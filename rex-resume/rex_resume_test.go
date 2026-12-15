package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestFilterAgentArgs(t *testing.T) {
	tests := []struct {
		name        string
		agent       string
		raw         []string
		wantArgs    []string
		interactive bool
	}{
		{
			name:        "agy interactive keeps flags drops conversation and -i",
			agent:       agentAgy,
			raw:         []string{"antigravity", "--dangerously-skip-permissions", "--model", "gemini-4", "--conversation=11111111-1111-1111-1111-111111111111", "-i", "old prompt"},
			wantArgs:    []string{"--dangerously-skip-permissions", "--model", "gemini-4"},
			interactive: true,
		},
		{
			name:        "agy print mode is non-interactive",
			agent:       agentAgy,
			raw:         []string{"agy", "-p", "hello"},
			wantArgs:    nil,
			interactive: false,
		},
		{
			name:        "agy subcommand is non-interactive",
			agent:       agentAgy,
			raw:         []string{"agy", "conversations", "list"},
			wantArgs:    nil,
			interactive: false,
		},
		{
			name:        "claude keeps interactive flags drops resume continue prompt",
			agent:       agentClaude,
			raw:         []string{"claude", "--dangerously-skip-permissions", "--model", "opus", "--resume", "22222222-2222-2222-2222-222222222222", "-c", "--", "initial prompt"},
			wantArgs:    []string{"--dangerously-skip-permissions", "--model", "opus"},
			interactive: true,
		},
		{
			name:        "claude node wrapper strips script path",
			agent:       agentClaude,
			raw:         []string{"node", "/opt/homebrew/bin/claude", "--model=opus", "--verbose"},
			wantArgs:    []string{"--model=opus", "--verbose"},
			interactive: true,
		},
		{
			name:        "claude print mode rejected",
			agent:       agentClaude,
			raw:         []string{"claude", "-p", "one-shot"},
			wantArgs:    nil,
			interactive: false,
		},
		{
			name:        "codex keeps flags across resume subcommand",
			agent:       agentCodex,
			raw:         []string{"codex", "resume", "--full-auto", "-m", "gpt-5", "33333333-3333-3333-3333-333333333333", "old prompt"},
			wantArgs:    []string{"--full-auto", "-m", "gpt-5"},
			interactive: true,
		},
		{
			name:        "codex exec subcommand rejected",
			agent:       agentCodex,
			raw:         []string{"codex", "exec", "run tests"},
			wantArgs:    nil,
			interactive: false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := filterAgentArgs(tc.agent, tc.raw)
			if ok != tc.interactive {
				t.Fatalf("interactive = %v, want %v (got args=%v)", ok, tc.interactive, got)
			}
			if !reflect.DeepEqual(got, tc.wantArgs) {
				t.Fatalf("args = %#v, want %#v", got, tc.wantArgs)
			}
		})
	}
}

func TestClassifyAgent(t *testing.T) {
	if got := classifyAgent("antigravity", []string{"/usr/local/bin/antigravity"}); got != agentAgy {
		t.Fatalf("antigravity -> %q", got)
	}
	if got := classifyAgent("claude", []string{"claude"}); got != agentClaude {
		t.Fatalf("claude -> %q", got)
	}
	if got := classifyAgent("node", []string{"node", "/usr/local/lib/node_modules/@anthropic-ai/claude-code/cli.js"}); got != agentClaude {
		t.Fatalf("node claude-code -> %q", got)
	}
	if got := classifyAgent("codex", []string{"codex", "--full-auto"}); got != agentCodex {
		t.Fatalf("codex -> %q", got)
	}
	if got := classifyAgent("codex", []string{"codex", "app-server", "--managed-daemon"}); got != "" {
		t.Fatalf("codex app-server should be ignored, got %q", got)
	}
}

func TestBuildLaunchCommand(t *testing.T) {
	notice := "System notice: This machine rebooted"

	agyCmd := buildLaunchCommand(SavedAgent{
		Agent:       agentAgy,
		SessionUUID: "11111111-1111-1111-1111-111111111111",
		CWD:         "/tmp/work dir",
		Args:        []string{"--dangerously-skip-permissions"},
	}, notice)
	if !strings.Contains(agyCmd, "cd '/tmp/work dir' && agy '--dangerously-skip-permissions' '--conversation=11111111-1111-1111-1111-111111111111'") {
		t.Fatalf("unexpected agy cmd: %s", agyCmd)
	}
	if strings.Contains(agyCmd, "-i") || strings.Contains(agyCmd, notice) {
		t.Fatalf("agy cmd must NOT pass notice via -i: %s", agyCmd)
	}

	claudeCmd := buildLaunchCommand(SavedAgent{
		Agent:       agentClaude,
		SessionUUID: "22222222-2222-2222-2222-222222222222",
		CWD:         "/home/u/repo",
		Args:        []string{"--model", "opus"},
		Env:         map[string]string{"CLAUDE_CONFIG_DIR": "/home/u/.claude-alt"},
	}, notice)
	wantClaude := "cd '/home/u/repo' && CLAUDE_CONFIG_DIR='/home/u/.claude-alt' claude '--model' 'opus' '--resume=22222222-2222-2222-2222-222222222222' -- 'System notice: This machine rebooted'"
	if claudeCmd != wantClaude {
		t.Fatalf("claude cmd =\n  %s\nwant:\n  %s", claudeCmd, wantClaude)
	}

	codexCmd := buildLaunchCommand(SavedAgent{
		Agent:       agentCodex,
		SessionUUID: "33333333-3333-3333-3333-333333333333",
		CWD:         "/home/u/repo",
		Args:        []string{"--full-auto"},
		Env:         map[string]string{"CODEX_HOME": "/home/u/.codex-alt"},
	}, notice)
	wantCodex := "cd '/home/u/repo' && CODEX_HOME='/home/u/.codex-alt' codex resume '--full-auto' '33333333-3333-3333-3333-333333333333' 'System notice: This machine rebooted'"
	if codexCmd != wantCodex {
		t.Fatalf("codex cmd =\n  %s\nwant:\n  %s", codexCmd, wantCodex)
	}
}

func TestRestoreStateMachinePredicates(t *testing.T) {
	snap := &Snapshot{BootID: "boot-1", RexInstance: "inst-1"}
	st := &State{RestoredBootID: "boot-1", RestoredInstance: "inst-1"}

	// Normal steady state -> no restore needed.
	if got := restoreReason(snap, st, "boot-1", "inst-1"); got != reasonNone {
		t.Fatalf("steady state = %q, want empty", got)
	}
	if pendingRestore(snap, st, "boot-1", "inst-1") {
		t.Fatalf("steady state must not be pending")
	}

	// Machine reboot -> machine_reboot, pendingRestore=true (blocks snapshot clobber!).
	if got := restoreReason(snap, st, "boot-2", "inst-2"); got != reasonMachineReboot {
		t.Fatalf("reboot = %q, want %q", got, reasonMachineReboot)
	}
	if !pendingRestore(snap, st, "boot-2", "inst-2") {
		t.Fatalf("reboot must be pending")
	}

	// Same boot, new Rex instance -> rex_restart.
	if got := restoreReason(snap, st, "boot-1", "inst-2"); got != reasonRexRestart {
		t.Fatalf("rex restart = %q, want %q", got, reasonRexRestart)
	}

	// Once state records (boot-2, inst-2) restored -> no longer pending.
	st2 := &State{RestoredBootID: "boot-2", RestoredInstance: "inst-2"}
	if got := restoreReason(snap, st2, "boot-2", "inst-2"); got != reasonNone {
		t.Fatalf("after restore = %q, want empty", got)
	}

	// Double reboot (boot-2 -> boot-3) even before snapshot refreshed -> machine_reboot again!
	if got := restoreReason(snap, st2, "boot-3", "inst-3"); got != reasonMachineReboot {
		t.Fatalf("double reboot = %q, want %q", got, reasonMachineReboot)
	}

	// Crash-recovery per-block journal: kept on same epoch, cleared on new epoch.
	stCrash := &State{
		HandledBootID:   "boot-2",
		HandledInstance: "inst-2",
		HandledBlocks:   map[string]string{"blk-1": "restored"},
	}
	hSame := handledForEpoch(stCrash, "boot-2", "inst-2")
	if hSame["blk-1"] != "restored" {
		t.Fatalf("same epoch handled missing blk-1: %#v", hSame)
	}
	hNew := handledForEpoch(stCrash, "boot-3", "inst-3")
	if len(hNew) != 0 {
		t.Fatalf("new epoch handled should be empty: %#v", hNew)
	}
}

func TestMergeSessionStartHookPreservesExistingAndIsIdempotent(t *testing.T) {
	dir := t.TempDir()
	claudePath := filepath.Join(dir, "settings.json")
	orig := `{
  "model": "opus",
  "hooks": {
    "SessionStart": [
      {
        "hooks": [
          {
            "type": "command",
            "command": "/home/u/.office-bin/office.sh hook claude-code"
          }
        ]
      }
    ],
    "PreToolUse": [
      {
        "matcher": "Bash",
        "hooks": [{"type": "command", "command": "/home/u/.local/bin/agent-guard hook --cli claude --event pre-tool"}]
      }
    ]
  }
}`
	if err := os.WriteFile(claudePath, []byte(orig), 0o600); err != nil {
		t.Fatal(err)
	}

	changed, err := mergeSessionStartHook(claudePath, "/home/u/.local/bin/rex-resume", agentClaude, false)
	if err != nil {
		t.Fatalf("first merge: %v", err)
	}
	if !changed {
		t.Fatalf("expected changed=true on first merge")
	}

	// Backup file must exist.
	baks, _ := filepath.Glob(claudePath + ".bak-*")
	if len(baks) != 1 {
		t.Fatalf("expected 1 backup file, got %v", baks)
	}

	// Existing keys and hooks must be preserved.
	raw, err := os.ReadFile(claudePath)
	if err != nil {
		t.Fatal(err)
	}
	var parsed map[string]any
	if err := json.Unmarshal(raw, &parsed); err != nil {
		t.Fatal(err)
	}
	if parsed["model"] != "opus" {
		t.Fatalf("lost top-level model key: %v", parsed["model"])
	}
	hooks := parsed["hooks"].(map[string]any)
	if _, ok := hooks["PreToolUse"]; !ok {
		t.Fatalf("lost PreToolUse hooks")
	}
	ss := hooks["SessionStart"].([]any)
	if len(ss) != 2 {
		t.Fatalf("expected 2 SessionStart entries (office.sh + rex-resume), got %d", len(ss))
	}
	if !hasHookCommand(claudePath, agentClaude) {
		t.Fatalf("hasHookCommand returned false after install")
	}

	// Second call must be a no-op (no duplicate entry, no extra backup).
	changed2, err := mergeSessionStartHook(claudePath, "/home/u/.local/bin/rex-resume", agentClaude, false)
	if err != nil {
		t.Fatalf("second merge: %v", err)
	}
	if changed2 {
		t.Fatalf("expected changed=false on idempotent rerun")
	}
	baks2, _ := filepath.Glob(claudePath + ".bak-*")
	if len(baks2) != 1 {
		t.Fatalf("expected still 1 backup after no-op, got %v", baks2)
	}
}

func TestExtractCodexResumeUUID(t *testing.T) {
	u := "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
	if got := extractCodexResumeUUID([]string{"codex", "resume", "--full-auto", "-m", "gpt-5", u, "prompt"}); got != u {
		t.Fatalf("got %q, want %q", got, u)
	}
	if got := extractCodexResumeUUID([]string{"codex", "exec", u}); got != "" {
		t.Fatalf("exec should return empty, got %q", got)
	}
}

func TestIsBlockIdleShellLinuxAndDarwinLogin(t *testing.T) {
	// Linux idle zsh
	if !isBlockIdleShell(rexBlockProcess{
		Child:      &rexProcessEntry{PID: 100, Name: "zsh", Argv0: "-zsh"},
		Foreground: &rexProcessEntry{PID: 100, Name: "zsh", Argv0: "-zsh"},
	}) {
		t.Fatalf("linux idle zsh should be idle")
	}
	// macOS idle zsh spawned under /usr/bin/login
	if !isBlockIdleShell(rexBlockProcess{
		Child:      &rexProcessEntry{PID: 100, Name: "login", Path: "/usr/bin/login"},
		Foreground: &rexProcessEntry{PID: 105, Name: "zsh", Argv0: "-zsh"},
	}) {
		t.Fatalf("darwin login->zsh should be idle")
	}
	// macOS busy with sleep under login->zsh
	if isBlockIdleShell(rexBlockProcess{
		Child:      &rexProcessEntry{PID: 100, Name: "login", Path: "/usr/bin/login"},
		Foreground: &rexProcessEntry{PID: 200, Name: "sleep", Argv0: "sleep"},
	}) {
		t.Fatalf("darwin login->sleep must not be idle")
	}
}
