package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"
)

// TestIsolatedRexRebootE2E proves end-to-end crash/reboot restoration against a real
// isolated Rex server (separate unix socket + state dir, never touching live user Rex).
func TestIsolatedRexRebootE2E(t *testing.T) {
	if runtime.GOOS != "linux" && runtime.GOOS != "darwin" {
		t.Skip("isolated rex e2e test runs on linux and darwin")
	}
	rexBin := findRexBinary()
	if rexBin == "" {
		t.Skip("rex binary not installed")
	}
	goBin, err := exec.LookPath("go")
	if err != nil {
		t.Skip("go binary not in PATH")
	}

	tmp := t.TempDir()
	if resolved, err := filepath.EvalSymlinks(tmp); err == nil {
		tmp = resolved
	}
	fakeHome := filepath.Join(tmp, "home")
	stateDirPath := filepath.Join(tmp, "rex-resume-state")
	rexStateDir := filepath.Join(tmp, "rex-state")
	mockBinDir := filepath.Join(tmp, "bin")
	mockLogDir := filepath.Join(tmp, "logs")
	// Keep unix socket path well below macOS's 104-byte sun_path limit.
	sockDir, err := os.MkdirTemp("/tmp", "rr-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(sockDir) })
	sockPath := filepath.Join(sockDir, "r.sock")
	serverURL := "unix://" + sockPath
	rexConfigPath := filepath.Join(tmp, "init.lua")

	for _, d := range []string{
		fakeHome, stateDirPath, rexStateDir, mockBinDir, mockLogDir,
		filepath.Join(tmp, "work-agy"),
		filepath.Join(tmp, "work-claude"),
		filepath.Join(tmp, "work-codex"),
		filepath.Join(tmp, "work-busy"),
	} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}

	// Ensure login shells inside the isolated Rex server keep HOME=fakeHome and mockBinDir first in PATH
	// (macOS /usr/bin/login resets HOME before launching zsh, and /etc/zprofile runs path_helper).
	rcContent := fmt.Sprintf("export HOME=%s\nexport PATH=%s:\"$PATH\"\n", shellQuote(fakeHome), shellQuote(mockBinDir))
	for _, rc := range []string{".profile", ".bashrc", ".zshenv", ".zprofile", ".zshrc"} {
		if err := os.WriteFile(filepath.Join(fakeHome, rc), []byte(rcContent), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	// Write minimal init.lua matching our dotfiles config (disables native claude/codex rules).
	luaCfg := `rex.set("resume.trust.claude", false)
rex.set("resume.trust.codex", false)
`
	if err := os.WriteFile(rexConfigPath, []byte(luaCfg), 0o644); err != nil {
		t.Fatal(err)
	}

	// Build real rex-resume binary into mockBinDir.
	rexResumeBin := filepath.Join(mockBinDir, "rex-resume")
	if out, err := exec.Command(goBin, "build", "-o", rexResumeBin, ".").CombinedOutput(); err != nil {
		t.Fatalf("build rex-resume: %v\n%s", err, out)
	}

	// Build a tiny mock agent binary and install it as agy, claude, and codex.
	buildMockAgents(t, goBin, tmp, mockBinDir)

	baseEnv := append(os.Environ(),
		"HOME="+fakeHome,
		"SHELL=/bin/sh",
		"PATH="+mockBinDir+":"+os.Getenv("PATH"),
		"REX_RESUME_STATE_DIR="+stateDirPath,
		"REX_RESUME_SERVER="+serverURL,
		"REX_RESUME_SETTLE=0.3",
		"REX_RESUME_SHELL_SETTLE=0.5",
		"REX_RESUME_LAUNCH_TIMEOUT=15",
		"REX_RESUME_SKIP_NET_WAIT=1",
		"MOCK_LOG_DIR="+mockLogDir,
		"MOCK_REX_RESUME_BIN="+rexResumeBin,
	)

	startRex := func(bootTag string) *exec.Cmd {
		_ = os.Remove(sockPath)
		cmd := exec.Command(rexBin, "server", "run",
			"--listen", serverURL,
			"--state-dir", rexStateDir,
			"--config", rexConfigPath,
			"--exit-empty=false",
		)
		cmd.Env = append(baseEnv, "MOCK_BOOT="+bootTag)
		var stderr bytes.Buffer
		cmd.Stderr = &stderr
		if err := cmd.Start(); err != nil {
			t.Fatalf("start rex server: %v", err)
		}
		deadline := time.Now().Add(10 * time.Second)
		for time.Now().Before(deadline) {
			c := exec.Command(rexBin, "-S", serverURL, "--autostart=false", "server", "status")
			c.Env = baseEnv
			if out, err := c.Output(); err == nil && strings.Contains(string(out), "instance:") {
				return cmd
			}
			time.Sleep(100 * time.Millisecond)
		}
		_ = cmd.Process.Kill()
		t.Fatalf("rex server failed to start; stderr:\n%s", stderr.String())
		return nil
	}

	runRex := func(args ...string) string {
		t.Helper()
		full := append([]string{"-S", serverURL, "--autostart=false"}, args...)
		cmd := exec.Command(rexBin, full...)
		cmd.Env = baseEnv
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("rex %v failed: %v\n%s", args, err, out)
		}
		return string(out)
	}

	runResume := func(bootID string, args ...string) (string, error) {
		cmd := exec.Command(rexResumeBin, args...)
		cmd.Env = append(baseEnv, "REX_RESUME_BOOT_ID="+bootID)
		out, err := cmd.CombinedOutput()
		return string(out), err
	}

	// ---- Boot 1: start Rex, launch agy, claude, codex, and a busy-after-reboot block ----
	srv1 := startRex("boot1")
	defer func() {
		if srv1.Process != nil {
			_ = srv1.Process.Kill()
		}
	}()

	// Create session with 1st window (block 1 = agy) + split (block 2 = claude) + 2nd window (block 3 = codex) + split (block 4 = busy test).
	// Pass --env HOME and ZDOTDIR so macOS /usr/bin/login terminals still load fakeHome/.zprofile and isolate HOME.
	envFlags := []string{
		"--env", "HOME=" + fakeHome,
		"--env", "ZDOTDIR=" + fakeHome,
		"--env", "REX_RESUME_STATE_DIR=" + stateDirPath,
		"--env", "MOCK_LOG_DIR=" + mockLogDir,
		"--env", "MOCK_REX_RESUME_BIN=" + rexResumeBin,
	}
	runRex(append([]string{"new", "work", "--cwd", filepath.Join(tmp, "work-agy")}, envFlags...)...)
	sessRaw := runRex("ls", "--json")
	var sessResp struct {
		Sessions []struct {
			SessionID string `json:"session_id"`
		} `json:"sessions"`
	}
	if err := json.Unmarshal([]byte(sessRaw), &sessResp); err != nil || len(sessResp.Sessions) != 1 {
		t.Fatalf("parse sessions: %v raw=%s", err, sessRaw)
	}
	sessID := sessResp.Sessions[0].SessionID

	runRex(append([]string{"split", "-s", sessID, "--cwd", filepath.Join(tmp, "work-claude")}, envFlags...)...)
	runRex(append([]string{"window", "new", "-s", sessID, "win2", "--cwd", filepath.Join(tmp, "work-codex")}, envFlags...)...)
	runRex(append([]string{"split", "-s", sessID, "--cwd", filepath.Join(tmp, "work-busy")}, envFlags...)...)

	blocksRaw := runRex("block", "ls", "-s", sessID, "--json")
	var blocksResp struct {
		Blocks []struct {
			BlockID string `json:"block_id"`
		} `json:"blocks"`
	}
	if err := json.Unmarshal([]byte(blocksRaw), &blocksResp); err != nil || len(blocksResp.Blocks) != 4 {
		t.Fatalf("expected 4 blocks, got %d (%v) raw=%s", len(blocksResp.Blocks), err, blocksRaw)
	}

	bAgy := blocksResp.Blocks[0].BlockID
	bClaude := blocksResp.Blocks[1].BlockID
	bCodex := blocksResp.Blocks[2].BlockID
	bBusy := blocksResp.Blocks[3].BlockID

	agyUUID := "11111111-2222-3333-4444-555555555555"
	claudeUUID := "66666666-7777-8888-9999-aaaaaaaaaaaa"
	codexUUID := "bbbbbbbb-cccc-dddd-eeee-ffffffffffff"
	busyUUID := "99999999-8888-7777-6666-555555555555"

	time.Sleep(500 * time.Millisecond)

	sendCmd := func(blockID, line string) {
		runRex("send", "-b", blockID, "--", line)
		time.Sleep(100 * time.Millisecond)
		runRex("send-key", "-b", blockID, "enter")
	}

	sendCmd(bAgy, fmt.Sprintf("cd %s && agy --dangerously-skip-permissions --model gemini-4 --conversation=%s", shellQuote(filepath.Join(tmp, "work-agy")), agyUUID))
	sendCmd(bClaude, fmt.Sprintf("cd %s && MOCK_CLAUDE_UUID=%s claude --dangerously-skip-permissions --model opus", shellQuote(filepath.Join(tmp, "work-claude")), claudeUUID))
	sendCmd(bCodex, fmt.Sprintf("cd %s && MOCK_CODEX_UUID=%s codex --full-auto --model gpt-5", shellQuote(filepath.Join(tmp, "work-codex")), codexUUID))
	sendCmd(bBusy, fmt.Sprintf("cd %s && agy --conversation=%s", shellQuote(filepath.Join(tmp, "work-busy")), busyUUID))

	// Wait until snapshot captures all 4 agents cleanly.
	var snap Snapshot
	snapDeadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(snapDeadline) {
		out, err := runResume("boot-1", "snapshot", "--json")
		if err == nil && json.Unmarshal([]byte(out), &snap) == nil && len(snap.Agents) == 4 {
			break
		}
		time.Sleep(250 * time.Millisecond)
	}
	if len(snap.Agents) != 4 {
		for _, bid := range []string{bAgy, bClaude, bCodex, bBusy} {
			t.Logf("block %s process: %s", bid, runRex("block", "call", "-b", bid, "process"))
		}
		t.Fatalf("expected 4 agents captured in boot-1 snapshot, got %d: %+v", len(snap.Agents), snap.Agents)
	}

	byBlock := map[string]SavedAgent{}
	for _, a := range snap.Agents {
		byBlock[a.BlockID] = a
	}
	if byBlock[bAgy].SessionUUID != agyUUID || byBlock[bAgy].Agent != agentAgy {
		t.Fatalf("bad agy snapshot: %+v", byBlock[bAgy])
	}
	if byBlock[bClaude].SessionUUID != claudeUUID || byBlock[bClaude].Source != "claude_session_file" {
		t.Fatalf("bad claude snapshot: %+v", byBlock[bClaude])
	}
	if byBlock[bCodex].SessionUUID != codexUUID || byBlock[bCodex].Source != "hook" {
		t.Fatalf("bad codex snapshot: %+v", byBlock[bCodex])
	}

	// ---- Simulate abrupt power-loss / reboot: SIGKILL Rex server ----
	_ = srv1.Process.Signal(syscall.SIGKILL)
	_, _ = srv1.Process.Wait()
	// Give kernel a moment to clean up child processes in the old PTYs.
	time.Sleep(300 * time.Millisecond)

	// ---- Boot 2: start fresh Rex server on the same state-dir ----
	srv2 := startRex("boot2")
	t.Cleanup(func() {
		c := exec.Command(rexBin, "-S", serverURL, "--autostart=false", "server", "stop")
		c.Env = baseEnv
		_ = c.Run()
		if srv2.Process != nil {
			_ = srv2.Process.Kill()
			_, _ = srv2.Process.Wait()
		}
	})

	// Safety check (NoSnapshotClobberBeforeRestore): snapshot on boot-2 BEFORE restore must NOT clobber snapshot.json.
	skipOut, err := runResume("boot-2", "snapshot", "--json")
	if err != nil || !strings.Contains(skipOut, "skipped_pending_restore") {
		t.Fatalf("expected skipped_pending_restore before restore, err=%v out=%s", err, skipOut)
	}

	// Make bBusy busy with a user command to prove NeverClobbersUserBusy.
	time.Sleep(400 * time.Millisecond)
	sendCmd(bBusy, "sleep 120")
	time.Sleep(300 * time.Millisecond)

	// Run restore for boot-2!
	restOut, err := runResume("boot-2", "restore", "--json")
	if err != nil {
		t.Fatalf("restore failed: %v\noutput:\n%s", err, restOut)
	}

	var rep RestoreReport
	if err := json.Unmarshal([]byte(restOut), &rep); err != nil {
		t.Fatalf("parse restore report: %v\nraw:\n%s", err, restOut)
	}
	if rep.Reason != reasonMachineReboot {
		t.Fatalf("reason = %q, want %q", rep.Reason, reasonMachineReboot)
	}
	if rep.RestoredCount != 3 || rep.SkippedCount != 1 || rep.FailedCount != 0 {
		t.Fatalf("unexpected counts: restored=%d skipped=%d failed=%d results=%+v",
			rep.RestoredCount, rep.SkippedCount, rep.FailedCount, rep.Results)
	}

	resByBlock := map[string]BlockRestoreResult{}
	for _, r := range rep.Results {
		resByBlock[r.BlockID] = r
	}
	if resByBlock[bBusy].Status != "skipped_busy" {
		t.Fatalf("busy block status = %q, want skipped_busy", resByBlock[bBusy].Status)
	}

	// Inspect mock boot2 logs to verify exact flags, UUIDs, CWDs, and reboot notices!
	agyLog := mustReadLog(t, filepath.Join(mockLogDir, "boot2-agy-"+agyUUID+".log"))
	if !strings.Contains(agyLog, "ARGS: --dangerously-skip-permissions --model gemini-4 --conversation="+agyUUID) {
		t.Fatalf("agy resumed with wrong args:\n%s", agyLog)
	}
	if !strings.Contains(agyLog, "CWD: "+filepath.Join(tmp, "work-agy")) {
		t.Fatalf("agy resumed in wrong cwd:\n%s", agyLog)
	}
	if !strings.Contains(agyLog, "STDIN: System notice: This machine rebooted") {
		t.Fatalf("agy did not receive reboot notice via stdin after lock settle:\n%s", agyLog)
	}

	claudeLog := mustReadLog(t, filepath.Join(mockLogDir, "boot2-claude-"+claudeUUID+".log"))
	if !strings.Contains(claudeLog, "--dangerously-skip-permissions --model opus --resume="+claudeUUID+" -- System notice: This machine rebooted") {
		t.Fatalf("claude resumed with wrong args/notice:\n%s", claudeLog)
	}
	if !strings.Contains(claudeLog, "CWD: "+filepath.Join(tmp, "work-claude")) {
		t.Fatalf("claude resumed in wrong cwd:\n%s", claudeLog)
	}

	codexLog := mustReadLog(t, filepath.Join(mockLogDir, "boot2-codex-"+codexUUID+".log"))
	if !strings.Contains(codexLog, "ARGS: resume --full-auto --model gpt-5 "+codexUUID+" System notice: This machine rebooted") {
		t.Fatalf("codex resumed with wrong args/notice:\n%s", codexLog)
	}
	if !strings.Contains(codexLog, "CWD: "+filepath.Join(tmp, "work-codex")) {
		t.Fatalf("codex resumed in wrong cwd:\n%s", codexLog)
	}

	// Idempotency check: second restore on boot-2 must be a clean no-op!
	noopOut, err := runResume("boot-2", "restore", "--json")
	if err != nil || !strings.Contains(noopOut, `"status":"noop"`) {
		t.Fatalf("expected noop on second restore, err=%v out=%s", err, noopOut)
	}
}

func mustReadLog(t *testing.T, path string) string {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if b, err := os.ReadFile(path); err == nil && len(b) > 0 {
			return string(b)
		}
		time.Sleep(100 * time.Millisecond)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("missing mock log %s: %v", path, err)
	}
	return string(b)
}

func buildMockAgents(t *testing.T, goBin, tmpDir, mockBinDir string) {
	t.Helper()
	srcDir := filepath.Join(tmpDir, "mockagent")
	if err := os.MkdirAll(srcDir, 0o755); err != nil {
		t.Fatal(err)
	}
	goMod := "module mockagent\n\ngo 1.24.0\n"
	src := `package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

func main() {
	name := filepath.Base(os.Args[0])
	cwd, _ := os.Getwd()
	home := os.Getenv("HOME")
	boot := os.Getenv("MOCK_BOOT")
	logDir := os.Getenv("MOCK_LOG_DIR")
	uuid := ""

	switch name {
	case "agy":
		for i := 1; i < len(os.Args); i++ {
			if v, ok := strings.CutPrefix(os.Args[i], "--conversation="); ok {
				uuid = v
			}
		}
		lockDir := filepath.Join(home, ".gemini", "antigravity-cli", "presence")
		_ = os.MkdirAll(lockDir, 0o700)
		lockFile, err := os.OpenFile(filepath.Join(lockDir, uuid+".lock"), os.O_CREATE|os.O_RDWR, 0o600)
		if err == nil {
			defer lockFile.Close()
		}

	case "claude":
		uuid = os.Getenv("MOCK_CLAUDE_UUID")
		for i := 1; i < len(os.Args); i++ {
			if v, ok := strings.CutPrefix(os.Args[i], "--resume="); ok {
				uuid = v
			}
		}
		sessDir := filepath.Join(home, ".claude", "sessions")
		_ = os.MkdirAll(sessDir, 0o700)
		data, _ := json.Marshal(map[string]any{
			"pid":       os.Getpid(),
			"sessionId": uuid,
			"cwd":       cwd,
			"kind":      "interactive",
			"status":    "idle",
		})
		_ = os.WriteFile(filepath.Join(sessDir, fmt.Sprintf("%d.json", os.Getpid())), data, 0o600)

	case "codex":
		uuid = os.Getenv("MOCK_CODEX_UUID")
		for i := 1; i < len(os.Args); i++ {
			if len(os.Args[i]) == 36 && strings.Count(os.Args[i], "-") == 4 {
				uuid = os.Args[i]
				break
			}
		}
		if hookBin := os.Getenv("MOCK_REX_RESUME_BIN"); hookBin != "" && uuid != "" {
			payload, _ := json.Marshal(map[string]any{
				"hook_event_name": "SessionStart",
				"session_id":      uuid,
				"cwd":             cwd,
			})
			cmd := exec.Command(hookBin, "hook", "--agent", "codex")
			cmd.Stdin = strings.NewReader(string(payload))
			_ = cmd.Run()
		}
	}

	logPath := filepath.Join(logDir, fmt.Sprintf("%s-%s-%s.log", boot, name, uuid))
	f, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err == nil {
		defer f.Close()
		fmt.Fprintf(f, "PID: %d\nCWD: %s\nARGS: %s\n", os.Getpid(), cwd, strings.Join(os.Args[1:], " "))
		_ = f.Sync()
	}

	sc := bufio.NewScanner(os.Stdin)
	for sc.Scan() {
		if f != nil {
			fmt.Fprintf(f, "STDIN: %s\n", sc.Text())
			_ = f.Sync()
		}
	}
}
`
	if err := os.WriteFile(filepath.Join(srcDir, "go.mod"), []byte(goMod), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(srcDir, "main.go"), []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}

	built := filepath.Join(srcDir, "mockagent")
	cmd := exec.Command(goBin, "build", "-o", built, ".")
	cmd.Dir = srcDir
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build mockagent: %v\n%s", err, out)
	}
	binBytes, err := os.ReadFile(built)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"agy", "claude", "codex"} {
		if err := os.WriteFile(filepath.Join(mockBinDir, name), binBytes, 0o755); err != nil {
			t.Fatal(err)
		}
	}
}
