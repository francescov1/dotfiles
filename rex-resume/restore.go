package main

import (
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	defaultRestoreConcurrency = 4
	defaultWaitServer         = 45 * time.Second
)

func launchTimeout(agent string) time.Duration {
	if s := strings.TrimSpace(os.Getenv("REX_RESUME_LAUNCH_TIMEOUT")); s != "" {
		if sec, err := strconv.ParseFloat(s, 64); err == nil && sec > 0 {
			return time.Duration(sec * float64(time.Second))
		}
	}
	if agent == agentAgy {
		return 60 * time.Second
	}
	return 30 * time.Second
}

func runSnapshot(jsonOut bool) int {
	lock, err := acquireLock()
	if err != nil {
		fmt.Fprintf(os.Stderr, "rex-resume snapshot: %v\n", err)
		return 1
	}
	defer releaseLock(lock)

	return snapshotLocked(newRexClient(), jsonOut)
}

func snapshotLocked(rex *rexClient, jsonOut bool) int {
	curBoot, err := currentBootID()
	if err != nil {
		fmt.Fprintf(os.Stderr, "rex-resume snapshot: %v\n", err)
		return 1
	}
	srv, err := rex.serverStatus(false)
	if err != nil {
		// Rex is not currently running: no-op so timer ticks never spawn an empty server.
		if jsonOut {
			_ = json.NewEncoder(os.Stdout).Encode(map[string]any{
				"status":  "rex_not_running",
				"boot_id": curBoot,
			})
		}
		return 0
	}

	prevSnap, _ := readSnapshot(snapshotPath())
	st, err := readState(statePath())
	if err != nil {
		fmt.Fprintf(os.Stderr, "rex-resume snapshot: read state: %v\n", err)
		return 1
	}

	// Safety invariant (NoSnapshotClobberBeforeRestore): never overwrite a snapshot
	// from an older boot or Rex instance before restore has completed for this epoch.
	if pendingRestore(prevSnap, st, curBoot, srv.Instance) {
		if jsonOut {
			_ = json.NewEncoder(os.Stdout).Encode(map[string]any{
				"status":       "skipped_pending_restore",
				"boot_id":      curBoot,
				"rex_instance": srv.Instance,
				"prev_boot_id": prevSnap.BootID,
			})
		} else {
			fmt.Fprintf(os.Stderr, "rex-resume snapshot: skipped (pending restore from boot %s)\n", prevSnap.BootID)
		}
		return 0
	}

	snap, err := captureSnapshot(rex, curBoot, srv.Instance)
	if err != nil {
		fmt.Fprintf(os.Stderr, "rex-resume snapshot: %v\n", err)
		return 1
	}
	if err := writeJSONAtomic(snapshotPath(), snap); err != nil {
		fmt.Fprintf(os.Stderr, "rex-resume snapshot: write snapshot: %v\n", err)
		return 1
	}

	// Keep state initialized on first snapshot for this boot/instance.
	if st.RestoredBootID == "" || st.RestoredBootID != curBoot || st.RestoredInstance != srv.Instance {
		st.RestoredBootID = curBoot
		st.RestoredInstance = srv.Instance
		st.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
		_ = writeJSONAtomic(statePath(), st)
	}

	if jsonOut {
		_ = json.NewEncoder(os.Stdout).Encode(snap)
	} else {
		fmt.Printf("snapshot captured: %d agents across %d blocks (%d sessions) [boot=%s instance=%s]\n",
			len(snap.Agents), snap.Blocks, snap.Sessions, shortBoot(snap.BootID), shortBoot(snap.RexInstance))
	}
	return 0
}

func captureSnapshot(rex *rexClient, bootID, instance string) (*Snapshot, error) {
	sessions, err := rex.listSessions(false)
	if err != nil {
		return nil, fmt.Errorf("list rex sessions: %w", err)
	}
	pt := snapshotProc()
	now := time.Now().UTC().Format(time.RFC3339)

	var agents []SavedAgent
	totalBlocks := 0
	for _, s := range sessions {
		wins, _ := rex.listWindows(s.SessionID)
		blocks, err := rex.listBlocks(s.SessionID)
		if err != nil {
			continue
		}
		for _, b := range blocks {
			if !isRexTerminalBlock(b) {
				continue
			}
			totalBlocks++
			proc, err := rex.blockProcess(b.BlockID)
			if err != nil {
				continue
			}
			agent, pid, rootIsAgent := findAgentInBlock(b.BlockID, proc, pt)
			if agent == "" || pid <= 0 {
				continue
			}
			rawArgs := pt.byPID[pid].args
			if len(rawArgs) == 0 {
				rawArgs = readProcCmdline(pid)
			}
			keptArgs, interactive := filterAgentArgs(agent, rawArgs)
			if !interactive {
				continue
			}
			fallbackCWD := ""
			if proc.Foreground != nil && proc.Foreground.CWD != "" {
				fallbackCWD = proc.Foreground.CWD
			} else if proc.Child != nil && proc.Child.CWD != "" {
				fallbackCWD = proc.Child.CWD
			}
			uuid, cwd, envOverrides, src, ok := resolveAgentSession(agent, b.BlockID, pid, rawArgs, fallbackCWD)
			if !ok || uuid == "" {
				continue
			}
			win, hasWin := wins[b.WindowID]
			agents = append(agents, SavedAgent{
				SessionID:    s.SessionID,
				SessionLabel: s.Label,
				WindowID:     b.WindowID,
				WindowLabel:  win.Label,
				BlockID:      b.BlockID,
				BlockName:    formatRexBlockName(s.Label, s.SessionID, win, hasWin, b.BlockID),
				Agent:        agent,
				SessionUUID:  uuid,
				CWD:          cwd,
				Args:         keptArgs,
				Env:          envOverrides,
				PID:          pid,
				RootIsAgent:  rootIsAgent,
				Source:       src,
				ObservedAt:   now,
			})
		}
	}

	sort.Slice(agents, func(i, j int) bool {
		if agents[i].BlockName != agents[j].BlockName {
			return agents[i].BlockName < agents[j].BlockName
		}
		return agents[i].BlockID < agents[j].BlockID
	})

	return &Snapshot{
		Version:     1,
		BootID:      bootID,
		RexInstance: instance,
		CapturedAt:  now,
		Sessions:    len(sessions),
		Blocks:      totalBlocks,
		Agents:      agents,
	}, nil
}

func runRestore(waitServer time.Duration, dryRun, force, jsonOut bool) int {
	lock, err := acquireLock()
	if err != nil {
		fmt.Fprintf(os.Stderr, "rex-resume restore: %v\n", err)
		return 1
	}
	defer releaseLock(lock)

	return restoreLocked(newRexClient(), waitServer, dryRun, force, jsonOut)
}

func restoreLocked(rex *rexClient, waitServer time.Duration, dryRun, force, jsonOut bool) int {
	curBoot, err := currentBootID()
	if err != nil {
		fmt.Fprintf(os.Stderr, "rex-resume restore: %v\n", err)
		return 1
	}

	// Step 1: Always ensure Rex server is awake at boot so Rex restores all sessions/layouts/shells.
	srv, err := rex.ensureServer(waitServer)
	if err != nil {
		fmt.Fprintf(os.Stderr, "rex-resume restore: wake rex server: %v\n", err)
		return 1
	}

	snap, err := readSnapshot(snapshotPath())
	if err != nil {
		fmt.Fprintf(os.Stderr, "rex-resume restore: read snapshot: %v\n", err)
		return 1
	}
	st, err := readState(statePath())
	if err != nil {
		fmt.Fprintf(os.Stderr, "rex-resume restore: read state: %v\n", err)
		return 1
	}

	reason := restoreReason(snap, st, curBoot, srv.Instance)
	if force && reason == reasonNone && snap != nil && len(snap.Agents) > 0 {
		reason = reasonMachineReboot
	}

	if reason == reasonNone {
		if !dryRun && snap == nil {
			// First boot before any snapshot exists: initialize state and capture baseline snapshot.
			st.RestoredBootID = curBoot
			st.RestoredInstance = srv.Instance
			st.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
			_ = writeJSONAtomic(statePath(), st)
		}
		if jsonOut {
			_ = json.NewEncoder(os.Stdout).Encode(map[string]any{
				"status":       "noop",
				"boot_id":      curBoot,
				"rex_instance": srv.Instance,
				"sessions":     srv.Sessions,
			})
		} else {
			fmt.Printf("rex-resume restore: nothing to restore (boot=%s instance=%s sessions=%d)\n",
				shortBoot(curBoot), shortBoot(srv.Instance), srv.Sessions)
		}
		return 0
	}

	report := RestoreReport{
		Version:      1,
		Reason:       reason,
		BootID:       curBoot,
		RexInstance:  srv.Instance,
		PrevBootID:   snap.BootID,
		PrevInstance: snap.RexInstance,
		StartedAt:    time.Now().UTC().Format(time.RFC3339),
		DryRun:       dryRun,
	}

	if !dryRun {
		archiveSnapshot(snap)
	}

	if len(snap.Agents) > 0 && !dryRun {
		time.Sleep(shellSettleDuration())
		waitForNetwork(15 * time.Second)
	}

	// Build current live block index from Rex.
	liveBlocks := discoverLiveBlocks(rex)
	notice := rebootNotice(reason)

	// Prepare durable per-block handled map for this (curBoot, curInst) epoch.
	handled := handledForEpoch(st, curBoot, srv.Instance)
	if force {
		handled = make(map[string]string)
	}
	var stateMu sync.Mutex
	recordHandled := func(blockID, status string) {
		if dryRun {
			return
		}
		stateMu.Lock()
		defer stateMu.Unlock()
		handled[blockID] = status
		st.HandledBootID = curBoot
		st.HandledInstance = srv.Instance
		st.HandledBlocks = handled
		st.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
		_ = writeJSONAtomic(statePath(), st)
	}

	results := make([]BlockRestoreResult, len(snap.Agents))
	sem := make(chan struct{}, defaultRestoreConcurrency)
	var wg sync.WaitGroup

	for i, saved := range snap.Agents {
		if prevStatus, ok := handled[saved.BlockID]; ok {
			results[i] = BlockRestoreResult{
				BlockID:     saved.BlockID,
				BlockName:   saved.BlockName,
				Agent:       saved.Agent,
				SessionUUID: saved.SessionUUID,
				CWD:         saved.CWD,
				Status:      "already_handled",
				Detail:      "already processed on this epoch (" + prevStatus + ")",
			}
			continue
		}

		wg.Add(1)
		go func(idx int, sa SavedAgent) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()

			res := restoreOneBlock(rex, sa, liveBlocks[sa.BlockID], notice, dryRun)
			results[idx] = res
			if !dryRun {
				recordHandled(sa.BlockID, res.Status)
			}
		}(i, saved)
	}
	wg.Wait()

	report.Results = results
	report.CompletedAt = time.Now().UTC().Format(time.RFC3339)
	for _, r := range results {
		switch r.Status {
		case "restored":
			report.RestoredCount++
		case "notified_native":
			report.NotifiedCount++
		case "failed":
			report.FailedCount++
		default:
			report.SkippedCount++
		}
	}

	if !dryRun {
		st.RestoredBootID = curBoot
		st.RestoredInstance = srv.Instance
		st.HandledBootID = curBoot
		st.HandledInstance = srv.Instance
		st.HandledBlocks = handled
		st.UpdatedAt = report.CompletedAt
		_ = writeJSONAtomic(statePath(), st)
		_ = writeJSONAtomic(lastRestorePath(), report)

		// Capture a fresh post-restore snapshot so subsequent ticks have current PIDs/epoch.
		if fresh, err := captureSnapshot(rex, curBoot, srv.Instance); err == nil {
			_ = writeJSONAtomic(snapshotPath(), fresh)
		}
	}

	if jsonOut {
		_ = json.NewEncoder(os.Stdout).Encode(report)
	} else {
		fmt.Printf("rex-resume restore (%s): restored=%d notified=%d skipped=%d failed=%d\n",
			report.Reason, report.RestoredCount, report.NotifiedCount, report.SkippedCount, report.FailedCount)
		for _, r := range report.Results {
			fmt.Printf("  %-15s %-6s %-32s %s (%s)\n", r.Status, r.Agent, r.BlockName, shortBoot(r.SessionUUID), r.Detail)
		}
	}
	if report.FailedCount > 0 {
		return 1
	}
	return 0
}

func discoverLiveBlocks(rex *rexClient) map[string]bool {
	live := make(map[string]bool)
	sessions, err := rex.listSessions(false)
	if err != nil {
		return live
	}
	for _, s := range sessions {
		blocks, err := rex.listBlocks(s.SessionID)
		if err != nil {
			continue
		}
		for _, b := range blocks {
			if isRexTerminalBlock(b) {
				live[b.BlockID] = true
			}
		}
	}
	return live
}

func waitBlockProcessReady(rex *rexClient, blockID string, maxWait time.Duration) (rexBlockProcess, error) {
	deadline := time.Now().Add(maxWait)
	var lastErr error
	for {
		proc, err := rex.blockProcess(blockID)
		if err == nil && proc.Child != nil && proc.Child.PID > 0 {
			return proc, nil
		}
		lastErr = err
		if time.Now().After(deadline) {
			if lastErr == nil {
				lastErr = fmt.Errorf("block child shell not ready")
			}
			return proc, lastErr
		}
		time.Sleep(250 * time.Millisecond)
	}
}

func restoreOneBlock(rex *rexClient, saved SavedAgent, exists bool, notice string, dryRun bool) BlockRestoreResult {
	manualCmd := buildLaunchCommand(saved, notice)
	res := BlockRestoreResult{
		BlockID:     saved.BlockID,
		BlockName:   saved.BlockName,
		Agent:       saved.Agent,
		SessionUUID: saved.SessionUUID,
		CWD:         saved.CWD,
		ManualCmd:   manualCmd,
	}

	if !exists {
		res.Status = "skipped_missing"
		res.Detail = "block no longer exists in rex"
		return res
	}

	proc, err := waitBlockProcessReady(rex, saved.BlockID, 5*time.Second)
	if err != nil {
		res.Status = "failed"
		res.Detail = fmt.Sprintf("block process unavailable: %v", err)
		return res
	}

	pt := snapshotProc()
	curAgent, curPID, _ := findAgentInBlock(saved.BlockID, proc, pt)

	// Case 1: Target agent is already running in this block (e.g. native Rex resume).
	if curAgent == saved.Agent && curPID > 0 {
		if dryRun {
			res.Status = "dry_run"
			res.Detail = fmt.Sprintf("would notify already-running %s (pid %d)", saved.Agent, curPID)
			return res
		}
		time.Sleep(settleDuration())
		if saved.Agent == agentAgy && !agyHolds(curPID, saved.SessionUUID) {
			res.Status = "failed"
			res.Detail = fmt.Sprintf("already-running agy pid %d does not hold expected lock %s", curPID, saved.SessionUUID)
			return res
		}
		if err := rex.sendLine(saved.BlockID, notice); err != nil {
			res.Status = "failed"
			res.Detail = fmt.Sprintf("send reboot notice to running %s: %v", saved.Agent, err)
			return res
		}
		res.Status = "notified_native"
		res.Detail = fmt.Sprintf("notified already-running %s (pid %d)", saved.Agent, curPID)
		res.ManualCmd = ""
		return res
	}

	// Case 2: Block is busy with some other user command. Never clobber it!
	if !isBlockIdleShell(proc) {
		fg := "unknown"
		if proc.Foreground != nil && proc.Foreground.Name != "" {
			fg = proc.Foreground.Name
		}
		res.Status = "skipped_busy"
		res.Detail = fmt.Sprintf("block busy with %s", fg)
		return res
	}

	// Case 3: Block is at an idle shell prompt -> launch agent + verify.
	if dryRun {
		res.Status = "dry_run"
		res.Detail = "would run: " + manualCmd
		return res
	}

	if err := rex.sendLine(saved.BlockID, manualCmd); err != nil {
		res.Status = "failed"
		res.Detail = fmt.Sprintf("send launch command: %v", err)
		return res
	}

	switch saved.Agent {
	case agentAgy:
		pid, err := waitForAgyLock(rex, saved.BlockID, saved.SessionUUID, launchTimeout(agentAgy))
		if err != nil {
			res.Status = "failed"
			res.Detail = err.Error()
			return res
		}
		// Settle before sending the reboot notice so agy finishes binding its TUI to the conversation.
		time.Sleep(settleDuration())
		if !agyHolds(pid, saved.SessionUUID) {
			res.Status = "failed"
			res.Detail = fmt.Sprintf("agy pid %d lost lock %s before prompt", pid, saved.SessionUUID)
			return res
		}
		if err := rex.sendLine(saved.BlockID, notice); err != nil {
			res.Status = "failed"
			res.Detail = fmt.Sprintf("send reboot notice to agy: %v", err)
			return res
		}
		time.Sleep(settleDuration())
		if !agyHolds(pid, saved.SessionUUID) {
			res.Status = "failed"
			res.Detail = fmt.Sprintf("agy pid %d drifted from %s after prompt", pid, saved.SessionUUID)
			return res
		}
		res.Status = "restored"
		res.Detail = fmt.Sprintf("resumed agy pid %d (lock verified + notified)", pid)
		res.ManualCmd = ""
		return res

	case agentClaude:
		pid, err := waitForAgentPID(rex, saved.BlockID, agentClaude, launchTimeout(agentClaude))
		if err != nil {
			res.Status = "failed"
			res.Detail = err.Error()
			return res
		}
		// Best-effort verify session ID once claude writes its session file.
		cfgDir := saved.Env["CLAUDE_CONFIG_DIR"]
		verifyDeadline := time.Now().Add(3 * time.Second)
		for time.Now().Before(verifyDeadline) {
			if sf := readClaudeSessionFile(cfgDir, pid); sf != nil {
				if sf.SessionID != saved.SessionUUID {
					res.Status = "failed"
					res.Detail = fmt.Sprintf("claude pid %d opened %s instead of %s", pid, sf.SessionID, saved.SessionUUID)
					return res
				}
				break
			}
			time.Sleep(250 * time.Millisecond)
		}
		res.Status = "restored"
		res.Detail = fmt.Sprintf("resumed claude pid %d with reboot notice", pid)
		res.ManualCmd = ""
		return res

	case agentCodex:
		pid, err := waitForAgentPID(rex, saved.BlockID, agentCodex, launchTimeout(agentCodex))
		if err != nil {
			res.Status = "failed"
			res.Detail = err.Error()
			return res
		}
		res.Status = "restored"
		res.Detail = fmt.Sprintf("resumed codex pid %d with reboot notice", pid)
		res.ManualCmd = ""
		return res

	default:
		res.Status = "failed"
		res.Detail = "unsupported agent: " + saved.Agent
		return res
	}
}

func waitForAgyLock(rex *rexClient, blockID, convUUID string, timeout time.Duration) (int, error) {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		proc, err := rex.blockProcess(blockID)
		if err == nil {
			pt := snapshotProc()
			a, pid, _ := findAgentInBlock(blockID, proc, pt)
			if a == agentAgy && pid > 0 && agyHolds(pid, convUUID) {
				return pid, nil
			}
		}
		time.Sleep(500 * time.Millisecond)
	}
	return 0, fmt.Errorf("timed out waiting for agy to acquire presence lock %s", convUUID)
}

func waitForAgentPID(rex *rexClient, blockID, wantAgent string, timeout time.Duration) (int, error) {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		proc, err := rex.blockProcess(blockID)
		if err == nil {
			pt := snapshotProc()
			a, pid, _ := findAgentInBlock(blockID, proc, pt)
			if a == wantAgent && pid > 0 {
				return pid, nil
			}
		}
		time.Sleep(300 * time.Millisecond)
	}
	return 0, fmt.Errorf("timed out waiting for %s process in block %s", wantAgent, blockID)
}

// runTick is the unified periodic entrypoint used by both Linux systemd timers
// and macOS LaunchAgents. It restores if an older snapshot awaits restore, or
// captures a fresh snapshot if already up-to-date.
func runTick(waitServer time.Duration, jsonOut bool) int {
	lock, err := acquireLock()
	if err != nil {
		fmt.Fprintf(os.Stderr, "rex-resume tick: %v\n", err)
		return 1
	}
	defer releaseLock(lock)

	rex := newRexClient()
	curBoot, err := currentBootID()
	if err != nil {
		fmt.Fprintf(os.Stderr, "rex-resume tick: %v\n", err)
		return 1
	}
	snap, _ := readSnapshot(snapshotPath())
	st, _ := readState(statePath())

	srv, err := rex.serverStatus(false)
	if err != nil {
		// Rex is not running yet. If we have a snapshot from a previous boot (or uninitialized
		// state on this boot), wake Rex and run restore. Otherwise stay quiet so we never
		// respawn Rex if the user intentionally stopped it on this boot.
		if snap != nil && snap.BootID != "" && (st == nil || st.RestoredBootID != curBoot) {
			return restoreLocked(rex, waitServer, false, false, jsonOut)
		}
		return 0
	}

	if pendingRestore(snap, st, curBoot, srv.Instance) {
		return restoreLocked(rex, waitServer, false, false, jsonOut)
	}
	return snapshotLocked(rex, jsonOut)
}

func runStatus(jsonOut bool) int {
	curBoot, _ := currentBootID()
	rex := newRexClient()
	srv, srvErr := rex.serverStatus(false)
	snap, _ := readSnapshot(snapshotPath())
	st, _ := readState(statePath())

	var lastRep *RestoreReport
	if raw, err := os.ReadFile(lastRestorePath()); err == nil {
		var r RestoreReport
		if json.Unmarshal(raw, &r) == nil {
			lastRep = &r
		}
	}

	pending := false
	reason := reasonNone
	if srvErr == nil {
		reason = restoreReason(snap, st, curBoot, srv.Instance)
		pending = reason != reasonNone
	} else if snap != nil && snap.BootID != "" && (st == nil || st.RestoredBootID != curBoot) {
		reason = reasonMachineReboot
		pending = true
	}

	out := map[string]any{
		"boot_id":          curBoot,
		"state_dir":        stateDir(),
		"rex_bin":          rex.bin,
		"rex_running":      srvErr == nil,
		"rex_instance":     srv.Instance,
		"rex_sessions":     srv.Sessions,
		"pending_restore":  pending,
		"restore_reason":   reason,
		"snapshot":         snap,
		"state":            st,
		"last_restore":     lastRep,
		"claude_hook_ok":   hasClaudeHook(homeDir()),
		"codex_hook_ok":    hasCodexHook(homeDir()),
		"service_status":   platformServiceStatus(),
	}

	if jsonOut {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(out)
		return 0
	}

	fmt.Printf("boot_id:        %s\n", curBoot)
	fmt.Printf("state_dir:      %s\n", stateDir())
	if srvErr == nil {
		fmt.Printf("rex_server:     running (instance=%s sessions=%d)\n", srv.Instance, srv.Sessions)
	} else {
		fmt.Printf("rex_server:     stopped (%v)\n", srvErr)
	}
	fmt.Printf("pending_restore:%v (%s)\n", pending, reason)
	fmt.Printf("hooks:          claude=%v codex=%v\n", hasClaudeHook(homeDir()), hasCodexHook(homeDir()))
	fmt.Printf("services:       %s\n", platformServiceStatus())
	if snap != nil {
		fmt.Printf("snapshot:       %d agents across %d blocks (%d sessions) at %s [boot=%s]\n",
			len(snap.Agents), snap.Blocks, snap.Sessions, snap.CapturedAt, shortBoot(snap.BootID))
		for _, a := range snap.Agents {
			fmt.Printf("  %-6s %-32s uuid=%s src=%-19s cwd=%s\n",
				a.Agent, a.BlockName, a.SessionUUID, a.Source, a.CWD)
		}
	} else {
		fmt.Printf("snapshot:       none\n")
	}
	if lastRep != nil {
		fmt.Printf("last_restore:   %s (%s): restored=%d notified=%d skipped=%d failed=%d\n",
			lastRep.CompletedAt, lastRep.Reason, lastRep.RestoredCount, lastRep.NotifiedCount, lastRep.SkippedCount, lastRep.FailedCount)
	}
	return 0
}

func shortBoot(s string) string {
	if len(s) <= 8 {
		return s
	}
	return s[:8]
}
