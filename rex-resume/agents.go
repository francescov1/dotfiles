package main

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
)

const (
	agentAgy    = "agy"
	agentClaude = "claude"
	agentCodex  = "codex"
)

var uuidRe = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)

var knownShellNames = map[string]bool{
	"sh": true, "bash": true, "zsh": true, "fish": true,
	"nu": true, "nushell": true, "dash": true, "ash": true,
	"ksh": true, "mksh": true, "oksh": true, "pdksh": true,
	"yash": true, "tcsh": true, "csh": true,
}

func isShellName(name string) bool {
	base := strings.TrimPrefix(filepath.Base(strings.TrimSpace(name)), "-")
	return knownShellNames[strings.ToLower(base)]
}

func isBlockIdleShell(proc rexBlockProcess) bool {
	if proc.Child == nil || proc.Child.PID <= 0 {
		return false
	}
	// On macOS, Rex launches terminals through /usr/bin/login, so proc.Child is "login"
	// while proc.Foreground is the interactive shell (e.g. zsh / -zsh). Checking
	// proc.Foreground directly handles both Linux (child=shell) and macOS (child=login).
	if proc.Foreground != nil && proc.Foreground.PID > 0 {
		return isShellName(proc.Foreground.Name) || isShellName(proc.Foreground.Argv0)
	}
	return isShellName(proc.Child.Name) || isShellName(proc.Child.Argv0)
}

// classifyAgent determines whether a process is agy, claude, or codex.
func classifyAgent(comm string, args []string) string {
	c := strings.ToLower(filepath.Base(strings.TrimSpace(comm)))
	if c == "agy" || c == "antigravity" {
		return agentAgy
	}
	if c == "claude" || c == "claude.exe" {
		return agentClaude
	}
	if c == "codex" {
		// Exclude Codex's background app-server / daemon helper processes.
		if isCodexSubprocess(args) {
			return ""
		}
		return agentCodex
	}
	// Handle wrapper interpreters (e.g. node /path/to/claude).
	if (c == "node" || c == "bun") && len(args) >= 2 {
		script := strings.ToLower(filepath.Base(args[1]))
		if script == "claude" || script == "claude.js" || strings.Contains(strings.ToLower(args[1]), "claude-code") {
			return agentClaude
		}
	}
	if len(args) > 0 {
		a0 := strings.ToLower(filepath.Base(args[0]))
		switch a0 {
		case "agy", "antigravity":
			return agentAgy
		case "claude", "claude.exe":
			return agentClaude
		case "codex":
			if !isCodexSubprocess(args) {
				return agentCodex
			}
		}
	}
	return ""
}

func isCodexSubprocess(args []string) bool {
	for i := 1; i < len(args); i++ {
		switch args[i] {
		case "app-server", "daemon", "mcp":
			return true
		case "--managed-daemon":
			return true
		}
	}
	return false
}

// findAgentInBlock locates the primary interactive agent (agy/claude/codex) inside a Rex block.
func findAgentInBlock(blockID string, proc rexBlockProcess, pt procTable) (agent string, pid int, rootIsAgent bool) {
	rootPID := 0
	if proc.Child != nil {
		rootPID = proc.Child.PID
	}

	checkPID := func(p int) (string, bool) {
		if p <= 0 {
			return "", false
		}
		if e, ok := pt.byPID[p]; ok {
			if a := classifyAgent(e.comm, e.args); a != "" {
				return a, true
			}
		}
		args := readProcCmdline(p)
		if len(args) > 0 {
			if a := classifyAgent(filepath.Base(args[0]), args); a != "" {
				return a, true
			}
		}
		return "", false
	}

	if rootPID > 0 {
		if a, ok := checkPID(rootPID); ok {
			return a, rootPID, true
		}
	}
	if proc.Foreground != nil && proc.Foreground.PID > 0 {
		if a, ok := checkPID(proc.Foreground.PID); ok {
			return a, proc.Foreground.PID, proc.Foreground.PID == rootPID
		}
	}
	for _, anc := range proc.Ancestors {
		if a, ok := checkPID(anc.PID); ok {
			return a, anc.PID, anc.PID == rootPID
		}
	}
	// BFS descendants of rootPID.
	if rootPID > 0 {
		queue := append([]int(nil), pt.children[rootPID]...)
		for len(queue) > 0 {
			cur := queue[0]
			queue = queue[1:]
			if a, ok := checkPID(cur); ok {
				return a, cur, false
			}
			queue = append(queue, pt.children[cur]...)
		}
	}
	// Fallback: REX_BLOCK env var scan.
	for p, e := range pt.byPID {
		if e.rexBlock == blockID {
			if a := classifyAgent(e.comm, e.args); a != "" {
				return a, p, p == rootPID
			}
		}
	}
	return "", 0, false
}

// ---- Flag filtering & non-interactive detection ----------------------------

type flagSpec struct {
	keep   bool
	values int // 0 = bool flag, 1 = takes 1 arg, 2 = optional (if next doesn't start with -), 3 = many (until next -)
}

var (
	agyNonInteractiveFlags = map[string]bool{"-p": true, "--print": true, "--prompt": true}
	agyNonInteractiveSubs  = map[string]bool{
		"acp": true, "agent": true, "agents": true, "changelog": true,
		"conversations": true, "help": true, "install": true, "mcp": true,
		"mic-serve": true, "models": true, "plugin": true, "plugins": true,
		"remote-control": true, "update": true, "usage": true,
	}
	agyFlagSpecs = map[string]flagSpec{
		"--dangerously-skip-permissions": {keep: true, values: 0},
		"--disable-slash-commands":       {keep: true, values: 0},
		"--new-project":                  {keep: true, values: 0},
		"--remote-agent":                 {keep: true, values: 0},
		"--remote-control":               {keep: true, values: 0},
		"--sandbox":                      {keep: true, values: 0},
		"--add-dir":                      {keep: true, values: 1},
		"--agent":                        {keep: true, values: 1},
		"--effort":                       {keep: true, values: 1},
		"--log-file":                     {keep: true, values: 1},
		"--mode":                         {keep: true, values: 1},
		"--model":                        {keep: true, values: 1},
		"--project":                      {keep: true, values: 1},
		"--settings":                     {keep: true, values: 1},
		// Dropped flags (conversation picker / initial prompt)
		"-c":                   {keep: false, values: 0},
		"--continue":           {keep: false, values: 0},
		"-r":                   {keep: false, values: 1},
		"--resume":             {keep: false, values: 1},
		"--conversation":       {keep: false, values: 1},
		"-i":                   {keep: false, values: 1},
		"--prompt-interactive": {keep: false, values: 1},
	}

	claudeNonInteractiveFlags = map[string]bool{"-p": true, "--print": true}
	claudeNonInteractiveSubs  = map[string]bool{
		"mcp": true, "attach": true, "agents": true, "ultrareview": true,
		"setup-token": true, "stop": true, "kill": true, "update": true,
		"doctor": true, "install": true, "config": true, "plugin": true,
		"plugins": true, "auth": true, "migrate-installer": true,
	}
	claudeFlagSpecs = map[string]flagSpec{
		"--dangerously-skip-permissions":       {keep: true, values: 0},
		"--allow-dangerously-skip-permissions": {keep: true, values: 0},
		"--bare":                               {keep: true, values: 0},
		"--brief":                              {keep: true, values: 0},
		"--chrome":                             {keep: true, values: 0},
		"--no-chrome":                          {keep: true, values: 0},
		"--disable-slash-commands":             {keep: true, values: 0},
		"--ide":                                {keep: true, values: 0},
		"--restricted":                         {keep: true, values: 0},
		"--safe-mode":                          {keep: true, values: 0},
		"--strict-mcp-config":                  {keep: true, values: 0},
		"--verbose":                            {keep: true, values: 0},
		"--ax-screen-reader":                   {keep: true, values: 0},
		"--model":                              {keep: true, values: 1},
		"--fallback-model":                     {keep: true, values: 1},
		"--effort":                             {keep: true, values: 1},
		"--agent":                              {keep: true, values: 1},
		"--agents":                             {keep: true, values: 1},
		"--permission-mode":                    {keep: true, values: 1},
		"--autocompact":                        {keep: true, values: 1},
		"--name":                               {keep: true, values: 1},
		"-n":                                   {keep: true, values: 1},
		"--settings":                           {keep: true, values: 1},
		"--setting-sources":                    {keep: true, values: 1},
		"--system-prompt":                      {keep: true, values: 1},
		"--append-system-prompt":               {keep: true, values: 1},
		"--plugin-dir":                         {keep: true, values: 1},
		"--plugin-url":                         {keep: true, values: 1},
		"--debug-file":                         {keep: true, values: 1},
		"--debug":                              {keep: true, values: 2},
		"-d":                                   {keep: true, values: 2},
		"--remote-control":                     {keep: true, values: 2},
		"--add-dir":                            {keep: true, values: 3},
		"--allowedTools":                       {keep: true, values: 3},
		"--allowed-tools":                      {keep: true, values: 3},
		"--disallowedTools":                    {keep: true, values: 3},
		"--disallowed-tools":                   {keep: true, values: 3},
		"--tools":                              {keep: true, values: 3},
		"--betas":                              {keep: true, values: 3},
		"--mcp-config":                         {keep: true, values: 3},
		// Dropped flags
		"-c":             {keep: false, values: 0},
		"--continue":     {keep: false, values: 0},
		"--fork-session": {keep: false, values: 0},
		"--tmux":         {keep: false, values: 0},
		"-r":             {keep: false, values: 2},
		"--resume":       {keep: false, values: 2},
		"--session-id":   {keep: false, values: 1},
		"--from-pr":      {keep: false, values: 2},
		"--teleport":     {keep: false, values: 2},
		"--worktree":     {keep: false, values: 2},
		"-w":             {keep: false, values: 2},
	}

	codexNonInteractiveSubs = map[string]bool{
		"exec": true, "e": true, "review": true, "login": true, "logout": true,
		"mcp": true, "plugin": true, "app-server": true, "remote-control": true,
		"completion": true, "update": true, "doctor": true, "sandbox": true,
		"debug": true, "apply": true, "a": true, "queue": true, "archive": true,
		"delete": true, "unarchive": true, "cloud": true, "agents": true,
		"migrate-rollouts": true, "migrate-nfs-db": true, "daemon": true,
	}
	codexFlagSpecs = map[string]flagSpec{
		"--dangerously-bypass-approvals-and-sandbox": {keep: true, values: 0},
		"--dangerously-bypass-hook-trust":            {keep: true, values: 0},
		"--approve-for-me":                           {keep: true, values: 0},
		"--full-auto":                                {keep: true, values: 0},
		"--search":                                   {keep: true, values: 0},
		"--no-alt-screen":                            {keep: true, values: 0},
		"--no-daemon":                                {keep: true, values: 0},
		"--oss":                                      {keep: true, values: 0},
		"--strict-config":                            {keep: true, values: 0},
		"-m":                                         {keep: true, values: 1},
		"--model":                                    {keep: true, values: 1},
		"-s":                                         {keep: true, values: 1},
		"--sandbox":                                  {keep: true, values: 1},
		"-a":                                         {keep: true, values: 1},
		"--ask-for-approval":                         {keep: true, values: 1},
		"-p":                                         {keep: true, values: 1},
		"--profile":                                  {keep: true, values: 1},
		"-c":                                         {keep: true, values: 1},
		"--config":                                   {keep: true, values: 1},
		"--enable":                                   {keep: true, values: 1},
		"--disable":                                  {keep: true, values: 1},
		"--local-provider":                           {keep: true, values: 1},
		"--add-dir":                                  {keep: true, values: 1},
		"--remote":                                   {keep: true, values: 1},
		"--remote-auth-token-env":                    {keep: true, values: 1},
		// Dropped flags
		"--last":                    {keep: false, values: 0},
		"--all":                     {keep: false, values: 0},
		"--include-non-interactive": {keep: false, values: 0},
		"--worktree":                {keep: false, values: 0},
		"-C":                        {keep: false, values: 1},
		"--cd":                      {keep: false, values: 1},
		"-i":                        {keep: false, values: 1},
		"--image":                   {keep: false, values: 1},
	}
)

// filterAgentArgs checks whether args represent an interactive session for agent,
// returning (keptFlags, interactive). Positional prompts and subcommands like
// "resume <uuid>" are dropped so the restorer can supply the canonical resume args.
func filterAgentArgs(agent string, rawArgs []string) ([]string, bool) {
	if len(rawArgs) == 0 {
		return nil, true
	}
	args := rawArgs[1:]
	// If invoked via `node /path/to/claude ...`, skip the script path too.
	base0 := strings.ToLower(filepath.Base(rawArgs[0]))
	if (base0 == "node" || base0 == "bun") && len(args) > 0 {
		args = args[1:]
	}

	var specs map[string]flagSpec
	var badFlags map[string]bool
	var badSubs map[string]bool
	switch agent {
	case agentAgy:
		specs, badFlags, badSubs = agyFlagSpecs, agyNonInteractiveFlags, agyNonInteractiveSubs
	case agentClaude:
		specs, badFlags, badSubs = claudeFlagSpecs, claudeNonInteractiveFlags, claudeNonInteractiveSubs
	case agentCodex:
		specs, badSubs = codexFlagSpecs, codexNonInteractiveSubs
	default:
		return nil, false
	}

	var kept []string
	seenPositional := false
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			break // everything after -- is positional prompt
		}
		if strings.HasPrefix(a, "-") && a != "-" {
			name, val, hasEq := strings.Cut(a, "=")
			if badFlags[name] {
				return nil, false
			}
			spec, ok := specs[name]
			if !ok {
				// Unknown flag: skip safely (don't fail, just drop unknown/ephemeral flags).
				continue
			}
			switch spec.values {
			case 0:
				if spec.keep {
					kept = append(kept, a)
				}
			case 1:
				if hasEq {
					if spec.keep {
						kept = append(kept, a)
					}
				} else if i+1 < len(args) {
					if spec.keep {
						kept = append(kept, name, args[i+1])
					}
					i++
				}
			case 2: // optional value
				if hasEq {
					if spec.keep {
						kept = append(kept, a)
					}
				} else if i+1 < len(args) && !strings.HasPrefix(args[i+1], "-") {
					if spec.keep {
						kept = append(kept, name, args[i+1])
					}
					i++
				} else if spec.keep {
					kept = append(kept, name)
				}
			case 3: // many values until next flag
				if hasEq {
					if spec.keep {
						kept = append(kept, name+"="+val)
					}
				} else {
					if spec.keep {
						kept = append(kept, name)
					}
					for i+1 < len(args) && !strings.HasPrefix(args[i+1], "-") {
						i++
						if spec.keep {
							kept = append(kept, args[i])
						}
					}
				}
			}
			continue
		}
		// Positional token.
		if !seenPositional {
			seenPositional = true
			if badSubs[a] {
				return nil, false
			}
			// For `codex resume ...` or `codex fork ...`, keep scanning flags that follow `resume`.
			if agent == agentCodex && (a == "resume" || a == "fork") {
				continue
			}
		}
		// Positional prompt / session UUID is dropped; canonical resume command supplies it.
	}
	return kept, true
}

// ---- Session UUID resolution -----------------------------------------------

func extractFlagValue(args []string, names ...string) string {
	for i := 1; i < len(args); i++ {
		a := args[i]
		for _, n := range names {
			if v, ok := strings.CutPrefix(a, n+"="); ok {
				return strings.TrimSpace(v)
			}
			if a == n && i+1 < len(args) && !strings.HasPrefix(args[i+1], "-") {
				return strings.TrimSpace(args[i+1])
			}
		}
	}
	return ""
}

func extractCodexResumeUUID(args []string) string {
	seenResume := false
	for i := 1; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			break
		}
		if strings.HasPrefix(a, "-") {
			name, _, hasEq := strings.Cut(a, "=")
			if !hasEq {
				if spec, ok := codexFlagSpecs[name]; ok && spec.values == 1 {
					i++
				}
			}
			continue
		}
		if !seenResume {
			if a == "resume" {
				seenResume = true
				continue
			}
			return ""
		}
		if uuidRe.MatchString(a) {
			return a
		}
		return ""
	}
	return ""
}

type claudeSessionFile struct {
	PID       int    `json:"pid"`
	SessionID string `json:"sessionId"`
	CWD       string `json:"cwd"`
	Kind      string `json:"kind"`
	Status    string `json:"status"`
}

func readClaudeSessionFile(configDir string, pid int) *claudeSessionFile {
	if configDir == "" {
		configDir = filepath.Join(homeDir(), ".claude")
	}
	raw, err := os.ReadFile(filepath.Join(configDir, "sessions", strconv.Itoa(pid)+".json"))
	if err != nil {
		return nil
	}
	var sf claudeSessionFile
	if err := json.Unmarshal(raw, &sf); err != nil || sf.SessionID == "" {
		return nil
	}
	return &sf
}

// queryCodexLatestThreadByCWD is a zero-CGO fallback when no SessionStart hook
// record exists and codex wasn't launched with `codex resume <uuid>`.
func queryCodexLatestThreadByCWD(codexHome, cwd string) string {
	if codexHome == "" {
		codexHome = filepath.Join(homeDir(), ".codex")
	}
	dbPath := filepath.Join(codexHome, "state_5.sqlite")
	if _, err := os.Stat(dbPath); err != nil {
		return ""
	}
	// Try sqlite3 CLI first, then python3 sqlite3 module (both read-only).
	if sqlite3Bin, err := exec.LookPath("sqlite3"); err == nil {
		escaped := strings.ReplaceAll(cwd, "'", "''")
		query := fmt.Sprintf(
			"SELECT id FROM threads WHERE cwd = '%s' AND source = 'cli' AND archived = 0 ORDER BY updated_at DESC LIMIT 1;",
			escaped,
		)
		out, err := exec.Command(sqlite3Bin, "-readonly", dbPath, query).Output()
		if err == nil {
			if id := strings.TrimSpace(string(out)); uuidRe.MatchString(id) {
				return id
			}
		}
	}
	if pyBin, err := exec.LookPath("python3"); err == nil {
		code := `import sqlite3, sys
con = sqlite3.connect(f"file:{sys.argv[1]}?mode=ro", uri=True)
row = con.execute("SELECT id FROM threads WHERE cwd = ? AND source = 'cli' AND archived = 0 ORDER BY updated_at DESC LIMIT 1", (sys.argv[2],)).fetchone()
if row: print(row[0])`
		out, err := exec.Command(pyBin, "-c", code, dbPath, cwd).Output()
		if err == nil {
			if id := strings.TrimSpace(string(out)); uuidRe.MatchString(id) {
				return id
			}
		}
	}
	return ""
}

// resolveAgentSession determines (sessionUUID, cwd, envOverrides, source, ok) for a live agent PID.
func resolveAgentSession(agent, blockID string, pid int, args []string, fallbackCWD string) (string, string, map[string]string, string, bool) {
	cwd := readProcCWD(pid)
	if cwd == "" {
		cwd = fallbackCWD
	}
	envOut := map[string]string{}

	switch agent {
	case agentAgy:
		held := agyHeldConvs(pid)
		flag := extractFlagValue(args, "--conversation", "--resume", "-r")
		if flag != "" && agyHolds(pid, flag) {
			return flag, cwd, nil, "lock+flag", true
		}
		if len(held) == 1 {
			return held[0], cwd, nil, "lock", true
		}
		if flag != "" && uuidRe.MatchString(flag) {
			return flag, cwd, nil, "flag", true
		}
		return "", cwd, nil, "", false

	case agentClaude:
		envs := readProcEnvVars(pid, "CLAUDE_CONFIG_DIR")
		cfgDir := ""
		if envs != nil && envs["CLAUDE_CONFIG_DIR"] != "" {
			cfgDir = envs["CLAUDE_CONFIG_DIR"]
			envOut["CLAUDE_CONFIG_DIR"] = cfgDir
		}
		if sf := readClaudeSessionFile(cfgDir, pid); sf != nil {
			if sf.Kind != "" && sf.Kind != "interactive" {
				return "", cwd, nil, "", false
			}
			if sf.CWD != "" {
				cwd = sf.CWD
			}
			return sf.SessionID, cwd, envOut, "claude_session_file", true
		}
		if hr := readHookRecord(blockID); hr != nil && hr.Agent == agentClaude {
			if hr.CWD != "" && cwd == "" {
				cwd = hr.CWD
			}
			return hr.SessionUUID, cwd, envOut, "hook", true
		}
		if flag := extractFlagValue(args, "--resume", "-r"); flag != "" {
			return flag, cwd, envOut, "flag", true
		}
		return "", cwd, nil, "", false

	case agentCodex:
		envs := readProcEnvVars(pid, "CODEX_HOME")
		codexHome := ""
		if envs != nil && envs["CODEX_HOME"] != "" {
			codexHome = envs["CODEX_HOME"]
			envOut["CODEX_HOME"] = codexHome
		}
		if hr := readHookRecord(blockID); hr != nil && hr.Agent == agentCodex {
			if hr.CWD != "" && cwd == "" {
				cwd = hr.CWD
			}
			return hr.SessionUUID, cwd, envOut, "hook", true
		}
		if id := extractCodexResumeUUID(args); id != "" {
			return id, cwd, envOut, "flag", true
		}
		if cwd != "" {
			if id := queryCodexLatestThreadByCWD(codexHome, cwd); id != "" {
				return id, cwd, envOut, "codex_sqlite_cwd", true
			}
		}
		return "", cwd, nil, "", false
	}
	return "", cwd, nil, "", false
}

// ---- Notice text & launch command builders ---------------------------------

func rebootNotice(reason string) string {
	switch reason {
	case reasonRexRestart:
		return "System notice: The Rex terminal server restarted and your session was automatically restored. Check your conversation history and local workspace state; if you were interrupted mid-task, verify the state of any in-flight work (commands, builds, tests, PRs, background tasks) and resume where you left off. If you were idle waiting for user input, briefly note that the session was restored and wait."
	default:
		return "System notice: This machine rebooted and your session was automatically restored. Check your conversation history and local workspace state; if you were interrupted mid-task, verify the state of any in-flight work (commands, builds, tests, PRs, background tasks) and resume where you left off. If you were idle waiting for user input, briefly note that the session was restored and wait."
	}
}

func envPrefix(env map[string]string) string {
	if len(env) == 0 {
		return ""
	}
	var parts []string
	for _, k := range []string{"CLAUDE_CONFIG_DIR", "CODEX_HOME"} {
		if v, ok := env[k]; ok && v != "" {
			parts = append(parts, k+"="+shellQuote(v))
		}
	}
	if len(parts) == 0 {
		return ""
	}
	return strings.Join(parts, " ") + " "
}

// buildLaunchCommand builds the exact shell command to resume saved in its block.
// For agy, the notice is NOT passed via -i (a startup prompt can land in a fresh
// conversation); restore.go sends the notice after verifying presence lock + settle.
// For claude and codex, the notice is passed directly as the initial prompt argument.
func buildLaunchCommand(saved SavedAgent, notice string) string {
	var cmdParts []string
	switch saved.Agent {
	case agentAgy:
		cmdParts = append(cmdParts, "agy")
		for _, a := range saved.Args {
			cmdParts = append(cmdParts, shellQuote(a))
		}
		cmdParts = append(cmdParts, shellQuote("--conversation="+saved.SessionUUID))

	case agentClaude:
		cmdParts = append(cmdParts, "claude")
		for _, a := range saved.Args {
			cmdParts = append(cmdParts, shellQuote(a))
		}
		cmdParts = append(cmdParts, shellQuote("--resume="+saved.SessionUUID))
		if notice != "" {
			cmdParts = append(cmdParts, "--", shellQuote(notice))
		}

	case agentCodex:
		cmdParts = append(cmdParts, "codex", "resume")
		for _, a := range saved.Args {
			cmdParts = append(cmdParts, shellQuote(a))
		}
		cmdParts = append(cmdParts, shellQuote(saved.SessionUUID))
		if notice != "" {
			cmdParts = append(cmdParts, shellQuote(notice))
		}
	}
	cmd := envPrefix(saved.Env) + strings.Join(cmdParts, " ")
	if saved.CWD != "" {
		return "cd " + shellQuote(saved.CWD) + " && " + cmd
	}
	return cmd
}
