package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

type rexClient struct {
	bin    string
	server string // optional -S endpoint (used in isolated tests)
	runner func(args ...string) ([]byte, error)
}

func newRexClient() *rexClient {
	bin := findRexBinary()
	srv := strings.TrimSpace(os.Getenv("REX_RESUME_SERVER"))
	c := &rexClient{bin: bin, server: srv}
	c.runner = func(args ...string) ([]byte, error) {
		if c.bin == "" {
			return nil, fmt.Errorf("rex binary not found")
		}
		return exec.Command(c.bin, args...).Output()
	}
	return c
}

func findRexBinary() string {
	if p, err := exec.LookPath("rex"); err == nil {
		return p
	}
	home := homeDir()
	for _, cand := range []string{
		"/usr/bin/rex",
		"/usr/local/bin/rex",
		"/opt/homebrew/bin/rex",
		"/home/linuxbrew/.linuxbrew/bin/rex",
		filepath.Join(home, "Library", "Application Support", "com.superlogical.rex", "RexServer", "Versions", "Current", "Rex Server.app", "Contents", "MacOS", "rex"),
		"/Applications/Rex.app/Contents/Helpers/Rex Server.rex/Contents/MacOS/rex",
		filepath.Join(home, ".local", "bin", "rex"),
	} {
		if info, err := os.Stat(cand); err == nil && !info.IsDir() {
			return cand
		}
	}
	return ""
}

func (c *rexClient) baseArgs(autostart bool, args ...string) []string {
	out := make([]string, 0, len(args)+4)
	if c.server != "" {
		out = append(out, "-S", c.server)
	}
	if !autostart {
		out = append(out, "--autostart=false")
	}
	out = append(out, args...)
	return out
}

func (c *rexClient) run(autostart bool, args ...string) ([]byte, error) {
	return c.runner(c.baseArgs(autostart, args...)...)
}

type rexServerStatus struct {
	Instance  string
	Host      string
	PID       string
	ExitEmpty bool
	Sessions  int
	Started   string
}

func parseRexServerStatus(raw []byte) rexServerStatus {
	var st rexServerStatus
	for _, line := range strings.Split(string(raw), "\n") {
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		k = strings.TrimSpace(k)
		v = strings.TrimSpace(v)
		switch k {
		case "instance":
			st.Instance = v
		case "host":
			st.Host = v
		case "pid":
			st.PID = v
		case "started":
			st.Started = v
		case "exit-empty":
			st.ExitEmpty = v == "true"
		case "sessions":
			_, _ = fmt.Sscanf(v, "%d", &st.Sessions)
		}
	}
	return st
}

func (c *rexClient) serverStatus(autostart bool) (rexServerStatus, error) {
	raw, err := c.run(autostart, "server", "status")
	if err != nil {
		return rexServerStatus{}, err
	}
	st := parseRexServerStatus(raw)
	if st.Instance == "" {
		return st, fmt.Errorf("rex server status missing instance id")
	}
	return st, nil
}

// ensureServer wakes the local Rex server (via rex.socket or rex server start)
// and waits until it responds to both `server status` and `ls --json`.
func (c *rexClient) ensureServer(wait time.Duration) (rexServerStatus, error) {
	if c.bin == "" {
		return rexServerStatus{}, fmt.Errorf("rex binary not found")
	}
	if wait <= 0 {
		wait = 30 * time.Second
	}
	deadline := time.Now().Add(wait)

	// First try contacting with autostart=true (cleanly activates rex.socket on systemd).
	if st, err := c.serverStatus(true); err == nil {
		if _, lerr := c.listSessions(false); lerr == nil {
			return st, nil
		}
	}

	// If no server is running and no socket activated it (e.g. macOS or non-systemd Linux),
	// start a persistent server (only when targeting the default local server).
	if c.server == "" {
		_, _ = c.run(false, "server", "start")
	}

	var lastErr error
	for time.Now().Before(deadline) {
		st, err := c.serverStatus(false)
		if err == nil {
			if _, lerr := c.listSessions(false); lerr == nil {
				return st, nil
			} else {
				lastErr = lerr
			}
		} else {
			lastErr = err
		}
		time.Sleep(500 * time.Millisecond)
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("timed out waiting for rex server")
	}
	return rexServerStatus{}, lastErr
}

type rexSession struct {
	SessionID string `json:"session_id"`
	Label     string `json:"label"`
}

type rexWindowMeta struct {
	WindowID string
	Index    int
	Label    string
}

type rexBlock struct {
	BlockID     string `json:"block_id"`
	Label       string `json:"label"`
	CreatorName string `json:"creator_name"`
	Flavor      string `json:"flavor"`
	Placement   string `json:"placement"`
	WindowID    string `json:"window_id"`
}

type rexProcessEntry struct {
	PID         int    `json:"pid"`
	Name        string `json:"name"`
	Path        string `json:"path"`
	InvokedPath string `json:"invoked_path"`
	Argv0       string `json:"argv0"`
	CWD         string `json:"cwd"`
}

type rexBlockProcess struct {
	Child      *rexProcessEntry  `json:"child"`
	Foreground *rexProcessEntry  `json:"foreground"`
	Ancestors  []rexProcessEntry `json:"ancestors"`
}

func (c *rexClient) listSessions(autostart bool) ([]rexSession, error) {
	raw, err := c.run(autostart, "ls", "--json")
	if err != nil {
		return nil, err
	}
	var resp struct {
		Sessions []rexSession `json:"sessions"`
	}
	if err := json.Unmarshal(bytes.TrimSpace(raw), &resp); err != nil {
		return nil, err
	}
	return resp.Sessions, nil
}

func (c *rexClient) listWindows(sessionID string) (map[string]rexWindowMeta, error) {
	raw, err := c.run(false, "window", "ls", "-s", sessionID, "--json")
	if err != nil {
		return nil, err
	}
	var resp struct {
		Windows []struct {
			WindowID string `json:"window_id"`
			Label    string `json:"label"`
		} `json:"windows"`
	}
	if err := json.Unmarshal(bytes.TrimSpace(raw), &resp); err != nil {
		return nil, err
	}
	out := make(map[string]rexWindowMeta, len(resp.Windows))
	for i, w := range resp.Windows {
		if w.WindowID == "" {
			continue
		}
		out[w.WindowID] = rexWindowMeta{
			WindowID: w.WindowID,
			Index:    i + 1,
			Label:    w.Label,
		}
	}
	return out, nil
}

func (c *rexClient) listBlocks(sessionID string) ([]rexBlock, error) {
	raw, err := c.run(false, "block", "ls", "-s", sessionID, "--json")
	if err != nil {
		return nil, err
	}
	var resp struct {
		Blocks []rexBlock `json:"blocks"`
	}
	if err := json.Unmarshal(bytes.TrimSpace(raw), &resp); err != nil {
		return nil, err
	}
	return resp.Blocks, nil
}

func (c *rexClient) blockProcess(blockID string) (rexBlockProcess, error) {
	raw, err := c.run(false, "block", "call", "-b", blockID, "process")
	if err != nil {
		return rexBlockProcess{}, err
	}
	var proc rexBlockProcess
	if err := json.Unmarshal(bytes.TrimSpace(raw), &proc); err != nil {
		return proc, err
	}
	return proc, nil
}

func (c *rexClient) sendLine(blockID, text string) error {
	if _, err := c.run(false, "send", "-b", blockID, "--", text); err != nil {
		return err
	}
	time.Sleep(150 * time.Millisecond)
	_, err := c.run(false, "send-key", "-b", blockID, "enter")
	return err
}

func isRexTerminalBlock(b rexBlock) bool {
	if b.CreatorName == "com.superlogical.terminal" {
		return true
	}
	return strings.HasPrefix(b.Flavor, "com.superlogical.terminal")
}

func shortRexID(id string) string {
	s := id
	if _, rest, ok := strings.Cut(s, ":"); ok {
		s = rest
	}
	if len(s) > 6 {
		return s[len(s)-6:]
	}
	return s
}

func sanitizeRexLabel(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	return strings.Join(strings.Fields(s), "_")
}

func formatRexBlockName(sessLabel, sessionID string, win rexWindowMeta, hasWin bool, blockID string) string {
	sess := sanitizeRexLabel(sessLabel)
	if sess == "" {
		sess = shortRexID(sessionID)
	}
	winPart := "detached"
	if hasWin {
		wlabel := sanitizeRexLabel(win.Label)
		if win.Index > 0 && wlabel != "" {
			winPart = fmt.Sprintf("%d/%s", win.Index, wlabel)
		} else if win.Index > 0 {
			winPart = fmt.Sprintf("%d", win.Index)
		} else if wlabel != "" {
			winPart = wlabel
		}
	}
	return fmt.Sprintf("%s:%s.%s", sess, winPart, shortRexID(blockID))
}
