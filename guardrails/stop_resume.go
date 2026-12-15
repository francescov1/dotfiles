package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const (
	defaultStopMaxConsecutive  = 3
	defaultStopMaxPerWindow    = 10
	defaultStopWindowSec       = 1800 // 30 minutes
	maxStopBackoffDuration     = 10 * time.Second
	transcriptTailReadBytes    = 512 * 1024 // 512 KiB O(1) tail scan
	stopStateRetentionDuration = 24 * time.Hour
	stopStateGCTriggerCount    = 64
)

var defaultStopBackoffMS = []int{1000, 3000, 6000}

// AgyAutoResumePolicy controls AGY Stop hook transient-error auto-resume.
// Omitted fields fall back to safe defaults; Enabled defaults to true.
type AgyAutoResumePolicy struct {
	Enabled        *bool `json:"enabled,omitempty"`
	MaxConsecutive int   `json:"maxConsecutive,omitempty"`
	MaxPerWindow   int   `json:"maxPerWindow,omitempty"`
	WindowSec      int   `json:"windowSec,omitempty"`
	BackoffMS      []int `json:"backoffMs,omitempty"`
}

type stopAutoResumeConfig struct {
	Enabled        bool
	MaxConsecutive int
	MaxPerWindow   int
	WindowSec      int64
	Backoff        []time.Duration
}

// StopDecision is the outcome of evaluating an AGY Stop hook payload.
type StopDecision struct {
	Continue       bool
	Reason         string
	Rule           string
	ErrClass       string
	Attempt        int
	MaxConsecutive int
	Exhausted      bool
	Backoff        time.Duration
}

type stopRetryState struct {
	ConversationID     string  `json:"conversationId"`
	ConsecutiveRetries int     `json:"consecutiveRetries"`
	LastProgressStep   int     `json:"lastProgressStep"`
	HasProgressStep    bool    `json:"hasProgressStep"`
	RetryTimestamps    []int64 `json:"retryTimestamps"`
	LastErrorClass     string  `json:"lastErrorClass,omitempty"`
	UpdatedAtUnix      int64   `json:"updatedAtUnix"`
}

func resolveStopAutoResumeConfig(policy *Policy) stopAutoResumeConfig {
	cfg := stopAutoResumeConfig{
		Enabled:        true,
		MaxConsecutive: defaultStopMaxConsecutive,
		MaxPerWindow:   defaultStopMaxPerWindow,
		WindowSec:      defaultStopWindowSec,
		Backoff:        durationsFromMS(defaultStopBackoffMS),
	}

	if isTruthyEnv(os.Getenv("AGENT_GUARD_DISABLE_AUTO_RESUME")) || isTruthyEnv(os.Getenv("AGY_AUTO_RESUME_DISABLE")) {
		cfg.Enabled = false
	}

	if policy != nil && policy.AgyAutoResume != nil {
		p := policy.AgyAutoResume
		if p.Enabled != nil {
			cfg.Enabled = cfg.Enabled && *p.Enabled
		}
		if p.MaxConsecutive > 0 {
			cfg.MaxConsecutive = p.MaxConsecutive
		}
		if p.MaxPerWindow > 0 {
			cfg.MaxPerWindow = p.MaxPerWindow
		}
		if p.WindowSec > 0 {
			cfg.WindowSec = int64(p.WindowSec)
		}
		if len(p.BackoffMS) > 0 {
			cfg.Backoff = durationsFromMS(p.BackoffMS)
		}
	}

	if raw := strings.TrimSpace(os.Getenv("AGENT_GUARD_STOP_BACKOFF_MS")); raw != "" {
		if ms, err := strconv.Atoi(raw); err == nil && ms >= 0 {
			d := time.Duration(ms) * time.Millisecond
			if d > maxStopBackoffDuration {
				d = maxStopBackoffDuration
			}
			cfg.Backoff = []time.Duration{d}
		}
	}

	if cfg.MaxPerWindow < cfg.MaxConsecutive {
		cfg.MaxPerWindow = cfg.MaxConsecutive
	}
	return cfg
}

func durationsFromMS(msList []int) []time.Duration {
	out := make([]time.Duration, 0, len(msList))
	for _, ms := range msList {
		if ms < 0 {
			ms = 0
		}
		d := time.Duration(ms) * time.Millisecond
		if d > maxStopBackoffDuration {
			d = maxStopBackoffDuration
		}
		out = append(out, d)
	}
	if len(out) == 0 {
		return []time.Duration{time.Second}
	}
	return out
}

func isTruthyEnv(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "1", "true", "yes", "on":
		return true
	default:
		return false
	}
}

// ClassifyAgyStopError decides whether an AGY Stop hook termination was caused
// by a retryable transient upstream error. A hard fatal denylist runs first so
// quota, auth, permission, invalid-request, and cancellation errors never retry.
func ClassifyAgyStopError(terminationReason, errStr string) (retryable bool, errClass string) {
	if !strings.EqualFold(strings.TrimSpace(terminationReason), "ERROR") {
		return false, ""
	}
	lower := strings.ToLower(strings.TrimSpace(errStr))
	if lower == "" {
		return false, ""
	}

	// 1. Fatal / non-transient denylist (always wins over allowlist).
	for _, fatal := range []string{
		"resource_exhausted",
		"resourceexhausted",
		"http 429",
		"code 429",
		"quota reached",
		"rate limit",
		"too many requests",
		"unauthenticated",
		"http 401",
		"code 401",
		"not logged in",
		"invalid_grant",
		"permission_denied",
		"permissiondenied",
		"http 403",
		"code 403",
		"invalid_argument",
		"invalidargument",
		"http 400",
		"code 400",
		"failed_precondition",
		"failedprecondition",
		"not recognized as a known model",
		"invalid model",
		"context length",
		"token limit",
		"maximum context",
		"context canceled",
		"user canceled",
		"user_canceled",
		"cancelled",
	} {
		if strings.Contains(lower, fatal) {
			return false, ""
		}
	}

	// 2. Transient upstream CloudCode HTTP 404 NOT_FOUND bug.
	if strings.Contains(lower, "transport error (notfound, http 404)") ||
		(strings.Contains(lower, "not_found") &&
			(strings.Contains(lower, "code 404") || strings.Contains(lower, "http 404")) &&
			strings.Contains(lower, "requested entity was not found")) {
		return true, "not_found_404"
	}

	// 3. Other transient upstream 5xx / transport drops inside generating/executing.
	inTransport := strings.Contains(lower, "generating and executing") ||
		strings.Contains(lower, "transport error") ||
		strings.Contains(lower, "request failed:")
	if !inTransport {
		return false, ""
	}

	switch {
	case strings.Contains(lower, "internal (code 500)") || strings.Contains(lower, "http 500") || strings.Contains(lower, "code 500"):
		return true, "internal_500"
	case strings.Contains(lower, "bad gateway") || strings.Contains(lower, "http 502") || strings.Contains(lower, "code 502"):
		return true, "bad_gateway_502"
	case strings.Contains(lower, "unavailable") || strings.Contains(lower, "http 503") || strings.Contains(lower, "code 503"):
		return true, "unavailable_503"
	case strings.Contains(lower, "deadline_exceeded") || strings.Contains(lower, "gateway timeout") || strings.Contains(lower, "http 504") || strings.Contains(lower, "code 504"):
		return true, "gateway_timeout_504"
	case strings.Contains(lower, "unexpected eof") ||
		strings.Contains(lower, "connection reset by peer") ||
		strings.Contains(lower, "broken pipe") ||
		strings.Contains(lower, "http2: client connection lost") ||
		strings.Contains(lower, "stream error:") ||
		strings.HasSuffix(lower, ": eof"):
		return true, "stream_reset"
	default:
		return false, ""
	}
}

type transcriptStepLine struct {
	StepIndex int    `json:"step_index"`
	Type      string `json:"type"`
	Status    string `json:"status"`
}

// ReadTranscriptProgressStep scans the tail of the conversation transcript in
// O(1) I/O to find the highest completed forward-progress step index.
// ERROR_MESSAGE and SYSTEM_MESSAGE entries are intentionally excluded so failed
// retry attempts do not masquerade as forward progress.
func ReadTranscriptProgressStep(transcriptPath string) (int, bool) {
	path := strings.TrimSpace(transcriptPath)
	if path == "" {
		return 0, false
	}
	// Prefer the compact transcript.jsonl sibling over transcript_full.jsonl.
	if filepath.Base(path) == "transcript_full.jsonl" {
		compact := filepath.Join(filepath.Dir(path), "transcript.jsonl")
		if info, err := os.Stat(compact); err == nil && info.Mode().IsRegular() {
			path = compact
		}
	}

	f, err := os.Open(path)
	if err != nil {
		return 0, false
	}
	defer f.Close()

	info, err := f.Stat()
	if err != nil || info.Size() == 0 {
		return 0, false
	}

	size := info.Size()
	offset := int64(0)
	if size > transcriptTailReadBytes {
		offset = size - transcriptTailReadBytes
	}
	buf := make([]byte, size-offset)
	n, err := f.ReadAt(buf, offset)
	if err != nil && err != io.EOF {
		return 0, false
	}
	buf = buf[:n]

	// If we sought into the middle of the file, drop the leading partial line.
	if offset > 0 {
		if nl := bytes.IndexByte(buf, '\n'); nl >= 0 {
			buf = buf[nl+1:]
		} else {
			return 0, false
		}
	}

	lines := bytes.Split(buf, []byte{'\n'})
	for i := len(lines) - 1; i >= 0; i-- {
		line := bytes.TrimSpace(lines[i])
		if len(line) == 0 {
			continue
		}
		var entry transcriptStepLine
		if err := json.Unmarshal(line, &entry); err != nil {
			continue
		}
		if entry.Status != "DONE" {
			continue
		}
		switch entry.Type {
		case "PLANNER_RESPONSE", "USER_INPUT", "GENERIC":
			return entry.StepIndex, true
		}
	}
	return 0, false
}

// decideStopAutoResume is the pure state transition modeled in
// guardrails/spec/AgyStopAutoResume.tla.
func decideStopAutoResume(
	st stopRetryState,
	nowUnix int64,
	progressStep int,
	progressKnown bool,
	errClass string,
	cfg stopAutoResumeConfig,
) (stopRetryState, StopDecision) {
	cutoff := nowUnix - cfg.WindowSec
	pruned := make([]int64, 0, len(st.RetryTimestamps)+1)
	for _, ts := range st.RetryTimestamps {
		if ts >= cutoff && ts <= nowUnix+60 {
			pruned = append(pruned, ts)
		}
	}

	effectiveConsecutive := st.ConsecutiveRetries
	switch {
	case len(pruned) == 0:
		effectiveConsecutive = 0
	case progressKnown && st.HasProgressStep && progressStep > st.LastProgressStep:
		effectiveConsecutive = 0
	}

	next := st
	next.RetryTimestamps = pruned
	next.LastErrorClass = errClass
	next.UpdatedAtUnix = nowUnix

	if effectiveConsecutive >= cfg.MaxConsecutive || len(pruned) >= cfg.MaxPerWindow {
		next.ConsecutiveRetries = effectiveConsecutive
		return next, StopDecision{
			Continue:       false,
			Rule:           ruleAgyStopRetryExhausted,
			ErrClass:       errClass,
			Attempt:        effectiveConsecutive,
			MaxConsecutive: cfg.MaxConsecutive,
			Exhausted:      true,
		}
	}

	attempt := effectiveConsecutive + 1
	backoffIdx := effectiveConsecutive
	if backoffIdx >= len(cfg.Backoff) {
		backoffIdx = len(cfg.Backoff) - 1
	}
	backoff := cfg.Backoff[backoffIdx]

	next.ConsecutiveRetries = attempt
	next.RetryTimestamps = append(pruned, nowUnix)
	if progressKnown {
		next.LastProgressStep = progressStep
		next.HasProgressStep = true
	}

	reason := fmt.Sprintf(
		"Transient upstream API error (%s) interrupted the turn (auto-retry %d/%d). Continue immediately from where you left off without repeating completed side effects.",
		errClass, attempt, cfg.MaxConsecutive,
	)

	return next, StopDecision{
		Continue:       true,
		Reason:         reason,
		Rule:           ruleAgyStopAutoResume,
		ErrClass:       errClass,
		Attempt:        attempt,
		MaxConsecutive: cfg.MaxConsecutive,
		Backoff:        backoff,
	}
}

func stopRetryStateDir(home string) string {
	return filepath.Join(defaultStateDir(home), "stop-retry")
}

func stopRetryKey(convID string) string {
	trimmed := strings.TrimSpace(convID)
	if trimmed == "" {
		return "unknown"
	}
	// Keep safe UUID/alphanumeric IDs readable; hash anything unusual.
	safe := len(trimmed) <= 80
	if safe {
		for _, r := range trimmed {
			if !((r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_') {
				safe = false
				break
			}
		}
	}
	if safe {
		return trimmed
	}
	sum := sha256.Sum256([]byte(trimmed))
	return "h-" + hex.EncodeToString(sum[:16])
}

func withStopRetryLock(dir, key string, fn func(statePath string) error) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	lockPath := filepath.Join(dir, key+".lock")
	lockFile, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return err
	}
	defer lockFile.Close()

	if err := syscall.Flock(int(lockFile.Fd()), syscall.LOCK_EX); err != nil {
		return err
	}
	defer func() {
		_ = syscall.Flock(int(lockFile.Fd()), syscall.LOCK_UN)
	}()

	return fn(filepath.Join(dir, key+".json"))
}

func readStopRetryState(path, convID string) stopRetryState {
	st := stopRetryState{ConversationID: convID}
	data, err := os.ReadFile(path)
	if err != nil {
		return st
	}
	if err := json.Unmarshal(data, &st); err != nil {
		return stopRetryState{ConversationID: convID}
	}
	if st.ConversationID == "" {
		st.ConversationID = convID
	}
	return st
}

func writeStopRetryState(path string, st stopRetryState) error {
	data, err := json.Marshal(st)
	if err != nil {
		return err
	}
	data = append(data, '\n')
	return writeFileAtomic(path, data, 0o600)
}

func gcStaleStopRetryStates(dir string, now time.Time) {
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) <= stopStateGCTriggerCount {
		return
	}
	cutoff := now.Add(-stopStateRetentionDuration)
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		name := e.Name()
		if !strings.HasSuffix(name, ".json") && !strings.HasSuffix(name, ".lock") {
			continue
		}
		info, err := e.Info()
		if err != nil {
			continue
		}
		if info.ModTime().Before(cutoff) {
			_ = os.Remove(filepath.Join(dir, name))
		}
	}
}

// HandleAgyStop evaluates an AGY Stop hook payload, updates per-conversation
// retry state under an exclusive flock, sleeps bounded backoff after releasing
// the lock, and returns the StopDecision. Transient upstream errors and short
// quota resets (<=12s) retry inline; long quota resets allow stop so subhop
// auto can handle account failover without blocking the hook.
func HandleAgyStop(ctx *EvalContext, in *HookInput, sleepFn func(time.Duration)) StopDecision {
	if ctx == nil || in == nil {
		return StopDecision{}
	}

	cfg := resolveStopAutoResumeConfig(ctx.Policy)
	if !cfg.Enabled {
		return StopDecision{}
	}

	retryable, errClass := ClassifyAgyStopError(in.TerminationReason, in.ToolError)
	shortQuota := false
	var shortQuotaWait time.Duration

	if !retryable {
		isQuota, kind, _, resetDur, hasReset := ClassifyAgyQuotaError(in.TerminationReason, in.ToolError, in.ModelName)
		if !isQuota || !hasReset || resetDur > shortQuotaInlineMaxSec*time.Second {
			return StopDecision{}
		}
		retryable = true
		shortQuota = true
		errClass = kind
		shortQuotaWait = resetDur + time.Second
	}

	progressStep, progressKnown := ReadTranscriptProgressStep(in.TranscriptPath)
	now := ctx.now()
	nowUnix := now.Unix()
	stateDir := stopRetryStateDir(ctx.Home)
	key := stopRetryKey(in.ConversationID)

	var dec StopDecision
	lockErr := withStopRetryLock(stateDir, key, func(statePath string) error {
		cur := readStopRetryState(statePath, in.ConversationID)
		next, d := decideStopAutoResume(cur, nowUnix, progressStep, progressKnown, errClass, cfg)
		dec = d
		if err := writeStopRetryState(statePath, next); err != nil {
			return err
		}
		return nil
	})
	if lockErr != nil {
		// Fail safe: if retry state cannot be persisted, do not auto-continue
		// (an unpersisted retry counter could loop indefinitely).
		ctx.warnf("persist stop retry state (allowing stop): %v", lockErr)
		return StopDecision{}
	}

	gcStaleStopRetryStates(stateDir, now)

	if shortQuota && dec.Continue {
		dec.Reason = fmt.Sprintf(
			"Quota/rate limit (%s) reset after brief wait (auto-retry %d/%d). Continue immediately from where you left off without repeating completed side effects.",
			errClass, dec.Attempt, dec.MaxConsecutive,
		)
		if strings.TrimSpace(os.Getenv("AGENT_GUARD_STOP_BACKOFF_MS")) == "" {
			dec.Backoff = shortQuotaWait
		}
	}

	if dec.Continue && dec.Backoff > 0 {
		if sleepFn == nil {
			sleepFn = time.Sleep
		}
		sleepFn(dec.Backoff)
	}
	return dec
}
