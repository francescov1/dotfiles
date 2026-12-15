package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestClassifyAgyStopError(t *testing.T) {
	retryableCases := []struct {
		name      string
		reason    string
		errStr    string
		wantClass string
	}{
		{
			name:      "exact cloudcode 404 from prod log",
			reason:    "ERROR",
			errStr:    "generating and executing: transport error (NotFound, HTTP 404): Requested entity was not found.: NOT_FOUND (code 404): Requested entity was not found.",
			wantClass: "not_found_404",
		},
		{
			name:      "short 404 UI message format",
			reason:    "ERROR",
			errStr:    "NOT_FOUND (code 404): Requested entity was not found.",
			wantClass: "not_found_404",
		},
		{
			name:      "500 internal transport error",
			reason:    "ERROR",
			errStr:    "generating and executing: transport error (Internal, HTTP 500): INTERNAL (code 500): internal error",
			wantClass: "internal_500",
		},
		{
			name:      "502 bad gateway request failed",
			reason:    "ERROR",
			errStr:    `generating and executing: request failed: Post "https://daily-cloudcode-pa.googleapis.com/v1internal:streamGenerateContent?alt=sse": Bad Gateway`,
			wantClass: "bad_gateway_502",
		},
		{
			name:      "503 unavailable transport error",
			reason:    "ERROR",
			errStr:    "generating and executing: transport error (Unavailable, HTTP 503): No capacity available: UNAVAILABLE (code 503)",
			wantClass: "unavailable_503",
		},
		{
			name:      "504 deadline exceeded",
			reason:    "ERROR",
			errStr:    "generating and executing: transport error (DeadlineExceeded, HTTP 504): DEADLINE_EXCEEDED (code 504)",
			wantClass: "gateway_timeout_504",
		},
		{
			name:      "stream connection reset",
			reason:    "ERROR",
			errStr:    `generating and executing: request failed: Post "https://example": read tcp: connection reset by peer`,
			wantClass: "stream_reset",
		},
		{
			name:      "unexpected eof mid-stream",
			reason:    "ERROR",
			errStr:    "generating and executing: transport error: unexpected EOF",
			wantClass: "stream_reset",
		},
	}

	for _, tc := range retryableCases {
		t.Run("retryable/"+tc.name, func(t *testing.T) {
			ok, cls := ClassifyAgyStopError(tc.reason, tc.errStr)
			if !ok || cls != tc.wantClass {
				t.Fatalf("ClassifyAgyStopError(%q, %q) = (%v, %q), want (true, %q)", tc.reason, tc.errStr, ok, cls, tc.wantClass)
			}
		})
	}

	nonRetryableCases := []struct {
		name   string
		reason string
		errStr string
	}{
		{"normal completion", "NO_TOOL_CALL", ""},
		{"user canceled", "USER_CANCELED", "NOT_FOUND (code 404): Requested entity was not found."},
		{"max invocations", "MAX_INVOCATIONS", "generating and executing: HTTP 503"},
		{"empty error", "ERROR", ""},
		{"429 third-party quota", "ERROR", "generating and executing: transport error (ResourceExhausted, HTTP 429): Third-party quota reached. Resets in 2h53m41s.: RESOURCE_EXHAUSTED (code 429)"},
		{"429 individual quota", "ERROR", "generating and executing: transport error (ResourceExhausted, HTTP 429): Individual quota reached.: RESOURCE_EXHAUSTED (code 429)"},
		{"401 unauthenticated", "ERROR", "generating and executing: transport error (Unauthenticated, HTTP 401): UNAUTHENTICATED (code 401)"},
		{"403 permission denied", "ERROR", "generating and executing: transport error (PermissionDenied, HTTP 403): PERMISSION_DENIED (code 403)"},
		{"400 invalid argument", "ERROR", "generating and executing: transport error (InvalidArgument, HTTP 400): INVALID_ARGUMENT (code 400)"},
		{"invalid model", "ERROR", "model gemini-unknown is not recognized as a known model"},
		{"context length exceeded", "ERROR", "generating and executing: maximum context length exceeded"},
		{"context canceled", "ERROR", "generating and executing: request failed: context canceled"},
		{"unrelated local 404 text", "ERROR", "custom hook exited 1: file 404 not found"},
	}

	for _, tc := range nonRetryableCases {
		t.Run("non-retryable/"+tc.name, func(t *testing.T) {
			ok, cls := ClassifyAgyStopError(tc.reason, tc.errStr)
			if ok || cls != "" {
				t.Fatalf("ClassifyAgyStopError(%q, %q) = (%v, %q), want (false, \"\")", tc.reason, tc.errStr, ok, cls)
			}
		})
	}
}

func TestReadTranscriptProgressStep(t *testing.T) {
	dir := t.TempDir()
	compactPath := filepath.Join(dir, "transcript.jsonl")
	fullPath := filepath.Join(dir, "transcript_full.jsonl")

	// Write compact transcript where ERROR_MESSAGE and SYSTEM_MESSAGE follow step 7.
	compactLines := strings.Join([]string{
		`{"step_index":0,"type":"USER_INPUT","status":"DONE"}`,
		`{"step_index":5,"type":"PLANNER_RESPONSE","status":"DONE"}`,
		`{"step_index":7,"type":"GENERIC","status":"DONE"}`,
		`{"step_index":8,"type":"ERROR_MESSAGE","status":"DONE"}`,
		`{"step_index":9,"type":"SYSTEM_MESSAGE","status":"DONE"}`,
	}, "\n") + "\n"
	if err := os.WriteFile(compactPath, []byte(compactLines), 0o600); err != nil {
		t.Fatal(err)
	}
	// Put an older step in fullPath to verify compact sibling is preferred.
	if err := os.WriteFile(fullPath, []byte(`{"step_index":1,"type":"USER_INPUT","status":"DONE"}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	step, known := ReadTranscriptProgressStep(fullPath)
	if !known || step != 7 {
		t.Fatalf("got (%d, %v), want (7, true)", step, known)
	}

	// Large file (> 512 KiB) tail scan still finds latest DONE step accurately.
	largePath := filepath.Join(dir, "large.jsonl")
	var b strings.Builder
	pad := strings.Repeat("x", 4096)
	for i := 0; i < 200; i++ {
		fmt.Fprintf(&b, `{"step_index":%d,"type":"GENERIC","status":"DONE","content":"%s"}`+"\n", i, pad)
	}
	fmt.Fprintf(&b, `{"step_index":200,"type":"ERROR_MESSAGE","status":"DONE"}`+"\n")
	if err := os.WriteFile(largePath, []byte(b.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	step, known = ReadTranscriptProgressStep(largePath)
	if !known || step != 199 {
		t.Fatalf("large tail scan got (%d, %v), want (199, true)", step, known)
	}

	// Missing file returns (0, false).
	step, known = ReadTranscriptProgressStep(filepath.Join(dir, "missing.jsonl"))
	if known || step != 0 {
		t.Fatalf("missing file got (%d, %v), want (0, false)", step, known)
	}
}

func makeStopPayload(t *testing.T, convID, reason, errStr, transcriptPath, cwd string, execNum int) string {
	t.Helper()
	b, err := json.Marshal(map[string]any{
		"conversationId":    convID,
		"terminationReason": reason,
		"error":             errStr,
		"executionNum":      execNum,
		"transcriptPath":    transcriptPath,
		"cwd":               cwd,
		"modelName":         "gemini-4-neon-high",
		"hookEventName":     "Stop",
	})
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func parseAgyDecision(t *testing.T, out string) agyDecisionOutput {
	t.Helper()
	var d agyDecisionOutput
	if err := json.Unmarshal([]byte(strings.TrimSpace(out)), &d); err != nil {
		t.Fatalf("invalid agy stop JSON %q: %v", out, err)
	}
	return d
}

func TestAgyStopAutoResumeBoundsAndProgressReset(t *testing.T) {
	home := t.TempDir()
	stateDir := filepath.Join(t.TempDir(), "state")
	t.Setenv("AGENT_GUARD_STATE_DIR", stateDir)
	t.Setenv("AGENT_GUARD_STOP_BACKOFF_MS", "0")

	repoDir := initTempGitRepo(t, "git@github.com:acme/service.git")
	transcriptPath := filepath.Join(t.TempDir(), "transcript.jsonl")
	if err := os.WriteFile(transcriptPath, []byte(`{"step_index":10,"type":"PLANNER_RESPONSE","status":"DONE"}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	now := time.Date(2026, 12, 8, 20, 0, 0, 0, time.UTC)
	err404 := "generating and executing: transport error (NotFound, HTTP 404): Requested entity was not found.: NOT_FOUND (code 404): Requested entity was not found."
	convID := "c8407233-42e9-4611-9f45-c2cabbe470cd"

	// Retries 1, 2, 3 without progress succeed with decision=continue.
	for attempt := 1; attempt <= 3; attempt++ {
		payload := makeStopPayload(t, convID, "ERROR", err404, transcriptPath, repoDir, attempt-1)
		code, out, errOut := runHookCLI(t, home, "agy", "stop", payload, now.Add(time.Duration(attempt)*time.Second))
		if code != 0 || errOut != "" {
			t.Fatalf("attempt %d: code=%d err=%q", attempt, code, errOut)
		}
		dec := parseAgyDecision(t, out)
		if dec.Decision != "continue" {
			t.Fatalf("attempt %d: got decision=%q, want continue", attempt, dec.Decision)
		}
		if !strings.Contains(dec.Reason, fmt.Sprintf("auto-retry %d/3", attempt)) {
			t.Fatalf("attempt %d: unexpected reason %q", attempt, dec.Reason)
		}
		// Simulate agy writing SYSTEM_MESSAGE + ERROR_MESSAGE (no forward progress).
		f, err := os.OpenFile(transcriptPath, os.O_APPEND|os.O_WRONLY, 0o600)
		if err != nil {
			t.Fatal(err)
		}
		fmt.Fprintf(f, `{"step_index":%d,"type":"SYSTEM_MESSAGE","status":"DONE"}`+"\n", 10+attempt*2-1)
		fmt.Fprintf(f, `{"step_index":%d,"type":"ERROR_MESSAGE","status":"DONE"}`+"\n", 10+attempt*2)
		_ = f.Close()
	}

	// 4th consecutive failure with no forward progress must stop (decision=allow).
	payload := makeStopPayload(t, convID, "ERROR", err404, transcriptPath, repoDir, 3)
	code, out, errOut := runHookCLI(t, home, "agy", "stop", payload, now.Add(5*time.Second))
	if code != 0 || errOut != "" {
		t.Fatalf("4th attempt: code=%d err=%q", code, errOut)
	}
	if dec := parseAgyDecision(t, out); dec.Decision != "allow" {
		t.Fatalf("4th consecutive attempt without progress must allow stop, got %+v", dec)
	}

	// Sibling subagent (different conversationId) has independent retry budget.
	subPayload := makeStopPayload(t, "subagent-1111", "ERROR", err404, transcriptPath, repoDir, 0)
	code, out, _ = runHookCLI(t, home, "agy", "stop", subPayload, now.Add(6*time.Second))
	if code != 0 || parseAgyDecision(t, out).Decision != "continue" {
		t.Fatalf("sibling conversation should get its own retry budget, got code=%d out=%q", code, out)
	}

	// Once original conversation makes real forward progress (new PLANNER_RESPONSE),
	// consecutive counter resets and another isolated 404 can auto-resume again.
	f, err := os.OpenFile(transcriptPath, os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	fmt.Fprintln(f, `{"step_index":25,"type":"PLANNER_RESPONSE","status":"DONE"}`)
	_ = f.Close()

	payload = makeStopPayload(t, convID, "ERROR", err404, transcriptPath, repoDir, 4)
	code, out, _ = runHookCLI(t, home, "agy", "stop", payload, now.Add(30*time.Second))
	if code != 0 {
		t.Fatalf("post-progress retry: code=%d", code)
	}
	dec := parseAgyDecision(t, out)
	if dec.Decision != "continue" || !strings.Contains(dec.Reason, "auto-retry 1/3") {
		t.Fatalf("post-progress retry should reset consecutive count to 1/3, got %+v", dec)
	}

	// Verify stats recorded continues + exhausted event without leaking raw error text.
	statsPath := filepath.Join(stateDir, "stats.jsonl")
	rawStats, err := os.ReadFile(statsPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(rawStats), "Requested entity was not found") {
		t.Fatalf("stats leaked raw error message:\n%s", string(rawStats))
	}
	records, err := ReadStatsRecords(statsPath)
	if err != nil {
		t.Fatal(err)
	}
	summary := SummarizeStats(records, "all", 0, true, now.Add(time.Minute))
	if summary.Continues != 5 {
		t.Fatalf("got continues=%d, want 5 (3 + 1 sibling + 1 post-progress)", summary.Continues)
	}
}

func TestAgyStopSlidingWindowHardCap(t *testing.T) {
	home := t.TempDir()
	stateDir := filepath.Join(t.TempDir(), "state")
	t.Setenv("AGENT_GUARD_STATE_DIR", stateDir)
	t.Setenv("AGENT_GUARD_STOP_BACKOFF_MS", "0")

	writeTestPolicy(t, home, Policy{
		AgyAutoResume: &AgyAutoResumePolicy{
			MaxConsecutive: 2,
			MaxPerWindow:   4,
			WindowSec:      600,
			BackoffMS:      []int{0},
		},
	})

	transcriptPath := filepath.Join(t.TempDir(), "transcript.jsonl")
	now := time.Date(2026, 12, 8, 20, 0, 0, 0, time.UTC)
	err404 := "NOT_FOUND (code 404): Requested entity was not found."
	convID := "oscillating-conv"

	// Even if progress advances before every single error, window cap (4) halts #5.
	for i := 1; i <= 5; i++ {
		if err := os.WriteFile(transcriptPath, []byte(fmt.Sprintf(`{"step_index":%d,"type":"PLANNER_RESPONSE","status":"DONE"}`+"\n", i*10)), 0o600); err != nil {
			t.Fatal(err)
		}
		payload := makeStopPayload(t, convID, "ERROR", err404, transcriptPath, "/tmp", i)
		_, out, _ := runHookCLI(t, home, "agy", "stop", payload, now.Add(time.Duration(i)*10*time.Second))
		dec := parseAgyDecision(t, out)
		if i <= 4 && dec.Decision != "continue" {
			t.Fatalf("retry %d: expected continue, got %+v", i, dec)
		}
		if i == 5 && dec.Decision != "allow" {
			t.Fatalf("retry 5: expected window hard cap allow, got %+v", dec)
		}
	}

	// After windowSec (600s) elapses, retries are allowed again.
	payload := makeStopPayload(t, convID, "ERROR", err404, transcriptPath, "/tmp", 6)
	_, out, _ := runHookCLI(t, home, "agy", "stop", payload, now.Add(700*time.Second))
	if dec := parseAgyDecision(t, out); dec.Decision != "continue" {
		t.Fatalf("after window expiry: expected continue, got %+v", dec)
	}
}

func TestAgyStopKillSwitchAndPolicyDisable(t *testing.T) {
	err404 := "NOT_FOUND (code 404): Requested entity was not found."
	now := time.Date(2026, 12, 8, 20, 0, 0, 0, time.UTC)

	t.Run("env kill switch", func(t *testing.T) {
		home := t.TempDir()
		t.Setenv("AGENT_GUARD_STATE_DIR", filepath.Join(t.TempDir(), "state"))
		t.Setenv("AGENT_GUARD_DISABLE_AUTO_RESUME", "1")
		payload := makeStopPayload(t, "conv-kill", "ERROR", err404, "", "/tmp", 0)
		_, out, _ := runHookCLI(t, home, "agy", "stop", payload, now)
		if dec := parseAgyDecision(t, out); dec.Decision != "allow" {
			t.Fatalf("kill switch must allow stop, got %+v", dec)
		}
	})

	t.Run("policy disabled", func(t *testing.T) {
		home := t.TempDir()
		t.Setenv("AGENT_GUARD_STATE_DIR", filepath.Join(t.TempDir(), "state"))
		disabled := false
		writeTestPolicy(t, home, Policy{
			AgyAutoResume: &AgyAutoResumePolicy{Enabled: &disabled},
		})
		payload := makeStopPayload(t, "conv-pol", "ERROR", err404, "", "/tmp", 0)
		_, out, _ := runHookCLI(t, home, "agy", "stop", payload, now)
		if dec := parseAgyDecision(t, out); dec.Decision != "allow" {
			t.Fatalf("policy enabled=false must allow stop, got %+v", dec)
		}
	})

	t.Run("unwritable state dir fails safe to allow", func(t *testing.T) {
		home := t.TempDir()
		blocker := filepath.Join(t.TempDir(), "not-a-dir")
		if err := os.WriteFile(blocker, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		t.Setenv("AGENT_GUARD_STATE_DIR", blocker)
		payload := makeStopPayload(t, "conv-ro", "ERROR", err404, "", "/tmp", 0)
		code, out, errOut := runHookCLI(t, home, "agy", "stop", payload, now)
		if code != 0 {
			t.Fatalf("unwritable state dir: got exit %d, want 0", code)
		}
		if dec := parseAgyDecision(t, out); dec.Decision != "allow" {
			t.Fatalf("unwritable state dir must fail safe to allow, got %+v", dec)
		}
		if !strings.Contains(errOut, "persist stop retry state") {
			t.Fatalf("expected stderr warning, got %q", errOut)
		}
	})
}

func TestAgyStopConcurrencyRespectsMaxConsecutive(t *testing.T) {
	home := t.TempDir()
	stateDir := filepath.Join(t.TempDir(), "state")
	t.Setenv("AGENT_GUARD_STATE_DIR", stateDir)
	t.Setenv("AGENT_GUARD_STOP_BACKOFF_MS", "0")

	now := time.Date(2026, 12, 8, 20, 0, 0, 0, time.UTC)
	err404 := "NOT_FOUND (code 404): Requested entity was not found."
	payload := makeStopPayload(t, "concurrent-conv", "ERROR", err404, "", "/tmp", 0)

	const workers = 16
	var continues atomic.Int32
	var wg sync.WaitGroup
	wg.Add(workers)
	for i := 0; i < workers; i++ {
		go func() {
			defer wg.Done()
			var stdout, stderr bytes.Buffer
			code := run(
				[]string{"hook", "--cli", "agy", "--event", "stop"},
				strings.NewReader(payload),
				&stdout,
				&stderr,
				home,
				func() time.Time { return now },
			)
			if code != 0 {
				t.Errorf("unexpected exit %d: %s", code, stderr.String())
				return
			}
			var dec agyDecisionOutput
			if err := json.Unmarshal(bytes.TrimSpace(stdout.Bytes()), &dec); err != nil {
				t.Errorf("invalid json %q: %v", stdout.String(), err)
				return
			}
			if dec.Decision == "continue" {
				continues.Add(1)
			}
		}()
	}
	wg.Wait()

	if got := continues.Load(); got != defaultStopMaxConsecutive {
		t.Fatalf("concurrent stop hooks produced %d continues, want exact %d", got, defaultStopMaxConsecutive)
	}
}

func TestInstallHooksInstallsAgyStopHook(t *testing.T) {
	home := t.TempDir()
	now := func() time.Time { return time.Date(2026, 12, 8, 21, 0, 0, 0, time.UTC) }

	res, err := InstallHooks(home, "/usr/local/bin/agent-guard", false, now)
	if err != nil {
		t.Fatalf("InstallHooks: %v", err)
	}
	if len(res) != 3 || res[0].Target != "agy" || res[0].Status != "installed" {
		t.Fatalf("unexpected install results: %+v", res)
	}

	raw, err := os.ReadFile(filepath.Join(home, ".gemini", "config", "hooks.json"))
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	ag, ok := doc["agent-guard"].(map[string]any)
	if !ok {
		t.Fatalf("missing agent-guard block: %v", doc)
	}
	stopList, ok := ag["Stop"].([]any)
	if !ok || len(stopList) != 1 {
		t.Fatalf("expected flat Stop list with 1 handler, got %#v", ag["Stop"])
	}
	handler, ok := stopList[0].(map[string]any)
	if !ok {
		t.Fatalf("expected flat handler object in Stop, got %#v", stopList[0])
	}
	if handler["type"] != "command" ||
		handler["command"] != "/usr/local/bin/agent-guard hook --cli agy --event stop" ||
		handler["timeout"] != float64(20) {
		t.Fatalf("unexpected Stop handler: %#v", handler)
	}

	// Second install must be idempotent (unchanged).
	res2, err := InstallHooks(home, "/usr/local/bin/agent-guard", false, now)
	if err != nil {
		t.Fatal(err)
	}
	if res2[0].Status != "unchanged" {
		t.Fatalf("expected unchanged on second install, got %+v", res2[0])
	}
}

func TestParseResetDuration(t *testing.T) {
	cases := []struct {
		in   string
		want time.Duration
		ok   bool
	}{
		{"Individual quota reached. Resets in 122h22m52s.", 122*time.Hour + 22*time.Minute + 52*time.Second, true},
		{"Third-party quota reached. Resets in 42m7s.", 42*time.Minute + 7*time.Second, true},
		{"Resets in 2h51m6s.", 2*time.Hour + 51*time.Minute + 6*time.Second, true},
		{"Resets in 1d 2h 3m 4s", 26*time.Hour + 3*time.Minute + 4*time.Second, true},
		{"reset in 9s", 9 * time.Second, true},
		{"Resets in 0s", 0, false},
		{"Resets in 999d", 0, false},
		{"You have exhausted your quota on this model.", 0, false},
	}
	for _, tc := range cases {
		got, ok := ParseResetDuration(tc.in)
		if ok != tc.ok || got != tc.want {
			t.Fatalf("ParseResetDuration(%q) = (%v, %v), want (%v, %v)", tc.in, got, ok, tc.want, tc.ok)
		}
	}
}

func TestClassifyAgyQuotaError(t *testing.T) {
	cases := []struct {
		name      string
		reason    string
		errStr    string
		model     string
		wantQuota bool
		wantKind  string
		wantGroup string
		wantReset time.Duration
		wantHas   bool
	}{
		{
			name:      "individual quota with reset",
			reason:    "ERROR",
			errStr:    "generating and executing: transport error (ResourceExhausted, HTTP 429): Individual quota reached. Please upgrade your subscription. Resets in 2h51m6s.: RESOURCE_EXHAUSTED (code 429)",
			model:     "gemini-4-neon-high",
			wantQuota: true,
			wantKind:  "quota_429_individual",
			wantGroup: "gemini",
			wantReset: 2*time.Hour + 51*time.Minute + 6*time.Second,
			wantHas:   true,
		},
		{
			name:      "third-party quota with reset",
			reason:    "ERROR",
			errStr:    "RESOURCE_EXHAUSTED (code 429): Third-party quota reached. Resets in 42m7s.",
			model:     "claude-opus-4-7",
			wantQuota: true,
			wantKind:  "quota_429_third_party",
			wantGroup: "3p",
			wantReset: 42*time.Minute + 7*time.Second,
			wantHas:   true,
		},
		{
			name:      "capacity exhausted without reset",
			reason:    "ERROR",
			errStr:    "MODEL_CAPACITY_EXHAUSTED: no capacity available",
			model:     "gemini-4-neon-high",
			wantQuota: true,
			wantKind:  "capacity_exhausted",
			wantGroup: "gemini",
			wantReset: 0,
			wantHas:   false,
		},
		{
			name:      "prepaid wallet insufficient is excluded",
			reason:    "ERROR",
			errStr:    "RESOURCE_EXHAUSTED (code 429): Your organization's prepaid balance is insufficient.",
			model:     "gemini-4-neon-high",
			wantQuota: false,
		},
		{
			name:      "prepaid wallet empty is excluded",
			reason:    "ERROR",
			errStr:    "HTTP 429: prepaid wallet is empty",
			model:     "gemini-4-neon-high",
			wantQuota: false,
		},
		{
			name:      "401 unauthenticated is excluded",
			reason:    "ERROR",
			errStr:    "UNAUTHENTICATED (code 401): quota check failed",
			model:     "gemini-4-neon-high",
			wantQuota: false,
		},
		{
			name:      "normal termination is excluded",
			reason:    "NO_TOOL_CALL",
			errStr:    "RESOURCE_EXHAUSTED (code 429)",
			model:     "gemini-4-neon-high",
			wantQuota: false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ok, kind, group, dur, has := ClassifyAgyQuotaError(tc.reason, tc.errStr, tc.model)
			if ok != tc.wantQuota || kind != tc.wantKind || group != tc.wantGroup || dur != tc.wantReset || has != tc.wantHas {
				t.Fatalf("got (%v, %q, %q, %v, %v), want (%v, %q, %q, %v, %v)",
					ok, kind, group, dur, has,
					tc.wantQuota, tc.wantKind, tc.wantGroup, tc.wantReset, tc.wantHas)
			}
		})
	}
}

func makeStopPayloadFull(t *testing.T, fields map[string]any) string {
	t.Helper()
	b, err := json.Marshal(fields)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestAgyStopQuotaShortInlineAndLongAllow(t *testing.T) {
	home := t.TempDir()
	stateDir := filepath.Join(t.TempDir(), "state")
	t.Setenv("AGENT_GUARD_STATE_DIR", stateDir)
	t.Setenv("AGENT_GUARD_STOP_BACKOFF_MS", "0")

	now := time.Date(2026, 12, 8, 22, 0, 0, 0, time.UTC)
	transcriptPath := filepath.Join(t.TempDir(), "transcript.jsonl")
	if err := os.WriteFile(transcriptPath, []byte(`{"step_index":12,"type":"PLANNER_RESPONSE","status":"DONE"}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// 1. Short reset (<=12s) retries inline with decision=continue.
	shortPayload := makeStopPayloadFull(t, map[string]any{
		"conversationId":     "quota-short-1",
		"rootConversationId": "quota-short-1",
		"terminationReason":  "ERROR",
		"error":              "RESOURCE_EXHAUSTED (code 429): Individual quota reached. Resets in 5s.",
		"transcriptPath":     transcriptPath,
		"cwd":                "/tmp",
		"modelName":          "gemini-4-neon-high",
		"hookEventName":      "Stop",
	})
	code, out, errOut := runHookCLI(t, home, "agy", "stop", shortPayload, now)
	if code != 0 || errOut != "" {
		t.Fatalf("short quota: code=%d err=%q", code, errOut)
	}
	dec := parseAgyDecision(t, out)
	if dec.Decision != "continue" || !strings.Contains(dec.Reason, "Quota/rate limit") {
		t.Fatalf("short quota expected continue, got %+v", dec)
	}

	// 2. Long reset (>12s) returns decision=allow without writing quota-wait files.
	longConv := "quota-long-2"
	longPayload := makeStopPayloadFull(t, map[string]any{
		"conversationId":     longConv,
		"rootConversationId": longConv,
		"terminationReason":  "ERROR",
		"error":              "RESOURCE_EXHAUSTED (code 429): Third-party quota reached. Resets in 42m7s.",
		"transcriptPath":     transcriptPath,
		"cwd":                "/tmp",
		"modelName":          "claude-opus-4-7",
		"hookEventName":      "Stop",
	})
	code, out, errOut = runHookCLI(t, home, "agy", "stop", longPayload, now)
	if code != 0 || errOut != "" {
		t.Fatalf("long quota: code=%d err=%q", code, errOut)
	}
	if dec := parseAgyDecision(t, out); dec.Decision != "allow" {
		t.Fatalf("long quota must allow stop, got %+v", dec)
	}
	if _, err := os.Stat(filepath.Join(stateDir, "quota-wait")); !os.IsNotExist(err) {
		t.Fatalf("expected no quota-wait directory to be created, got err=%v", err)
	}
}
