package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	ruleShellRMVar            = "shell.rm-var"
	ruleShellCatHeredoc       = "shell.cat-heredoc"
	ruleShellProcSubst        = "shell.proc-subst"
	ruleShellPkillF           = "shell.pkill-f"
	ruleShellNestedBashC      = "shell.nested-bash-c"
	ruleGitResetHardDirty     = "git.reset-hard-dirty"
	ruleGitNoVerify           = "git.no-verify"
	ruleTextEmDash            = "text.em-dash"
	ruleMergeBlocksGate       = "merge.blocks-gate"
	ruleMergeNoSquash         = "merge.no-squash"
	ruleMergeBlocksStamp      = "merge.blocks-stamp"
	ruleAgyStopAutoResume     = "agy.stop-auto-resume"
	ruleAgyStopRetryExhausted = "agy.stop-retry-exhausted"
	ruleReadGate              = "rule.read-gate"
	ruleReadStamp             = "rule.read-stamp"
	ruleFeedbackPrefix        = "feedback."

	statsDecisionDeny     = "deny"
	statsDecisionStamp    = "stamp"
	statsDecisionContinue = "continue"
	statsDecisionAllow    = "allow"

	statsEventStamp = "stamp"
	statsCLIManual  = "manual"
)

// StatsRecord is a privacy-safe telemetry entry appended to stats.jsonl.
// It intentionally excludes raw commands, arguments, env vars, and text bodies.
type StatsRecord struct {
	TS       int64  `json:"ts"`
	CLI      string `json:"cli"`
	Event    string `json:"event"`
	Decision string `json:"decision"`
	Rule     string `json:"rule"`
	Repo     string `json:"repo"`
}

// StatsBucket aggregates event count and latest timestamp for a grouping key.
type StatsBucket struct {
	Key          string `json:"key"`
	Count        int    `json:"count"`
	LastSeenUnix int64  `json:"lastSeenUnix"`
	LastSeen     string `json:"lastSeen"`
}

// StatsSummary is the aggregated view rendered by `agent-guard stats`.
type StatsSummary struct {
	Since     string        `json:"since"`
	Total     int           `json:"total"`
	Denies    int           `json:"denies"`
	Stamps    int           `json:"stamps"`
	Continues int           `json:"continues,omitempty"`
	ByRule    []StatsBucket `json:"byRule"`
	ByCLI     []StatsBucket `json:"byCli"`
	ByRepo    []StatsBucket `json:"byRepo"`
	Events    []StatsRecord `json:"events"`
}

func defaultStateDir(home string) string {
	if env := strings.TrimSpace(os.Getenv("AGENT_GUARD_STATE_DIR")); env != "" {
		return env
	}
	return filepath.Join(home, ".local", "state", "agent-guardrails")
}

func defaultStatsPath(home string) string {
	return filepath.Join(defaultStateDir(home), "stats.jsonl")
}

// AppendStatsRecord appends one compact JSONL telemetry record with 0600 perms.
func AppendStatsRecord(statsPath string, rec StatsRecord) error {
	if statsPath == "" {
		return nil
	}
	rec.Repo = sanitizeOwnerRepo(rec.Repo)

	dir := filepath.Dir(statsPath)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	line, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	line = append(line, '\n')

	f, err := os.OpenFile(statsPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	_, writeErr := f.Write(line)
	closeErr := f.Close()
	if writeErr != nil {
		return writeErr
	}
	return closeErr
}

// recordStatsBestEffort writes telemetry without ever breaking a hook verdict.
func recordStatsBestEffort(statsPath string, rec StatsRecord, warn io.Writer) {
	if statsPath == "" {
		return
	}
	if err := AppendStatsRecord(statsPath, rec); err != nil && warn != nil {
		fmt.Fprintf(warn, "agent-guard: warn: write stats (failing open): %v\n", err)
	}
}

// ReadStatsRecords loads valid JSONL records from statsPath. Missing files
// return an empty slice with nil error. Malformed lines are skipped.
func ReadStatsRecords(statsPath string) ([]StatsRecord, error) {
	f, err := os.Open(statsPath)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	defer f.Close()

	var records []StatsRecord
	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 0, 16*1024), 1024*1024)
	for scanner.Scan() {
		line := bytes.TrimSpace(scanner.Bytes())
		if len(line) == 0 {
			continue
		}
		var rec StatsRecord
		if err := json.Unmarshal(line, &rec); err != nil {
			continue
		}
		records = append(records, rec)
	}
	if err := scanner.Err(); err != nil {
		return records, err
	}
	return records, nil
}

// parseSinceWindow parses "all", "<N>d" (e.g. 7d, 30d), or a Go duration
// (e.g. 24h, 30m). Returns (0, true, nil) for "all".
func parseSinceWindow(raw string) (time.Duration, bool, error) {
	s := strings.ToLower(strings.TrimSpace(raw))
	if s == "" || s == "all" {
		return 0, true, nil
	}
	if strings.HasSuffix(s, "d") {
		numStr := strings.TrimSuffix(s, "d")
		days, err := strconv.Atoi(numStr)
		if err != nil || days <= 0 {
			return 0, false, fmt.Errorf("invalid --since %q (expected 24h, 7d, 30d, or all)", raw)
		}
		return time.Duration(days) * 24 * time.Hour, false, nil
	}
	d, err := time.ParseDuration(s)
	if err != nil || d <= 0 {
		return 0, false, fmt.Errorf("invalid --since %q (expected 24h, 7d, 30d, or all)", raw)
	}
	return d, false, nil
}

// SummarizeStats filters records by the since window relative to now and builds
// grouped counts and last-seen timestamps by rule, cli, and repo.
func SummarizeStats(records []StatsRecord, sinceLabel string, sinceDur time.Duration, all bool, now time.Time) StatsSummary {
	if sinceLabel == "" {
		sinceLabel = "all"
	}
	var cutoff int64
	if !all {
		cutoff = now.Add(-sinceDur).Unix()
	}

	filtered := make([]StatsRecord, 0, len(records))
	ruleMap := map[string]*StatsBucket{}
	cliMap := map[string]*StatsBucket{}
	repoMap := map[string]*StatsBucket{}

	denies := 0
	stamps := 0
	continues := 0

	for _, rec := range records {
		if !all && rec.TS < cutoff {
			continue
		}
		filtered = append(filtered, rec)
		switch rec.Decision {
		case statsDecisionDeny:
			denies++
		case statsDecisionStamp:
			stamps++
		case statsDecisionContinue:
			continues++
		}
		addBucket(ruleMap, rec.Rule, rec.TS)
		addBucket(cliMap, rec.CLI, rec.TS)
		addBucket(repoMap, rec.Repo, rec.TS)
	}

	return StatsSummary{
		Since:     sinceLabel,
		Total:     len(filtered),
		Denies:    denies,
		Stamps:    stamps,
		Continues: continues,
		ByRule:    finalizeBuckets(ruleMap),
		ByCLI:     finalizeBuckets(cliMap),
		ByRepo:    finalizeBuckets(repoMap),
		Events:    filtered,
	}
}

func addBucket(m map[string]*StatsBucket, key string, ts int64) {
	b, ok := m[key]
	if !ok {
		b = &StatsBucket{Key: key, LastSeenUnix: ts}
		m[key] = b
	}
	b.Count++
	if ts > b.LastSeenUnix {
		b.LastSeenUnix = ts
	}
}

func finalizeBuckets(m map[string]*StatsBucket) []StatsBucket {
	out := make([]StatsBucket, 0, len(m))
	for _, b := range m {
		if b.LastSeenUnix > 0 {
			b.LastSeen = time.Unix(b.LastSeenUnix, 0).UTC().Format(time.RFC3339)
		}
		out = append(out, *b)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Count != out[j].Count {
			return out[i].Count > out[j].Count
		}
		if out[i].LastSeenUnix != out[j].LastSeenUnix {
			return out[i].LastSeenUnix > out[j].LastSeenUnix
		}
		return out[i].Key < out[j].Key
	})
	return out
}

func renderStatsTable(w io.Writer, s StatsSummary) {
	if s.Continues > 0 {
		fmt.Fprintf(w, "Guardrail stats (since: %s, total: %d, denies: %d, stamps: %d, continues: %d)\n", s.Since, s.Total, s.Denies, s.Stamps, s.Continues)
	} else {
		fmt.Fprintf(w, "Guardrail stats (since: %s, total: %d, denies: %d, stamps: %d)\n", s.Since, s.Total, s.Denies, s.Stamps)
	}
	if s.Total == 0 {
		fmt.Fprintln(w, "No guardrail events recorded.")
		return
	}
	writeBucketSection(w, "BY RULE", s.ByRule, "(unknown)")
	writeBucketSection(w, "BY CLI", s.ByCLI, "(unknown)")
	writeBucketSection(w, "BY REPO", s.ByRepo, "(none)")
}

func writeBucketSection(w io.Writer, header string, buckets []StatsBucket, emptyLabel string) {
	if len(buckets) == 0 {
		return
	}
	width := len(header)
	for _, b := range buckets {
		label := b.Key
		if label == "" {
			label = emptyLabel
		}
		if len(label) > width {
			width = len(label)
		}
	}
	if width < 22 {
		width = 22
	}
	fmt.Fprintf(w, "\n%-*s  %5s  %s\n", width, header, "COUNT", "LAST SEEN")
	for _, b := range buckets {
		label := b.Key
		if label == "" {
			label = emptyLabel
		}
		last := b.LastSeen
		if last == "" {
			last = "-"
		}
		fmt.Fprintf(w, "%-*s  %5d  %s\n", width, label, b.Count, last)
	}
}

func sanitizeOwnerRepo(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	parts := strings.Split(s, "/")
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		return ""
	}
	for _, p := range parts {
		if strings.ContainsAny(p, " \t\r\n@:?#\\") {
			return ""
		}
	}
	return parts[0] + "/" + parts[1]
}

// resolveRepoFast extracts "owner/repo" from the nearest enclosing git
// repository's origin remote by reading .git/config directly (no subprocess).
// Returns "" if cwd is not inside a git repo or has no parseable origin.
func resolveRepoFast(cwd string) string {
	if strings.TrimSpace(cwd) == "" {
		return ""
	}
	dir, err := filepath.Abs(cwd)
	if err != nil {
		return ""
	}
	for depth := 0; depth < 64; depth++ {
		gitPath := filepath.Join(dir, ".git")
		info, err := os.Stat(gitPath)
		if err == nil {
			gitDir := gitPath
			if !info.IsDir() {
				gitDir = resolveGitDirFile(dir, gitPath)
			}
			if gitDir == "" {
				return ""
			}
			configDir := gitDir
			if commonBytes, err := os.ReadFile(filepath.Join(gitDir, "commondir")); err == nil {
				common := strings.TrimSpace(string(commonBytes))
				if common != "" {
					if filepath.IsAbs(common) {
						configDir = common
					} else {
						configDir = filepath.Join(gitDir, common)
					}
				}
			}
			originURL := readOriginURLFromGitConfig(filepath.Join(configDir, "config"))
			owner, repo := parseOwnerRepo(originURL)
			if owner != "" && repo != "" {
				return sanitizeOwnerRepo(owner + "/" + repo)
			}
			return ""
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			break
		}
		dir = parent
	}
	return ""
}

func resolveGitDirFile(repoRoot, dotGitFile string) string {
	data, err := os.ReadFile(dotGitFile)
	if err != nil {
		return ""
	}
	line := strings.TrimSpace(string(data))
	const prefix = "gitdir:"
	if !strings.HasPrefix(strings.ToLower(line), prefix) {
		return ""
	}
	target := strings.TrimSpace(line[len(prefix):])
	if target == "" {
		return ""
	}
	if filepath.IsAbs(target) {
		return target
	}
	return filepath.Join(repoRoot, target)
}

func readOriginURLFromGitConfig(configPath string) string {
	f, err := os.Open(configPath)
	if err != nil {
		return ""
	}
	defer f.Close()

	inOrigin := false
	scanner := bufio.NewScanner(io.LimitReader(f, 256*1024))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			section := strings.TrimSpace(line[1 : len(line)-1])
			inOrigin = strings.EqualFold(section, `remote "origin"`)
			continue
		}
		if !inOrigin {
			continue
		}
		eq := strings.IndexByte(line, '=')
		if eq <= 0 {
			continue
		}
		key := strings.TrimSpace(line[:eq])
		if strings.EqualFold(key, "url") {
			return strings.TrimSpace(line[eq+1:])
		}
	}
	return ""
}
