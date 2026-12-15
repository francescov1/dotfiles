package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"mvdan.cc/sh/v3/syntax"
)

const (
	maxRuleDocBytes                = 1 << 20 // 1 MiB
	maxRuleManifestBytes           = 2 << 20 // 2 MiB
	maxTargetFileBytes             = 4 << 20 // 4 MiB
	ruleReadRetentionSeconds       = 7 * 24 * 3600
	ruleReadFreshnessSeconds       = 4 * 3600 // 4h per-session stamp freshness cap
	codexProjectDocDefaultMaxBytes = 32768
	agyPerFileRuleMaxBytes         = 22000 // conservative safety margin below 24,000B hard cap
	agyAggregateRulesSafeBytes     = 48000 // conservative ~14k-token margin below 20,000-token budget
	ruleScopesRelPath              = ".agents/rule-scopes.json"
	defaultFeedbackRelPath         = ".agents/feedback-rules.json"
	maxSnippetLength               = 140
	maxLCSCells                    = 2_000_000
)

// RuleGatePolicy configures optional overrides for the target-path rule gate
// and declarative feedback-rules evaluator. Enabled defaults to true when nil.
type RuleGatePolicy struct {
	Enabled *bool `json:"enabled,omitempty"`
}

func (p *RuleGatePolicy) isEnabled() bool {
	if p == nil || p.Enabled == nil {
		return true
	}
	return *p.Enabled
}

// RuleScopesConfig matches v1 of <repo-root>/.agents/rule-scopes.json.
type RuleScopesConfig struct {
	Version                 int               `json:"version"`
	RequireAncestorAgentsMd *bool             `json:"requireAncestorAgentsMd,omitempty"`
	MaxCompiledDocLines     int               `json:"maxCompiledDocLines,omitempty"`
	FeedbackRulesPath       string            `json:"feedbackRulesPath,omitempty"`
	Scopes                  []RuleScopeConfig `json:"scopes,omitempty"`
}

func (c *RuleScopesConfig) requireAncestorAgents() bool {
	if c == nil || c.RequireAncestorAgentsMd == nil {
		return true
	}
	return *c.RequireAncestorAgentsMd
}

// RuleScopeConfig maps repo-relative file globs to required docs that must be
// read in full at their current SHA-256 before editing matching files.
type RuleScopeConfig struct {
	ID           string   `json:"id"`
	Include      []string `json:"include"`
	Exclude      []string `json:"exclude,omitempty"`
	RequiredDocs []string `json:"requiredDocs"`
}

// FeedbackRulesConfig matches v1 of .agents/feedback-rules.json.
type FeedbackRulesConfig struct {
	Version int            `json:"version"`
	Rules   []FeedbackRule `json:"rules"`
}

// FeedbackRule is one learned rule entry. Only status=="active" and
// tier=="mechanical" rules are evaluated on PreToolUse file edits.
type FeedbackRule struct {
	ID           string             `json:"id"`
	Title        string             `json:"title"`
	Scope        []string           `json:"scope"`
	Exclude      []string           `json:"exclude,omitempty"`
	Tier         string             `json:"tier"`
	Status       string             `json:"status"`
	SupersededBy string             `json:"supersededBy,omitempty"`
	Source       string             `json:"source"`
	AddedAt      string             `json:"addedAt"`
	Rule         string             `json:"rule"`
	Check        *FeedbackRuleCheck `json:"check,omitempty"`
}

// FeedbackRuleCheck defines a pure-data mechanical check (RE2 regex or path block).
type FeedbackRuleCheck struct {
	Kind            string `json:"kind"` // "added_line_regex" | "content_regex" | "block_path"
	Pattern         string `json:"pattern,omitempty"`
	CaseInsensitive bool   `json:"caseInsensitive,omitempty"`
	SkipComments    bool   `json:"skipComments,omitempty"`
	OverrideEnv     string `json:"overrideEnv,omitempty"`
}

type ruleReadRecord struct {
	Path       string `json:"path"`
	SHA256     string `json:"sha256"`
	ReadAtUnix int64  `json:"readAtUnix"`
}

func ruleGateEnabled(ctx *EvalContext) bool {
	if ctx == nil || ctx.Policy == nil {
		return true
	}
	return ctx.Policy.RuleGate.isEnabled()
}

func ruleReadsDir(ctx *EvalContext) string {
	cacheDir := filepath.Dir(ctx.CachePath)
	if cacheDir == "" || cacheDir == "." {
		cacheDir = filepath.Dir(defaultCachePath(ctx.Home))
	}
	return filepath.Join(cacheDir, "rule-reads")
}

// sessionReadDir returns an isolated per-session directory for atomic per-doc
// read stamps. Sessions without an explicit conversation/session ID return ""
// so unrelated sessions in the same directory never share read proofs.
func sessionReadDir(ctx *EvalContext, in *HookInput) string {
	if in == nil {
		return ""
	}
	convID := strings.TrimSpace(in.ConversationID)
	if convID == "" {
		return ""
	}
	rawKey := in.CLI + ":" + convID
	if agentID := strings.TrimSpace(in.AgentID); agentID != "" {
		rawKey += ":" + agentID
	}
	sum := sha256.Sum256([]byte(rawKey))
	return filepath.Join(ruleReadsDir(ctx), hex.EncodeToString(sum[:16]))
}

func docStampPath(sessionDir, absDocPath string) string {
	sum := sha256.Sum256([]byte(absDocPath))
	return filepath.Join(sessionDir, hex.EncodeToString(sum[:16])+".json")
}

func loadDocReadStamp(sessionDir, absDocPath string) (ruleReadRecord, bool) {
	if sessionDir == "" {
		return ruleReadRecord{}, false
	}
	data, err := os.ReadFile(docStampPath(sessionDir, absDocPath))
	if err != nil {
		return ruleReadRecord{}, false
	}
	var rec ruleReadRecord
	if err := json.Unmarshal(data, &rec); err != nil {
		return ruleReadRecord{}, false
	}
	if rec.Path != absDocPath || rec.SHA256 == "" || rec.ReadAtUnix <= 0 {
		return ruleReadRecord{}, false
	}
	return rec, true
}

func saveDocReadStamp(sessionDir string, rec ruleReadRecord) error {
	if sessionDir == "" {
		return nil
	}
	if err := os.MkdirAll(sessionDir, 0o700); err != nil {
		return err
	}
	data, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	data = append(data, '\n')
	return writeFileAtomic(docStampPath(sessionDir, rec.Path), data, 0o600)
}

func isFreshValidStamp(rec ruleReadRecord, expectedHash string, now time.Time) bool {
	if rec.SHA256 == "" || rec.SHA256 != expectedHash || rec.ReadAtUnix <= 0 {
		return false
	}
	age := now.Unix() - rec.ReadAtUnix
	if age > ruleReadFreshnessSeconds || age < -60 {
		return false
	}
	return true
}

func pruneOldRuleReadStatesBestEffort(rootDir string, now time.Time) {
	entries, err := os.ReadDir(rootDir)
	if err != nil || len(entries) < 64 {
		return
	}
	cutoff := now.Add(-time.Duration(ruleReadRetentionSeconds) * time.Second)
	for _, e := range entries {
		info, err := e.Info()
		if err != nil {
			continue
		}
		if info.ModTime().Before(cutoff) {
			_ = os.RemoveAll(filepath.Join(rootDir, e.Name()))
		}
	}
}

// HandleRuleReadPostToolUse records full-file reads of scoped rule docs into
// per-doc atomic stamp files keyed by session (+ subagent ID), canonical path,
// and SHA-256. Supports both native file read tools and Codex Bash cat reads.
func HandleRuleReadPostToolUse(ctx *EvalContext, in *HookInput) (string, bool) {
	if ctx == nil || in == nil || !ruleGateEnabled(ctx) || in.ToolError != "" {
		return "", false
	}
	sessionDir := sessionReadDir(ctx, in)
	if sessionDir == "" {
		return "", false
	}

	if in.FileToolKind == "read" && strings.TrimSpace(in.FilePath) != "" {
		return stampNativeFileRead(ctx, in, sessionDir)
	}
	if in.CLI == CLICodex && strings.TrimSpace(in.Command) != "" {
		return stampCodexBashCatRead(ctx, in, sessionDir)
	}
	return "", false
}

func stampNativeFileRead(ctx *EvalContext, in *HookInput, sessionDir string) (string, bool) {
	absPath := canonicalPath(in.FilePath, in.CWD)
	if absPath == "" {
		return "", false
	}
	if !isCandidateRuleDocPath(ctx, absPath) {
		return "", false
	}
	info, err := os.Stat(absPath)
	if err != nil || info.IsDir() || info.Size() > maxRuleDocBytes {
		return "", false
	}
	data, err := os.ReadFile(absPath)
	if err != nil {
		return "", false
	}
	if !isFullFileRead(in, data) {
		return "", false
	}
	rec := ruleReadRecord{
		Path:       absPath,
		SHA256:     sha256Hex(data),
		ReadAtUnix: ctx.now().Unix(),
	}
	if err := saveDocReadStamp(sessionDir, rec); err != nil {
		ctx.warnf("write rule-read stamp: %v", err)
		return "", false
	}
	pruneOldRuleReadStatesBestEffort(ruleReadsDir(ctx), ctx.now())

	repo := ""
	if repoRoot := findGitRoot(filepath.Dir(absPath)); repoRoot != "" {
		repo = resolveRepoFast(repoRoot)
	}
	return repo, true
}

// stampCodexBashCatRead stamps full-file rule doc reads performed via simple
// unredirected `cat <file...>` shell commands in Codex (which has no native Read tool).
func stampCodexBashCatRead(ctx *EvalContext, in *HookInput, sessionDir string) (string, bool) {
	parser := syntax.NewParser(syntax.Variant(syntax.LangBash))
	file, err := parser.Parse(strings.NewReader(in.Command), "")
	if err != nil {
		return "", false
	}

	candidates := extractSafeCatPaths(file, in.CWD)
	if len(candidates) == 0 {
		return "", false
	}

	stampedAny := false
	lastRepo := ""
	for _, absPath := range candidates {
		if !isCandidateRuleDocPath(ctx, absPath) {
			continue
		}
		info, err := os.Stat(absPath)
		if err != nil || info.IsDir() || info.Size() > maxRuleDocBytes {
			continue
		}
		data, err := os.ReadFile(absPath)
		if err != nil {
			continue
		}
		if in.ToolResponseText != "" && !responseConfirmsFullContent(in.ToolResponseText, data) {
			continue
		}
		rec := ruleReadRecord{
			Path:       absPath,
			SHA256:     sha256Hex(data),
			ReadAtUnix: ctx.now().Unix(),
		}
		if err := saveDocReadStamp(sessionDir, rec); err != nil {
			ctx.warnf("write codex rule-read stamp: %v", err)
			continue
		}
		stampedAny = true
		if repoRoot := findGitRoot(filepath.Dir(absPath)); repoRoot != "" {
			lastRepo = resolveRepoFast(repoRoot)
		}
	}
	if stampedAny {
		pruneOldRuleReadStatesBestEffort(ruleReadsDir(ctx), ctx.now())
	}
	return lastRepo, stampedAny
}

func responseConfirmsFullContent(resp string, content []byte) bool {
	normResp := strings.ReplaceAll(resp, "\r\n", "\n")
	normContent := strings.ReplaceAll(string(content), "\r\n", "\n")
	if strings.TrimSpace(normContent) == "" {
		return true
	}
	if strings.Contains(normResp, strings.TrimRight(normContent, "\n")) {
		return true
	}
	// If multiple files or metadata wrappers are present, verify both the first
	// and last non-empty lines appear in order.
	lines := strings.Split(normContent, "\n")
	firstLine, lastLine := "", ""
	for _, l := range lines {
		if strings.TrimSpace(l) != "" {
			if firstLine == "" {
				firstLine = l
			}
			lastLine = l
		}
	}
	if firstLine == "" {
		return true
	}
	firstIdx := strings.Index(normResp, firstLine)
	if firstIdx < 0 {
		return false
	}
	lastIdx := strings.LastIndex(normResp, lastLine)
	return lastIdx >= firstIdx
}

func extractSafeCatPaths(file *syntax.File, baseCWD string) []string {
	if file == nil {
		return nil
	}
	var out []string
	seen := map[string]bool{}
	curDir := baseCWD
	walkCatStmts(file.Stmts, &curDir, seen, &out)
	return out
}

func walkCatStmts(stmts []*syntax.Stmt, curDir *string, seen map[string]bool, out *[]string) {
	for _, stmt := range stmts {
		if stmt == nil || stmt.Background || stmt.Coprocess {
			continue
		}
		switch cmd := stmt.Cmd.(type) {
		case *syntax.BinaryCmd:
			if cmd.Op == syntax.AndStmt || cmd.Op == syntax.OrStmt {
				walkCatStmts([]*syntax.Stmt{cmd.X, cmd.Y}, curDir, seen, out)
			}
			// Pipes (e.g. cat file | head -n 5) are intentionally excluded.
		case *syntax.Subshell:
			subDir := *curDir
			walkCatStmts(cmd.Stmts, &subDir, seen, out)
		case *syntax.Block:
			walkCatStmts(cmd.Stmts, curDir, seen, out)
		case *syntax.CallExpr:
			// Reject any output or input redirections on cat statements.
			if len(stmt.Redirs) > 0 {
				continue
			}
			args := unwrapCommandArgs(cmd.Args)
			if len(args) == 0 {
				continue
			}
			cmdLit, ok := staticWord(args[0])
			if !ok {
				continue
			}
			base := baseCommandName(cmdLit)
			if base == "cd" {
				if nextDir, ok := resolveCdTarget(*curDir, args[1:]); ok {
					*curDir = nextDir
				}
				continue
			}
			if base != "cat" {
				continue
			}
			var fileArgs []string
			endFlags := false
			safe := true
			for _, w := range args[1:] {
				s, ok := staticWord(w)
				if !ok || s == "" {
					safe = false
					break
				}
				if !endFlags && s == "--" {
					endFlags = true
					continue
				}
				if !endFlags && strings.HasPrefix(s, "-") {
					// Reject flags like -n, -b, -A, -v or stdin "-".
					safe = false
					break
				}
				fileArgs = append(fileArgs, s)
			}
			if !safe {
				continue
			}
			for _, f := range fileArgs {
				abs := canonicalPath(f, *curDir)
				if abs != "" && !seen[abs] {
					seen[abs] = true
					*out = append(*out, abs)
				}
			}
		}
	}
}

func isCandidateRuleDocPath(ctx *EvalContext, absPath string) bool {
	base := strings.ToUpper(filepath.Base(absPath))
	if base == "AGENTS.MD" || base == "CLAUDE.MD" || base == "GEMINI.MD" {
		return true
	}
	ext := strings.ToLower(filepath.Ext(absPath))
	if ext == ".md" || ext == ".mdx" || ext == ".txt" {
		return true
	}
	// Also allow stamping any file explicitly referenced in .agents/rule-scopes.json
	// regardless of file extension (e.g. .json, .yaml, .ts) to prevent deadlocks.
	repoRoot := findGitRoot(filepath.Dir(absPath))
	if repoRoot == "" {
		return false
	}
	repoRoot = canonicalPath(repoRoot, "")
	cfg := loadRuleScopesConfig(ctx, repoRoot)
	if cfg == nil {
		return false
	}
	for _, scope := range cfg.Scopes {
		for _, relDoc := range scope.RequiredDocs {
			if resolved, ok := resolveRepoRelativeFile(repoRoot, relDoc); ok && resolved == absPath {
				return true
			}
		}
	}
	return false
}

var agyShowingLinesRe = regexp.MustCompile(`Showing lines (\d+)-(\d+) of (\d+)`)

func isFullFileRead(in *HookInput, content []byte) bool {
	if in.ReadHasOffset && in.ReadByteOffset > 0 {
		return false
	}
	if in.ReadHasStart && in.ReadStartLine > 1 {
		return false
	}
	if in.ReadHasEnd {
		totalLines := countLines(content)
		if in.ReadEndLine < totalLines {
			return false
		}
	}
	if in.ReadRespHasLines {
		if in.ReadRespStartLine > 1 {
			return false
		}
		if in.ReadRespTotalLines > 0 && in.ReadRespNumLines < in.ReadRespTotalLines {
			return false
		}
	}
	if in.CLI == CLIAgy && in.ToolResponseText != "" {
		if strings.Contains(in.ToolResponseText, "Partial read") {
			return false
		}
		if m := agyShowingLinesRe.FindStringSubmatch(in.ToolResponseText); len(m) == 4 {
			s, err1 := strconv.Atoi(m[1])
			e, err2 := strconv.Atoi(m[2])
			tot, err3 := strconv.Atoi(m[3])
			if err1 == nil && err2 == nil && err3 == nil && (s > 1 || e < tot) {
				return false
			}
		}
	}
	return true
}

func countLines(content []byte) int {
	if len(content) == 0 {
		return 0
	}
	n := 1
	for i, b := range content {
		if b == '\n' && i < len(content)-1 {
			n++
		}
	}
	return n
}

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func normalizeFileOps(in *HookInput) []FileOp {
	if in == nil {
		return nil
	}
	if len(in.FileOps) > 0 {
		return in.FileOps
	}
	if strings.TrimSpace(in.FilePath) == "" {
		return nil
	}
	switch in.FileToolKind {
	case "write":
		return []FileOp{{
			Kind:         "write",
			Path:         in.FilePath,
			WriteContent: in.WriteContent,
		}}
	case "edit":
		pairs := in.EditPairs
		if len(pairs) == 0 && (in.EditOld != "" || in.EditNew != "") {
			pairs = [][2]string{{in.EditOld, in.EditNew}}
		}
		return []FileOp{{
			Kind:      "edit",
			Path:      in.FilePath,
			EditPairs: pairs,
		}}
	}
	return nil
}

// EvaluateFileEdit enforces:
//  1. Target-path rule read gate across every file touched by the edit/write/patch
//     (ancestor AGENTS.md + .agents/rule-scopes.json requiredDocs verified at current
//     SHA-256 and within freshness TTL, independent of session CWD).
//  2. Declarative mechanical feedback rules from .agents/feedback-rules.json evaluated
//     against the reconstructed post-edit file image with true line diffs and
//     ratcheted content_regex counts.
func EvaluateFileEdit(ctx *EvalContext, in *HookInput) Decision {
	if ctx == nil || in == nil || !ruleGateEnabled(ctx) {
		return allowDecision()
	}
	ops := normalizeFileOps(in)
	if len(ops) == 0 {
		return allowDecision()
	}
	return evaluateFileOps(ctx, in, ops)
}

func evaluateFileOps(ctx *EvalContext, in *HookInput, ops []FileOp) Decision {
	if ctx == nil || in == nil || len(ops) == 0 || !ruleGateEnabled(ctx) {
		return allowDecision()
	}

	type resolvedTarget struct {
		op        FileOp
		absTarget string
		repoRoot  string
		relTarget string
		repoLabel string
		scopesCfg *RuleScopesConfig
		destOnly  bool // true for synthetic Move destination entry
	}

	var targets []resolvedTarget
	scopesCache := map[string]*RuleScopesConfig{}
	getScopes := func(repoRoot string) *RuleScopesConfig {
		if cfg, ok := scopesCache[repoRoot]; ok {
			return cfg
		}
		cfg := loadRuleScopesConfig(ctx, repoRoot)
		scopesCache[repoRoot] = cfg
		return cfg
	}

	addTarget := func(op FileOp, rawPath string, destOnly bool) {
		if strings.TrimSpace(rawPath) == "" {
			return
		}
		absTarget := canonicalPath(rawPath, in.CWD)
		if absTarget == "" {
			return
		}
		repoRoot := findGitRoot(filepath.Dir(absTarget))
		if repoRoot == "" {
			return
		}
		repoRoot = canonicalPath(repoRoot, "")
		relTarget, ok := repoRelativePosix(repoRoot, absTarget)
		if !ok {
			return
		}
		targets = append(targets, resolvedTarget{
			op:        op,
			absTarget: absTarget,
			repoRoot:  repoRoot,
			relTarget: relTarget,
			repoLabel: resolveRepoFast(repoRoot),
			scopesCfg: getScopes(repoRoot),
			destOnly:  destOnly,
		})
	}

	for _, op := range ops {
		addTarget(op, op.Path, false)
		if strings.TrimSpace(op.NewPath) != "" && op.NewPath != op.Path {
			addTarget(op, op.NewPath, true)
		}
	}
	if len(targets) == 0 {
		return allowDecision()
	}

	// 1. Collect unread/stale required rule docs across all touched targets.
	sessionDir := sessionReadDir(ctx, in)
	now := ctx.now()
	var missingDocs []string
	missingSeen := map[string]bool{}
	var blockedTargets []string
	blockedTargetSeen := map[string]bool{}
	firstRepoLabel := ""

	for _, t := range targets {
		requiredDocs := collectRequiredDocs(ctx, in, t.repoRoot, t.absTarget, t.relTarget, t.scopesCfg)
		for _, docPath := range requiredDocs {
			data, err := os.ReadFile(docPath)
			if err != nil || len(data) > maxRuleDocBytes {
				continue
			}
			curHash := sha256Hex(data)
			rec, found := loadDocReadStamp(sessionDir, docPath)
			if !found || !isFreshValidStamp(rec, curHash, now) {
				if !missingSeen[docPath] {
					missingSeen[docPath] = true
					missingDocs = append(missingDocs, docPath)
				}
				if !blockedTargetSeen[t.relTarget] {
					blockedTargetSeen[t.relTarget] = true
					blockedTargets = append(blockedTargets, t.relTarget)
				}
				if firstRepoLabel == "" {
					firstRepoLabel = t.repoLabel
				}
			}
		}
	}
	if len(missingDocs) > 0 {
		reason := formatRuleGateDenyReason(strings.Join(blockedTargets, ", "), missingDocs)
		return denyDecisionWithRepo(ruleReadGate, reason, firstRepoLabel)
	}

	// 2. Evaluate declarative mechanical feedback rules across all targets and aggregate violations.
	fbCache := map[string]*FeedbackRulesConfig{}
	var violations []feedbackViolation
	for _, t := range targets {
		feedbackRelPath := defaultFeedbackRelPath
		if t.scopesCfg != nil && strings.TrimSpace(t.scopesCfg.FeedbackRulesPath) != "" {
			feedbackRelPath = normalizePosixRel(t.scopesCfg.FeedbackRulesPath)
		}
		if t.relTarget == ruleScopesRelPath || t.relTarget == feedbackRelPath {
			continue
		}
		cacheKey := t.repoRoot + "\x00" + feedbackRelPath
		fbCfg, ok := fbCache[cacheKey]
		if !ok {
			fbCfg = loadFeedbackRulesConfig(ctx, t.repoRoot, feedbackRelPath)
			fbCache[cacheKey] = fbCfg
		}
		if fbCfg == nil || len(fbCfg.Rules) == 0 {
			continue
		}
		// For a Move op, evaluate content rules against the destination path (NewPath)
		// while still checking block_path on both source and destination.
		opForEval := t.op
		if !t.destOnly && strings.TrimSpace(t.op.NewPath) != "" && t.op.NewPath != t.op.Path {
			opForEval = FileOp{Kind: "delete", Path: t.op.Path}
		}
		absSource := t.absTarget
		if t.destOnly && strings.TrimSpace(t.op.Path) != "" {
			absSource = canonicalPath(t.op.Path, in.CWD)
		}
		vs := evaluateFeedbackRulesForTarget(opForEval, absSource, t.relTarget, t.repoLabel, fbCfg)
		violations = append(violations, vs...)
	}

	if len(violations) > 0 {
		return aggregateFeedbackViolations(violations)
	}
	return allowDecision()
}

type feedbackViolation struct {
	ruleMetric string
	repoLabel  string
	message    string
}

func aggregateFeedbackViolations(vs []feedbackViolation) Decision {
	if len(vs) == 1 {
		return denyDecisionWithRepo(vs[0].ruleMetric, vs[0].message, vs[0].repoLabel)
	}
	var b strings.Builder
	fmt.Fprintf(&b, "Feedback rule violations (%d):\n", len(vs))
	for _, v := range vs {
		fmt.Fprintf(&b, "- %s\n", v.message)
	}
	return denyDecisionWithRepo(vs[0].ruleMetric, strings.TrimRight(b.String(), "\n"), vs[0].repoLabel)
}

func collectRequiredDocs(ctx *EvalContext, in *HookInput, repoRoot, absTarget, relTarget string, cfg *RuleScopesConfig) []string {
	seen := map[string]bool{}
	var docs []string
	addDoc := func(p string) {
		c := canonicalPath(p, "")
		if c == "" || c == absTarget || seen[c] {
			return
		}
		info, err := os.Stat(c)
		if err != nil || info.IsDir() {
			return
		}
		seen[c] = true
		docs = append(docs, c)
	}

	autoLoaded := computeAutoLoadedAgentsDocs(ctx, in, repoRoot)

	// Ancestor AGENTS.md walk-up from target file's directory to repo root.
	if cfg.requireAncestorAgents() {
		var chain []string
		for cur := filepath.Dir(absTarget); ; {
			cand := filepath.Join(cur, "AGENTS.md")
			if fileExistsRegular(cand) {
				canonCand := canonicalPath(cand, "")
				if !autoLoaded[canonCand] {
					chain = append(chain, canonCand)
				}
			}
			if cur == repoRoot {
				break
			}
			parent := filepath.Dir(cur)
			if parent == cur {
				break
			}
			cur = parent
		}
		for i := len(chain) - 1; i >= 0; i-- {
			addDoc(chain[i])
		}
	}

	// Scoped requiredDocs from .agents/rule-scopes.json.
	if cfg != nil {
		for _, scope := range cfg.Scopes {
			if !matchAnyGlob(relTarget, scope.Include) || matchAnyGlob(relTarget, scope.Exclude) {
				continue
			}
			for _, relDoc := range scope.RequiredDocs {
				resolved, ok := resolveRepoRelativeFile(repoRoot, relDoc)
				if !ok {
					continue
				}
				if autoLoaded[resolved] {
					continue
				}
				addDoc(resolved)
			}
		}
	}

	return docs
}

// computeAutoLoadedAgentsDocs returns the set of canonical AGENTS.md paths that
// the calling CLI is provably guaranteed to have loaded into context from CWD
// without hitting per-file or aggregate doc byte caps.
func computeAutoLoadedAgentsDocs(ctx *EvalContext, in *HookInput, repoRoot string) map[string]bool {
	loaded := map[string]bool{}
	if in == nil || strings.TrimSpace(in.CWD) == "" {
		return loaded
	}
	cwdCanon := canonicalPath(in.CWD, "")
	if _, ok := repoRelativePosix(repoRoot, cwdCanon); !ok && cwdCanon != repoRoot {
		return loaded
	}

	// Build ancestor directory chain from repoRoot down to cwdCanon.
	var dirs []string
	for cur := cwdCanon; ; {
		dirs = append(dirs, cur)
		if cur == repoRoot {
			break
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			break
		}
		cur = parent
	}
	// Reverse so repoRoot is first and cwdCanon is last.
	for i, j := 0, len(dirs)-1; i < j; i, j = i+1, j-1 {
		dirs[i], dirs[j] = dirs[j], dirs[i]
	}

	switch in.CLI {
	case CLIAgy:
		var cumBytes int64
		if ctx != nil && ctx.Home != "" {
			cumBytes += agyRuleFileExpandedBytes(filepath.Join(ctx.Home, ".gemini", "AGENTS.md"), 0)
			cumBytes += dirMarkdownBytes(filepath.Join(ctx.Home, ".gemini", ".agents", "rules"))
		}
		// Account for extra --add-dir workspace roots sharing the same 20k-token budget.
		for _, wp := range in.WorkspacePaths {
			wpCanon := canonicalPath(wp, "")
			if wpCanon == "" || wpCanon == cwdCanon {
				continue
			}
			if otherRoot := findGitRoot(wpCanon); otherRoot != "" {
				cumBytes += agyChainRuleBytes(otherRoot, wpCanon)
			}
		}
		for _, dir := range dirs {
			cand := filepath.Join(dir, "AGENTS.md")
			info, err := os.Stat(cand)
			if err != nil || info.IsDir() {
				continue
			}
			expBytes := agyRuleFileExpandedBytes(cand, 0)
			if expBytes <= agyPerFileRuleMaxBytes && cumBytes+expBytes <= agyAggregateRulesSafeBytes {
				loaded[canonicalPath(cand, "")] = true
			}
			cumBytes += expBytes
		}

	case CLICodex:
		maxBytes := effectiveCodexProjectDocMaxBytes(ctx, repoRoot)
		var cumBytes int64
		for _, dir := range dirs {
			cand := filepath.Join(dir, "AGENTS.md")
			info, err := os.Stat(cand)
			if err != nil || info.IsDir() {
				continue
			}
			if cumBytes+info.Size() <= maxBytes {
				loaded[canonicalPath(cand, "")] = true
				cumBytes += info.Size()
			} else {
				// Codex stops loading project docs once the cumulative byte budget is exceeded.
				break
			}
		}

	case CLIClaude:
		// Claude Code loads CLAUDE.md, NOT bare AGENTS.md. Only treat an ancestor
		// AGENTS.md as auto-loaded when a sibling CLAUDE.md exists and is the same
		// file (symlink/hardlink) or explicitly imports @AGENTS.md.
		for _, dir := range dirs {
			agentsPath := filepath.Join(dir, "AGENTS.md")
			claudePath := filepath.Join(dir, "CLAUDE.md")
			if !fileExistsRegular(agentsPath) || !fileExistsRegular(claudePath) {
				continue
			}
			if claudeCoversAgentsMd(claudePath, agentsPath) {
				loaded[canonicalPath(agentsPath, "")] = true
			}
		}
	}

	return loaded
}

var agyIncludeRe = regexp.MustCompile(`@\[[^\]]*\]\(([^)]+)\)`)

func agyRuleFileExpandedBytes(path string, depth int) int64 {
	if depth > 3 {
		return 0
	}
	info, err := os.Stat(path)
	if err != nil || info.IsDir() {
		return 0
	}
	total := info.Size()
	if info.Size() > maxRuleDocBytes {
		return total
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return total
	}
	baseDir := filepath.Dir(path)
	for _, m := range agyIncludeRe.FindAllStringSubmatch(string(data), 16) {
		if len(m) < 2 {
			continue
		}
		ref := strings.TrimSpace(m[1])
		if ref == "" || strings.HasPrefix(ref, "http://") || strings.HasPrefix(ref, "https://") {
			continue
		}
		incPath := canonicalPath(ref, baseDir)
		if incPath != "" && incPath != path {
			total += agyRuleFileExpandedBytes(incPath, depth+1)
		}
	}
	return total
}

func dirMarkdownBytes(dir string) int64 {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return 0
	}
	var total int64
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(strings.ToLower(e.Name()), ".md") {
			continue
		}
		if info, err := e.Info(); err == nil {
			total += info.Size()
		}
	}
	return total
}

func agyChainRuleBytes(repoRoot, startDir string) int64 {
	var total int64
	for cur := startDir; ; {
		total += agyRuleFileExpandedBytes(filepath.Join(cur, "AGENTS.md"), 0)
		if cur == repoRoot {
			break
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			break
		}
		cur = parent
	}
	return total
}

func claudeCoversAgentsMd(claudePath, agentsPath string) bool {
	ci, err1 := os.Stat(claudePath)
	ai, err2 := os.Stat(agentsPath)
	if err1 != nil || err2 != nil {
		return false
	}
	if os.SameFile(ci, ai) {
		return true
	}
	if ci.Size() > maxRuleDocBytes {
		return false
	}
	data, err := os.ReadFile(claudePath)
	if err != nil {
		return false
	}
	for _, line := range strings.Split(strings.ReplaceAll(string(data), "\r\n", "\n"), "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "@AGENTS.md" || trimmed == "@./AGENTS.md" {
			return true
		}
	}
	return false
}

var codexDocMaxBytesRe = regexp.MustCompile(`(?m)^\s*project_doc_max_bytes\s*=\s*([0-9_]+)\s*(?:#.*)?$`)

func effectiveCodexProjectDocMaxBytes(ctx *EvalContext, repoRoot string) int64 {
	// Repo-level .codex/config.toml overrides user-level config.toml when present.
	paths := []string{filepath.Join(repoRoot, ".codex", "config.toml")}
	if envDir := strings.TrimSpace(os.Getenv("CODEX_HOME")); envDir != "" {
		paths = append(paths, filepath.Join(envDir, "config.toml"))
	} else if ctx != nil && ctx.Home != "" {
		paths = append(paths, filepath.Join(ctx.Home, ".codex", "config.toml"))
	}
	for _, p := range paths {
		if n, ok := readCodexProjectDocMaxBytes(p); ok {
			return n
		}
	}
	return codexProjectDocDefaultMaxBytes
}

func readCodexProjectDocMaxBytes(path string) (int64, bool) {
	info, err := os.Stat(path)
	if err != nil || info.IsDir() || info.Size() > maxRuleDocBytes {
		return 0, false
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return 0, false
	}
	// Only match top-level keys before the first [section] header.
	text := strings.ReplaceAll(string(data), "\r\n", "\n")
	lines := strings.Split(text, "\n")
	var top strings.Builder
	for _, l := range lines {
		trimmed := strings.TrimSpace(l)
		if strings.HasPrefix(trimmed, "[") {
			break
		}
		top.WriteString(l)
		top.WriteByte('\n')
	}
	m := codexDocMaxBytesRe.FindStringSubmatch(top.String())
	if len(m) != 2 {
		return 0, false
	}
	clean := strings.ReplaceAll(m[1], "_", "")
	n, err := strconv.ParseInt(clean, 10, 64)
	if err != nil || n <= 0 {
		return 0, false
	}
	return n, true
}

func formatRuleGateDenyReason(relTarget string, missing []string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Rule gate: before editing %s, read these scoped rule file(s) in full (no line-range slice), then retry your edit:\n", relTarget)
	for _, p := range missing {
		fmt.Fprintf(&b, "- %s\n", p)
	}
	return strings.TrimRight(b.String(), "\n")
}

func loadRuleScopesConfig(ctx *EvalContext, repoRoot string) *RuleScopesConfig {
	p, ok := resolveRepoRelativeFile(repoRoot, ruleScopesRelPath)
	if !ok {
		return nil
	}
	info, err := os.Stat(p)
	if err != nil || info.IsDir() || info.Size() > maxRuleManifestBytes {
		return nil
	}
	data, err := os.ReadFile(p)
	if err != nil {
		return nil
	}
	var cfg RuleScopesConfig
	if err := json.Unmarshal(data, &cfg); err != nil {
		ctx.warnf("parse %s: %v", p, err)
		return nil
	}
	if cfg.Version != 1 {
		return nil
	}
	return &cfg
}

func loadFeedbackRulesConfig(ctx *EvalContext, repoRoot, relPath string) *FeedbackRulesConfig {
	p, ok := resolveRepoRelativeFile(repoRoot, relPath)
	if !ok {
		return nil
	}
	info, err := os.Stat(p)
	if err != nil || info.IsDir() || info.Size() > maxRuleManifestBytes {
		return nil
	}
	data, err := os.ReadFile(p)
	if err != nil {
		return nil
	}
	var cfg FeedbackRulesConfig
	if err := json.Unmarshal(data, &cfg); err != nil {
		ctx.warnf("parse %s: %v", p, err)
		return nil
	}
	if cfg.Version != 1 {
		return nil
	}
	return &cfg
}

func readFileBestEffort(absPath string) (string, bool) {
	info, err := os.Stat(absPath)
	if err != nil || info.IsDir() || info.Size() > maxTargetFileBytes {
		return "", false
	}
	data, err := os.ReadFile(absPath)
	if err != nil {
		return "", false
	}
	return strings.ReplaceAll(string(data), "\r\n", "\n"), true
}

func reconstructPostContent(op FileOp, preContent string) (postContent string, reconstructed bool, fallbackAdded []string, fallbackPayload string) {
	switch op.Kind {
	case "delete":
		return "", true, nil, ""
	case "write":
		norm := strings.ReplaceAll(op.WriteContent, "\r\n", "\n")
		if op.Append && preContent != "" {
			return preContent + norm, true, nil, norm
		}
		return norm, true, nil, norm
	default:
		cur := preContent
		allMatched := len(op.EditPairs) > 0
		var fbParts []string
		for _, pair := range op.EditPairs {
			oldNorm := strings.ReplaceAll(pair[0], "\r\n", "\n")
			newNorm := strings.ReplaceAll(pair[1], "\r\n", "\n")
			if newNorm != "" {
				fbParts = append(fbParts, newNorm)
			}
			if oldNorm == "" {
				if cur == "" {
					cur = newNorm
				} else if newNorm != "" {
					cur = cur + "\n" + newNorm
				}
				continue
			}
			if strings.Contains(cur, oldNorm) {
				if op.ReplaceAll {
					cur = strings.ReplaceAll(cur, oldNorm, newNorm)
				} else {
					cur = strings.Replace(cur, oldNorm, newNorm, 1)
				}
			} else {
				allMatched = false
				fallbackAdded = append(fallbackAdded, multisetAddedLines(oldNorm, newNorm)...)
			}
		}
		return cur, allMatched, fallbackAdded, strings.Join(fbParts, "\n")
	}
}

func evaluateFeedbackRulesForTarget(op FileOp, absSource, relTarget, repoLabel string, cfg *FeedbackRulesConfig) []feedbackViolation {
	var violations []feedbackViolation
	preLoaded := false
	preContent := ""
	postContent := ""
	reconstructed := false
	var addedLines []string
	var fallbackAdded []string
	fallbackPayload := ""

	ensureContent := func() {
		if preLoaded {
			return
		}
		preLoaded = true
		preContent, _ = readFileBestEffort(absSource)
		postContent, reconstructed, fallbackAdded, fallbackPayload = reconstructPostContent(op, preContent)
		if reconstructed {
			addedLines = diffAddedLines(preContent, postContent)
		} else {
			// Combine diff of any pairs that matched on disk plus fallback lines for unmatched pairs.
			addedLines = append(diffAddedLines(preContent, postContent), fallbackAdded...)
		}
	}

	for _, r := range cfg.Rules {
		if strings.ToLower(strings.TrimSpace(r.Status)) != "active" {
			continue
		}
		if strings.ToLower(strings.TrimSpace(r.Tier)) != "mechanical" {
			continue
		}
		if r.Check == nil {
			continue
		}
		if !matchAnyGlob(relTarget, r.Scope) || matchAnyGlob(relTarget, r.Exclude) {
			continue
		}

		ruleMetric := ruleFeedbackPrefix + sanitizeRuleID(r.ID)
		switch strings.ToLower(strings.TrimSpace(r.Check.Kind)) {
		case "block_path":
			if envName := strings.TrimSpace(r.Check.OverrideEnv); envName != "" {
				val := strings.ToLower(strings.TrimSpace(os.Getenv(envName)))
				if val == "1" || val == "true" {
					continue
				}
			}
			violations = append(violations, feedbackViolation{
				ruleMetric: ruleMetric,
				repoLabel:  repoLabel,
				message:    fmt.Sprintf("[%s] %s (%s). Source: %s", r.ID, r.Rule, relTarget, r.Source),
			})

		case "added_line_regex":
			if op.Kind == "delete" {
				continue
			}
			re, err := compileFeedbackRegex(r.Check.Pattern, r.Check.CaseInsensitive)
			if err != nil {
				continue
			}
			ensureContent()
			for _, line := range addedLines {
				if r.Check.SkipComments && isCommentLineForPath(line, relTarget) {
					continue
				}
				if re.MatchString(line) {
					snippet := strings.TrimSpace(line)
					if len(snippet) > maxSnippetLength {
						snippet = snippet[:maxSnippetLength] + "..."
					}
					violations = append(violations, feedbackViolation{
						ruleMetric: ruleMetric,
						repoLabel:  repoLabel,
						message:    fmt.Sprintf("[%s] %s Matched added line in %s: %q (Source: %s)", r.ID, r.Rule, relTarget, snippet, r.Source),
					})
					break
				}
			}

		case "content_regex":
			if op.Kind == "delete" {
				continue
			}
			re, err := compileFeedbackRegex(r.Check.Pattern, r.Check.CaseInsensitive)
			if err != nil {
				continue
			}
			ensureContent()
			triggered := false
			if reconstructed {
				preCount := len(re.FindAllStringIndex(preContent, -1))
				postCount := len(re.FindAllStringIndex(postContent, -1))
				triggered = postCount > preCount
			} else {
				triggered = re.MatchString(postContent) && len(re.FindAllStringIndex(postContent, -1)) > len(re.FindAllStringIndex(preContent, -1))
				if !triggered && fallbackPayload != "" {
					triggered = re.MatchString(fallbackPayload)
				}
			}
			if triggered {
				violations = append(violations, feedbackViolation{
					ruleMetric: ruleMetric,
					repoLabel:  repoLabel,
					message:    fmt.Sprintf("[%s] %s Matched content in %s (Source: %s)", r.ID, r.Rule, relTarget, r.Source),
				})
			}
		}
	}

	return violations
}

func compileFeedbackRegex(pattern string, caseInsensitive bool) (*regexp.Regexp, error) {
	if pattern == "" {
		return nil, fmt.Errorf("empty pattern")
	}
	if caseInsensitive && !strings.HasPrefix(pattern, "(?i)") {
		pattern = "(?i)" + pattern
	}
	return regexp.Compile(pattern)
}

func splitNormalizedLines(s string) []string {
	if s == "" {
		return nil
	}
	return strings.Split(strings.ReplaceAll(s, "\r\n", "\n"), "\n")
}

// diffAddedLines returns every line present in postContent that was added or
// modified relative to preContent using LCS line diff (with multiset fallback
// for very large files).
func diffAddedLines(preContent, postContent string) []string {
	if postContent == "" {
		return nil
	}
	if preContent == "" {
		return splitNormalizedLines(postContent)
	}
	pre := splitNormalizedLines(preContent)
	post := splitNormalizedLines(postContent)

	// Trim identical prefix and suffix to keep DP matrix tiny on normal edits.
	prefix := 0
	for prefix < len(pre) && prefix < len(post) && pre[prefix] == post[prefix] {
		prefix++
	}
	preEnd := len(pre)
	postEnd := len(post)
	for preEnd > prefix && postEnd > prefix && pre[preEnd-1] == post[postEnd-1] {
		preEnd--
		postEnd--
	}

	preMid := pre[prefix:preEnd]
	postMid := post[prefix:postEnd]
	if len(postMid) == 0 {
		return nil
	}
	if len(preMid) == 0 {
		out := make([]string, len(postMid))
		copy(out, postMid)
		return out
	}
	if len(preMid)*len(postMid) > maxLCSCells {
		return multisetAddedLinesSlice(preMid, postMid)
	}

	// Standard bottom-up LCS length table over trimmed middle slices.
	n, m := len(preMid), len(postMid)
	dp := make([]int, (n+1)*(m+1))
	stride := m + 1
	for i := n - 1; i >= 0; i-- {
		for j := m - 1; j >= 0; j-- {
			if preMid[i] == postMid[j] {
				dp[i*stride+j] = dp[(i+1)*stride+(j+1)] + 1
			} else {
				a := dp[(i+1)*stride+j]
				b := dp[i*stride+(j+1)]
				if a >= b {
					dp[i*stride+j] = a
				} else {
					dp[i*stride+j] = b
				}
			}
		}
	}

	var added []string
	i, j := 0, 0
	for i < n && j < m {
		if preMid[i] == postMid[j] {
			i++
			j++
		} else if dp[(i+1)*stride+j] >= dp[i*stride+(j+1)] {
			i++
		} else {
			added = append(added, postMid[j])
			j++
		}
	}
	for j < m {
		added = append(added, postMid[j])
		j++
	}
	return added
}

func multisetAddedLines(oldText, newText string) []string {
	return multisetAddedLinesSlice(splitNormalizedLines(oldText), splitNormalizedLines(newText))
}

func multisetAddedLinesSlice(oldLines, newLines []string) []string {
	counts := make(map[string]int, len(oldLines))
	for _, l := range oldLines {
		counts[l]++
	}
	var added []string
	for _, l := range newLines {
		if counts[l] > 0 {
			counts[l]--
			continue
		}
		added = append(added, l)
	}
	return added
}

// isCommentLineForPath checks whether a line is a source comment while avoiding
// treating Markdown/prose headings (#) or bullets (*) as comments.
func isCommentLineForPath(line, relPath string) bool {
	trimmed := strings.TrimSpace(line)
	if trimmed == "" {
		return false
	}
	ext := strings.ToLower(filepath.Ext(relPath))
	switch ext {
	case ".md", ".mdx", ".txt", ".rst", ".adoc":
		return strings.HasPrefix(trimmed, "<!--")
	case ".py", ".sh", ".bash", ".zsh", ".yaml", ".yml", ".toml", ".rb", ".pl", ".r", ".dockerfile":
		return strings.HasPrefix(trimmed, "#")
	case ".sql":
		return strings.HasPrefix(trimmed, "--") || strings.HasPrefix(trimmed, "/*")
	case ".html", ".xml", ".svg":
		return strings.HasPrefix(trimmed, "<!--")
	default:
		return strings.HasPrefix(trimmed, "//") ||
			strings.HasPrefix(trimmed, "/*") ||
			strings.HasPrefix(trimmed, "*") ||
			strings.HasPrefix(trimmed, "#")
	}
}

// evaluateShellFileWrites inspects shell redirections and file-mutating commands
// (tee, sed -i, perl -i, cp, mv, install, truncate, git apply) so shell writes
// cannot bypass the rule-read gate or declarative feedback rules.
func evaluateShellFileWrites(ctx *EvalContext, file *syntax.File) Decision {
	if ctx == nil || file == nil || !ruleGateEnabled(ctx) {
		return allowDecision()
	}
	in := ctx.Input
	if in == nil {
		in = &HookInput{CLI: ctx.CLI, CWD: ctx.CWD}
	}
	ops := collectShellWriteOps(file, ctx.CWD)
	if len(ops) == 0 {
		return allowDecision()
	}
	return evaluateFileOps(ctx, in, ops)
}

func collectShellWriteOps(file *syntax.File, baseCWD string) []FileOp {
	if file == nil {
		return nil
	}
	var ops []FileOp
	curDir := baseCWD
	walkShellWriteStmts(file.Stmts, &curDir, &ops)
	return ops
}

func walkShellWriteStmts(stmts []*syntax.Stmt, curDir *string, ops *[]FileOp) {
	for _, stmt := range stmts {
		if stmt == nil {
			continue
		}
		// Inspect output redirects attached to any statement.
		var redirTargets []string
		for _, r := range stmt.Redirs {
			switch r.Op {
			case syntax.RdrOut, syntax.AppOut, syntax.ClbOut, syntax.RdrAll, syntax.AppAll:
				if r.N != nil && r.N.Value != "" && r.N.Value != "1" && r.Op != syntax.RdrAll && r.Op != syntax.AppAll {
					continue
				}
				target, ok := staticWord(r.Word)
				if !ok || target == "" || isVirtualDevicePath(target) {
					continue
				}
				redirTargets = append(redirTargets, canonicalPath(target, *curDir))
			}
		}

		inlineText, hasInline := extractStaticInlineOutput(stmt)
		for _, p := range redirTargets {
			if p == "" {
				continue
			}
			if hasInline {
				*ops = append(*ops, FileOp{
					Kind:      "edit",
					Path:      p,
					EditPairs: [][2]string{{"", inlineText}},
				})
			} else {
				*ops = append(*ops, FileOp{Kind: "edit", Path: p})
			}
		}

		switch cmd := stmt.Cmd.(type) {
		case *syntax.BinaryCmd:
			if cmd.Op == syntax.Pipe || cmd.Op == syntax.PipeAll {
				leftDir := *curDir
				rightDir := *curDir
				walkShellWriteStmts([]*syntax.Stmt{cmd.X}, &leftDir, ops)
				walkShellWriteStmts([]*syntax.Stmt{cmd.Y}, &rightDir, ops)
			} else {
				walkShellWriteStmts([]*syntax.Stmt{cmd.X, cmd.Y}, curDir, ops)
			}
		case *syntax.Subshell:
			subDir := *curDir
			walkShellWriteStmts(cmd.Stmts, &subDir, ops)
		case *syntax.Block:
			walkShellWriteStmts(cmd.Stmts, curDir, ops)
		case *syntax.IfClause:
			walkShellWriteStmts(cmd.Cond, curDir, ops)
			walkShellWriteStmts(cmd.Then, curDir, ops)
			if cmd.Else != nil {
				walkShellWriteStmts([]*syntax.Stmt{{Cmd: cmd.Else}}, curDir, ops)
			}
		case *syntax.ForClause:
			walkShellWriteStmts(cmd.Do, curDir, ops)
		case *syntax.WhileClause:
			walkShellWriteStmts(cmd.Cond, curDir, ops)
			walkShellWriteStmts(cmd.Do, curDir, ops)
		case *syntax.CallExpr:
			extractCallWriteOps(cmd, curDir, ops)
		}
	}
}

func isVirtualDevicePath(p string) bool {
	return p == "/dev/null" || p == "/dev/stdout" || p == "/dev/stderr" || strings.HasPrefix(p, "/dev/fd/")
}

func extractStaticInlineOutput(stmt *syntax.Stmt) (string, bool) {
	if stmt == nil {
		return "", false
	}
	for _, r := range stmt.Redirs {
		if (r.Op == syntax.Hdoc || r.Op == syntax.DashHdoc) && r.Hdoc != nil {
			return extractWordText(r.Hdoc), true
		}
	}
	call, ok := stmt.Cmd.(*syntax.CallExpr)
	if !ok || len(call.Args) == 0 {
		return "", false
	}
	args := unwrapCommandArgs(call.Args)
	if len(args) == 0 {
		return "", false
	}
	cmdLit, ok := staticWord(args[0])
	if !ok {
		return "", false
	}
	base := baseCommandName(cmdLit)
	if base == "echo" || base == "printf" {
		var parts []string
		for _, w := range args[1:] {
			s, ok := staticWord(w)
			if !ok {
				continue
			}
			if base == "echo" && (s == "-n" || s == "-e" || s == "-E") && len(parts) == 0 {
				continue
			}
			parts = append(parts, s)
		}
		if len(parts) > 0 {
			return strings.Join(parts, " "), true
		}
	}
	return "", false
}

func resolveCdTarget(curDir string, args []*syntax.Word) (string, bool) {
	for _, w := range args {
		s, ok := staticWord(w)
		if !ok || s == "" {
			return "", false
		}
		if s == "--" || s == "-L" || s == "-P" {
			continue
		}
		if strings.HasPrefix(s, "-") {
			return "", false
		}
		return canonicalPath(s, curDir), true
	}
	return "", false
}

func extractCallWriteOps(call *syntax.CallExpr, curDir *string, ops *[]FileOp) {
	args := unwrapCommandArgs(call.Args)
	if len(args) == 0 {
		return
	}
	cmdLit, ok := staticWord(args[0])
	if !ok || cmdLit == "" {
		return
	}
	base := baseCommandName(cmdLit)
	switch base {
	case "cd":
		if nextDir, ok := resolveCdTarget(*curDir, args[1:]); ok {
			*curDir = nextDir
		}

	case "tee":
		endFlags := false
		for _, w := range args[1:] {
			s, ok := staticWord(w)
			if !ok || s == "" {
				continue
			}
			if !endFlags && s == "--" {
				endFlags = true
				continue
			}
			if !endFlags && strings.HasPrefix(s, "-") && s != "-" {
				continue
			}
			if s == "-" || isVirtualDevicePath(s) {
				continue
			}
			*ops = append(*ops, FileOp{Kind: "edit", Path: canonicalPath(s, *curDir)})
		}

	case "sed":
		inPlace := false
		hasExprFlag := false
		var positionals []string
		endFlags := false
		for i := 1; i < len(args); i++ {
			s, ok := staticWord(args[i])
			if !ok {
				continue
			}
			if !endFlags && s == "--" {
				endFlags = true
				continue
			}
			if !endFlags && strings.HasPrefix(s, "-") && s != "-" {
				if s == "-i" || strings.HasPrefix(s, "-i") || s == "--in-place" || strings.HasPrefix(s, "--in-place=") {
					inPlace = true
					continue
				}
				if s == "-e" || s == "-f" || s == "--expression" || s == "--file" {
					hasExprFlag = true
					i++
					continue
				}
				if !strings.HasPrefix(s, "--") && strings.ContainsRune(s[1:], 'i') {
					inPlace = true
				}
				continue
			}
			positionals = append(positionals, s)
		}
		if inPlace {
			start := 0
			if !hasExprFlag && len(positionals) > 0 {
				start = 1
			}
			for _, f := range positionals[start:] {
				if !isVirtualDevicePath(f) {
					*ops = append(*ops, FileOp{Kind: "edit", Path: canonicalPath(f, *curDir)})
				}
			}
		}

	case "perl":
		inPlace := false
		var positionals []string
		endFlags := false
		for i := 1; i < len(args); i++ {
			s, ok := staticWord(args[i])
			if !ok {
				continue
			}
			if !endFlags && s == "--" {
				endFlags = true
				continue
			}
			if !endFlags && strings.HasPrefix(s, "-") && s != "-" {
				if s == "-e" || s == "-E" || s == "-I" || s == "-M" || s == "-m" {
					i++
					continue
				}
				if strings.HasPrefix(s, "-i") || (!strings.HasPrefix(s, "--") && strings.ContainsRune(s[1:], 'i')) {
					inPlace = true
					if strings.HasSuffix(s, "e") || strings.HasSuffix(s, "E") {
						i++
					}
					continue
				}
				continue
			}
			positionals = append(positionals, s)
		}
		if inPlace {
			for _, f := range positionals {
				if !isVirtualDevicePath(f) {
					*ops = append(*ops, FileOp{Kind: "edit", Path: canonicalPath(f, *curDir)})
				}
			}
		}

	case "cp", "mv", "install":
		targetDir := ""
		var positionals []string
		endFlags := false
		for i := 1; i < len(args); i++ {
			s, ok := staticWord(args[i])
			if !ok {
				continue
			}
			if !endFlags && s == "--" {
				endFlags = true
				continue
			}
			if !endFlags && strings.HasPrefix(s, "-") && s != "-" {
				if s == "-t" || s == "--target-directory" {
					if i+1 < len(args) {
						if d, ok := staticWord(args[i+1]); ok {
							targetDir = d
						}
						i++
					}
					continue
				}
				if strings.HasPrefix(s, "--target-directory=") {
					targetDir = strings.TrimPrefix(s, "--target-directory=")
					continue
				}
				if base == "install" && (s == "-m" || s == "-o" || s == "-g" || s == "-S") {
					i++
				}
				continue
			}
			positionals = append(positionals, s)
		}
		if targetDir != "" {
			dirCanon := canonicalPath(targetDir, *curDir)
			for _, src := range positionals {
				*ops = append(*ops, FileOp{Kind: "edit", Path: filepath.Join(dirCanon, filepath.Base(src))})
			}
		} else if len(positionals) >= 2 {
			dst := canonicalPath(positionals[len(positionals)-1], *curDir)
			if info, err := os.Stat(dst); err == nil && info.IsDir() {
				for _, src := range positionals[:len(positionals)-1] {
					*ops = append(*ops, FileOp{Kind: "edit", Path: filepath.Join(dst, filepath.Base(src))})
				}
			} else if !isVirtualDevicePath(dst) {
				*ops = append(*ops, FileOp{Kind: "edit", Path: dst})
			}
		}

	case "truncate":
		endFlags := false
		for i := 1; i < len(args); i++ {
			s, ok := staticWord(args[i])
			if !ok {
				continue
			}
			if !endFlags && s == "--" {
				endFlags = true
				continue
			}
			if !endFlags && strings.HasPrefix(s, "-") && s != "-" {
				if s == "-s" || s == "--size" || s == "-r" || s == "--reference" {
					i++
				}
				continue
			}
			if !isVirtualDevicePath(s) {
				*ops = append(*ops, FileOp{Kind: "edit", Path: canonicalPath(s, *curDir)})
			}
		}

	case "git":
		effectiveDir, subcmd, subArgs := parseGitCommand(*curDir, args[1:])
		if subcmd == "apply" {
			for _, w := range subArgs {
				s, ok := staticWord(w)
				if !ok || s == "" || strings.HasPrefix(s, "-") {
					continue
				}
				patchAbs := canonicalPath(s, effectiveDir)
				if data, err := os.ReadFile(patchAbs); err == nil && len(data) <= maxTargetFileBytes {
					for _, targetRel := range extractUnifiedDiffTargets(string(data)) {
						*ops = append(*ops, FileOp{Kind: "edit", Path: canonicalPath(targetRel, effectiveDir)})
					}
				}
			}
		}
	}
}

func extractUnifiedDiffTargets(patch string) []string {
	var out []string
	seen := map[string]bool{}
	for _, line := range strings.Split(strings.ReplaceAll(patch, "\r\n", "\n"), "\n") {
		var raw string
		switch {
		case strings.HasPrefix(line, "+++ "):
			raw = strings.TrimSpace(strings.TrimPrefix(line, "+++ "))
		case strings.HasPrefix(line, "--- "):
			raw = strings.TrimSpace(strings.TrimPrefix(line, "--- "))
		default:
			continue
		}
		if idx := strings.IndexByte(raw, '\t'); idx >= 0 {
			raw = raw[:idx]
		}
		if raw == "" || raw == "/dev/null" {
			continue
		}
		raw = strings.TrimPrefix(raw, "a/")
		raw = strings.TrimPrefix(raw, "b/")
		if !seen[raw] {
			seen[raw] = true
			out = append(out, raw)
		}
	}
	return out
}

func sanitizeRuleID(id string) string {
	clean := strings.TrimSpace(id)
	if clean == "" {
		return "unknown"
	}
	var b strings.Builder
	for _, r := range clean {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' || r == '.' {
			b.WriteRune(r)
		} else {
			b.WriteByte('_')
		}
	}
	return b.String()
}

// isValidGitMarker checks whether <dir>/.git is a real git directory (containing
// HEAD) or a valid worktree/submodule .git file starting with "gitdir:".
func isValidGitMarker(gitPath string) bool {
	info, err := os.Stat(gitPath)
	if err != nil {
		return false
	}
	if info.IsDir() {
		headInfo, err := os.Stat(filepath.Join(gitPath, "HEAD"))
		return err == nil && !headInfo.IsDir()
	}
	if info.Size() > 8192 {
		return false
	}
	data, err := os.ReadFile(gitPath)
	if err != nil {
		return false
	}
	return bytes.HasPrefix(bytes.TrimSpace(data), []byte("gitdir:"))
}

// findGitRoot walks upward from startDir looking for a valid .git directory or
// worktree .git file.
func findGitRoot(startDir string) string {
	cur := canonicalPath(startDir, "")
	if cur == "" {
		return ""
	}
	for {
		if isValidGitMarker(filepath.Join(cur, ".git")) {
			return cur
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return ""
		}
		cur = parent
	}
}

// canonicalPath resolves relative paths against cwd and evaluates symlinks on
// the deepest existing ancestor so new files and symlinked paths normalize
// consistently without stripping legal whitespace in filenames.
func canonicalPath(p, cwd string) string {
	if strings.TrimSpace(p) == "" {
		return ""
	}
	if !filepath.IsAbs(p) {
		if strings.TrimSpace(cwd) == "" {
			abs, err := filepath.Abs(p)
			if err != nil {
				return filepath.Clean(p)
			}
			p = abs
		} else {
			p = filepath.Join(cwd, p)
		}
	}
	p = filepath.Clean(p)
	if resolved, err := filepath.EvalSymlinks(p); err == nil {
		return filepath.Clean(resolved)
	}
	var tail []string
	cur := p
	for {
		parent := filepath.Dir(cur)
		if parent == cur {
			return p
		}
		tail = append(tail, filepath.Base(cur))
		if resolved, err := filepath.EvalSymlinks(parent); err == nil {
			parts := make([]string, 0, len(tail)+1)
			parts = append(parts, resolved)
			for i := len(tail) - 1; i >= 0; i-- {
				parts = append(parts, tail[i])
			}
			return filepath.Clean(filepath.Join(parts...))
		}
		cur = parent
	}
}

func resolveRepoRelativeFile(repoRoot, relPath string) (string, bool) {
	relPath = normalizePosixRel(relPath)
	if relPath == "" || strings.HasPrefix(relPath, "/") {
		return "", false
	}
	for _, seg := range strings.Split(relPath, "/") {
		if seg == ".." {
			return "", false
		}
	}
	cand := filepath.Join(repoRoot, filepath.FromSlash(relPath))
	canon := canonicalPath(cand, "")
	if _, ok := repoRelativePosix(repoRoot, canon); !ok {
		return "", false
	}
	return canon, true
}

func normalizePosixRel(p string) string {
	p = strings.ReplaceAll(p, "\\", "/")
	if strings.TrimSpace(p) == "" {
		return ""
	}
	for strings.HasPrefix(p, "./") {
		p = strings.TrimPrefix(p, "./")
	}
	return p
}

func repoRelativePosix(repoRoot, absPath string) (string, bool) {
	rel, err := filepath.Rel(repoRoot, absPath)
	if err != nil {
		return "", false
	}
	rel = filepath.ToSlash(rel)
	if rel == "." || rel == "" || rel == ".." || strings.HasPrefix(rel, "../") {
		return "", false
	}
	return rel, true
}

func isAncestorDir(ancestor, child string) bool {
	ancestor = filepath.Clean(ancestor)
	child = filepath.Clean(child)
	if ancestor == child {
		return true
	}
	rel, err := filepath.Rel(ancestor, child)
	if err != nil {
		return false
	}
	return rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

func fileExistsRegular(path string) bool {
	info, err := os.Stat(path)
	return err == nil && !info.IsDir()
}

func matchAnyGlob(relPath string, globs []string) bool {
	for _, g := range globs {
		if matchGlob(g, relPath) {
			return true
		}
	}
	return false
}

// expandBraceGlob expands non-nested {a,b,c} alternatives in a glob pattern.
func expandBraceGlob(pattern string) []string {
	openIdx := strings.IndexByte(pattern, '{')
	if openIdx < 0 {
		return []string{pattern}
	}
	closeIdx := strings.IndexByte(pattern[openIdx+1:], '}')
	if closeIdx < 0 {
		return []string{pattern}
	}
	closeIdx += openIdx + 1
	prefix := pattern[:openIdx]
	body := pattern[openIdx+1 : closeIdx]
	suffix := pattern[closeIdx+1:]
	if !strings.Contains(body, ",") {
		return []string{pattern}
	}
	alts := strings.Split(body, ",")
	var out []string
	for _, alt := range alts {
		for _, rest := range expandBraceGlob(suffix) {
			out = append(out, prefix+alt+rest)
			if len(out) >= 64 {
				return out
			}
		}
	}
	return out
}

// matchGlob matches a POSIX repo-relative path against a glob supporting
// **, *, ?, UTF-8 runes, and {a,b} brace alternatives.
func matchGlob(pattern, relPath string) bool {
	pattern = normalizePosixRel(pattern)
	relPath = normalizePosixRel(relPath)
	if pattern == "" || relPath == "" {
		return false
	}
	for _, expanded := range expandBraceGlob(pattern) {
		if matchSingleGlob(expanded, relPath) {
			return true
		}
	}
	return false
}

func matchSingleGlob(pattern, relPath string) bool {
	if pattern == "**" {
		return true
	}
	runes := []rune(pattern)
	var b strings.Builder
	b.WriteByte('^')
	for i := 0; i < len(runes); {
		if i+2 < len(runes) && runes[i] == '*' && runes[i+1] == '*' && runes[i+2] == '/' {
			b.WriteString("(?:.*/)?")
			i += 3
			continue
		}
		if i+3 == len(runes) && runes[i] == '/' && runes[i+1] == '*' && runes[i+2] == '*' {
			b.WriteString("(?:/.*)?")
			i += 3
			continue
		}
		if i+1 < len(runes) && runes[i] == '*' && runes[i+1] == '*' {
			b.WriteString(".*")
			i += 2
			continue
		}
		r := runes[i]
		switch r {
		case '*':
			b.WriteString("[^/]*")
		case '?':
			b.WriteString("[^/]")
		default:
			b.WriteString(regexp.QuoteMeta(string(r)))
		}
		i++
	}
	b.WriteByte('$')
	re, err := regexp.Compile(b.String())
	if err != nil {
		return false
	}
	return re.MatchString(relPath)
}

// sortedRulePaths helper kept deterministic for debugging/tests.
func sortedRulePaths(m map[string]ruleReadRecord) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
