package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"mvdan.cc/sh/v3/syntax"
)

const defaultMergeBlocksTTLSec = 900

// Policy is the user-supplied generic guardrail configuration read from
// ~/.config/agent-guardrails/policy.json.
type Policy struct {
	MergeGatedOrgs         []string             `json:"mergeGatedOrgs"`
	MergeBlocksChannelID   string               `json:"mergeBlocksChannelId"`
	MergeBlocksChannelName string               `json:"mergeBlocksChannelName"`
	MergeBlocksTTLSec      int                  `json:"mergeBlocksTtlSec"`
	NoSquashRepos          []string             `json:"noSquashRepos"`
	AgyAutoResume          *AgyAutoResumePolicy `json:"agyAutoResume,omitempty"`
	RuleGate               *RuleGatePolicy      `json:"ruleGate,omitempty"`
}

func (p *Policy) ttlSec() int {
	if p != nil && p.MergeBlocksTTLSec > 0 {
		return p.MergeBlocksTTLSec
	}
	return defaultMergeBlocksTTLSec
}

// MergeBlocksStamp is persisted atomically (0600) in
// ~/.cache/agent-guardrails/merge-blocks.json.
type MergeBlocksStamp struct {
	CheckedAtUnix int64  `json:"checkedAtUnix"`
	CLI           string `json:"cli"`
	TTLSec        int    `json:"ttlSec,omitempty"`
}

func defaultPolicyPath(home string) string {
	if env := os.Getenv("AGENT_GUARD_POLICY"); env != "" {
		return env
	}
	return filepath.Join(home, ".config", "agent-guardrails", "policy.json")
}

func defaultCachePath(home string) string {
	if env := os.Getenv("AGENT_GUARD_CACHE_DIR"); env != "" {
		return filepath.Join(env, "merge-blocks.json")
	}
	return filepath.Join(home, ".cache", "agent-guardrails", "merge-blocks.json")
}

// LoadPolicy loads policy.json. Returns (nil, nil) if the file is absent so
// callers treat missing policy as a complete no-op.
func LoadPolicy(path string) (*Policy, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	var p Policy
	if err := json.Unmarshal(data, &p); err != nil {
		return nil, fmt.Errorf("parse policy %s: %w", path, err)
	}
	return &p, nil
}

// WriteMergeBlocksStamp atomically writes the merge-blocks cache stamp with
// 0600 permissions.
func WriteMergeBlocksStamp(cachePath string, stamp MergeBlocksStamp) error {
	dir := filepath.Dir(cachePath)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	data, err := json.Marshal(stamp)
	if err != nil {
		return err
	}
	data = append(data, '\n')
	return writeFileAtomic(cachePath, data, 0o600)
}

func ReadMergeBlocksStamp(cachePath string) (*MergeBlocksStamp, error) {
	data, err := os.ReadFile(cachePath)
	if err != nil {
		return nil, err
	}
	var s MergeBlocksStamp
	if err := json.Unmarshal(data, &s); err != nil {
		return nil, err
	}
	return &s, nil
}

func isStampFresh(stamp *MergeBlocksStamp, policy *Policy, now time.Time) bool {
	if stamp == nil || stamp.CheckedAtUnix <= 0 {
		return false
	}
	ttl := policy.ttlSec()
	if stamp.TTLSec > 0 {
		ttl = stamp.TTLSec
	}
	age := now.Unix() - stamp.CheckedAtUnix
	return age >= -60 && age <= int64(ttl)
}

// HandlePostToolUse inspects a completed MCP tool call and stamps the
// merge-blocks cache if it read or searched the configured merge-blocks channel.
func HandlePostToolUse(ctx *EvalContext, in *HookInput) bool {
	if ctx == nil || ctx.Policy == nil || in == nil {
		return false
	}
	if in.ToolError != "" {
		return false
	}
	if ctx.Policy.MergeBlocksChannelID == "" && ctx.Policy.MergeBlocksChannelName == "" {
		return false
	}
	if !isSlackReadOrSearchTool(in) {
		return false
	}
	if !argsMentionMergeBlocksChannel(in, ctx.Policy) {
		return false
	}
	stamp := MergeBlocksStamp{
		CheckedAtUnix: ctx.now().Unix(),
		CLI:           in.CLI,
	}
	if err := WriteMergeBlocksStamp(ctx.CachePath, stamp); err != nil {
		ctx.warnf("write merge-blocks stamp: %v", err)
		return false
	}
	return true
}

func isSlackReadOrSearchTool(in *HookInput) bool {
	server := strings.ToLower(in.MCPServer)
	tool := strings.ToLower(in.MCPTool)
	if server == "" && tool == "" {
		return false
	}
	if server != "" && !strings.Contains(server, "slack") {
		return false
	}
	return tool == "slack_read_channel" || strings.HasPrefix(tool, "slack_search_")
}

func argsMentionMergeBlocksChannel(in *HookInput, policy *Policy) bool {
	var needles []string
	if id := strings.TrimSpace(policy.MergeBlocksChannelID); id != "" {
		needles = append(needles, strings.ToLower(id))
	}
	if name := strings.TrimSpace(policy.MergeBlocksChannelName); name != "" {
		clean := strings.TrimPrefix(strings.ToLower(name), "#")
		if clean != "" {
			needles = append(needles, clean)
		}
	}
	if len(needles) == 0 {
		return false
	}

	var haystack strings.Builder
	collectMapStrings(&haystack, in.MCPArgs)
	if in.RawArgs != "" {
		haystack.WriteByte(' ')
		haystack.WriteString(in.RawArgs)
	}
	lowerHaystack := strings.ToLower(haystack.String())
	for _, needle := range needles {
		if strings.Contains(lowerHaystack, needle) {
			return true
		}
	}
	return false
}

func collectMapStrings(b *strings.Builder, v any) {
	switch x := v.(type) {
	case string:
		b.WriteByte(' ')
		b.WriteString(x)
	case map[string]any:
		for _, val := range x {
			collectMapStrings(b, val)
		}
	case []any:
		for _, item := range x {
			collectMapStrings(b, item)
		}
	}
}

var (
	ghAPIMergePathRe = regexp.MustCompile(`(?i)(?:^|/)repos/([^/\s]+)/([^/\s]+)/pulls/[^/\s]+/merge(?:$|\?)`)
	ghPRURLRe        = regexp.MustCompile(`(?i)^https?://[^/\s]+/([^/\s]+)/([^/\s]+)/pull/\d+(?:[/?#].*)?$`)
	graphqlSquashRe  = regexp.MustCompile(`(?i)\bmergeMethod\s*[:=]\s*"?SQUASH"?`)
)

func checkGHPolicyMerge(ctx *EvalContext, ghArgs []*syntax.Word, stmt *syntax.Stmt) Decision {
	if ctx == nil || ctx.Policy == nil || len(ghArgs) == 0 {
		return allowDecision()
	}

	// Ignore help invocations.
	for _, w := range ghArgs {
		if s, ok := staticWord(w); ok && (s == "-h" || s == "--help") {
			return allowDecision()
		}
	}

	isMerge, owner, repo, usesSquash := detectGHMerge(ghArgs, stmt)
	if !isMerge {
		return allowDecision()
	}

	if owner == "" || repo == "" {
		if ro, rr, ok := resolveOriginOwnerRepo(ctx.CWD); ok {
			owner, repo = ro, rr
		}
	}
	if owner == "" || repo == "" {
		return allowDecision()
	}

	fullRepo := owner + "/" + repo

	if usesSquash && containsFold(ctx.Policy.NoSquashRepos, fullRepo) {
		return denyDecisionWithRepo(ruleMergeNoSquash, fmt.Sprintf("Repo %s forbids --squash merges; use 'gh pr merge --merge' instead.", fullRepo), fullRepo)
	}

	if containsFold(ctx.Policy.MergeGatedOrgs, owner) {
		stamp, err := ReadMergeBlocksStamp(ctx.CachePath)
		if err != nil || !isStampFresh(stamp, ctx.Policy, ctx.now()) {
			return denyDecisionWithRepo(ruleMergeBlocksGate, formatMergeBlocksDenyReason(owner, ctx.Policy), fullRepo)
		}
	}

	return allowDecision()
}

func formatMergeBlocksDenyReason(owner string, policy *Policy) string {
	chanLabel := formatChannelLabel(policy.MergeBlocksChannelName, policy.MergeBlocksChannelID)
	return fmt.Sprintf(
		"Pre-merge gate for org %s: check %s via Slack MCP (slack_read_channel / slack_search_*) first, or run 'agent-guard stamp merge-blocks' if checked within %ds.",
		owner, chanLabel, policy.ttlSec(),
	)
}

func formatChannelLabel(name, id string) string {
	name = strings.TrimSpace(name)
	id = strings.TrimSpace(id)
	switch {
	case name != "" && id != "":
		return fmt.Sprintf("%s (%s)", name, id)
	case name != "":
		return name
	case id != "":
		return id
	default:
		return "merge-blocks channel"
	}
}

func detectGHMerge(ghArgs []*syntax.Word, stmt *syntax.Stmt) (isMerge bool, owner, repo string, usesSquash bool) {
	first, ok := staticWord(ghArgs[0])
	if !ok {
		return false, "", "", false
	}

	// Case 1: gh pr merge ...
	if first == "pr" && len(ghArgs) >= 2 {
		if second, ok := staticWord(ghArgs[1]); ok && second == "merge" {
			sub := ghArgs[2:]
			repoArg := extractGHRepoFlag(sub)
			if repoArg != "" {
				owner, repo = parseOwnerRepo(repoArg)
			}
			for i := 0; i < len(sub); i++ {
				s := extractWordText(sub[i])
				if s == "--" {
					break
				}
				if s == "--squash" || s == "-s" {
					usesSquash = true
				}
				if strings.HasPrefix(s, "-") && !strings.HasPrefix(s, "--") && len(s) > 1 {
					// Combined short flags like -ds (delete-branch + squash)
					// Skip flags that take an argument (-R, -t, -b, -F, -A).
					if !strings.HasPrefix(s, "-R") && !strings.HasPrefix(s, "-t") && !strings.HasPrefix(s, "-b") && !strings.HasPrefix(s, "-F") {
						if strings.ContainsRune(s[1:], 's') {
							usesSquash = true
						}
					}
				}
				if owner == "" || repo == "" {
					if m := ghPRURLRe.FindStringSubmatch(s); m != nil {
						owner, repo = m[1], m[2]
					}
				}
			}
			return true, owner, repo, usesSquash
		}
	}

	// Case 2 & 3: gh api ...
	if first == "api" {
		sub := ghArgs[1:]
		repoArg := extractGHRepoFlag(sub)
		if repoArg != "" {
			owner, repo = parseOwnerRepo(repoArg)
		}

		heredoc := extractStmtHeredoc(stmt)
		var allText strings.Builder
		for _, w := range sub {
			t := extractWordText(w)
			allText.WriteByte(' ')
			allText.WriteString(t)

			// REST endpoint: repos/<owner>/<repo>/pulls/<n>/merge
			if m := ghAPIMergePathRe.FindStringSubmatch(t); m != nil {
				isMerge = true
				owner, repo = m[1], m[2]
			}
		}
		if heredoc != "" {
			allText.WriteByte(' ')
			allText.WriteString(heredoc)
		}
		combined := allText.String()

		// GraphQL mergePullRequest mutation.
		if strings.Contains(combined, "mergePullRequest") {
			isMerge = true
		}

		if isMerge {
			lower := strings.ToLower(combined)
			if strings.Contains(lower, "merge_method=squash") ||
				strings.Contains(lower, `"merge_method":"squash"`) ||
				strings.Contains(lower, `"merge_method": "squash"`) ||
				graphqlSquashRe.MatchString(combined) {
				usesSquash = true
			}
		}
		return isMerge, owner, repo, usesSquash
	}

	return false, "", "", false
}

func extractGHRepoFlag(args []*syntax.Word) string {
	for i := 0; i < len(args); i++ {
		s := extractWordText(args[i])
		if s == "--" {
			break
		}
		if s == "-R" || s == "--repo" {
			if i+1 < len(args) {
				return extractWordText(args[i+1])
			}
		}
		if strings.HasPrefix(s, "--repo=") {
			return strings.TrimPrefix(s, "--repo=")
		}
		if strings.HasPrefix(s, "-R") && len(s) > 2 {
			return s[2:]
		}
	}
	return ""
}

func resolveOriginOwnerRepo(cwd string) (string, string, bool) {
	dir := cwd
	if dir == "" {
		dir = "."
	}
	c, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	cmd := exec.CommandContext(c, "git", "-C", dir, "remote", "get-url", "origin")
	out, err := cmd.Output()
	if err != nil {
		return "", "", false
	}
	owner, repo := parseOwnerRepo(strings.TrimSpace(string(out)))
	if owner == "" || repo == "" {
		return "", "", false
	}
	return owner, repo, true
}

func parseOwnerRepo(raw string) (string, string) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", ""
	}
	if m := ghPRURLRe.FindStringSubmatch(s); m != nil {
		return m[1], strings.TrimSuffix(m[2], ".git")
	}

	// SCP-style SSH URL: git@github.com:owner/repo.git
	if !strings.Contains(s, "://") && strings.Contains(s, ":") {
		if idx := strings.IndexByte(s, ':'); idx > 0 {
			s = s[idx+1:]
		}
	} else if strings.Contains(s, "://") {
		if u, err := url.Parse(s); err == nil {
			s = strings.TrimPrefix(u.Path, "/")
		}
	}

	s = strings.TrimPrefix(s, "/")
	s = strings.TrimSuffix(s, "/")
	s = strings.TrimSuffix(s, ".git")

	parts := strings.Split(s, "/")
	if len(parts) == 2 && parts[0] != "" && parts[1] != "" {
		return parts[0], parts[1]
	}
	if len(parts) >= 3 && strings.Contains(parts[0], ".") {
		// e.g. github.com/owner/repo
		return parts[1], parts[2]
	}
	return "", ""
}

func containsFold(list []string, target string) bool {
	for _, item := range list {
		if strings.EqualFold(strings.TrimSpace(item), target) {
			return true
		}
	}
	return false
}
