package main

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"mvdan.cc/sh/v3/syntax"
)

const (
	emDashRune       = '\u2014'
	denyReasonEmDash = "Found em dash (U+2014) in authored text; replace with a colon, comma, parentheses, or hyphen."
)

func checkGitCommitEmDash(ctx *EvalContext, gitArgs []*syntax.Word, stmt *syntax.Stmt) Decision {
	effectiveDir, subcmd, subArgs := parseGitCommand(ctx.CWD, gitArgs)
	if subcmd != "commit" {
		return allowDecision()
	}

	var (
		hasAmend  bool
		hasNoEdit bool
		messages  []string
	)

	for i := 0; i < len(subArgs); i++ {
		w := subArgs[i]
		s, isStatic := staticWord(w)
		if isStatic && s == "--" {
			break
		}
		if isStatic && (s == "-h" || s == "--help") {
			return allowDecision()
		}
		if isStatic && s == "--amend" {
			hasAmend = true
			continue
		}
		if isStatic && s == "--no-edit" {
			hasNoEdit = true
			continue
		}
		if isStatic && (s == "-m" || s == "--message") {
			if i+1 < len(subArgs) {
				messages = append(messages, extractWordText(subArgs[i+1]))
				i++
			}
			continue
		}
		if isStatic && (s == "-F" || s == "--file") {
			if i+1 < len(subArgs) {
				if content, ok := readFlagFileOrHeredoc(effectiveDir, subArgs[i+1], stmt); ok {
					messages = append(messages, content)
				}
				i++
			}
			continue
		}

		// Handle --message=..., --file=..., -m..., -F..., or combined short flags like -am "...".
		raw := extractWordText(w)
		switch {
		case strings.HasPrefix(raw, "--message="):
			messages = append(messages, strings.TrimPrefix(raw, "--message="))
		case strings.HasPrefix(raw, "--file="):
			if content, ok := readPathOrHeredoc(effectiveDir, strings.TrimPrefix(raw, "--file="), stmt); ok {
				messages = append(messages, content)
			}
		case strings.HasPrefix(raw, "-") && !strings.HasPrefix(raw, "--") && len(raw) > 1:
			flags := raw[1:]
			for idx := 0; idx < len(flags); idx++ {
				ch := flags[idx]
				if ch == 'm' {
					rest := flags[idx+1:]
					if rest != "" {
						messages = append(messages, rest)
					} else if i+1 < len(subArgs) {
						messages = append(messages, extractWordText(subArgs[i+1]))
						i++
					}
					break
				}
				if ch == 'F' {
					rest := flags[idx+1:]
					if rest != "" {
						if content, ok := readPathOrHeredoc(effectiveDir, rest, stmt); ok {
							messages = append(messages, content)
						}
					} else if i+1 < len(subArgs) {
						if content, ok := readFlagFileOrHeredoc(effectiveDir, subArgs[i+1], stmt); ok {
							messages = append(messages, content)
						}
						i++
					}
					break
				}
				// Short options taking a value argument in git commit.
				if strings.ContainsRune("Cct", rune(ch)) {
					if idx == len(flags)-1 {
						i++
					}
					break
				}
				// Short options with optional inline argument (-S[keyid], -u[mode]).
				if ch == 'S' || ch == 'u' {
					break
				}
			}
		}
	}

	if hasAmend && hasNoEdit && len(messages) == 0 {
		return allowDecision()
	}
	if len(messages) == 0 {
		return allowDecision()
	}

	// Skip merge and revert commits based on subject or git state.
	if isMergeOrRevertSubject(messages[0]) {
		return allowDecision()
	}
	if isMergeOrRevertInProgress(effectiveDir) {
		return allowDecision()
	}

	for _, msg := range messages {
		if hasAuthoredEmDash(msg, true) {
			return denyDecisionWithRepo(ruleTextEmDash, denyReasonEmDash, resolveRepoFast(effectiveDir))
		}
	}
	return allowDecision()
}

func checkGHEmDash(ctx *EvalContext, ghArgs []*syntax.Word, stmt *syntax.Stmt) Decision {
	if len(ghArgs) < 2 {
		return allowDecision()
	}
	group, ok1 := staticWord(ghArgs[0])
	action, ok2 := staticWord(ghArgs[1])
	if !ok1 || !ok2 {
		return allowDecision()
	}

	allowedAction := false
	switch group {
	case "pr":
		switch action {
		case "create", "edit", "comment", "review", "merge":
			allowedAction = true
		}
	case "issue":
		switch action {
		case "create", "edit", "comment":
			allowedAction = true
		}
	}
	if !allowedAction {
		return allowDecision()
	}

	baseDir := ctx.CWD
	if baseDir == "" {
		baseDir = "."
	}

	subArgs := ghArgs[2:]
	var texts []string

	for i := 0; i < len(subArgs); i++ {
		w := subArgs[i]
		s, isStatic := staticWord(w)
		if isStatic && s == "--" {
			break
		}
		if isStatic && (s == "-h" || s == "--help") {
			return allowDecision()
		}
		if isStatic && (s == "-t" || s == "--title" || s == "--subject" || s == "-b" || s == "--body") {
			if i+1 < len(subArgs) {
				texts = append(texts, extractWordText(subArgs[i+1]))
				i++
			}
			continue
		}
		if isStatic && (s == "-F" || s == "--body-file") {
			if i+1 < len(subArgs) {
				if content, ok := readFlagFileOrHeredoc(baseDir, subArgs[i+1], stmt); ok {
					texts = append(texts, content)
				}
				i++
			}
			continue
		}

		raw := extractWordText(w)
		switch {
		case strings.HasPrefix(raw, "--title="):
			texts = append(texts, strings.TrimPrefix(raw, "--title="))
		case strings.HasPrefix(raw, "--subject="):
			texts = append(texts, strings.TrimPrefix(raw, "--subject="))
		case strings.HasPrefix(raw, "--body="):
			texts = append(texts, strings.TrimPrefix(raw, "--body="))
		case strings.HasPrefix(raw, "--body-file="):
			if content, ok := readPathOrHeredoc(baseDir, strings.TrimPrefix(raw, "--body-file="), stmt); ok {
				texts = append(texts, content)
			}
		case strings.HasPrefix(raw, "-t") && len(raw) > 2:
			texts = append(texts, raw[2:])
		case strings.HasPrefix(raw, "-b") && len(raw) > 2:
			texts = append(texts, raw[2:])
		case strings.HasPrefix(raw, "-F") && len(raw) > 2:
			if content, ok := readPathOrHeredoc(baseDir, raw[2:], stmt); ok {
				texts = append(texts, content)
			}
		}
	}

	for _, t := range texts {
		if hasAuthoredEmDash(t, false) {
			repo := ""
			if repoArg := extractGHRepoFlag(subArgs); repoArg != "" {
				if o, r := parseOwnerRepo(repoArg); o != "" && r != "" {
					repo = o + "/" + r
				}
			}
			if repo == "" {
				repo = resolveRepoFast(baseDir)
			}
			return denyDecisionWithRepo(ruleTextEmDash, denyReasonEmDash, repo)
		}
	}
	return allowDecision()
}

func readFlagFileOrHeredoc(baseDir string, w *syntax.Word, stmt *syntax.Stmt) (string, bool) {
	p, ok := staticWord(w)
	if !ok || p == "" {
		return "", false
	}
	return readPathOrHeredoc(baseDir, p, stmt)
}

func readPathOrHeredoc(baseDir, pathStr string, stmt *syntax.Stmt) (string, bool) {
	if pathStr == "-" {
		if h := extractStmtHeredoc(stmt); h != "" {
			return h, true
		}
		return "", false
	}
	full := pathStr
	if !filepath.IsAbs(full) {
		full = filepath.Join(baseDir, full)
	}
	data, err := os.ReadFile(full)
	if err != nil {
		return "", false
	}
	return string(data), true
}

func extractStmtHeredoc(stmt *syntax.Stmt) string {
	if stmt == nil {
		return ""
	}
	var b strings.Builder
	for _, r := range stmt.Redirs {
		if (r.Op == syntax.Hdoc || r.Op == syntax.DashHdoc) && r.Hdoc != nil {
			b.WriteString(extractWordText(r.Hdoc))
		}
	}
	return b.String()
}

func isMergeOrRevertSubject(msg string) bool {
	for _, rawLine := range strings.Split(msg, "\n") {
		line := strings.TrimRight(rawLine, "\r")
		if strings.TrimSpace(line) == "" || strings.HasPrefix(line, "#") {
			continue
		}
		return strings.HasPrefix(line, "Merge ") || strings.HasPrefix(line, `Revert "`)
	}
	return false
}

func isMergeOrRevertInProgress(dir string) bool {
	if dir == "" {
		dir = "."
	}
	c, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	cmd := exec.CommandContext(c, "git", "-C", dir, "rev-parse", "--git-dir")
	out, err := cmd.Output()
	if err != nil {
		return false
	}
	gitDir := strings.TrimSpace(string(out))
	if gitDir == "" {
		return false
	}
	if !filepath.IsAbs(gitDir) {
		gitDir = filepath.Join(dir, gitDir)
	}
	if _, err := os.Stat(filepath.Join(gitDir, "MERGE_HEAD")); err == nil {
		return true
	}
	if _, err := os.Stat(filepath.Join(gitDir, "REVERT_HEAD")); err == nil {
		return true
	}
	return false
}

// hasAuthoredEmDash returns true if text contains U+2014 outside fenced code
// blocks, inline backticks, blockquotes, git comments, and git scissors.
func hasAuthoredEmDash(text string, isGitCommit bool) bool {
	if !strings.ContainsRune(text, emDashRune) {
		return false
	}

	var (
		inFence   bool
		fenceChar byte
		fenceLen  int
	)

	for _, rawLine := range strings.Split(text, "\n") {
		line := strings.TrimRight(rawLine, "\r")
		trimmedLeft := strings.TrimLeft(line, " \t")

		if isFenceChar, ch, n := parseFenceLine(trimmedLeft); isFenceChar {
			if !inFence {
				inFence = true
				fenceChar = ch
				fenceLen = n
				continue
			}
			if ch == fenceChar && n >= fenceLen && strings.TrimSpace(trimmedLeft[n:]) == "" {
				inFence = false
				continue
			}
		}
		if inFence {
			continue
		}

		if isGitCommit {
			if isScissorsLine(line) {
				break
			}
			if strings.HasPrefix(line, "#") {
				continue
			}
		}

		if strings.HasPrefix(trimmedLeft, ">") {
			continue
		}

		cleaned := stripInlineBackticks(line)
		if strings.ContainsRune(cleaned, emDashRune) {
			return true
		}
	}
	return false
}

func parseFenceLine(trimmedLeft string) (bool, byte, int) {
	if len(trimmedLeft) < 3 {
		return false, 0, 0
	}
	ch := trimmedLeft[0]
	if ch != '`' && ch != '~' {
		return false, 0, 0
	}
	n := 0
	for n < len(trimmedLeft) && trimmedLeft[n] == ch {
		n++
	}
	if n < 3 {
		return false, 0, 0
	}
	// Backtick info strings cannot contain backticks.
	if ch == '`' && strings.ContainsRune(trimmedLeft[n:], '`') {
		return false, 0, 0
	}
	return true, ch, n
}

func isScissorsLine(line string) bool {
	if strings.Contains(line, "------------------------ >8 ------------------------") {
		return true
	}
	if strings.HasPrefix(line, "#") && strings.Contains(line, ">8") {
		rest := strings.TrimSpace(strings.TrimPrefix(line, "#"))
		if strings.Contains(rest, "--") && strings.Contains(rest, ">8") {
			return true
		}
	}
	return false
}

func stripInlineBackticks(line string) string {
	if !strings.ContainsRune(line, '`') {
		return line
	}
	var b strings.Builder
	b.Grow(len(line))
	for i := 0; i < len(line); {
		if line[i] != '`' {
			b.WriteByte(line[i])
			i++
			continue
		}
		// Count opening backticks.
		openStart := i
		for i < len(line) && line[i] == '`' {
			i++
		}
		ticks := i - openStart

		// Find a matching closing sequence of exact length ticks.
		closed := false
		for j := i; j < len(line); {
			if line[j] != '`' {
				j++
				continue
			}
			closeStart := j
			for j < len(line) && line[j] == '`' {
				j++
			}
			if j-closeStart == ticks {
				i = j
				closed = true
				break
			}
		}
		if !closed {
			// Unmatched backticks: keep them literally.
			b.WriteString(line[openStart:i])
		}
	}
	return b.String()
}
