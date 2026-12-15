package main

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"os/exec"
	"path"
	"path/filepath"
	"strings"
	"time"

	"mvdan.cc/sh/v3/syntax"
)

const (
	denyReasonRM          = "Use 'command rm -f /literal/path' or delete inside a script."
	denyReasonCatHeredoc  = "Use Write / write_file / apply_patch instead of 'cat > file <<EOF'."
	denyReasonProcSubst   = "Avoid process substitution; use 'git diff --no-index a b' or temp files."
	denyReasonPkillFull   = "Never run 'pkill -f'; target an exact PID with 'kill <pid>'."
	denyReasonNestedShell = "Write a script with Write/write_file/apply_patch and run 'bash /path/to/script.sh'."
	denyReasonGitReset    = "Refusing 'git reset --hard' over uncommitted work; stash or commit first."
	denyReasonGitNoVerify = "Never bypass git hooks with --no-verify / -n; fix the underlying check."
)

const maxNestedDepth = 4

// EvalContext holds runtime state and dependencies for rule evaluation.
type EvalContext struct {
	CLI       string
	CWD       string
	Home      string
	Input     *HookInput
	Policy    *Policy
	CachePath string
	StatsPath string
	Now       func() time.Time
	Warn      io.Writer
}

func (c *EvalContext) warnf(format string, args ...any) {
	if c == nil || c.Warn == nil {
		return
	}
	fmt.Fprintf(c.Warn, "agent-guard: warn: "+format+"\n", args...)
}

func (c *EvalContext) now() time.Time {
	if c != nil && c.Now != nil {
		return c.Now()
	}
	return time.Now()
}

// EvaluateCommand parses cmd with mvdan.cc/sh/v3/syntax and enforces all
// PreToolUse rule families. Fails open on parse error.
func EvaluateCommand(ctx *EvalContext, cmd string) Decision {
	if strings.TrimSpace(cmd) == "" {
		return allowDecision()
	}
	parser := syntax.NewParser(syntax.Variant(syntax.LangBash))
	file, err := parser.Parse(strings.NewReader(cmd), "")
	if err != nil {
		ctx.warnf("bash AST parse error (failing open): %v", err)
		return allowDecision()
	}
	return evaluateFile(ctx, file, 0)
}

func evaluateFile(ctx *EvalContext, file *syntax.File, depth int) Decision {
	if file == nil || depth > maxNestedDepth {
		return allowDecision()
	}
	dec := allowDecision()
	syntax.Walk(file, func(node syntax.Node) bool {
		if !dec.Allow || node == nil {
			return false
		}
		switch n := node.(type) {
		case *syntax.ProcSubst:
			dec = denyDecision(ruleShellProcSubst, denyReasonProcSubst)
			return false
		case *syntax.Stmt:
			if call, ok := n.Cmd.(*syntax.CallExpr); ok && len(call.Args) > 0 {
				if d := evaluateCallStmt(ctx, n, call, depth); !d.Allow {
					dec = d
					return false
				}
			}
		}
		return true
	})
	if !dec.Allow {
		return dec
	}
	return evaluateShellFileWrites(ctx, file)
}

func evaluateCallStmt(ctx *EvalContext, stmt *syntax.Stmt, call *syntax.CallExpr, depth int) Decision {
	args := unwrapCommandArgs(call.Args)
	if len(args) == 0 {
		return allowDecision()
	}
	cmdLit, ok := staticWord(args[0])
	if !ok || cmdLit == "" {
		return allowDecision()
	}
	cmdName := baseCommandName(cmdLit)

	switch {
	case cmdName == "rm":
		if d := checkRMArgs(args[1:]); !d.Allow {
			return d
		}
	case cmdName == "cat" || cmdName == "tee":
		if d := checkCatTeeHeredoc(cmdName, args[1:], stmt); !d.Allow {
			return d
		}
	case cmdName == "pkill":
		if d := checkPkillArgs(args[1:]); !d.Allow {
			return d
		}
	case isShellBinary(cmdName):
		if d := checkNestedShell(ctx, args[1:], depth); !d.Allow {
			return d
		}
	case cmdName == "git":
		if d := checkGitResetHard(ctx, args[1:]); !d.Allow {
			return d
		}
		if d := checkGitNoVerify(ctx, args[1:]); !d.Allow {
			return d
		}
		if d := checkGitCommitEmDash(ctx, args[1:], stmt); !d.Allow {
			return d
		}
	case cmdName == "gh":
		if d := checkGHEmDash(ctx, args[1:], stmt); !d.Allow {
			return d
		}
		if d := checkGHPolicyMerge(ctx, args[1:], stmt); !d.Allow {
			return d
		}
	}
	return allowDecision()
}

func baseCommandName(raw string) string {
	if strings.Contains(raw, "/") {
		return path.Base(raw)
	}
	return raw
}

func isShellBinary(name string) bool {
	base := baseCommandName(name)
	return base == "bash" || base == "sh" || base == "zsh"
}

// unwrapCommandArgs strips transparent local wrappers:
// command, env, sudo, nohup, timeout, and "infisical run ... --".
// Remote wrappers (ssh, kubectl exec, docker exec) are intentionally NOT unwrapped.
func unwrapCommandArgs(args []*syntax.Word) []*syntax.Word {
	cur := args
	for len(cur) > 0 {
		lit, ok := staticWord(cur[0])
		if !ok || lit == "" {
			break
		}
		base := baseCommandName(lit)
		switch base {
		case "command":
			i := 1
			lookupOnly := false
			for i < len(cur) {
				s, ok := staticWord(cur[i])
				if !ok {
					break
				}
				if s == "--" {
					i++
					break
				}
				if !strings.HasPrefix(s, "-") || s == "-" {
					break
				}
				if strings.ContainsAny(s[1:], "vV") {
					lookupOnly = true
				}
				i++
			}
			if lookupOnly {
				return nil
			}
			cur = cur[i:]

		case "nohup":
			i := 1
			if i < len(cur) {
				if s, ok := staticWord(cur[i]); ok && s == "--" {
					i++
				}
			}
			cur = cur[i:]

		case "env":
			i := 1
			for i < len(cur) {
				s, ok := staticWord(cur[i])
				if !ok {
					// Could be KEY=$VAL assignment; check raw text for '=' before first space.
					if isEnvAssignmentWord(cur[i]) {
						i++
						continue
					}
					break
				}
				if s == "--" {
					i++
					break
				}
				if s == "-u" || s == "-C" || s == "-S" || s == "--unset" || s == "--chdir" || s == "--split-string" {
					if i+1 < len(cur) {
						i += 2
					} else {
						i = len(cur)
					}
					continue
				}
				if strings.HasPrefix(s, "-") && s != "-" {
					i++
					continue
				}
				if isEnvAssignmentString(s) {
					i++
					continue
				}
				break
			}
			cur = cur[i:]

		case "sudo":
			i := 1
			for i < len(cur) {
				s, ok := staticWord(cur[i])
				if !ok {
					if isEnvAssignmentWord(cur[i]) {
						i++
						continue
					}
					break
				}
				if s == "--" {
					i++
					break
				}
				if s == "-u" || s == "-g" || s == "-C" || s == "-p" || s == "-h" || s == "-r" || s == "-t" || s == "-T" || s == "-D" || s == "-R" ||
					s == "--user" || s == "--group" || s == "--chdir" || s == "--prompt" {
					if i+1 < len(cur) {
						i += 2
					} else {
						i = len(cur)
					}
					continue
				}
				if strings.HasPrefix(s, "-") && s != "-" {
					i++
					continue
				}
				if isEnvAssignmentString(s) {
					i++
					continue
				}
				break
			}
			cur = cur[i:]

		case "timeout":
			i := 1
			for i < len(cur) {
				s, ok := staticWord(cur[i])
				if !ok {
					break
				}
				if s == "--" {
					i++
					break
				}
				if s == "-s" || s == "--signal" || s == "-k" || s == "--kill-after" {
					if i+1 < len(cur) {
						i += 2
					} else {
						i = len(cur)
					}
					continue
				}
				if strings.HasPrefix(s, "-") && s != "-" {
					i++
					continue
				}
				break
			}
			// Skip the required DURATION positional argument.
			if i < len(cur) {
				i++
			}
			cur = cur[i:]

		case "infisical":
			if len(cur) < 2 {
				return cur
			}
			sub, ok := staticWord(cur[1])
			if !ok || sub != "run" {
				return cur
			}
			// Advance past "--" to the wrapped command.
			foundSep := false
			i := 2
			for i < len(cur) {
				if s, ok := staticWord(cur[i]); ok && s == "--" {
					i++
					foundSep = true
					break
				}
				i++
			}
			if !foundSep {
				return cur
			}
			cur = cur[i:]

		default:
			return cur
		}
	}
	return cur
}

func isEnvAssignmentString(s string) bool {
	eq := strings.IndexByte(s, '=')
	if eq <= 0 {
		return false
	}
	for i := 0; i < eq; i++ {
		c := s[i]
		isAlpha := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_'
		isDigit := c >= '0' && c <= '9'
		if i == 0 && !isAlpha {
			return false
		}
		if !isAlpha && !isDigit {
			return false
		}
	}
	return true
}

func isEnvAssignmentWord(w *syntax.Word) bool {
	if w == nil || len(w.Parts) == 0 {
		return false
	}
	lit, ok := w.Parts[0].(*syntax.Lit)
	if !ok {
		return false
	}
	return isEnvAssignmentString(lit.Value)
}

// staticWord extracts the exact literal value of w if it has no dynamic
// expansions (ParamExp, CmdSubst, ArithmExp, ProcSubst, etc.).
func staticWord(w *syntax.Word) (string, bool) {
	if w == nil {
		return "", false
	}
	var b strings.Builder
	for _, p := range w.Parts {
		s, ok := staticPart(p)
		if !ok {
			return "", false
		}
		b.WriteString(s)
	}
	return b.String(), true
}

func staticPart(p syntax.WordPart) (string, bool) {
	switch x := p.(type) {
	case *syntax.Lit:
		return unescapeLit(x.Value), true
	case *syntax.SglQuoted:
		return x.Value, true
	case *syntax.DblQuoted:
		var b strings.Builder
		for _, inner := range x.Parts {
			if lit, ok := inner.(*syntax.Lit); ok {
				b.WriteString(unescapeDblQuotedLit(lit.Value))
				continue
			}
			s, ok := staticPart(inner)
			if !ok {
				return "", false
			}
			b.WriteString(s)
		}
		return b.String(), true
	default:
		return "", false
	}
}

func unescapeDblQuotedLit(s string) string {
	if !strings.ContainsRune(s, '\\') {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+1 < len(s) {
			next := s[i+1]
			if next == '"' || next == '\\' || next == '$' || next == '`' {
				b.WriteByte(next)
				i++
				continue
			}
			if next == '\n' {
				i++
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

func unescapeLit(s string) string {
	if !strings.ContainsRune(s, '\\') {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+1 < len(s) {
			i++
			b.WriteByte(s[i])
			continue
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

// extractWordText extracts human-readable text from a word, including
// $(cat <<'EOF' ... EOF) command substitutions commonly used for git/gh text.
func extractWordText(w *syntax.Word) string {
	if w == nil {
		return ""
	}
	var b strings.Builder
	for _, p := range w.Parts {
		writeWordPartText(&b, p)
	}
	return b.String()
}

func writeWordPartText(b *strings.Builder, p syntax.WordPart) {
	switch x := p.(type) {
	case *syntax.Lit:
		b.WriteString(unescapeLit(x.Value))
	case *syntax.SglQuoted:
		b.WriteString(x.Value)
	case *syntax.DblQuoted:
		for _, inner := range x.Parts {
			if lit, ok := inner.(*syntax.Lit); ok {
				b.WriteString(unescapeDblQuotedLit(lit.Value))
				continue
			}
			writeWordPartText(b, inner)
		}
	case *syntax.CmdSubst:
		for _, st := range x.Stmts {
			for _, r := range st.Redirs {
				if (r.Op == syntax.Hdoc || r.Op == syntax.DashHdoc) && r.Hdoc != nil {
					b.WriteString(extractWordText(r.Hdoc))
				}
			}
		}
	default:
		b.WriteString(printSyntaxNode(p))
	}
}

// extractInnerScript extracts the bash script body from a word passed to
// bash/sh/zsh -c, unwrapping one layer of outer quoting while preserving
// interior expansions so the inner script parses cleanly.
func extractInnerScript(w *syntax.Word) string {
	if w == nil {
		return ""
	}
	var b strings.Builder
	for _, p := range w.Parts {
		switch x := p.(type) {
		case *syntax.Lit:
			b.WriteString(unescapeLit(x.Value))
		case *syntax.SglQuoted:
			b.WriteString(x.Value)
		case *syntax.DblQuoted:
			for _, inner := range x.Parts {
				switch ip := inner.(type) {
				case *syntax.Lit:
					b.WriteString(unescapeDblQuotedLit(ip.Value))
				default:
					b.WriteString(printSyntaxNode(ip))
				}
			}
		default:
			b.WriteString(printSyntaxNode(p))
		}
	}
	return b.String()
}

func printSyntaxNode(node syntax.Node) string {
	var buf bytes.Buffer
	_ = syntax.NewPrinter().Print(&buf, node)
	return buf.String()
}

// Rule A1: rm with any *syntax.ParamExp or *syntax.CmdSubst argument.
func checkRMArgs(args []*syntax.Word) Decision {
	for _, w := range args {
		found := false
		syntax.Walk(w, func(n syntax.Node) bool {
			if found || n == nil {
				return false
			}
			switch n.(type) {
			case *syntax.ParamExp, *syntax.CmdSubst:
				found = true
				return false
			}
			return true
		})
		if found {
			return denyDecision(ruleShellRMVar, denyReasonRM)
		}
	}
	return allowDecision()
}

// Rule A2: cat or tee with both a heredoc redirect and a file output redirect
// (excluding /dev/null and pipes like cat <<'EOF' | jq).
func checkCatTeeHeredoc(cmdName string, args []*syntax.Word, stmt *syntax.Stmt) Decision {
	if stmt == nil || len(stmt.Redirs) == 0 {
		return allowDecision()
	}
	hasHeredoc := false
	hasFileOut := false

	for _, r := range stmt.Redirs {
		switch r.Op {
		case syntax.Hdoc, syntax.DashHdoc:
			hasHeredoc = true
		case syntax.RdrOut, syntax.AppOut, syntax.ClbOut, syntax.RdrAll, syntax.AppAll:
			if r.N != nil && r.N.Value != "" && r.N.Value != "1" && r.Op != syntax.RdrAll && r.Op != syntax.AppAll {
				// Ignore stderr-only redirects like 2>err.log.
				continue
			}
			if target, ok := staticWord(r.Word); ok && target == "/dev/null" {
				continue
			}
			hasFileOut = true
		}
	}

	if !hasHeredoc {
		return allowDecision()
	}
	if hasFileOut {
		return denyDecision(ruleShellCatHeredoc, denyReasonCatHeredoc)
	}
	if cmdName == "tee" && teeHasFileArg(args) {
		return denyDecision(ruleShellCatHeredoc, denyReasonCatHeredoc)
	}
	return allowDecision()
}

func teeHasFileArg(args []*syntax.Word) bool {
	endFlags := false
	for _, w := range args {
		s, ok := staticWord(w)
		if !endFlags && ok {
			if s == "--" {
				endFlags = true
				continue
			}
			if strings.HasPrefix(s, "-") && s != "-" {
				continue
			}
		}
		if ok && (s == "/dev/null" || s == "-") {
			continue
		}
		return true
	}
	return false
}

// Rule A4: pkill with -f, --full, or combined short flag containing f.
func checkPkillArgs(args []*syntax.Word) Decision {
	for i := 0; i < len(args); i++ {
		s, ok := staticWord(args[i])
		if !ok {
			continue
		}
		if s == "--" {
			break
		}
		if s == "--full" || strings.HasPrefix(s, "--full=") {
			return denyDecision(ruleShellPkillF, denyReasonPkillFull)
		}
		if strings.HasPrefix(s, "--") || !strings.HasPrefix(s, "-") || len(s) == 1 {
			continue
		}
		// Single-dash flag or signal (e.g. -9f, -ef, -SIGKILL, -F pidfile).
		flags := s[1:]
		if isAllUpperOrDigit(flags) {
			// Signal name like -TERM, -KILL, -SIGPROF, -9.
			continue
		}
		for idx := 0; idx < len(flags); idx++ {
			ch := flags[idx]
			if ch == 'f' {
				return denyDecision(ruleShellPkillF, denyReasonPkillFull)
			}
			// Short options that consume a value argument.
			if strings.ContainsRune("uUgGPstF", rune(ch)) {
				if idx == len(flags)-1 {
					i++ // skip separate option value arg
				}
				break
			}
		}
	}
	return allowDecision()
}

func isAllUpperOrDigit(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')) {
			return false
		}
	}
	return true
}

// Rule A5: local nested bash/sh/zsh with -c/-lc whose inner AST has a pipe,
// heredoc, or cd followed by && / ;, plus recursive enforcement of all rules
// on the inner script.
func checkNestedShell(ctx *EvalContext, args []*syntax.Word, depth int) Decision {
	scriptWord := extractDashCScript(args)
	if scriptWord == nil {
		return allowDecision()
	}
	innerSrc := extractInnerScript(scriptWord)
	if strings.TrimSpace(innerSrc) == "" {
		return allowDecision()
	}

	parser := syntax.NewParser(syntax.Variant(syntax.LangBash))
	innerFile, err := parser.Parse(strings.NewReader(innerSrc), "")
	if err != nil {
		ctx.warnf("nested shell AST parse error (failing open): %v", err)
		return allowDecision()
	}

	if innerHasForbiddenPattern(innerFile) {
		return denyDecision(ruleShellNestedBashC, denyReasonNestedShell)
	}

	// Enforce all other rules (rm, pkill, em-dash, pre-merge gate, etc.) inside bash -c.
	return evaluateFile(ctx, innerFile, depth+1)
}

func extractDashCScript(args []*syntax.Word) *syntax.Word {
	hasC := false
	for i := 0; i < len(args); i++ {
		s, ok := staticWord(args[i])
		if !ok {
			if hasC {
				return args[i]
			}
			return nil
		}
		if s == "--" {
			if hasC && i+1 < len(args) {
				return args[i+1]
			}
			return nil
		}
		if s == "-o" || s == "+o" {
			i++
			continue
		}
		if strings.HasPrefix(s, "--") {
			continue
		}
		if (strings.HasPrefix(s, "-") || strings.HasPrefix(s, "+")) && len(s) > 1 {
			if strings.HasPrefix(s, "-") && strings.ContainsRune(s[1:], 'c') {
				hasC = true
			}
			continue
		}
		if hasC {
			return args[i]
		}
		// Script file invocation (e.g. bash /path/to/script.sh), not -c.
		return nil
	}
	return nil
}

func innerHasForbiddenPattern(file *syntax.File) bool {
	if file == nil {
		return false
	}
	found := false
	syntax.Walk(file, func(node syntax.Node) bool {
		if found || node == nil {
			return false
		}
		switch n := node.(type) {
		case *syntax.BinaryCmd:
			if n.Op == syntax.Pipe || n.Op == syntax.PipeAll {
				found = true
				return false
			}
			if n.Op == syntax.AndStmt && nodeContainsCd(n.X) {
				found = true
				return false
			}
		case *syntax.Redirect:
			if n.Op == syntax.Hdoc || n.Op == syntax.DashHdoc {
				found = true
				return false
			}
		case *syntax.File:
			if stmtListHasCdThenMore(n.Stmts) {
				found = true
				return false
			}
		case *syntax.Block:
			if stmtListHasCdThenMore(n.Stmts) {
				found = true
				return false
			}
		case *syntax.Subshell:
			if stmtListHasCdThenMore(n.Stmts) {
				found = true
				return false
			}
		case *syntax.IfClause:
			if stmtListHasCdThenMore(n.Cond) || stmtListHasCdThenMore(n.Then) {
				found = true
				return false
			}
		case *syntax.ForClause:
			if stmtListHasCdThenMore(n.Do) {
				found = true
				return false
			}
		case *syntax.WhileClause:
			if stmtListHasCdThenMore(n.Cond) || stmtListHasCdThenMore(n.Do) {
				found = true
				return false
			}
		case *syntax.CaseItem:
			if stmtListHasCdThenMore(n.Stmts) {
				found = true
				return false
			}
		}
		return true
	})
	return found
}

func stmtListHasCdThenMore(stmts []*syntax.Stmt) bool {
	for i := 0; i+1 < len(stmts); i++ {
		if nodeContainsCd(stmts[i]) {
			return true
		}
	}
	return false
}

func nodeContainsCd(node syntax.Node) bool {
	if node == nil {
		return false
	}
	found := false
	syntax.Walk(node, func(n syntax.Node) bool {
		if found || n == nil {
			return false
		}
		if call, ok := n.(*syntax.CallExpr); ok && len(call.Args) > 0 {
			unwrapped := unwrapCommandArgs(call.Args)
			if len(unwrapped) > 0 {
				if lit, ok := staticWord(unwrapped[0]); ok && lit == "cd" {
					found = true
					return false
				}
			}
		}
		return true
	})
	return found
}

// parseGitCommand extracts the effective working directory (applying any -C flags
// relative to baseCWD), the git subcommand, and the subcommand's arguments.
func parseGitCommand(baseCWD string, args []*syntax.Word) (effectiveDir, subcmd string, subArgs []*syntax.Word) {
	effectiveDir = baseCWD
	if effectiveDir == "" {
		effectiveDir = "."
	}
	for i := 0; i < len(args); i++ {
		s, ok := staticWord(args[i])
		if !ok {
			return effectiveDir, "", nil
		}
		if s == "--" {
			return effectiveDir, "", nil
		}
		if s == "-C" {
			if i+1 < len(args) {
				if dir, ok := staticWord(args[i+1]); ok && dir != "" {
					if filepath.IsAbs(dir) {
						effectiveDir = dir
					} else {
						effectiveDir = filepath.Join(effectiveDir, dir)
					}
				}
				i++
			}
			continue
		}
		if strings.HasPrefix(s, "-C") && len(s) > 2 {
			dir := s[2:]
			if filepath.IsAbs(dir) {
				effectiveDir = dir
			} else {
				effectiveDir = filepath.Join(effectiveDir, dir)
			}
			continue
		}
		if s == "-c" || s == "--git-dir" || s == "--work-tree" || s == "--namespace" || s == "--super-prefix" || s == "--config-env" {
			i++
			continue
		}
		if strings.HasPrefix(s, "-") {
			continue
		}
		return effectiveDir, s, args[i+1:]
	}
	return effectiveDir, "", nil
}

// Rule A6: git reset --hard over uncommitted work.
func checkGitResetHard(ctx *EvalContext, args []*syntax.Word) Decision {
	effectiveDir, subcmd, subArgs := parseGitCommand(ctx.CWD, args)
	if subcmd != "reset" {
		return allowDecision()
	}
	hasHard := false
	for _, w := range subArgs {
		s, ok := staticWord(w)
		if !ok {
			continue
		}
		if s == "--" {
			break
		}
		if s == "--hard" {
			hasHard = true
			break
		}
	}
	if !hasHard {
		return allowDecision()
	}
	dirty, err := isGitDirty(effectiveDir)
	if err != nil {
		return allowDecision()
	}
	if dirty {
		return denyDecisionWithRepo(ruleGitResetHardDirty, denyReasonGitReset, resolveRepoFast(effectiveDir))
	}
	return allowDecision()
}

// Rule A7: block git commit --no-verify / -n and git push --no-verify.
func checkGitNoVerify(ctx *EvalContext, args []*syntax.Word) Decision {
	effectiveDir, subcmd, subArgs := parseGitCommand(ctx.CWD, args)
	if subcmd != "commit" && subcmd != "push" {
		return allowDecision()
	}
	for i := 0; i < len(subArgs); i++ {
		s, ok := staticWord(subArgs[i])
		if !ok {
			continue
		}
		if s == "--" {
			break
		}
		if s == "--no-verify" {
			return denyDecisionWithRepo(ruleGitNoVerify, denyReasonGitNoVerify, resolveRepoFast(effectiveDir))
		}
		if subcmd == "commit" {
			if s == "-m" || s == "-F" || s == "-C" || s == "-c" || s == "-t" || s == "--message" || s == "--file" ||
				s == "--author" || s == "--date" || s == "--cleanup" || s == "--fixup" || s == "--squash" || s == "--trailer" {
				i++
				continue
			}
			if strings.HasPrefix(s, "-") && !strings.HasPrefix(s, "--") && len(s) > 1 {
				flags := s[1:]
				for idx := 0; idx < len(flags); idx++ {
					ch := flags[idx]
					if ch == 'n' {
						return denyDecisionWithRepo(ruleGitNoVerify, denyReasonGitNoVerify, resolveRepoFast(effectiveDir))
					}
					if strings.ContainsRune("mFCct", rune(ch)) {
						if idx == len(flags)-1 {
							i++
						}
						break
					}
				}
			}
		}
	}
	return allowDecision()
}

func isGitDirty(dir string) (bool, error) {
	c, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	cmd := exec.CommandContext(c, "git", "-C", dir, "status", "--porcelain")
	out, err := cmd.Output()
	if err != nil {
		return false, err
	}
	return len(bytes.TrimSpace(out)) > 0, nil
}
