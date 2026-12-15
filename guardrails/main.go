package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"
)

const maxHookStdinBytes = 4 << 20 // 4 MiB

func main() {
	home, err := os.UserHomeDir()
	if err != nil {
		home = os.Getenv("HOME")
	}
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr, home, time.Now))
}

func run(args []string, stdin io.Reader, stdout, stderr io.Writer, home string, now func() time.Time) int {
	if len(args) == 0 {
		printUsage(stderr)
		return 2
	}
	switch args[0] {
	case "-h", "--help", "help":
		printUsage(stdout)
		return 0
	case "hook":
		return cmdHook(args[1:], stdin, stdout, stderr, home, now)
	case "stamp":
		return cmdStamp(args[1:], stdout, stderr, home, now)
	case "stats":
		return cmdStats(args[1:], stdout, stderr, home, now)
	case "install-hooks":
		return cmdInstallHooks(args[1:], stdout, stderr, home, now)
	default:
		fmt.Fprintf(stderr, "agent-guard: unknown subcommand %q\n", args[0])
		printUsage(stderr)
		return 2
	}
}

func printUsage(w io.Writer) {
	fmt.Fprintln(w, "Usage:")
	fmt.Fprintln(w, "  agent-guard hook --cli claude|codex|agy --event pre-tool|post-tool|stop")
	fmt.Fprintln(w, "  agent-guard stamp merge-blocks [--ttl 15m]")
	fmt.Fprintln(w, "  agent-guard stats [--since 24h|7d|30d|all] [--json]")
	fmt.Fprintln(w, "  agent-guard install-hooks [--dry-run] [--home <dir>] [--bin <path>]")
}

func cmdHook(args []string, stdin io.Reader, stdout, stderr io.Writer, home string, now func() time.Time) int {
	fs := flag.NewFlagSet("hook", flag.ContinueOnError)
	fs.SetOutput(stderr)
	cli := fs.String("cli", "", "calling CLI: claude, codex, or agy")
	event := fs.String("event", "", "hook event: pre-tool, post-tool, or stop")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	cliVal := strings.ToLower(strings.TrimSpace(*cli))
	eventVal := strings.ToLower(strings.TrimSpace(*event))
	switch cliVal {
	case CLIClaude, CLICodex, CLIAgy:
	default:
		fmt.Fprintf(stderr, "agent-guard: invalid --cli %q (expected claude, codex, or agy)\n", *cli)
		return 2
	}
	switch eventVal {
	case EventPreTool, EventPostTool, EventStop:
	default:
		fmt.Fprintf(stderr, "agent-guard: invalid --event %q (expected pre-tool, post-tool, or stop)\n", *event)
		return 2
	}

	raw, err := io.ReadAll(io.LimitReader(stdin, maxHookStdinBytes+1))
	if err != nil {
		fmt.Fprintf(stderr, "agent-guard: warn: read stdin (failing open): %v\n", err)
		if eventVal == EventStop {
			_ = WriteStopHookOutput(stdout, cliVal, StopDecision{})
		} else {
			_ = WriteHookOutput(stdout, cliVal, eventVal, allowDecision())
		}
		return 0
	}
	if len(raw) > maxHookStdinBytes {
		fmt.Fprintf(stderr, "agent-guard: warn: hook stdin exceeded %d bytes (failing open)\n", maxHookStdinBytes)
		if eventVal == EventStop {
			_ = WriteStopHookOutput(stdout, cliVal, StopDecision{})
		} else {
			_ = WriteHookOutput(stdout, cliVal, eventVal, allowDecision())
		}
		return 0
	}

	in, err := ParseHookInput(cliVal, eventVal, raw)
	if err != nil {
		fmt.Fprintf(stderr, "agent-guard: warn: %v (failing open)\n", err)
		if eventVal == EventStop {
			_ = WriteStopHookOutput(stdout, cliVal, StopDecision{})
		} else {
			_ = WriteHookOutput(stdout, cliVal, eventVal, allowDecision())
		}
		return 0
	}

	policy, pErr := LoadPolicy(defaultPolicyPath(home))
	if pErr != nil {
		fmt.Fprintf(stderr, "agent-guard: warn: %v (ignoring policy)\n", pErr)
		policy = nil
	}

	ctx := &EvalContext{
		CLI:       cliVal,
		CWD:       in.CWD,
		Home:      home,
		Input:     in,
		Policy:    policy,
		CachePath: defaultCachePath(home),
		StatsPath: defaultStatsPath(home),
		Now:       now,
		Warn:      stderr,
	}

	if eventVal == EventStop {
		var dec StopDecision
		if cliVal == CLIAgy {
			dec = HandleAgyStop(ctx, in, nil)
			if dec.Continue {
				recordStatsBestEffort(ctx.StatsPath, StatsRecord{
					TS:       now().Unix(),
					CLI:      cliVal,
					Event:    EventStop,
					Decision: statsDecisionContinue,
					Rule:     dec.Rule,
					Repo:     resolveRepoFast(in.CWD),
				}, stderr)
			} else if dec.Exhausted || dec.Rule != "" {
				recordStatsBestEffort(ctx.StatsPath, StatsRecord{
					TS:       now().Unix(),
					CLI:      cliVal,
					Event:    EventStop,
					Decision: statsDecisionAllow,
					Rule:     dec.Rule,
					Repo:     resolveRepoFast(in.CWD),
				}, stderr)
			}
		}
		if err := WriteStopHookOutput(stdout, cliVal, dec); err != nil {
			fmt.Fprintf(stderr, "agent-guard: warn: write stop output: %v\n", err)
		}
		return 0
	}

	if eventVal == EventPostTool {
		if HandlePostToolUse(ctx, in) {
			recordStatsBestEffort(ctx.StatsPath, StatsRecord{
				TS:       now().Unix(),
				CLI:      cliVal,
				Event:    EventPostTool,
				Decision: statsDecisionStamp,
				Rule:     ruleMergeBlocksStamp,
				Repo:     resolveRepoFast(in.CWD),
			}, stderr)
		}
		if stampedRepo, ok := HandleRuleReadPostToolUse(ctx, in); ok {
			recordStatsBestEffort(ctx.StatsPath, StatsRecord{
				TS:       now().Unix(),
				CLI:      cliVal,
				Event:    EventPostTool,
				Decision: statsDecisionStamp,
				Rule:     ruleReadStamp,
				Repo:     stampedRepo,
			}, stderr)
		}
		if err := WriteHookOutput(stdout, cliVal, eventVal, allowDecision()); err != nil {
			fmt.Fprintf(stderr, "agent-guard: warn: write output: %v\n", err)
		}
		return 0
	}

	dec := allowDecision()
	if in.Command != "" {
		dec = EvaluateCommand(ctx, in.Command)
	} else if len(in.FileOps) > 0 || in.FileToolKind == "edit" || in.FileToolKind == "write" {
		dec = EvaluateFileEdit(ctx, in)
	}
	if !dec.Allow {
		repo := dec.Repo
		if repo == "" {
			repo = resolveRepoFast(in.CWD)
		}
		recordStatsBestEffort(ctx.StatsPath, StatsRecord{
			TS:       now().Unix(),
			CLI:      cliVal,
			Event:    EventPreTool,
			Decision: statsDecisionDeny,
			Rule:     dec.Rule,
			Repo:     repo,
		}, stderr)
	}
	if err := WriteHookOutput(stdout, cliVal, eventVal, dec); err != nil {
		fmt.Fprintf(stderr, "agent-guard: warn: write output: %v\n", err)
	}
	return 0
}

func cmdStamp(args []string, stdout, stderr io.Writer, home string, now func() time.Time) int {
	if len(args) == 0 || args[0] != "merge-blocks" {
		fmt.Fprintln(stderr, "usage: agent-guard stamp merge-blocks [--ttl 15m]")
		return 2
	}
	fs := flag.NewFlagSet("stamp merge-blocks", flag.ContinueOnError)
	fs.SetOutput(stderr)
	ttlStr := fs.String("ttl", "", "validity duration for this stamp (e.g. 15m)")
	if err := fs.Parse(args[1:]); err != nil {
		return 2
	}

	var ttlSec int
	if strings.TrimSpace(*ttlStr) != "" {
		d, err := time.ParseDuration(strings.TrimSpace(*ttlStr))
		if err != nil || d <= 0 {
			fmt.Fprintf(stderr, "agent-guard: invalid --ttl %q: must be positive duration (e.g. 15m)\n", *ttlStr)
			return 2
		}
		ttlSec = int(d.Seconds())
		if ttlSec <= 0 {
			ttlSec = 1
		}
	}

	cachePath := defaultCachePath(home)
	stamp := MergeBlocksStamp{
		CheckedAtUnix: now().Unix(),
		CLI:           "manual",
		TTLSec:        ttlSec,
	}
	if err := WriteMergeBlocksStamp(cachePath, stamp); err != nil {
		fmt.Fprintf(stderr, "agent-guard: write stamp: %v\n", err)
		return 1
	}
	wd, _ := os.Getwd()
	recordStatsBestEffort(defaultStatsPath(home), StatsRecord{
		TS:       stamp.CheckedAtUnix,
		CLI:      statsCLIManual,
		Event:    statsEventStamp,
		Decision: statsDecisionStamp,
		Rule:     ruleMergeBlocksStamp,
		Repo:     resolveRepoFast(wd),
	}, stderr)
	if ttlSec > 0 {
		fmt.Fprintf(stdout, "stamped merge-blocks (ttl %ds) -> %s\n", ttlSec, cachePath)
	} else {
		fmt.Fprintf(stdout, "stamped merge-blocks -> %s\n", cachePath)
	}
	return 0
}

func cmdStats(args []string, stdout, stderr io.Writer, home string, now func() time.Time) int {
	fs := flag.NewFlagSet("stats", flag.ContinueOnError)
	fs.SetOutput(stderr)
	sinceStr := fs.String("since", "all", "time window: 24h, 7d, 30d, or all")
	jsonOut := fs.Bool("json", false, "output structured JSON")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	sinceDur, all, err := parseSinceWindow(*sinceStr)
	if err != nil {
		fmt.Fprintf(stderr, "agent-guard: %v\n", err)
		return 2
	}
	sinceLabel := strings.ToLower(strings.TrimSpace(*sinceStr))
	if sinceLabel == "" {
		sinceLabel = "all"
	}

	records, err := ReadStatsRecords(defaultStatsPath(home))
	if err != nil {
		fmt.Fprintf(stderr, "agent-guard: read stats: %v\n", err)
		return 1
	}

	summary := SummarizeStats(records, sinceLabel, sinceDur, all, now())
	if *jsonOut {
		b, err := json.MarshalIndent(summary, "", "  ")
		if err != nil {
			fmt.Fprintf(stderr, "agent-guard: marshal stats: %v\n", err)
			return 1
		}
		fmt.Fprintf(stdout, "%s\n", b)
		return 0
	}

	renderStatsTable(stdout, summary)
	return 0
}

func cmdInstallHooks(args []string, stdout, stderr io.Writer, home string, now func() time.Time) int {
	fs := flag.NewFlagSet("install-hooks", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dryRun := fs.Bool("dry-run", false, "show planned changes without modifying files")
	homeFlag := fs.String("home", "", "override target home directory")
	binFlag := fs.String("bin", "", "override agent-guard binary path")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	targetHome := home
	if strings.TrimSpace(*homeFlag) != "" {
		targetHome = strings.TrimSpace(*homeFlag)
	}

	results, err := InstallHooks(targetHome, strings.TrimSpace(*binFlag), *dryRun, now)
	if err != nil {
		fmt.Fprintf(stderr, "agent-guard: %v\n", err)
		return 1
	}
	printInstallResults(stdout, results)
	return 0
}
