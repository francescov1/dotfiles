package main

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"
)

var (
	agyLockRe = regexp.MustCompile(`presence/([0-9a-fA-F-]{36})\.lock$`)
	agyDBRe   = regexp.MustCompile(`conversations/([0-9a-fA-F-]{36})\.db$`)
)

func darwinCmd(name, fallbackAbs string, args ...string) *exec.Cmd {
	if p, err := exec.LookPath(name); err == nil {
		return exec.Command(p, args...)
	}
	if fallbackAbs != "" {
		if _, err := os.Stat(fallbackAbs); err == nil {
			return exec.Command(fallbackAbs, args...)
		}
	}
	return exec.Command(name, args...)
}

// currentBootID returns the OS kernel's boot session UUID (changes on every reboot).
func currentBootID() (string, error) {
	if override := strings.TrimSpace(os.Getenv("REX_RESUME_BOOT_ID")); override != "" {
		return override, nil
	}
	if runtime.GOOS == "linux" {
		b, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
		if err == nil {
			if id := strings.TrimSpace(string(b)); id != "" {
				return id, nil
			}
		}
	}
	if runtime.GOOS == "darwin" {
		out, err := darwinCmd("sysctl", "/usr/sbin/sysctl", "-n", "kern.bootsessionuuid").Output()
		if err == nil {
			if id := strings.TrimSpace(string(out)); id != "" {
				return id, nil
			}
		}
	}
	return "", fmt.Errorf("unable to determine boot_id on %s", runtime.GOOS)
}

// procEntry represents one live process for PID-tree traversal.
type procEntry struct {
	pid      int
	ppid     int
	comm     string
	args     []string
	cwd      string
	rexBlock string
	uid      int
	hasUID   bool
}

type procTable struct {
	byPID    map[int]procEntry
	children map[int][]int
}

func newProcTable(entries []procEntry) procTable {
	pt := procTable{
		byPID:    make(map[int]procEntry, len(entries)),
		children: make(map[int][]int, len(entries)),
	}
	for _, e := range entries {
		pt.byPID[e.pid] = e
		if e.ppid > 0 {
			pt.children[e.ppid] = append(pt.children[e.ppid], e.pid)
		}
	}
	for ppid := range pt.children {
		sort.Ints(pt.children[ppid])
	}
	return pt
}

func parseProcStatPPID(stat string) int {
	i := strings.LastIndexByte(stat, ')')
	if i < 0 {
		return 0
	}
	f := strings.Fields(stat[i+1:])
	if len(f) < 2 {
		return 0
	}
	ppid, _ := strconv.Atoi(f[1])
	return ppid
}

func parseEnvironMap(raw []byte, keys ...string) map[string]string {
	want := make(map[string]bool, len(keys))
	for _, k := range keys {
		want[k] = true
	}
	out := make(map[string]string)
	for _, kv := range bytes.Split(raw, []byte{0}) {
		k, v, ok := bytes.Cut(kv, []byte{'='})
		if !ok {
			continue
		}
		ks := string(k)
		if want[ks] {
			out[ks] = strings.TrimSpace(string(v))
		}
	}
	return out
}

func readTrim(path string) string {
	b, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

func readProcCmdline(pid int) []string {
	if runtime.GOOS == "linux" {
		b, err := os.ReadFile(fmt.Sprintf("/proc/%d/cmdline", pid))
		if err != nil || len(b) == 0 {
			return nil
		}
		parts := strings.Split(strings.TrimRight(string(b), "\x00"), "\x00")
		return parts
	}
	// macOS fallback: ps -o args= -p <pid>
	out, err := darwinCmd("ps", "/bin/ps", "-o", "args=", "-p", strconv.Itoa(pid)).Output()
	if err != nil {
		return nil
	}
	return splitShellWordsSimple(strings.TrimSpace(string(out)))
}

func readProcCWD(pid int) string {
	if runtime.GOOS == "linux" {
		cwd, err := os.Readlink(fmt.Sprintf("/proc/%d/cwd", pid))
		if err == nil {
			return cwd
		}
		return ""
	}
	// macOS fallback via lsof
	out, err := darwinCmd("lsof", "/usr/sbin/lsof", "-a", "-d", "cwd", "-Fn", "-p", strconv.Itoa(pid)).Output()
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(out), "\n") {
		if strings.HasPrefix(line, "n") {
			return strings.TrimPrefix(line, "n")
		}
	}
	return ""
}

func readProcEnvVars(pid int, keys ...string) map[string]string {
	if runtime.GOOS == "linux" {
		raw, err := os.ReadFile(fmt.Sprintf("/proc/%d/environ", pid))
		if err != nil {
			return nil
		}
		return parseEnvironMap(raw, keys...)
	}
	// macOS: ps eww -o command= -p <pid> (best-effort; only extracts named keys).
	out, err := darwinCmd("ps", "/bin/ps", "eww", "-o", "command=", "-p", strconv.Itoa(pid)).Output()
	if err != nil {
		return nil
	}
	want := make(map[string]bool, len(keys))
	for _, k := range keys {
		want[k] = true
	}
	res := make(map[string]string)
	for _, tok := range strings.Fields(string(out)) {
		if k, v, ok := strings.Cut(tok, "="); ok && want[k] {
			res[k] = v
		}
	}
	return res
}

func snapshotProc() procTable {
	if runtime.GOOS == "linux" {
		return snapshotProcLinux()
	}
	return snapshotProcDarwin()
}

func snapshotProcLinux() procTable {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return newProcTable(nil)
	}
	selfUID := os.Getuid()
	out := make([]procEntry, 0, len(entries))
	for _, e := range entries {
		pid, err := strconv.Atoi(e.Name())
		if err != nil {
			continue
		}
		comm := readTrim(fmt.Sprintf("/proc/%d/comm", pid))
		ppid := parseProcStatPPID(readTrim(fmt.Sprintf("/proc/%d/stat", pid)))
		pe := procEntry{pid: pid, ppid: ppid, comm: comm}
		if st, err := os.Stat("/proc/" + e.Name()); err == nil {
			if sys, ok := st.Sys().(*syscall.Stat_t); ok {
				pe.uid = int(sys.Uid)
				pe.hasUID = true
			}
		}
		if !pe.hasUID || pe.uid == selfUID {
			pe.args = readProcCmdline(pid)
			if classifyAgent(pe.comm, pe.args) != "" {
				if envs := readProcEnvVars(pid, "REX_BLOCK"); envs != nil {
					pe.rexBlock = envs["REX_BLOCK"]
				}
			}
		}
		out = append(out, pe)
	}
	return newProcTable(out)
}

func snapshotProcDarwin() procTable {
	uid := os.Getuid()
	out, err := darwinCmd("ps", "/bin/ps", "-u", strconv.Itoa(uid), "-o", "pid=,ppid=,comm=,args=").Output()
	if err != nil {
		return newProcTable(nil)
	}
	var entries []procEntry
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 3 {
			continue
		}
		pid, err1 := strconv.Atoi(fields[0])
		ppid, err2 := strconv.Atoi(fields[1])
		if err1 != nil || err2 != nil {
			continue
		}
		comm := filepath.Base(fields[2])
		args := fields[3:]
		pe := procEntry{
			pid:    pid,
			ppid:   ppid,
			comm:   comm,
			args:   args,
			uid:    uid,
			hasUID: true,
		}
		if classifyAgent(pe.comm, pe.args) != "" {
			if envs := readProcEnvVars(pid, "REX_BLOCK"); envs != nil {
				pe.rexBlock = envs["REX_BLOCK"]
			}
		}
		entries = append(entries, pe)
	}
	return newProcTable(entries)
}

// agyHeldConvs returns conversation UUIDs held by pid via presence/*.lock (or conversations/*.db fallback).
func agyHeldConvs(pid int) []string {
	if pid <= 0 {
		return nil
	}
	var targets []string
	if runtime.GOOS == "linux" {
		fds, _ := os.ReadDir(fmt.Sprintf("/proc/%d/fd", pid))
		for _, fd := range fds {
			if t, err := os.Readlink(fmt.Sprintf("/proc/%d/fd/%s", pid, fd.Name())); err == nil {
				targets = append(targets, t)
			}
		}
	} else {
		out, err := darwinCmd("lsof", "/usr/sbin/lsof", "-Fn", "-p", strconv.Itoa(pid)).Output()
		if err == nil {
			for _, line := range strings.Split(string(out), "\n") {
				if strings.HasPrefix(line, "n") {
					targets = append(targets, strings.TrimPrefix(line, "n"))
				}
			}
		}
	}
	seen := map[string]bool{}
	var locks []string
	var dbs []string
	for _, t := range targets {
		if m := agyLockRe.FindStringSubmatch(t); m != nil && !seen[m[1]] {
			seen[m[1]] = true
			locks = append(locks, m[1])
		}
	}
	if len(locks) > 0 {
		sort.Strings(locks)
		return locks
	}
	for _, t := range targets {
		if m := agyDBRe.FindStringSubmatch(t); m != nil && !seen[m[1]] {
			seen[m[1]] = true
			dbs = append(dbs, m[1])
		}
	}
	sort.Strings(dbs)
	return dbs
}

func agyHolds(pid int, conv string) bool {
	for _, c := range agyHeldConvs(pid) {
		if c == conv {
			return true
		}
	}
	return false
}

// waitForNetwork does a brief bounded check for network readiness after boot
// so restored agents don't immediately fail DNS/TLS calls on early boot.
func waitForNetwork(maxWait time.Duration) {
	if os.Getenv("REX_RESUME_SKIP_NET_WAIT") == "1" || maxWait <= 0 {
		return
	}
	deadline := time.Now().Add(maxWait)
	for time.Now().Before(deadline) {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		addrs, err := net.DefaultResolver.LookupHost(ctx, "api.anthropic.com")
		cancel()
		if err == nil && len(addrs) > 0 {
			return
		}
		time.Sleep(1 * time.Second)
	}
}

func settleDuration() time.Duration {
	if s := strings.TrimSpace(os.Getenv("REX_RESUME_SETTLE")); s != "" {
		if sec, err := strconv.ParseFloat(s, 64); err == nil && sec >= 0 {
			return time.Duration(sec * float64(time.Second))
		}
	}
	return 8 * time.Second
}

func shellSettleDuration() time.Duration {
	if s := strings.TrimSpace(os.Getenv("REX_RESUME_SHELL_SETTLE")); s != "" {
		if sec, err := strconv.ParseFloat(s, 64); err == nil && sec >= 0 {
			return time.Duration(sec * float64(time.Second))
		}
	}
	return 4 * time.Second
}

func splitShellWordsSimple(s string) []string {
	return strings.Fields(s)
}

func shellQuote(s string) string {
	if s == "" {
		return "''"
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}
