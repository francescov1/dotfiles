package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
)

func resolvedBinPath() string {
	preferred := filepath.Join(homeDir(), ".local", "bin", "rex-resume")
	if info, err := os.Stat(preferred); err == nil && !info.IsDir() {
		return preferred
	}
	if exe, err := os.Executable(); err == nil && exe != "" {
		return exe
	}
	return preferred
}

func systemdUnitFiles(binPath string) map[string]string {
	pathEnv := "PATH=%h/.local/bin:%h/.bun/bin:%h/.cargo/bin:/usr/local/bin:/usr/bin:/bin"
	return map[string]string{
		"rex-resume-boot.service": fmt.Sprintf(`[Unit]
Description=Restore Rex sessions and resume interactive AI agents after reboot
After=rex.socket network-online.target
Wants=rex.socket network-online.target

[Service]
Type=oneshot
Environment=%s
ExecStart=%s restore --wait-server=45s
TimeoutStartSec=180

[Install]
WantedBy=default.target
`, pathEnv, binPath),

		"rex-resume-snapshot.service": fmt.Sprintf(`[Unit]
Description=Snapshot live Rex AI agent sessions (or restore after Rex restart)
After=rex.socket

[Service]
Type=oneshot
Environment=%s
ExecStart=%s tick --wait-server=30s
TimeoutStartSec=120
`, pathEnv, binPath),

		"rex-resume-snapshot.timer": `[Unit]
Description=Periodic Rex agent session snapshot timer

[Timer]
OnBootSec=15s
OnUnitActiveSec=20s
AccuracySec=2s
Unit=rex-resume-snapshot.service

[Install]
WantedBy=timers.target
`,

		"rex-resume-shutdown.service": fmt.Sprintf(`[Unit]
Description=Capture final Rex AI agent snapshot before shutdown/reboot
After=rex.service

[Service]
Type=oneshot
RemainAfterExit=yes
Environment=%s
ExecStart=/bin/true
ExecStop=%s snapshot
TimeoutStopSec=15

[Install]
WantedBy=default.target
`, pathEnv, binPath),
	}
}

func launchAgentPlist(home, binPath string) string {
	return fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>com.francesco.rex-resume</string>
  <key>ProgramArguments</key>
  <array>
    <string>%s</string>
    <string>tick</string>
    <string>--wait-server=45s</string>
  </array>
  <key>EnvironmentVariables</key>
  <dict>
    <key>PATH</key>
    <string>%s/.local/bin:%s/.bun/bin:/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin</string>
  </dict>
  <key>RunAtLoad</key>
  <true/>
  <key>StartInterval</key>
  <integer>20</integer>
  <key>StandardOutPath</key>
  <string>%s/.local/state/rex-resume/launchd.out.log</string>
  <key>StandardErrorPath</key>
  <string>%s/.local/state/rex-resume/launchd.err.log</string>
</dict>
</plist>
`, binPath, home, home, home, home)
}

func writeFileIfChanged(path, content string, perm os.FileMode, dryRun bool) (bool, error) {
	prev, err := os.ReadFile(path)
	if err == nil && string(prev) == content {
		return false, nil
	}
	if dryRun {
		return true, nil
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return false, err
	}
	return true, os.WriteFile(path, []byte(content), perm)
}

func runInstall(dryRun bool) int {
	home := homeDir()
	binPath := resolvedBinPath()

	fmt.Printf("rex-resume install (os=%s bin=%s dry_run=%v)\n", runtime.GOOS, binPath, dryRun)

	switch runtime.GOOS {
	case "linux":
		if err := installLinuxSystemd(home, binPath, dryRun); err != nil {
			fmt.Fprintf(os.Stderr, "rex-resume install: systemd: %v\n", err)
			return 1
		}
	case "darwin":
		if err := installDarwinLaunchd(home, binPath, dryRun); err != nil {
			fmt.Fprintf(os.Stderr, "rex-resume install: launchd: %v\n", err)
			return 1
		}
	default:
		fmt.Printf("  no service manager integration for %s\n", runtime.GOOS)
	}

	for _, note := range installAgentHooks(home, binPath, dryRun) {
		fmt.Printf("  %s\n", note)
	}

	if !dryRun {
		fmt.Printf("  capturing initial snapshot...\n")
		_ = runSnapshot(false)
	}
	return 0
}

func installLinuxSystemd(home, binPath string, dryRun bool) error {
	unitDir := filepath.Join(home, ".config", "systemd", "user")
	units := systemdUnitFiles(binPath)
	for _, name := range []string{
		"rex-resume-boot.service",
		"rex-resume-snapshot.service",
		"rex-resume-snapshot.timer",
		"rex-resume-shutdown.service",
	} {
		dst := filepath.Join(unitDir, name)
		changed, err := writeFileIfChanged(dst, units[name], 0o644, dryRun)
		if err != nil {
			return err
		}
		if changed {
			fmt.Printf("  wrote %s\n", dst)
		} else {
			fmt.Printf("  unchanged %s\n", dst)
		}
	}
	if dryRun {
		return nil
	}

	if _, err := exec.LookPath("systemctl"); err != nil {
		fmt.Printf("  systemctl not found; skipped enabling units\n")
		return nil
	}

	// Best-effort enable user linger so boot restore runs even before SSH login.
	if user := os.Getenv("USER"); user != "" {
		if _, err := exec.LookPath("loginctl"); err == nil {
			_ = exec.Command("loginctl", "enable-linger", user).Run()
		}
	}

	if out, err := exec.Command("systemctl", "--user", "daemon-reload").CombinedOutput(); err != nil {
		return fmt.Errorf("systemctl --user daemon-reload: %v (%s)", err, strings.TrimSpace(string(out)))
	}

	// Ensure rex.socket is enabled if installed by the rex package.
	if out, err := exec.Command("systemctl", "--user", "list-unit-files", "rex.socket").CombinedOutput(); err == nil && strings.Contains(string(out), "rex.socket") {
		_ = exec.Command("systemctl", "--user", "enable", "rex.socket").Run()
	}

	// Enable boot service (do not --now it during install, or it would wait/run unnecessarily).
	if out, err := exec.Command("systemctl", "--user", "enable", "rex-resume-boot.service").CombinedOutput(); err != nil {
		return fmt.Errorf("enable rex-resume-boot.service: %v (%s)", err, strings.TrimSpace(string(out)))
	}
	// Enable + start periodic snapshot timer and graceful-shutdown snapshot service.
	for _, u := range []string{"rex-resume-snapshot.timer", "rex-resume-shutdown.service"} {
		if out, err := exec.Command("systemctl", "--user", "enable", "--now", u).CombinedOutput(); err != nil {
			return fmt.Errorf("enable --now %s: %v (%s)", u, err, strings.TrimSpace(string(out)))
		}
	}
	fmt.Printf("  systemd user units enabled (boot, snapshot.timer, shutdown)\n")
	return nil
}

func installDarwinLaunchd(home, binPath string, dryRun bool) error {
	plistPath := filepath.Join(home, "Library", "LaunchAgents", "com.francesco.rex-resume.plist")
	// Preserve an existing dotfiles symlink if present.
	if fi, err := os.Lstat(plistPath); err == nil && fi.Mode()&os.ModeSymlink != 0 {
		fmt.Printf("  keeping symlink %s\n", plistPath)
	} else {
		content := launchAgentPlist(home, binPath)
		changed, err := writeFileIfChanged(plistPath, content, 0o644, dryRun)
		if err != nil {
			return err
		}
		if changed {
			fmt.Printf("  wrote %s\n", plistPath)
		} else {
			fmt.Printf("  unchanged %s\n", plistPath)
		}
	}
	if dryRun {
		return nil
	}
	if err := os.MkdirAll(stateDir(), 0o700); err != nil {
		return err
	}
	domain := fmt.Sprintf("gui/%d", os.Getuid())
	_ = exec.Command("launchctl", "bootout", domain+"/com.francesco.rex-resume").Run()
	if out, err := exec.Command("launchctl", "bootstrap", domain, plistPath).CombinedOutput(); err != nil {
		// Fallback for older launchctl behavior.
		if out2, err2 := exec.Command("launchctl", "load", "-w", plistPath).CombinedOutput(); err2 != nil {
			return fmt.Errorf("launchctl bootstrap: %v (%s) / load: %v (%s)",
				err, strings.TrimSpace(string(out)), err2, strings.TrimSpace(string(out2)))
		}
	}
	fmt.Printf("  launchd agent loaded (%s)\n", plistPath)
	return nil
}

func platformServiceStatus() string {
	switch runtime.GOOS {
	case "linux":
		if _, err := exec.LookPath("systemctl"); err != nil {
			return "no systemctl"
		}
		var parts []string
		for _, u := range []string{"rex.socket", "rex-resume-boot.service", "rex-resume-snapshot.timer", "rex-resume-shutdown.service"} {
			en, _ := exec.Command("systemctl", "--user", "is-enabled", u).Output()
			ac, _ := exec.Command("systemctl", "--user", "is-active", u).Output()
			parts = append(parts, fmt.Sprintf("%s=%s/%s",
				strings.TrimSuffix(strings.TrimSuffix(u, ".service"), ".timer"),
				strings.TrimSpace(string(en)),
				strings.TrimSpace(string(ac))))
		}
		if user := os.Getenv("USER"); user != "" {
			if out, err := exec.Command("loginctl", "show-user", user, "-p", "Linger", "--value").Output(); err == nil {
				parts = append(parts, "linger="+strings.TrimSpace(string(out)))
			}
		}
		return strings.Join(parts, " ")
	case "darwin":
		out, err := exec.Command("launchctl", "list", "com.francesco.rex-resume").CombinedOutput()
		if err != nil {
			return "launchd not loaded"
		}
		if strings.Contains(string(out), "com.francesco.rex-resume") {
			return "launchd loaded"
		}
		return "launchd unknown"
	default:
		return runtime.GOOS
	}
}
