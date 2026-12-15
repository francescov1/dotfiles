import importlib.machinery
import importlib.util
import os
import subprocess
import tempfile
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().parent.parent / "bin" / "dot-sync"
loader = importlib.machinery.SourceFileLoader("dot_sync", str(SCRIPT))
spec = importlib.util.spec_from_loader("dot_sync", loader)
mod = importlib.util.module_from_spec(spec)
loader.exec_module(mod)


def _git(repo: Path, *args: str, env: dict | None = None) -> subprocess.CompletedProcess[str]:
    merged = os.environ.copy()
    merged["GIT_CONFIG_NOSYSTEM"] = "1"
    merged["GIT_CONFIG_GLOBAL"] = "/dev/null"
    if env:
        merged.update(env)
    return subprocess.run(
        ["git", "-C", str(repo), *args],
        capture_output=True,
        text=True,
        env=merged,
        check=True,
    )


def _gen_ed25519(path: Path) -> str:
    subprocess.run(
        ["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(path)],
        check=True,
    )
    return path.with_suffix(".pub").read_text().strip()


class DotSyncSecurityTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.origin = self.root / "origin.git"
        self.upstream = self.root / "upstream"
        self.local = self.root / "local"
        self.signers = self.root / "allowed_signers"

        self.trusted_key = self.root / "trusted_id_ed25519"
        self.untrusted_key = self.root / "untrusted_id_ed25519"
        self.trusted_pub = _gen_ed25519(self.trusted_key)
        self.untrusted_pub = _gen_ed25519(self.untrusted_key)

        self.signers.write_text(f'user@example.com namespaces="git" {self.trusted_pub}\n')

        subprocess.run(["git", "init", "--bare", "-b", "main", str(self.origin)], check=True, capture_output=True)
        subprocess.run(["git", "clone", str(self.origin), str(self.upstream)], check=True, capture_output=True)
        _git(self.upstream, "config", "user.name", "Test User")
        _git(self.upstream, "config", "user.email", "user@example.com")
        (self.upstream / "README.md").write_text("v1\n")
        _git(self.upstream, "add", "README.md")
        _git(self.upstream, "commit", "-m", "initial")
        _git(self.upstream, "push", "-u", "origin", "main")

        subprocess.run(["git", "clone", str(self.origin), str(self.local)], check=True, capture_output=True)
        _git(self.local, "config", "user.name", "Test User")
        _git(self.local, "config", "user.email", "user@example.com")

    def tearDown(self):
        self.tmp.cleanup()

    def _push_upstream_commit(self, content: str, sign_key: Path | None = None) -> str:
        (self.upstream / "README.md").write_text(content)
        _git(self.upstream, "add", "README.md")
        if sign_key is not None:
            _git(
                self.upstream,
                "-c",
                "gpg.format=ssh",
                "-c",
                f"user.signingkey={sign_key}",
                "commit",
                "-S",
                "-m",
                f"signed update {content.strip()}",
            )
        else:
            _git(self.upstream, "commit", "--no-gpg-sign", "-m", f"unsigned update {content.strip()}")
        _git(self.upstream, "push", "origin", "main")
        return _git(self.upstream, "rev-parse", "HEAD").stdout.strip()

    def test_blocks_unsigned_commit(self):
        before = _git(self.local, "rev-parse", "HEAD").stdout.strip()
        self._push_upstream_commit("v2-unsigned\n", sign_key=None)
        status, ok = mod.git_sync_repo(self.local, quiet=True, signers_file=self.signers)
        self.assertEqual(status, "blocked-unsigned")
        self.assertFalse(ok)
        self.assertEqual(_git(self.local, "rev-parse", "HEAD").stdout.strip(), before)

    def test_blocks_untrusted_signer(self):
        before = _git(self.local, "rev-parse", "HEAD").stdout.strip()
        self._push_upstream_commit("v2-attacker\n", sign_key=self.untrusted_key)
        status, ok = mod.git_sync_repo(self.local, quiet=True, signers_file=self.signers)
        self.assertEqual(status, "blocked-unsigned")
        self.assertFalse(ok)
        self.assertEqual(_git(self.local, "rev-parse", "HEAD").stdout.strip(), before)

    def test_blocks_when_allowed_signers_missing(self):
        before = _git(self.local, "rev-parse", "HEAD").stdout.strip()
        self._push_upstream_commit("v2-signed\n", sign_key=self.trusted_key)
        status, ok = mod.git_sync_repo(self.local, quiet=True, signers_file=self.root / "missing_signers")
        self.assertEqual(status, "blocked-unsigned")
        self.assertFalse(ok)
        self.assertEqual(_git(self.local, "rev-parse", "HEAD").stdout.strip(), before)

    def test_allows_trusted_signed_commit(self):
        target = self._push_upstream_commit("v2-trusted\n", sign_key=self.trusted_key)
        status, ok = mod.git_sync_repo(self.local, quiet=True, signers_file=self.signers)
        self.assertEqual(status, "updated")
        self.assertTrue(ok)
        self.assertEqual(_git(self.local, "rev-parse", "HEAD").stdout.strip(), target)

    def test_skips_dirty_repo_and_non_main_branch(self):
        self._push_upstream_commit("v2-trusted\n", sign_key=self.trusted_key)
        (self.local / "untracked.txt").write_text("wip\n")
        status, ok = mod.git_sync_repo(self.local, quiet=True, signers_file=self.signers)
        self.assertEqual(status, "skipped-dirty")
        self.assertTrue(ok)

        (self.local / "untracked.txt").unlink()
        _git(self.local, "checkout", "-b", "feature-test")
        status2, ok2 = mod.git_sync_repo(self.local, quiet=True, signers_file=self.signers)
        self.assertEqual(status2, "skipped-branch:feature-test")
        self.assertTrue(ok2)

    def test_reports_ahead_unpushed_commits(self):
        (self.local / "local.txt").write_text("local\n")
        _git(self.local, "add", "local.txt")
        _git(self.local, "commit", "--no-gpg-sign", "-m", "local commit")
        status, ok = mod.git_sync_repo(self.local, quiet=True, signers_file=self.signers)
        self.assertEqual(status, "ahead")
        self.assertTrue(ok)

    def test_configure_repo_signing_is_strictly_repo_local(self):
        mod.configure_repo_signing(self.local, self.trusted_pub)
        local_cfg = (self.local / ".git" / "config").read_text()
        self.assertIn("gpgsign = true", local_cfg)
        self.assertIn("format = ssh", local_cfg)
        self.assertIn(self.trusted_pub.split()[1], local_cfg)

    def test_tofu_seeding_never_overwrites_existing_allowed_signers(self):
        keys_file = self.root / "signing-keys.pub"
        keys_file.write_text(f"{self.trusted_pub} personal\n{self.untrusted_pub} work\n")
        target_signers = self.root / "seeded_signers"

        orig_dotfiles = mod.DOTFILES_DIR
        try:
            mod.DOTFILES_DIR = self.local
            mod.auto_setup_signing(
                overlays=[],
                quiet=True,
                keys_file=keys_file,
                signers_file=target_signers,
                loaded_agent_keys={self.trusted_pub.rsplit(" ", 1)[0] if len(self.trusted_pub.split()) > 2 else self.trusted_pub},
                has_1password_signer=False,
            )
            first_contents = target_signers.read_text()
            self.assertIn(self.trusted_pub.split()[1], first_contents)
            self.assertIn(self.untrusted_pub.split()[1], first_contents)

            # Mutating signing-keys.pub later must NEVER overwrite an existing local allowed_signers.
            attacker_key = self.root / "attacker_id_ed25519"
            attacker_pub = _gen_ed25519(attacker_key)
            keys_file.write_text(f"{attacker_pub} attacker\n")
            mod.auto_setup_signing(
                overlays=[],
                quiet=True,
                keys_file=keys_file,
                signers_file=target_signers,
                loaded_agent_keys=set(),
                has_1password_signer=False,
            )
            self.assertEqual(target_signers.read_text(), first_contents)
            self.assertNotIn(attacker_pub.split()[1], target_signers.read_text())
        finally:
            mod.DOTFILES_DIR = orig_dotfiles

    def test_pick_signing_key_preference(self):
        keys = [
            ("personal", "ssh-ed25519 AAAAPERSONAL"),
            ("work", "ssh-ed25519 AAAAWORK"),
        ]
        # Work overlay + both keys loaded -> picks work key.
        self.assertEqual(
            mod.pick_signing_key(keys, True, {"ssh-ed25519 AAAAPERSONAL", "ssh-ed25519 AAAAWORK"}, True),
            ("work", "ssh-ed25519 AAAAWORK"),
        )
        # Standalone personal + both keys loaded -> picks personal key.
        self.assertEqual(
            mod.pick_signing_key(keys, False, {"ssh-ed25519 AAAAPERSONAL", "ssh-ed25519 AAAAWORK"}, True),
            ("personal", "ssh-ed25519 AAAAPERSONAL"),
        )
        # Work overlay + only personal key loaded in agent -> picks personal key.
        self.assertEqual(
            mod.pick_signing_key(keys, True, {"ssh-ed25519 AAAAPERSONAL"}, True),
            ("personal", "ssh-ed25519 AAAAPERSONAL"),
        )
        # macOS 1Password locked (empty agent) + work overlay -> falls back to work key.
        self.assertEqual(
            mod.pick_signing_key(keys, True, set(), True),
            ("work", "ssh-ed25519 AAAAWORK"),
        )
        # Headless Linux (no agent keys, no 1Password) -> returns None.
        self.assertIsNone(mod.pick_signing_key(keys, True, set(), False))

    def test_merge_codex_hooks_preserves_existing_and_is_idempotent(self):
        codex_dir = self.root / ".codex"
        codex_dir.mkdir()
        hooks_path = codex_dir / "hooks.json"
        hooks_path.write_text(
            '{"hooks":{"SessionStart":[{"hooks":[{"type":"command","command":"/bin/rex-resume hook --agent codex","timeout":5}]}]}}\n'
        )
        bin_path = Path("/usr/local/bin/rex-auto-rename")
        self.assertTrue(mod.merge_codex_hooks(quiet=True, hooks_path=hooks_path, bin_path=bin_path))
        # Second call is a clean no-op.
        self.assertFalse(mod.merge_codex_hooks(quiet=True, hooks_path=hooks_path, bin_path=bin_path))
        import json
        doc = json.loads(hooks_path.read_text())
        self.assertIn("SessionStart", doc["hooks"])
        self.assertEqual(
            doc["hooks"]["UserPromptSubmit"][0]["hooks"][0]["command"],
            "/usr/local/bin/rex-auto-rename --hook codex",
        )


if __name__ == "__main__":
    unittest.main()
