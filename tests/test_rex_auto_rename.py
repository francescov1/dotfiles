import importlib.machinery
import importlib.util
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().parent.parent / "bin" / "rex-auto-rename"
loader = importlib.machinery.SourceFileLoader("rex_auto_rename", str(SCRIPT))
spec = importlib.util.spec_from_loader("rex_auto_rename", loader)
mod = importlib.util.module_from_spec(spec)
loader.exec_module(mod)


class RexAutoRenameTests(unittest.TestCase):
    def test_is_default_label(self):
        self.assertTrue(mod.is_default_label("", "/home/francesco/Projects/monorepo"))
        self.assertTrue(mod.is_default_label("shell", "/tmp"))
        self.assertTrue(mod.is_default_label("Window 3", "/tmp"))
        self.assertTrue(mod.is_default_label("Window 92be237a", "/tmp"))
        self.assertTrue(mod.is_default_label("Window d8875c4b", "/tmp"))
        self.assertTrue(mod.is_default_label("Antigravity", "/tmp"))
        self.assertTrue(mod.is_default_label("Claude Code", "/tmp"))
        self.assertTrue(mod.is_default_label("Codex", "/tmp"))
        self.assertTrue(mod.is_default_label("backend", "/home/francesco/Projects/app/backend"))
        self.assertFalse(mod.is_default_label("Agents Md review", "/home/francesco"))
        self.assertFalse(mod.is_default_label("autoscaler-audit", "/home/francesco/Projects/app"))

    def test_ensure_unique_title_avoids_conflicts(self):
        existing = ["autoscaler-audit", "Pre-Emption Protection", "subhop"]
        self.assertEqual(mod.ensure_unique_title("cache errors", existing), "cache errors")
        self.assertEqual(mod.ensure_unique_title("Autoscaler Audit", existing), "autoscaler audit 2")
        self.assertEqual(
            mod.ensure_unique_title("pre-emption-protection", existing),
            "pre-emption-protection 2",
        )
        self.assertEqual(
            mod.ensure_unique_title("subhop", ["subhop", "subhop 2"]),
            "subhop 3",
        )

    def test_fallback_title(self):
        self.assertEqual(
            mod.fallback_title("/dev-loop fix elixir routing kv cache bug in prod"),
            "fix elixir routing",
        )
        self.assertEqual(
            mod.fallback_title("can u please check https://github.com/foo/bar/pull/123 cache errors"),
            "check cache errors",
        )

    def test_find_window_for_block(self):
        data = {
            "windows": [
                {
                    "window_id": "window:1",
                    "label": "autoscaler-audit",
                    "layers": [{"blocks": [{"block_id": "block:a"}]}],
                },
                {
                    "window_id": "window:2",
                    "label": "shell",
                    "layers": [{"blocks": [{"block_id": "block:b"}, {"block_id": "block:c"}]}],
                },
            ]
        }
        wid, label, others = mod.find_window_for_block(data, "block:c")
        self.assertEqual(wid, "window:2")
        self.assertEqual(label, "shell")
        self.assertEqual(others, ["autoscaler-audit"])

    def test_extract_prompt_and_cwd(self):
        p, cwd = mod.extract_prompt_and_cwd(
            "agy", {"invocationNum": 0, "lastUserInput": "fix prefill cache bug", "cwd": "/repo"}
        )
        self.assertEqual(p, "fix prefill cache bug")
        self.assertEqual(cwd, "/repo")

        p2, _ = mod.extract_prompt_and_cwd(
            "agy", {"invocationNum": 2, "lastUserInput": "fix prefill cache bug", "cwd": "/repo"}
        )
        self.assertEqual(p2, "fix prefill cache bug")

        p3, _ = mod.extract_prompt_and_cwd("claude", {"prompt": "audit fleet margins", "cwd": "/repo"})
        self.assertEqual(p3, "audit fleet margins")

        p4, cwd4 = mod.extract_prompt_and_cwd("codex", {"prompt": "fix ENG-420 routing bug", "cwd": "/repo"})
        self.assertEqual(p4, "fix ENG-420 routing bug")
        self.assertEqual(cwd4, "/repo")

    def test_extract_ticket_id(self):
        self.assertEqual(
            mod.extract_ticket_id("work on https://linear.app/acme/issue/ENG-2354/fix-routing"),
            "eng-2354",
        )
        self.assertEqual(
            mod.extract_ticket_id("fix routing bug", branch="francesco/eng-8734-cache-fix"),
            "eng-8734",
        )
        # Prompt ticket takes precedence over current branch ticket.
        self.assertEqual(
            mod.extract_ticket_id("switch to ENG-9001 prefill bug", branch="francesco/eng-1111-old"),
            "eng-9001",
        )
        # Ignore common non-ticket hyphenated tokens like sha-256 / utf-16 / iso-8601.
        self.assertIsNone(
            mod.extract_ticket_id("check sha-256 and utf-16 iso-8601 parsing", branch="development")
        )

    def test_format_with_ticket_and_dedup(self):
        self.assertEqual(
            mod.format_with_ticket("routing cache bug", "eng-2354"),
            "eng-2354-routing-cache-bug",
        )
        # Strips duplicated ticket ID if LLM or fallback echoed it.
        self.assertEqual(
            mod.format_with_ticket("ENG-2354 routing fix", "eng-2354"),
            "eng-2354-routing-fix",
        )
        # Respects max length cleanly on hyphen boundaries.
        long_title = mod.format_with_ticket("superlongcomponent anotherlongword extraword", "eng-2354")
        self.assertTrue(long_title.startswith("eng-2354-"))
        self.assertLessEqual(len(long_title), 36)
        # Fallback strips ticket from prompt so it isn't repeated.
        fb = mod.fallback_title("fix ENG-2354 elixir routing bug", ticket_id="eng-2354")
        self.assertEqual(mod.format_with_ticket(fb, "eng-2354"), "eng-2354-fix-elixir-routing")
        # Unique-title dedup still prevents conflicts on ticket-prefixed tabs.
        self.assertEqual(
            mod.ensure_unique_title("eng-2354-routing-fix", ["eng-2354-routing-fix"]),
            "eng-2354-routing-fix 2",
        )


if __name__ == "__main__":
    unittest.main()
