from pathlib import Path
import queue
import signal
import subprocess
import sys
import time
import unittest

from codex_hook_upgrade import next_message, require_turn, review_selection, span_result, stop_process


class ReviewSelection(unittest.TestCase):
    def test_selects_native_trust_only_for_expected_fixture_hooks(self):
        screen = """Hooks need review
6 hooks are new or changed.
Hooks can run outside the sandbox after you trust them.
› 1. Review hooks
  2. Trust all and continue
  3. Continue without trusting (hooks won't run)
  enter confirm · esc skip"""
        self.assertEqual(review_selection(screen, 6), ("Down", "Enter"))
        self.assertIsNone(review_selection(screen, 5))
        self.assertIsNone(review_selection(screen.replace("› 1.", "  1."), 6))
        self.assertIsNone(review_selection(screen.replace("2. Trust", "2. Never trust"), 6))

    def test_tool_and_stop_must_both_finish_from_the_expected_install(self):
        manifest = Path("/private/session/0.11.0/hooks/hooks.json")
        post = {"eventName": "postToolUse", "status": "completed", "sourcePath": str(manifest)}
        stop = {**post, "eventName": "stop"}
        require_turn([post, stop], manifest)
        for failed in ([post], [post, stop, stop], [post, {**stop, "status": "failed"}],
                       [post, {**stop, "sourcePath": "/private/session/new/hooks/hooks.json"}]):
            with self.subTest(failed=failed), self.assertRaises(AssertionError):
                require_turn(failed, manifest)

    def test_an_unobserved_or_unrelated_failure_cannot_qualify_as_the_known_host_failure(self):
        source = Path("/fixture/hooks/hooks.json")
        failed = {"eventName": "stop", "sourcePath": str(source), "status": "failed",
                  "entries": [{"kind": "error", "text": "No such file or directory (os error 2)"}]}
        post = {**failed, "eventName": "postToolUse"}
        self.assertEqual(span_result([post, failed], source), "missing_original_cache")
        for unexpected in ([post], [post, failed, failed], [post, {**failed, "entries": []}]):
            with self.subTest(unexpected=unexpected), self.assertRaises(AssertionError):
                span_result(unexpected, source)

    def test_notification_backlog_cannot_extend_the_deadline(self):
        notifications = queue.Queue()
        notifications.put({"method": "thread/updated"})
        with self.assertRaises(TimeoutError):
            next_message(notifications, time.monotonic() - 1)

    def test_shutdown_reaps_a_process_that_ignores_termination(self):
        command = [sys.executable, "-u", "-c",
                   "import signal; signal.signal(signal.SIGTERM, signal.SIG_IGN); print('ready'); signal.pause()"]
        with subprocess.Popen(command, stdout=subprocess.PIPE, text=True) as process:
            try:
                self.assertEqual(process.stdout.readline().strip(), "ready")
                stop_process(process, .1)
                self.assertEqual(process.poll(), -signal.SIGKILL)
            finally:
                process.kill()


if __name__ == "__main__":
    unittest.main()
