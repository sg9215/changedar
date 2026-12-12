"""CLI surface: init, version, usage errors, filters, timestamps."""
import os

from util import Case, run


class Init(Case):

    def test_init_creates_skeleton(self):
        home = os.path.join(self.dir, "fresh")
        result = run("init", home)
        self.assertEqual(result.returncode, 0)
        for rel in ("watchlist.json", "ledger.jsonl", "inbox",
                    "snapshots", "digests"):
            self.assertTrue(os.path.exists(os.path.join(home, rel)))
        with open(os.path.join(home, "ledger.jsonl"), "rb") as fh:
            self.assertEqual(fh.read(), b"")

    def test_init_refuses_to_reinitialize(self):
        result = run("init", self.home)
        self.assertEqual(result.returncode, 3)
        self.assertIn("already initialized", result.stderr)

    def test_init_refuses_file_path(self):
        path = os.path.join(self.dir, "afile")
        with open(path, "w", encoding="utf-8") as fh:
            fh.write("x")
        self.assertEqual(run("init", path).returncode, 3)

    def test_check_without_watchlist_refused(self):
        home = os.path.join(self.dir, "empty")
        os.makedirs(home)
        os.makedirs(os.path.join(home, "inbox"))
        os.makedirs(os.path.join(home, "snapshots"))
        os.makedirs(os.path.join(home, "digests"))
        result = run("check", home)
        self.assertEqual(result.returncode, 3)
        self.assertIn("watchlist not found", result.stderr)


class Usage(Case):

    def test_version(self):
        result = run("--version")
        self.assertEqual(result.returncode, 0)
        self.assertEqual(result.stdout.strip(), "changedar 1.0.0")

    def test_no_arguments_is_usage(self):
        result = run()
        self.assertEqual(result.returncode, 4)

    def test_unknown_command_is_usage(self):
        result = run("teleport", self.home)
        self.assertEqual(result.returncode, 4)

    def test_missing_home_argument_is_usage(self):
        result = run("check")
        self.assertEqual(result.returncode, 4)

    def test_bad_checked_at_format_refused(self):
        self.page("p1")
        for bad in ("2026-12-08", "2026-12-08 09:00:00", "not-a-time",
                    "2026-12-08T09:00Z", "2026-12-08T09:00:00+05:30"):
            with self.subTest(bad=bad):
                result = self.check(at=bad)
                self.assertEqual(result.returncode, 3)
                self.assertIn("--checked-at", result.stderr)

    def test_impossible_date_refused(self):
        self.page("p1")
        result = self.check(at="2026-13-45T99:99:99Z")
        self.assertEqual(result.returncode, 3)
        self.assertIn("not a real UTC date", result.stderr)


class PagesFilter(Case):

    def two_pages(self):
        self.watchlist([{"id": "one"}, {"id": "two"}])
        for pid in ("one", "two"):
            self.inbox(pid, f"<html><body><main><p>Content of {pid}."
                            f"</p></main></body></html>")

    def test_filter_limits_digest(self):
        self.two_pages()
        result = self.check(extra=("--pages", "one"))
        self.assertIn("## one - NEW", result.stdout)
        self.assertNotIn("## two -", result.stdout)
        self.assertIn("pages: 1 listed", result.stdout)

    def test_unknown_filter_id_refused(self):
        self.two_pages()
        result = self.check(extra=("--pages", "three"))
        self.assertEqual(result.returncode, 3)
        self.assertIn("not in the watchlist", result.stderr)

    def test_unfiltered_shows_all(self):
        self.two_pages()
        result = self.check()
        self.assertIn("## one - NEW", result.stdout)
        self.assertIn("## two - NEW", result.stdout)


class DryRunVsWrite(Case):

    def test_dry_run_writes_nothing(self):
        self.page("p1")
        self.inbox("p1", "<p>Some content line here.</p>")
        result = self.check()
        self.assertIn("mode: dry run", result.stdout)
        self.assertEqual(len(self.ledger_records()), 0)
        self.assertTrue(os.path.exists(
            os.path.join(self.home, "inbox", "p1.html")))
        self.assertEqual(os.listdir(
            os.path.join(self.home, "digests")), [])

    def test_write_reports_digest_path(self):
        self.page("p1")
        self.inbox("p1", "<p>Some content line here.</p>")
        result = self.write("2026-12-08T09:00:00Z")
        self.assertIn("digest:", result.stdout)
        self.assertTrue(os.path.exists(self.digest_path(
            "2026-12-08T09:00:00Z")))

    def test_digest_filename_from_stamp(self):
        self.page("p1")
        self.inbox("p1", "<p>Some content line here.</p>")
        self.write("2026-12-08T09:00:00Z")
        self.assertTrue(os.path.exists(os.path.join(
            self.home, "digests", "20261208T090000Z-digest.md")))


class ExitCodes(Case):

    def test_clean_run_exits_zero(self):
        self.page("p1")
        self.inbox("p1", "<p>Some content line here.</p>")
        self.assertEqual(self.check().returncode, 0)

    def test_findings_exit_two(self):
        self.page("p1")
        self.inbox("p1", "<p>email us at sales@vendor.example</p>")
        self.assertEqual(self.check().returncode, 2)

    def test_write_with_findings_exits_two_and_persists(self):
        self.page("p1")
        self.inbox("p1", "<p>email us at sales@vendor.example</p>")
        result = self.write("2026-12-08T09:00:00Z")
        self.assertEqual(result.returncode, 2)
        self.assertEqual(len(self.ledger_records()), 1)


if __name__ == "__main__":
    import unittest
    unittest.main()
