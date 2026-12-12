"""Ledger chain, verify, replay determinism, show/status."""
import json
import os
import shutil

from util import Case, run

V1 = ("<html><body><main><p>Alpha line one.</p>"
      "<p>Beta line two.</p></main></body></html>")
V2 = V1.replace("Alpha line one.", "Alpha line one, revised.")


class ChainAndRecords(Case):

    def test_record_fields_and_chain(self):
        self.page("p1")
        self.inbox("p1", V1)
        self.assertEqual(self.write("2026-12-08T09:00:00Z").returncode, 0)
        records = self.ledger_records()
        self.assertEqual(len(records), 1)
        rec = records[0]
        self.assertEqual(rec["page_id"], "p1")
        self.assertEqual(rec["seq"], 1)
        self.assertEqual(rec["verdict"], "NEW")
        self.assertEqual(rec["checked_at"], "2026-12-08T09:00:00Z")
        self.assertEqual(rec["archive"], "snapshots/p1/001.html")
        self.assertEqual(rec["inbox"], "p1.html")
        self.assertIsNone(rec["prev_text_sha256"])
        self.assertEqual(len(rec["chain"]), 64)
        self.assertEqual(len(rec["raw_sha256"]), 64)
        self.assertEqual(len(rec["text_sha256"]), 64)
        self.assertEqual(rec["lines"], 2)

    def test_prev_link_on_second_record(self):
        self.page("p1")
        self.inbox("p1", V1)
        self.write("2026-12-08T09:00:00Z")
        self.inbox("p1", V2)
        self.write("2026-12-10T09:00:00Z")
        first, second = self.ledger_records()
        self.assertEqual(second["seq"], 2)
        self.assertEqual(second["prev_text_sha256"], first["text_sha256"])
        self.assertEqual(second["verdict"], "CHANGED")

    def test_inbox_consumed_by_write(self):
        self.page("p1")
        self.inbox("p1", V1)
        self.write("2026-12-08T09:00:00Z")
        self.assertFalse(os.path.exists(
            os.path.join(self.home, "inbox", "p1.html")))
        self.assertTrue(os.path.exists(self.archive("p1", 1)))

    def test_verify_clean_home(self):
        self.page("p1")
        self.inbox("p1", V1)
        self.write("2026-12-08T09:00:00Z")
        result = run("verify", self.home)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("chain intact", result.stdout)

    def test_tampered_ledger_refused(self):
        self.page("p1")
        self.inbox("p1", V1)
        self.write("2026-12-08T09:00:00Z")
        path = self.ledger_path()
        with open(path, encoding="utf-8") as fh:
            content = fh.read()
        # flip one character inside the text hash region
        tampered = content.replace('"lines":2', '"lines":3')
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(tampered)
        result = run("check", self.home, "--checked-at",
                    "2026-12-10T09:00:00Z")
        self.assertEqual(result.returncode, 3)
        self.assertIn("chain broken", result.stderr)
        result = run("verify", self.home)
        self.assertEqual(result.returncode, 3)

    def test_edited_archive_detected_by_verify(self):
        self.page("p1")
        self.inbox("p1", V1)
        self.write("2026-12-08T09:00:00Z")
        with open(self.archive("p1", 1), "a", encoding="utf-8") as fh:
            fh.write(" post-hoc edit")
        result = run("verify", self.home)
        self.assertEqual(result.returncode, 3)
        self.assertIn("content hash mismatch", result.stderr)

    def test_missing_archive_detected_by_verify(self):
        self.page("p1")
        self.inbox("p1", V1)
        self.write("2026-12-08T09:00:00Z")
        os.remove(self.archive("p1", 1))
        result = run("verify", self.home)
        self.assertEqual(result.returncode, 3)
        self.assertIn("referenced by ledger but missing", result.stderr)

    def test_orphan_archive_reported(self):
        self.page("p1")
        self.inbox("p1", V1)
        self.write("2026-12-08T09:00:00Z")
        with open(self.archive("p1", 99) + ".html", "w",
                  encoding="utf-8") as fh:
            fh.write("<p>stray</p>")
        # snapshots/p1/099.html style path: create via seq 99 naming
        os.rename(self.archive("p1", 99) + ".html", self.archive("p1", 99))
        result = run("verify", self.home)
        self.assertEqual(result.returncode, 2)
        self.assertIn("ORPHAN-101", result.stdout)

    def test_malformed_ledger_line_refused(self):
        self.page("p1")
        with open(self.ledger_path(), "w", encoding="utf-8") as fh:
            fh.write("not json\n")
        result = run("check", self.home)
        self.assertEqual(result.returncode, 3)
        self.assertIn("LEDGER-101", result.stderr)


class ReplayDeterminism(Case):

    def replay(self, tag):
        """Build a two-run watch home from scratch; returns home path."""
        home = os.path.join(self.dir, f"replay-home-{tag}")
        self.assertEqual(run("init", home).returncode, 0)
        with open(os.path.join(home, "watchlist.json"), "w",
                  encoding="utf-8") as fh:
            json.dump({"pages": [{"id": "p1"}]}, fh)
        for stamp, page in (("2026-12-08T09:00:00Z", V1),
                            ("2026-12-10T09:00:00Z", V2)):
            with open(os.path.join(home, "inbox", "p1.html"), "w",
                      encoding="utf-8") as fh:
                fh.write(page)
            result = run("check", home, "--checked-at", stamp, "--write")
            self.assertIn(result.returncode, (0, 2))
        return home

    def test_byte_identical_replay(self):
        first = self.replay("a")
        with open(os.path.join(first, "ledger.jsonl"), "rb") as fh:
            ledger_a = fh.read()
        with open(os.path.join(
            first, "digests", "20261210T090000Z-digest.md"), "rb") as fh:
            digest_a = fh.read()
        second = self.replay("b")
        with open(os.path.join(second, "ledger.jsonl"), "rb") as fh:
            ledger_b = fh.read()
        with open(os.path.join(
            second, "digests", "20261210T090000Z-digest.md"), "rb") as fh:
            digest_b = fh.read()
        self.assertEqual(ledger_a, ledger_b)
        self.assertEqual(digest_a, digest_b)

    def test_digest_collision_refused(self):
        self.page("p1")
        self.inbox("p1", V1)
        self.assertEqual(self.write("2026-12-08T09:00:00Z").returncode, 0)
        self.inbox("p1", V1)
        result = self.write("2026-12-08T09:00:00Z")
        self.assertEqual(result.returncode, 3)
        self.assertIn("digest already exists", result.stderr)
        # and nothing was half-written: only one record, one digest
        self.assertEqual(len(self.ledger_records()), 1)
        self.assertEqual(len(os.listdir(
            os.path.join(self.home, "digests"))), 1)


class ShowAndStatus(Case):

    def test_status_tables(self):
        self.page("p1")
        self.inbox("p1", V1)
        self.write("2026-12-08T09:00:00Z")
        result = run("status", self.home)
        self.assertIn("| p1 | 1 | 2026-12-08T09:00:00Z | NEW | - |",
                      result.stdout)

    def test_status_reports_unknown_inbox_file(self):
        self.page("p1")
        with open(os.path.join(self.home, "inbox", "WRONG-Name.txt"),
                  "w", encoding="utf-8") as fh:
            fh.write("junk")
        result = run("status", self.home)
        self.assertIn("UNKNOWN-101", result.stdout)

    def test_status_reports_ledger_orphan_page(self):
        self.page("p1")
        self.inbox("p1", V1)
        self.write("2026-12-08T09:00:00Z")
        self.watchlist([{"id": "p2"}])
        result = run("status", self.home)
        self.assertIn("ORPHAN-101", result.stdout)

    def test_show_history_table(self):
        self.page("p1")
        self.inbox("p1", V1)
        self.write("2026-12-08T09:00:00Z")
        self.inbox("p1", V2)
        self.write("2026-12-10T09:00:00Z")
        result = run("show", self.home, "p1")
        self.assertIn("| 1 | 2026-12-08T09:00:00Z | NEW |", result.stdout)
        self.assertIn("| 2 | 2026-12-10T09:00:00Z | CHANGED |",
                      result.stdout)

    def test_show_diff_between_seqs(self):
        self.page("p1")
        self.inbox("p1", V1)
        self.write("2026-12-08T09:00:00Z")
        self.inbox("p1", V2)
        self.write("2026-12-10T09:00:00Z")
        result = run("show", self.home, "p1", "--diff", "1", "2")
        self.assertIn("diff: seq 1 -> seq 2", result.stdout)
        self.assertIn("Alpha line one.", result.stdout)
        self.assertIn("Alpha line one, revised.", result.stdout)

    def test_show_unknown_page_refused(self):
        self.page("p1")
        result = run("show", self.home, "nope")
        self.assertEqual(result.returncode, 3)

    def test_show_bad_seq_pair_refused(self):
        self.page("p1")
        self.inbox("p1", V1)
        self.write("2026-12-08T09:00:00Z")
        result = run("show", self.home, "p1", "--diff", "1", "9")
        self.assertEqual(result.returncode, 3)


if __name__ == "__main__":
    import unittest
    unittest.main()
