"""Verdicts, hunks, noise suppression, markup churn, watch expressions."""
import os

from util import Case


V1 = ("<html><head><title>t</title></head><body><nav>Home Pricing</nav>"
      "<main><h1>ACME Cloud pricing</h1>"
      "<p>Simple plans for every team.</p>"
      "<h2>Pro plan</h2><p>Pro plan costs $39 per seat, billed monthly.</p>"
      "<h2>Team plan</h2><p>Team plan costs $19 per seat, billed monthly.</p>"
      "</main><footer>© 2026 ACME Inc.</footer></body></html>")


class Verdicts(Case):

    def test_new_baseline(self):
        self.page("acme")
        self.inbox("acme", V1)
        result = self.check()
        self.assertIn("## acme - NEW", result.stdout)
        self.assertIn("baseline captured", result.stdout)
        self.assertEqual(result.returncode, 0)

    def test_changed_quotes_both_sides(self):
        self.page("acme")
        self.inbox("acme", V1)
        self.assertEqual(self.write("2026-12-08T09:00:00Z").returncode, 0)
        v2 = V1.replace("$39", "$29")
        self.inbox("acme", v2)
        result = self.check(at="2026-12-10T09:00:00Z")
        self.assertIn("## acme - CHANGED", result.stdout)
        self.assertIn("Pro plan costs $39 per seat", result.stdout)
        self.assertIn("Pro plan costs $29 per seat", result.stdout)
        self.assertEqual(result.returncode, 0)

    def test_unchanged_when_identical(self):
        self.page("acme")
        self.inbox("acme", V1)
        self.write("2026-12-08T09:00:00Z")
        self.inbox("acme", V1)
        result = self.check(at="2026-12-10T09:00:00Z")
        self.assertIn("## acme - UNCHANGED", result.stdout)
        self.assertNotIn("Change evidence", result.stdout)
        self.assertEqual(result.returncode, 0)

    def test_markup_churn_note_when_raw_differs_text_same(self):
        self.page("acme")
        self.inbox("acme", V1)
        self.write("2026-12-08T09:00:00Z")
        v2 = V1.replace("<nav>Home Pricing</nav>",
                        "<nav>Home Pricing Careers</nav>")
        self.inbox("acme", v2)
        result = self.check(at="2026-12-10T09:00:00Z")
        self.assertIn("## acme - UNCHANGED", result.stdout)
        self.assertIn("markup/rendering churn", result.stdout)
        self.assertEqual(result.returncode, 0)

    def test_noise_only_change_suppressed(self):
        self.page("acme", ignore=["^Last updated.*"])
        self.inbox("acme", V1)
        self.write("2026-12-08T09:00:00Z")
        v2 = V1.replace("<p>Simple plans for every team.</p>",
                        "<p>Simple plans for every team.</p>"
                        "<p>Last updated 2026-12-10</p>")
        self.inbox("acme", v2)
        result = self.check(at="2026-12-10T09:00:00Z")
        self.assertIn("## acme - UNCHANGED", result.stdout)
        self.assertIn("noise-only change suppressed: 1 changed line",
                      result.stdout)
        self.assertEqual(result.returncode, 0)

    def test_partial_noise_still_changed(self):
        # noise insert separated from the price change by > 2 lines,
        # so they stay separate hunks: the noise hunk is suppressed,
        # the real hunk is kept and quoted
        v1 = ("<html><body><main><h1>ACME Cloud pricing</h1>"
              "<p>Simple plans for every team.</p>"
              "<h2>Pro plan</h2>"
              "<p>Pro plan costs $39 per seat, billed monthly.</p>"
              "<p>All plans include email support.</p>"
              "<p>Trailing stable line one.</p>"
              "<p>Trailing stable line two.</p>"
              "</main></body></html>")
        self.page("acme", ignore=["^Last updated.*"])
        self.inbox("acme", v1)
        self.write("2026-12-08T09:00:00Z")
        v2 = (v1.replace("$39", "$29")
              .replace("<p>Trailing stable line two.</p>",
                       "<p>Trailing stable line two.</p>"
                       "<p>Last updated 2026-12-10</p>"))
        self.inbox("acme", v2)
        result = self.check(at="2026-12-10T09:00:00Z")
        self.assertIn("## acme - CHANGED", result.stdout)
        self.assertIn("1 noise hunk(s) suppressed", result.stdout)
        self.assertIn("$39", result.stdout)
        self.assertIn("$29", result.stdout)

    def test_gone_when_all_boilerplate(self):
        self.page("acme")
        self.inbox("acme", V1)
        self.write("2026-12-08T09:00:00Z")
        self.inbox("acme", "<html><body><nav>menu</nav>"
                           "<footer>© 2026</footer></body></html>")
        result = self.check(at="2026-12-10T09:00:00Z")
        self.assertIn("## acme - GONE", result.stdout)
        self.assertIn("GONE-101", result.stdout)
        self.assertEqual(result.returncode, 2)

    def test_skipped_when_no_inbox_file(self):
        self.page("acme")
        self.inbox("acme", V1)
        self.write("2026-12-08T09:00:00Z")
        result = self.check(at="2026-12-10T09:00:00Z")
        self.assertIn("## acme - SKIPPED", result.stdout)
        self.assertIn("no snapshot in inbox this run", result.stdout)
        records = self.ledger_records()
        self.assertEqual(len(records), 1)      # nothing new appended
        self.assertEqual(result.returncode, 0)

    def test_error_when_prior_archive_missing(self):
        self.page("acme")
        self.inbox("acme", V1)
        self.write("2026-12-08T09:00:00Z")
        os.remove(self.archive("acme", 1))
        self.inbox("acme", V1.replace("$39", "$29"))
        result = self.check(at="2026-12-10T09:00:00Z")
        self.assertIn("## acme - ERROR", result.stdout)
        self.assertIn("ARCH-101", result.stdout)
        self.assertEqual(result.returncode, 2)


class Hunks(Case):

    def test_insert_quoted_with_context(self):
        self.page("acme")
        self.inbox("acme", V1)
        self.write("2026-12-08T09:00:00Z")
        v2 = V1.replace("</main>",
                        "<p>Brand new paragraph appears here.</p></main>")
        self.inbox("acme", v2)
        result = self.check(at="2026-12-10T09:00:00Z")
        self.assertIn("Brand new paragraph appears here.", result.stdout)
        # the unchanged neighbor is quoted as context on both sides
        self.assertIn("Team plan", result.stdout)
        # hunk header present
        self.assertRegex(result.stdout, r"hunk 1/1 \(around new line \d+\)")

    def test_insert_at_document_start(self):
        self.page("acme")
        self.inbox("acme", V1)
        self.write("2026-12-08T09:00:00Z")
        v2 = V1.replace("<main><h1>ACME Cloud pricing</h1>",
                        "<main><h1>ACME Cloud pricing</h1>"
                        "<p>Prepended brand new line.</p>")
        self.inbox("acme", v2)
        result = self.check(at="2026-12-10T09:00:00Z")
        self.assertIn("Prepended brand new line.", result.stdout)
        self.assertIn("## acme - CHANGED", result.stdout)

    def test_delete_quoted_with_context(self):
        self.page("acme")
        self.inbox("acme", V1)
        self.write("2026-12-08T09:00:00Z")
        v2 = V1.replace("<p>Simple plans for every team.</p>", "")
        self.inbox("acme", v2)
        result = self.check(at="2026-12-10T09:00:00Z")
        # removed line appears verbatim in the before section
        self.assertIn("Simple plans for every team.", result.stdout)
        after_section = result.stdout.split("  after:")[-1]
        self.assertNotIn("Simple plans", after_section)

    def test_hunk_cap_in_digest(self):
        # changes separated by 3 stable lines (gap > 2) stay separate
        # hunks; 15 of them exceed the 10-hunk digest cap
        self.page("acme")
        stable = "".join(f"<p>Stable {c} {i}</p>" for i in range(1, 16)
                         for c in ("A", "B", "C"))
        v1 = f"<html><body><main>{stable}</main></body></html>"
        self.inbox("acme", v1)
        self.write("2026-12-08T09:00:00Z")
        adds = "".join(f"<p>Added paragraph number {i}.</p>"
                        for i in range(1, 16))
        parts = []
        for i in range(1, 16):
            for c in ("A", "B", "C"):
                parts.append(f"<p>Stable {c} {i}</p>")
            parts.append(f"<p>Added paragraph number {i}.</p>")
        v2 = f"<html><body><main>{''.join(parts)}</main></body></html>"
        self.inbox("acme", v2)
        result = self.check(at="2026-12-10T09:00:00Z")
        self.assertIn("more hunk(s) not shown", result.stdout)
        self.assertEqual(result.stdout.count("hunk "), 10)

    def test_context_lines_around_change(self):
        self.page("acme")
        self.inbox("acme", V1)
        self.write("2026-12-08T09:00:00Z")
        self.inbox("acme", V1.replace("$39", "$29"))
        result = self.check(at="2026-12-10T09:00:00Z")
        # the hunk quotes the h2 above the changed paragraph as context
        self.assertIn("Pro plan", result.stdout)


class WatchExpressions(Case):

    def watch(self):
        return {"watch": [{"label": "Pro price", "pattern": r"\$\d+"}]}

    def test_baseline_values_on_new(self):
        self.page("acme", **self.watch())
        self.inbox("acme", V1)
        result = self.check()
        self.assertIn("- Pro price: $39, $19 (baseline)", result.stdout)

    def test_value_transition_on_change(self):
        self.page("acme", **self.watch())
        self.inbox("acme", V1)
        self.write("2026-12-08T09:00:00Z")
        self.inbox("acme", V1.replace("$39", "$29"))
        result = self.check(at="2026-12-10T09:00:00Z")
        self.assertIn("- Pro price: $39, $19 -> $29, $19", result.stdout)

    def test_unchanged_reports_values(self):
        self.page("acme", **self.watch())
        self.inbox("acme", V1)
        self.write("2026-12-08T09:00:00Z")
        self.inbox("acme", V1)
        result = self.check(at="2026-12-10T09:00:00Z")
        self.assertIn("- Pro price: $39, $19 (unchanged)", result.stdout)

    def test_appeared_and_gone_values(self):
        self.page("acme", watch=[{"label": "Version",
                                  "pattern": r"v\d+\.\d+"}])
        self.inbox("acme", V1)
        self.write("2026-12-08T09:00:00Z")
        v2 = V1.replace("<h1>ACME Cloud pricing</h1>",
                         "<h1>ACME Cloud pricing v2.1</h1>")
        self.inbox("acme", v2)
        result = self.check(at="2026-12-10T09:00:00Z")
        self.assertIn("- Version: (nothing) -> v2.1", result.stdout)
        # and back down to nothing
        self.write("2026-12-10T09:00:00Z")
        self.inbox("acme", V1)
        result = self.check(at="2026-12-12T09:00:00Z")
        self.assertIn("- Version: v2.1 -> (nothing)", result.stdout)

    def test_stale_expression_flagged(self):
        self.page("acme", watch=[{"label": "NDA clause",
                                  "pattern": "NDA"}])
        self.inbox("acme", V1)
        result = self.check()
        self.assertIn("stale expression - WX-101", result.stdout)
        self.assertEqual(result.returncode, 2)

    def test_version_like_pattern_tracks_changelog(self):
        self.page("log", watch=[{"label": "Latest",
                                 "pattern": r"\d+\.\d+\.\d+"}])
        v1 = ("<html><body><main><h1>Framework docs</h1>"
              "<p>1.4.2 fixed memory leak in router</p>"
              "<p>1.4.1 improved cold start</p></main></body></html>")
        self.inbox("log", v1)
        self.write("2026-12-08T09:00:00Z")
        v2 = v1.replace("<h1>Framework docs</h1>",
                        "<h1>Framework docs</h1>"
                        "<p>1.5.0 new streaming renderer, breaking API changes</p>")
        self.inbox("log", v2)
        result = self.check(at="2026-12-10T09:00:00Z")
        self.assertIn("- Latest: 1.4.2, 1.4.1 -> 1.5.0, 1.4.2, 1.4.1",
                      result.stdout)
        self.assertIn("1.5.0 new streaming renderer", result.stdout)

    def test_watch_skipped_on_gone(self):
        self.page("acme", **self.watch())
        self.inbox("acme", V1)
        self.write("2026-12-08T09:00:00Z")
        self.inbox("acme", "<html><body><nav>menu</nav></body></html>")
        result = self.check(at="2026-12-10T09:00:00Z")
        self.assertNotIn("### Watch expressions", result.stdout)


if __name__ == "__main__":
    import unittest
    unittest.main()
