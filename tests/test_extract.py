"""Extraction rules: boilerplate zones, structure, normalization, caps."""
import os

from util import Case, run, REPO

import sys
sys.path.insert(0, REPO)
import changedar as engine  # noqa: E402


PAGE_BODY = """
<main>
<h1>{h1}</h1>
<p>{p1}</p>
</main>
"""


def html(body):
    return f"<html><head><title>t</title></head><body>{body}</body></html>"


class Boilerplate(Case):

    def test_nav_header_footer_aside_dropped(self):
        body = ("<nav>Home Pricing Blog</nav>"
                "<header>Site Banner</header>"
                "<main><p>Real content here.</p></main>"
                "<aside>Related links</aside>"
                "<footer>© 2026 Vendor Inc. All rights reserved.</footer>")
        self.page("p1")
        self.inbox("p1", html(body))
        raw, lines, notes = engine.extract_page(
            os.path.join(self.home, "inbox", "p1.html"), "p1")
        self.assertEqual(lines, ["Real content here."])

    def test_head_title_and_metadata_dropped(self):
        self.page("p1")
        self.inbox("p1", "<html><head><title>SEO title churn</title>"
                         "<meta name=\"x\" content=\"y\"></head>"
                         "<body><main><p>Content line.</p></main></body>"
                         "</html>")
        _, lines, _ = engine.extract_page(
            os.path.join(self.home, "inbox", "p1.html"), "p1")
        self.assertEqual(lines, ["Content line."])

    def test_script_style_noscript_template_dropped(self):
        body = ("<script>var x = 1; tracking()</script>"
                "<style>.a { color: red; }</style>"
                "<noscript>Enable JS</noscript>"
                "<template><span>x</span></template>"
                "<main><p>Visible line.</p></main>")
        self.page("p1")
        self.inbox("p1", html(body))
        _, lines, _ = engine.extract_page(
            os.path.join(self.home, "inbox", "p1.html"), "p1")
        self.assertEqual(lines, ["Visible line."])


class Structure(Case):

    def test_block_tags_flush_lines(self):
        body = ("<main><h1>Title one</h1><p>Para one.</p>"
                "<ul><li>Item one</li><li>Item two</li></ul></main>")
        self.page("p1")
        self.inbox("p1", html(body))
        _, lines, _ = engine.extract_page(
            os.path.join(self.home, "inbox", "p1.html"), "p1")
        self.assertEqual(lines, ["Title one", "Para one.",
                                 "Item one", "Item two"])

    def test_br_flushes(self):
        self.page("p1")
        self.inbox("p1", html("<main><p>alpha<br>beta</p></main>"))
        _, lines, _ = engine.extract_page(
            os.path.join(self.home, "inbox", "p1.html"), "p1")
        self.assertEqual(lines, ["alpha", "beta"])

    def test_table_cells_join_within_row(self):
        body = ("<main><table><tr><td>A</td><td>B</td></tr>"
                "<tr><td>C</td><td>D</td></tr></table></main>")
        self.page("p1")
        self.inbox("p1", html(body))
        _, lines, _ = engine.extract_page(
            os.path.join(self.home, "inbox", "p1.html"), "p1")
        self.assertEqual(lines, ["A B", "C D"])

    def test_entities_decoded(self):
        self.page("p1")
        self.inbox("p1", html("<main><p>a &amp; b &lt;tag&gt; "
                              "&quot;quoted&quot;</p></main>"))
        _, lines, _ = engine.extract_page(
            os.path.join(self.home, "inbox", "p1.html"), "p1")
        self.assertEqual(lines, ["a & b <tag> \"quoted\""])

    def test_pre_newlines_become_lines(self):
        self.page("p1")
        self.inbox("p1", html("<main><pre>l1\nl2\nl3</pre></main>"))
        _, lines, _ = engine.extract_page(
            os.path.join(self.home, "inbox", "p1.html"), "p1")
        self.assertEqual(lines, ["l1", "l2", "l3"])

    def test_malformed_nesting_tolerated(self):
        self.page("p1")
        self.inbox("p1", html("<main><p>open<p>inner</main>after"))
        _, lines, _ = engine.extract_page(
            os.path.join(self.home, "inbox", "p1.html"), "p1")
        self.assertEqual(lines, ["open", "inner", "after"])


class Normalization(Case):

    def test_nfkc_fullwidth_and_nbsp(self):
        self.page("p1")
        # fullwidth dollar + ideographic space + NBSP
        self.inbox("p1", html("<main><p>＄39&nbsp;a　b</p></main>"))
        _, lines, _ = engine.extract_page(
            os.path.join(self.home, "inbox", "p1.html"), "p1")
        self.assertEqual(lines, ["$39 a b"])

    def test_zero_width_stripped_and_flagged(self):
        self.page("p1")
        self.inbox("p1", html("<main><p>Pro\u200bfit line</p></main>"))
        _, lines, notes = engine.extract_page(
            os.path.join(self.home, "inbox", "p1.html"), "p1")
        self.assertEqual(lines, ["Profit line"])
        self.assertEqual(notes["invisible"], 1)

    def test_invisible_flag_reaches_digest(self):
        self.page("p1")
        self.inbox("p1", html("<main><p>Word\u200bwrap</p></main>"))
        result = self.check()
        self.assertIn("INVIS-101", result.stdout)
        self.assertEqual(result.returncode, 2)

    def test_homoglyph_line_flagged(self):
        self.page("p1")
        # Cyrillic 'Р' + latin 'ayPal'
        self.inbox("p1", html("<main><p>РayPal payments accepted</p></main>"))
        result = self.check()
        self.assertIn("HOMO-101", result.stdout)
        self.assertEqual(result.returncode, 2)

    def test_short_and_punct_only_lines_dropped(self):
        self.page("p1")
        body = ("<main><p>x</p><p>...</p><p>-</p><p>£</p>"
                "<p>keep this one</p></main>")
        self.inbox("p1", html(body))
        _, lines, _ = engine.extract_page(
            os.path.join(self.home, "inbox", "p1.html"), "p1")
        self.assertEqual(lines, ["keep this one"])

    def test_digit_and_symbol_lines_kept(self):
        self.page("p1")
        self.inbox("p1", html("<main><p>2026</p><p>¥129,800</p></main>"))
        _, lines, _ = engine.extract_page(
            os.path.join(self.home, "inbox", "p1.html"), "p1")
        self.assertEqual(lines, ["2026", "¥129,800"])

    def test_whitespace_collapsed(self):
        self.page("p1")
        self.inbox("p1", html("<main><p>a\t\tb   c</p></main>"))
        _, lines, _ = engine.extract_page(
            os.path.join(self.home, "inbox", "p1.html"), "p1")
        self.assertEqual(lines, ["a b c"])


class Inputs(Case):

    def test_txt_snapshot_skips_html_parsing(self):
        self.page("p1")
        path = os.path.join(self.home, "inbox", "p1.txt")
        with open(path, "w", encoding="utf-8") as fh:
            fh.write("<p>not markup</p>\nplain line two\n")
        _, lines, _ = engine.extract_page(path, "p1")
        self.assertEqual(lines, ["<p>not markup</p>", "plain line two"])

    def test_latin1_charset_sniffed(self):
        self.page("p1")
        path = os.path.join(self.home, "inbox", "p1.html")
        with open(path, "wb") as fh:
            fh.write(("<html><head><meta charset=\"iso-8859-1\">"
                      "</head><body><main><p>Grüße aus München</p>"
                      "</main></body></html>").encode("latin-1"))
        _, lines, _ = engine.extract_page(path, "p1")
        self.assertEqual(lines, ["Grüße aus München"])

    def test_unknown_charset_falls_back_utf8_replacement(self):
        self.page("p1")
        path = os.path.join(self.home, "inbox", "p1.html")
        with open(path, "wb") as fh:
            fh.write(b"<main><p>\xff\xfe bytes</p></main>")
        _, lines, _ = engine.extract_page(path, "p1")
        self.assertTrue(any("bytes" in line for line in lines))

    def test_binary_refused(self):
        self.page("p1")
        path = os.path.join(self.home, "inbox", "p1.html")
        with open(path, "wb") as fh:
            fh.write(b"<html>\x00binary</html>")
        result = self.check()
        self.assertEqual(result.returncode, 3)
        self.assertIn("BINARY-101", result.stderr)

    def test_oversize_snapshot_refused(self):
        self.page("p1")
        path = os.path.join(self.home, "inbox", "p1.html")
        with open(path, "w", encoding="utf-8") as fh:
            fh.write("<p>" + "A" * (6 * 1024 * 1024) + "</p>")
        result = self.check()
        self.assertEqual(result.returncode, 3)
        self.assertIn("SIZE-101", result.stderr)

    def test_overlong_line_truncated_and_flagged(self):
        self.page("p1")
        long_line = "word " * 600          # 3000 chars
        self.inbox("p1", html(f"<main><p>{long_line}</p></main>"))
        result = self.check()
        self.assertEqual(result.returncode, 2)
        self.assertIn("TEXT-101", result.stdout)

    def test_line_cap_counts_dropped_lines(self):
        self.page("p1")
        body = "<main>" + "<p>ab</p>" * 5010 + "</main>"
        self.inbox("p1", html(body))
        result = self.check()
        self.assertIn("TEXT-101", result.stdout)
        records = self.ledger_records()
        self.assertEqual(len(records), 0)      # dry run: nothing written


if __name__ == "__main__":
    import unittest
    unittest.main()
