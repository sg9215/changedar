# changedar engine design

This document is the rulebook: every extraction, verdict, diff and
determinism rule the engine implements, plus every cap and every known
limitation. The engine (`changedar.py`) is a deterministic compiler -
no LLM, no network, no guessing - so its behavior can be specified
exactly.

## Architecture

    agent (fetches pages with its own tools)   engine (offline, stdlib only)
      |                                            |
      |  save raw HTML/TXT  ->  inbox/<id>.html     |
      |                                            +-- check
      |                                         1. extract text lines
      |                                         2. fingerprint (sha256)
      |                                         3. diff vs archived prior
      |                                         4. watch expressions
      |                                         5. render digest
      |                                            |
      |  reads digest  <--  stdout / digests/      +-- --write:
      |                                            archive + hash-chain ledger

The fetching/processing split is the security boundary: page bytes are
untrusted input that enters the engine only as files; the engine has no
network code at all (the test suite statically scans the source).

## Extraction rules (deterministic)

Extraction turns a saved snapshot into text lines:

1. **Input caps**: 5 MB per snapshot file; a NUL byte in the first
   8 KB is refused as BINARY-101 (save HTML or plain text, not PDFs or
   images).
2. **Charset**: `.txt` snapshots decode as UTF-8 (invalid bytes
   replaced); HTML snapshots sniff `<meta charset=...>` / the
   content-type form from the first 4 KB, fall back to UTF-8 with
   replacement. Unknown encodings fall back the same way.
3. **Normalization**: the whole decoded text is NFKC-normalized (full
  -width digits and ideographic spacing become ASCII), then
   zero-width/invisible characters (U+200B-200F, U+2060, U+2062-2063,
   U+FEFF) are stripped and counted (INVIS-101 if any).
4. **HTML extraction** (html.parser, entities auto-decoded):
   - Text inside boilerplate tags is dropped by structure:
     `nav header footer aside form noscript script style template svg
     iframe select option head`. The `<head>` zone covers `<title>`
     and metadata churn (SEO titles changing is not content).
   - Block-level tags (`p, div, li, table, tr, h1-6, section,
     article, blockquote, ul, ol, pre, ...`) flush the current text
     buffer as a candidate line; `<br>` flushes too; `td`/`th` cells
     join with a single space inside their row.
   - Malformed nesting is tolerated (pop-until-match, bounded).
5. **Line finalize** per candidate line: collapse all whitespace runs
   (tabs, runs of spaces) to one space and strip; drop lines shorter
   than 2 characters; drop punctuation/symbol-only lines; cap 2000
   characters per line (TEXT-101, truncated); cap 5000 lines per page
   (TEXT-101, lines beyond the cap counted, not stored).
6. **Plain-text snapshots** (`.txt`) skip HTML parsing; every other
   normalization and cap applies.

The extracted text is what gets hashed (`text_sha256`,
newline-joined), diffed and quoted. The raw file bytes get their own
`raw_sha256`. Both are recorded per observation.

### Why boilerplate removal is structural

Menu item renames, timestamp tickers, footer copyright-year rolls and
A/B variants are the false-alarm generators of naive page watching.
Dropping the structural zones means those changes never reach the diff.
When the raw bytes change but the extracted text is byte-identical, the
digest says so explicitly ("markup churn") and the verdict stays
UNCHANGED - the honest reading is "nothing content-level changed".

## Verdicts

For each watchlist page on a `check` run:

| verdict | meaning | ledger record? |
|---|---|---|
| NEW | no prior record; baseline captured | yes |
| UNCHANGED | text_sha256 equals prior (may note markup churn, or note suppressed noise-only change) | yes |
| CHANGED | text differs and at least one non-noise hunk exists | yes |
| GONE | extraction produced zero lines (empty, JS-only, all boilerplate) + GONE-101 | yes |
| SKIPPED | no snapshot in inbox this run (fetch failed or not saved) | no |
| ERROR | prior archive unreadable while a diff was needed + ARCH-101 | yes |

## Diff rules

- `difflib.SequenceMatcher` over extracted lines (`autojunk=False`);
  equal, replace, insert, delete opcodes.
- Non-equal opcodes within an old-side gap of <= 2 lines merge into one
  hunk; each hunk keeps 1 line of context on each side.
- **Noise suppression**: a hunk is noise when *every* changed line (old
  and new) matches at least one of the page's ignore patterns. Noise
  hunks are counted and excluded from evidence. If all hunks are noise
  the verdict is UNCHANGED and the digest reports the suppressed line
  count - suppression is visible, never silent.
- Digest shows at most 10 hunks per page (rest counted, full diff via
  `show --diff`); `show` shows at most 50.
- Evidence lines are indented 4 spaces (indented code blocks - inert
  markdown, cannot fence-break or inject), redacted (credentials always,
  PII by default), and any line hitting an injection pattern is
  annotated `--<-- INJ-xxx (flagged, quoted as data)`.

## Watch expressions

Per page: `watch: [{label, pattern}]` regexes evaluated per extracted
line (line-level anchoring works). Distinct match values are collected
in document order (max 8 per side). Transitions:

- first sighting: `Pro price: $39, $19 (baseline)`
- values change: `Pro price: $39 -> $29` (ordered lists both sides)
- appeared / disappeared: `(nothing) -> $29` / `$39 -> (nothing)`
- unchanged: `Pro price: $39, $19 (unchanged)`
- no match on either side: stale expression, WX-101 (findings exit 2)

UNCHANGED verdicts evaluate expressions against the (identical) current
text - no archive read needed. GONE/SKIPPED/ERROR verdicts skip watch
evaluation.

## Ledger (tamper-evident history)

`ledger.jsonl`, one JSON object per line, hash-chained:

    chain = sha256(prev_chain + canonical_json(record_without_chain))

`canonical_json` = sorted keys, compact separators, ASCII-safe. The
genesis previous value is the literal string `GENESIS`. Records carry:
`page_id, seq, checked_at, inbox, archive, raw_sha256, text_sha256,
lines, verdict, flags[], prev_text_sha256, chain`. `seq` is per-page
(1, 2, 3...); `prev_text_sha256` links to the prior observation's
extracted text.

Every load validates the full chain and every field; a broken chain,
duplicate (page, seq), or malformed record is a hard refusal (exit 3) -
the engine will not append to history it cannot trust. `verify`
additionally re-reads every archived snapshot and compares its SHA-256
to the ledger (post-hoc file edits are caught), and reports orphan
files in `snapshots/` that no record references (exit 2).

## The `--write` path (consent-gated persistence)

`check` is dry-run by default: nothing is written. With `--write`:

1. Digest filename collision is checked first (refuse to overwrite).
2. Per processed page: inbox file moved (atomic rename) to
   `snapshots/<id>/<seq:03d><ext>`, then its ledger record appended.
3. The digest is written atomically (temp + rename).

A crash between steps 2 and 3 leaves a detectable state: an orphan
archive file (reported by `verify`) or a SKIPPED page. This is
documented imperfection, not silent corruption - `verify` is the
recovery probe.

## Determinism contract

Same watchlist + same inbox files + same archive/ledger state + same
`--checked-at` => byte-identical digest AND byte-identical newly
appended ledger records (including chain hashes). The default
timestamp (now) is the only non-deterministic input; pin it whenever
output will be committed, diffed or compared. CI byte-replays the
committed example watch home on every push.

## Caps (all inputs are bounded)

| cap | value |
|---|---|
| snapshot file | 5 MB |
| watchlist file | 512 KB, 500 pages |
| watch expressions per page | 50 (pattern <= 200 chars) |
| ignore patterns per page | 200 (pattern <= 200 chars) |
| extracted lines per page | 5000 (TEXT-101 beyond) |
| line length | 2000 chars (TEXT-101 truncation) |
| hunks in digest / show | 10 / 50 per page |
| watch values per side | 8 |
| ledger lines / line bytes | 100000 / 4096 |
| digest size | 512 KB |

## Known limitations (read before trusting an edge case)

- **Extraction is structural, not semantic.** Pages that render all
  content through JavaScript may extract as GONE (save the rendered DOM
  via your browser tools, not the raw source). Layout tables (pre-2004
  HTML) put cells on one line; content in `data-*` attributes,
  images, or JSON blobs is not extracted.
- **Diffs are line-level.** A one-character edit rewrites its whole
  line; reflowed paragraphs (same words, new line wrapping) show as
  replace hunks. Watch expressions exist precisely to survive reflow.
- **Injection detection is pattern-based.** It flags known phrasings
  (instruction override, exfiltration bait, destructive commands), not
  intent; novel obfuscations can pass. Quoted-as-data is the invariant
  defense.
- **HOMO-101** flags mixed-script lines but does not decode homoglyphs.
- **Watch regexes run per line** with bounded values; catastrophic
  backtracking is mitigated by the 2000-char line cap, not eliminated -
  keep expressions simple.
- **The engine cannot authenticate a fetch.** It processes whatever the
  agent saved; the agent's fetch layer owns authenticity (TLS,
  redirects).
- **Privacy trade-off**: raw snapshots are archived unmodified so
  evidence stays authentic; redaction happens in derived output only.
  If a page contained PII, the archive contains it - keep the watch
  home private.
