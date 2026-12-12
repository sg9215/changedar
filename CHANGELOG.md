# Changelog

All notable changes to changedar are documented here. The engine's
determinism contract: same snapshots + same archive state + same
`--checked-at` produce byte-identical digests and ledger records; any
change to output bytes is a breaking-format change and bumps the minor
version.

## [1.0.0] - 2026-12-12

First public release.

### Added

- Deterministic watch-home engine: `init` scaffolds watchlist.json,
  inbox/, snapshots/, digests/ and ledger.jsonl.
- Boilerplate-robust extraction: HTML parsing with structural removal
  of nav/header/footer/aside/form/script/style/template/svg/head
  zones (so menu, SEO-title and footer churn never reach the diff),
  block-tag line flushing, table-cell joining, NFKC normalization,
  zero-width stripping, charset sniffing with UTF-8 fallback, `.txt`
  plain-text mode, binary and oversize refusals, line/length caps.
- Line-level diff engine with grouped hunks, 1-line context,
  visible noise suppression (ignore patterns), markup-churn note
  (raw changed, text identical), verdicts NEW / UNCHANGED / CHANGED /
  GONE / SKIPPED / ERROR with reasons.
- Watch expressions: per-page regexes with ordered distinct value
  collection and transition reporting (baseline, changed, appeared,
  gone, unchanged, stale WX-101).
- Tamper-evident ledger: hash-chained JSONL records validated on every
  load (chain, schema, duplicate detection); `verify` re-hashes every
  archived snapshot and reports orphans.
- Digest rendering: per-page verdicts, watch transitions, verbatim
  quoted change evidence (indented inert code blocks, redacted,
  injection-annotated), flags with redacted example quotes, run
  summary table, exit-code line, rotate advice on CRED-101.
- Untrusted-content flag taxonomy: INJ-101/102/103, CRED-101 (always
  redacted + rotate advice), PII-101 (default redaction,
  `--keep-pii`), INVIS-101, HOMO-101, TEXT-101, GONE-101, ARCH-101,
  WX-101, UNKNOWN-101, ORPHAN-101, LEDGER-101, SIZE-101, BINARY-101.
- Safety: inbox/watchlist/archive symlink refusal, strict page-id
  charset, atomic writes, digest collision refusal, crash-detectable
  two-phase writes, caps on every input, static AST source scan in
  tests, `--checked-at` determinism pin.
- Exit-code contract: 0 clean / 2 findings / 3 refusal / 4 usage.
- 116 unit and adversarial tests; CI (Python 3.10-3.13) with
  byte-replay of the committed example watch home (three pages across
  three runs, exit codes asserted per run: 2, 2, 0) and a
  poisoned-policy fixture exercising INJ/CRED/PII flagging.
- Examples: pricing page (price drop + SSO line), framework changelog
  (new release, noise-only update), and a deliberately poisoned
  policy page (injection lines + fake credential) across three runs.
