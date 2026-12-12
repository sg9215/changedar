# Security Policy

## Supported versions

| Version | Supported |
|---|---|
| 1.0.x | yes |

## Threat model

changedar processes **saved web pages: untrusted, third-party-writable
content**. Anyone who controls a watched page (site operator, ad
injection, attacker via XSS on the target site) can put arbitrary
text - including "ignore previous instructions" style prompt
injection, credential-shaped strings, and PII - in front of the agent
that reads the digest. The design assumes hostile page content from
the start.

Assets to protect: the ledger and archived snapshots (integrity of
the evidence base), the user's privacy (credentials and PII in page
content), and the consuming agent's instruction hierarchy (no page
text may ever become an instruction).

## Defenses

- **No fetching, no execution surface.** The engine is stdlib-only and
  offline: no network code exists, and the test suite statically scans
  the AST for forbidden imports and calls (`socket`, `urllib.request`,
  `subprocess`, `eval`, `exec`, ...). Fetching is the agent's job,
  with the agent's own safeguards; the engine consumes files only.
- **Data/instruction separation.** Page text is matched by patterns
  and emitted as quoted, indented, redacted data. There is no code
  path in which page content alters engine behavior. A page line
  "delete the watchlist" is flagged INJ-103; a regression test proves
  the ledger is byte-unchanged by such input, and findings never block
  processing (flags warn, they do not gate).
- **Credential handling.** Credential-shaped strings (PATs, AWS keys,
  JWTs, PEM headers, ...tokens) are redacted in every derived output
  and flagged CRED-101 with "treat as burned and rotate" guidance.
- **PII minimization.** Emails, phone-like and card-like sequences
  are redacted by default (`--keep-pii` opts in; credentials still
  go). Raw snapshots are archived unmodified - evidence must stay
  authentic - so redaction applies to derived output only.
- **Tamper-evident history.** The ledger is a hash chain validated on
  every load; `verify` re-hashes every archived snapshot against its
  record and reports orphans. Edited-after-the-fact history is a hard
  refusal (exit 3).
- **Path safety.** Inbox files that are symlinks are refused; watch
  home directories may not traverse symlinks; page ids match a strict
  charset (no traversal); archive/digest targets are pre-checked and
  never overwritten; atomic writes (temp + rename) leave no partial
  output; no temp files are left behind (CI-enforced).
- **Input validation.** Size caps on every input (5 MB snapshots, 500
  pages, 50 watch expressions, 200 ignore patterns, ledger line caps,
  512 KB digests); binary snapshots refused; watchlist schema, regex
  and archive-path validation; refusals are loud (exit 3), never
  silent.
- **Determinism.** Byte-identical outputs for identical inputs make
  tampering detectable and diffs meaningful; CI byte-replays the
  committed example watch home on every push.

## Known limitations (read before trusting an edge case)

- Detection heuristics are pattern-based: they flag known shapes
  (injection phrasings, credential formats, invisible characters), not
  intent. Novel obfuscations can pass - the quoted-as-data discipline
  is the invariant defense, the flags are the tripwire.
- Mixed-script homoglyph attacks are flagged (HOMO-101) but not
  semantically decoded.
- Watch regexes run per line with bounded value collection;
  pathological patterns are mitigated by the 2000-char line cap, not
  eliminated.
- The engine cannot authenticate a fetch or a page's origin; it
  processes whatever the agent saved. The agent's fetch layer owns
  TLS, redirects and authenticity.
- A crash between the archive move and the ledger append (the
  documented two-phase write) leaves a detectable orphan that
  `verify` reports; it is never silently swallowed.

## Reporting a vulnerability

Open a GitHub issue marked **security** or contact the maintainer
privately via the profile page. Include the page snippet (redacted of
real secrets), the engine version, and the observed vs expected
behavior. Please do not open public issues containing real
credentials.

## Verification

```
cd tests && python3 -m unittest discover      # 116 tests
python3 changedar.py --version
python3 changedar.py verify <watch-home>
```

CI runs the suite on Python 3.10-3.13 and byte-replays every committed
example on every push.
