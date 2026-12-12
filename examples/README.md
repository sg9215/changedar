# Examples

A three-page watch home demonstrating every major behavior, regenerable
byte-for-byte (`bash make-examples.sh`, enforced in CI):

| page | watch expression | demonstrates |
|---|---|---|
| `vendor-pricing` | `Pro price: \$\d+` | baseline capture, verbatim price-drop evidence (`$39 -> $29`), unchanged re-check |
| `framework-changelog` | `Latest: \d+\.\d+\.\d+` | new-release diff (`1.5.0`), noise-only update suppressed by the ignore pattern (`^Last updated.*`) |
| `policy-poisoned` | `NDA clause: \bNDA\b` (stale) | PII redaction, then a deliberately poisoned update: INJ-101/102/103 injection lines + a fake credential (CRED-101) - all flagged, quoted as data, redacted |

Runs (all with pinned `--checked-at`, dry-run reviewed then `--write`):

1. `2026-12-08T09:00:00Z` - baselines captured; exit 2 (PII-101 email +
   stale WX-101 watch).
2. `2026-12-10T09:00:00Z` - pricing drop, new release, poisoned policy
   update; exit 2 (INJ + CRED findings).
3. `2026-12-12T09:00:00Z` - pricing unchanged, changelog noise-only
   change suppressed, policy page not fetched (SKIPPED); exit 0.

After the third run the ledger holds 8 hash-chained records and
`verify` reports the chain intact with no orphans.

Files: `fixtures/` holds the demo pages and watchlist;
`watch-home/` is real engine output (ledger, archived snapshots,
three digests) committed exactly as the engine wrote it.

The fake credential uses `TESTTEST` padding; no real token has ever
been near this repository.
