#!/usr/bin/env bash
# Regenerate the committed example watch home, byte-for-byte.
#
# Three pages across three pinned runs:
#   vendor-pricing      v1 (baseline) -> v2 (price drop + SSO line) -> v2 again
#   framework-changelog v1 (baseline) -> v2 (1.5.0 release) -> v3 (noise-only)
#   policy-poisoned     v1 (baseline, PII) -> v2 (injection + credential)
#                       -> not fetched in run 3 (SKIPPED)
#
# Expected exits: run 1 -> 2 (PII + stale watch), run 2 -> 2 (INJ/CRED),
# run 3 -> 0 (unchanged pages, one skipped). The script fails loudly on
# any other exit code, so CI proves the behavior contract.
set -euo pipefail
cd "$(dirname "$0")"

ENGINE="python3 ../changedar.py"
WATCH="watch-home"

rm -rf "$WATCH"
$ENGINE init "$WATCH" > /dev/null
cp fixtures/watchlist.json "$WATCH/watchlist.json"

# --- run 1: baseline (2026-12-08) ---------------------------------------
cp fixtures/vendor-pricing.v1.html "$WATCH/inbox/vendor-pricing.html"
cp fixtures/framework-changelog.v1.html "$WATCH/inbox/framework-changelog.html"
cp fixtures/policy-poisoned.v1.html "$WATCH/inbox/policy-poisoned.html"
set +e
$ENGINE check "$WATCH" --checked-at 2026-12-08T09:00:00Z --write > /dev/null
rc=$?
set -e
[ "$rc" -eq 2 ] || { echo "run 1: expected exit 2 (PII + stale watch), got $rc"; exit 1; }

# --- run 2: pricing drop, new release, poisoned policy (2026-12-10) -----
cp fixtures/vendor-pricing.v2.html "$WATCH/inbox/vendor-pricing.html"
cp fixtures/framework-changelog.v2.html "$WATCH/inbox/framework-changelog.html"
cp fixtures/policy-poisoned.v2.html "$WATCH/inbox/policy-poisoned.html"
set +e
$ENGINE check "$WATCH" --checked-at 2026-12-10T09:00:00Z --write > /dev/null
rc=$?
set -e
[ "$rc" -eq 2 ] || { echo "run 2: expected exit 2 (INJ/CRED findings), got $rc"; exit 1; }

# --- run 3: unchanged pricing, noise-only changelog, policy unfetched --
cp fixtures/vendor-pricing.v2.html "$WATCH/inbox/vendor-pricing.html"
cp fixtures/framework-changelog.v3.html "$WATCH/inbox/framework-changelog.html"
set +e
$ENGINE check "$WATCH" --checked-at 2026-12-12T09:00:00Z --write > /dev/null
rc=$?
set -e
[ "$rc" -eq 0 ] || { echo "run 3: expected exit 0 (clean), got $rc"; exit 1; }

# --- the evidence chain must verify -------------------------------------
$ENGINE verify "$WATCH"

# every snapshot was consumed by its run, so the inbox ends empty;
# drop it so the generated tree matches the committed one exactly
# (git does not track empty directories)
rmdir "$WATCH/inbox"

echo "example watch home regenerated: $WATCH"
