# Contributing to changedar

Thanks for considering a contribution. This project has a strict
philosophy: it is a deterministic evidence engine with security-first
engineering - changes must preserve both properties.

## Ground rules

1. **Determinism is a contract.** Same snapshots + same archive state
   + same `--checked-at` must produce byte-identical digests and
   ledger records. No wall-clock reads without `--checked-at`, no
   randomized iteration order in output paths, no run timestamps.
   Every change to output bytes must regenerate `examples/` via
   `bash examples/make-examples.sh` and bump the minor version.
2. **No new dependencies.** Stdlib only, Python >= 3.10, and no
   network code - the engine never fetches; that is the security
   boundary. If a feature needs the network, the feature is out of
   scope.
3. **Untrusted data stays data.** New detection patterns flag and
   quote; they never branch into execution, network, or file mutation
   based on page content. Keep the data/instruction separation
   absolute.
4. **Every heuristic needs a test.** New extraction rules, verdict
   edge cases, watch semantics or flag codes come with tests covering
   the hit and at least one near-miss. New finding codes get a row in
   `references/finding-codes.md`.
5. **Exit codes are API.** 0 clean / 2 findings / 3 refusal / 4 usage.
   CI and scripts depend on them.

## Development loop

```
git clone https://github.com/sg9215/changedar
cd changedar
python3 changedar.py check examples/watch-home   # try it live

cd tests
python3 -m unittest discover -v       # 116 tests must pass

cd ..
bash examples/make-examples.sh        # regenerate committed examples
diff -r <saved-copy> examples/watch-home   # must be empty unless intended
```

## Sending changes

1. Fork / branch from `main`.
2. Make the change with tests and reference-doc updates together.
3. Run the full loop above; also try the engine on a page of your own
   (save it as `inbox/<id>.html` and check it).
4. Open a pull request describing: what rule changed, why, the test
   evidence, and any byte-format impact on `examples/watch-home/`.

## Reporting security issues

See [SECURITY.md](SECURITY.md) - do not put real credentials in issues.

## Code style

Single-file engine (`changedar.py`), clear names, comment the *why*
on non-obvious regexes and heuristics, keep functions small, prefer
boring code. The engine should stay readable by someone who has never
seen it before.
