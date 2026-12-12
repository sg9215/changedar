"""Shared helpers for the changedar test suite (black-box CLI)."""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ENGINE = os.path.join(REPO, "changedar.py")
PY = sys.executable


def run(*args, timeout=60):
    cmd = [PY, ENGINE] + [str(a) for a in args]
    return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)


class Case(unittest.TestCase):
    """A temp watch home with one-command helpers."""

    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix="cdar-test-")
        self.addCleanup(shutil.rmtree, self.dir, ignore_errors=True)
        self.home = os.path.join(self.dir, "home")
        result = run("init", self.home)
        self.assertEqual(result.returncode, 0, result.stderr)

    def watchlist(self, pages):
        with open(os.path.join(self.home, "watchlist.json"), "w",
                  encoding="utf-8") as fh:
            json.dump({"pages": pages}, fh, indent=2)

    def page(self, pid, **kw):
        entry = {"id": pid}
        entry.update(kw)
        self.watchlist([entry])

    def inbox(self, pid, html, name=None):
        fname = name or f"{pid}.html"
        with open(os.path.join(self.home, "inbox", fname), "w",
                  encoding="utf-8") as fh:
            fh.write(html)

    def check(self, at="2026-12-08T09:00:00Z", extra=()):
        return run("check", self.home, "--checked-at", at, *extra)

    def write(self, at):
        return run("check", self.home, "--checked-at", at, "--write")

    def digest_path(self, at):
        stamp = at.replace("-", "").replace(":", "")
        return os.path.join(self.home, "digests", f"{stamp}-digest.md")

    def read_digest(self, at):
        with open(self.digest_path(at), encoding="utf-8") as fh:
            return fh.read()

    def ledger_path(self):
        return os.path.join(self.home, "ledger.jsonl")

    def ledger_records(self):
        with open(self.ledger_path(), encoding="utf-8") as fh:
            return [json.loads(line) for line in fh if line.strip()]

    def archive(self, pid, seq, ext=".html"):
        return os.path.join(self.home, "snapshots", pid,
                            f"{seq:03d}{ext}")
