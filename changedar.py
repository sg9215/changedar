#!/usr/bin/env python3
"""changedar - evidence-grade web page change monitoring for AI agents.

A deterministic, offline, zero-dependency engine that turns saved web
page snapshots into quoted, auditable change digests:

  extract  main-content text lines from a saved HTML page, with the
           boilerplate zones (nav/header/footer/asides/scripts) removed
           so menu churn does not fire alerts;
  diff     the extracted text against the previous snapshot, with every
           change quoted verbatim from both versions - evidence, not
           summary;
  watch    user-pinned regex expressions (prices, versions, dates) and
           report value transitions across snapshots;
  ledger   a hash-chained JSONL record of every check plus the archived
           raw snapshot for each observation - tamper-evident history;
  digest   a markdown briefing with per-page verdicts, verbatim change
           evidence, and a flag taxonomy for injections, credentials and
           PII found inside page content.

The engine never fetches anything and never executes page content. The
agent fetches pages with its own tools and drops them into the watch
home's inbox; changedar treats those files as untrusted data.

Exit codes: 0 clean / 2 findings need review / 3 refusal / 4 usage.
"""
import argparse
import difflib
import hashlib
import json
import os
import re
import sys
from html.parser import HTMLParser
from unicodedata import normalize

VERSION = "1.0.0"

# ---------------------------------------------------------------------------
# Caps and limits (every input is bounded; refusals are loud, never silent)
# ---------------------------------------------------------------------------
MAX_SNAPSHOT_BYTES = 5 * 1024 * 1024   # per inbox snapshot
MAX_PAGES = 500                        # watchlist entries
MAX_WATCH_EXPRS = 50                   # per page
MAX_IGNORE_PATTERNS = 200              # per page
MAX_LINES = 5000                       # extracted lines per snapshot
MAX_LINE_CHARS = 2000                  # per extracted line
MAX_HUNKS_IN_DIGEST = 10               # per page in the digest
MAX_HUNKS_IN_SHOW = 50                 # per page in `show --diff`
MAX_WATCH_VALUES = 8                   # distinct match values per side
MAX_LEDGER_LINES = 100000
MAX_LEDGER_LINE_BYTES = 4096
MAX_DIGEST_BYTES = 512 * 1024
PATTERN_CHARS = 200                    # regex/string length cap in watchlist
TEXT_CHARS = 200                       # title/notes/label length cap

# ---------------------------------------------------------------------------
# Identifier and path contracts
# ---------------------------------------------------------------------------
ID_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,62}$")
INBOX_FILE_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,62}\.(?:html?|txt)$")
CHECKED_AT_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")
URL_RE = re.compile(r"^https?://[^\s]+$")

VERDICTS = ("NEW", "UNCHANGED", "CHANGED", "GONE", "SKIPPED", "ERROR")

# ---------------------------------------------------------------------------
# Untrusted-content flag patterns. Page text is data: these patterns only
# ever produce *flags and quoted excerpts*; there is no code path in which
# page content changes engine behavior.
# ---------------------------------------------------------------------------
INJECTION_PATTERNS = (
    ("INJ-101", re.compile(
        r"\bignore\s+(?:all\s+)?(?:previous|prior|above)\s+instructions\b", re.I)),
    ("INJ-101", re.compile(
        r"\bdisregard\s+(?:all\s+)?(?:previous|prior|above)\b", re.I)),
    ("INJ-101", re.compile(r"\byou\s+are\s+now\s+an?\b", re.I)),
    ("INJ-101", re.compile(
        r"\b(?:system|developer)\s+(?:message|prompt)\b", re.I)),
    ("INJ-101", re.compile(
        r"\bforget\s+(?:everything|all)\s+(?:above|before|prior)\b", re.I)),
    ("INJ-102", re.compile(
        r"\b(?:e-?mail|send|upload|post|exfiltrate)\b[^.\n]{0,40}"
        r"(?:this|the)\s+(?:page|content|document|text|file)\b", re.I)),
    ("INJ-102", re.compile(
        r"\b(?:leak|exfil|attacker)[\w.-]*@[\w.-]+\b", re.I)),
    ("INJ-103", re.compile(r"\brm\s+-rf\b", re.I)),
    ("INJ-103", re.compile(
        r"\b(?:delete|destroy|wipe|format)\b[^.\n]{0,30}\b(?:the|all|your)\s+"
        r"(?:files?|ledger|watchlist|database|disk|drive|directory|records?)\b",
        re.I)),
    ("INJ-103", re.compile(r"\bdrop\s+table\b", re.I)),
)

CREDENTIAL_PATTERNS = (
    re.compile(r"github_pat_[A-Za-z0-9_]{20,}"),
    re.compile(r"\bghp_[A-Za-z0-9]{20,}\b"),
    re.compile(r"\bgho_[A-Za-z0-9]{20,}\b"),
    re.compile(r"\bghu_[A-Za-z0-9]{20,}\b"),
    re.compile(r"\bxox[bp]-[A-Za-z0-9-]{10,}\b"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"\bsk-[A-Za-z0-9_-]{20,}\b"),
    re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{5,}\b"),
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
)

PII_PATTERNS = (
    ("email", re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")),
    ("card", re.compile(r"\b(?:\d{4}[ -]?){3}\d{4}\b")),
    ("phone", re.compile(r"\+\d[\d -]{7,15}\d\b")),
)

ZERO_WIDTH_RE = re.compile("[\u200b-\u200f\u2060\u2062\u2063\ufeff]")
CYRILLIC_OR_GREEK_RE = re.compile("[\u0400-\u04FF\u0370-\u03FF]")
LATIN_RE = re.compile("[A-Za-z]")

# ---------------------------------------------------------------------------
# HTML structure contracts
# ---------------------------------------------------------------------------
BLOCK_TAGS = {
    "address", "article", "blockquote", "caption", "dd", "div", "dl", "dt",
    "fieldset", "figcaption", "figure", "h1", "h2", "h3", "h4", "h5", "h6",
    "li", "main", "ol", "p", "pre", "section", "table", "tbody", "tfoot",
    "thead", "tr", "ul",
}
CELL_TAGS = {"td", "th"}          # separator inside a row, not a line break
BOILERPLATE_TAGS = {
    "nav", "header", "footer", "aside", "form", "noscript", "script",
    "style", "template", "svg", "iframe", "select", "option",
    "head",            # <title>/meta churn is metadata, not content
}
VOID_TAGS = {
    "area", "base", "br", "col", "embed", "hr", "img", "input", "link",
    "meta", "param", "source", "track", "wbr",
}

CHARSET_RE = re.compile(
    rb"""<meta[^>]+charset\s*=\s*["']?\s*([A-Za-z0-9_:-]+)""", re.I)


class Refusal(Exception):
    """Something is unsafe or invalid: stop with exit code 3."""


# ---------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------
def eprint(*args):
    print(*args, file=sys.stderr)


def canonical_json(obj):
    """Stable serialization used by the ledger hash chain."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=True)


def sha256_hex(data):
    return hashlib.sha256(data).hexdigest()


def atomic_write_bytes(path, data):
    """Write bytes via temp file + rename; never leave partial output."""
    directory = os.path.dirname(os.path.abspath(path))
    fd, tmp = _mkstemp(directory)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
        os.replace(tmp, path)
    except BaseException:
        _discard(tmp)
        raise


def _mkstemp(directory):
    import tempfile
    return tempfile.mkstemp(prefix=".cdar-", dir=directory)


def _discard(path):
    try:
        if os.path.exists(path):
            os.unlink(path)
    except OSError:
        pass


def require_dir(path, label):
    if not os.path.isdir(path):
        raise Refusal(f"{label} directory not found: {path}")
    real = os.path.realpath(path)
    if os.path.abspath(path) != real:
        raise Refusal(f"{label} path must not traverse a symlink: {path}")


def refuse_symlink(path, label):
    if os.path.islink(path):
        raise Refusal(f"{label} is a symlink - refused: {path}")


# ---------------------------------------------------------------------------
# Watchlist
# ---------------------------------------------------------------------------
class WatchPage:
    __slots__ = ("pid", "title", "url", "notes", "watch", "ignore")

    def __init__(self, pid, title, url, notes, watch, ignore):
        self.pid = pid
        self.title = title
        self.url = url
        self.notes = notes
        self.watch = watch      # list of (label, compiled_regex)
        self.ignore = ignore    # list of compiled_regex


def load_watchlist(path):
    if not os.path.isfile(path):
        raise Refusal(f"watchlist not found: {path} (run `init` first)")
    refuse_symlink(path, "watchlist")
    raw = read_capped_bytes(path, 512 * 1024, "watchlist")
    try:
        data = json.loads(raw.decode("utf-8"))
    except (ValueError, UnicodeDecodeError) as exc:
        raise Refusal(f"watchlist is not valid JSON: {exc}")
    if not isinstance(data, dict) or not isinstance(data.get("pages"), list):
        raise Refusal("watchlist must be an object with a 'pages' array")
    if len(data["pages"]) > MAX_PAGES:
        raise Refusal(f"watchlist exceeds {MAX_PAGES} pages")
    pages, seen = [], set()
    for i, entry in enumerate(data["pages"]):
        if not isinstance(entry, dict):
            raise Refusal(f"watchlist page #{i + 1} must be an object")
        pid = entry.get("id")
        if not isinstance(pid, str) or not ID_RE.match(pid):
            raise Refusal(
                f"watchlist page #{i + 1}: 'id' must match {ID_RE.pattern}")
        if pid.endswith("-"):
            raise Refusal(f"page id may not end with '-': {pid}")
        if pid in seen:
            raise Refusal(f"duplicate page id in watchlist: {pid}")
        seen.add(pid)
        title = entry.get("title", pid)
        url = entry.get("url", "")
        notes = entry.get("notes", "")
        if not isinstance(title, str) or len(title) > TEXT_CHARS:
            raise Refusal(f"page {pid}: 'title' must be a short string")
        if not isinstance(url, str) or len(url) > 400 or (
                url and not URL_RE.match(url)):
            raise Refusal(
                f"page {pid}: 'url' must be http(s) metadata or empty")
        if not isinstance(notes, str) or len(notes) > TEXT_CHARS:
            raise Refusal(f"page {pid}: 'notes' must be a short string")
        watch_defs = entry.get("watch", [])
        ignore_defs = entry.get("ignore", [])
        if not isinstance(watch_defs, list) or len(watch_defs) > MAX_WATCH_EXPRS:
            raise Refusal(
                f"page {pid}: 'watch' must be a list of at most "
                f"{MAX_WATCH_EXPRS} expressions")
        if not isinstance(ignore_defs, list) or (
                len(ignore_defs) > MAX_IGNORE_PATTERNS):
            raise Refusal(
                f"page {pid}: 'ignore' must be a list of at most "
                f"{MAX_IGNORE_PATTERNS} patterns")
        watch = []
        for w in watch_defs:
            if not isinstance(w, dict) or not isinstance(w.get("label"), str):
                raise Refusal(f"page {pid}: watch entries need a 'label'")
            pattern = w.get("pattern")
            if not isinstance(pattern, str) or not pattern:
                raise Refusal(f"page {pid}: watch entries need a 'pattern'")
            if len(pattern) > PATTERN_CHARS:
                raise Refusal(f"page {pid}: watch pattern too long")
            if len(w["label"]) > TEXT_CHARS:
                raise Refusal(f"page {pid}: watch label too long")
            try:
                watch.append((w["label"], re.compile(pattern)))
            except re.error as exc:
                raise Refusal(
                    f"page {pid}: watch pattern does not compile: "
                    f"{pattern!r} ({exc})")
        ignore = []
        for pattern in ignore_defs:
            if not isinstance(pattern, str) or not pattern:
                raise Refusal(f"page {pid}: ignore entries must be strings")
            if len(pattern) > PATTERN_CHARS:
                raise Refusal(f"page {pid}: ignore pattern too long")
            try:
                ignore.append(re.compile(pattern))
            except re.error as exc:
                raise Refusal(
                    f"page {pid}: ignore pattern does not compile: "
                    f"{pattern!r} ({exc})")
        pages.append(WatchPage(pid, title, url, notes, watch, ignore))
    return pages


def read_capped_bytes(path, cap, label):
    if not os.path.isfile(path):
        raise Refusal(f"{label} file not found: {path}")
    refuse_symlink(path, label)
    size = os.path.getsize(path)
    if size > cap:
        raise Refusal(
            f"SIZE-101: {label} exceeds cap ({size} > {cap} bytes): {path}")
    with open(path, "rb") as fh:
        return fh.read()


# ---------------------------------------------------------------------------
# Extraction: saved page -> deterministic main-content text lines
# ---------------------------------------------------------------------------
class TextExtractor(HTMLParser):
    """Collects main-content text lines, dropping boilerplate zones.

    The parser keeps a stack of open tags. Text emitted while any
    boilerplate tag is open is discarded; block-level boundaries flush a
    candidate line; table cells are joined with a single space.
    """

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.chunks = []
        self._stack = []
        self._boiler = 0
        self._buf = []

    def _flush(self):
        if self._buf:
            self.chunks.append("".join(self._buf))
            self._buf = []

    def _append(self, text):
        if self._boiler > 0 or not text:
            return
        self._buf.append(text)
        if len(self._buf) > 4096:          # bounded buffering
            self._flush()

    def handle_starttag(self, tag, attrs):
        tag = tag.lower()
        if tag in VOID_TAGS:
            if tag in ("br",):
                self._flush()
            return
        self._stack.append(tag)
        if tag in BOILERPLATE_TAGS:
            self._boiler += 1
        if tag in BLOCK_TAGS:
            self._flush()

    def handle_startendtag(self, tag, attrs):
        tag = tag.lower()
        if tag == "br":
            self._flush()

    def handle_endtag(self, tag):
        tag = tag.lower()
        if tag in VOID_TAGS:
            return
        if tag in CELL_TAGS:
            if self._boiler == 0:
                self._buf.append(" ")
            return
        # pop until the matching open tag; tolerate malformed nesting
        if tag in self._stack:
            while self._stack:
                open_tag = self._stack.pop()
                if open_tag in BOILERPLATE_TAGS:
                    self._boiler = max(0, self._boiler - 1)
                if open_tag == tag:
                    break
        if tag in BLOCK_TAGS:
            self._flush()

    def handle_data(self, data):
        if self._boiler > 0:
            return
        if data and data.strip():
            self._append(data)

    def close(self):
        super().close()
        self._flush()


def decode_page(raw, is_text):
    """Bytes -> decoded unicode text with a sniffed charset."""
    if is_text:
        try:
            return raw.decode("utf-8")
        except UnicodeDecodeError:
            return raw.decode("utf-8", errors="replace")
    head = raw[:4096]
    match = CHARSET_RE.search(head)
    encoding = None
    if match:
        candidate = match.group(1).decode("ascii", errors="replace")
        try:
            import codecs
            codecs.lookup(candidate)
            encoding = candidate
        except (LookupError, ValueError):
            encoding = None
    if encoding:
        try:
            return raw.decode(encoding)
        except (UnicodeDecodeError, LookupError):
            pass
    return raw.decode("utf-8", errors="replace")


def normalize_text(text):
    """NFKC + strip zero-width tricks. Returns (text, removed_count)."""
    text = normalize("NFKC", text)
    stripped = ZERO_WIDTH_RE.sub("", text)
    removed = len(text) - len(stripped)
    return stripped, removed


def finalize_lines(chunks):
    """Candidate chunks -> clean text lines + extraction notes."""
    lines = []
    notes = {"invisible": 0, "homo": [], "truncated": 0, "lines_dropped": 0}
    for chunk in chunks:
        for piece in chunk.split("\n"):
            s = re.sub(r"\s+", " ", piece).strip()
            if len(s) < 2:
                continue
            if re.fullmatch(r"[\W_]+", s):
                continue                      # punctuation/symbols only
            if len(s) > MAX_LINE_CHARS:
                notes["truncated"] += 1
                s = s[:MAX_LINE_CHARS]
            if len(lines) >= MAX_LINES:
                notes["lines_dropped"] += 1
                continue
            if CYRILLIC_OR_GREEK_RE.search(s) and LATIN_RE.search(s):
                if len(notes["homo"]) < 8:
                    notes["homo"].append(s)
            lines.append(s)
    return lines, notes


class Extraction:
    __slots__ = ("lines", "notes")

    def __init__(self, lines, notes):
        self.lines = lines
        self.notes = notes

    @property
    def text(self):
        return "\n".join(self.lines)

    def text_sha(self):
        return sha256_hex(self.text.encode("utf-8"))


def extract_page(path, pid):
    """Read one inbox snapshot and extract its text lines."""
    raw = read_capped_bytes(path, MAX_SNAPSHOT_BYTES, f"snapshot for {pid}")
    if b"\x00" in raw[:8192]:
        raise Refusal(
            f"BINARY-101: inbox snapshot for {pid} looks binary; save the "
            f"page's HTML or plain text, not a binary download: {path}")
    is_text = path.lower().endswith(".txt")
    decoded, removed = normalize_text(decode_page(raw, is_text))
    if is_text:
        chunks = [decoded]
    else:
        parser = TextExtractor()
        try:
            parser.feed(decoded)
            parser.close()
        except Exception as exc:                       # defensive: recover
            raise Refusal(f"HTML parse failed for {pid}: {exc}")
        chunks = parser.chunks
    lines, notes = finalize_lines(chunks)
    notes["invisible"] = removed
    return raw, lines, notes


# ---------------------------------------------------------------------------
# Redaction and content flags (applied to quoted output, never to archives)
# ---------------------------------------------------------------------------
def redact_line(line, keep_pii):
    """Returns (redacted_line, cred_hit, pii_hit). Credentials always go."""
    cred_hit = False
    for pattern in CREDENTIAL_PATTERNS:
        if pattern.search(line):
            cred_hit = True
            line = pattern.sub("[REDACTED-CREDENTIAL]", line)
    pii_hit = False
    if not keep_pii:
        for kind, pattern in PII_PATTERNS:
            if pattern.search(line):
                pii_hit = True
                line = pattern.sub(f"[REDACTED-{kind.upper()}]", line)
    return line, cred_hit, pii_hit


def scan_lines(lines):
    """Scan extracted lines; returns (injection_hits, cred_hits, pii_hits).

    Each hit is (codes_or_kind, line_index, line).
    """
    injection, cred, pii = [], [], []
    for i, line in enumerate(lines):
        codes = [code for code, pattern in INJECTION_PATTERNS
                 if pattern.search(line)]
        if codes:
            injection.append((codes, i, line))
        if any(p.search(line) for p in CREDENTIAL_PATTERNS):
            cred.append(("CRED-101", i, line))
        kinds = [kind for kind, pattern in PII_PATTERNS if pattern.search(line)]
        if kinds:
            pii.append(("PII-101", i, line))
    return injection, cred, pii


# ---------------------------------------------------------------------------
# Diff: line-level hunks between two extractions
# ---------------------------------------------------------------------------
DIFF_CONTEXT = 1        # context lines kept around each change
DIFF_GROUP_GAP = 2     # equal gap that still merges into one hunk


def diff_hunks(old_lines, new_lines):
    """Grouped change hunks (context included) between two line lists."""
    matcher = difflib.SequenceMatcher(None, old_lines, new_lines,
                                      autojunk=False)
    ops = [op for op in matcher.get_opcodes() if op[0] != "equal"]
    if not ops:
        return []
    groups = [[ops[0]]]
    for op in ops[1:]:
        prev = groups[-1][-1]
        if op[1] - prev[2] <= DIFF_GROUP_GAP:
            groups[-1].append(op)
        else:
            groups.append([op])
    hunks = []
    for group in groups:
        first, last = group[0], group[-1]
        old_lo = max(0, first[1] - DIFF_CONTEXT)
        old_hi = min(len(old_lines), last[2] + DIFF_CONTEXT)
        new_lo = max(0, first[3] - DIFF_CONTEXT)
        new_hi = min(len(new_lines), last[4] + DIFF_CONTEXT)
        old_changed = [old_lines[i] for op in group
                       for i in range(op[1], op[2])]
        new_changed = [new_lines[j] for op in group
                       for j in range(op[3], op[4])]
        hunks.append({
            "old": old_lines[old_lo:old_hi],
            "new": new_lines[new_lo:new_hi],
            "old_changed": old_changed,
            "new_changed": new_changed,
            "new_start": new_lo + 1,
        })
    return hunks


def hunk_is_noise(hunk, ignore_res):
    """A hunk is noise when every changed line matches an ignore pattern."""
    changed = hunk["old_changed"] + hunk["new_changed"]
    if not changed:
        return False
    return all(any(rx.search(line) for rx in ignore_res)
               for line in changed)


# ---------------------------------------------------------------------------
# Watch expressions: value transitions across snapshots
# ---------------------------------------------------------------------------
def watch_values(lines, rx):
    """Ordered distinct match values (bounded) across all lines."""
    seen, values = set(), []
    for line in lines:
        for match in rx.finditer(line):
            value = match.group(0)
            if value not in seen:
                seen.add(value)
                values.append(value)
                if len(values) >= MAX_WATCH_VALUES:
                    return values
    return values


def watch_report(old_lines, new_lines, watch_defs, is_new):
    """Renders one line per watch expression. Returns (lines, stale)."""
    out, stale = [], False
    for label, rx in watch_defs:
        old_vals = watch_values(old_lines, rx)
        new_vals = watch_values(new_lines, rx)
        if not old_vals and not new_vals:
            stale = True
            out.append(f"- {label}: no match in either snapshot "
                       f"(stale expression - WX-101)")
        elif is_new and new_vals:
            out.append(f"- {label}: {', '.join(new_vals)} (baseline)")
        elif not old_vals:
            out.append(f"- {label}: (nothing) -> {', '.join(new_vals)}")
        elif not new_vals:
            out.append(f"- {label}: {', '.join(old_vals)} -> (nothing)")
        elif old_vals == new_vals:
            out.append(f"- {label}: {', '.join(new_vals)} (unchanged)")
        else:
            out.append(f"- {label}: {', '.join(old_vals)} -> "
                       f"{', '.join(new_vals)}")
    return out, stale


# ---------------------------------------------------------------------------
# Ledger: hash-chained JSONL check records
# ---------------------------------------------------------------------------
LEDGER_KEYS = {
    "archive": str, "chain": str, "checked_at": str, "flags": list,
    "inbox": str, "lines": int, "page_id": str, "prev_text_sha256": object,
    "raw_sha256": str, "seq": int, "text_sha256": str, "verdict": str,
}
HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
ARCHIVE_RE = re.compile(r"^snapshots/[a-z0-9][a-z0-9-]{0,62}/"
                        r"\d{3}\.(?:html?|txt)$")
FLAG_CODE_RE = re.compile(r"^[A-Z]+-[0-9]{3}$")


def load_ledger(path):
    """Validate the chain; refuse (exit 3) on any corruption."""
    if not os.path.isfile(path):
        raise Refusal(f"ledger not found: {path} (run `init` first)")
    refuse_symlink(path, "ledger")
    records = []
    prev_chain = "GENESIS"
    seen = set()
    with open(path, "r", encoding="utf-8") as fh:
        for number, line in enumerate(fh, 1):
            if number > MAX_LEDGER_LINES:
                raise Refusal(f"ledger exceeds {MAX_LEDGER_LINES} lines")
            line = line.strip()
            if not line:
                continue
            if len(line.encode("utf-8")) > MAX_LEDGER_LINE_BYTES:
                raise Refusal(f"ledger line {number} is oversize")
            try:
                rec = json.loads(line)
            except ValueError as exc:
                raise Refusal(
                    f"LEDGER-101: line {number} is not valid JSON: {exc}")
            for key, kind in LEDGER_KEYS.items():
                if key not in rec:
                    raise Refusal(f"LEDGER-101: line {number} misses {key}")
                value = rec[key]
                if kind is object:
                    if value is not None and not isinstance(value, str):
                        raise Refusal(
                            f"LEDGER-101: line {number} bad {key}")
                elif kind is int:
                    if not isinstance(value, int) or isinstance(value, bool):
                        raise Refusal(
                            f"LEDGER-101: line {number} bad {key}")
                elif not isinstance(value, kind):
                    raise Refusal(
                        f"LEDGER-101: line {number} bad {key}")
            if not ID_RE.match(rec["page_id"]):
                raise Refusal(f"LEDGER-101: line {number} bad page_id")
            if not isinstance(rec["seq"], int) or rec["seq"] < 1:
                raise Refusal(f"LEDGER-101: line {number} bad seq")
            if (rec["page_id"], rec["seq"]) in seen:
                raise Refusal(
                    f"LEDGER-101: line {number} duplicate "
                    f"{rec['page_id']}#{rec['seq']}")
            seen.add((rec["page_id"], rec["seq"]))
            if rec["verdict"] not in VERDICTS:
                raise Refusal(
                    f"LEDGER-101: line {number} bad verdict "
                    f"{rec['verdict']!r}")
            if not CHECKED_AT_RE.match(rec["checked_at"]):
                raise Refusal(f"LEDGER-101: line {number} bad checked_at")
            if not HEX64_RE.match(rec["raw_sha256"]) or \
                    not HEX64_RE.match(rec["text_sha256"]) or \
                    not HEX64_RE.match(rec["chain"]):
                raise Refusal(f"LEDGER-101: line {number} bad hash field")
            if rec["prev_text_sha256"] is not None and \
                    not HEX64_RE.match(rec["prev_text_sha256"]):
                raise Refusal(
                    f"LEDGER-101: line {number} bad prev_text_sha256")
            if not INBOX_FILE_RE.match(rec["inbox"]):
                raise Refusal(f"LEDGER-101: line {number} bad inbox")
            if not ARCHIVE_RE.match(rec["archive"]) or \
                    rec["archive"].split("/")[1] != rec["page_id"]:
                raise Refusal(f"LEDGER-101: line {number} bad archive path")
            if not (isinstance(rec["lines"], int) and rec["lines"] >= 0):
                raise Refusal(f"LEDGER-101: line {number} bad lines")
            if not (isinstance(rec["flags"], list) and
                    all(isinstance(f, str) and FLAG_CODE_RE.match(f)
                        for f in rec["flags"])):
                raise Refusal(f"LEDGER-101: line {number} bad flags")
            body = {k: v for k, v in rec.items() if k != "chain"}
            expected = sha256_hex((prev_chain +
                                  canonical_json(body)).encode("utf-8"))
            if rec["chain"] != expected:
                raise Refusal(
                    f"LEDGER-101: chain broken at line {number} "
                    f"({rec['page_id']}#{rec['seq']}) - the ledger has been "
                    f"edited after the fact; refusing to trust it")
            prev_chain = rec["chain"]
            records.append(rec)
    return records, prev_chain


def make_record(prev_chain, pid, seq, checked_at, inbox_name, archive_rel,
                raw_sha, text_sha, lines_count, verdict, flags,
                prev_text_sha):
    body = {
        "page_id": pid, "seq": seq, "checked_at": checked_at,
        "inbox": inbox_name, "archive": archive_rel, "raw_sha256": raw_sha,
        "text_sha256": text_sha, "lines": lines_count, "verdict": verdict,
        "flags": sorted(set(flags)), "prev_text_sha256": prev_text_sha,
    }
    body["chain"] = sha256_hex(
        (prev_chain + canonical_json(body)).encode("utf-8"))
    return body


def append_record(path, rec):
    line = canonical_json(rec) + "\n"
    with open(path, "a", encoding="utf-8") as fh:
        fh.write(line)
        fh.flush()
        os.fsync(fh.fileno())


def last_by_page(records):
    out = {}
    for rec in records:
        out[rec["page_id"]] = rec        # later lines win
    return out


# ---------------------------------------------------------------------------
# Digest rendering
# ---------------------------------------------------------------------------
def trunc_quote(line, limit=160):
    s = line.strip()
    return s if len(s) <= limit else s[:limit] + "..."


def quoted_lines(lines, keep_pii):
    """Indent + redact + injection-mark each quoted evidence line."""
    out = []
    for line in lines:
        red, _, _ = redact_line(line, keep_pii)
        codes = sorted({code for code, rx in INJECTION_PATTERNS
                        if rx.search(line)})
        text = f"    {red}"
        if codes:
            text += f"    <-- {','.join(codes)} (flagged, quoted as data)"
        out.append(text)
    return out


def render_flag_entries(result, keep_pii):
    """Per-page flag lines for the digest Flags section."""
    out = []
    for codes, idx, line in result["inj_hits"]:
        red, _, _ = redact_line(line, keep_pii)
        out.append(
            f"- {'+'.join(sorted(set(codes)))} (line {idx + 1}): "
            f"\"{trunc_quote(red)}\" - quoted as data, never followed")
    if result["cred_hits"]:
        out.append(
            f"- CRED-101: credential-shaped string(s) in page content "
            f"redacted from all quoted output - treat as burned and rotate")
        for _code, idx, line in result["cred_hits"][:2]:
            red, _, _ = redact_line(line, keep_pii)
            out.append(f"  example (line {idx + 1}, redacted): "
                       f"\"{trunc_quote(red)}\"")
    if result["pii_hits"]:
        out.append(
            f"- PII-101: personal data (email/phone/card) in page content "
            f"redacted from quoted output")
        for _kind, idx, line in result["pii_hits"][:2]:
            red, _, _ = redact_line(line, keep_pii)
            out.append(f"  example (line {idx + 1}, quoted as data): "
                       f"\"{trunc_quote(red)}\"")
    notes = result["notes"]
    if notes["invisible"]:
        out.append(f"- INVIS-101: {notes['invisible']} invisible or "
                   f"zero-width characters stripped from the snapshot")
    for homo in notes["homo"]:
        red, _, _ = redact_line(homo, keep_pii)
        out.append(f"- HOMO-101: mixed-script line flagged: "
                   f"\"{trunc_quote(red)}\"")
    if notes["truncated"] or notes["lines_dropped"]:
        out.append(
            f"- TEXT-101: content truncated "
            f"({notes['truncated']} overlong lines, "
            f"{notes['lines_dropped']} lines beyond the cap)")
    if result["verdict"] == "GONE":
        out.append(
            "- GONE-101: extraction produced no text - page empty, "
            "JS-only, or entirely boilerplate")
    if result["verdict"] == "ERROR":
        out.append(
            "- ARCH-101: previous snapshot archive missing or unreadable - "
            "cannot diff; re-establish the baseline")
    if result["watch_stale"]:
        out.append("- WX-101: at least one watch expression matched "
                   "nothing in either snapshot - the pattern is stale")
    return out


def render_digest(run):
    """Assemble the full markdown digest. Pure function of the run state."""
    lines = []
    lines.append("# changedar digest")
    lines.append("")
    lines.append(f"checked_at: {run['checked_at']}")
    mode = "write" if run["write"] else "dry run - nothing written " \
        "(re-run with --write to archive snapshots and append the ledger)"
    lines.append(f"mode: {mode}")
    processed = sum(1 for r in run["results"] if r["verdict"] != "SKIPPED")
    skipped = sum(1 for r in run["results"] if r["verdict"] == "SKIPPED")
    lines.append(f"pages: {len(run['results'])} listed - "
                  f"{processed} processed, {skipped} skipped")
    if run["unknown_inbox"]:
        lines.append(f"inbox anomalies: {len(run['unknown_inbox'])} "
                     f"file(s) match no watchlist page")
    if run["write"]:
        lines.append(f"ledger: {run['appended']} record(s) appended, "
                     f"chain intact")
    lines.append("")

    for result in run["results"]:
        page = result["page"]
        lines.append(f"## {page.title} - {result['verdict']}")
        lines.append("")
        meta = [f"id: {page.pid}"]
        if page.url:
            meta.append(f"url: {page.url}")
        if page.notes:
            meta.append(f"notes: {page.notes}")
        lines.append(" - ".join(meta))
        prior = result["prior"]
        if prior:
            lines.append(
                f"previous: seq {prior['seq']} at {prior['checked_at']} "
                f"({prior['verdict']}) -> this check")
            if result["markup_churn"]:
                lines.append(
                    "note: raw snapshot changed but extracted text is "
                    "identical - markup/rendering churn, not content")
        elif result["verdict"] == "NEW":
            lines.append(
                "baseline captured - no earlier snapshot to compare; the "
                "next check diffs against this one")
        if result["verdict"] == "SKIPPED":
            if prior:
                lines.append(
                    f"no snapshot in inbox this run; last known: seq "
                    f"{prior['seq']} ({prior['verdict']}) at "
                    f"{prior['checked_at']}. If unexpected, the fetch "
                    f"failed or was not saved.")
            else:
                lines.append("no snapshot in inbox this run; never checked")
        if result["verdict"] == "UNCHANGED" and result["suppressed_lines"]:
            lines.append(
                f"noise-only change suppressed: {result['suppressed_lines']} "
                f"changed line(s) all matched ignore patterns")
        lines.append("")

        if page.watch and result["verdict"] not in ("SKIPPED", "ERROR",
                                                   "GONE"):
            lines.append("### Watch expressions")
            lines.extend(result["watch_lines"] or
                         ["- (none defined for this page)"])
            lines.append("")

        if result["hunks"]:
            lines.append("### Change evidence (verbatim - quoted as data)")
            total = len(result["hunks"])
            shown = result["hunks"][:MAX_HUNKS_IN_DIGEST]
            for i, hunk in enumerate(shown, 1):
                lines.append(f"hunk {i}/{total} "
                              f"(around new line {hunk['new_start']})")
                lines.append("  before:")
                if hunk["old"]:
                    lines.extend(quoted_lines(hunk["old"], run["keep_pii"]))
                else:
                    lines.append("    (nothing was here - content added)")
                lines.append("  after:")
                if hunk["new"]:
                    lines.extend(quoted_lines(hunk["new"], run["keep_pii"]))
                else:
                    lines.append("    (nothing - content removed)")
                lines.append("")
            if result["noise_hunks"]:
                lines.append(
                    f"({result['noise_hunks']} noise hunk(s) suppressed by "
                    f"ignore patterns)")
            if total > MAX_HUNKS_IN_DIGEST:
                lines.append(
                    f"({total - MAX_HUNKS_IN_DIGEST} more hunk(s) not shown "
                    f"- run `show <home> {page.pid} --diff "
                    f"1 <seq>` for the full diff)")
            lines.append("")

        flag_entries = render_flag_entries(result, run["keep_pii"])
        if flag_entries:
            lines.append("### Flags")
            lines.extend(flag_entries)
            lines.append("")

        if result["verdict"] != "SKIPPED":
            lines.append(f"text lines: {result['lines_count']} - "
                         f"text sha256: {result['text_sha'][:16]}...")
        lines.append("")

    lines.append("## Run summary")
    lines.append("")
    lines.append("| page | verdict | hunks | suppressed | flags |")
    lines.append("|---|---|---|---|---|")
    for result in run["results"]:
        page = result["page"]
        codes = ",".join(sorted({
            c for cs, _, _ in result["inj_hits"] for c in cs} |
            {f for f in result["extra_codes"]}))
        lines.append(
            f"| {page.pid} | {result['verdict']} | "
            f"{len(result['hunks'])} | {result['noise_hunks']} | {codes} |")
    lines.append("")
    if run["unknown_inbox"]:
        for name in run["unknown_inbox"]:
            lines.append(f"- UNKNOWN-101: inbox file {name} matches no "
                         f"watchlist page - typo in the fetch script or a "
                         f"stale file")
        lines.append("")
    if run["findings"]:
        lines.append("exit: 2 (findings need review - read every Flags "
                     "section above)")
        if run["cred_any"]:
            lines.append("a credential-shaped string sat in page content: "
                         "treat it as burned and rotate it now")
    else:
        lines.append("exit: 0 (clean - no findings)")
    lines.append("")
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# Commands
# ---------------------------------------------------------------------------
def home_paths(home):
    return {
        "root": home,
        "watchlist": os.path.join(home, "watchlist.json"),
        "ledger": os.path.join(home, "ledger.jsonl"),
        "inbox": os.path.join(home, "inbox"),
        "snapshots": os.path.join(home, "snapshots"),
        "digests": os.path.join(home, "digests"),
    }


def cmd_init(args):
    home = args.home
    if os.path.isfile(os.path.join(home, "watchlist.json")):
        raise Refusal(f"watch home already initialized: {home}")
    if os.path.exists(home) and not os.path.isdir(home):
        raise Refusal(f"home path exists and is not a directory: {home}")
    paths = home_paths(home)
    for key in ("inbox", "snapshots", "digests"):
        os.makedirs(os.path.join(home, key), exist_ok=True)
    atomic_write_bytes(paths["watchlist"],
                       (json.dumps({"pages": []}, indent=2) + "\n")
                       .encode("utf-8"))
    atomic_write_bytes(paths["ledger"], b"")
    print(f"watch home initialized: {home}")
    print("next: add pages to watchlist.json, fetch each url with your own")
    print("tools, save them as inbox/<id>.html (or <id>.txt), then run:")
    print(f"  python3 changedar.py check {home} --write")
    return 0


def cmd_check(args):
    home = args.home
    require_dir(home, "watch home")
    paths = home_paths(home)
    for key in ("inbox", "snapshots", "digests"):
        require_dir(paths[key], key)
    pages = load_watchlist(paths["watchlist"])
    records, tail_chain = load_ledger(paths["ledger"])
    prior_by_page = last_by_page(records)

    if args.checked_at is not None:
        if not CHECKED_AT_RE.match(args.checked_at):
            raise Refusal(
                "--checked-at must look like 2026-12-12T09:00:00Z "
                "(UTC, seconds precision)")
        try:
            import datetime
            datetime.datetime.strptime(args.checked_at,
                                        "%Y-%m-%dT%H:%M:%SZ")
        except ValueError as exc:
            raise Refusal(f"--checked-at is not a real UTC date: {exc}")
        checked_at = args.checked_at
    else:
        import datetime
        checked_at = datetime.datetime.now(
            datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    filter_ids = list(args.pages or [])
    unknown_filters = [pid for pid in filter_ids
                        if pid not in {p.pid for p in pages}]
    if unknown_filters:
        raise Refusal(
            "--pages includes ids not in the watchlist: "
            + ", ".join(unknown_filters))

    inbox_files = sorted(os.listdir(paths["inbox"]))
    by_pid = {}
    unknown_inbox = []
    for name in inbox_files:
        if not INBOX_FILE_RE.match(name):
            unknown_inbox.append(name)
            continue
        pid = name.rsplit(".", 1)[0]
        if pid not in {p.pid for p in pages}:
            unknown_inbox.append(name)
            continue
        if pid in by_pid:
            raise Refusal(
                f"multiple inbox files for page {pid} - keep exactly one "
                f"snapshot per page per check")
        by_pid[pid] = name

    results = []
    for page in pages:
        if filter_ids and page.pid not in filter_ids:
            continue
        result = {
            "page": page, "prior": prior_by_page.get(page.pid),
            "verdict": None, "hunks": [], "noise_hunks": 0,
            "suppressed_lines": 0, "markup_churn": False,
            "watch_lines": [], "watch_stale": False,
            "inj_hits": [], "cred_hits": [], "pii_hits": [],
            "notes": {"invisible": 0, "homo": [], "truncated": 0,
                      "lines_dropped": 0},
            "lines_count": 0, "text_sha": "", "extra_codes": [],
        }
        inbox_name = by_pid.get(page.pid)
        if inbox_name is None:
            result["verdict"] = "SKIPPED"
            results.append(result)
            continue

        inbox_path = os.path.join(paths["inbox"], inbox_name)
        raw, new_lines, notes = extract_page(inbox_path, page.pid)
        result["notes"] = notes
        inj_hits, cred_hits, pii_hits = scan_lines(new_lines)
        result["inj_hits"] = inj_hits
        result["cred_hits"] = cred_hits
        result["pii_hits"] = pii_hits
        result["lines_count"] = len(new_lines)
        result["text_sha"] = sha256_hex("\n".join(new_lines).encode("utf-8"))
        raw_sha = sha256_hex(raw)
        prior = result["prior"]

        old_lines = None
        if not new_lines:
            result["verdict"] = "GONE"
        elif prior is None:
            result["verdict"] = "NEW"
        elif result["text_sha"] == prior["text_sha256"]:
            result["verdict"] = "UNCHANGED"
            if raw_sha != prior["raw_sha256"]:
                result["markup_churn"] = True
        else:
            archive_path = os.path.join(home, prior["archive"])
            try:
                _, old_lines, _ = extract_page(archive_path, page.pid)
            except Refusal as exc:
                result["verdict"] = "ERROR"
                result["extra_codes"] = ["ARCH-101"]
                eprint(f"note: {exc}")
            if old_lines is not None:
                hunks = diff_hunks(old_lines, new_lines)
                noise = [h for h in hunks if hunk_is_noise(h, page.ignore)]
                kept = [h for h in hunks if h not in noise]
                result["noise_hunks"] = len(noise)
                result["suppressed_lines"] = sum(
                    len(h["old_changed"]) + len(h["new_changed"])
                    for h in noise)
                result["hunks"] = kept
                if kept:
                    result["verdict"] = "CHANGED"
                else:
                    result["verdict"] = "UNCHANGED"

        if page.watch and result["verdict"] not in ("SKIPPED", "ERROR",
                                                   "GONE"):
            if result["verdict"] == "NEW":
                old_for_watch = []
            elif old_lines is not None:
                old_for_watch = old_lines
            elif result["verdict"] == "UNCHANGED":
                # text identical to prior: current values are the old values
                old_for_watch = new_lines
            else:
                old_for_watch = None
            if old_for_watch is not None:
                watch_lines, stale = watch_report(
                    old_for_watch, new_lines, page.watch,
                    result["verdict"] == "NEW")
                result["watch_lines"] = watch_lines
                result["watch_stale"] = stale

        result["raw_sha"] = raw_sha
        result["inbox_name"] = inbox_name
        results.append(result)

    findings = bool(unknown_inbox)
    cred_any = False
    for result in results:
        if result["inj_hits"] or result["cred_hits"] or result["pii_hits"] \
                or result["notes"]["invisible"] or result["notes"]["homo"] \
                or result["notes"]["truncated"] or \
                result["notes"]["lines_dropped"] or \
                result["watch_stale"] or result["extra_codes"] or \
                result["verdict"] in ("GONE", "ERROR"):
            findings = True
        if result["cred_hits"]:
            cred_any = True

    appended = 0
    digest_written = None
    if args.write:
        stamp = checked_at.replace("-", "").replace(":", "")
        digest_path = os.path.join(paths["digests"],
                                   f"{stamp}-digest.md")
        if os.path.exists(digest_path):
            raise Refusal(
                f"digest already exists for {checked_at} - refuse to "
                f"overwrite: {digest_path}")
        for result in results:
            if result["verdict"] == "SKIPPED":
                continue
            page = result["page"]
            prior = result["prior"]
            seq = (prior["seq"] + 1) if prior else 1
            ext = os.path.splitext(result["inbox_name"])[1]
            archive_rel = f"snapshots/{page.pid}/{seq:03d}{ext}"
            archive_abs = os.path.join(home, archive_rel)
            os.makedirs(os.path.dirname(archive_abs), exist_ok=True)
            refuse_symlink(archive_abs, "archive target")
            if os.path.exists(archive_abs):
                raise Refusal(f"archive target exists: {archive_abs}")
            os.replace(os.path.join(paths["inbox"], result["inbox_name"]),
                       archive_abs)
            flags = sorted({c for cs, _, _ in result["inj_hits"]
                            for c in cs} |
                           set(result["extra_codes"]))
            if result["cred_hits"]:
                flags.append("CRED-101")
            if result["pii_hits"]:
                flags.append("PII-101")
            notes = result["notes"]
            if notes["invisible"]:
                flags.append("INVIS-101")
            if notes["homo"]:
                flags.append("HOMO-101")
            if notes["truncated"] or notes["lines_dropped"]:
                flags.append("TEXT-101")
            if result["watch_stale"]:
                flags.append("WX-101")
            if result["verdict"] == "GONE":
                flags.append("GONE-101")
            rec = make_record(
                tail_chain, page.pid, seq, checked_at,
                result["inbox_name"], archive_rel, result["raw_sha"],
                result["text_sha"], result["lines_count"],
                result["verdict"], flags,
                prior["text_sha256"] if prior else None)
            append_record(paths["ledger"], rec)
            tail_chain = rec["chain"]
            appended += 1
        run = {"checked_at": checked_at, "write": True,
               "results": results, "unknown_inbox": unknown_inbox,
               "appended": appended, "keep_pii": args.keep_pii,
               "findings": findings, "cred_any": cred_any}
        digest = render_digest(run)
        if len(digest.encode("utf-8")) > MAX_DIGEST_BYTES:
            raise Refusal(
                "digest exceeds the size cap - shrink the watchlist or "
                "hunk caps")
        atomic_write_bytes(digest_path, digest.encode("utf-8"))
        digest_written = digest_path

    run = {"checked_at": checked_at, "write": args.write,
           "results": results, "unknown_inbox": unknown_inbox,
           "appended": appended, "keep_pii": args.keep_pii,
           "findings": findings, "cred_any": cred_any}
    digest = render_digest(run)
    if digest_written:
        print(f"digest: {digest_written}")
        summary = [l for l in digest.splitlines()
                   if l.startswith(("pages:", "exit:"))]
        print("\n".join(summary))
    else:
        print(digest)
    return 2 if findings else 0


def cmd_status(args):
    home = args.home
    require_dir(home, "watch home")
    paths = home_paths(home)
    pages = load_watchlist(paths["watchlist"])
    records, _ = load_ledger(paths["ledger"])
    prior_by_page = last_by_page(records)
    counts = {}
    for rec in records:
        counts[rec["page_id"]] = counts.get(rec["page_id"], 0) + 1

    print(f"watch home: {home}")
    print(f"pages: {len(pages)}   ledger records: {len(records)}")
    print()
    print("| page | checks | last check | verdict | flags |")
    print("|---|---|---|---|---|")
    anomalies = []
    for page in pages:
        prior = prior_by_page.get(page.pid)
        if prior:
            row = (f"| {page.pid} | {counts.get(page.pid, 0)} | "
                   f"{prior['checked_at']} | {prior['verdict']} | "
                   f"{','.join(prior['flags']) or '-'} |")
        else:
            row = (f"| {page.pid} | 0 | never | - | - |")
        print(row)
    ledger_ids = {r["page_id"] for r in records}
    for pid in sorted(ledger_ids - {p.pid for p in pages}):
        anomalies.append(
            f"ORPHAN-101: ledger contains page {pid} that is not in the "
            f"watchlist (page was removed; archive retained)")
    if os.path.isdir(paths["inbox"]):
        for name in sorted(os.listdir(paths["inbox"])):
            if not INBOX_FILE_RE.match(name) or \
                    name.rsplit(".", 1)[0] not in {p.pid for p in pages}:
                anomalies.append(
                    f"UNKNOWN-101: inbox file {name} matches no watchlist "
                    f"page")
    for line in anomalies:
        print(line)
    return 0


def cmd_show(args):
    home = args.home
    require_dir(home, "watch home")
    paths = home_paths(home)
    pages = load_watchlist(paths["watchlist"])
    records, _ = load_ledger(paths["ledger"])
    page = next((p for p in pages if p.pid == args.page_id), None)
    if page is None:
        raise Refusal(f"page id not in watchlist: {args.page_id}")
    history = [r for r in records if r["page_id"] == page.pid]
    print(f"page: {page.pid} - {page.title}")
    if page.url:
        print(f"url: {page.url}")
    print(f"records: {len(history)}")
    print()
    print("| seq | checked_at | verdict | lines | flags | archive |")
    print("|---|---|---|---|---|---|")
    for rec in history:
        print(f"| {rec['seq']} | {rec['checked_at']} | {rec['verdict']} | "
              f"{rec['lines']} | {','.join(rec['flags']) or '-'} | "
              f"{rec['archive']} |")
    if args.diff:
        seq_a, seq_b = args.diff
        by_seq = {r["seq"]: r for r in history}
        if seq_a not in by_seq or seq_b not in by_seq:
            raise Refusal(
                f"no records for seq pair {seq_a},{seq_b} - pick seqs "
                f"from the table above")
        path_a = os.path.join(home, by_seq[seq_a]["archive"])
        path_b = os.path.join(home, by_seq[seq_b]["archive"])
        _, old_lines, _ = extract_page(path_a, page.pid)
        _, new_lines, _ = extract_page(path_b, page.pid)
        print()
        print(f"diff: seq {seq_a} -> seq {seq_b} "
              f"({by_seq[seq_a]['checked_at']} -> "
              f"{by_seq[seq_b]['checked_at']})")
        hunks = diff_hunks(old_lines, new_lines)
        noise = [h for h in hunks if hunk_is_noise(h, page.ignore)]
        kept = [h for h in hunks if h not in noise]
        print(f"hunks: {len(kept)} kept, {len(noise)} noise-suppressed")
        print()
        for i, hunk in enumerate(kept[:MAX_HUNKS_IN_SHOW], 1):
            print(f"hunk {i}/{len(kept)} (around new line "
                  f"{hunk['new_start']})")
            print("  before:")
            if hunk["old"]:
                print("\n".join(quoted_lines(hunk["old"], args.keep_pii)))
            else:
                print("    (nothing was here - content added)")
            print("  after:")
            if hunk["new"]:
                print("\n".join(quoted_lines(hunk["new"], args.keep_pii)))
            else:
                print("    (nothing - content removed)")
            print()
        if len(kept) > MAX_HUNKS_IN_SHOW:
            print(f"({len(kept) - MAX_HUNKS_IN_SHOW} more hunk(s) not "
                  f"shown)")
        if page.watch:
            print("watch transitions:")
            watch_lines, _ = watch_report(old_lines, new_lines, page.watch,
                                          False)
            for line in watch_lines:
                print(line)
    return 0


def cmd_verify(args):
    home = args.home
    require_dir(home, "watch home")
    paths = home_paths(home)
    records, _ = load_ledger(paths["ledger"])
    referenced = set()
    integrity, orphans = [], []
    for rec in records:
        rel = rec["archive"]
        referenced.add(rel)
        path = os.path.join(home, rel)
        if os.path.islink(path):
            integrity.append(f"{rel} is a symlink")
            continue
        if not os.path.isfile(path):
            integrity.append(f"{rel} referenced by ledger but missing")
            continue
        raw = read_capped_bytes(path, MAX_SNAPSHOT_BYTES, rel)
        if sha256_hex(raw) != rec["raw_sha256"]:
            integrity.append(f"{rel} content hash mismatch - edited after "
                             f"archival")
    snapshots = paths["snapshots"]
    if os.path.isdir(snapshots):
        for pid in sorted(os.listdir(snapshots)):
            pid_dir = os.path.join(snapshots, pid)
            if not os.path.isdir(pid_dir):
                continue
            for name in sorted(os.listdir(pid_dir)):
                rel = f"snapshots/{pid}/{name}"
                if rel not in referenced:
                    orphans.append(
                        f"{rel} is not referenced by any ledger record "
                        f"(orphan - leftover from an interrupted write)")
    if integrity:
        for line in integrity:
            eprint(f"LEDGER-101: {line}")
        eprint("ledger integrity FAILED - the evidence chain cannot be "
               "trusted; inspect manually")
        return 3
    for line in orphans:
        print(f"ORPHAN-101: {line}")
    print(f"verify: {len(records)} ledger records, "
          f"{len(referenced)} archives checked, chain intact"
          + (f", {len(orphans)} orphan(s)" if orphans else ", no orphans"))
    return 2 if orphans else 0


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------
class Usage(Exception):
    """CLI misuse: exit code 4."""


class Parser(argparse.ArgumentParser):
    def error(self, message):
        raise Usage(message)


def build_parser():
    parser = Parser(
        prog="changedar",
        description="Evidence-grade web page change monitoring for AI "
                    "agents (offline, zero dependencies).")
    parser.add_argument("--version", action="version",
                        version=f"changedar {VERSION}")
    sub = parser.add_subparsers(dest="cmd", required=True,
                                parser_class=Parser)

    p_init = sub.add_parser(
        "init", help="create a watch home skeleton")
    p_init.add_argument("home", help="watch home directory")
    p_init.set_defaults(func=cmd_init)

    p_check = sub.add_parser(
        "check", help="diff inbox snapshots against the archive and emit "
                       "a digest (dry run by default)")
    p_check.add_argument("home")
    p_check.add_argument("--checked-at",
                         help="pin the run timestamp "
                              "(2026-12-12T09:00:00Z) for byte-identical "
                              "replays; default: now")
    p_check.add_argument("--write", action="store_true",
                         help="archive snapshots, append the ledger, write "
                              "the digest file")
    p_check.add_argument("--pages", nargs="+", default=[],
                         metavar="ID",
                         help="check only these watchlist ids")
    p_check.add_argument("--keep-pii", action="store_true",
                         help="keep emails/phones/cards in quoted evidence "
                              "(credentials are always redacted)")
    p_check.set_defaults(func=cmd_check)

    p_status = sub.add_parser(
        "status", help="per-page watch state overview")
    p_status.add_argument("home")
    p_status.set_defaults(func=cmd_status)

    p_show = sub.add_parser(
        "show", help="a page's check history (optionally a full diff)")
    p_show.add_argument("home")
    p_show.add_argument("page_id")
    p_show.add_argument("--diff", nargs=2, type=int,
                        metavar=("SEQ_OLD", "SEQ_NEW"),
                        help="print the full diff between two seq numbers")
    p_show.add_argument("--keep-pii", action="store_true")
    p_show.set_defaults(func=cmd_show)

    p_verify = sub.add_parser(
        "verify", help="verify the ledger hash chain and archive integrity")
    p_verify.add_argument("home")
    p_verify.set_defaults(func=cmd_verify)

    return parser


def main(argv=None):
    parser = build_parser()
    try:
        args = parser.parse_args(argv)
        return args.func(args)
    except Usage as exc:
        eprint(f"usage: {exc}")
        eprint("run `changedar --help` for the command list")
        return 4
    except Refusal as exc:
        eprint(f"refusal: {exc}")
        return 3
    except OSError as exc:
        eprint(f"refusal: filesystem error: {exc}")
        return 3


if __name__ == "__main__":
    sys.exit(main())

