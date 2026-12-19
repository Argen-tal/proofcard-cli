#!/usr/bin/env python3
"""ProofCard local Git metadata extractor (Schema v1.0).

Reads commit metadata in memory via read-only Git commands, discards code,
messages, hashes, paths, emails, and repo identifiers, and emits only the
8 allowlisted Schema v1.0 fields. Python 3 stdlib only; no network calls.
"""
from __future__ import annotations

import argparse
from collections import defaultdict
import datetime
import json
from pathlib import Path
import re
import subprocess
import sys
from typing import BinaryIO, Iterator

SCHEMA_VERSION = "1.0"
EXPECTED_TOP_KEYS = {
    "schema_version", "date_range", "total_commits", "active_months",
    "active_days_by_month", "languages_pct", "commit_size_buckets",
    "user_authored_only",
}
HEADER_MARKER = "\x1ePROOFCARD\x1f"
# Leading/trailing NUL (%x00) isolates each commit header from -z numstat records.
# %ad with --date=short uses the author's commit calendar date (YYYY-MM-DD) in its
# recorded timezone as the single date basis for filtering and all aggregations.
HEADER_FORMAT = "%x00%x1ePROOFCARD%x1f%ad%x1f%aE%x00"

# Changed lines (added + deleted, non-binary, non-ignored) per commit bucket:
# small <= 50, medium 51..250, large > 250.
SMALL_MAX_LINES = 50
MEDIUM_MAX_LINES = 250

DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
LEAK_PATTERNS = (
    ("email-like value", re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")),
    ("URL or SSH reference", re.compile(r"(?i)(?:https?://|ssh://|git@)")),
    ("absolute local path", re.compile(r"(?:/Users/|/home/|[A-Za-z]:\\\\?)")),
)
IGNORED_FILENAMES = {
    "package-lock.json", "pnpm-lock.yaml", "yarn.lock", "cargo.lock",
    "poetry.lock", "uv.lock", "composer.lock", "go.sum",
}
IGNORED_DIRS = {
    "node_modules", "dist", "build", "vendor",
    ".next", "target", "out", "__pycache__",
}
EXT_TO_LANG = {
    ".ts": "TypeScript", ".tsx": "TypeScript",
    ".js": "JavaScript", ".jsx": "JavaScript", ".mjs": "JavaScript", ".cjs": "JavaScript",
    ".py": "Python", ".kt": "Kotlin", ".kts": "Kotlin", ".java": "Java",
    ".go": "Go", ".rs": "Rust", ".c": "C", ".h": "C",
    ".cpp": "C++", ".cc": "C++", ".cxx": "C++", ".hpp": "C++",
    ".cs": "C#", ".rb": "Ruby", ".php": "PHP", ".swift": "Swift",
    ".dart": "Dart", ".sql": "SQL", ".sh": "Shell", ".bash": "Shell",
    ".html": "HTML", ".css": "CSS", ".scss": "SCSS", ".vue": "Vue", ".svelte": "Svelte",
}


def fail(message: str) -> None:
    print(f"Error: {message}", file=sys.stderr)
    sys.exit(1)


def parse_date_arg(value: str, flag: str) -> str:
    if not DATE_RE.match(value):
        fail(f"{flag} must use YYYY-MM-DD format.")
    try:
        datetime.date.fromisoformat(value)
    except ValueError:
        fail(f"{flag} is not a valid calendar date.")
    return value


def resolve_repo_root(repo_arg: str) -> Path:
    repo_path = Path(repo_arg).expanduser()
    if not repo_path.is_dir():
        fail("--repo must point to an existing local directory.")
    try:
        result = subprocess.run(
            ["git", "-C", str(repo_path), "rev-parse", "--show-toplevel"],
            shell=False, capture_output=True, text=True,
            encoding="utf-8", errors="replace", check=False,
        )
    except FileNotFoundError:
        fail("git executable was not found on PATH.")
    except OSError:
        fail("Unable to execute git for the specified --repo path.")
    if result.returncode != 0 or not result.stdout.strip():
        fail("--repo is not a valid Git repository.")
    return Path(result.stdout.strip()).resolve()


def validate_out_path(out_arg: str, repo_root: Path) -> Path:
    out_resolved = Path(out_arg).expanduser().resolve()
    if out_resolved == repo_root or repo_root in out_resolved.parents:
        fail("--out must not point inside the target Git repository.")
    if ".git" in out_resolved.parts:
        fail("--out must not point inside a .git directory.")
    return out_resolved


def iter_nul_records(stream: BinaryIO, chunk_size: int = 65536) -> Iterator[str]:
    """Yield NUL-delimited UTF-8 records without buffering full history."""
    buf = b""
    while True:
        chunk = stream.read(chunk_size)
        if not chunk:
            if buf:
                yield buf.decode("utf-8", errors="replace")
            return
        buf += chunk
        if b"\x00" in buf:
            parts = buf.split(b"\x00")
            buf = parts.pop()
            for part in parts:
                yield part.decode("utf-8", errors="replace")


def inspect_numstat_path(raw_path: str) -> tuple[bool, str]:
    """Return (is_ignored, lowercase_ext) for one raw path, then discard it."""
    parts = [p for p in raw_path.replace("\\", "/").split("/") if p and p != "."]
    if not parts:
        return True, ""
    dir_parts = {p.lower() for p in parts[:-1]}
    filename = parts[-1].lower()
    if filename in IGNORED_FILENAMES or (dir_parts & IGNORED_DIRS):
        return True, ""
    return False, Path(filename).suffix.lower()


def compute_languages_pct(lang_lines: dict[str, int]) -> dict[str, int]:
    """Largest-remainder integer percentages summing to 100 (or {})."""
    total = sum(lang_lines.values())
    if total <= 0:
        return {}
    entries = [
        (lang, count, *divmod(count * 100, total))
        for lang, count in lang_lines.items() if count > 0
    ]
    leftover = 100 - sum(base for _, _, base, _ in entries)
    ranked = sorted(entries, key=lambda item: (-item[3], -item[1], item[0]))
    pct_by_lang = {lang: base for lang, _, base, _ in entries}
    for lang, _, _, _ in ranked[:leftover]:
        pct_by_lang[lang] += 1
    nonzero = ((lang, pct) for lang, pct in pct_by_lang.items() if pct > 0)
    return dict(sorted(nonzero, key=lambda item: (-item[1], item[0])))


def bucket_commit(line_count: int, buckets: dict[str, int]) -> None:
    if line_count <= SMALL_MAX_LINES:
        buckets["small"] += 1
    elif line_count <= MEDIUM_MAX_LINES:
        buckets["medium"] += 1
    else:
        buckets["large"] += 1


def extract_metadata(
    repo_root: Path,
    author_emails: set[str],
    since: str | None,
    until: str | None,
) -> dict:
    # Filter by --since/--until in Python against %ad (not Git's committer-date filter)
    # so filtering, active days, monthly counts, and date_range share one date basis.
    cmd = [
        "git", "-C", str(repo_root), "-c", "core.quotepath=false", "log",
        "--no-merges", "--no-ext-diff", "--no-textconv", "--no-show-signature",
        "--date=short", "-z", "--numstat", f"--pretty=format:{HEADER_FORMAT}",
    ]
    try:
        proc = subprocess.Popen(
            cmd, shell=False, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
        )
    except FileNotFoundError:
        fail("git executable was not found on PATH.")
    except OSError:
        fail("Unable to start git log process.")

    assert proc.stdout is not None
    filter_by_author = bool(author_emails)
    total_commits = 0
    matched = False
    commit_lines = 0
    buckets = {"small": 0, "medium": 0, "large": 0}
    active_by_month: dict[str, set[str]] = defaultdict(set)
    lang_lines: dict[str, int] = defaultdict(int)

    records = iter_nul_records(proc.stdout)
    for raw_record in records:
        head = raw_record.lstrip("\r\n")
        if not head:
            continue
        if head.startswith(HEADER_MARKER):
            if matched:
                bucket_commit(commit_lines, buckets)
            # parts: ["\x1ePROOFCARD", "%ad", "%aE"]
            parts = head.split("\x1f")
            commit_date = parts[1].strip() if len(parts) > 1 else ""
            commit_email = parts[2].strip().lower() if len(parts) > 2 else ""
            matched = (not filter_by_author) or (commit_email in author_emails)
            commit_email = ""
            commit_lines = 0
            if matched and DATE_RE.match(commit_date):
                if (since and commit_date < since) or (until and commit_date > until):
                    matched = False
                else:
                    total_commits += 1
                    active_by_month[commit_date[:7]].add(commit_date)
            else:
                matched = False
            continue

        cols = head.split("\t", 2)
        if len(cols) != 3:
            continue
        is_binary = cols[0] == "-" or cols[1] == "-"
        if cols[2] == "":
            # -z rename/copy record: <added>\t<deleted>\t\0<old_path>\0<new_path>\0
            old_path = next(records, None)
            new_path = next(records, None)
            if old_path is None or new_path is None:
                continue
            del old_path
            target_path = new_path
        else:
            target_path = cols[2]

        if not matched or is_binary:
            continue
        try:
            changed = int(cols[0]) + int(cols[1])
        except ValueError:
            continue
        is_ignored, ext = inspect_numstat_path(target_path)
        target_path = ""
        if is_ignored:
            continue
        commit_lines += changed
        lang = EXT_TO_LANG.get(ext)
        if lang and changed > 0:
            lang_lines[lang] += changed

    if matched:
        bucket_commit(commit_lines, buckets)
    if proc.wait() != 0:
        fail("git log failed (the repository may have no commits yet).")
    if total_commits == 0:
        fail("No matching commits found; no JSON file was written.")

    active_days = {m: len(active_by_month[m]) for m in sorted(active_by_month)}
    months = list(active_days.keys())
    return {
        "schema_version": SCHEMA_VERSION,
        "date_range": {"from": months[0], "to": months[-1]},
        "total_commits": total_commits,
        "active_months": len(active_days),
        "active_days_by_month": active_days,
        "languages_pct": compute_languages_pct(lang_lines),
        "commit_size_buckets": buckets,
        "user_authored_only": filter_by_author,
    }


def _is_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def verify_and_serialize(data: dict) -> str:
    dr, bk = data.get("date_range"), data.get("commit_size_buckets")
    valid = (
        set(data.keys()) == EXPECTED_TOP_KEYS
        and data["schema_version"] == SCHEMA_VERSION
        and isinstance(dr, dict) and set(dr.keys()) == {"from", "to"}
        and isinstance(dr["from"], str) and isinstance(dr["to"], str)
        and _is_int(data["total_commits"]) and _is_int(data["active_months"])
        and isinstance(data["active_days_by_month"], dict)
        and all(isinstance(k, str) and _is_int(v) for k, v in data["active_days_by_month"].items())
        and isinstance(data["languages_pct"], dict)
        and all(isinstance(k, str) and _is_int(v) for k, v in data["languages_pct"].items())
        and (not data["languages_pct"] or sum(data["languages_pct"].values()) == 100)
        and isinstance(bk, dict) and set(bk.keys()) == {"small", "medium", "large"}
        and all(_is_int(v) for v in bk.values())
        and sum(bk.values()) == data["total_commits"]
        and isinstance(data["user_authored_only"], bool)
    )
    if not valid:
        fail("Internal schema error: output failed Schema v1.0 validation.")
    serialized = json.dumps(data, indent=2) + "\n"
    for label, pattern in LEAK_PATTERNS:
        if pattern.search(serialized):
            fail(f"Leak guard aborted output after detecting an unexpected {label}.")
    return serialized


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Extract aggregate, NDA-safe Schema v1.0 JSON metadata from a local Git repo."
    )
    parser.add_argument("--repo", required=True, help="Path to local Git repository.")
    parser.add_argument(
        "--author", action="append", default=[],
        help="Author email to match strictly in memory (repeatable). Never written to output.",
    )
    parser.add_argument("--since", help="Optional start date (YYYY-MM-DD).")
    parser.add_argument("--until", help="Optional end date (YYYY-MM-DD).")
    parser.add_argument("--out", help="Output JSON path (required unless --dry-run is set).")
    parser.add_argument("--dry-run", action="store_true", help="Print JSON to stdout; write no file.")
    args = parser.parse_args()

    if not args.dry_run and not args.out:
        fail("--out is required unless --dry-run is set.")
    since = parse_date_arg(args.since, "--since") if args.since else None
    until = parse_date_arg(args.until, "--until") if args.until else None
    if since and until and since > until:
        fail("--since cannot be later than --until.")

    author_emails = {entry.strip().lower() for entry in args.author}
    if any(not email for email in author_emails):
        fail("--author values must not be empty.")
    if not author_emails:
        print("Warning: no --author filter specified; including all authors in history.", file=sys.stderr)

    repo_root = resolve_repo_root(args.repo)
    out_path = validate_out_path(args.out, repo_root) if (args.out and not args.dry_run) else None
    data = extract_metadata(repo_root, author_emails, since, until)
    author_emails.clear()
    serialized = verify_and_serialize(data)

    if args.dry_run or out_path is None:
        sys.stdout.write(serialized)
        return
    try:
        out_path.write_text(serialized, encoding="utf-8")
    except OSError:
        fail("Failed to write output JSON file.")


if __name__ == "__main__":
    main()
