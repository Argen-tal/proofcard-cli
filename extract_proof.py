#!/usr/bin/env python3
"""ProofCard local Git metadata extractor (Schema v1.0).

Processes commit metadata transiently in memory via read-only Git commands,
sets GIT_NO_LAZY_FETCH=1 on Git subprocesses, excludes code, messages, hashes,
paths, emails, and repo identifiers from output, and emits only the 8 allowlisted
Schema v1.0 fields. Python 3 standard library only; no Python networking calls.
"""
from __future__ import annotations

import argparse
import calendar
from collections import defaultdict
import datetime
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import threading
from typing import BinaryIO, Iterator

SCHEMA_VERSION = "1.0"
EXPECTED_TOP_KEYS = {
    "schema_version", "date_range", "total_commits", "active_months",
    "active_days_by_month", "languages_pct", "commit_size_buckets",
    "user_authored_only",
}
HEADER_MARKER = "\x1ePROOFCARD\x1f"
# Leading/trailing NUL (%x00) isolates each commit header from -z numstat records.
# %ad with --date=short emits only YYYY-MM-DD (no hours, minutes, or timezone offset),
# avoiding work-hour exposure while keeping one date basis for filtering and aggregation.
# Both raw (%ae) and mailmap-resolved (%aE) author emails are checked in memory.
HEADER_FORMAT = "%x00%x1ePROOFCARD%x1f%ad%x1f%ae%x1f%aE%x00"
MAX_STDERR_BYTES = 4096

# Changed lines (added + deleted, non-binary, non-ignored) per commit bucket:
# small <= 50, medium 51..250, large > 250.
SMALL_MAX_LINES = 50
MEDIUM_MAX_LINES = 250

DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
MONTH_RE = re.compile(r"^\d{4}-\d{2}$")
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


def _is_valid_month(value: object) -> bool:
    if not isinstance(value, str) or not MONTH_RE.match(value):
        return False
    year, month = int(value[:4]), int(value[5:7])
    return 1 <= year <= 9999 and 1 <= month <= 12


def git_env() -> dict[str, str]:
    """Return a subprocess environment with Git partial-clone lazy fetch disabled."""
    env = os.environ.copy()
    env["GIT_NO_LAZY_FETCH"] = "1"
    return env


def parse_date_arg(value: str, flag: str, end_of_month: bool = False) -> str:
    """Accept YYYY-MM-DD or coarse YYYY-MM bounds (expanded to start/end of month)."""
    if MONTH_RE.match(value):
        if not _is_valid_month(value):
            fail(f"{flag} is not a valid calendar month.")
        year, month = int(value[:4]), int(value[5:7])
        day = calendar.monthrange(year, month)[1] if end_of_month else 1
        return f"{year:04d}-{month:02d}-{day:02d}"
    if not DATE_RE.match(value):
        fail(f"{flag} must use YYYY-MM-DD or YYYY-MM format.")
    try:
        datetime.date.fromisoformat(value)
    except ValueError:
        fail(f"{flag} is not a valid calendar date.")
    return value


def normalize_include_dir(raw_dir: str) -> tuple[str, ...]:
    """Normalize a repo-relative folder scope without echoing sensitive input."""
    cleaned = raw_dir.replace("\\", "/").strip()
    if not cleaned or cleaned.startswith("/") or re.match(r"^[A-Za-z]:", cleaned):
        fail("--include-dir must be a non-empty repository-relative path.")
    parts = [p for p in cleaned.split("/") if p and p != "."]
    if not parts or any(p == ".." for p in parts):
        fail("--include-dir must stay within the repository root.")
    return tuple(parts)


def resolve_repo_root(repo_arg: str) -> Path:
    repo_path = Path(repo_arg).expanduser()
    if not repo_path.is_dir():
        fail("--repo must point to an existing local directory.")
    try:
        result = subprocess.run(
            ["git", "-C", str(repo_path), "rev-parse", "--show-toplevel"],
            shell=False, capture_output=True, text=True,
            encoding="utf-8", errors="replace", check=False, env=git_env(),
        )
    except FileNotFoundError:
        fail("git executable was not found on PATH.")
    except OSError:
        fail("Unable to execute git for a specified --repo path.")
    if result.returncode != 0 or not result.stdout.strip():
        fail("A specified --repo path is not a valid Git repository.")
    return Path(result.stdout.strip()).resolve()


def validate_out_path(out_arg: str, repo_roots: list[Path]) -> Path:
    out_resolved = Path(out_arg).expanduser().resolve()
    for repo_root in repo_roots:
        if out_resolved == repo_root or repo_root in out_resolved.parents:
            fail("--out must not point inside a target Git repository.")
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


def inspect_numstat_path(
    raw_path: str,
    include_dirs: tuple[tuple[str, ...], ...] = (),
) -> tuple[bool, str]:
    """Return (should_skip, lowercase_ext) for one raw path, then discard it."""
    parts = [p for p in raw_path.replace("\\", "/").split("/") if p and p != "."]
    if not parts:
        return True, ""
    raw_dirs = tuple(parts[:-1])
    if include_dirs and not any(raw_dirs[:len(prefix)] == prefix for prefix in include_dirs):
        return True, ""
    dir_parts = {p.lower() for p in raw_dirs}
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


def _drain_stderr(stream: BinaryIO, buf: bytearray) -> None:
    """Drain stderr without blocking Git while capping retained error bytes."""
    while True:
        chunk = stream.read(1024)
        if not chunk:
            break
        if len(buf) < MAX_STDERR_BYTES:
            buf.extend(chunk[: MAX_STDERR_BYTES - len(buf)])


def classify_git_log_error(stderr_bytes: bytes) -> str:
    """Map Git stderr to a concise, leak-safe error message."""
    text = stderr_bytes.decode("utf-8", errors="replace").lower()
    if "does not have any commits yet" in text:
        return "git log failed: the repository has no commits yet."
    if "dubious ownership" in text or "safe.directory" in text:
        return "git log failed: dubious repository ownership (configure safe.directory in Git)."
    if any(
        tok in text
        for tok in (
            "bad object", "bad revision", "unknown revision",
            "invalid object", "ambiguous argument", "corrupt", "not a valid object",
        )
    ):
        return "git log failed: HEAD or a repository ref appears invalid or corrupt."
    if "permission denied" in text:
        return "git log failed: permission denied while reading the repository."
    return "git log failed while reading repository history."


def extract_from_repo(
    repo_root: Path,
    author_emails: set[str],
    since: str | None,
    until: str | None,
    include_dirs: tuple[tuple[str, ...], ...],
    buckets: dict[str, int],
    active_by_month: dict[str, set[str]],
    lang_lines: dict[str, int],
) -> int:
    # Filter by --since/--until in Python against %ad (not Git's committer-date filter)
    # so filtering, active days, monthly counts, and date_range share one date basis.
    cmd = [
        "git", "-C", str(repo_root), "-c", "core.quotepath=false", "log",
        "--no-merges", "--no-ext-diff", "--no-textconv", "--no-show-signature",
        "--date=short", "-z", "--numstat", f"--pretty=format:{HEADER_FORMAT}",
    ]
    try:
        proc = subprocess.Popen(
            cmd, shell=False, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            env=git_env(),
        )
    except FileNotFoundError:
        fail("git executable was not found on PATH.")
    except OSError:
        fail("Unable to start git log process.")

    assert proc.stdout is not None and proc.stderr is not None
    stderr_buf = bytearray()
    stderr_thread = threading.Thread(
        target=_drain_stderr, args=(proc.stderr, stderr_buf), daemon=True,
    )
    stderr_thread.start()
    filter_by_author = bool(author_emails)
    matched = False
    commit_date = ""
    commit_lines = 0
    commit_in_scope = False
    repo_commits = 0

    def finalize_commit() -> None:
        nonlocal repo_commits
        if not matched or (include_dirs and not commit_in_scope):
            return
        repo_commits += 1
        active_by_month[commit_date[:7]].add(commit_date)
        bucket_commit(commit_lines, buckets)

    records = iter_nul_records(proc.stdout)
    for raw_record in records:
        head = raw_record.lstrip("\r\n")
        raw_record = ""
        if not head:
            continue
        if head.startswith(HEADER_MARKER):
            finalize_commit()
            # parts: ["\x1ePROOFCARD", "%ad", "%ae", "%aE"]
            parts = head.split("\x1f")
            head = ""
            next_date = parts[1].strip() if len(parts) > 1 else ""
            raw_email = parts[2].strip().lower() if len(parts) > 2 else ""
            mapped_email = parts[3].strip().lower() if len(parts) > 3 else ""
            parts.clear()
            matched = (
                not filter_by_author
                or raw_email in author_emails
                or mapped_email in author_emails
            )
            raw_email = ""
            mapped_email = ""
            commit_lines = 0
            commit_in_scope = False
            commit_date = ""
            if matched and DATE_RE.match(next_date):
                if (since and next_date < since) or (until and next_date > until):
                    matched = False
                else:
                    commit_date = next_date
            else:
                matched = False
            next_date = ""
            continue

        cols = head.split("\t", 2)
        head = ""
        if len(cols) != 3:
            cols.clear()
            continue
        added_s, deleted_s, path_field = cols
        cols.clear()
        is_binary = added_s == "-" or deleted_s == "-"
        if path_field == "":
            # -z rename/copy record: <added>\t<deleted>\t\0<old_path>\0<new_path>\0
            old_path = next(records, None)
            new_path = next(records, None)
            del old_path
            if new_path is None:
                continue
            target_path = new_path
        else:
            target_path = path_field
        path_field = ""

        if not matched or is_binary:
            target_path = ""
            continue
        try:
            changed = int(added_s) + int(deleted_s)
        except ValueError:
            target_path = ""
            continue
        should_skip, ext = inspect_numstat_path(target_path, include_dirs)
        target_path = ""
        if should_skip:
            continue
        commit_in_scope = True
        commit_lines += changed
        lang = EXT_TO_LANG.get(ext)
        if lang and changed > 0:
            lang_lines[lang] += changed

    finalize_commit()
    returncode = proc.wait()
    stderr_thread.join()
    if returncode != 0:
        message = classify_git_log_error(bytes(stderr_buf))
        stderr_buf.clear()
        fail(message)
    stderr_buf.clear()
    return repo_commits


def extract_metadata(
    repo_roots: list[Path],
    author_emails: set[str],
    since: str | None,
    until: str | None,
    include_dirs: tuple[tuple[str, ...], ...] = (),
) -> dict:
    total_commits = 0
    buckets = {"small": 0, "medium": 0, "large": 0}
    active_by_month: dict[str, set[str]] = defaultdict(set)
    lang_lines: dict[str, int] = defaultdict(int)
    for repo_root in repo_roots:
        total_commits += extract_from_repo(
            repo_root, author_emails, since, until, include_dirs,
            buckets, active_by_month, lang_lines,
        )
    if total_commits == 0:
        fail("No matching commits found; no JSON file was written.")

    # Collapse per-day sets into YYYY-MM integer counts before leaving extraction.
    active_days = {m: len(active_by_month[m]) for m in sorted(active_by_month)}
    active_by_month.clear()
    months = list(active_days.keys())
    return {
        "schema_version": SCHEMA_VERSION,
        "date_range": {"from": months[0], "to": months[-1]},
        "total_commits": total_commits,
        "active_months": len(active_days),
        "active_days_by_month": active_days,
        "languages_pct": compute_languages_pct(lang_lines),
        "commit_size_buckets": buckets,
        "user_authored_only": bool(author_emails),
    }


def _is_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def verify_and_serialize(data: dict) -> str:
    allowed_langs = set(EXT_TO_LANG.values())
    dr, bk = data.get("date_range"), data.get("commit_size_buckets")
    ad = data.get("active_days_by_month")
    lp = data.get("languages_pct")
    valid = (
        set(data.keys()) == EXPECTED_TOP_KEYS
        and data["schema_version"] == SCHEMA_VERSION
        and isinstance(dr, dict) and set(dr.keys()) == {"from", "to"}
        and _is_valid_month(dr["from"]) and _is_valid_month(dr["to"])
        and dr["from"] <= dr["to"]
        and _is_int(data["total_commits"]) and data["total_commits"] > 0
        and _is_int(data["active_months"]) and isinstance(ad, dict)
        and data["active_months"] == len(ad)
        and all(
            _is_valid_month(k)
            and dr["from"] <= k <= dr["to"]
            and _is_int(v)
            and 1 <= v <= calendar.monthrange(int(k[:4]), int(k[5:7]))[1]
            for k, v in ad.items()
        )
        and isinstance(lp, dict)
        and all(k in allowed_langs and _is_int(v) and 1 <= v <= 100 for k, v in lp.items())
        and (not lp or sum(lp.values()) == 100)
        and isinstance(bk, dict) and set(bk.keys()) == {"small", "medium", "large"}
        and all(_is_int(v) and v >= 0 for v in bk.values())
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
        description="Extract aggregate, metadata-only, privacy-conscious Schema v1.0 JSON from local Git repo(s)."
    )
    parser.add_argument(
        "--repo", action="append", required=True,
        help="Path to a local Git repository (repeatable). Identical resolved paths are deduplicated.",
    )
    parser.add_argument(
        "--include-dir", action="append", default=[],
        help="Optional repo-relative folder to include (repeatable). Excludes other folders.",
    )
    parser.add_argument(
        "--author", action="append", default=[],
        help="Author email to match strictly in memory (repeatable). Never written to output.",
    )
    parser.add_argument("--since", help="Optional start date (YYYY-MM-DD or YYYY-MM).")
    parser.add_argument("--until", help="Optional end date (YYYY-MM-DD or YYYY-MM).")
    parser.add_argument("--out", help="Output JSON path (required unless --dry-run is set).")
    parser.add_argument("--dry-run", action="store_true", help="Print JSON to stdout; write no file.")
    args = parser.parse_args()

    if not args.dry_run and not args.out:
        fail("--out is required unless --dry-run is set.")
    since = parse_date_arg(args.since, "--since", end_of_month=False) if args.since else None
    until = parse_date_arg(args.until, "--until", end_of_month=True) if args.until else None
    if since and until and since > until:
        fail("--since cannot be later than --until.")

    include_dirs = tuple(dict.fromkeys(normalize_include_dir(p) for p in args.include_dir))
    author_emails = {entry.strip().lower() for entry in args.author}
    if any(not email for email in author_emails):
        fail("--author values must not be empty.")
    if not author_emails:
        print("Warning: no --author filter specified; including all authors in history.", file=sys.stderr)

    # Deduplicate identical resolved repository paths without retaining them in output.
    repo_roots = list(dict.fromkeys(resolve_repo_root(p) for p in args.repo))
    out_path = validate_out_path(args.out, repo_roots) if (args.out and not args.dry_run) else None
    data = extract_metadata(repo_roots, author_emails, since, until, include_dirs)
    author_emails.clear()
    repo_roots.clear()
    serialized = verify_and_serialize(data)

    if args.dry_run or out_path is None:
        sys.stdout.write(serialized)
        return
    try:
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(serialized, encoding="utf-8")
    except OSError:
        fail("Failed to write output JSON file.")


if __name__ == "__main__":
    main()
