# ProofCard

A small, dependency-free Python 3 script that turns private, NDA-bound Git history into aggregate, stripped JSON metadata (`schema_version: "1.0"`).

Designed for developers whose best work lives in private company or client repositories and who want to share high-level proof of consistency, tenure, and language mix in interviews—without uploading source code, commit messages, file paths, emails, or repository names.

> **Status:** Early release — review `extract_proof.py` in full and test on a throwaway repository before running against a work repository.

## Design Goals

- **Local execution:** Python makes no network calls (stdlib only) and passes `GIT_NO_LAZY_FETCH=1` to Git subprocesses to prevent partial-clone lazy fetching (see limitations below).
- **Zero dependencies:** Uses the Python 3 standard library only (no `pip install`).
- **Auditable:** Short, single-file script kept readable so you can inspect every line in minutes.
- **Read-only on Git:** Runs only `git rev-parse --show-toplevel` and `git log` with `--no-ext-diff`, `--no-textconv`, `--no-show-signature`, and `GIT_NO_LAZY_FETCH=1`. Refuses to write inside any target repository or `.git/` directory.
- **Strict allowlist output:** Emits only the 8 documented Schema v1.0 fields, verified by calendar/type/sum checks and a leak-guard scan before output.

## What Leaves vs. Never Leaves Your Repo

| Included in output JSON (`v1.0`) | Deliberately excluded |
| :--- | :--- |
| `schema_version` (`"1.0"`) | Source code and code diffs |
| `date_range` (`YYYY-MM` start and end) | Commit messages |
| `total_commits` (integer count) | Commit hashes / SHAs |
| `active_months` (integer count) | File names and file paths |
| `active_days_by_month` (`YYYY-MM`: count) | Branch names |
| `languages_pct` (aggregated language percentages) | Repository names and local folder paths |
| `commit_size_buckets` (`small`, `medium`, `large` counts) | Remote URLs and hostnames |
| `user_authored_only` (`true` / `false`) | Author names and author emails |

Filtering by `--author` email happens strictly in memory using exact case-insensitive matching against both the raw author email (`%ae`) and the mailmap-resolved email (`%aE`). Author emails are never passed into Git's regex `--author` flag, never printed, and never written to JSON.

## Example Output (`schema_version: "1.0"`)

```json
{
  "schema_version": "1.0",
  "date_range": { "from": "2024-01", "to": "2026-12" },
  "total_commits": 642,
  "active_months": 31,
  "active_days_by_month": { "2026-10": 18, "2026-11": 21, "2026-12": 14 },
  "languages_pct": { "TypeScript": 48, "Kotlin": 31, "Python": 21 },
  "commit_size_buckets": { "small": 402, "medium": 198, "large": 42 },
  "user_authored_only": true
}
```

## Requirements

- Python 3 (standard library only)
- Git installed and available on your `PATH`

## Usage

```bash
# Single author email, save output outside the repository
python3 extract_proof.py \
  --repo /path/to/your/private-repo \
  --author "you@company.com" \
  --out ./proof.json

# Multiple email aliases (repeatable --author)
python3 extract_proof.py \
  --repo /path/to/your/private-repo \
  --author "you@company.com" \
  --author "you@personal-alias.com" \
  --out ./proof.json

# Scope to a specific date range (YYYY-MM-DD or coarse YYYY-MM)
python3 extract_proof.py \
  --repo /path/to/your/private-repo \
  --author "you@company.com" \
  --since 2024-01 \
  --until 2026-12 \
  --out ./proof.json

# Combine multiple local repositories (repeatable --repo; identical resolved paths deduplicated)
python3 extract_proof.py \
  --repo /path/to/repo-one \
  --repo /path/to/repo-two \
  --author "you@company.com" \
  --out ./proof.json

# Restrict extraction to selected repo-relative folders (repeatable --include-dir)
python3 extract_proof.py \
  --repo /path/to/your/monorepo \
  --include-dir src \
  --include-dir packages/api \
  --author "you@company.com" \
  --out ./proof.json

# Preview JSON in stdout without writing any file
python3 extract_proof.py \
  --repo /path/to/your/private-repo \
  --author "you@company.com" \
  --dry-run
```

If `--author` is omitted, a warning is written to stderr and `user_authored_only` is set to `false`. If zero commits match (or if `--since`/`--until` is invalid, `--include-dir` escapes the repo, or `--out` points inside any selected repository or `.git/`), the script exits with a non-zero status and writes no JSON file.

Once generated, inspect `./proof.json` yourself, then open it locally in ProofCard Studio (`https://github.com/Argen-tal/proofcard-studio`) by following that repository's local browser setup and usage instructions. No hosted deployment is required.

## Selective Extraction Scopes

- **`--repo` (required, repeatable):** Selects one or more local Git repositories. Identical resolved repository paths are deduplicated. Distinct repositories are aggregated into one Schema v1.0 summary without writing repository names, paths, or counts; commits duplicated across separate clones/forks are **not** deduplicated because commit SHAs are never stored.
- **`--include-dir` (optional, repeatable):** Accepts repository-relative folder paths only (rejects absolute paths and `..` traversal). Matches directory prefixes in Python after Git extraction, using the **destination** path for renames. When set, only commits containing at least one non-binary, non-ignored file inside a selected folder count toward `total_commits`, `active_days_by_month`, `active_months`, `date_range`, and `commit_size_buckets`. Ignored files/directories remain excluded even inside a selected folder.
- **`--since` / `--until` (optional):** Accepts exact `YYYY-MM-DD` dates or coarse `YYYY-MM` months (expanded inclusively to the first/last day of the month). Applied in Python against `%ad` (`--date=short`).
- **`--author` (optional, repeatable):** Matches exact lowercased raw (`%ae`) or mailmap-resolved (`%aE`) author emails strictly in memory, so `.mailmap` repositories match either alias. Omitting `--author` includes all authors on `HEAD` and sets `user_authored_only: false`.

## Heuristics & Metric Rules

- **Merge commits excluded (`--no-merges`):** Prevents duplicate diff lines from inflating commit counts, size buckets, or language percentages.
- **Ignored noise:** Binary entries (`-` `-` in `--numstat`), common lockfiles (`package-lock.json`, `pnpm-lock.yaml`, `yarn.lock`, `Cargo.lock`, `poetry.lock`, `uv.lock`, `composer.lock`, `go.sum`), and generated/vendor directories (`node_modules/`, `dist/`, `build/`, `vendor/`, `.next/`, `target/`, `out/`, `__pycache__/`) are excluded from changed-line and language totals.
- **Commit size buckets:** Calculated from each matched commit's non-binary, non-ignored changed lines (`added + deleted`):
  - `small`: `<= 50` lines
  - `medium`: `51–250` lines
  - `large`: `> 250` lines
  - Always satisfies `small + medium + large == total_commits`.
- **Language percentages (`languages_pct`):** Mapped strictly from file extensions (using destination extensions for Git renames) weighted by changed lines (`added + deleted`). Converted to integer percentages summing to `100` via the largest-remainder method (tie-broken by descending raw count, then ascending language name). Languages rounding to `0%` are omitted while keeping the sum at `100`. If no recognized code lines exist, `{}` is emitted. Sorted descending by percentage, then ascending by language name.
- **Branch scope (`HEAD` only):** `git log` walks only the currently checked-out branch (`HEAD`, without `--all`), so run it from your main/default branch.
- **Zero-line commits:** When `--include-dir` is **not** set, commits with zero counted lines (such as `--allow-empty` or binary/ignored-only commits) still count toward `total_commits` and fall into the `small` bucket (`<= 50`).
- **Date basis & reporting precision:** All commit filtering (`--since`/`--until`), active-day counts, monthly counts, and `date_range` use one consistent basis: the author's calendar date (`%ad` with `--date=short`, in the commit's recorded timezone). Only `YYYY-MM-DD` is requested from Git—no hours, minutes, seconds, or timezone offsets are read, so work-hour patterns are never exposed. Output reports coarse `YYYY-MM` ranges and monthly integer counts only (no daily or weekly breakdown fields exist in Schema v1.0).
- **Activity counts:** Counts unique `YYYY-MM-DD` author dates per `YYYY-MM` month, sorted chronologically (deduplicated across repositories when `--repo` is repeated).

## Privacy & Data Flow

- **What the extractor reads and processes temporarily in memory:**
  - `git rev-parse --show-toplevel` (with `GIT_NO_LAZY_FETCH=1`) to confirm each `--repo` is a valid Git repository and guard `--out`.
  - `git log` (`-z --numstat --date=short --no-merges --no-ext-diff --no-textconv --no-show-signature`, with `GIT_NO_LAZY_FETCH=1`) emitting `%ad` (`YYYY-MM-DD`), raw `%ae` and mailmap-resolved `%aE` author emails, numeric line counts, and changed file paths.
  - Author emails (`%ae`, `%aE`) and changed file paths are inspected transiently in Python memory to filter commits, check `--include-dir` / ignore rules, and map file extensions. If `git log` fails, a bounded snippet of stderr is classified in memory into a generic, leak-safe error message without echoing raw stderr content.
  - Exact `YYYY-MM-DD` author dates are retained in a temporary in-memory aggregation structure (`active_by_month`) until extraction completes and they are collapsed into `YYYY-MM` integer counts.
  - Dropping or clearing Python references (`.clear()`, reassigning variables) makes objects eligible for garbage collection only—it is **not** secure memory erasure (memory pages are not overwritten or zeroed).
- **What is never written to output:** Source code, code diffs, commit messages, commit SHAs, branch names, file names/paths, author names/emails, repository names/local paths, remote URLs, client identifiers, exact `YYYY-MM-DD` dates, and exact commit hours/timezones.
- **What it writes:** Exactly the 8 allowlisted Schema v1.0 fields as UTF-8 JSON to `--out` (creating missing parent directories safely after verifying the resolved path is outside every target repository and `.git/` directory) or to stdout with `--dry-run`. Before serialization, the validator enforces exact keys, valid `YYYY-MM` calendar months (rejecting year `0000` and invalid months `00`/`13+`), `date_range.from <= date_range.to`, every `active_days_by_month` key falling within `date_range.from`–`date_range.to`, valid day counts per month, integer/boolean types, known language names, and sum invariants, followed by a regex leak-guard check against email-like strings, URL/SSH references, and absolute local paths. No writes ever occur inside any target repository or `.git/` directory.
- **Network behavior and limitations:** `extract_proof.py` imports no networking modules and makes no accounts, telemetry, or network calls of its own, and sets `GIT_NO_LAZY_FETCH=1` on both `git rev-parse` and `git log` to prevent Git from lazily fetching missing objects from partial clones. However, the script cannot guarantee universal OS-level network isolation: older Git versions without `GIT_NO_LAZY_FETCH` support, custom `git` wrappers on `PATH`, or environment-level Git behavior fall outside the script's control. Disconnect networking if you require strict isolation.
- **Known limitations of metadata redaction:** Even stripped aggregate summaries (such as exact start/end months paired with a distinctive language mix or commit volume) can sometimes imply employer, client, or project context. Exact `%ae`/`%aE` matching does not cover aliases you do not pass explicitly (or that are not mapped in `.mailmap`).

## Engineering Signal Boundaries

Git activity metadata summarizes **history volume, span, and extension-based language mix only**—it does **not** measure code quality, architecture ownership, review effort, business impact, or engineering productivity. Schema v1.0 intentionally omits:

- **Merge activity counts:** Local `git merge` commits are excluded (`--no-merges`) and cannot reliably distinguish code-reviewed pull requests from local branch merges, rebases, or squash-merges.
- **Weekly/daily timelines or lifecycle scores:** Adding extra fields such as merge counts or tenure labels would require a future versioned schema change rather than breaking Schema v1.0.

## Verify Before You Trust It

1. **Read `extract_proof.py`:** Confirm it imports only Python standard-library modules, sets `shell=False` and `GIT_NO_LAZY_FETCH=1`, passes `--no-ext-diff`, `--no-textconv`, and `--no-show-signature`, and contains no networking modules.
2. **Test on a throwaway repo first:** Create a temporary local repository with a few dummy commits, run the script against it, and inspect the output JSON line by line.
3. **Run offline:** Disconnect your network while running the script (especially on older Git versions or partial clones) to confirm it does not require external access.
4. **Inspect the output:** Verify that no emails, paths, hashes, commit messages, or repository identifiers appear before sharing or loading the JSON locally in ProofCard Studio (`https://github.com/Argen-tal/proofcard-studio`).

## Running Tests

The repository includes a stdlib-only `unittest` suite using synthetic temporary Git repositories:

```bash
python3 -m unittest discover -s tests
```

## Repository Contents

- `extract_proof.py` — Local metadata extractor (Python 3 stdlib only).
- `tests/test_extract_proof.py` — Automated `unittest` suite using synthetic temporary repos.
- `README.md` — Schema contract, usage, heuristics, privacy notes, and verification instructions.
- `LICENSE` — Proprietary licence notice (All Rights Reserved).

Repository: `Argen-tal/proofcard-cli`

## NDA & Legal Note

Even aggregate metadata (such as exact project dates paired with a niche language breakdown) can sometimes reveal context about an employer or client. Always review your employment contract or NDA wording before sharing generated numbers publicly, and redact sensitive role descriptions when presenting your work. ProofCard formats metadata only and does not provide legal advice.

## License

Proprietary — All Rights Reserved. Copyright (c) 2026 Akintola Aramide Ayomide. See [LICENSE](./LICENSE).
