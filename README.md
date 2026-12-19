# ProofCard Extractor

A small, dependency-free Python 3 script that turns private, NDA-bound Git history into aggregate, stripped JSON metadata (`schema_version: "1.0"`).

Designed for developers whose best work lives in private company or client repositories and who want to share high-level proof of consistency, tenure, and language mix in interviews—without uploading source code, commit messages, file paths, emails, or repository names.

> **Status:** Early release / Planned implementation — review the script and verify CLI flags below before running against a work repository.

## Design Goals

- **Local & offline:** Runs entirely on your machine with no network calls.
- **Zero dependencies:** Uses the Python 3 standard library only (no `pip install`).
- **Auditable:** Deliberately kept short and readable so you can inspect every line before executing it.
- **Read-only on Git:** Never modifies repository history or writes inside `.git/`.
- **Strict allowlist output:** Writes only the documented Schema v1.0 fields.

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

Filtering by `--author` email happens strictly in memory; emails are never printed or written to the JSON file.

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

*(Adjust flags to match the final `extract_proof.py` implementation before publishing.)*

```bash
# Run against a local repository path and save output outside the repo
python3 extract_proof.py \
  --repo /path/to/your/private-repo \
  --author "you@company.com" \
  --out ./proof.json
```

Optional flags planned:
- Repeatable `--author` flags if you committed with multiple email aliases.
- `--since YYYY-MM-DD` / `--until YYYY-MM-DD` to scope a specific role or period.
- `--dry-run` to preview the JSON in your terminal before writing a file.

Once generated, inspect `./proof.json` yourself, then drop it into the client-side browser studio at `<studio-url>` to render your proof card. Nothing is uploaded when you open a JSON file in the studio.

## Verify Before You Trust It

1. **Read `extract_proof.py`:** Confirm it imports only Python standard-library modules and contains no networking modules (such as `urllib`, `http`, `socket`, or `ssl`).
2. **Test on a throwaway repo first:** Run the script on a temporary local repo with a few dummy commits and inspect the generated JSON line by line.
3. **Run offline:** Disconnect Wi-Fi/network if you want to confirm it requires no external access.
4. **Inspect the output:** Confirm no emails, paths, hashes, or repo identifiers appear before sharing or loading the file anywhere.

## Repository Contents

- `extract_proof.py` — Local metadata extractor (Python 3 stdlib only).
- `README.md` — Schema contract, usage, and privacy audit instructions.
- `LICENSE` — MIT License.

## NDA & Legal Note

Even aggregate metadata (such as exact project dates paired with a niche language breakdown) can sometimes reveal context about an employer or client. Always review your employment contract or NDA wording before sharing generated counts publicly, redact sensitive role descriptions, and use the studio's metric toggles to hide exact totals when needed. This tool formats metadata only and does not provide legal advice.

## License

MIT — see [LICENSE](./LICENSE).
