"""Stdlib unittest suite for extract_proof.py using synthetic temporary Git repos."""
from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

SCRIPT = Path(__file__).resolve().parent.parent / "extract_proof.py"
EXPECTED_KEYS = {
    "schema_version",
    "date_range",
    "total_commits",
    "active_months",
    "active_days_by_month",
    "languages_pct",
    "commit_size_buckets",
    "user_authored_only",
}


class ExtractProofTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="proofcard_ut_")
        self.root = Path(self._tmp.name)
        self._home = self.root / "_empty_home"
        self._home.mkdir()

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _run_cli(self, *args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, str(SCRIPT), *args],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
        )

    def _git(
        self,
        repo: Path,
        *args: str,
        email: str = "dev@company.com",
        name: str = "Dev",
        adate: str = "2026-01-10T12:00:00+00:00",
    ) -> subprocess.CompletedProcess[str]:
        env = os.environ.copy()
        env.update(
            {
                "GIT_AUTHOR_NAME": name,
                "GIT_AUTHOR_EMAIL": email,
                "GIT_COMMITTER_NAME": name,
                "GIT_COMMITTER_EMAIL": email,
                "GIT_AUTHOR_DATE": adate,
                "GIT_COMMITTER_DATE": adate,
                "GIT_CONFIG_NOSYSTEM": "1",
                "HOME": str(self._home),
            }
        )
        return subprocess.run(
            ["git", "-C", str(repo), *args],
            check=True,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            env=env,
        )

    def _init_repo(self, name: str) -> Path:
        repo = self.root / name
        repo.mkdir(parents=True, exist_ok=True)
        self._git(repo, "init", "-b", "main")
        self._git(repo, "config", "core.autocrlf", "false")
        self._git(repo, "remote", "add", "origin", "https://github.com/secret-org/private-repo.git")
        return repo

    def _write_lines(self, path: Path, count: int, prefix: str = "line") -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("".join(f"{prefix}_{i}\n" for i in range(count)), encoding="utf-8")

    def _assert_schema_v1(self, data: dict) -> None:
        self.assertEqual(set(data.keys()), EXPECTED_KEYS)
        self.assertEqual(data["schema_version"], "1.0")
        self.assertEqual(set(data["date_range"].keys()), {"from", "to"})
        self.assertIs(type(data["total_commits"]), int)
        self.assertIs(type(data["active_months"]), int)
        self.assertEqual(data["active_months"], len(data["active_days_by_month"]))
        self.assertEqual(set(data["commit_size_buckets"].keys()), {"small", "medium", "large"})
        self.assertEqual(sum(data["commit_size_buckets"].values()), data["total_commits"])
        if data["languages_pct"]:
            self.assertEqual(sum(data["languages_pct"].values()), 100)
        self.assertIs(type(data["user_authored_only"]), bool)

    def test_author_multi_alias_omitted_and_leak_safety(self) -> None:
        repo = self._init_repo("secret_repo_ident")
        self._write_lines(repo / "src" / "alpha.py", 10)
        self._git(repo, "add", ".")
        self._git(repo, "commit", "-m", "SECRET_MSG_ONE", email="dev@company.com", adate="2026-01-01T12:00:00+00:00")
        self._write_lines(repo / "src" / "beta.ts", 20)
        self._git(repo, "add", ".")
        self._git(repo, "commit", "-m", "SECRET_MSG_TWO", email="ALIAS@example.org", adate="2026-01-02T12:00:00+00:00")
        self._write_lines(repo / "src" / "gamma.go", 30)
        self._git(repo, "add", ".")
        self._git(repo, "commit", "-m", "OTHER_MSG", email="other@company.com", adate="2026-01-03T12:00:00+00:00")
        sha = self._git(repo, "rev-parse", "HEAD").stdout.strip()

        res = self._run_cli(
            "--repo", str(repo),
            "--author", " DEV@COMPANY.COM ",
            "--author", "alias@example.org",
            "--dry-run",
        )
        self.assertEqual(res.returncode, 0, res.stderr)
        data = json.loads(res.stdout)
        self._assert_schema_v1(data)
        self.assertEqual(data["total_commits"], 2)
        self.assertTrue(data["user_authored_only"])
        self.assertEqual(data["languages_pct"], {"TypeScript": 67, "Python": 33})

        combined = res.stdout + res.stderr
        for secret in (
            "dev@company.com", "alias@example.org", "DEV@COMPANY.COM",
            "SECRET_MSG_ONE", "SECRET_MSG_TWO", "secret_repo_ident",
            "private-repo.git", "alpha.py", "beta.ts", sha, sha[:7],
        ):
            self.assertNotIn(secret, combined)

        all_res = self._run_cli("--repo", str(repo), "--dry-run")
        self.assertEqual(all_res.returncode, 0, all_res.stderr)
        all_data = json.loads(all_res.stdout)
        self._assert_schema_v1(all_data)
        self.assertEqual(all_data["total_commits"], 3)
        self.assertFalse(all_data["user_authored_only"])

    def test_mailmap_matches_raw_and_canonical_emails(self) -> None:
        repo = self._init_repo("mailmap_repo")
        (repo / ".mailmap").write_text(
            "Canonical <canonical@corp.com> <raw-old@laptop.local>\n",
            encoding="utf-8",
        )
        self._write_lines(repo / "app.py", 15)
        self._git(repo, "add", ".")
        self._git(repo, "commit", "-m", "mapped commit", email="raw-old@laptop.local", adate="2026-02-01T12:00:00+00:00")
        self._write_lines(repo / "other.py", 5)
        self._git(repo, "add", ".")
        self._git(repo, "commit", "-m", "other commit", email="someone@corp.com", adate="2026-02-02T12:00:00+00:00")

        for author in ("raw-old@laptop.local", "CANONICAL@CORP.COM"):
            res = self._run_cli("--repo", str(repo), "--author", author, "--dry-run")
            self.assertEqual(res.returncode, 0, res.stderr)
            data = json.loads(res.stdout)
            self._assert_schema_v1(data)
            self.assertEqual(data["total_commits"], 1)
            self.assertTrue(data["user_authored_only"])
            self.assertNotIn("raw-old@laptop.local", res.stdout + res.stderr)
            self.assertNotIn("canonical@corp.com", res.stdout + res.stderr)

    def test_date_filtering_and_validation(self) -> None:
        repo = self._init_repo("date_repo")
        self._write_lines(repo / "a.py", 10)
        self._git(repo, "add", ".")
        self._git(repo, "commit", "-m", "leap", adate="2024-02-29T12:00:00+00:00")
        self._write_lines(repo / "b.py", 10)
        self._git(repo, "add", ".")
        self._git(repo, "commit", "-m", "mar", adate="2024-03-05T12:00:00+00:00")

        res_month = self._run_cli("--repo", str(repo), "--since", "2024-02", "--until", "2024-02", "--dry-run")
        self.assertEqual(res_month.returncode, 0, res_month.stderr)
        data = json.loads(res_month.stdout)
        self._assert_schema_v1(data)
        self.assertEqual(data["total_commits"], 1)
        self.assertEqual(data["date_range"], {"from": "2024-02", "to": "2024-02"})

        res_day = self._run_cli("--repo", str(repo), "--since", "2024-03-05", "--until", "2024-03-05", "--dry-run")
        self.assertEqual(res_day.returncode, 0, res_day.stderr)
        self.assertEqual(json.loads(res_day.stdout)["total_commits"], 1)

        res_leap_day = self._run_cli("--repo", str(repo), "--since", "2024-02-29", "--until", "2024-02-29", "--dry-run")
        self.assertEqual(res_leap_day.returncode, 0, res_leap_day.stderr)
        self.assertEqual(json.loads(res_leap_day.stdout)["total_commits"], 1)

        # Invalid date cases
        self.assertNotEqual(self._run_cli("--repo", str(repo), "--since", "2024-04", "--until", "2024-03", "--dry-run").returncode, 0)
        self.assertNotEqual(self._run_cli("--repo", str(repo), "--since", "0000-01", "--dry-run").returncode, 0)
        self.assertNotEqual(self._run_cli("--repo", str(repo), "--until", "0000-12", "--dry-run").returncode, 0)
        self.assertNotEqual(self._run_cli("--repo", str(repo), "--since", "2025-02-29", "--dry-run").returncode, 0)
        self.assertNotEqual(self._run_cli("--repo", str(repo), "--since", "2024-02-30", "--dry-run").returncode, 0)
        self.assertNotEqual(self._run_cli("--repo", str(repo), "--since", "2024-13", "--dry-run").returncode, 0)
        self.assertNotEqual(self._run_cli("--repo", str(repo), "--since", "2024-00", "--dry-run").returncode, 0)

    def test_multi_repo_dedup_and_overlapping_active_days(self) -> None:
        r1 = self._init_repo("repo_one")
        sub1 = r1 / "pkg1"
        sub2 = r1 / "pkg2"
        self._write_lines(sub1 / "a.py", 10)
        self._write_lines(sub2 / "b.ts", 10)
        self._git(r1, "add", ".")
        self._git(r1, "commit", "-m", "r1", adate="2026-03-10T10:00:00+00:00")

        r2 = self._init_repo("repo_two")
        self._write_lines(r2 / "c.go", 20)
        self._git(r2, "add", ".")
        self._git(r2, "commit", "-m", "r2", adate="2026-03-10T18:00:00+00:00")

        res = self._run_cli(
            "--repo", str(sub1),
            "--repo", str(sub2),
            "--repo", str(r2),
            "--dry-run",
        )
        self.assertEqual(res.returncode, 0, res.stderr)
        data = json.loads(res.stdout)
        self._assert_schema_v1(data)
        # sub1 and sub2 resolve to the same repo root (counted once: 1 commit + 1 from r2 = 2)
        self.assertEqual(data["total_commits"], 2)
        # Both commits share 2026-03-10 -> 1 unique active day
        self.assertEqual(data["active_days_by_month"], {"2026-03": 1})
        self.assertEqual(data["languages_pct"], {"Go": 50, "Python": 25, "TypeScript": 25})

    def test_include_dir_scoping_and_validation(self) -> None:
        repo = self._init_repo("mono_repo")
        self._write_lines(repo / "src" / "main.py", 20)
        self._git(repo, "add", ".")
        self._git(repo, "commit", "-m", "in src", adate="2026-04-01T12:00:00+00:00")
        self._write_lines(repo / "docs" / "guide.md", 30)
        self._git(repo, "add", ".")
        self._git(repo, "commit", "-m", "outside src", adate="2026-04-02T12:00:00+00:00")
        self._write_lines(repo / "node_modules" / "dep.js", 50)
        self._git(repo, "add", ".")
        self._git(repo, "commit", "-m", "ignored only", adate="2026-04-03T12:00:00+00:00")

        res = self._run_cli("--repo", str(repo), "--include-dir", "src", "--dry-run")
        self.assertEqual(res.returncode, 0, res.stderr)
        data = json.loads(res.stdout)
        self._assert_schema_v1(data)
        self.assertEqual(data["total_commits"], 1)
        self.assertEqual(data["languages_pct"], {"Python": 100})

        self.assertNotEqual(self._run_cli("--repo", str(repo), "--include-dir", "node_modules", "--dry-run").returncode, 0)
        self.assertNotEqual(self._run_cli("--repo", str(repo), "--include-dir", "/abs/path", "--dry-run").returncode, 0)
        self.assertNotEqual(self._run_cli("--repo", str(repo), "--include-dir", "../outside", "--dry-run").returncode, 0)

    def test_renames_copies_ignores_merges_empty_and_weird_filenames(self) -> None:
        repo = self._init_repo("complex_repo")
        self._git(repo, "config", "diff.renames", "copies")

        self._write_lines(repo / "old file.js", 25, prefix="common_line")
        self._write_lines(repo / "package-lock.json", 200)
        self._write_lines(repo / "vendor" / "lib.rb", 200)
        (repo / "img_old.png").write_bytes(b"\x89PNG\x00\x01\x02" * 40)
        self._git(repo, "add", ".")
        self._git(repo, "commit", "-m", "seed", adate="2026-05-01T12:00:00+00:00")

        # Code rename (>50% similarity -> destination .ts) + binary rename
        self._git(repo, "mv", "old file.js", "new café\tfile.ts")
        with (repo / "new café\tfile.ts").open("a", encoding="utf-8") as fh:
            fh.write("a\n" * 10)
        self._git(repo, "mv", "img_old.png", "img_new.png")
        self._git(repo, "add", ".")
        self._git(repo, "commit", "-m", "rename code and bin", adate="2026-05-02T12:00:00+00:00")

        # Copy commit (modify source + copy to .kt) + \x1e marker in filename
        self._write_lines(repo / "src_base.py", 20, prefix="copy_body")
        self._git(repo, "add", ".")
        self._git(repo, "commit", "-m", "copy base", adate="2026-05-03T12:00:00+00:00")
        (repo / "dst_copy.kt").write_text((repo / "src_base.py").read_text(encoding="utf-8") + "k\n" * 2, encoding="utf-8")
        with (repo / "src_base.py").open("a", encoding="utf-8") as fh:
            fh.write("p\n" * 2)
        self._write_lines(repo / "ctrl\x1ename.go", 10)
        self._git(repo, "add", ".")
        self._git(repo, "commit", "-m", "copy and ctrl name", adate="2026-05-04T12:00:00+00:00")

        # Empty commit + merge commit (merge must be excluded)
        self._git(repo, "commit", "--allow-empty", "-m", "empty", adate="2026-05-05T12:00:00+00:00")
        self._git(repo, "checkout", "-b", "feature")
        self._write_lines(repo / "feat.rs", 10)
        self._git(repo, "add", ".")
        self._git(repo, "commit", "-m", "feat", adate="2026-05-06T12:00:00+00:00")
        self._git(repo, "checkout", "main")
        self._git(repo, "merge", "--no-ff", "feature", "-m", "merge feat", adate="2026-05-07T12:00:00+00:00")

        res = self._run_cli("--repo", str(repo), "--dry-run")
        self.assertEqual(res.returncode, 0, res.stderr)
        data = json.loads(res.stdout)
        self._assert_schema_v1(data)
        # 5 main commits + 1 feature commit (merge excluded) = 6
        self.assertEqual(data["total_commits"], 6)
        self.assertNotIn("Ruby", data["languages_pct"])
        for lang in ("JavaScript", "TypeScript", "Python", "Kotlin", "Go", "Rust"):
            self.assertIn(lang, data["languages_pct"])

        # Unrecognized-only extensions emit languages_pct: {}
        docs_repo = self._init_repo("docs_only")
        self._write_lines(docs_repo / "notes.md", 15)
        self._git(docs_repo, "add", ".")
        self._git(docs_repo, "commit", "-m", "docs", adate="2026-05-10T12:00:00+00:00")
        docs_res = self._run_cli("--repo", str(docs_repo), "--dry-run")
        self.assertEqual(docs_res.returncode, 0, docs_res.stderr)
        docs_data = json.loads(docs_res.stdout)
        self._assert_schema_v1(docs_data)
        self.assertEqual(docs_data["languages_pct"], {})

    def test_read_only_guarantee_and_out_guards(self) -> None:
        repo = self._init_repo("ro_repo")
        self._write_lines(repo / "app.py", 10)
        self._git(repo, "add", ".")
        self._git(repo, "commit", "-m", "init", adate="2026-06-01T12:00:00+00:00")

        before = sorted(str(p.relative_to(repo)) for p in repo.rglob("*"))
        symlink_into_repo = self.root / "sym_out.json"
        symlink_into_repo.symlink_to(repo / "inside.json")
        existing_dir = self.root / "existing_dir"
        existing_dir.mkdir()

        for bad_out in (repo / "out.json", repo / ".git" / "out.json", symlink_into_repo, existing_dir):
            res = self._run_cli("--repo", str(repo), "--out", str(bad_out))
            self.assertNotEqual(res.returncode, 0, f"Expected failure for {bad_out}")

        nested_out = self.root / "new_parent" / "nested" / "proof.json"
        res_ok = self._run_cli("--repo", str(repo), "--out", str(nested_out))
        self.assertEqual(res_ok.returncode, 0, res_ok.stderr)
        self.assertTrue(nested_out.exists())
        self._assert_schema_v1(json.loads(nested_out.read_text(encoding="utf-8")))

        after = sorted(str(p.relative_to(repo)) for p in repo.rglob("*"))
        self.assertEqual(before, after)

    def test_broken_head_and_empty_repo_error_classification(self) -> None:
        empty = self._init_repo("empty_repo")
        empty_res = self._run_cli("--repo", str(empty), "--dry-run")
        self.assertNotEqual(empty_res.returncode, 0)
        self.assertIn("no commits yet", empty_res.stderr.lower())

        broken = self._init_repo("broken_head_repo")
        self._write_lines(broken / "app.py", 5)
        self._git(broken, "add", ".")
        self._git(broken, "commit", "-m", "init", adate="2026-07-01T12:00:00+00:00")
        (broken / ".git" / "HEAD").write_text("0" * 40 + "\n", encoding="utf-8")

        broken_res = self._run_cli("--repo", str(broken), "--dry-run")
        self.assertNotEqual(broken_res.returncode, 0)
        self.assertNotIn("no commits yet", broken_res.stderr.lower())
        self.assertIn("invalid or corrupt", broken_res.stderr.lower())
        self.assertNotIn("broken_head_repo", broken_res.stderr)
        self.assertNotIn(str(broken), broken_res.stderr)

        # Direct classification checks verify raw paths/emails/messages are never echoed.
        sys.path.insert(0, str(SCRIPT.parent))
        try:
            import extract_proof  # type: ignore[import-not-found]
        finally:
            sys.path.remove(str(SCRIPT.parent))

        cases = [
            (b"fatal: detected dubious ownership in repository at '/home/secret/client'", "dubious"),
            (b"error: Permission denied reading /home/secret/repo/.git", "permission denied"),
            (b"fatal: unexpected failure for secret@client.com at /Users/alice/private", "while reading repository history"),
        ]
        for raw_err, expected in cases:
            msg = extract_proof.classify_git_log_error(raw_err)
            self.assertIn(expected, msg.lower())
            for sensitive in ("/home/secret", "/Users/alice", "client", "secret@client.com"):
                self.assertNotIn(sensitive, msg)


if __name__ == "__main__":
    unittest.main()
