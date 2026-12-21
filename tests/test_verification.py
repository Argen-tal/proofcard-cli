"""Tests for ProofCard Verification Architecture & Creator Release Integrity.

Includes:
- Real CRYPTO_UNAVAILABLE behavior when OpenSSH ssh-keygen is absent.
- End-to-end Level 1, Level 2, Level 3, and Release Integrity tests using an
  isolated fake ssh-keygen executable stub (HMAC-SHA256) so OpenSSH argv,
  namespace separation, allowed_signers, revocation, historical verify-time,
  and weak-key rejection are exercised even when OpenSSH is not installed.
- Real Git repository Level 2 reproduction using extract_proof.py.
- Real OpenSSL RFC 3161 .tsq query generation & .ots magic-header inspection.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
import extract_proof  # noqa: E402
from proofcard_jcs import canonicalize_json, sha256_prefixed  # noqa: E402
import proofcard_verify_core as pvc  # noqa: E402

CLI = ROOT / "proofcard_cli.py"

STUB_SSH_KEYGEN = r"""#!/usr/bin/env python3
import hashlib, hmac, json, os, sys
from pathlib import Path

args = sys.argv[1:]

# Version probe
if args == ["-?"]:
    sys.stderr.write("OpenSSH_9.6p1 stub\n")
    sys.exit(0)

# Key algorithm/fingerprint inspection: -l -E sha256 -f <key>
if "-l" in args and "-f" in args:
    key_path = Path(args[args.index("-f") + 1])
    raw = key_path.read_text(encoding="utf-8").strip()
    if raw.startswith("WEAK_RSA"):
        sys.stdout.write("2048 SHA256:weakrsa000 test (RSA)\n")
        sys.exit(0)
    if raw.startswith("ENCRYPTED"):
        sys.stdout.write("256 SHA256:enc000000000 test (ED25519)\n")
        sys.exit(0)
    fp = hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]
    sys.stdout.write(f"256 SHA256:{fp} test (ED25519)\n")
    sys.exit(0)

# Sign: -Y sign -f <key> -n <namespace> [-O hashalg=sha256|sha512] <payload_file>
if len(args) >= 2 and args[0] == "-Y" and args[1] == "sign":
    key_path = Path(args[args.index("-f") + 1])
    namespace = args[args.index("-n") + 1]
    hash_alg = "sha512"
    if "-O" in args:
        opt = args[args.index("-O") + 1]
        if opt in ("hashalg=sha512", "hashalg=sha256"):
            hash_alg = opt.split("=", 1)[1]
        else:
            sys.stderr.write(f'Invalid -O option "{opt}"\n')
            sys.exit(1)
    payload_file = Path(args[-1])
    secret = key_path.read_text(encoding="utf-8").strip()
    if secret.startswith("ENCRYPTED"):
        sys.stderr.write("Load key: incorrect passphrase supplied to decrypt private key\n")
        sys.exit(255)
    payload = payload_file.read_bytes()
    mac = hmac.new(secret.encode("utf-8"), namespace.encode("utf-8") + b"\x00" + payload, hashlib.sha256).hexdigest()
    sig_obj = {
        "stub": "SSHSIG",
        "namespace": namespace,
        "hash_alg": hash_alg,
        "key_id": hashlib.sha256(secret.encode("utf-8")).hexdigest()[:16],
        "payload_sha256": hashlib.sha256(payload).hexdigest(),
        "mac": mac,
    }
    Path(f"{payload_file}.sig").write_text(
        "-----BEGIN SSH SIGNATURE-----\n" + json.dumps(sig_obj) + "\n-----END SSH SIGNATURE-----\n",
        encoding="utf-8",
    )
    sys.exit(0)

# Check novalidate: -Y check-novalidate -n <namespace> -s <sig_file>
if len(args) >= 2 and args[0] == "-Y" and args[1] == "check-novalidate":
    namespace = args[args.index("-n") + 1]
    sig_file = Path(args[args.index("-s") + 1])
    payload = sys.stdin.buffer.read()
    lines = sig_file.read_text(encoding="utf-8").splitlines()
    if len(lines) < 3 or not lines[0].startswith("-----BEGIN SSH SIGNATURE-----"):
        sys.stderr.write("Signature verification failed: invalid format\n")
        sys.exit(1)
    try:
        sig_obj = json.loads(lines[1])
    except Exception:
        sys.stderr.write("Signature verification failed: bad json\n")
        sys.exit(1)
    if sig_obj.get("namespace") != namespace:
        sys.stderr.write("Signature verification failed: namespace mismatch\n")
        sys.exit(1)
    if sig_obj.get("payload_sha256") != hashlib.sha256(payload).hexdigest():
        sys.stderr.write("Signature verification failed: incorrect signature\n")
        sys.exit(1)
    sys.exit(0)

# Verify: -Y verify -f <allowed_signers> -I <principal> -n <namespace> -s <sig_file> [-r <rev>] [-O verify-time=...]
if len(args) >= 2 and args[0] == "-Y" and args[1] == "verify":
    allowed_file = Path(args[args.index("-f") + 1])
    principal = args[args.index("-I") + 1]
    namespace = args[args.index("-n") + 1]
    sig_file = Path(args[args.index("-s") + 1])
    rev_file = Path(args[args.index("-r") + 1]) if "-r" in args else None
    payload = sys.stdin.buffer.read()
    lines = sig_file.read_text(encoding="utf-8").splitlines()
    try:
        sig_obj = json.loads(lines[1])
    except Exception:
        sys.stderr.write("Signature verification failed\n")
        sys.exit(1)
    if sig_obj.get("namespace") != namespace:
        sys.stderr.write("Signature verification failed: namespace mismatch\n")
        sys.exit(1)
    key_id = sig_obj.get("key_id", "")
    if rev_file and rev_file.is_file() and key_id in rev_file.read_text(encoding="utf-8"):
        sys.stderr.write("Signing key is revoked\n")
        sys.exit(1)
    matched = False
    for line in allowed_file.read_text(encoding="utf-8").splitlines():
        parts = line.strip().split()
        if len(parts) < 3 or parts[0] != principal:
            continue
        # Public key encodes secret string as base64("PUB:" + secret) for HMAC test stub.
        try:
            import base64
            decoded = base64.b64decode(parts[2]).decode("utf-8")
        except Exception:
            continue
        if not decoded.startswith("PUB:"):
            continue
        secret = decoded[4:]
        expected = hmac.new(secret.encode("utf-8"), namespace.encode("utf-8") + b"\x00" + payload, hashlib.sha256).hexdigest()
        if hmac.compare_digest(expected, sig_obj.get("mac", "")):
            matched = True
            break
    if not matched:
        sys.stderr.write("No principal matched / signature verification failed\n")
        sys.exit(1)
    sys.stdout.write(f'Good "{namespace}" signature for {principal}\n')
    sys.exit(0)

sys.stderr.write("Unsupported stub invocation\n")
sys.exit(2)
"""


def _make_stub_key(path: Path, secret: str) -> tuple[str, str]:
    path.write_text(secret + "\n", encoding="utf-8")
    os.chmod(path, 0o600)
    pub_b64 = base64.b64encode(f"PUB:{secret}".encode("utf-8")).decode("ascii")
    pub_line = f"ssh-ed25519 {pub_b64} stub-key"
    key_id = hashlib.sha256(secret.encode("utf-8")).hexdigest()[:16]
    return pub_line, f"SHA256:{key_id}"


class VerificationArchitectureTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="proofcard_vfy_")
        self.root = Path(self._tmp.name)
        self.stub = self.root / "ssh-keygen-stub"
        self.stub.write_text(STUB_SSH_KEYGEN, encoding="utf-8")
        self.stub.chmod(self.stub.stat().st_mode | stat.S_IEXEC)

        self.card = {
            "schema_version": "1.0",
            "date_range": {"from": "2026-01", "to": "2026-02"},
            "total_commits": 3,
            "active_months": 2,
            "active_days_by_month": {"2026-01": 2, "2026-02": 1},
            "languages_pct": {"Python": 100},
            "commit_size_buckets": {"small": 3, "medium": 0, "large": 0},
            "user_authored_only": True,
        }
        self.card_path = self.root / "card.json"
        self.card_path.write_text(json.dumps(self.card, indent=2) + "\n", encoding="utf-8")

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _init_git_repo(self, name: str) -> Path:
        repo = self.root / name
        repo.mkdir(parents=True, exist_ok=True)
        home = self.root / "_empty_home"
        home.mkdir(exist_ok=True)
        env = os.environ.copy()
        env.update({
            "GIT_AUTHOR_NAME": "Dev",
            "GIT_AUTHOR_EMAIL": "dev@example.org",
            "GIT_COMMITTER_NAME": "Dev",
            "GIT_COMMITTER_EMAIL": "dev@example.org",
            "GIT_CONFIG_NOSYSTEM": "1",
            "HOME": str(home),
        })
        subprocess.run(["git", "-C", str(repo), "init", "-b", "main"], env=env, check=True, capture_output=True)
        for i, dt in enumerate(("2026-01-05T12:00:00+00:00", "2026-01-12T12:00:00+00:00", "2026-02-03T12:00:00+00:00")):
            (repo / f"f{i}.py").write_text("x = 1\n" * 5, encoding="utf-8")
            e = dict(env)
            e["GIT_AUTHOR_DATE"] = dt
            e["GIT_COMMITTER_DATE"] = dt
            subprocess.run(["git", "-C", str(repo), "add", "."], env=e, check=True, capture_output=True)
            subprocess.run(["git", "-C", str(repo), "commit", "-m", f"c{i}"], env=e, check=True, capture_output=True)
        return repo

    def test_namespaces_and_status_vocabulary(self) -> None:
        self.assertEqual(
            pvc.ALL_NAMESPACES,
            (
                "proofcard-card-v1",
                "proofcard-meta-v1",
                "proofcard-attestation-v1",
                "proofcard-bundle-v1",
                "proofcard-release-v1",
            ),
        )
        for code in (
            "UNSIGNED_V1",
            "INVALID_SIGNATURE",
            "CRYPTO_UNAVAILABLE",
            "SIGNED_SELF_UNTRUSTED_KEY",
            "SIGNED_SELF_MATCHED_KEY",
            "REPRODUCED_MATCH",
            "ORG_ATTESTED_VALID",
            "ORG_KEY_EXPIRED_HISTORICAL",
            "ORG_KEY_REVOKED",
        ):
            self.assertIn(code, pvc.__dict__.values())

    def test_level1_unsigned_and_crypto_unavailable(self) -> None:
        res_unsigned = pvc.verify_card_signature(self.card_path, None, ssh_keygen_bin=str(self.stub))
        self.assertEqual(res_unsigned["status"], pvc.STATUS_UNSIGNED_V1)

        fake_sig = self.root / "fake.sig"
        fake_sig.write_text("dummy", encoding="utf-8")
        # Non-existent binary forces CRYPTO_UNAVAILABLE even on machines with OpenSSH.
        res_unavail = pvc.verify_card_signature(
            self.card_path, fake_sig, ssh_keygen_bin=str(self.root / "does_not_exist"),
        )
        self.assertEqual(res_unavail["status"], pvc.STATUS_CRYPTO_UNAVAILABLE)

    def test_level1_sign_verify_weak_key_encrypted_and_tamper(self) -> None:
        priv = self.root / "id_ed25519"
        pub_line, _ = _make_stub_key(priv, "CARD_KEY_SECRET_1")
        allowed = self.root / "allowed_signers"
        allowed.write_text(f"dev@example.org {pub_line}\n", encoding="utf-8")
        original_text = self.card_path.read_text(encoding="utf-8")

        sign_info = pvc.sign_card_file(
            self.card_path, priv, hash_alg="sha512", ssh_keygen_bin=str(self.stub),
        )
        self.assertEqual(sign_info["namespace"], "proofcard-card-v1")
        # Original card JSON is never modified.
        self.assertEqual(self.card_path.read_text(encoding="utf-8"), original_text)
        sig_path = self.root / "card.json.sig"
        self.assertTrue(sig_path.is_file())

        # Without allowed_signers -> SIGNED_SELF_UNTRUSTED_KEY (never trusted).
        untrusted = pvc.verify_card_signature(self.card_path, sig_path, ssh_keygen_bin=str(self.stub))
        self.assertEqual(untrusted["status"], pvc.STATUS_SIGNED_SELF_UNTRUSTED_KEY)
        self.assertTrue(untrusted["signature_valid"])
        self.assertFalse(untrusted["signer_trusted"])

        # With explicit allowed_signers + principal -> SIGNED_SELF_MATCHED_KEY.
        matched = pvc.verify_card_signature(
            self.card_path, sig_path,
            allowed_signers=allowed, principal="dev@example.org",
            ssh_keygen_bin=str(self.stub),
        )
        self.assertEqual(matched["status"], pvc.STATUS_SIGNED_SELF_MATCHED_KEY)
        self.assertTrue(matched["signer_trusted"])

        # Tampered card -> INVALID_SIGNATURE.
        tampered_card = self.root / "tampered.json"
        bad = dict(self.card, total_commits=4, commit_size_buckets={"small": 4, "medium": 0, "large": 0})
        tampered_card.write_text(json.dumps(bad), encoding="utf-8")
        tampered_res = pvc.verify_card_signature(
            tampered_card, sig_path,
            allowed_signers=allowed, principal="dev@example.org",
            ssh_keygen_bin=str(self.stub),
        )
        self.assertEqual(tampered_res["status"], pvc.STATUS_INVALID_SIGNATURE)

        # Revoked key without verify_time -> REVOCATION_TIME_UNRESOLVED; with verify_time -> ORG_KEY_REVOKED.
        rev_file = self.root / "revoked.krl"
        key_id = hashlib.sha256(b"CARD_KEY_SECRET_1").hexdigest()[:16]
        rev_file.write_text(key_id + "\n", encoding="utf-8")
        rev_unresolved = pvc.verify_card_signature(
            self.card_path, sig_path,
            allowed_signers=allowed, principal="dev@example.org",
            revocation_file=rev_file, ssh_keygen_bin=str(self.stub),
        )
        self.assertEqual(rev_unresolved["status"], pvc.STATUS_REVOCATION_TIME_UNRESOLVED)
        rev_confirmed = pvc.verify_card_signature(
            self.card_path, sig_path,
            allowed_signers=allowed, principal="dev@example.org",
            revocation_file=rev_file, verify_time="20260601000000",
            ssh_keygen_bin=str(self.stub),
        )
        self.assertEqual(rev_confirmed["status"], pvc.STATUS_ORG_KEY_REVOKED)

        # Reject weak RSA key & handle encrypted key gracefully without leaking secret.
        weak_key = self.root / "id_rsa"
        weak_key.write_text("WEAK_RSA\n", encoding="utf-8")
        with self.assertRaisesRegex(pvc.ProofCardError, "RSA"):
            pvc.sign_card_file(self.card_path, weak_key, ssh_keygen_bin=str(self.stub))

        enc_key = self.root / "id_enc"
        enc_key.write_text("ENCRYPTED_SECRET_VALUE\n", encoding="utf-8")
        with self.assertRaises(pvc.ProofCardError) as ctx:
            pvc.sign_card_file(self.card_path, enc_key, ssh_keygen_bin=str(self.stub))
        self.assertIn("passphrase", str(ctx.exception).lower())
        self.assertNotIn("ENCRYPTED_SECRET_VALUE", str(ctx.exception))

    def test_level2_metadata_and_reproduction(self) -> None:
        repo = self._init_git_repo("repro_repo")
        card_data = extract_proof.extract_metadata(
            [repo.resolve()], {"dev@example.org"}, "2026-01-01", "2026-02-28", (),
        )
        card_path = self.root / "repro_card.json"
        card_path.write_text(extract_proof.verify_and_serialize(card_data), encoding="utf-8")

        # NDA-redacted mode omits repo anchors and include_dirs.
        meta_nda = pvc.build_extraction_metadata(
            card_path,
            repo_roots=[repo.resolve()],
            disclosure_mode=pvc.DISCLOSURE_NDA_REDACTED,
            since="2026-01-01",
            until="2026-02-28",
            include_dirs=(("src",),),
            author_emails={"dev@example.org"},
        )
        self.assertEqual(meta_nda["repo_anchors"], [])
        self.assertIsNone(meta_nda["extraction_scope"]["include_dirs"])
        self.assertEqual(meta_nda["extraction_scope"]["author_filter_fingerprint"]["algorithm"], "sha256-salted")
        meta_nda_path = self.root / "card.nda.meta.json"
        meta_nda_path.write_text(json.dumps(meta_nda), encoding="utf-8")
        res_nda = pvc.reproduce_card_from_repos(
            card_path, meta_nda_path, repo_paths=[str(repo)], author_emails={"dev@example.org"},
        )
        self.assertEqual(res_nda["status"], pvc.STATUS_INSUFFICIENT_EVIDENCE)

        # Reproducible mode succeeds with REPRODUCED_MATCH.
        meta_repro = pvc.build_extraction_metadata(
            card_path,
            repo_roots=[repo.resolve()],
            disclosure_mode=pvc.DISCLOSURE_REPRODUCIBLE,
            since="2026-01-01",
            until="2026-02-28",
            include_dirs=(),
            author_emails={"dev@example.org"},
        )
        self.assertEqual(len(meta_repro["repo_anchors"]), 1)
        self.assertNotIn(str(repo), json.dumps(meta_repro))
        meta_repro_path = self.root / "card.repro.meta.json"
        meta_repro_path.write_text(json.dumps(meta_repro), encoding="utf-8")

        res_ok = pvc.reproduce_card_from_repos(
            card_path, meta_repro_path, repo_paths=[str(repo)], author_emails={"dev@example.org"},
        )
        self.assertEqual(res_ok["status"], pvc.STATUS_REPRODUCED_MATCH)

        # Wrong author -> REPRODUCTION_MISMATCH.
        res_bad_author = pvc.reproduce_card_from_repos(
            card_path, meta_repro_path, repo_paths=[str(repo)], author_emails={"other@example.org"},
        )
        self.assertEqual(res_bad_author["status"], pvc.STATUS_REPRODUCTION_MISMATCH)

        # Incompatible CLI major version -> INCOMPATIBLE_VERSION.
        bad_ver_meta = dict(meta_repro, cli_version="9.0.0")
        bad_ver_path = self.root / "card.badver.meta.json"
        bad_ver_path.write_text(json.dumps(bad_ver_meta), encoding="utf-8")
        res_ver = pvc.reproduce_card_from_repos(
            card_path, bad_ver_path, repo_paths=[str(repo)], author_emails={"dev@example.org"},
        )
        self.assertEqual(res_ver["status"], pvc.STATUS_INCOMPATIBLE_VERSION)

        # Metadata signing under proofcard-meta-v1.
        priv = self.root / "meta_key"
        pub_line, _ = _make_stub_key(priv, "META_KEY_SECRET")
        meta_sig = pvc.sign_metadata_file(meta_repro_path, priv, ssh_keygen_bin=str(self.stub))
        self.assertEqual(meta_sig["namespace"], "proofcard-meta-v1")
        allowed = self.root / "meta_allowed"
        allowed.write_text(f"dev@example.org {pub_line}\n", encoding="utf-8")
        vfy_meta = pvc.verify_metadata_signature(
            meta_repro_path, self.root / "card.repro.meta.json.sig",
            allowed_signers=allowed, principal="dev@example.org", ssh_keygen_bin=str(self.stub),
        )
        self.assertEqual(vfy_meta["status"], pvc.STATUS_SIGNED_SELF_MATCHED_KEY)

    def test_level3_dsse_attestation_and_trust_states(self) -> None:
        _, _, digest = pvc.load_and_canonicalize_card(self.card_path)
        k1 = self.root / "org_k1"
        pub1, kid1 = _make_stub_key(k1, "ORG_SECRET_1")
        k2 = self.root / "org_k2"
        pub2, kid2 = _make_stub_key(k2, "ORG_SECRET_2")

        payload = pvc.build_attestation_payload(
            card_sha256=digest,
            issuer_domain="acme.example",
            issuer_key_id=kid1,
            claim_scope=pvc.CLAIM_STATS_AND_AUTHORSHIP,
            period_from="2026-01",
            period_to="2026-02",
            issued_at="2026-03-01T12:00:00Z",
            notes="Verified internally.",
        )
        # Verify DSSE v1 PAE byte layout.
        raw_payload = canonicalize_json(payload)
        pae = pvc.dsse_pae(pvc.PAYLOAD_TYPE_ATTESTATION, raw_payload)
        self.assertTrue(pae.startswith(f"DSSEv1 {len(pvc.PAYLOAD_TYPE_ATTESTATION)} {pvc.PAYLOAD_TYPE_ATTESTATION} {len(raw_payload)} ".encode("ascii")))

        # Sign + co-sign (multiple signatures).
        env1 = pvc.create_dsse_attestation(payload, key_path=k1, key_id=kid1, ssh_keygen_bin=str(self.stub))
        env2 = pvc.create_dsse_attestation(
            payload, key_path=k2, key_id=kid2, existing_envelope=env1, ssh_keygen_bin=str(self.stub),
        )
        self.assertEqual(len(env2["signatures"]), 2)
        env_path = self.root / "card.attestation.json"
        env_path.write_text(json.dumps(env2), encoding="utf-8")

        # Without trust file -> SIGNED_SELF_UNTRUSTED_KEY (domain alone never proves authority).
        no_trust = pvc.verify_dsse_attestation(self.card_path, env_path, ssh_keygen_bin=str(self.stub))
        self.assertEqual(no_trust["status"], pvc.STATUS_SIGNED_SELF_UNTRUSTED_KEY)
        self.assertFalse(no_trust["signer_trusted"])

        # Active trusted issuer -> ORG_ATTESTED_VALID.
        trust_path = self.root / "org-trust.json"
        trust_path.write_text(json.dumps({
            "trust_schema_version": "1.0",
            "issuers": [{
                "issuer_domain": "acme.example",
                "principal": "attest@acme.example",
                "key_id": kid1,
                "public_key": pub1,
                "valid_from": "2026-01-01T00:00:00Z",
                "valid_until": "2027-01-01T00:00:00Z",
                "revoked": False,
                "revoked_at": None,
                "allowed_scopes": [pvc.CLAIM_STATS_AND_AUTHORSHIP],
            }],
        }), encoding="utf-8")
        ok = pvc.verify_dsse_attestation(
            self.card_path, env_path, trust_file=trust_path,
            verify_time="20260601000000", ssh_keygen_bin=str(self.stub),
        )
        self.assertEqual(ok["status"], pvc.STATUS_ORG_ATTESTED_VALID)
        self.assertTrue(ok["signer_trusted"])

        # Expired after issuance -> ORG_KEY_EXPIRED_HISTORICAL.
        expired_ok = pvc.verify_dsse_attestation(
            self.card_path, env_path, trust_file=trust_path,
            verify_time="20280101000000", ssh_keygen_bin=str(self.stub),
        )
        self.assertEqual(expired_ok["status"], pvc.STATUS_ORG_KEY_EXPIRED_HISTORICAL)

        # Revoked with no revoked_at -> REVOCATION_TIME_UNRESOLVED.
        trust_rev_unres = json.loads(trust_path.read_text(encoding="utf-8"))
        trust_rev_unres["issuers"][0]["revoked"] = True
        trust_path.write_text(json.dumps(trust_rev_unres), encoding="utf-8")
        unres = pvc.verify_dsse_attestation(
            self.card_path, env_path, trust_file=trust_path, ssh_keygen_bin=str(self.stub),
        )
        self.assertEqual(unres["status"], pvc.STATUS_REVOCATION_TIME_UNRESOLVED)

        # Revoked before issuance -> ORG_KEY_REVOKED.
        trust_rev_unres["issuers"][0]["revoked_at"] = "2026-02-01T00:00:00Z"
        trust_path.write_text(json.dumps(trust_rev_unres), encoding="utf-8")
        rev = pvc.verify_dsse_attestation(
            self.card_path, env_path, trust_file=trust_path, ssh_keygen_bin=str(self.stub),
        )
        self.assertEqual(rev["status"], pvc.STATUS_ORG_KEY_REVOKED)

    def test_optional_timestamps_tsq_and_ots_inspection(self) -> None:
        if shutil.which("openssl"):
            tsq_path = self.root / "card.tsq"
            info = pvc.create_rfc3161_query(self.card_path, tsq_path)
            self.assertEqual(info["format"], "tsq")
            self.assertTrue(tsq_path.is_file())
            self.assertGreater(tsq_path.stat().st_size, 0)

        # Synthetic OTS header + matching SHA-256 digest.
        _, canon, _ = pvc.load_and_canonicalize_card(self.card_path)
        digest_bytes = hashlib.sha256(canon).digest()
        ots_path = self.root / "card.ots"
        ots_path.write_bytes(b"\x00OpenTimestamps\x00\x00Proof\x00\x01\x08" + digest_bytes + b"\x00")
        res_ots = pvc.inspect_ots_proof(self.card_path, ots_path, ots_bin=str(self.root / "no_ots"))
        self.assertEqual(res_ots["status"], pvc.STATUS_CRYPTO_UNAVAILABLE)
        self.assertTrue(res_ots["digest_matched"])

        # Mismatched OTS digest -> INTEGRITY_MISMATCH.
        bad_ots = self.root / "bad.ots"
        bad_ots.write_bytes(b"\x00OpenTimestamps\x00\x00Proof\x00\x01\x08" + (b"\xaa" * 32))
        res_bad = pvc.inspect_ots_proof(self.card_path, bad_ots, ots_bin=str(self.root / "no_ots"))
        self.assertEqual(res_bad["status"], pvc.STATUS_INTEGRITY_MISMATCH)

    def test_creator_release_integrity_and_tamper_non_destructive(self) -> None:
        dist = self.root / "dist"
        dist.mkdir()
        a1 = dist / "extract_proof.py"
        a1.write_text("print('ok')\n", encoding="utf-8")
        manifest = dist / "SHA256SUMS"
        pvc.generate_sha256sums([a1], manifest, base_dir=dist)

        rel_key = self.root / "creator_release_key"
        pub_line, _ = _make_stub_key(rel_key, "CREATOR_OFFLINE_KEY")
        rel_sig = dist / "SHA256SUMS.sig"
        sign_res = pvc.sign_release_manifest(
            manifest, rel_key, out_sig_path=rel_sig, ssh_keygen_bin=str(self.stub),
        )
        self.assertEqual(sign_res["namespace"], "proofcard-release-v1")

        allowed = self.root / "creator_allowed_signers"
        allowed.write_text(f"creator@proofcard {pub_line}\n", encoding="utf-8")
        ok = pvc.verify_release_manifest(
            manifest, rel_sig, dist,
            allowed_signers=allowed, principal="creator@proofcard",
            ssh_keygen_bin=str(self.stub),
        )
        self.assertEqual(ok["status"], pvc.STATUS_SIGNED_SELF_MATCHED_KEY)

        # Tamper artifact -> INTEGRITY_MISMATCH; file must NOT be deleted or disabled.
        a1.write_text("print('corrupted')\n", encoding="utf-8")
        bad = pvc.verify_release_manifest(
            manifest, rel_sig, dist,
            allowed_signers=allowed, principal="creator@proofcard",
            ssh_keygen_bin=str(self.stub),
        )
        self.assertEqual(bad["status"], pvc.STATUS_INTEGRITY_MISMATCH)
        self.assertTrue(a1.exists())

    def test_cli_check_env_and_canonicalize(self) -> None:
        env_res = subprocess.run([sys.executable, str(CLI), "check-env"], capture_output=True, text=True, check=True)
        env_data = json.loads(env_res.stdout)
        self.assertEqual(env_data["card_schema_version"], "1.0")
        self.assertIn("proofcard-card-v1", env_data["namespaces"])

        can_res = subprocess.run(
            [sys.executable, str(CLI), "canonicalize", str(self.card_path), "--sha256"],
            capture_output=True, text=True, check=True,
        )
        self.assertTrue(can_res.stdout.strip().startswith("sha256:"))

    def test_openssh_hashalg_option_and_safe_diagnostics(self) -> None:
        priv = self.root / "id_ed25519_alg"
        pub_line, _ = _make_stub_key(priv, "ALG_TEST_SECRET")
        allowed = self.root / "allowed_alg"
        allowed.write_text(f"dev@example.org {pub_line}\n", encoding="utf-8")

        for alg in ("sha512", "sha256"):
            sig_out = self.root / f"card.{alg}.sig"
            info = pvc.sign_card_file(
                self.card_path, priv, out_sig_path=sig_out,
                hash_alg=alg, ssh_keygen_bin=str(self.stub),
            )
            self.assertEqual(info["hash_algorithm"], alg)
            sig_obj = json.loads(sig_out.read_text(encoding="utf-8").splitlines()[1])
            self.assertEqual(sig_obj["hash_alg"], alg)
            res = pvc.verify_card_signature(
                self.card_path, sig_out,
                allowed_signers=allowed, principal="dev@example.org",
                ssh_keygen_bin=str(self.stub),
            )
            self.assertEqual(res["status"], pvc.STATUS_SIGNED_SELF_MATCHED_KEY)

        # Safe diagnostics must explain failures without leaking paths, emails, or key bytes.
        diag_cases = [
            ('Invalid -O option "hash-algorithm=sha512"', "rejected an option", 1),
            ("UNPROTECTED PRIVATE KEY FILE! Permissions 0644 for '/data/data/com.termux/files/home/test_key' are too open.", "chmod 600", 255),
            ("Unsupported hash algorithm foo for secret@example.org", "hash algorithm", 1),
            ("Load key \"/home/alice/secret_key\": error in libcrypto", "could not load", 255),
            ("Unrecognized internal failure at /home/alice/id_ed25519", "exit code 42", 42),
        ]
        for raw_err, expected, rc in diag_cases:
            msg = pvc._safe_ssh_error(raw_err, "OpenSSH signing failed.", returncode=rc)
            self.assertIn(expected, msg.lower())
            for secret in ("/data/data", "/home/alice", "secret_key", "secret@example.org", "test_key"):
                self.assertNotIn(secret, msg)

    def test_cli_verify_metadata_signature_failure_not_masked(self) -> None:
        repo = self._init_git_repo("meta_verify_repo")
        card_data = extract_proof.extract_metadata(
            [repo.resolve()], {"dev@example.org"}, "2026-01-01", "2026-02-28", (),
        )
        card_path = self.root / "mv_card.json"
        card_path.write_text(extract_proof.verify_and_serialize(card_data), encoding="utf-8")

        signer_key = self.root / "signer_ed25519"
        pub_line, kid = _make_stub_key(signer_key, "META_VERIFY_SECRET")
        allowed = self.root / "allowed_mv"
        allowed.write_text(f"dev@example.org {pub_line}\n", encoding="utf-8")

        card_sig = self.root / "mv_card.json.sig"
        pvc.sign_card_file(card_path, signer_key, out_sig_path=card_sig, ssh_keygen_bin=str(self.stub))

        meta = pvc.build_extraction_metadata(
            card_path,
            repo_roots=[repo.resolve()],
            disclosure_mode=pvc.DISCLOSURE_REPRODUCIBLE,
            since="2026-01-01",
            until="2026-02-28",
            include_dirs=(),
            author_emails={"dev@example.org"},
        )
        meta_path = self.root / "mv_card.meta.json"
        meta_path.write_text(json.dumps(meta, indent=2) + "\n", encoding="utf-8")
        meta_sig = self.root / "mv_card.meta.json.sig"
        pvc.sign_metadata_file(meta_path, signer_key, out_sig_path=meta_sig, ssh_keygen_bin=str(self.stub))

        def run_verify(*extra: str) -> tuple[int, dict]:
            proc = subprocess.run(
                [
                    sys.executable, str(CLI), "verify", str(card_path),
                    "--sig", str(card_sig),
                    "--allowed-signers", str(allowed),
                    "--principal", "dev@example.org",
                    "--meta", str(meta_path),
                    "--meta-sig", str(meta_sig),
                    "--ssh-keygen", str(self.stub),
                    *extra,
                ],
                capture_output=True, text=True, check=False,
            )
            return proc.returncode, json.loads(proc.stdout)

        # 1. Valid card signature + valid metadata signature -> SIGNED_SELF_MATCHED_KEY, exit 0.
        rc_ok, out_ok = run_verify()
        self.assertEqual(rc_ok, 0)
        self.assertEqual(out_ok["card_signature"]["status"], pvc.STATUS_SIGNED_SELF_MATCHED_KEY)
        self.assertEqual(out_ok["metadata_signature"]["status"], pvc.STATUS_SIGNED_SELF_MATCHED_KEY)
        self.assertEqual(out_ok["overall_status"], pvc.STATUS_SIGNED_SELF_MATCHED_KEY)

        # Tamper metadata without changing its anchors/card_sha256 so reproduction can still pass.
        tampered_meta = dict(meta, generated_at="2099-01-01T00:00:00Z")
        tampered_meta_path = self.root / "mv_card.tampered.meta.json"
        tampered_meta_path.write_text(json.dumps(tampered_meta, indent=2) + "\n", encoding="utf-8")

        def run_verify_tampered(*extra: str) -> tuple[int, dict]:
            proc = subprocess.run(
                [
                    sys.executable, str(CLI), "verify", str(card_path),
                    "--sig", str(card_sig),
                    "--allowed-signers", str(allowed),
                    "--principal", "dev@example.org",
                    "--meta", str(tampered_meta_path),
                    "--meta-sig", str(meta_sig),
                    "--ssh-keygen", str(self.stub),
                    *extra,
                ],
                capture_output=True, text=True, check=False,
            )
            return proc.returncode, json.loads(proc.stdout)

        # 2. Valid card signature + tampered metadata signature -> INVALID_SIGNATURE, exit 1.
        rc_bad, out_bad = run_verify_tampered()
        self.assertEqual(rc_bad, 1)
        self.assertEqual(out_bad["card_signature"]["status"], pvc.STATUS_SIGNED_SELF_MATCHED_KEY)
        self.assertTrue(out_bad["card_signature"]["signature_valid"])
        self.assertEqual(out_bad["metadata_signature"]["status"], pvc.STATUS_INVALID_SIGNATURE)
        self.assertFalse(out_bad["metadata_signature"]["signature_valid"])
        self.assertFalse(out_bad["metadata_signature"]["signer_trusted"])
        self.assertEqual(out_bad["overall_status"], pvc.STATUS_INVALID_SIGNATURE)

        # 3. Invalid metadata signature + successful reproduction -> must NOT be masked.
        rc_rep, out_rep = run_verify_tampered("--repo", str(repo), "--author", "dev@example.org")
        self.assertEqual(rc_rep, 1)
        self.assertEqual(out_rep["card_signature"]["status"], pvc.STATUS_SIGNED_SELF_MATCHED_KEY)
        self.assertEqual(out_rep["reproduction"]["status"], pvc.STATUS_REPRODUCED_MATCH)
        self.assertEqual(out_rep["metadata_signature"]["status"], pvc.STATUS_INVALID_SIGNATURE)
        self.assertEqual(out_rep["overall_status"], pvc.STATUS_INVALID_SIGNATURE)

        # 4. Invalid metadata signature + valid attestation -> must NOT be masked.
        _, _, digest = pvc.load_and_canonicalize_card(card_path)
        att_payload = pvc.build_attestation_payload(
            card_sha256=digest,
            issuer_domain="acme.example",
            issuer_key_id=kid,
            claim_scope=pvc.CLAIM_STATS_MATCHED,
            period_from="2026-01",
            period_to="2026-02",
            issued_at="2026-03-01T12:00:00Z",
        )
        env = pvc.create_dsse_attestation(att_payload, key_path=signer_key, key_id=kid, ssh_keygen_bin=str(self.stub))
        att_path = self.root / "mv_att.json"
        att_path.write_text(json.dumps(env), encoding="utf-8")
        trust_path = self.root / "mv_trust.json"
        trust_path.write_text(json.dumps({
            "trust_schema_version": "1.0",
            "issuers": [{
                "issuer_domain": "acme.example",
                "principal": "attest@acme.example",
                "key_id": kid,
                "public_key": pub_line,
                "valid_from": "2026-01-01T00:00:00Z",
                "valid_until": "2027-01-01T00:00:00Z",
                "revoked": False,
                "revoked_at": None,
                "allowed_scopes": [pvc.CLAIM_STATS_MATCHED],
            }],
        }), encoding="utf-8")
        rc_att, out_att = run_verify_tampered(
            "--attestation", str(att_path),
            "--trust-file", str(trust_path),
            "--verify-time", "20260601000000",
        )
        self.assertEqual(rc_att, 1)
        self.assertEqual(out_att["card_signature"]["status"], pvc.STATUS_SIGNED_SELF_MATCHED_KEY)
        self.assertEqual(out_att["attestation"]["status"], pvc.STATUS_ORG_ATTESTED_VALID)
        self.assertEqual(out_att["metadata_signature"]["status"], pvc.STATUS_INVALID_SIGNATURE)
        self.assertEqual(out_att["overall_status"], pvc.STATUS_INVALID_SIGNATURE)


if __name__ == "__main__":
    unittest.main()
