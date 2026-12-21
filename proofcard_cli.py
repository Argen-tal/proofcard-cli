#!/usr/bin/env python3
"""ProofCard CLI — unified entrypoint for extraction, canonicalization, signing, verification, and releases.

Python 3 standard library only. Offline/local execution.
Never uploads repository data, cards, keys, or signatures.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import shutil
import sys
from typing import Any

import extract_proof
from proofcard_jcs import (
    CanonicalizationError,
    canonicalize_json,
    canonicalize_json_bytes,
    parse_strict_json,
    sha256_prefixed,
)
import proofcard_verify_core as pvc


def _emit_json(obj: Any) -> None:
    sys.stdout.write(json.dumps(obj, indent=2) + "\n")


def _die(message: str, code: int = 1) -> None:
    print(f"Error: {message}", file=sys.stderr)
    sys.exit(code)


def _cmd_extract(args: argparse.Namespace) -> int:
    if not args.dry_run and not args.out:
        _die("--out is required unless --dry-run is set.")
    since = extract_proof.parse_date_arg(args.since, "--since", end_of_month=False) if args.since else None
    until = extract_proof.parse_date_arg(args.until, "--until", end_of_month=True) if args.until else None
    if since and until and since > until:
        _die("--since cannot be later than --until.")

    include_dirs = tuple(dict.fromkeys(extract_proof.normalize_include_dir(p) for p in args.include_dir))
    author_emails = {entry.strip().lower() for entry in args.author}
    if any(not email for email in author_emails):
        _die("--author values must not be empty.")
    if not author_emails:
        print("Warning: no --author filter specified; including all authors in history.", file=sys.stderr)

    repo_roots = list(dict.fromkeys(extract_proof.resolve_repo_root(p) for p in args.repo))
    out_path = extract_proof.validate_out_path(args.out, repo_roots) if (args.out and not args.dry_run) else None
    meta_out = extract_proof.validate_out_path(args.meta_out, repo_roots) if args.meta_out else None

    data = extract_proof.extract_metadata(repo_roots, author_emails, since, until, include_dirs)
    serialized = extract_proof.verify_and_serialize(data)

    if args.dry_run or out_path is None:
        sys.stdout.write(serialized)
        author_emails.clear()
        return 0

    try:
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(serialized, encoding="utf-8")
    except OSError:
        _die("Failed to write output JSON file.")

    if meta_out is not None:
        ts_refs: list[dict[str, str]] = []
        for raw_ref in args.timestamp_ref:
            ref_path = Path(raw_ref).expanduser()
            if not ref_path.is_file():
                _die("A specified --timestamp-ref file does not exist.")
            suffix = ref_path.suffix.lower().lstrip(".")
            if suffix not in ("ots", "tsr"):
                _die("--timestamp-ref files must end with .ots or .tsr.")
            ts_refs.append({
                "format": suffix,
                "file": ref_path.name,
                "sha256": sha256_prefixed(ref_path.read_bytes()),
            })
        meta = pvc.build_extraction_metadata(
            out_path,
            repo_roots=repo_roots,
            disclosure_mode=args.disclosure_mode,
            since=since,
            until=until,
            include_dirs=include_dirs,
            author_emails=author_emails,
            timestamp_refs=ts_refs,
        )
        try:
            meta_out.parent.mkdir(parents=True, exist_ok=True)
            meta_out.write_text(json.dumps(meta, indent=2) + "\n", encoding="utf-8")
        except OSError:
            _die("Failed to write extraction metadata JSON file.")

        if args.meta_sign_key:
            pvc.sign_metadata_file(
                meta_out,
                Path(args.meta_sign_key),
                hash_alg=args.meta_hash_alg,
                ssh_keygen_bin=args.ssh_keygen,
            )

    author_emails.clear()
    repo_roots.clear()
    return 0


def _cmd_canonicalize(args: argparse.Namespace) -> int:
    raw = Path(args.input).expanduser().read_bytes() if args.input else sys.stdin.buffer.read()
    try:
        canon = canonicalize_json_bytes(raw)
    except CanonicalizationError as exc:
        _die(str(exc))
    if args.sha256:
        sys.stdout.write(sha256_prefixed(canon) + "\n")
        return 0
    if args.out:
        out_path = Path(args.out).expanduser()
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_bytes(canon)
        return 0
    sys.stdout.buffer.write(canon)
    return 0


def _cmd_sign(args: argparse.Namespace) -> int:
    target = Path(args.card).expanduser()
    key = Path(args.key).expanduser()
    out_sig = Path(args.out).expanduser() if args.out else None
    try:
        if args.meta:
            result = pvc.sign_metadata_file(
                target, key, out_sig_path=out_sig,
                hash_alg=args.hash_alg, ssh_keygen_bin=args.ssh_keygen,
            )
        else:
            result = pvc.sign_card_file(
                target, key, out_sig_path=out_sig,
                hash_alg=args.hash_alg, ssh_keygen_bin=args.ssh_keygen,
            )
    except pvc.ProofCardError as exc:
        _die(str(exc))
    _emit_json(result)
    return 0


def _cmd_verify(args: argparse.Namespace) -> int:
    card_path = Path(args.card).expanduser()
    sig_path = Path(args.sig).expanduser() if args.sig else Path(f"{card_path}.sig")
    if not sig_path.is_file() and not args.sig:
        sig_path = None

    allowed = Path(args.allowed_signers).expanduser() if args.allowed_signers else None
    revocation = Path(args.revocation_file).expanduser() if args.revocation_file else None

    try:
        report: dict[str, Any] = {
            "card_signature": pvc.verify_card_signature(
                card_path,
                sig_path,
                allowed_signers=allowed,
                principal=args.principal,
                revocation_file=revocation,
                verify_time=args.verify_time,
                ssh_keygen_bin=args.ssh_keygen,
            ),
        }
        overall_status = report["card_signature"]["status"]

        if args.meta:
            meta_path = Path(args.meta).expanduser()
            if args.meta_sig:
                report["metadata_signature"] = pvc.verify_metadata_signature(
                    meta_path,
                    Path(args.meta_sig).expanduser(),
                    allowed_signers=allowed,
                    principal=args.principal,
                    revocation_file=revocation,
                    verify_time=args.verify_time,
                    ssh_keygen_bin=args.ssh_keygen,
                )
            if args.repo:
                author_emails = {e.strip().lower() for e in args.author if e.strip()}
                report["reproduction"] = pvc.reproduce_card_from_repos(
                    card_path, meta_path, repo_paths=args.repo, author_emails=author_emails,
                )
                author_emails.clear()
                overall_status = report["reproduction"]["status"]

        if args.attestation:
            att_result = pvc.verify_dsse_attestation(
                card_path,
                Path(args.attestation).expanduser(),
                trust_file=Path(args.trust_file).expanduser() if args.trust_file else None,
                meta_path=Path(args.meta).expanduser() if args.meta else None,
                revocation_file=revocation,
                verify_time=args.verify_time,
                ssh_keygen_bin=args.ssh_keygen,
            )
            report["attestation"] = att_result
            overall_status = att_result["status"]

        timestamps: list[dict[str, Any]] = []
        if args.tsr:
            timestamps.append(
                pvc.verify_rfc3161_tsr(
                    card_path,
                    Path(args.tsr).expanduser(),
                    ca_file=Path(args.tsr_ca).expanduser() if args.tsr_ca else None,
                    untrusted_file=Path(args.tsr_untrusted).expanduser() if args.tsr_untrusted else None,
                )
            )
        if args.ots:
            timestamps.append(
                pvc.inspect_ots_proof(card_path, Path(args.ots).expanduser())
            )
        if timestamps:
            report["timestamps"] = timestamps

        failure_statuses = {
            pvc.STATUS_INVALID_SIGNATURE,
            pvc.STATUS_ORG_KEY_REVOKED,
            pvc.STATUS_REPRODUCTION_MISMATCH,
            pvc.STATUS_INCOMPATIBLE_VERSION,
            pvc.STATUS_INTEGRITY_MISMATCH,
        }
        meta_sig_result = report.get("metadata_signature")
        if meta_sig_result and meta_sig_result["status"] in failure_statuses:
            overall_status = meta_sig_result["status"]

        report["overall_status"] = overall_status
    except pvc.ProofCardError as exc:
        _die(str(exc))

    _emit_json(report)
    return 1 if overall_status in failure_statuses else 0


def _cmd_attest(args: argparse.Namespace) -> int:
    try:
        card_path = Path(args.card).expanduser()
        _, _, card_digest = pvc.load_and_canonicalize_card(card_path)
        meta_digest = None
        if args.meta:
            meta_obj = parse_strict_json(Path(args.meta).expanduser().read_bytes())
            meta_digest = sha256_prefixed(canonicalize_json(meta_obj))

        payload_obj = pvc.build_attestation_payload(
            card_sha256=card_digest,
            meta_sha256=meta_digest,
            issuer_domain=args.issuer_domain,
            issuer_key_id=args.issuer_key_id,
            claim_scope=args.claim_scope,
            period_from=args.period_from,
            period_to=args.period_to,
            issued_at=args.issued_at,
            notes=args.notes,
        )
        existing = None
        if args.existing:
            existing = parse_strict_json(Path(args.existing).expanduser().read_bytes())
        envelope = pvc.create_dsse_attestation(
            payload_obj,
            key_path=Path(args.key).expanduser(),
            key_id=args.issuer_key_id,
            hash_alg=args.hash_alg,
            existing_envelope=existing,
            ssh_keygen_bin=args.ssh_keygen,
        )
        out_path = Path(args.out).expanduser()
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(envelope, indent=2) + "\n", encoding="utf-8")
    except (pvc.ProofCardError, CanonicalizationError) as exc:
        _die(str(exc))

    _emit_json({
        "namespace": pvc.NS_ATTESTATION,
        "envelope_file": out_path.name,
        "signature_count": len(envelope["signatures"]),
        "claim_scope": payload_obj["claim_scope"],
        "disclaimer": pvc.CLAIM_DISCLAIMER,
    })
    return 0


def _cmd_timestamp(args: argparse.Namespace) -> int:
    try:
        card_path = Path(args.card).expanduser()
        if args.ts_action == "tsq":
            result = pvc.create_rfc3161_query(card_path, Path(args.out).expanduser())
            _emit_json(result)
            return 0
        if args.ts_action == "verify-tsr":
            result = pvc.verify_rfc3161_tsr(
                card_path,
                Path(args.tsr).expanduser(),
                ca_file=Path(args.ca).expanduser() if args.ca else None,
                untrusted_file=Path(args.untrusted).expanduser() if args.untrusted else None,
            )
            _emit_json(result)
            return 0 if result["status"] == "TIMESTAMP_VERIFIED" else 1
        if args.ts_action == "inspect-ots":
            result = pvc.inspect_ots_proof(card_path, Path(args.ots).expanduser())
            _emit_json(result)
            return 0 if result["status"] in ("TIMESTAMP_VERIFIED", pvc.STATUS_CRYPTO_UNAVAILABLE) else 1
    except pvc.ProofCardError as exc:
        _die(str(exc))
    return 1


def _cmd_release(args: argparse.Namespace) -> int:
    try:
        if args.rel_action == "manifest":
            artifacts = [Path(p).expanduser() for p in args.artifact]
            base_dir = Path(args.base_dir).expanduser() if args.base_dir else None
            result = pvc.generate_sha256sums(artifacts, Path(args.out).expanduser(), base_dir=base_dir)
            _emit_json(result)
            return 0
        if args.rel_action == "sign":
            result = pvc.sign_release_manifest(
                Path(args.manifest).expanduser(),
                Path(args.key).expanduser(),
                out_sig_path=Path(args.out).expanduser() if args.out else None,
                hash_alg=args.hash_alg,
                ssh_keygen_bin=args.ssh_keygen,
            )
            _emit_json(result)
            return 0
        if args.rel_action == "verify":
            result = pvc.verify_release_manifest(
                Path(args.manifest).expanduser(),
                Path(args.sig).expanduser(),
                Path(args.artifacts_dir).expanduser(),
                allowed_signers=Path(args.allowed_signers).expanduser(),
                principal=args.principal,
                revocation_file=Path(args.revocation_file).expanduser() if args.revocation_file else None,
                verify_time=args.verify_time,
                ssh_keygen_bin=args.ssh_keygen,
            )
            _emit_json(result)
            return 0 if result["status"] == pvc.STATUS_SIGNED_SELF_MATCHED_KEY else 1
    except pvc.ProofCardError as exc:
        _die(str(exc))
    return 1


def _cmd_check_env(args: argparse.Namespace) -> int:
    openssh = pvc.probe_openssh_version(args.ssh_keygen)
    openssl_bin = pvc.find_openssl()
    ots_bin = pvc.find_ots()
    _emit_json({
        "cli_version": pvc.CLI_VERSION,
        "card_schema_version": pvc.CARD_SCHEMA_VERSION,
        "python_version": sys.version.split()[0],
        "git_available": shutil.which("git") is not None,
        "openssh": openssh,
        "openssl_available": openssl_bin is not None,
        "ots_available": ots_bin is not None,
        "namespaces": list(pvc.ALL_NAMESPACES),
        "status_vocabulary": [
            pvc.STATUS_UNSIGNED_V1,
            pvc.STATUS_INVALID_SIGNATURE,
            pvc.STATUS_CRYPTO_UNAVAILABLE,
            pvc.STATUS_SIGNED_SELF_UNTRUSTED_KEY,
            pvc.STATUS_SIGNED_SELF_MATCHED_KEY,
            pvc.STATUS_REPRODUCED_MATCH,
            pvc.STATUS_ORG_ATTESTED_VALID,
            pvc.STATUS_ORG_KEY_EXPIRED_HISTORICAL,
            pvc.STATUS_ORG_KEY_REVOKED,
            pvc.STATUS_REVOCATION_TIME_UNRESOLVED,
            pvc.STATUS_MERGED_SUMMARY,
            pvc.STATUS_REPRODUCTION_MISMATCH,
            pvc.STATUS_INSUFFICIENT_EVIDENCE,
            pvc.STATUS_INCOMPATIBLE_VERSION,
            pvc.STATUS_INTEGRITY_MISMATCH,
        ],
    })
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="proofcard",
        description=(
            "ProofCard CLI — local extraction, RFC 8785 canonicalization, "
            "OpenSSH SSHSIG signing/verification, DSSE v1 attestations, and release integrity."
        ),
    )
    sub = parser.add_subparsers(dest="command", required=True)

    # extract
    p_ext = sub.add_parser("extract", help="Extract Schema v1.0 card JSON (and optional card.meta.json).")
    p_ext.add_argument("--repo", action="append", required=True)
    p_ext.add_argument("--include-dir", action="append", default=[])
    p_ext.add_argument("--author", action="append", default=[])
    p_ext.add_argument("--since")
    p_ext.add_argument("--until")
    p_ext.add_argument("--out")
    p_ext.add_argument("--dry-run", action="store_true")
    p_ext.add_argument("--meta-out", help="Optional path for Level 2 card.meta.json.")
    p_ext.add_argument(
        "--disclosure-mode",
        choices=[pvc.DISCLOSURE_NDA_REDACTED, pvc.DISCLOSURE_REPRODUCIBLE],
        default=pvc.DISCLOSURE_NDA_REDACTED,
    )
    p_ext.add_argument("--meta-sign-key", help="Optional Ed25519 key to sign card.meta.json.")
    p_ext.add_argument("--meta-hash-alg", choices=pvc.SUPPORTED_HASH_ALGS, default="sha512")
    p_ext.add_argument("--timestamp-ref", action="append", default=[])
    p_ext.add_argument("--ssh-keygen")
    p_ext.set_defaults(func=_cmd_extract)

    # canonicalize
    p_can = sub.add_parser("canonicalize", help="Canonicalize JSON per RFC 8785 (JCS).")
    p_can.add_argument("input", nargs="?", help="Input JSON file (defaults to stdin).")
    p_can.add_argument("--out", help="Output file for canonical UTF-8 bytes.")
    p_can.add_argument("--sha256", action="store_true", help="Print sha256:<hex> of canonical bytes.")
    p_can.set_defaults(func=_cmd_canonicalize)

    # sign
    p_sign = sub.add_parser("sign", help="Sign canonical card JSON (or metadata) via OpenSSH ssh-keygen.")
    p_sign.add_argument("card", help="Path to Schema v1.0 card JSON (or card.meta.json with --meta).")
    p_sign.add_argument("--key", required=True, help="Path to Ed25519 SSH private key.")
    p_sign.add_argument("--out", help="Output detached signature path (default: <file>.sig).")
    p_sign.add_argument("--hash-alg", choices=pvc.SUPPORTED_HASH_ALGS, default="sha512")
    p_sign.add_argument("--meta", action="store_true", help="Sign extraction metadata (proofcard-meta-v1).")
    p_sign.add_argument("--ssh-keygen")
    p_sign.set_defaults(func=_cmd_sign)

    # verify
    p_vfy = sub.add_parser("verify", help="Verify Level 1 signatures, Level 2 reproduction, Level 3 attestations, and timestamps.")
    p_vfy.add_argument("card", help="Path to Schema v1.0 card JSON.")
    p_vfy.add_argument("--sig", help="Path to detached card.json.sig (default: <card>.sig if present).")
    p_vfy.add_argument("--allowed-signers", help="Explicit allowed_signers file for signer trust.")
    p_vfy.add_argument("--principal", help="Explicit trusted principal identity.")
    p_vfy.add_argument("--revocation-file", help="Optional KRL/revocation file.")
    p_vfy.add_argument("--verify-time", help="Explicit historical UTC time (YYYYMMDD or YYYYMMDDHHMMSS).")
    p_vfy.add_argument("--meta", help="Optional card.meta.json for Level 2 reproduction or signature check.")
    p_vfy.add_argument("--meta-sig", help="Optional detached card.meta.json.sig.")
    p_vfy.add_argument("--repo", action="append", default=[], help="Local repo path(s) for Level 2 reproduction.")
    p_vfy.add_argument("--author", action="append", default=[], help="Author email(s) for Level 2 reproduction.")
    p_vfy.add_argument("--attestation", help="Optional Level 3 DSSE v1 attestation JSON.")
    p_vfy.add_argument("--trust-file", help="Local organisational trust JSON file.")
    p_vfy.add_argument("--tsr", help="Optional RFC 3161 timestamp reply (.tsr).")
    p_vfy.add_argument("--tsr-ca", help="Trusted CA certificate for .tsr verification.")
    p_vfy.add_argument("--tsr-untrusted", help="Optional intermediate cert chain for .tsr verification.")
    p_vfy.add_argument("--ots", help="Optional OpenTimestamps proof (.ots).")
    p_vfy.add_argument("--ssh-keygen")
    p_vfy.set_defaults(func=_cmd_verify)

    # attest
    p_att = sub.add_parser("attest", help="Create or co-sign a Level 3 DSSE v1 organisational attestation.")
    p_att.add_argument("card", help="Path to Schema v1.0 card JSON.")
    p_att.add_argument("--meta", help="Optional card.meta.json to bind meta_sha256.")
    p_att.add_argument("--issuer-domain", required=True)
    p_att.add_argument("--issuer-key-id", required=True)
    p_att.add_argument("--claim-scope", required=True, choices=pvc.SUPPORTED_CLAIM_SCOPES)
    p_att.add_argument("--period-from", required=True)
    p_att.add_argument("--period-to", required=True)
    p_att.add_argument("--issued-at")
    p_att.add_argument("--notes")
    p_att.add_argument("--existing", help="Existing DSSE envelope to co-sign (append signature).")
    p_att.add_argument("--key", required=True, help="Organisational Ed25519 SSH private key.")
    p_att.add_argument("--hash-alg", choices=pvc.SUPPORTED_HASH_ALGS, default="sha512")
    p_att.add_argument("--out", required=True, help="Output DSSE attestation JSON path.")
    p_att.add_argument("--ssh-keygen")
    p_att.set_defaults(func=_cmd_attest)

    # timestamp
    p_ts = sub.add_parser("timestamp", help="Offline optional timestamp helpers (.tsq/.tsr/.ots).")
    ts_sub = p_ts.add_subparsers(dest="ts_action", required=True)
    p_tsq = ts_sub.add_parser("tsq", help="Generate offline RFC 3161 .tsq query for canonical card hash.")
    p_tsq.add_argument("card")
    p_tsq.add_argument("--out", required=True)
    p_ts_vfy = ts_sub.add_parser("verify-tsr", help="Verify RFC 3161 .tsr offline via OpenSSL.")
    p_ts_vfy.add_argument("card")
    p_ts_vfy.add_argument("--tsr", required=True)
    p_ts_vfy.add_argument("--ca", required=True)
    p_ts_vfy.add_argument("--untrusted")
    p_ots = ts_sub.add_parser("inspect-ots", help="Inspect OpenTimestamps .ots proof offline.")
    p_ots.add_argument("card")
    p_ots.add_argument("--ots", required=True)
    p_ts.set_defaults(func=_cmd_timestamp)

    # release
    p_rel = sub.add_parser("release", help="Creator Release Integrity (SHA256SUMS + proofcard-release-v1).")
    rel_sub = p_rel.add_subparsers(dest="rel_action", required=True)
    p_rm = rel_sub.add_parser("manifest", help="Generate SHA256SUMS for official release artifacts.")
    p_rm.add_argument("--artifact", action="append", required=True)
    p_rm.add_argument("--base-dir")
    p_rm.add_argument("--out", required=True)
    p_rs = rel_sub.add_parser("sign", help="Sign SHA256SUMS with offline Creator Release Ed25519 key.")
    p_rs.add_argument("manifest")
    p_rs.add_argument("--key", required=True)
    p_rs.add_argument("--out")
    p_rs.add_argument("--hash-alg", choices=pvc.SUPPORTED_HASH_ALGS, default="sha512")
    p_rs.add_argument("--ssh-keygen")
    p_rv = rel_sub.add_parser("verify", help="Verify SHA256SUMS.sig and artifact SHA-256 checksums.")
    p_rv.add_argument("manifest")
    p_rv.add_argument("--sig", required=True)
    p_rv.add_argument("--artifacts-dir", required=True)
    p_rv.add_argument("--allowed-signers", required=True)
    p_rv.add_argument("--principal", required=True)
    p_rv.add_argument("--revocation-file")
    p_rv.add_argument("--verify-time")
    p_rv.add_argument("--ssh-keygen")
    p_rel.set_defaults(func=_cmd_release)

    # check-env
    p_env = sub.add_parser("check-env", help="Report local Python, OpenSSH, OpenSSL, and ots capabilities.")
    p_env.add_argument("--ssh-keygen")
    p_env.set_defaults(func=_cmd_check_env)

    return parser


def main(argv: list[str] | None = None) -> None:
    parser = build_parser()
    args = parser.parse_args(argv)
    sys.exit(args.func(args))


if __name__ == "__main__":
    main()
