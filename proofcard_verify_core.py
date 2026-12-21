"""ProofCard Verification Architecture & Release Integrity core (stdlib only).

Covers:
- Shared namespaces & verification status vocabulary aligned with Studio.
- Level 1: Detached OpenSSH SSHSIG card signing & verification (proofcard-card-v1).
- Level 2: Extraction metadata generation (card.meta.json) in nda-redacted or
  reproducible mode, optional detached signing (proofcard-meta-v1), and local
  repository reproduction using extract_proof.py's official extraction logic.
- Level 3: DSSE v1 organisational attestations with PAE and local trust-file
  verification (proofcard-attestation-v1).
- Optional offline external timestamps (.tsr via OpenSSL, .ots inspection).
- Creator Release Integrity: SHA256SUMS manifest generation, signing
  (proofcard-release-v1), and independent verification.

Never uploads repository data, cards, keys, or signatures.
Never modifies source card JSON or target Git repositories.
Never claims a valid signature proves the truth of underlying claims.
"""
from __future__ import annotations

import base64
import calendar
import datetime
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import subprocess
import tempfile
from typing import Any

import extract_proof
from proofcard_jcs import (
    CanonicalizationError,
    canonicalize_json,
    parse_strict_json,
    sha256_hex,
    sha256_prefixed,
)

CLI_VERSION = "1.1.0"
CARD_SCHEMA_VERSION = "1.0"
META_SCHEMA_VERSION = "1.0"
ATTESTATION_SCHEMA_VERSION = "1.0"
DSSE_VERSION = "1.0"
TRUST_SCHEMA_VERSION = "1.0"

PAYLOAD_TYPE_ATTESTATION = "application/vnd.proofcard.attestation.v1+json"

# Canonical OpenSSH SSHSIG namespaces (exact constants shared with Studio).
NS_CARD = "proofcard-card-v1"
NS_META = "proofcard-meta-v1"
NS_ATTESTATION = "proofcard-attestation-v1"
NS_BUNDLE = "proofcard-bundle-v1"
NS_RELEASE = "proofcard-release-v1"
ALL_NAMESPACES = (NS_CARD, NS_META, NS_ATTESTATION, NS_BUNDLE, NS_RELEASE)

# Shared verification status vocabulary.
STATUS_UNSIGNED_V1 = "UNSIGNED_V1"
STATUS_INVALID_SIGNATURE = "INVALID_SIGNATURE"
STATUS_CRYPTO_UNAVAILABLE = "CRYPTO_UNAVAILABLE"
STATUS_SIGNED_SELF_UNTRUSTED_KEY = "SIGNED_SELF_UNTRUSTED_KEY"
STATUS_SIGNED_SELF_MATCHED_KEY = "SIGNED_SELF_MATCHED_KEY"
STATUS_REPRODUCED_MATCH = "REPRODUCED_MATCH"
STATUS_ORG_ATTESTED_VALID = "ORG_ATTESTED_VALID"
STATUS_ORG_KEY_EXPIRED_HISTORICAL = "ORG_KEY_EXPIRED_HISTORICAL"
STATUS_ORG_KEY_REVOKED = "ORG_KEY_REVOKED"

# Explicit indeterminate / failure statuses (never misclassified as verified).
STATUS_REVOCATION_TIME_UNRESOLVED = "REVOCATION_TIME_UNRESOLVED"
STATUS_MERGED_SUMMARY = "MERGED_SUMMARY"
STATUS_REPRODUCTION_MISMATCH = "REPRODUCTION_MISMATCH"
STATUS_INSUFFICIENT_EVIDENCE = "INSUFFICIENT_EVIDENCE"
STATUS_INCOMPATIBLE_VERSION = "INCOMPATIBLE_VERSION"
STATUS_INTEGRITY_MISMATCH = "INTEGRITY_MISMATCH"

# Supported Level 3 claim scopes.
CLAIM_STATS_MATCHED = "stats_matched_internal_repo"
CLAIM_AUTHORSHIP_CONFIRMED = "authorship_confirmed"
CLAIM_STATS_AND_AUTHORSHIP = "stats_and_authorship_confirmed"
SUPPORTED_CLAIM_SCOPES = (
    CLAIM_STATS_MATCHED,
    CLAIM_AUTHORSHIP_CONFIRMED,
    CLAIM_STATS_AND_AUTHORSHIP,
)

DISCLOSURE_NDA_REDACTED = "nda-redacted"
DISCLOSURE_REPRODUCIBLE = "reproducible"
SUPPORTED_HASH_ALGS = ("sha512", "sha256")
ALLOWED_KEY_TYPES = {"ssh-ed25519"}
DEFAULT_TIMEOUT_SECS = 30.0

CLAIM_DISCLAIMER = (
    "A valid signature proves mathematical control of the signing key over canonical bytes; "
    "it does not prove the truth of the underlying claims."
)
REPRO_DISCLAIMER = (
    "A reproduced match proves correspondence with the supplied local Git history; "
    "it does not prove that the history itself is genuine or that the developer personally performed the work."
)
META_DISCLAIMER = (
    "Extraction metadata documents declared scope and anchors; "
    "it does not prove the authenticity of a Git history."
)
TIMESTAMP_DISCLAIMER = (
    "A timestamp establishes evidence that a hash existed by a particular time; "
    "it does not prove when the underlying work occurred."
)
RELEASE_DISCLAIMER = (
    "A release manifest is authenticated only when verified against an independently trusted "
    "Creator Release public key—never merely because a public key is bundled with the release."
)

_SHA256_PREFIX_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
_HEX_RE = re.compile(r"^[0-9a-fA-F]{40,64}$")
_VERIFY_TIME_RE = re.compile(r"^\d{8}(?:\d{6})?$")
_DOMAIN_RE = re.compile(r"^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}$")
_RFC3339_UTC_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})$")
_OTS_MAGIC = b"\x00OpenTimestamps\x00\x00Proof\x00"


class ProofCardError(RuntimeError):
    """Domain error with safe, non-sensitive message."""


def _utc_now_rfc3339() -> str:
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _parse_rfc3339(value: str) -> datetime.datetime:
    if not isinstance(value, str) or not _RFC3339_UTC_RE.match(value):
        raise ProofCardError("Timestamp must be a valid RFC 3339 string with timezone.")
    normalized = value[:-1] + "+00:00" if value.endswith("Z") else value
    try:
        dt = datetime.datetime.fromisoformat(normalized)
    except ValueError as exc:
        raise ProofCardError("Timestamp is not a valid calendar date/time.") from exc
    return dt.astimezone(datetime.timezone.utc)


def _format_verify_time(dt: datetime.datetime) -> str:
    return dt.astimezone(datetime.timezone.utc).strftime("%Y%m%d%H%M%S")


def _is_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_valid_month(value: object) -> bool:
    return extract_proof._is_valid_month(value)


def validate_card_v1(card: Any) -> dict[str, Any]:
    """Validate exact Schema v1.0 8-key structure without altering it."""
    if not isinstance(card, dict):
        raise ProofCardError("Card JSON must be a JSON object.")
    allowed_langs = set(extract_proof.EXT_TO_LANG.values())
    dr = card.get("date_range")
    bk = card.get("commit_size_buckets")
    ad = card.get("active_days_by_month")
    lp = card.get("languages_pct")
    valid = (
        set(card.keys()) == extract_proof.EXPECTED_TOP_KEYS
        and card.get("schema_version") == CARD_SCHEMA_VERSION
        and isinstance(dr, dict)
        and set(dr.keys()) == {"from", "to"}
        and _is_valid_month(dr["from"])
        and _is_valid_month(dr["to"])
        and dr["from"] <= dr["to"]
        and _is_int(card.get("total_commits"))
        and card["total_commits"] > 0
        and _is_int(card.get("active_months"))
        and isinstance(ad, dict)
        and card["active_months"] == len(ad)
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
        and isinstance(bk, dict)
        and set(bk.keys()) == {"small", "medium", "large"}
        and all(_is_int(v) and v >= 0 for v in bk.values())
        and sum(bk.values()) == card["total_commits"]
        and isinstance(card.get("user_authored_only"), bool)
    )
    if not valid:
        raise ProofCardError("Card JSON failed strict Schema v1.0 validation.")
    serialized = json.dumps(card)
    for label, pattern in extract_proof.LEAK_PATTERNS:
        if pattern.search(serialized):
            raise ProofCardError(f"Card JSON rejected by leak guard: unexpected {label}.")
    return card


def load_and_canonicalize_card(card_path: Path) -> tuple[dict[str, Any], bytes, str]:
    """Read card JSON strictly, validate Schema v1.0, and return (card, canonical_bytes, sha256_ref)."""
    raw = card_path.read_bytes()
    try:
        card = parse_strict_json(raw)
        validate_card_v1(card)
        canon = canonicalize_json(card)
    except CanonicalizationError as exc:
        raise ProofCardError(str(exc)) from exc
    return card, canon, sha256_prefixed(canon)


# ---------------------------------------------------------------------------
# OpenSSH ssh-keygen detection & safe subprocess wrapper
# ---------------------------------------------------------------------------

def find_ssh_keygen(explicit_bin: str | None = None) -> str | None:
    if explicit_bin:
        candidate = Path(explicit_bin).expanduser()
        if candidate.is_file() and os.access(candidate, os.X_OK):
            return str(candidate)
        return None
    return shutil.which("ssh-keygen")


def find_openssl(explicit_bin: str | None = None) -> str | None:
    if explicit_bin:
        candidate = Path(explicit_bin).expanduser()
        if candidate.is_file() and os.access(candidate, os.X_OK):
            return str(candidate)
        return None
    return shutil.which("openssl")


def find_ots(explicit_bin: str | None = None) -> str | None:
    if explicit_bin:
        candidate = Path(explicit_bin).expanduser()
        if candidate.is_file() and os.access(candidate, os.X_OK):
            return str(candidate)
        return None
    return shutil.which("ots")


def _safe_ssh_error(stderr_text: str, fallback: str, *, returncode: int | None = None) -> str:
    """Classify OpenSSH stderr without leaking private key contents, paths, or emails."""
    low = stderr_text.lower()
    if "unprotected private key" in low or ("permissions" in low and "too open" in low):
        return "Private key file permissions are too open (run: chmod 600 <key>)."
    if "incorrect passphrase" in low or "bad passphrase" in low:
        return "Signing key is encrypted and requires a valid passphrase or loaded ssh-agent key."
    if "agent" in low and ("refused" in low or "not available" in low or "no identities" in low):
        return "ssh-agent is unavailable or has no matching signing identity loaded."
    if any(
        tok in low
        for tok in (
            "invalid -o option",
            "unsupported option",
            "unknown option",
            "illegal option",
            "bad option",
        )
    ):
        return "OpenSSH rejected an option passed to ssh-keygen (check OpenSSH version and option syntax)."
    if (
        "invalid hash" in low
        or "unknown hash" in low
        or "hash algorithm" in low
        or "hashalg" in low
        or "hash-algorithm" in low
    ):
        return "OpenSSH rejected the requested hash algorithm (supported: sha512, sha256)."
    if "revoked" in low:
        return "Signing key is revoked."
    if "no principal matched" in low or "not valid for principal" in low:
        return "Signature does not match the supplied trusted principal."
    if "signature verification failed" in low or "incorrect signature" in low:
        return "Signature verification failed."
    if "expired" in low or "not yet valid" in low or "outside validity" in low:
        return "Signing key is outside its validity window."
    if "unsupported" in low or "unknown key type" in low or "invalid format" in low:
        return "Unsupported or invalid SSH key/signature format."
    if "permission denied" in low:
        return "Permission denied while accessing an SSH key or signature file."
    if "no such file" in low:
        return "Required SSH key, signature, or allowed_signers file was not found."
    if "load key" in low:
        return "OpenSSH could not load the specified SSH key (check permissions, format, or passphrase)."
    if returncode is not None:
        base = fallback[:-1] if fallback.endswith(".") else fallback
        return f"{base} (ssh-keygen exit code {returncode})."
    return fallback


def _run_subprocess(
    cmd: list[str],
    *,
    input_path: Path | None = None,
    timeout: float = DEFAULT_TIMEOUT_SECS,
) -> subprocess.CompletedProcess[bytes]:
    stdin_fh = None
    try:
        if input_path is not None:
            stdin_fh = input_path.open("rb")
        return subprocess.run(
            cmd,
            shell=False,
            stdin=stdin_fh if stdin_fh is not None else subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=timeout,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        raise ProofCardError("Cryptographic command timed out.") from exc
    except FileNotFoundError as exc:
        raise ProofCardError("Required cryptographic executable was not found.") from exc
    except OSError as exc:
        raise ProofCardError("Unable to execute cryptographic command.") from exc
    finally:
        if stdin_fh is not None:
            stdin_fh.close()


def probe_openssh_version(ssh_keygen_bin: str | None = None, timeout: float = 10.0) -> dict[str, Any]:
    binary = find_ssh_keygen(ssh_keygen_bin)
    if not binary:
        return {
            "available": False,
            "version": None,
            "supports_sshsig": False,
            "supports_hash_alg": False,
            "supports_verify_time": False,
        }
    # `ssh -V` prints OpenSSH version when present; fall back to probing `ssh-keygen -?`.
    ssh_bin = shutil.which("ssh")
    version_text = ""
    if ssh_bin:
        res = _run_subprocess([ssh_bin, "-V"], timeout=timeout)
        version_text = (res.stdout + res.stderr).decode("utf-8", errors="replace").strip()
    if not version_text:
        res = _run_subprocess([binary, "-?"], timeout=timeout)
        version_text = (res.stdout + res.stderr).decode("utf-8", errors="replace").strip()

    match = re.search(r"OpenSSH[_\s]+(\d+)\.(\d+)", version_text)
    major, minor = (int(match.group(1)), int(match.group(2))) if match else (0, 0)
    parsed_ver = f"{major}.{minor}" if match else None
    return {
        "available": True,
        "version": parsed_ver,
        "supports_sshsig": (major, minor) >= (8, 0) if match else True,
        "supports_hash_alg": (major, minor) >= (8, 2) if match else True,
        "supports_verify_time": (major, minor) >= (8, 8) if match else True,
    }


def _check_key_algorithm(key_path: Path, ssh_keygen_bin: str, timeout: float = DEFAULT_TIMEOUT_SECS) -> str:
    """Validate that a key file uses an approved Ed25519 algorithm; return its SHA256 fingerprint."""
    if not key_path.is_file():
        raise ProofCardError("Key file does not exist.")
    res = _run_subprocess([ssh_keygen_bin, "-l", "-E", "sha256", "-f", str(key_path)], timeout=timeout)
    if res.returncode != 0:
        err = res.stderr.decode("utf-8", errors="replace")
        raise ProofCardError(_safe_ssh_error(err, "Unable to inspect SSH key algorithm.", returncode=res.returncode))
    out = res.stdout.decode("utf-8", errors="replace").strip()
    if not out:
        raise ProofCardError("Unable to determine SSH key algorithm.")
    # Standard output: "<bits> SHA256:<b64> <comment> (<TYPE>)"
    type_match = re.search(r"\(([^)]+)\)\s*$", out)
    alg = type_match.group(1).strip().upper() if type_match else ""
    if alg != "ED25519":
        raise ProofCardError(
            f"Unsupported or weak key algorithm ({alg or 'unknown'}). Only ssh-ed25519 is accepted."
        )
    fp_match = re.search(r"(SHA256:[A-Za-z0-9+/=]+)", out)
    return fp_match.group(1) if fp_match else ""


def validate_public_key_line(pubkey_line: str) -> str:
    """Validate an OpenSSH public key line uses ssh-ed25519 and return normalized line."""
    parts = pubkey_line.strip().split()
    if len(parts) < 2:
        raise ProofCardError("Invalid OpenSSH public key format.")
    key_type = parts[0]
    if key_type not in ALLOWED_KEY_TYPES:
        raise ProofCardError(
            f"Unsupported or weak public key type ({key_type}). Only ssh-ed25519 is accepted."
        )
    try:
        base64.b64decode(parts[1], validate=True)
    except (ValueError, base64.binascii.Error) as exc:
        raise ProofCardError("Invalid base64 encoding in OpenSSH public key.") from exc
    return pubkey_line.strip()


def sshsig_sign_bytes(
    payload: bytes,
    *,
    key_path: Path,
    namespace: str,
    hash_alg: str = "sha512",
    ssh_keygen_bin: str | None = None,
    timeout: float = DEFAULT_TIMEOUT_SECS,
) -> tuple[bytes, str]:
    """Sign raw bytes with OpenSSH ssh-keygen -Y sign using an explicit temp file.

    Returns (sshsig_bytes, key_sha256_fingerprint).
    """
    if namespace not in ALL_NAMESPACES:
        raise ProofCardError("Unsupported signing namespace.")
    if hash_alg not in SUPPORTED_HASH_ALGS:
        raise ProofCardError(f"Unsupported hash algorithm: {hash_alg}. Use sha512 or sha256.")

    binary = find_ssh_keygen(ssh_keygen_bin)
    if not binary:
        raise ProofCardError("CRYPTO_UNAVAILABLE: OpenSSH ssh-keygen was not found on PATH.")

    key_resolved = Path(key_path).expanduser()
    fingerprint = _check_key_algorithm(key_resolved, binary, timeout=timeout)

    with tempfile.TemporaryDirectory(prefix="proofcard_sign_") as tmp_dir:
        os.chmod(tmp_dir, 0o700)
        payload_file = Path(tmp_dir) / "payload.bin"
        payload_file.write_bytes(payload)
        os.chmod(payload_file, 0o600)

        cmd = [
            binary,
            "-Y", "sign",
            "-f", str(key_resolved),
            "-n", namespace,
            "-O", f"hashalg={hash_alg}",
            str(payload_file),
        ]
        res = _run_subprocess(cmd, timeout=timeout)
        if res.returncode != 0:
            err = res.stderr.decode("utf-8", errors="replace")
            raise ProofCardError(_safe_ssh_error(err, "OpenSSH signing failed.", returncode=res.returncode))

        sig_file = Path(f"{payload_file}.sig")
        if not sig_file.is_file():
            raise ProofCardError("OpenSSH did not produce a detached signature file.")
        return sig_file.read_bytes(), fingerprint


def sshsig_check_novalidate(
    payload: bytes,
    sig_bytes: bytes,
    *,
    namespace: str,
    ssh_keygen_bin: str | None = None,
    timeout: float = DEFAULT_TIMEOUT_SECS,
) -> tuple[bool, str]:
    """Check mathematical SSHSIG validity without asserting signer trust."""
    binary = find_ssh_keygen(ssh_keygen_bin)
    if not binary:
        return False, "CRYPTO_UNAVAILABLE"

    with tempfile.TemporaryDirectory(prefix="proofcard_chk_") as tmp_dir:
        os.chmod(tmp_dir, 0o700)
        payload_file = Path(tmp_dir) / "payload.bin"
        sig_file = Path(tmp_dir) / "payload.sig"
        payload_file.write_bytes(payload)
        sig_file.write_bytes(sig_bytes)
        os.chmod(payload_file, 0o600)
        os.chmod(sig_file, 0o600)

        cmd = [
            binary,
            "-Y", "check-novalidate",
            "-n", namespace,
            "-s", str(sig_file),
        ]
        res = _run_subprocess(cmd, input_path=payload_file, timeout=timeout)
        if res.returncode == 0:
            return True, ""
        err = res.stderr.decode("utf-8", errors="replace")
        return False, _safe_ssh_error(err, "Signature verification failed.", returncode=res.returncode)


def sshsig_verify_trusted(
    payload: bytes,
    sig_bytes: bytes,
    *,
    namespace: str,
    allowed_signers: Path,
    principal: str,
    revocation_file: Path | None = None,
    verify_time: str | None = None,
    ssh_keygen_bin: str | None = None,
    timeout: float = DEFAULT_TIMEOUT_SECS,
) -> tuple[bool, str, bool]:
    """Verify SSHSIG against an explicit allowed_signers file and principal.

    Returns (verified, detail_message, revoked_flag).
    """
    binary = find_ssh_keygen(ssh_keygen_bin)
    if not binary:
        return False, "CRYPTO_UNAVAILABLE", False
    if not allowed_signers.is_file():
        raise ProofCardError("allowed_signers file does not exist.")
    if not principal or any(ch in principal for ch in ("\n", "\r", "\x00")):
        raise ProofCardError("Invalid principal identifier.")
    if verify_time is not None and not _VERIFY_TIME_RE.match(verify_time):
        raise ProofCardError("verify-time must use YYYYMMDD or YYYYMMDDHHMMSS format (UTC).")
    if revocation_file is not None and not revocation_file.is_file():
        raise ProofCardError("Revocation/KRL file does not exist.")

    with tempfile.TemporaryDirectory(prefix="proofcard_vfy_") as tmp_dir:
        os.chmod(tmp_dir, 0o700)
        payload_file = Path(tmp_dir) / "payload.bin"
        sig_file = Path(tmp_dir) / "payload.sig"
        payload_file.write_bytes(payload)
        sig_file.write_bytes(sig_bytes)
        os.chmod(payload_file, 0o600)
        os.chmod(sig_file, 0o600)

        cmd = [
            binary,
            "-Y", "verify",
            "-f", str(allowed_signers),
            "-I", principal,
            "-n", namespace,
            "-s", str(sig_file),
        ]
        if revocation_file is not None:
            cmd.extend(["-r", str(revocation_file)])
        if verify_time is not None:
            cmd.extend(["-O", f"verify-time={verify_time}"])

        res = _run_subprocess(cmd, input_path=payload_file, timeout=timeout)
        if res.returncode == 0:
            return True, "Good signature verified against supplied allowed_signers.", False
        err = res.stderr.decode("utf-8", errors="replace")
        revoked = "revoked" in err.lower()
        return False, _safe_ssh_error(err, "Signature verification failed.", returncode=res.returncode), revoked


# ---------------------------------------------------------------------------
# Level 1: Individual card signing & verification
# ---------------------------------------------------------------------------

def sign_card_file(
    card_path: Path,
    key_path: Path,
    *,
    out_sig_path: Path | None = None,
    hash_alg: str = "sha512",
    ssh_keygen_bin: str | None = None,
    timeout: float = DEFAULT_TIMEOUT_SECS,
) -> dict[str, Any]:
    """Sign canonical Schema v1.0 card JSON to detached .sig without modifying card.json."""
    _, canon, digest = load_and_canonicalize_card(card_path)
    sig_bytes, fingerprint = sshsig_sign_bytes(
        canon,
        key_path=key_path,
        namespace=NS_CARD,
        hash_alg=hash_alg,
        ssh_keygen_bin=ssh_keygen_bin,
        timeout=timeout,
    )
    target_sig = out_sig_path if out_sig_path is not None else Path(f"{card_path}.sig")
    target_sig.parent.mkdir(parents=True, exist_ok=True)
    target_sig.write_bytes(sig_bytes)
    return {
        "namespace": NS_CARD,
        "hash_algorithm": hash_alg,
        "card_sha256": digest,
        "signer_fingerprint": fingerprint or None,
        "signature_file": target_sig.name,
        "disclaimer": CLAIM_DISCLAIMER,
    }


def verify_card_signature(
    card_path: Path,
    sig_path: Path | None = None,
    *,
    allowed_signers: Path | None = None,
    principal: str | None = None,
    revocation_file: Path | None = None,
    verify_time: str | None = None,
    ssh_keygen_bin: str | None = None,
    timeout: float = DEFAULT_TIMEOUT_SECS,
) -> dict[str, Any]:
    """Verify Level 1 detached card signature, distinguishing validity from trust."""
    _, canon, digest = load_and_canonicalize_card(card_path)
    base: dict[str, Any] = {
        "namespace": NS_CARD,
        "card_sha256": digest,
        "signature_valid": False,
        "signer_trusted": False,
        "disclaimer": CLAIM_DISCLAIMER,
    }
    if sig_path is None or not sig_path.is_file():
        return {**base, "status": STATUS_UNSIGNED_V1, "reason": "No detached signature file supplied."}

    if not find_ssh_keygen(ssh_keygen_bin):
        return {
            **base,
            "status": STATUS_CRYPTO_UNAVAILABLE,
            "reason": "OpenSSH ssh-keygen is not installed or unavailable on PATH.",
        }

    sig_bytes = sig_path.read_bytes()

    if allowed_signers is None or not principal:
        ok, msg = sshsig_check_novalidate(
            canon, sig_bytes, namespace=NS_CARD, ssh_keygen_bin=ssh_keygen_bin, timeout=timeout,
        )
        if msg == "CRYPTO_UNAVAILABLE":
            return {**base, "status": STATUS_CRYPTO_UNAVAILABLE, "reason": "OpenSSH ssh-keygen unavailable."}
        if not ok:
            return {**base, "status": STATUS_INVALID_SIGNATURE, "reason": msg}
        return {
            **base,
            "status": STATUS_SIGNED_SELF_UNTRUSTED_KEY,
            "signature_valid": True,
            "signer_trusted": False,
            "reason": "Signature is mathematically valid, but no trusted allowed_signers/principal was supplied.",
        }

    ok, msg, revoked = sshsig_verify_trusted(
        canon,
        sig_bytes,
        namespace=NS_CARD,
        allowed_signers=allowed_signers,
        principal=principal,
        revocation_file=revocation_file,
        verify_time=verify_time,
        ssh_keygen_bin=ssh_keygen_bin,
        timeout=timeout,
    )
    if msg == "CRYPTO_UNAVAILABLE":
        return {**base, "status": STATUS_CRYPTO_UNAVAILABLE, "reason": "OpenSSH ssh-keygen unavailable."}
    if revoked:
        return {
            **base,
            "status": STATUS_REVOCATION_TIME_UNRESOLVED if verify_time is None else STATUS_ORG_KEY_REVOKED,
            "signature_valid": False,
            "signer_trusted": False,
            "reason": msg,
        }
    if not ok:
        # Distinguish invalid bytes vs untrusted signer by checking novalidate.
        math_ok, _ = sshsig_check_novalidate(
            canon, sig_bytes, namespace=NS_CARD, ssh_keygen_bin=ssh_keygen_bin, timeout=timeout,
        )
        if math_ok:
            return {
                **base,
                "status": STATUS_SIGNED_SELF_UNTRUSTED_KEY,
                "signature_valid": True,
                "signer_trusted": False,
                "reason": msg,
            }
        return {**base, "status": STATUS_INVALID_SIGNATURE, "reason": msg}

    return {
        **base,
        "status": STATUS_SIGNED_SELF_MATCHED_KEY,
        "signature_valid": True,
        "signer_trusted": True,
        "reason": msg,
    }


# ---------------------------------------------------------------------------
# Level 2: Extraction metadata (card.meta.json) & reproduction
# ---------------------------------------------------------------------------

def _get_git_anchor(repo_root: Path) -> tuple[str, str]:
    """Return (head_oid, object_format) via read-only Git commands with lazy fetch disabled."""
    env = extract_proof.git_env()
    head_res = subprocess.run(
        ["git", "-C", str(repo_root), "rev-parse", "HEAD"],
        shell=False, capture_output=True, text=True, encoding="utf-8", errors="replace",
        check=False, env=env,
    )
    if head_res.returncode != 0 or not _HEX_RE.match(head_res.stdout.strip()):
        raise ProofCardError("Unable to read a valid HEAD commit anchor from the repository.")
    head_oid = head_res.stdout.strip().lower()

    fmt_res = subprocess.run(
        ["git", "-C", str(repo_root), "rev-parse", "--show-object-format"],
        shell=False, capture_output=True, text=True, encoding="utf-8", errors="replace",
        check=False, env=env,
    )
    obj_fmt = fmt_res.stdout.strip().lower() if fmt_res.returncode == 0 else "sha1"
    if obj_fmt not in ("sha1", "sha256"):
        obj_fmt = "sha256" if len(head_oid) == 64 else "sha1"
    return head_oid, obj_fmt


def compute_author_filter_fingerprint(
    author_emails: list[str] | set[str],
    *,
    salted: bool = False,
    salt_hex: str | None = None,
) -> dict[str, Any] | None:
    normalized = sorted({e.strip().lower() for e in author_emails if e.strip()})
    if not normalized:
        return None
    canonical_list = canonicalize_json(normalized)
    if salted:
        salt = salt_hex if salt_hex is not None else secrets.token_hex(16)
        digest = sha256_prefixed(salt.encode("ascii") + b":" + canonical_list)
        return {"algorithm": "sha256-salted", "salt": salt, "digest": digest}
    return {"algorithm": "sha256", "salt": None, "digest": sha256_prefixed(canonical_list)}


def build_extraction_metadata(
    card_path: Path,
    *,
    repo_roots: list[Path],
    disclosure_mode: str = DISCLOSURE_NDA_REDACTED,
    since: str | None = None,
    until: str | None = None,
    include_dirs: tuple[tuple[str, ...], ...] = (),
    author_emails: set[str] | None = None,
    timestamp_refs: list[dict[str, str]] | None = None,
    generated_at: str | None = None,
) -> dict[str, Any]:
    """Build optional Level 2 card.meta.json without touching Schema v1.0 card.json."""
    if disclosure_mode not in (DISCLOSURE_NDA_REDACTED, DISCLOSURE_REPRODUCIBLE):
        raise ProofCardError("disclosure_mode must be 'nda-redacted' or 'reproducible'.")

    card, _, card_digest = load_and_canonicalize_card(card_path)
    anchors_raw = [_get_git_anchor(r) for r in repo_roots]
    obj_formats = sorted({fmt for _, fmt in anchors_raw})
    git_object_format = obj_formats[0] if len(obj_formats) == 1 else "mixed"

    emails = author_emails or set()
    author_fp = compute_author_filter_fingerprint(
        emails,
        salted=(disclosure_mode == DISCLOSURE_NDA_REDACTED),
    )

    if disclosure_mode == DISCLOSURE_REPRODUCIBLE:
        repo_anchors = [
            {"repo_index": idx, "head_commit": oid, "git_object_format": fmt}
            for idx, (oid, fmt) in enumerate(anchors_raw)
        ]
        include_dirs_field: list[str] | None = ["/".join(parts) for parts in include_dirs]
    else:
        repo_anchors = []
        include_dirs_field = None

    return {
        "meta_schema_version": META_SCHEMA_VERSION,
        "card_schema_version": CARD_SCHEMA_VERSION,
        "card_sha256": card_digest,
        "cli_version": CLI_VERSION,
        "disclosure_mode": disclosure_mode,
        "merged_summary": len(repo_roots) > 1,
        "generated_at": generated_at or _utc_now_rfc3339(),
        "extraction_scope": {
            "requested_since": since,
            "requested_until": until,
            "card_date_range": card["date_range"],
            "branch_scope": "HEAD",
            "include_merges": False,
            "ignored_filenames": sorted(extract_proof.IGNORED_FILENAMES),
            "ignored_dirs": sorted(extract_proof.IGNORED_DIRS),
            "include_dirs": include_dirs_field,
            "include_dirs_count": len(include_dirs),
            "author_filter_mode": "in-memory-email-list" if emails else "none",
            "author_filter_fingerprint": author_fp,
        },
        "git_object_format": git_object_format,
        "repo_anchors": repo_anchors,
        "timestamp_refs": timestamp_refs or [],
        "disclaimer": META_DISCLAIMER,
    }


def sign_metadata_file(
    meta_path: Path,
    key_path: Path,
    *,
    out_sig_path: Path | None = None,
    hash_alg: str = "sha512",
    ssh_keygen_bin: str | None = None,
    timeout: float = DEFAULT_TIMEOUT_SECS,
) -> dict[str, Any]:
    """Sign canonical card.meta.json with namespace proofcard-meta-v1."""
    try:
        meta_obj = parse_strict_json(meta_path.read_bytes())
        canon = canonicalize_json(meta_obj)
    except CanonicalizationError as exc:
        raise ProofCardError(str(exc)) from exc
    sig_bytes, fingerprint = sshsig_sign_bytes(
        canon,
        key_path=key_path,
        namespace=NS_META,
        hash_alg=hash_alg,
        ssh_keygen_bin=ssh_keygen_bin,
        timeout=timeout,
    )
    target_sig = out_sig_path if out_sig_path is not None else Path(f"{meta_path}.sig")
    target_sig.parent.mkdir(parents=True, exist_ok=True)
    target_sig.write_bytes(sig_bytes)
    return {
        "namespace": NS_META,
        "meta_sha256": sha256_prefixed(canon),
        "signer_fingerprint": fingerprint or None,
        "signature_file": target_sig.name,
        "disclaimer": META_DISCLAIMER,
    }


def verify_metadata_signature(
    meta_path: Path,
    sig_path: Path,
    *,
    allowed_signers: Path | None = None,
    principal: str | None = None,
    revocation_file: Path | None = None,
    verify_time: str | None = None,
    ssh_keygen_bin: str | None = None,
    timeout: float = DEFAULT_TIMEOUT_SECS,
) -> dict[str, Any]:
    try:
        meta_obj = parse_strict_json(meta_path.read_bytes())
        canon = canonicalize_json(meta_obj)
    except CanonicalizationError as exc:
        raise ProofCardError(str(exc)) from exc
    digest = sha256_prefixed(canon)
    if not sig_path.is_file():
        return {"status": STATUS_UNSIGNED_V1, "namespace": NS_META, "meta_sha256": digest}
    if not find_ssh_keygen(ssh_keygen_bin):
        return {"status": STATUS_CRYPTO_UNAVAILABLE, "namespace": NS_META, "meta_sha256": digest}
    sig_bytes = sig_path.read_bytes()
    if allowed_signers is None or not principal:
        ok, msg = sshsig_check_novalidate(
            canon, sig_bytes, namespace=NS_META, ssh_keygen_bin=ssh_keygen_bin, timeout=timeout,
        )
        return {
            "status": STATUS_SIGNED_SELF_UNTRUSTED_KEY if ok else STATUS_INVALID_SIGNATURE,
            "namespace": NS_META,
            "meta_sha256": digest,
            "signature_valid": ok,
            "signer_trusted": False,
            "reason": msg or "Valid signature; no trusted allowed_signers/principal supplied.",
        }
    ok, msg, revoked = sshsig_verify_trusted(
        canon, sig_bytes, namespace=NS_META,
        allowed_signers=allowed_signers, principal=principal,
        revocation_file=revocation_file, verify_time=verify_time,
        ssh_keygen_bin=ssh_keygen_bin, timeout=timeout,
    )
    if revoked:
        status = STATUS_REVOCATION_TIME_UNRESOLVED if verify_time is None else STATUS_ORG_KEY_REVOKED
    elif ok:
        status = STATUS_SIGNED_SELF_MATCHED_KEY
    else:
        status = STATUS_INVALID_SIGNATURE
    return {
        "status": status,
        "namespace": NS_META,
        "meta_sha256": digest,
        "signature_valid": ok,
        "signer_trusted": ok,
        "reason": msg,
    }


def reproduce_card_from_repos(
    card_path: Path,
    meta_path: Path,
    *,
    repo_paths: list[str],
    author_emails: set[str] | None = None,
) -> dict[str, Any]:
    """Reproduce card output using official extract_proof.extract_metadata() and compare canonically."""
    _, card_canon, card_digest = load_and_canonicalize_card(card_path)
    try:
        meta = parse_strict_json(meta_path.read_bytes())
    except CanonicalizationError as exc:
        raise ProofCardError(str(exc)) from exc

    base: dict[str, Any] = {
        "card_sha256": card_digest,
        "disclaimer": REPRO_DISCLAIMER,
    }

    if not isinstance(meta, dict):
        return {**base, "status": STATUS_INSUFFICIENT_EVIDENCE, "reason": "Metadata JSON must be an object."}
    if (
        meta.get("meta_schema_version") != META_SCHEMA_VERSION
        or meta.get("card_schema_version") != CARD_SCHEMA_VERSION
    ):
        return {
            **base,
            "status": STATUS_INCOMPATIBLE_VERSION,
            "reason": "Metadata or card schema version is incompatible with this CLI.",
        }

    recorded_cli_ver = str(meta.get("cli_version", ""))
    if recorded_cli_ver and recorded_cli_ver.split(".")[0] != CLI_VERSION.split(".")[0]:
        return {
            **base,
            "status": STATUS_INCOMPATIBLE_VERSION,
            "reason": f"Incompatible CLI major version ({recorded_cli_ver} vs {CLI_VERSION}).",
        }

    if meta.get("card_sha256") != card_digest:
        return {
            **base,
            "status": STATUS_INTEGRITY_MISMATCH,
            "reason": "card.meta.json card_sha256 does not match the canonical card JSON hash.",
        }

    if meta.get("disclosure_mode") != DISCLOSURE_REPRODUCIBLE:
        return {
            **base,
            "status": STATUS_INSUFFICIENT_EVIDENCE,
            "reason": "Metadata uses nda-redacted mode and omits repository anchors needed for reproduction.",
        }

    anchors = meta.get("repo_anchors")
    if not isinstance(anchors, list) or not anchors:
        return {
            **base,
            "status": STATUS_INSUFFICIENT_EVIDENCE,
            "reason": "No repository-state anchors are recorded in card.meta.json.",
        }

    if not repo_paths:
        return {
            **base,
            "status": STATUS_INSUFFICIENT_EVIDENCE,
            "reason": "No local --repo path supplied for Level 2 reproduction.",
        }

    repo_roots = list(dict.fromkeys(extract_proof.resolve_repo_root(p) for p in repo_paths))
    expected_oids = sorted(
        str(a.get("head_commit", "")).lower() for a in anchors if isinstance(a, dict)
    )
    actual_oids = sorted(_get_git_anchor(r)[0] for r in repo_roots)
    if expected_oids != actual_oids:
        return {
            **base,
            "status": STATUS_INSUFFICIENT_EVIDENCE,
            "reason": "Supplied local repository HEAD commit anchor(s) do not match card.meta.json.",
        }

    scope = meta.get("extraction_scope")
    if not isinstance(scope, dict):
        return {**base, "status": STATUS_INSUFFICIENT_EVIDENCE, "reason": "Missing extraction_scope."}
    if scope.get("branch_scope") != "HEAD" or scope.get("include_merges") is not False:
        return {
            **base,
            "status": STATUS_INCOMPATIBLE_VERSION,
            "reason": "Recorded branch/merge scope is unsupported by this extractor version.",
        }

    emails = {e.strip().lower() for e in (author_emails or set()) if e.strip()}
    if scope.get("author_filter_mode") != "none":
        recorded_fp = scope.get("author_filter_fingerprint")
        if not emails:
            return {
                **base,
                "status": STATUS_INSUFFICIENT_EVIDENCE,
                "reason": "Extraction used an author filter; supply matching --author values to reproduce.",
            }
        if isinstance(recorded_fp, dict):
            salted = recorded_fp.get("algorithm") == "sha256-salted"
            actual_fp = compute_author_filter_fingerprint(
                emails, salted=salted, salt_hex=recorded_fp.get("salt"),
            )
            if actual_fp is None or actual_fp.get("digest") != recorded_fp.get("digest"):
                return {
                    **base,
                    "status": STATUS_REPRODUCTION_MISMATCH,
                    "reason": "Supplied --author filter does not match recorded author_filter_fingerprint.",
                }

    req_since = scope.get("requested_since")
    req_until = scope.get("requested_until")
    since = extract_proof.parse_date_arg(req_since, "--since", end_of_month=False) if req_since else None
    until = extract_proof.parse_date_arg(req_until, "--until", end_of_month=True) if req_until else None
    raw_dirs = scope.get("include_dirs")
    if raw_dirs is None:
        return {
            **base,
            "status": STATUS_INSUFFICIENT_EVIDENCE,
            "reason": "Metadata omits include_dirs list needed for exact reproduction.",
        }
    include_dirs = tuple(dict.fromkeys(extract_proof.normalize_include_dir(p) for p in raw_dirs))

    reproduced = extract_proof.extract_metadata(repo_roots, emails, since, until, include_dirs)
    reproduced_canon = canonicalize_json(reproduced)
    reproduced_digest = sha256_prefixed(reproduced_canon)
    is_merged = bool(meta.get("merged_summary")) or len(repo_roots) > 1

    if reproduced_canon == card_canon:
        return {
            **base,
            "status": STATUS_REPRODUCED_MATCH,
            "reproduced_card_sha256": reproduced_digest,
            "merged_summary": is_merged,
            "reason": (
                "Canonical output reproduced exactly from supplied repository snapshot(s)."
                + (" (Merged multi-repository summary.)" if is_merged else "")
            ),
        }

    return {
        **base,
        "status": STATUS_REPRODUCTION_MISMATCH,
        "reproduced_card_sha256": reproduced_digest,
        "merged_summary": is_merged,
        "reason": "Reproduced canonical card output does not match supplied card.json.",
    }


# ---------------------------------------------------------------------------
# Level 3: DSSE v1 organisational attestations
# ---------------------------------------------------------------------------

def dsse_pae(payload_type: str, payload: bytes) -> bytes:
    """Compute DSSE v1 Pre-Authentication Encoding (PAE) bytes."""
    pt_bytes = payload_type.encode("ascii")
    return (
        b"DSSEv1 "
        + str(len(pt_bytes)).encode("ascii")
        + b" "
        + pt_bytes
        + b" "
        + str(len(payload)).encode("ascii")
        + b" "
        + payload
    )


def build_attestation_payload(
    *,
    card_sha256: str,
    issuer_domain: str,
    issuer_key_id: str,
    claim_scope: str,
    period_from: str,
    period_to: str,
    meta_sha256: str | None = None,
    issued_at: str | None = None,
    notes: str | None = None,
) -> dict[str, Any]:
    if not _SHA256_PREFIX_RE.match(card_sha256):
        raise ProofCardError("card_sha256 must use 'sha256:<64-hex>' format.")
    if meta_sha256 is not None and not _SHA256_PREFIX_RE.match(meta_sha256):
        raise ProofCardError("meta_sha256 must use 'sha256:<64-hex>' format.")
    domain = issuer_domain.strip().lower()
    if not _DOMAIN_RE.match(domain):
        raise ProofCardError("issuer_domain must be a valid domain name.")
    if not issuer_key_id or not issuer_key_id.strip():
        raise ProofCardError("issuer_key_id must not be empty.")
    if claim_scope not in SUPPORTED_CLAIM_SCOPES:
        raise ProofCardError(
            f"Unsupported claim_scope. Choose one of: {', '.join(SUPPORTED_CLAIM_SCOPES)}."
        )
    if not (_is_valid_month(period_from) and _is_valid_month(period_to) and period_from <= period_to):
        raise ProofCardError("period_covered must contain valid YYYY-MM months with from <= to.")
    ts = issued_at or _utc_now_rfc3339()
    _parse_rfc3339(ts)

    return {
        "attestation_schema_version": ATTESTATION_SCHEMA_VERSION,
        "card_sha256": card_sha256,
        "meta_sha256": meta_sha256,
        "issuer_domain": domain,
        "issuer_key_id": issuer_key_id.strip(),
        "claim_scope": claim_scope,
        "issued_at": ts,
        "period_covered": {"from": period_from, "to": period_to},
        "notes": notes.strip() if isinstance(notes, str) and notes.strip() else None,
    }


def create_dsse_attestation(
    payload_obj: dict[str, Any],
    *,
    key_path: Path,
    key_id: str | None = None,
    hash_alg: str = "sha512",
    existing_envelope: dict[str, Any] | None = None,
    ssh_keygen_bin: str | None = None,
    timeout: float = DEFAULT_TIMEOUT_SECS,
) -> dict[str, Any]:
    """Create or co-sign a DSSE v1 attestation envelope using proofcard-attestation-v1."""
    if existing_envelope is not None:
        if (
            existing_envelope.get("dsse_version") != DSSE_VERSION
            or existing_envelope.get("payloadType") != PAYLOAD_TYPE_ATTESTATION
        ):
            raise ProofCardError("Existing DSSE envelope has an incompatible version or payloadType.")
        payload_b64 = existing_envelope.get("payload", "")
        payload_bytes = base64.b64decode(payload_b64, validate=True)
        signatures = list(existing_envelope.get("signatures", []))
    else:
        payload_bytes = canonicalize_json(payload_obj)
        payload_b64 = base64.b64encode(payload_bytes).decode("ascii")
        signatures = []

    pae_bytes = dsse_pae(PAYLOAD_TYPE_ATTESTATION, payload_bytes)
    sig_bytes, fingerprint = sshsig_sign_bytes(
        pae_bytes,
        key_path=key_path,
        namespace=NS_ATTESTATION,
        hash_alg=hash_alg,
        ssh_keygen_bin=ssh_keygen_bin,
        timeout=timeout,
    )
    signatures.append({
        "keyid": key_id or fingerprint or payload_obj.get("issuer_key_id", ""),
        "sig": base64.b64encode(sig_bytes).decode("ascii"),
    })
    return {
        "dsse_version": DSSE_VERSION,
        "payloadType": PAYLOAD_TYPE_ATTESTATION,
        "payload": payload_b64,
        "signatures": signatures,
    }


def _load_trust_file(trust_path: Path) -> list[dict[str, Any]]:
    if not trust_path.is_file():
        raise ProofCardError("Local organisational trust file does not exist.")
    try:
        data = parse_strict_json(trust_path.read_bytes())
    except CanonicalizationError as exc:
        raise ProofCardError(f"Invalid trust file JSON: {exc}") from exc
    if not isinstance(data, dict) or data.get("trust_schema_version") != TRUST_SCHEMA_VERSION:
        raise ProofCardError("Trust file has missing or incompatible trust_schema_version.")
    issuers = data.get("issuers")
    if not isinstance(issuers, list):
        raise ProofCardError("Trust file must contain an 'issuers' array.")
    return [entry for entry in issuers if isinstance(entry, dict)]


def verify_dsse_attestation(
    card_path: Path,
    envelope_path: Path,
    *,
    trust_file: Path | None = None,
    meta_path: Path | None = None,
    revocation_file: Path | None = None,
    verify_time: str | None = None,
    ssh_keygen_bin: str | None = None,
    timeout: float = DEFAULT_TIMEOUT_SECS,
) -> dict[str, Any]:
    """Verify a Level 3 DSSE v1 organisational attestation against a local trust file."""
    _, _, card_digest = load_and_canonicalize_card(card_path)
    meta_digest: str | None = None
    if meta_path is not None and meta_path.is_file():
        try:
            meta_digest = sha256_prefixed(canonicalize_json(parse_strict_json(meta_path.read_bytes())))
        except CanonicalizationError as exc:
            raise ProofCardError(f"Invalid metadata JSON: {exc}") from exc

    base: dict[str, Any] = {
        "namespace": NS_ATTESTATION,
        "card_sha256": card_digest,
        "disclaimer": CLAIM_DISCLAIMER,
    }
    try:
        envelope = parse_strict_json(envelope_path.read_bytes())
    except CanonicalizationError as exc:
        return {**base, "status": STATUS_INVALID_SIGNATURE, "reason": str(exc)}

    if (
        not isinstance(envelope, dict)
        or envelope.get("dsse_version") != DSSE_VERSION
        or envelope.get("payloadType") != PAYLOAD_TYPE_ATTESTATION
    ):
        return {
            **base,
            "status": STATUS_INCOMPATIBLE_VERSION,
            "reason": "Incompatible DSSE version or payloadType.",
        }

    try:
        payload_bytes = base64.b64decode(envelope.get("payload", ""), validate=True)
        payload = parse_strict_json(payload_bytes)
    except (ValueError, CanonicalizationError):
        return {**base, "status": STATUS_INVALID_SIGNATURE, "reason": "Malformed DSSE payload."}

    if not isinstance(payload, dict) or payload.get("attestation_schema_version") != ATTESTATION_SCHEMA_VERSION:
        return {
            **base,
            "status": STATUS_INCOMPATIBLE_VERSION,
            "reason": "Incompatible attestation payload schema version.",
        }
    if payload.get("card_sha256") != card_digest:
        return {
            **base,
            "status": STATUS_INVALID_SIGNATURE,
            "reason": "Attestation card_sha256 does not match canonical card JSON.",
        }
    if payload.get("meta_sha256") is not None and meta_digest is not None:
        if payload.get("meta_sha256") != meta_digest:
            return {
                **base,
                "status": STATUS_INVALID_SIGNATURE,
                "reason": "Attestation meta_sha256 does not match canonical card.meta.json.",
            }

    claim_scope = payload.get("claim_scope")
    if claim_scope not in SUPPORTED_CLAIM_SCOPES:
        return {**base, "status": STATUS_INVALID_SIGNATURE, "reason": "Unsupported attestation claim_scope."}

    sigs = envelope.get("signatures")
    if not isinstance(sigs, list) or not sigs:
        return {**base, "status": STATUS_UNSIGNED_V1, "reason": "DSSE envelope contains no signatures."}

    if not find_ssh_keygen(ssh_keygen_bin):
        return {
            **base,
            "status": STATUS_CRYPTO_UNAVAILABLE,
            "reason": "OpenSSH ssh-keygen is unavailable.",
        }

    pae_bytes = dsse_pae(PAYLOAD_TYPE_ATTESTATION, payload_bytes)
    issuer_domain = str(payload.get("issuer_domain", "")).lower()
    issued_at_str = str(payload.get("issued_at", ""))
    try:
        issued_at = _parse_rfc3339(issued_at_str)
    except ProofCardError:
        return {**base, "status": STATUS_INVALID_SIGNATURE, "reason": "Invalid attestation issued_at timestamp."}

    now_utc = (
        datetime.datetime.strptime(verify_time, "%Y%m%d%H%M%S" if len(verify_time) == 14 else "%Y%m%d").replace(tzinfo=datetime.timezone.utc)
        if verify_time and _VERIFY_TIME_RE.match(verify_time)
        else datetime.datetime.now(datetime.timezone.utc)
    )

    if trust_file is None:
        # Check mathematical validity only; never treat domain/email as organisational authority.
        any_math_ok = False
        for sig_entry in sigs:
            try:
                sig_bytes = base64.b64decode(sig_entry.get("sig", ""), validate=True)
            except (ValueError, AttributeError):
                continue
            ok, _ = sshsig_check_novalidate(
                pae_bytes, sig_bytes, namespace=NS_ATTESTATION, ssh_keygen_bin=ssh_keygen_bin, timeout=timeout,
            )
            if ok:
                any_math_ok = True
        return {
            **base,
            "status": STATUS_SIGNED_SELF_UNTRUSTED_KEY if any_math_ok else STATUS_INVALID_SIGNATURE,
            "signature_valid": any_math_ok,
            "signer_trusted": False,
            "claim_scope": claim_scope,
            "issuer_domain": issuer_domain,
            "reason": (
                "Attestation signature is mathematically valid, but no local organisational trust file was supplied. "
                "A domain name or email address is never proof of organisational authority."
                if any_math_ok
                else "No mathematically valid signature found in DSSE envelope."
            ),
        }

    issuers = _load_trust_file(trust_file)
    matched_results: list[dict[str, Any]] = []
    any_math_valid = False

    with tempfile.TemporaryDirectory(prefix="proofcard_trust_") as tmp_dir:
        os.chmod(tmp_dir, 0o700)
        for sig_entry in sigs:
            if not isinstance(sig_entry, dict):
                continue
            key_id = str(sig_entry.get("keyid", ""))
            try:
                sig_bytes = base64.b64decode(sig_entry.get("sig", ""), validate=True)
            except ValueError:
                continue

            math_ok, _ = sshsig_check_novalidate(
                pae_bytes, sig_bytes, namespace=NS_ATTESTATION, ssh_keygen_bin=ssh_keygen_bin, timeout=timeout,
            )
            if math_ok:
                any_math_valid = True

            matching_issuers = [
                entry for entry in issuers
                if str(entry.get("issuer_domain", "")).lower() == issuer_domain
                and (not entry.get("key_id") or entry.get("key_id") == key_id)
                and claim_scope in entry.get("allowed_scopes", [])
            ]
            for issuer in matching_issuers:
                try:
                    pubkey_line = validate_public_key_line(str(issuer.get("public_key", "")))
                except ProofCardError:
                    continue
                principal = str(issuer.get("principal", "")).strip()
                if not principal:
                    continue
                allowed_file = Path(tmp_dir) / "allowed_signers"
                allowed_file.write_text(f"{principal} {pubkey_line}\n", encoding="utf-8")
                os.chmod(allowed_file, 0o600)

                vt_str = verify_time if verify_time is not None else _format_verify_time(issued_at)
                ok, msg, krl_revoked = sshsig_verify_trusted(
                    pae_bytes, sig_bytes,
                    namespace=NS_ATTESTATION,
                    allowed_signers=allowed_file,
                    principal=principal,
                    revocation_file=revocation_file,
                    verify_time=vt_str,
                    ssh_keygen_bin=ssh_keygen_bin,
                    timeout=timeout,
                )

                if issuer.get("revoked") is True or krl_revoked:
                    revoked_at_raw = issuer.get("revoked_at")
                    if not revoked_at_raw:
                        matched_results.append({
                            "status": STATUS_REVOCATION_TIME_UNRESOLVED,
                            "key_id": key_id,
                            "reason": "Issuer key is revoked, and revocation time is unresolved.",
                        })
                        continue
                    try:
                        revoked_at = _parse_rfc3339(str(revoked_at_raw))
                    except ProofCardError:
                        matched_results.append({
                            "status": STATUS_REVOCATION_TIME_UNRESOLVED,
                            "key_id": key_id,
                            "reason": "Issuer key revocation timestamp could not be parsed.",
                        })
                        continue
                    if issued_at >= revoked_at:
                        matched_results.append({
                            "status": STATUS_ORG_KEY_REVOKED,
                            "key_id": key_id,
                            "reason": "Issuer key was revoked on or before the attestation issuance time.",
                        })
                    else:
                        # Self-claimed issued_at alone cannot prove pre-revocation timing.
                        matched_results.append({
                            "status": STATUS_REVOCATION_TIME_UNRESOLVED,
                            "key_id": key_id,
                            "reason": (
                                "Issuer key is revoked; pre-revocation timing requires an independent "
                                "external timestamp and cannot rely on self-claimed issued_at."
                            ),
                        })
                    continue

                if not ok:
                    continue

                valid_from_raw = issuer.get("valid_from")
                valid_until_raw = issuer.get("valid_until")
                if valid_from_raw and issued_at < _parse_rfc3339(str(valid_from_raw)):
                    continue
                if valid_until_raw:
                    valid_until = _parse_rfc3339(str(valid_until_raw))
                    if issued_at > valid_until:
                        continue
                    if now_utc > valid_until:
                        matched_results.append({
                            "status": STATUS_ORG_KEY_EXPIRED_HISTORICAL,
                            "key_id": key_id,
                            "reason": "Issuer key is currently expired, but valid_until covered the issuance time.",
                        })
                        continue

                matched_results.append({
                    "status": STATUS_ORG_ATTESTED_VALID,
                    "key_id": key_id,
                    "reason": "Organisational attestation verified against local trust file.",
                })

    # Precedence: revocation / unresolved revocation > valid active > expired historical > untrusted > invalid.
    for priority in (
        STATUS_ORG_KEY_REVOKED,
        STATUS_REVOCATION_TIME_UNRESOLVED,
        STATUS_ORG_ATTESTED_VALID,
        STATUS_ORG_KEY_EXPIRED_HISTORICAL,
    ):
        for res in matched_results:
            if res["status"] == priority:
                return {
                    **base,
                    "status": priority,
                    "signature_valid": True,
                    "signer_trusted": priority in (STATUS_ORG_ATTESTED_VALID, STATUS_ORG_KEY_EXPIRED_HISTORICAL),
                    "issuer_domain": issuer_domain,
                    "claim_scope": claim_scope,
                    "key_id": res["key_id"],
                    "reason": res["reason"],
                }

    return {
        **base,
        "status": STATUS_SIGNED_SELF_UNTRUSTED_KEY if any_math_valid else STATUS_INVALID_SIGNATURE,
        "signature_valid": any_math_valid,
        "signer_trusted": False,
        "issuer_domain": issuer_domain,
        "claim_scope": claim_scope,
        "reason": (
            "No trusted issuer key in the local trust file authorized this domain and claim_scope."
            if any_math_valid
            else "No valid DSSE attestation signature found."
        ),
    }


# ---------------------------------------------------------------------------
# Optional external timestamps (OpenTimestamps .ots & RFC 3161 .tsr)
# ---------------------------------------------------------------------------

def create_rfc3161_query(
    card_path: Path,
    out_tsq_path: Path,
    *,
    openssl_bin: str | None = None,
    timeout: float = DEFAULT_TIMEOUT_SECS,
) -> dict[str, Any]:
    """Generate an offline RFC 3161 timestamp query (.tsq) over the canonical card SHA-256."""
    _, canon, digest_ref = load_and_canonicalize_card(card_path)
    digest_hex = sha256_hex(canon)
    binary = find_openssl(openssl_bin)
    if not binary:
        raise ProofCardError("CRYPTO_UNAVAILABLE: OpenSSL executable was not found on PATH.")
    out_tsq_path.parent.mkdir(parents=True, exist_ok=True)
    cmd = [
        binary, "ts", "-query",
        "-digest", digest_hex,
        "-sha256", "-cert", "-no_nonce",
        "-out", str(out_tsq_path),
    ]
    res = _run_subprocess(cmd, timeout=timeout)
    if res.returncode != 0 or not out_tsq_path.is_file():
        raise ProofCardError("Failed to generate RFC 3161 timestamp query with OpenSSL.")
    return {
        "format": "tsq",
        "card_sha256": digest_ref,
        "query_file": out_tsq_path.name,
        "disclaimer": TIMESTAMP_DISCLAIMER,
    }


def verify_rfc3161_tsr(
    card_path: Path,
    tsr_path: Path,
    *,
    ca_file: Path | None = None,
    untrusted_file: Path | None = None,
    openssl_bin: str | None = None,
    timeout: float = DEFAULT_TIMEOUT_SECS,
) -> dict[str, Any]:
    """Verify an offline RFC 3161 timestamp reply (.tsr) against canonical card SHA-256."""
    _, canon, digest_ref = load_and_canonicalize_card(card_path)
    digest_hex = sha256_hex(canon)
    base: dict[str, Any] = {
        "format": "tsr",
        "card_sha256": digest_ref,
        "disclaimer": TIMESTAMP_DISCLAIMER,
    }
    if not tsr_path.is_file():
        return {**base, "status": STATUS_INSUFFICIENT_EVIDENCE, "reason": "TSR file does not exist."}
    binary = find_openssl(openssl_bin)
    if not binary:
        return {**base, "status": STATUS_CRYPTO_UNAVAILABLE, "reason": "OpenSSL is not available."}
    if ca_file is None or not ca_file.is_file():
        return {
            **base,
            "status": STATUS_INSUFFICIENT_EVIDENCE,
            "reason": "Supply --tsr-ca with a trusted TSA CA certificate to verify .tsr.",
        }
    cmd = [
        binary, "ts", "-verify",
        "-digest", digest_hex,
        "-in", str(tsr_path),
        "-CAfile", str(ca_file),
    ]
    if untrusted_file is not None:
        cmd.extend(["-untrusted", str(untrusted_file)])
    res = _run_subprocess(cmd, timeout=timeout)
    if res.returncode == 0:
        return {**base, "status": "TIMESTAMP_VERIFIED", "reason": "RFC 3161 timestamp reply verified."}
    return {
        **base,
        "status": STATUS_INVALID_SIGNATURE,
        "reason": "RFC 3161 timestamp verification failed against canonical card digest and CA.",
    }


def inspect_ots_proof(
    card_path: Path,
    ots_path: Path,
    *,
    ots_bin: str | None = None,
    timeout: float = DEFAULT_TIMEOUT_SECS,
) -> dict[str, Any]:
    """Inspect an OpenTimestamps (.ots) proof offline without uploading anything."""
    _, canon, digest_ref = load_and_canonicalize_card(card_path)
    digest_bytes = hashlib.sha256(canon).digest()
    base: dict[str, Any] = {
        "format": "ots",
        "card_sha256": digest_ref,
        "disclaimer": TIMESTAMP_DISCLAIMER,
    }
    if not ots_path.is_file():
        return {**base, "status": STATUS_INSUFFICIENT_EVIDENCE, "reason": "OTS file does not exist."}
    raw = ots_path.read_bytes()
    if not raw.startswith(_OTS_MAGIC):
        return {**base, "status": STATUS_INVALID_SIGNATURE, "reason": "Invalid OpenTimestamps file header."}

    # Format after header: version varint (0x01) + hash op byte (0x08 = SHA-256) + 32-byte digest.
    offset = len(_OTS_MAGIC)
    if len(raw) >= offset + 34 and raw[offset] == 0x01 and raw[offset + 1] == 0x08:
        embedded_digest = raw[offset + 2 : offset + 34]
        if embedded_digest != digest_bytes:
            return {
                **base,
                "status": STATUS_INTEGRITY_MISMATCH,
                "reason": "OpenTimestamps proof digest does not match canonical card SHA-256.",
            }
        digest_matched = True
    else:
        digest_matched = False

    ots_exec = find_ots(ots_bin)
    if not ots_exec:
        return {
            **base,
            "status": STATUS_CRYPTO_UNAVAILABLE,
            "digest_matched": digest_matched,
            "reason": (
                "OTS header valid"
                + (" and SHA-256 digest matches canonical card" if digest_matched else "")
                + ", but local 'ots' verifier CLI is unavailable for full blockchain attestation verification."
            ),
        }

    with tempfile.TemporaryDirectory(prefix="proofcard_ots_") as tmp_dir:
        os.chmod(tmp_dir, 0o700)
        target = Path(tmp_dir) / "card.jcs"
        target.write_bytes(canon)
        res = _run_subprocess([ots_exec, "verify", "-f", str(target), str(ots_path)], timeout=timeout)
        if res.returncode == 0:
            return {
                **base,
                "status": "TIMESTAMP_VERIFIED",
                "digest_matched": digest_matched,
                "reason": "OpenTimestamps proof verified by local ots CLI.",
            }
        return {
            **base,
            "status": STATUS_INSUFFICIENT_EVIDENCE,
            "digest_matched": digest_matched,
            "reason": "Local ots CLI could not verify the proof offline.",
        }


# ---------------------------------------------------------------------------
# Creator Release Integrity (SHA256SUMS + SHA256SUMS.sig, proofcard-release-v1)
# ---------------------------------------------------------------------------

def _safe_artifact_relpath(base_dir: Path, name: str) -> Path:
    if not name or name.startswith("/") or "\\" in name or re.match(r"^[A-Za-z]:", name):
        raise ProofCardError("Manifest contains an unsafe artifact path.")
    parts = Path(name).parts
    if any(p in ("", ".", "..") for p in parts):
        raise ProofCardError("Manifest contains path traversal segments.")
    base_resolved = base_dir.resolve()
    target = (base_resolved / name).resolve()
    if base_resolved not in target.parents:
        raise ProofCardError("Manifest artifact resolves outside artifacts directory.")
    return target


def generate_sha256sums(
    artifacts: list[Path],
    out_manifest: Path,
    *,
    base_dir: Path | None = None,
) -> dict[str, Any]:
    """Generate a deterministic SHA256SUMS manifest for official release artifacts."""
    if not artifacts:
        raise ProofCardError("At least one release artifact must be supplied.")
    entries: list[tuple[str, str]] = []
    root_resolved = base_dir.resolve() if base_dir else None
    for artifact in artifacts:
        if not artifact.is_file():
            raise ProofCardError("Release artifact does not exist or is not a file.")
        rel = (
            artifact.resolve().relative_to(root_resolved).as_posix()
            if root_resolved is not None
            else artifact.name
        )
        digest = sha256_hex(artifact.read_bytes())
        entries.append((rel, digest))
    entries.sort(key=lambda item: item[0])
    content = "".join(f"{digest}  {rel}\n" for rel, digest in entries)
    out_manifest.parent.mkdir(parents=True, exist_ok=True)
    out_manifest.write_text(content, encoding="utf-8")
    return {
        "manifest_file": out_manifest.name,
        "artifact_count": len(entries),
        "manifest_sha256": sha256_prefixed(content.encode("utf-8")),
        "disclaimer": RELEASE_DISCLAIMER,
    }


def sign_release_manifest(
    manifest_path: Path,
    key_path: Path,
    *,
    out_sig_path: Path | None = None,
    hash_alg: str = "sha512",
    ssh_keygen_bin: str | None = None,
    timeout: float = DEFAULT_TIMEOUT_SECS,
) -> dict[str, Any]:
    """Sign SHA256SUMS with the dedicated Creator Release Ed25519 key (proofcard-release-v1)."""
    if not manifest_path.is_file():
        raise ProofCardError("SHA256SUMS manifest file does not exist.")
    manifest_bytes = manifest_path.read_bytes()
    sig_bytes, fingerprint = sshsig_sign_bytes(
        manifest_bytes,
        key_path=key_path,
        namespace=NS_RELEASE,
        hash_alg=hash_alg,
        ssh_keygen_bin=ssh_keygen_bin,
        timeout=timeout,
    )
    target_sig = out_sig_path if out_sig_path is not None else Path(f"{manifest_path}.sig")
    target_sig.parent.mkdir(parents=True, exist_ok=True)
    target_sig.write_bytes(sig_bytes)
    return {
        "namespace": NS_RELEASE,
        "manifest_sha256": sha256_prefixed(manifest_bytes),
        "creator_key_fingerprint": fingerprint or None,
        "signature_file": target_sig.name,
        "disclaimer": RELEASE_DISCLAIMER,
    }


def verify_release_manifest(
    manifest_path: Path,
    sig_path: Path,
    artifacts_dir: Path,
    *,
    allowed_signers: Path,
    principal: str,
    revocation_file: Path | None = None,
    verify_time: str | None = None,
    ssh_keygen_bin: str | None = None,
    timeout: float = DEFAULT_TIMEOUT_SECS,
) -> dict[str, Any]:
    """Verify SHA256SUMS.sig against an independently trusted creator key, then check checksums.

    Never deletes, disables, or modifies any file on checksum mismatch.
    """
    base: dict[str, Any] = {
        "namespace": NS_RELEASE,
        "disclaimer": RELEASE_DISCLAIMER,
    }
    if not manifest_path.is_file() or not sig_path.is_file():
        return {**base, "status": STATUS_UNSIGNED_V1, "reason": "Manifest or detached signature is missing."}
    if not find_ssh_keygen(ssh_keygen_bin):
        return {**base, "status": STATUS_CRYPTO_UNAVAILABLE, "reason": "OpenSSH ssh-keygen is unavailable."}

    manifest_bytes = manifest_path.read_bytes()
    sig_bytes = sig_path.read_bytes()
    ok, msg, revoked = sshsig_verify_trusted(
        manifest_bytes,
        sig_bytes,
        namespace=NS_RELEASE,
        allowed_signers=allowed_signers,
        principal=principal,
        revocation_file=revocation_file,
        verify_time=verify_time,
        ssh_keygen_bin=ssh_keygen_bin,
        timeout=timeout,
    )
    if revoked:
        return {
            **base,
            "status": STATUS_REVOCATION_TIME_UNRESOLVED if verify_time is None else STATUS_ORG_KEY_REVOKED,
            "signature_valid": False,
            "signer_trusted": False,
            "reason": msg,
        }
    if not ok:
        return {
            **base,
            "status": STATUS_INVALID_SIGNATURE,
            "signature_valid": False,
            "signer_trusted": False,
            "reason": msg,
        }

    mismatches: list[str] = []
    checked = 0
    for raw_line in manifest_bytes.decode("utf-8", errors="strict").splitlines():
        line = raw_line.strip()
        if not line:
            continue
        match = re.match(r"^([0-9a-f]{64})  (.+)$", line)
        if not match:
            return {
                **base,
                "status": STATUS_INTEGRITY_MISMATCH,
                "reason": "Malformed line inside SHA256SUMS manifest.",
            }
        expected_hex, rel_name = match.group(1), match.group(2)
        artifact_path = _safe_artifact_relpath(artifacts_dir, rel_name)
        if not artifact_path.is_file():
            mismatches.append(f"missing:{rel_name}")
            continue
        actual_hex = sha256_hex(artifact_path.read_bytes())
        checked += 1
        if actual_hex != expected_hex:
            mismatches.append(f"checksum_mismatch:{rel_name}")

    if checked == 0 and not mismatches:
        return {
            **base,
            "status": STATUS_INSUFFICIENT_EVIDENCE,
            "reason": "SHA256SUMS manifest contains no artifacts.",
        }
    if mismatches:
        return {
            **base,
            "status": STATUS_INTEGRITY_MISMATCH,
            "signature_valid": True,
            "signer_trusted": True,
            "mismatches": mismatches,
            "reason": "One or more release artifacts failed SHA-256 verification (no files modified or removed).",
        }

    return {
        **base,
        "status": STATUS_SIGNED_SELF_MATCHED_KEY,
        "signature_valid": True,
        "signer_trusted": True,
        "verified_artifacts": checked,
        "manifest_sha256": sha256_prefixed(manifest_bytes),
        "reason": "Release manifest signature and all artifact checksums verified.",
    }
