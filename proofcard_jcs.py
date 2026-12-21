"""RFC 8785 JSON Canonicalization Scheme (JCS) — Python 3 standard library only.

Produces deterministic canonical UTF-8 JSON bytes matching RFC 8785:
- Strict JSON parsing (rejects duplicate object keys, NaN, Infinity, malformed UTF-8).
- Rejects lone UTF-16 surrogates and unsupported Python value types.
- Sorts object member names by UTF-16 code-unit order (encode("utf-16-be")).
- Preserves array order.
- Formats IEEE 754 binary64 numbers per ECMAScript Number::toString(x, 10)
  (RFC 8785 Section 3.2.2.3).
"""
from __future__ import annotations

import hashlib
import json
import math
from typing import Any


class CanonicalizationError(ValueError):
    """Raised when input cannot be parsed or canonicalized under RFC 8785."""


_SAFE_INT_MAX = 2**53  # 9007199254740992


def _reject_constant(token: str) -> Any:
    raise CanonicalizationError(f"Unsupported JSON constant: {token!r}.")


def _no_duplicate_keys_hook(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for key, value in pairs:
        if key in obj:
            raise CanonicalizationError("Duplicate JSON object key is not permitted.")
        obj[key] = value
    return obj


def _validate_unicode_scalar_string(value: str) -> str:
    for ch in value:
        code = ord(ch)
        if 0xD800 <= code <= 0xDFFF:
            raise CanonicalizationError("String contains a lone UTF-16 surrogate code unit.")
    return value


def parse_strict_json(raw: bytes | str) -> Any:
    """Strictly decode UTF-8 JSON bytes or string, rejecting duplicates/NaN/Infinity."""
    if isinstance(raw, (bytes, bytearray)):
        try:
            text = bytes(raw).decode("utf-8", errors="strict")
        except UnicodeDecodeError as exc:
            raise CanonicalizationError("Input is not valid UTF-8.") from exc
    elif isinstance(raw, str):
        text = raw
    else:
        raise CanonicalizationError("JSON input must be bytes or str.")

    if text.startswith("\ufeff"):
        raise CanonicalizationError("UTF-8 BOM is not permitted in strict JSON input.")

    try:
        return json.loads(
            text,
            object_pairs_hook=_no_duplicate_keys_hook,
            parse_constant=_reject_constant,
        )
    except CanonicalizationError:
        raise
    except (json.JSONDecodeError, ValueError) as exc:
        raise CanonicalizationError(f"Invalid JSON syntax: {exc}.") from exc


def format_ecmascript_number(value: float) -> str:
    """Format a finite IEEE 754 binary64 float per ECMA-262 Number::toString(x, 10)."""
    if math.isnan(value) or math.isinf(value):
        raise CanonicalizationError("NaN and Infinity are not permitted in RFC 8785 JSON.")
    if value == 0.0:
        return "0"

    sign = "-" if value < 0 else ""
    rep = repr(abs(value))  # Python uses shortest round-tripping decimal representation.

    if "e" in rep or "E" in rep:
        mantissa, exp_str = rep.lower().split("e", 1)
        exp = int(exp_str)
    else:
        mantissa = rep
        exp = 0

    if "." in mantissa:
        int_part, frac_part = mantissa.split(".", 1)
        digits = int_part + frac_part
        decimal_pos = len(int_part) + exp
    else:
        digits = mantissa
        decimal_pos = len(mantissa) + exp

    # Strip leading zeros and adjust decimal position.
    stripped_leading = digits.lstrip("0")
    decimal_pos -= len(digits) - len(stripped_leading)
    # Strip trailing zeros without changing numeric value.
    digits = stripped_leading.rstrip("0")
    if not digits:
        return "0"

    k = len(digits)
    n = decimal_pos

    if k <= n <= 21:
        return f"{sign}{digits}{'0' * (n - k)}"
    if 0 < n <= 21:
        return f"{sign}{digits[:n]}.{digits[n:]}"
    if -6 < n <= 0:
        return f"{sign}0.{'0' * (-n)}{digits}"
    if k == 1:
        exp_val = n - 1
        exp_sign = "+" if exp_val >= 0 else "-"
        return f"{sign}{digits}e{exp_sign}{abs(exp_val)}"
    exp_val = n - 1
    exp_sign = "+" if exp_val >= 0 else "-"
    return f"{sign}{digits[0]}.{digits[1:]}e{exp_sign}{abs(exp_val)}"


def _serialize_string(value: str) -> str:
    _validate_unicode_scalar_string(value)
    out = ['"']
    for ch in value:
        code = ord(ch)
        if ch == '"':
            out.append('\\"')
        elif ch == "\\":
            out.append("\\\\")
        elif code == 0x08:
            out.append("\\b")
        elif code == 0x09:
            out.append("\\t")
        elif code == 0x0A:
            out.append("\\n")
        elif code == 0x0C:
            out.append("\\f")
        elif code == 0x0D:
            out.append("\\r")
        elif code < 0x20:
            out.append(f"\\u{code:04x}")
        else:
            out.append(ch)
    out.append('"')
    return "".join(out)


def _utf16_sort_key(key: str) -> bytes:
    _validate_unicode_scalar_string(key)
    return key.encode("utf-16-be")


def _serialize_value(value: Any, out: list[str]) -> None:
    if value is None:
        out.append("null")
    elif isinstance(value, bool):
        out.append("true" if value else "false")
    elif isinstance(value, int):
        if abs(value) <= _SAFE_INT_MAX:
            out.append(str(value))
        else:
            as_float = float(value)
            if math.isinf(as_float) or int(as_float) != value:
                raise CanonicalizationError(
                    "Integer exceeds exact IEEE 754 binary64 precision required for RFC 8785 parity."
                )
            out.append(format_ecmascript_number(as_float))
    elif isinstance(value, float):
        out.append(format_ecmascript_number(value))
    elif isinstance(value, str):
        out.append(_serialize_string(value))
    elif isinstance(value, list):
        out.append("[")
        for idx, item in enumerate(value):
            if idx:
                out.append(",")
            _serialize_value(item, out)
        out.append("]")
    elif isinstance(value, dict):
        keys: list[str] = []
        for k in value.keys():
            if not isinstance(k, str):
                raise CanonicalizationError("JSON object keys must be strings.")
            keys.append(k)
        keys.sort(key=_utf16_sort_key)
        out.append("{")
        for idx, k in enumerate(keys):
            if idx:
                out.append(",")
            out.append(_serialize_string(k))
            out.append(":")
            _serialize_value(value[k], out)
        out.append("}")
    else:
        raise CanonicalizationError(f"Unsupported value type for canonical JSON: {type(value).__name__}.")


def canonicalize_json(value: Any) -> bytes:
    """Serialize a Python JSON-compatible structure into RFC 8785 canonical UTF-8 bytes."""
    out: list[str] = []
    _serialize_value(value, out)
    try:
        return "".join(out).encode("utf-8", errors="strict")
    except UnicodeEncodeError as exc:
        raise CanonicalizationError("Canonical JSON contains invalid UTF-8 scalar values.") from exc


def canonicalize_json_bytes(raw: bytes | str) -> bytes:
    """Strictly parse JSON bytes/str and emit RFC 8785 canonical UTF-8 bytes."""
    parsed = parse_strict_json(raw)
    return canonicalize_json(parsed)


def sha256_hex(data: bytes) -> str:
    """Return lowercase hexadecimal SHA-256 digest."""
    return hashlib.sha256(data).hexdigest()


def sha256_prefixed(data: bytes) -> str:
    """Return 'sha256:<hex>' digest string."""
    return f"sha256:{sha256_hex(data)}"
