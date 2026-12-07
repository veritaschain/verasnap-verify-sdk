"""Synthetic numeric migration lab only; not part of the SDK verifier API."""
from __future__ import annotations

import hashlib
import json
import math
from typing import Any

PROFILE = "verasnap-numeric-lab/1"
DOMAIN = b"VeraSnap-Numeric-Lab\x00"
MAX_BYTES = 16384
MAX_DEPTH = 16
MAX_NODES = 256


class LabError(ValueError):
    pass


def binary64_text(value: float) -> str:
    """Normalize Python's shortest-roundtrip representation to JS thresholds.

    A bounded parity experiment, not an independently proven general-purpose
    ECMAScript number serializer. The committed oracle tests selected values.
    """
    if not math.isfinite(value):
        raise LabError("non-finite number")
    if value == 0:
        return "0"
    sign = "-" if value < 0 else ""
    mantissa, _, power = repr(abs(value)).partition("e")
    whole, _, frac = mantissa.partition(".")
    digits = whole + frac
    point = len(whole) + int(power or "0")
    leading = len(digits) - len(digits.lstrip("0"))
    digits = digits.lstrip("0").rstrip("0")
    point -= leading
    exponent = point - 1
    if -6 <= exponent < 21:
        if point <= 0:
            return sign + "0." + "0" * (-point) + digits
        if point >= len(digits):
            return sign + digits + "0" * (point - len(digits))
        return sign + digits[:point] + "." + digits[point:]
    return sign + digits[0] + ("." + digits[1:] if len(digits) > 1 else "") + "e" + ("+" if exponent >= 0 else "") + str(exponent)


def _integer(token: str) -> float:
    try:
        exact = int(token)
        value = float(exact)
    except (ValueError, OverflowError) as exc:
        raise LabError("integer not admitted as binary64") from exc
    if not math.isfinite(value) or int(value) != exact:
        raise LabError("integer not exactly representable as binary64")
    return value


def _float(token: str) -> float:
    value = float(token)
    if not math.isfinite(value):
        raise LabError("non-finite number")
    return value


def _constant(_: str) -> None:
    raise LabError("non-JSON number")


def _object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for key, value in pairs:
        if key in obj:
            raise LabError("duplicate member")
        obj[key] = value
    return obj


def _canonical(value: Any, depth: int, budget: list[int]) -> str:
    budget[0] -= 1
    if depth > MAX_DEPTH or budget[0] < 0:
        raise LabError("object limit")
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, float):
        return binary64_text(value)
    if isinstance(value, str):
        if any(not 0x20 <= ord(c) <= 0x7e for c in value):
            raise LabError("printable ASCII only")
        return json.dumps(value, ensure_ascii=True)
    if isinstance(value, list):
        return "[" + ",".join(_canonical(v, depth + 1, budget) for v in value) + "]"
    if isinstance(value, dict):
        return "{" + ",".join(_canonical(k, depth + 1, budget) + ":" + _canonical(value[k], depth + 1, budget) for k in sorted(value)) + "}"
    raise LabError("unsupported value")


def admit_and_preimage(raw: bytes, *, expected_profile: str) -> bytes:
    """Caller must pin the experimental profile; never try a fallback.

    Raw parsing has stricter admission than an already-parsed object experiment.
    It is not a general CPP event parser or production proof verifier.
    """
    if expected_profile != PROFILE or len(raw) > MAX_BYTES:
        raise LabError("profile or input size not admitted")
    try:
        body = json.loads(raw.decode("utf-8"), object_pairs_hook=_object,
                          parse_int=_integer, parse_float=_float, parse_constant=_constant)
    except (UnicodeError, ValueError, RecursionError, OverflowError) as exc:
        raise LabError("raw JSON not admitted") from exc
    if not isinstance(body, dict) or body.get("CanonicalizationProfile") != expected_profile:
        raise LabError("missing, unknown or conflicting profile")
    if "EventHash" in body or "Signature" in body:
        raise LabError("reserved event fields")
    canonical = _canonical(body, 0, [MAX_NODES])
    return DOMAIN + canonical.encode("ascii")


def digest(raw: bytes, *, expected_profile: str) -> bytes:
    return hashlib.sha256(admit_and_preimage(raw, expected_profile=expected_profile)).digest()
