"""Build RequestSignals for the MCP tools from a caller supplied dict.

Demo only, never production.

A real bank replaces this builder with one that reads verified proof
from its own auth: passkey proof from WebAuthn verification,
attestation from the platform token, token validity from the auth
service, and the request signature from the session key service. A
dict sent by the client proves nothing on its own: the client writes
whatever it likes in it, so this builder is only a demo stand in for
real verification, exactly like the demo header builder in the
FastAPI middleware.

The builder is strict: a value of the wrong type raises, and the
caller fails closed. A missing key falls back to the same default
the RequestSignals dataclass uses.
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "humangate"))

from gate.human_gate import RequestSignals

_BOOL_FIELDS = {
    "passkey_proof": "has_passkey_proof",
    "device_attestation_valid": "device_attestation_valid",
    "device_token_valid": "device_bound_token_valid",
    "device_matches_session": "device_id_matches_session",
    "signature_valid": "request_signature_valid",
    "session_key_known": "session_key_known_to_caller",
    "headless": "is_headless",
    "browser_signals_missing": "missing_browser_signals",
    "datacenter_ip": "ip_is_datacenter",
}

_INT_FIELDS = {
    "requests_per_minute": "requests_per_minute",
    "api_coverage_percent": "api_coverage_percent_in_window",
}

_FLOAT_FIELDS = {
    "timing_variance_seconds": "timing_variance_seconds",
}


def _require_bool(proof, key):
    value = proof[key]
    if not isinstance(value, bool):
        raise TypeError(f"signals field {key!r} must be true or false")
    return value


def _require_int(proof, key):
    value = proof[key]
    if isinstance(value, bool) or not isinstance(value, int):
        raise TypeError(f"signals field {key!r} must be a whole number")
    return value


def _require_float(proof, key):
    value = proof[key]
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise TypeError(f"signals field {key!r} must be a number")
    return float(value)


def demo_signals_from_dict(proof, route):
    """Build RequestSignals from a proof dict. Demo only, never production.

    proof must be a dict. Any field present with the wrong type raises
    TypeError, and the caller must fail closed. A field that is absent
    keeps the RequestSignals default.
    """
    if not isinstance(proof, dict):
        raise TypeError("signals must be an object")
    values = {"route": route}
    for key, field in _BOOL_FIELDS.items():
        if key in proof:
            values[field] = _require_bool(proof, key)
    for key, field in _INT_FIELDS.items():
        if key in proof:
            values[field] = _require_int(proof, key)
    for key, field in _FLOAT_FIELDS.items():
        if key in proof:
            values[field] = _require_float(proof, key)
    unknown = sorted(set(proof) - set(_BOOL_FIELDS) - set(_INT_FIELDS) - set(_FLOAT_FIELDS))
    if unknown:
        raise ValueError(f"unknown signals field: {', '.join(unknown)}")
    return RequestSignals(**values)


FULL_PROOF = {
    "passkey_proof": True,
    "device_attestation_valid": True,
    "device_token_valid": True,
    "device_matches_session": True,
    "signature_valid": True,
    "session_key_known": True,
    "headless": False,
    "browser_signals_missing": False,
    "datacenter_ip": False,
    "requests_per_minute": 5,
    "api_coverage_percent": 5,
    "timing_variance_seconds": 2.0,
}

NO_PROOF = {}

AGENT_SIGNALS = {
    "passkey_proof": False,
    "device_attestation_valid": False,
    "device_token_valid": False,
    "device_matches_session": True,
    "signature_valid": True,
    "session_key_known": True,
    "headless": True,
    "browser_signals_missing": True,
    "datacenter_ip": True,
    "requests_per_minute": 120,
    "api_coverage_percent": 90,
    "timing_variance_seconds": 0.05,
}
