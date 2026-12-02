"""FastAPI middleware that puts HumanGate in front of money routes.

Add it to any FastAPI app:

    from adapters.fastapi_middleware import HumanGateMiddleware
    app.add_middleware(HumanGateMiddleware)

Only paths under a gated prefix are checked. Every other path passes
through untouched, so read only pages keep working with no proof at all.

How proof reaches the gate: the middleware calls the signal builder you
give it. The default builder reads demo headers and is for the example
app only. A real app must pass its own builder that builds
RequestSignals from verified data: passkey proof from WebAuthn
verification, attestation from the platform token, token validity from
the auth service, and the request signature from the session key
service. Never trust headers sent by the client as proof by themselves.

Decisions: ALLOW passes the request to the route, CHALLENGE answers
401 with passkey_step_up_required, BLOCK answers 403. If the signal
builder fails, the request is blocked, never allowed.
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from gate.human_gate import HumanGate, RequestSignals
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.responses import JSONResponse

GATE_PATH_ROUTES = {
    "/pay": "payment",
    "/transfer": "transfer",
    "/beneficiary": "change_beneficiary",
    "/export": "export_data",
}


def _header_flag(request, name):
    return request.headers.get(name, "").strip() == "1"


def _header_int(request, name, default):
    try:
        return int(request.headers.get(name, ""))
    except (TypeError, ValueError):
        return default


def _header_float(request, name, default):
    try:
        return float(request.headers.get(name, ""))
    except (TypeError, ValueError):
        return default


def demo_signals_from_headers(request, route):
    """Build RequestSignals from demo headers. Demo only, never production.

    A real app replaces this with a builder that reads verified proof
    from its own auth: WebAuthn verification, attestation, session key.
    Headers are client controlled and prove nothing on their own.
    """
    headers = request.headers
    return RequestSignals(
        route=route,
        has_passkey_proof=_header_flag(request, "X-BankShield-Passkey"),
        device_attestation_valid=headers.get("X-BankShield-Attestation", "").strip() == "valid",
        device_bound_token_valid=headers.get("X-BankShield-Device-Token", "").strip() == "valid",
        device_id_matches_session=headers.get("X-BankShield-Device-Match", "").strip() != "0",
        request_signature_valid=headers.get("X-BankShield-Signature", "").strip() != "invalid",
        session_key_known_to_caller=headers.get("X-BankShield-Session-Key", "").strip() != "unknown",
        is_headless=_header_flag(request, "X-BankShield-Headless"),
        missing_browser_signals=headers.get("X-BankShield-Browser", "").strip() == "missing",
        ip_is_datacenter=_header_flag(request, "X-BankShield-Datacenter"),
        requests_per_minute=_header_int(request, "X-BankShield-Rate", 5),
        api_coverage_percent_in_window=_header_int(request, "X-BankShield-Coverage", 5),
        timing_variance_seconds=_header_float(request, "X-BankShield-Timing", 2.0),
    )


class HumanGateMiddleware(BaseHTTPMiddleware):
    """Gate money routes in a FastAPI app. Fails closed on signal errors."""

    def __init__(self, app, gate=None, signal_builder=None, gated_paths=None):
        super().__init__(app)
        self.gate = gate if gate is not None else HumanGate()
        if signal_builder is not None:
            self.signal_builder = signal_builder
        else:
            self.signal_builder = demo_signals_from_headers
        if gated_paths is not None:
            self.gated_paths = tuple(gated_paths)
        else:
            self.gated_paths = tuple(GATE_PATH_ROUTES)

    def _gated_route(self, path):
        for prefix in self.gated_paths:
            if path == prefix or path.startswith(prefix + "/"):
                return GATE_PATH_ROUTES.get(prefix, "payment")
        return None

    async def dispatch(self, request, call_next):
        route = self._gated_route(request.url.path)
        if route is None:
            return await call_next(request)
        try:
            signals = self.signal_builder(request, route)
            decision = self.gate.decide(signals)
        except Exception:  # noqa: BLE001 - any proof failure must fail closed
            return JSONResponse(
                status_code=403,
                content={
                    "detail": "blocked",
                    "reason": "Could not verify proof for this request.",
                },
            )
        if decision.action == "ALLOW":
            return await call_next(request)
        if decision.action == "CHALLENGE":
            return JSONResponse(
                status_code=401,
                content={
                    "detail": "passkey_step_up_required",
                    "reason": decision.reason,
                    "risk_score": decision.risk_score,
                },
            )
        return JSONResponse(
            status_code=403,
            content={
                "detail": "blocked",
                "reason": decision.reason,
                "risk_score": decision.risk_score,
            },
        )
