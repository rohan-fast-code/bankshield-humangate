"""Middleware tests. Run with: python3 humangate/adapters/test_fastapi_middleware.py

Needs fastapi and httpx: pip install -r examples/requirements.txt.
Skips cleanly when FastAPI is not installed, so a checkout without it
still passes.
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

try:
    from fastapi import FastAPI
    from fastapi.testclient import TestClient
except ImportError:
    print("SKIP: fastapi is not installed; pip install -r examples/requirements.txt to run this test")
    sys.exit(0)

from adapters.fastapi_middleware import (
    HumanGateMiddleware,
    demo_signals_from_headers,
)

FULL_PROOF = {
    "X-BankShield-Passkey": "1",
    "X-BankShield-Attestation": "valid",
    "X-BankShield-Device-Token": "valid",
}

AGENT = {
    "X-BankShield-Headless": "1",
    "X-BankShield-Datacenter": "1",
    "X-BankShield-Rate": "120",
    "X-BankShield-Coverage": "90",
    "X-BankShield-Timing": "0.05",
}


def build_app(**middleware_kwargs):
    middleware_kwargs.setdefault("signal_builder", demo_signals_from_headers)
    app = FastAPI()
    app.add_middleware(HumanGateMiddleware, **middleware_kwargs)

    @app.get("/balance")
    def balance():
        return {"balance": 10000}

    @app.post("/pay")
    def pay():
        return {"status": "paid"}

    @app.post("/transfer")
    def transfer():
        return {"status": "transferred"}

    return app


def main():
    client = TestClient(build_app())

    response = client.post("/pay", headers=FULL_PROOF)
    assert response.status_code == 200, f"Full proof payment should pass, got {response.status_code}: {response.text}"
    assert response.json()["status"] == "paid"

    response = client.post("/pay")
    assert response.status_code == 401, f"Payment with no proof should be challenged, got {response.status_code}: {response.text}"
    assert response.json()["detail"] == "passkey_step_up_required"

    response = client.post("/pay", headers=AGENT)
    assert response.status_code == 403, f"Headless agent payment should be blocked, got {response.status_code}: {response.text}"
    assert response.json()["detail"] == "blocked"

    response = client.post("/pay", headers={**FULL_PROOF, "X-BankShield-Device-Match": "0"})
    assert response.status_code == 403, f"Stolen token on another device should be blocked, got {response.status_code}: {response.text}"

    response = client.get("/balance")
    assert response.status_code == 200, f"Ungated balance route should pass through, got {response.status_code}: {response.text}"

    response = client.post("/transfer", headers=FULL_PROOF)
    assert response.status_code == 200, f"Full proof transfer should pass, got {response.status_code}: {response.text}"

    def broken_builder(request, route):
        raise RuntimeError("no proof service")

    failing = TestClient(build_app(signal_builder=broken_builder))
    response = failing.post("/pay", headers=FULL_PROOF)
    assert response.status_code == 403, f"Signal builder failure must fail closed, got {response.status_code}: {response.text}"
    assert response.json()["detail"] == "blocked"

    print("FastAPI middleware: 7 checks passed")


if __name__ == "__main__":
    main()
