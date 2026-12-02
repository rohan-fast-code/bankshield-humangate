"""Runnable FastAPI example for the HumanGate middleware. Demo only.

Run it:
    pip install -r examples/requirements.txt
    python3 examples/fastapi_example.py

Then try it:
    curl http://127.0.0.1:8000/health
    curl http://127.0.0.1:8000/balance
    curl -X POST http://127.0.0.1:8000/pay
    curl -X POST http://127.0.0.1:8000/pay -H "X-BankShield-Passkey: 1" -H "X-BankShield-Attestation: valid" -H "X-BankShield-Device-Token: valid"

No proof on /pay returns 401 passkey_step_up_required. Full proof
returns 200. Headless and datacenter headers return 403.

No real money moves here. The /pay endpoint only returns a demo
receipt. The demo headers are client controlled and prove nothing;
a real app replaces demo_signals_from_headers with a builder that
reads verified proof from its own auth.
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "humangate"))

from adapters.fastapi_middleware import HumanGateMiddleware
from fastapi import FastAPI

app = FastAPI(title="BankShield HumanGate demo")
app.add_middleware(HumanGateMiddleware)


@app.get("/health")
def health():
    return {"status": "ok"}


@app.get("/balance")
def balance():
    return {"balance": 10000, "currency": "INR", "demo": True}


@app.post("/pay")
def pay():
    return {"status": "paid", "amount": 100, "currency": "INR", "demo": True}


@app.post("/transfer")
def transfer():
    return {"status": "transferred", "amount": 100, "currency": "INR", "demo": True}


def main():
    import uvicorn

    uvicorn.run(app, host="127.0.0.1", port=8000)


if __name__ == "__main__":
    main()
