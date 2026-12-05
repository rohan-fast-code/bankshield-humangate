"""Demo ledger for the BankShield MCP server. Demo only, never production.

Balances are held in memory in integer cents, so no rounding can move
money by a cent. A real bank replaces this whole file with its own
ledger, auth, and compliance before any production use: this ledger
has no persistence, no real accounts, and no real money.

Demo accounts only. No real personal data anywhere.
"""
import json
import os
from datetime import UTC, datetime
from pathlib import Path

HERE = Path(__file__).resolve().parent
DEFAULT_AUDIT_PATH = HERE / "audit_log.jsonl"

DEMO_ACCOUNTS = {
    "demo-alice": {"owner": "Alice Demo", "balance_cents": 500000},
    "demo-bob": {"owner": "Bob Demo", "balance_cents": 1200000},
    "demo-carol": {"owner": "Carol Demo", "balance_cents": 2500000},
}


def dollars(cents):
    """Integer cents to a dollars float with two decimals."""
    return round(cents / 100, 2)


class AuditLog:
    """Append only audit log, one JSON object per line.

    Every tool call appends one line with the tool, the gate decision,
    the reason, and the resulting balances. Lines are only ever
    appended, never edited or deleted. The path defaults to
    audit_log.jsonl next to this file and can be overridden with the
    BANKSHIELD_MCP_AUDIT_LOG environment variable, which the tests use
    to point at a temporary file.
    """

    def __init__(self, path=None):
        if path is None:
            path = os.environ.get("BANKSHIELD_MCP_AUDIT_LOG", str(DEFAULT_AUDIT_PATH))
        self.path = Path(path)

    def append(self, entry):
        record = dict(entry)
        record["timestamp"] = datetime.now(UTC).isoformat()
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with open(self.path, "a", encoding="utf-8") as handle:
            handle.write(json.dumps(record) + "\n")
        return record

    def read_all(self):
        if not self.path.exists():
            return []
        with open(self.path, encoding="utf-8") as handle:
            return [json.loads(line) for line in handle if line.strip()]


class DemoLedger:
    """In memory demo ledger with idempotency for executed payments."""

    def __init__(self):
        self.accounts = {
            account_id: {
                "owner": data["owner"],
                "balance_cents": data["balance_cents"],
                "beneficiaries": set(),
            }
            for account_id, data in DEMO_ACCOUNTS.items()
        }
        self.transactions = []
        self.executed_keys = {}

    def account(self, account_id):
        return self.accounts.get(account_id)

    def balance_cents(self, account_id):
        found = self.account(account_id)
        return found["balance_cents"] if found else None

    def beneficiaries(self, account_id):
        found = self.account(account_id)
        return sorted(found["beneficiaries"]) if found else None

    def add_beneficiary(self, account_id, beneficiary):
        found = self.account(account_id)
        if found is None:
            return None
        found["beneficiaries"].add(beneficiary)
        return sorted(found["beneficiaries"])

    def execute_payment(self, from_account, to_account, amount_cents, idempotency_key):
        """Move money once. A repeated idempotency key returns the stored
        result and moves nothing again. Returns a result dict."""
        if idempotency_key in self.executed_keys:
            stored = dict(self.executed_keys[idempotency_key])
            stored["replay"] = True
            return stored
        source = self.account(from_account)
        target = self.account(to_account)
        if source is None or target is None:
            return {"executed": False, "error": "unknown_account"}
        if amount_cents <= 0:
            return {"executed": False, "error": "invalid_amount"}
        if source["balance_cents"] < amount_cents:
            return {"executed": False, "error": "insufficient_funds"}
        source["balance_cents"] -= amount_cents
        target["balance_cents"] += amount_cents
        entry = {
            "from_account": from_account,
            "to_account": to_account,
            "amount_cents": amount_cents,
            "from_balance_cents": source["balance_cents"],
            "to_balance_cents": target["balance_cents"],
        }
        self.transactions.append(entry)
        result = {"executed": True, "replay": False, **entry}
        self.executed_keys[idempotency_key] = dict(result)
        return result

    def statement(self, account_id):
        found = self.account(account_id)
        if found is None:
            return None
        entries = [
            entry
            for entry in self.transactions
            if entry["from_account"] == account_id or entry["to_account"] == account_id
        ]
        return {
            "account_id": account_id,
            "owner": found["owner"],
            "balance_cents": found["balance_cents"],
            "balance": dollars(found["balance_cents"]),
            "beneficiaries": sorted(found["beneficiaries"]),
            "transactions": entries,
        }
