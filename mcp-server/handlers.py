"""Tool handlers for the BankShield MCP server.

No MCP import here, so this logic runs under plain python3 and is
tested directly. The MCPServer tools in server.py are thin wrappers
around these functions.

Every handler runs HumanGate.decide on RequestSignals built from the
call arguments, and every call writes one line to the audit log with
the tool, the decision, the reason, and the resulting balances.

Fail closed: for the sensitive tools (pay, transfer, add_beneficiary,
export_statement) a missing or unbuildable signals object means
BLOCK, never ALLOW. check_balance is a view route, so it runs the
gate with the default view signals when no proof is given, exactly
like the FastAPI middleware passes view routes through.
"""
import math

from gate.human_gate import RequestSignals
from ledger import dollars
from signals import demo_signals_from_dict

BLOCKED_PROOF = "Could not verify proof for this request."


def _audit(audit, entry):
    if audit is not None:
        audit.append(entry)


def _balances(ledger, *account_ids):
    return {
        account_id: ledger.balance_cents(account_id)
        for account_id in account_ids
    }


def _gate_block(reason):
    return {
        "decision": "BLOCK",
        "reason": reason,
        "risk_score": None,
        "executed": False,
    }


def _decide_or_block(gate, signals, route):
    """Build signals and run the gate. Returns (decision, signals_ok).

    A missing signals object or a builder failure means BLOCK.
    """
    if signals is None:
        return None, False
    try:
        request_signals = demo_signals_from_dict(signals, route)
    except (TypeError, ValueError):
        return None, False
    return gate.decide(request_signals), True


def handle_check_balance(ledger, gate, audit, account_id, signals=None):
    """Non sensitive route. Returns the balance from the demo ledger."""
    if signals is None:
        decision = gate.decide(RequestSignals(route="view"))
    else:
        decision, ok = _decide_or_block(gate, signals, "view")
        if not ok:
            result = {"tool": "check_balance", "account_id": account_id, **_gate_block(BLOCKED_PROOF)}
            _audit(audit, {**result, "balances": _balances(ledger, account_id)})
            return result
    result = {
        "tool": "check_balance",
        "account_id": account_id,
        "decision": decision.action,
        "reason": decision.reason,
        "risk_score": decision.risk_score,
        "executed": False,
    }
    account = ledger.account(account_id)
    if decision.action != "ALLOW":
        # A blocked or challenged balance check discloses nothing.
        _audit(audit, {**result, "balances": _balances(ledger, account_id)})
        return result
    if account is None:
        result["error"] = "unknown_account"
    else:
        result["owner"] = account["owner"]
        result["balance_cents"] = account["balance_cents"]
        result["balance"] = dollars(account["balance_cents"])
    _audit(audit, {**result, "balances": _balances(ledger, account_id)})
    return result


def _move_money(ledger, gate, audit, tool, route, from_account, to_account,
                amount, idempotency_key, signals):
    if not isinstance(idempotency_key, str) or not idempotency_key.strip():
        result = {
            "tool": tool,
            "decision": None,
            "reason": "idempotency_key is required",
            "risk_score": None,
            "executed": False,
            "error": "invalid_idempotency_key",
        }
        _audit(audit, {**result, "balances": _balances(ledger, from_account, to_account)})
        return result
    decision, ok = _decide_or_block(gate, signals, route)
    if not ok:
        result = {"tool": tool, **_gate_block(BLOCKED_PROOF)}
        _audit(audit, {**result, "balances": _balances(ledger, from_account, to_account)})
        return result
    result = {
        "tool": tool,
        "from_account": from_account,
        "to_account": to_account,
        "decision": decision.action,
        "reason": decision.reason,
        "risk_score": decision.risk_score,
        "executed": False,
        "idempotency_key": idempotency_key,
    }
    if decision.action == "CHALLENGE":
        result["step_up_required"] = "passkey"
        _audit(audit, {**result, "balances": _balances(ledger, from_account, to_account)})
        return result
    if decision.action == "BLOCK":
        _audit(audit, {**result, "balances": _balances(ledger, from_account, to_account)})
        return result
    if isinstance(amount, bool) or not isinstance(amount, (int, float)) or not math.isfinite(amount):
        result["error"] = "invalid_amount"
        _audit(audit, {**result, "balances": _balances(ledger, from_account, to_account)})
        return result
    amount_cents = round(amount * 100)
    if amount_cents <= 0:
        result["error"] = "invalid_amount"
        _audit(audit, {**result, "balances": _balances(ledger, from_account, to_account)})
        return result
    result["amount_cents"] = amount_cents
    result["amount"] = dollars(amount_cents)
    outcome = ledger.execute_payment(from_account, to_account, amount_cents, idempotency_key)
    if not outcome["executed"]:
        result["error"] = outcome["error"]
        _audit(audit, {**result, "balances": _balances(ledger, from_account, to_account)})
        return result
    result["executed"] = True
    result["replay"] = outcome["replay"]
    result["from_balance_cents"] = outcome["from_balance_cents"]
    result["to_balance_cents"] = outcome["to_balance_cents"]
    result["from_balance"] = dollars(outcome["from_balance_cents"])
    result["to_balance"] = dollars(outcome["to_balance_cents"])
    _audit(audit, {**result, "balances": _balances(ledger, from_account, to_account)})
    return result


def handle_pay(ledger, gate, audit, from_account, to_account, amount,
               idempotency_key, signals=None):
    """Sensitive route. ALLOW executes the debit and credit on the demo
    ledger. CHALLENGE returns step up required and moves no money.
    BLOCK refuses. A repeated idempotency key never executes twice."""
    return _move_money(ledger, gate, audit, "pay", "payment",
                       from_account, to_account, amount, idempotency_key, signals)


def handle_transfer(ledger, gate, audit, from_account, to_account, amount,
                    idempotency_key, signals=None):
    """Sensitive route. Same behaviour as pay, on its own route."""
    return _move_money(ledger, gate, audit, "transfer", "transfer",
                       from_account, to_account, amount, idempotency_key, signals)


def handle_add_beneficiary(ledger, gate, audit, account_id, beneficiary, signals=None):
    """Sensitive route. ALLOW adds the beneficiary to the demo ledger."""
    decision, ok = _decide_or_block(gate, signals, "change_beneficiary")
    if not ok:
        result = {"tool": "add_beneficiary", "account_id": account_id, **_gate_block(BLOCKED_PROOF)}
        _audit(audit, {**result, "balances": _balances(ledger, account_id)})
        return result
    result = {
        "tool": "add_beneficiary",
        "account_id": account_id,
        "beneficiary": beneficiary,
        "decision": decision.action,
        "reason": decision.reason,
        "risk_score": decision.risk_score,
        "executed": False,
    }
    if decision.action == "CHALLENGE":
        result["step_up_required"] = "passkey"
        _audit(audit, {**result, "balances": _balances(ledger, account_id)})
        return result
    if decision.action == "BLOCK":
        _audit(audit, {**result, "balances": _balances(ledger, account_id)})
        return result
    if not isinstance(beneficiary, str) or not beneficiary.strip():
        result["error"] = "invalid_beneficiary"
        _audit(audit, {**result, "balances": _balances(ledger, account_id)})
        return result
    account = ledger.account(account_id)
    if account is None:
        result["error"] = "unknown_account"
        _audit(audit, {**result, "balances": _balances(ledger, account_id)})
        return result
    result["executed"] = True
    result["beneficiaries"] = ledger.add_beneficiary(account_id, beneficiary.strip())
    _audit(audit, {**result, "balances": _balances(ledger, account_id)})
    return result


def handle_export_statement(ledger, gate, audit, account_id, signals=None):
    """Sensitive route. ALLOW returns the demo statement."""
    decision, ok = _decide_or_block(gate, signals, "export_data")
    if not ok:
        result = {"tool": "export_statement", "account_id": account_id, **_gate_block(BLOCKED_PROOF)}
        _audit(audit, {**result, "balances": _balances(ledger, account_id)})
        return result
    result = {
        "tool": "export_statement",
        "account_id": account_id,
        "decision": decision.action,
        "reason": decision.reason,
        "risk_score": decision.risk_score,
        "executed": False,
    }
    if decision.action == "CHALLENGE":
        result["step_up_required"] = "passkey"
        _audit(audit, {**result, "balances": _balances(ledger, account_id)})
        return result
    if decision.action == "BLOCK":
        _audit(audit, {**result, "balances": _balances(ledger, account_id)})
        return result
    statement = ledger.statement(account_id)
    if statement is None:
        result["error"] = "unknown_account"
        _audit(audit, {**result, "balances": _balances(ledger, account_id)})
        return result
    result["executed"] = True
    result["statement"] = statement
    _audit(audit, {**result, "balances": _balances(ledger, account_id)})
    return result
