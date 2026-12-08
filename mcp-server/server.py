"""BankShield MCP server: banking tools with the HumanGate proof check.

Run it:
  python3 mcp-server/server.py
  python3 mcp-server/server.py --transport streamable-http --port 8000

The server exposes five tools: check_balance, pay, transfer,
add_beneficiary, and export_statement. Every tool runs HumanGate.decide
on proof signals, and no money moves without full human proof.

Demo only, never production. The ledger is in memory with demo
accounts, the audit log is a local JSONL file, and the proof signals
come from a demo dict the client writes itself. A real bank must swap
in its own ledger, auth, and compliance before any production use.
This is a reference implementation, not a certified banking product.
It has never run in production and is not certified or audited.
"""
import argparse
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "humangate"))

import handlers
import ledger as ledger_mod
from gate.human_gate import HumanGate
from mcp.server.mcpserver import MCPServer

mcp = MCPServer("bankshield-humangate")
GATE = HumanGate()
LEDGER = ledger_mod.DemoLedger()
AUDIT = ledger_mod.AuditLog()


@mcp.tool()
def check_balance(account_id: str, signals: dict | None = None) -> dict:
    """Return the balance of a demo account. Non sensitive view route.

    signals is an optional proof object. When it is given but broken,
    the call is blocked. When it is omitted, the gate runs with the
    default view signals.
    """
    return handlers.handle_check_balance(LEDGER, GATE, AUDIT, account_id, signals)


@mcp.tool()
def pay(from_account: str, to_account: str, amount: float,
        idempotency_key: str, signals: dict | None = None) -> dict:
    """Pay from one demo account to another. Sensitive route.

    Full human proof executes the payment on the demo ledger. Missing
    proof returns step up required and moves no money. Attack signals
    are blocked and move no money. A repeated idempotency key never
    executes twice. signals is required: a missing or broken signals
    object means BLOCK.
    """
    return handlers.handle_pay(LEDGER, GATE, AUDIT, from_account, to_account,
                              amount, idempotency_key, signals)


@mcp.tool()
def transfer(from_account: str, to_account: str, amount: float,
             idempotency_key: str, signals: dict | None = None) -> dict:
    """Transfer between demo accounts. Sensitive route, same behaviour
    as pay on its own route."""
    return handlers.handle_transfer(LEDGER, GATE, AUDIT, from_account, to_account,
                                   amount, idempotency_key, signals)


@mcp.tool()
def add_beneficiary(account_id: str, beneficiary: str,
                    signals: dict | None = None) -> dict:
    """Add a beneficiary to a demo account. Sensitive route.

    Full human proof adds the beneficiary. Missing proof returns step
    up required. Attack signals are blocked. signals is required: a
    missing or broken signals object means BLOCK.
    """
    return handlers.handle_add_beneficiary(LEDGER, GATE, AUDIT, account_id,
                                          beneficiary, signals)


@mcp.tool()
def export_statement(account_id: str, signals: dict | None = None) -> dict:
    """Return the demo statement for an account. Sensitive route.

    Full human proof returns the statement. Missing proof returns step
    up required. Attack signals are blocked. signals is required: a
    missing or broken signals object means BLOCK.
    """
    return handlers.handle_export_statement(LEDGER, GATE, AUDIT, account_id, signals)


def main():
    parser = argparse.ArgumentParser(description="BankShield MCP server.")
    parser.add_argument(
        "--transport",
        default=os.environ.get("BANKSHIELD_MCP_TRANSPORT", "stdio"),
        choices=["stdio", "sse", "streamable-http"],
        help="Transport to serve on: stdio (default), sse, or streamable-http.",
    )
    parser.add_argument("--host", default=os.environ.get("BANKSHIELD_MCP_HOST", "127.0.0.1"))
    parser.add_argument("--port", type=int, default=int(os.environ.get("BANKSHIELD_MCP_PORT", "8000")))
    args = parser.parse_args()
    if args.transport in ("sse", "streamable-http"):
        mcp.run(transport=args.transport, host=args.host, port=args.port)
    else:
        mcp.run(transport=args.transport)


if __name__ == "__main__":
    main()
