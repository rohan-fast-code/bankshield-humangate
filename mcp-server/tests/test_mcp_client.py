"""Drive the real MCP server with a real MCP client over stdio.

Run with the MCP venv python:
  ~/workspace/bankshield-mcp-venv/bin/python mcp-server/tests/test_mcp_client.py

It starts server.py as a subprocess, lists the tools, and calls every
tool through ALLOW, CHALLENGE, and BLOCK. The audit log is pointed at
a temporary file, so no test entries land in the repo audit log.
"""
import asyncio
import json
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent.parent / "humangate"))

from signals import AGENT_SIGNALS, FULL_PROOF, NO_PROOF

SERVER = Path(__file__).resolve().parent.parent / "server.py"

CHECKS = []


def check(name, condition, detail=""):
    CHECKS.append((name, bool(condition), detail))
    mark = "ok" if condition else "FAIL"
    print(f"[{mark}] {name}" + (f" {detail}" if detail and not condition else ""))


async def main():
    from mcp.client.session import ClientSession
    from mcp.client.stdio import StdioServerParameters, stdio_client

    directory = tempfile.TemporaryDirectory()
    audit_path = Path(directory.name) / "audit.jsonl"
    params = StdioServerParameters(
        command=sys.executable,
        args=[str(SERVER)],
        env={"BANKSHIELD_MCP_AUDIT_LOG": str(audit_path), "PATH": "/usr/bin:/bin",
             "FASTMCP_LOG_LEVEL": "WARNING"},
    )
    async with stdio_client(params) as (read, write), ClientSession(read, write) as session:
        await session.initialize()

        tools = await session.list_tools()
        names = sorted(tool.name for tool in tools.tools)
        check("list tools", names == ["add_beneficiary", "check_balance", "export_statement", "pay", "transfer"], str(names))

        async def call(name, args):
            result = await session.call_tool(name, arguments=args)
            text = result.content[0].text
            return json.loads(text)

        balance = await call("check_balance", {"account_id": "demo-alice"})
        check("balance allow", balance["decision"] == "ALLOW" and balance["balance_cents"] == 500000)

        blocked_balance = await call("check_balance", {"account_id": "demo-alice", "signals": dict(AGENT_SIGNALS)})
        check("balance block", blocked_balance["decision"] == "BLOCK" and "balance" not in blocked_balance)

        paid = await call("pay", {"from_account": "demo-alice", "to_account": "demo-bob",
                                  "amount": 250.00, "idempotency_key": "client-pay-1",
                                  "signals": dict(FULL_PROOF)})
        check("pay allow executes", paid["decision"] == "ALLOW" and paid["executed"] is True
              and paid["from_balance_cents"] == 500000 - 25000
              and paid["to_balance_cents"] == 1200000 + 25000)

        replay = await call("pay", {"from_account": "demo-alice", "to_account": "demo-bob",
                                    "amount": 250.00, "idempotency_key": "client-pay-1",
                                    "signals": dict(FULL_PROOF)})
        check("pay replay executes once", replay["executed"] is True and replay["replay"] is True)
        after_replay = await call("check_balance", {"account_id": "demo-alice"})
        check("pay replay moves no money", after_replay["balance_cents"] == 500000 - 25000)

        challenged = await call("pay", {"from_account": "demo-alice", "to_account": "demo-bob",
                                        "amount": 100.00, "idempotency_key": "client-pay-2",
                                        "signals": dict(NO_PROOF)})
        check("pay challenge", challenged["decision"] == "CHALLENGE"
              and challenged["step_up_required"] == "passkey" and challenged["executed"] is False)

        blocked = await call("pay", {"from_account": "demo-alice", "to_account": "demo-bob",
                                     "amount": 100.00, "idempotency_key": "client-pay-3",
                                     "signals": dict(AGENT_SIGNALS)})
        check("pay block", blocked["decision"] == "BLOCK" and blocked["executed"] is False)

        no_signals = await call("pay", {"from_account": "demo-alice", "to_account": "demo-bob",
                                        "amount": 100.00, "idempotency_key": "client-pay-4"})
        check("pay missing signals blocks", no_signals["decision"] == "BLOCK" and no_signals["executed"] is False)

        moved = await call("transfer", {"from_account": "demo-bob", "to_account": "demo-carol",
                                        "amount": 300.00, "idempotency_key": "client-xfer-1",
                                        "signals": dict(FULL_PROOF)})
        check("transfer allow executes", moved["decision"] == "ALLOW" and moved["executed"] is True
              and moved["from_balance_cents"] == 1200000 + 25000 - 30000)

        moved_challenge = await call("transfer", {"from_account": "demo-bob", "to_account": "demo-carol",
                                                  "amount": 300.00, "idempotency_key": "client-xfer-2",
                                                  "signals": dict(NO_PROOF)})
        check("transfer challenge", moved_challenge["decision"] == "CHALLENGE" and moved_challenge["executed"] is False)

        added = await call("add_beneficiary", {"account_id": "demo-alice", "beneficiary": "demo-bob",
                                               "signals": dict(FULL_PROOF)})
        check("beneficiary allow", added["decision"] == "ALLOW" and added["executed"] is True
              and "demo-bob" in added["beneficiaries"])

        refused = await call("add_beneficiary", {"account_id": "demo-alice", "beneficiary": "demo-carol",
                                                 "signals": dict(NO_PROOF)})
        check("beneficiary challenge", refused["decision"] == "CHALLENGE" and refused["executed"] is False)

        statement = await call("export_statement", {"account_id": "demo-alice", "signals": dict(FULL_PROOF)})
        check("statement allow", statement["decision"] == "ALLOW" and statement["executed"] is True
              and statement["statement"]["balance_cents"] == 500000 - 25000
              and len(statement["statement"]["transactions"]) == 1)

        statement_block = await call("export_statement", {"account_id": "demo-alice", "signals": dict(AGENT_SIGNALS)})
        check("statement block", statement_block["decision"] == "BLOCK" and "statement" not in statement_block)

    entries = [json.loads(line) for line in audit_path.read_text().splitlines() if line.strip()]
    check("audit log has every call", len(entries) == 14, f"got {len(entries)}")
    check("audit log decisions recorded",
          [entry["decision"] for entry in entries].count("ALLOW") == 7
          and [entry["decision"] for entry in entries].count("CHALLENGE") == 3
          and [entry["decision"] for entry in entries].count("BLOCK") == 4,
          str([entry["decision"] for entry in entries]))

    failed = [name for name, ok, _ in CHECKS if not ok]
    print(f"MCP client: {len(CHECKS) - len(failed)}/{len(CHECKS)} checks passed")
    directory.cleanup()
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    asyncio.run(main())
