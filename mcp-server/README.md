# BankShield MCP server

BankShield as an MCP server: banking tools with the HumanGate proof
check inside every tool call. An AI assistant connects to it over
MCP, asks to pay, and the money only moves after a human proves it
with a passkey.

Demo only, never production. The ledger is in memory with demo
accounts, the audit log is a local JSONL file, and the proof signals
come from a demo dict the client writes itself. A real bank must swap
in its own ledger, auth, and compliance before any production use.
This is a reference implementation, not a certified banking product.
It has never run in production and is not certified or audited.

## Tools

| Tool | Route | What it does |
| --- | --- | --- |
| `check_balance` | view | Returns the balance of a demo account. Works without proof. Attack signals are blocked and disclose nothing. |
| `pay` | payment | Pays from one demo account to another. Full proof executes. No proof returns step up required. Attack signals are blocked. A repeated idempotency key never executes twice. |
| `transfer` | transfer | Same behaviour as pay, on its own route. |
| `add_beneficiary` | change_beneficiary | Adds a beneficiary to a demo account with full proof. |
| `export_statement` | export_data | Returns the demo statement with full proof. |

Every tool runs `HumanGate.decide` on proof signals and writes one
line to the audit log with the tool, the decision, the reason, and
the resulting balances. For the sensitive tools a missing or broken
signals object means BLOCK, never ALLOW.

## Proof signals

The `signals` argument is a demo object. A real bank replaces the
builder in `signals.py` with one that reads verified proof from its
own auth: passkey proof from WebAuthn verification, attestation from
the platform token, token validity from the auth service, and the
request signature from the session key service. A dict sent by the
client proves nothing on its own.

Full proof, which allows a payment:

```json
{
  "passkey_proof": true,
  "device_attestation_valid": true,
  "device_token_valid": true,
  "device_matches_session": true,
  "signature_valid": true,
  "session_key_known": true,
  "headless": false,
  "browser_signals_missing": false,
  "datacenter_ip": false,
  "requests_per_minute": 5,
  "api_coverage_percent": 5,
  "timing_variance_seconds": 2.0
}
```

No proof, which returns step up required:

```json
{}
```

Attack signals, which are blocked:

```json
{
  "passkey_proof": false,
  "device_attestation_valid": false,
  "device_token_valid": false,
  "headless": true,
  "browser_signals_missing": true,
  "datacenter_ip": true,
  "requests_per_minute": 120,
  "api_coverage_percent": 90,
  "timing_variance_seconds": 0.05
}
```

## Demo accounts

| Account | Owner | Starting balance |
| --- | --- | --- |
| `demo-alice` | Alice Demo | $5,000.00 |
| `demo-bob` | Bob Demo | $12,000.00 |
| `demo-carol` | Carol Demo | $25,000.00 |

Demo accounts only. No real personal data anywhere. Balances live in
memory and reset when the server restarts. The audit log
(`mcp-server/audit_log.jsonl`) is the durable record: one JSON object
per line, append only, with the tool, the decision, the reason, and
the resulting balances. Its path can be overridden with the
`BANKSHIELD_MCP_AUDIT_LOG` environment variable.

## Run it

Create the venv and install the pinned requirements:

```bash
python3 -m venv ~/workspace/bankshield-mcp-venv
~/workspace/bankshield-mcp-venv/bin/pip install -r mcp-server/requirements.txt
```

Standard input and output transport, the default:

```bash
~/workspace/bankshield-mcp-venv/bin/python mcp-server/server.py
```

HTTP transport, on `http://127.0.0.1:8000/mcp` by default:

```bash
~/workspace/bankshield-mcp-venv/bin/python mcp-server/server.py --transport streamable-http --port 8000
```

The transport can also be set with `BANKSHIELD_MCP_TRANSPORT` to
`stdio`, `sse`, or `streamable-http`, and the host and port with
`BANKSHIELD_MCP_HOST` and `BANKSHIELD_MCP_PORT`.

## Connect Claude Desktop

Add this to the Claude Desktop config file (`claude_desktop_config.json`):

```json
{
  "mcpServers": {
    "bankshield-humangate": {
      "command": "/home/hatch/workspace/bankshield-mcp-venv/bin/python",
      "args": ["/home/hatch/workspace/bankshield_humangate_new/mcp-server/server.py"]
    }
  }
}
```

Use the absolute paths from your own machine. Restart Claude
Desktop. The five tools appear as `check_balance`, `pay`,
`transfer`, `add_beneficiary`, and `export_statement`.

## Connect an HTTP client

With the server running on HTTP, a client connects to
`http://127.0.0.1:8000/mcp` with the MCP streamable HTTP transport.
The `mcp` Python package ships one:

```python
from mcp.client.session import ClientSession
from mcp.client.streamable_http import streamablehttp_client

async def main():
    async with streamablehttp_client("http://127.0.0.1:8000/mcp") as (read, write, _):
        async with ClientSession(read, write) as session:
            await session.initialize()
            tools = await session.list_tools()
            print([tool.name for tool in tools.tools])
```

## Tests

Unit tests, standard library only, plain python3:

```bash
python3 mcp-server/tests/test_mcp_server.py
```

14 checks: full proof pay executes, no proof pay returns step up,
attack pay is blocked, balances unchanged on challenge and block,
idempotency replay executes once, audit log entries for every call,
broken signals fail closed, device mismatch blocks, balance checks,
beneficiary add, statement export, transfer, and insufficient funds.

Live client test, drives the real server over stdio with a real MCP
client session:

```bash
~/workspace/bankshield-mcp-venv/bin/python mcp-server/tests/test_mcp_client.py
```

17 checks: every tool through ALLOW, CHALLENGE, and BLOCK, plus the
audit log contents.

## Files

| File | What it is |
| --- | --- |
| `server.py` | MCPServer wiring, the five tools, transport selection. |
| `handlers.py` | Tool logic, no MCP import, tested directly. |
| `ledger.py` | In memory demo ledger, idempotency, audit log. |
| `signals.py` | Demo signal builder from a proof dict, demo only. |
| `requirements.txt` | Pinned `mcp` 2.3.0 and its transport dependencies. |
| `tests/test_mcp_server.py` | 14 unit checks, plain python3. |
| `tests/test_mcp_client.py` | 17 live client checks over stdio. |
| `audit_log.jsonl` | Created on first run, one JSON object per tool call. |

## What is real and what is not

Real, actually executed by code: the HumanGate decision code runs on
every tool call, the demo ledger really moves balances, the audit log
really records every call, and the tests really drive the server over
MCP.

Not real, synthetic: every account is a demo account, every balance
is invented, every proof signal in the demo dict is written by the
caller, and no real bank, money, phone, or security key is involved.
The gate has never faced a real attacker and has never run in
production. A bank that wants to use this must plug in its own
ledger, its own WebAuthn verification, its own auth service, and its
own compliance before any production use.
