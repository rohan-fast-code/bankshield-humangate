"""MCP server tests. Run with: python3 mcp-server/tests/test_mcp_server.py

Needs only the standard library. The handlers are tested directly,
with no MCP import, so plain python3 is enough.
"""
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent.parent / "humangate"))

import handlers
from gate.human_gate import HumanGate
from ledger import AuditLog, DemoLedger
from signals import AGENT_SIGNALS, FULL_PROOF, NO_PROOF


def fresh():
    directory = tempfile.TemporaryDirectory()
    audit = AuditLog(Path(directory.name) / "audit.jsonl")
    return directory, DemoLedger(), HumanGate(), audit


class TestMcpTools(unittest.TestCase):
    def test_full_proof_pay_executes_and_updates_ledger(self):
        directory, ledger, gate, audit = fresh()
        with directory:
            before_from = ledger.balance_cents("demo-alice")
            before_to = ledger.balance_cents("demo-bob")
            result = handlers.handle_pay(ledger, gate, audit, "demo-alice", "demo-bob",
                                        250.00, "key-pay-1", dict(FULL_PROOF))
            self.assertEqual(result["decision"], "ALLOW")
            self.assertTrue(result["executed"])
            self.assertEqual(ledger.balance_cents("demo-alice"), before_from - 25000)
            self.assertEqual(ledger.balance_cents("demo-bob"), before_to + 25000)

    def test_no_proof_pay_returns_step_up_and_moves_no_money(self):
        directory, ledger, gate, audit = fresh()
        with directory:
            before_from = ledger.balance_cents("demo-alice")
            before_to = ledger.balance_cents("demo-bob")
            result = handlers.handle_pay(ledger, gate, audit, "demo-alice", "demo-bob",
                                        250.00, "key-pay-2", dict(NO_PROOF))
            self.assertEqual(result["decision"], "CHALLENGE")
            self.assertEqual(result["step_up_required"], "passkey")
            self.assertFalse(result["executed"])
            self.assertEqual(ledger.balance_cents("demo-alice"), before_from)
            self.assertEqual(ledger.balance_cents("demo-bob"), before_to)

    def test_attack_signals_pay_is_blocked_and_moves_no_money(self):
        directory, ledger, gate, audit = fresh()
        with directory:
            before_from = ledger.balance_cents("demo-alice")
            before_to = ledger.balance_cents("demo-bob")
            result = handlers.handle_pay(ledger, gate, audit, "demo-alice", "demo-bob",
                                        250.00, "key-pay-3", dict(AGENT_SIGNALS))
            self.assertEqual(result["decision"], "BLOCK")
            self.assertFalse(result["executed"])
            self.assertEqual(ledger.balance_cents("demo-alice"), before_from)
            self.assertEqual(ledger.balance_cents("demo-bob"), before_to)

    def test_balance_unchanged_on_challenge_and_block(self):
        directory, ledger, gate, audit = fresh()
        with directory:
            handlers.handle_pay(ledger, gate, audit, "demo-alice", "demo-bob",
                                100.00, "key-pay-4a", dict(NO_PROOF))
            handlers.handle_pay(ledger, gate, audit, "demo-alice", "demo-bob",
                                100.00, "key-pay-4b", dict(AGENT_SIGNALS))
            self.assertEqual(ledger.balance_cents("demo-alice"), 500000)
            self.assertEqual(ledger.balance_cents("demo-bob"), 1200000)

    def test_idempotency_key_replay_executes_once(self):
        directory, ledger, gate, audit = fresh()
        with directory:
            first = handlers.handle_pay(ledger, gate, audit, "demo-alice", "demo-bob",
                                        100.00, "key-pay-5", dict(FULL_PROOF))
            second = handlers.handle_pay(ledger, gate, audit, "demo-alice", "demo-bob",
                                         100.00, "key-pay-5", dict(FULL_PROOF))
            self.assertTrue(first["executed"])
            self.assertFalse(first["replay"])
            self.assertTrue(second["executed"])
            self.assertTrue(second["replay"])
            self.assertEqual(ledger.balance_cents("demo-alice"), 500000 - 10000)
            self.assertEqual(ledger.balance_cents("demo-bob"), 1200000 + 10000)

    def test_audit_log_entries_written_for_every_call(self):
        directory, ledger, gate, audit = fresh()
        with directory:
            handlers.handle_check_balance(ledger, gate, audit, "demo-alice")
            handlers.handle_pay(ledger, gate, audit, "demo-alice", "demo-bob",
                                10.00, "key-pay-6", dict(FULL_PROOF))
            handlers.handle_pay(ledger, gate, audit, "demo-alice", "demo-bob",
                                10.00, "key-pay-7", dict(NO_PROOF))
            handlers.handle_pay(ledger, gate, audit, "demo-alice", "demo-bob",
                                10.00, "key-pay-8", dict(AGENT_SIGNALS))
            entries = audit.read_all()
            self.assertEqual(len(entries), 4)
            self.assertEqual([entry["tool"] for entry in entries],
                             ["check_balance", "pay", "pay", "pay"])
            self.assertEqual([entry["decision"] for entry in entries],
                             ["ALLOW", "ALLOW", "CHALLENGE", "BLOCK"])
            self.assertTrue(all("timestamp" in entry for entry in entries))
            self.assertTrue(all("balances" in entry for entry in entries))

    def test_broken_signals_fail_closed(self):
        directory, ledger, gate, audit = fresh()
        with directory:
            for bad in (None, "not a dict", {"requests_per_minute": "fast"},
                        {"unknown_field": True}, {"passkey_proof": "yes"}):
                result = handlers.handle_pay(ledger, gate, audit, "demo-alice", "demo-bob",
                                            10.00, f"key-pay-9-{id(bad)}", bad)
                self.assertEqual(result["decision"], "BLOCK", f"bad signals {bad!r} must BLOCK")
                self.assertFalse(result["executed"])
            self.assertEqual(ledger.balance_cents("demo-alice"), 500000)

    def test_device_mismatch_blocks(self):
        directory, ledger, gate, audit = fresh()
        with directory:
            proof = dict(FULL_PROOF, device_matches_session=False)
            result = handlers.handle_pay(ledger, gate, audit, "demo-alice", "demo-bob",
                                        10.00, "key-pay-10", proof)
            self.assertEqual(result["decision"], "BLOCK")
            self.assertFalse(result["executed"])

    def test_check_balance_works(self):
        directory, ledger, gate, audit = fresh()
        with directory:
            result = handlers.handle_check_balance(ledger, gate, audit, "demo-alice")
            self.assertEqual(result["decision"], "ALLOW")
            self.assertEqual(result["balance_cents"], 500000)
            self.assertEqual(result["balance"], 5000.00)
            self.assertEqual(result["owner"], "Alice Demo")
            unknown = handlers.handle_check_balance(ledger, gate, audit, "demo-nobody")
            self.assertEqual(unknown["error"], "unknown_account")

    def test_check_balance_attack_signals_blocked(self):
        directory, ledger, gate, audit = fresh()
        with directory:
            result = handlers.handle_check_balance(ledger, gate, audit, "demo-alice",
                                                   dict(AGENT_SIGNALS))
            self.assertEqual(result["decision"], "BLOCK")
            self.assertNotIn("balance", result)

    def test_beneficiary_add_with_proof_and_refused_without(self):
        directory, ledger, gate, audit = fresh()
        with directory:
            allowed = handlers.handle_add_beneficiary(ledger, gate, audit, "demo-alice",
                                                      "demo-bob", dict(FULL_PROOF))
            self.assertEqual(allowed["decision"], "ALLOW")
            self.assertTrue(allowed["executed"])
            self.assertIn("demo-bob", allowed["beneficiaries"])
            challenged = handlers.handle_add_beneficiary(ledger, gate, audit, "demo-alice",
                                                         "demo-carol", dict(NO_PROOF))
            self.assertEqual(challenged["decision"], "CHALLENGE")
            self.assertFalse(challenged["executed"])
            self.assertNotIn("demo-carol", ledger.beneficiaries("demo-alice"))

    def test_export_statement_with_proof_and_refused_without(self):
        directory, ledger, gate, audit = fresh()
        with directory:
            handlers.handle_pay(ledger, gate, audit, "demo-alice", "demo-bob",
                                50.00, "key-pay-11", dict(FULL_PROOF))
            allowed = handlers.handle_export_statement(ledger, gate, audit, "demo-alice",
                                                      dict(FULL_PROOF))
            self.assertEqual(allowed["decision"], "ALLOW")
            self.assertTrue(allowed["executed"])
            self.assertEqual(allowed["statement"]["balance_cents"], 500000 - 5000)
            self.assertEqual(len(allowed["statement"]["transactions"]), 1)
            challenged = handlers.handle_export_statement(ledger, gate, audit, "demo-alice",
                                                         dict(NO_PROOF))
            self.assertEqual(challenged["decision"], "CHALLENGE")
            self.assertNotIn("statement", challenged)

    def test_transfer_behaves_like_pay(self):
        directory, ledger, gate, audit = fresh()
        with directory:
            allowed = handlers.handle_transfer(ledger, gate, audit, "demo-bob", "demo-carol",
                                              300.00, "key-xfer-1", dict(FULL_PROOF))
            self.assertEqual(allowed["decision"], "ALLOW")
            self.assertTrue(allowed["executed"])
            self.assertEqual(ledger.balance_cents("demo-bob"), 1200000 - 30000)
            self.assertEqual(ledger.balance_cents("demo-carol"), 2500000 + 30000)
            blocked = handlers.handle_transfer(ledger, gate, audit, "demo-bob", "demo-carol",
                                              300.00, "key-xfer-2", dict(AGENT_SIGNALS))
            self.assertEqual(blocked["decision"], "BLOCK")
            self.assertFalse(blocked["executed"])

    def test_insufficient_funds_refuses_without_executing(self):
        directory, ledger, gate, audit = fresh()
        with directory:
            result = handlers.handle_pay(ledger, gate, audit, "demo-alice", "demo-bob",
                                        99999.00, "key-pay-12", dict(FULL_PROOF))
            self.assertEqual(result["decision"], "ALLOW")
            self.assertFalse(result["executed"])
            self.assertEqual(result["error"], "insufficient_funds")
            self.assertEqual(ledger.balance_cents("demo-alice"), 500000)
            self.assertEqual(ledger.balance_cents("demo-bob"), 1200000)


if __name__ == "__main__":
    unittest.main(verbosity=2)
