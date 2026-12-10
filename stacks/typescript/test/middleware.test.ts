/**
 * BankShield HumanGate TypeScript middleware test.
 *
 * Starts a real Node http server on localhost with the gate middleware
 * in front of the demo handler, then checks the HTTP status and body
 * for each decision: ALLOW passes through (200), CHALLENGE answers 401,
 * BLOCK answers 403, ungated paths need no proof, and a signal builder
 * failure blocks instead of allowing.
 *
 * Run with: npm test
 */
import test from "node:test";
import assert from "node:assert/strict";
import { createServer } from "node:http";
import type { IncomingMessage, Server, ServerResponse } from "node:http";
import { gateMiddleware } from "../src/middleware.ts";

const FULL_PROOF: Record<string, string> = {
  "X-Passkey": "1",
  "X-Device-Proof": "1",
  "X-Device-Token": "1",
};

const AGENT: Record<string, string> = {
  "X-Headless": "1",
  "X-Datacenter": "1",
  "X-RPM": "120",
  "X-Coverage": "90",
  "X-Timing-Variance": "0.05",
};

function handler(req: IncomingMessage, res: ServerResponse): void {
  const url = new URL(req.url ?? "/", "http://localhost");
  if (req.method === "POST" && url.pathname === "/pay") {
    res.writeHead(200, { "Content-Type": "application/json" });
    res.end(JSON.stringify({ status: "paid" }));
    return;
  }
  if (req.method === "GET" && url.pathname === "/balance") {
    res.writeHead(200, { "Content-Type": "application/json" });
    res.end(JSON.stringify({ balance: 10000 }));
    return;
  }
  res.writeHead(404, { "Content-Type": "application/json" });
  res.end(JSON.stringify({ error: "not_found" }));
}

let baseUrl = "";
let server: Server;

test.before(async () => {
  server = createServer(gateMiddleware(handler));
  await new Promise<void>((resolve) => {
    server.listen(0, "127.0.0.1", () => {
      const address = server.address();
      assert.ok(address !== null && typeof address === "object");
      baseUrl = `http://127.0.0.1:${address.port}`;
      resolve();
    });
  });
});

test.after(() => {
  server.close();
});

async function postPay(headers: Record<string, string>): Promise<Response> {
  return fetch(`${baseUrl}/pay`, { method: "POST", headers });
}

test("full proof payment passes through", async () => {
  const res = await postPay(FULL_PROOF);
  assert.equal(res.status, 200);
  assert.deepEqual(await res.json(), { status: "paid" });
});

test("replayed nonce payment is blocked", async () => {
  const res = await postPay({ ...FULL_PROOF, "X-Nonce-Replayed": "1" });
  assert.equal(res.status, 403);
  assert.deepEqual(await res.json(), { decision: "BLOCK" });
});

test("missing passkey payment is challenged", async () => {
  const res = await postPay({
    "X-Device-Proof": "1",
    "X-Device-Token": "1",
  });
  assert.equal(res.status, 401);
  assert.deepEqual(await res.json(), {
    decision: "CHALLENGE",
    challenge: "passkey_step_up_required",
  });
});

test("headless agent payment is blocked", async () => {
  const res = await postPay({ ...FULL_PROOF, ...AGENT });
  assert.equal(res.status, 403);
  assert.deepEqual(await res.json(), { decision: "BLOCK" });
});

test("read only balance needs no proof", async () => {
  const res = await fetch(`${baseUrl}/balance`);
  assert.equal(res.status, 200);
  assert.deepEqual(await res.json(), { balance: 10000 });
});

test("signal builder failure blocks instead of allowing", async () => {
  const failing = createServer(
    gateMiddleware(handler, {
      signalBuilder: () => {
        throw new Error("no verified proof available");
      },
    }),
  );
  await new Promise<void>((resolve) => {
    failing.listen(0, "127.0.0.1", () => resolve());
  });
  try {
    const address = failing.address();
    assert.ok(address !== null && typeof address === "object");
    const res = await fetch(`http://127.0.0.1:${address.port}/pay`, {
      method: "POST",
      headers: FULL_PROOF,
    });
    assert.equal(res.status, 403);
    assert.deepEqual(await res.json(), { decision: "BLOCK" });
  } finally {
    failing.close();
  }
});
