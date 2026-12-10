/**
 * BankShield HumanGate TypeScript HTTP middleware demo server.
 *
 * Runs a plain Node.js HTTP server with the gate middleware in front of
 * the money routes. No framework, no extra dependency.
 *
 *   npm run middleware-example
 *
 * Then, in another terminal:
 *
 *   # Full proof payment: passkey, device proof, device token -> 200
 *   curl -X POST localhost:8080/pay \
 *     -H "X-Passkey: 1" -H "X-Device-Proof: 1" -H "X-Device-Token: 1"
 *
 *   # Replayed nonce -> 403
 *   curl -X POST localhost:8080/pay \
 *     -H "X-Passkey: 1" -H "X-Device-Proof: 1" -H "X-Device-Token: 1" \
 *     -H "X-Nonce-Replayed: 1"
 *
 *   # Missing passkey -> 401
 *   curl -X POST localhost:8080/pay \
 *     -H "X-Device-Proof: 1" -H "X-Device-Token: 1"
 *
 *   # Read only balance needs no proof at all -> 200
 *   curl localhost:8080/balance
 *
 * All signals are synthetic. Demo only, no real bank data.
 */
import { createServer } from "node:http";
import type { IncomingMessage, ServerResponse } from "node:http";
import { gateMiddleware } from "../src/middleware.ts";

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

const port = Number.parseInt(process.env.PORT ?? "8080", 10);
const server = createServer(gateMiddleware(handler));
server.listen(port, () => {
  console.log(
    `BankShield HumanGate TypeScript demo middleware listening on http://localhost:${port}`,
  );
});
