/**
 * BankShield HumanGate TypeScript HTTP middleware.
 *
 * Puts the gate in front of money routes on a plain Node.js HTTP server,
 * using only the Node standard library: no framework and no extra
 * dependency. Mirrors the Go middleware example
 * (stacks/go/examples/middleware/main.go) and the FastAPI middleware
 * (humangate/adapters/fastapi_middleware.py).
 *
 * Add it to any Node http server:
 *
 *   import { createServer } from "node:http";
 *   import { gateMiddleware } from "./middleware.ts";
 *
 *   const server = createServer(gateMiddleware((req, res) => {
 *     res.writeHead(200, { "Content-Type": "application/json" });
 *     res.end(JSON.stringify({ status: "paid" }));
 *   }));
 *
 * Only paths under a gated prefix are checked. Every other path passes
 * through untouched, so read only pages keep working with no proof at
 * all.
 *
 * How proof reaches the gate: the middleware calls the signal builder
 * you give it. The default builder reads demo headers and is for the
 * example server only. A real app must pass its own builder that builds
 * Signals from verified data: passkey proof from WebAuthn verification,
 * attestation from the platform token, token validity from the auth
 * service, and the request signature from the session key service.
 * Never trust headers sent by the client as proof by themselves.
 *
 * Decisions: ALLOW passes the request to the next handler, CHALLENGE
 * answers 401 with passkey_step_up_required, BLOCK answers 403. If the
 * signal builder fails, the request is blocked, never allowed.
 *
 * Uses only erasable TypeScript syntax (interfaces and type annotations;
 * no enums, namespaces, or parameter properties) so it runs directly
 * under Node 24 native TypeScript support with no build step.
 */
import type { IncomingMessage, ServerResponse } from "node:http";
import { decide } from "./gate.ts";
import type { Signals } from "./gate.ts";

/** Request handler shape for Node http servers. */
export type RequestHandler = (
  req: IncomingMessage,
  res: ServerResponse,
) => void | Promise<void>;

/** Builds Signals for one request on a gated route. */
export type SignalBuilder = (req: IncomingMessage, route: string) => Signals;

/** Gated URL prefixes mapped to spec route codes. */
export const GATED_PATHS: Readonly<Record<string, string>> = {
  "/pay": "pay",
  "/transfer": "trf",
  "/beneficiary": "ben",
  "/export": "exp",
};

export interface GateMiddlewareOptions {
  /** Custom signal builder. Defaults to signalsFromRequest. */
  signalBuilder?: SignalBuilder;
  /** Custom gated prefix map. Defaults to GATED_PATHS. */
  gatedPaths?: Readonly<Record<string, string>>;
}

function headerValue(req: IncomingMessage, name: string): string {
  const value = req.headers[name.toLowerCase()];
  if (Array.isArray(value)) return value[0] ?? "";
  return value ?? "";
}

function headerFlag(req: IncomingMessage, name: string): number {
  return headerValue(req, name).trim() === "1" ? 1 : 0;
}

function headerInt(req: IncomingMessage, name: string, fallback: number): number {
  const parsed = Number.parseInt(headerValue(req, name).trim(), 10);
  return Number.isNaN(parsed) ? fallback : parsed;
}

function headerFloat(req: IncomingMessage, name: string, fallback: number): number {
  const parsed = Number.parseFloat(headerValue(req, name).trim());
  return Number.isNaN(parsed) ? fallback : parsed;
}

/**
 * Build Signals from demo headers. Demo only, never production.
 *
 * A real app replaces this with a builder that reads verified proof
 * from its own auth: WebAuthn verification, attestation, session key.
 * Headers are client controlled and prove nothing on their own.
 *
 * Headers read (all optional; flags are "1" for 1, anything else 0):
 * X-Passkey, X-Device-Proof, X-Device-Token, X-Session-Key,
 * X-Nonce-Replayed, X-Device-Mismatch, X-Headless, X-Missing-Browser,
 * X-Datacenter, X-RPM, X-Coverage, X-Timing-Variance, X-Overlay,
 * X-New-Payee, X-Approval-Changed, X-Disbursement-Changed,
 * X-Agent-Beyond-Scope, X-Prompt-Injection, X-Mule-Chain,
 * X-Record-Deletion, X-Amount. The route code comes from the URL path
 * mapping, passed in as the route argument, not from a header.
 */
export function signalsFromRequest(req: IncomingMessage, route: string): Signals {
  return {
    r: route,
    pk: headerFlag(req, "X-Passkey"),
    dp: headerFlag(req, "X-Device-Proof"),
    dt: headerFlag(req, "X-Device-Token"),
    sk: headerValue(req, "X-Session-Key").trim() === "" ? 1 : headerFlag(req, "X-Session-Key"),
    nr: headerFlag(req, "X-Nonce-Replayed"),
    dm: headerFlag(req, "X-Device-Mismatch"),
    hl: headerFlag(req, "X-Headless"),
    mb: headerFlag(req, "X-Missing-Browser"),
    dc: headerFlag(req, "X-Datacenter"),
    rpm: headerInt(req, "X-RPM", 5),
    cov: headerInt(req, "X-Coverage", 5),
    tv: headerFloat(req, "X-Timing-Variance", 2.0),
    ov: headerFlag(req, "X-Overlay"),
    np: headerFlag(req, "X-New-Payee"),
    ac: headerFlag(req, "X-Approval-Changed"),
    dd: headerFlag(req, "X-Disbursement-Changed"),
    ag: headerFlag(req, "X-Agent-Beyond-Scope"),
    pi: headerFlag(req, "X-Prompt-Injection"),
    mc: headerFlag(req, "X-Mule-Chain"),
    rd: headerFlag(req, "X-Record-Deletion"),
    amt: headerFloat(req, "X-Amount", 0),
  };
}

function gatedRoute(
  req: IncomingMessage,
  gatedPaths: Readonly<Record<string, string>>,
): string | null {
  let pathname = "/";
  try {
    pathname = new URL(req.url ?? "/", "http://localhost").pathname;
  } catch {
    pathname = req.url ?? "/";
  }
  for (const [prefix, route] of Object.entries(gatedPaths)) {
    if (pathname === prefix || pathname.startsWith(prefix + "/")) {
      return route;
    }
  }
  return null;
}

function sendJson(res: ServerResponse, status: number, body: unknown): void {
  res.writeHead(status, { "Content-Type": "application/json" });
  res.end(JSON.stringify(body));
}

/**
 * Gate money routes in a Node http server. Fails closed on signal errors.
 *
 * BLOCK answers 403, CHALLENGE answers 401, ALLOW calls next. Paths
 * outside the gated prefix map call next without any check.
 */
export function gateMiddleware(
  next: RequestHandler,
  options: GateMiddlewareOptions = {},
): RequestHandler {
  const signalBuilder = options.signalBuilder ?? signalsFromRequest;
  const gatedPaths = options.gatedPaths ?? GATED_PATHS;
  return (req, res) => {
    const route = gatedRoute(req, gatedPaths);
    if (route === null) {
      void next(req, res);
      return;
    }
    let signals: Signals;
    try {
      signals = signalBuilder(req, route);
    } catch {
      sendJson(res, 403, { decision: "BLOCK" });
      return;
    }
    const decision = decide(signals);
    if (decision === "BLOCK") {
      sendJson(res, 403, { decision: "BLOCK" });
      return;
    }
    if (decision === "CHALLENGE") {
      sendJson(res, 401, {
        decision: "CHALLENGE",
        challenge: "passkey_step_up_required",
      });
      return;
    }
    void next(req, res);
  };
}
