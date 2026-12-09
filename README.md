<p align="center">
  <img width="240px" height="240px" alt="BankShield HumanGate Logo" src="https://github.com/user-attachments/assets/e03afbaa-9eb1-4b2c-bd48-b28627ed6ae6" />
</p>

<h1 align="center">BankShield HumanGate</h1>

<p align="center"><strong>Stop AI agents from moving money without human proof.</strong></p>

<p align="center">
  <img src="https://img.shields.io/github/license/rohan-fast-code/bankshield-humangate" alt="Apache 2.0 or MIT license">
  <img src="https://img.shields.io/github/v/release/rohan-fast-code/bankshield-humangate" alt="Latest release">
  <img src="https://img.shields.io/badge/stacks-Python%20%7C%20Go%20%7C%20Rust%20%7C%20Java%20%7C%20TypeScript-blue" alt="Python, Go, Rust, Java and TypeScript stacks">
  <img src="https://img.shields.io/badge/proof-passkey%20and%20WebAuthn-purple" alt="Passkey and WebAuthn proof">
  <img src="https://img.shields.io/badge/demo%20only-no%20real%20bank%20data-orange" alt="Demo only, no real bank data">
  <a href="https://www.bestpractices.dev/projects/17131"><img src="https://www.bestpractices.dev/projects/17131/badge" alt="OpenSSF Best Practices"></a>
</p>

<p align="center">
  <a href="https://www.producthunt.com/products/bankshield-humangate?embed=true&amp;utm_source=badge-featured&amp;utm_medium=badge&amp;utm_campaign=badge-bankshield-humangate" target="_blank" rel="noopener noreferrer"><img alt="BankShield HumanGate - Stop AI agents from moving money without human proof | Product Hunt" width="250" height="54" src="https://api.producthunt.com/widgets/embed-image/v1/featured.svg?post_id=1307761&amp;theme=dark&amp;t=1794061505970"></a>
</p>

<p align="center"><strong>One MCP banking agent. Five languages. 9,800 test cases. Zero attacks allowed on a sensitive route.</strong></p>

## 🛡️ What is BankShield HumanGate?

BankShield HumanGate is an open source MCP banking agent. It exposes banking actions as MCP tools, and the HumanGate proof gate sits inside every tool call, so an AI assistant can ask to pay, and the money only moves after a human proves it with a passkey.

It does not try to guess whether a visitor is human by looking at a CAPTCHA or a browser string. Modern agents fake those easily. It lets an action through only when it carries proof that a real human, on a real registered device, with a hardware backed key, intended that exact action.

An agent with copied screens, copied code, a password, or a stolen token cannot produce that proof. So it is stopped at the gate, before it reaches finance code, before it reaches account data, and before it can move money.

The gate is the core, and the MCP server is how a bank actually uses it. The shared gate specification (docs/GATE_SPEC.md) is implemented in Python, Go, Rust, Java, and TypeScript, and the MCP server (mcp-server/) runs the Python gate in front of a demo ledger, over MCP, on stdio or HTTP.

## 🆕 New here? Start here

1. **Run it in two minutes.** Clone the repo and run the two Python commands in [Try it in two minutes](#try-it-in-two-minutes). You will see the gate block 120 attacks and verify all 9,800 shared cases yourself. Then run the MCP server with `~/workspace/bankshield-mcp-venv/bin/python mcp-server/tests/test_mcp_client.py` to watch a real MCP client drive every banking tool through ALLOW, CHALLENGE, and BLOCK.
2. **Read the idea in five minutes.** The shared spec is [docs/GATE_SPEC.md](docs/GATE_SPEC.md): one page that explains what the gate checks and why. The MCP server is documented in [mcp-server/README.md](mcp-server/README.md).
3. **Say hello or pick something to build.** Introduce yourself in [Discussions](https://github.com/rohan-fast-code/bankshield-humangate/discussions), or take one of the five issues labelled `good first issue` and comment on it before you start.

Think you can break the gate? Try. If something gets through, tell us in Discussions. That is the fastest way to make the project better.

## 🔥 Why this matters

Bank accounts are now attacked by software, not only by people. Automated agents and bots can copy an app screen by screen, study its code, guess or reuse passwords, replay stolen tokens, and try thousands of actions at machine speed, day and night, without getting tired. When one of those attempts succeeds on a money route, real money leaves a real account, and the account holder finds out after the loss.

Passwords, CAPTCHAs, and browser checks were built for human attackers and simple bots. They do not prove that a human intended a specific payment to a specific payee. That proof is the missing layer, and it is the layer this project builds, openly, so any bank, fintech, or security team can study it, test it, and adapt it.

## 🧱 What it is made of

- **MCP server (mcp-server/):** the banking agent. It exposes five MCP tools, check_balance, pay, transfer, add_beneficiary, and export_statement, over stdio or HTTP, with the HumanGate proof check inside every tool call. Full proof executes on a demo ledger, missing proof returns step up required, attack signals are blocked, and every call is written to an append only audit log. Demo ledger only, never production.
- **BankGuard:** keeps finance code out of the agent workspace entirely. Agents see a public interface only, direct writes are denied, reverse engineering tools are blocked inside the workspace, and every attempt is logged.
- **HumanGate:** decides who may act on a route, using three proofs together: human proof with a passkey, device proof with attestation and device binding, and request proof with a signed, timestamped, one time nonce request.
- **AgentGuard:** an MCP policy gateway for agent tools. Finance related reads return the public interface only, writes are denied by default and need human owner approval, secrets are never shown raw, and every call is audit logged.
- **HumanGate Blocker:** a scalable blocker in front of sensitive routes, fail closed for money, tested against a catalog of 120 attack types in 7 groups.
- **One shared gate specification** (docs/GATE_SPEC.md), implemented in Python, Go, Rust, Java, and TypeScript in stacks, and tested against the same 9800 shared test cases.
- **Docs, in docs:** the original BankShield idea, the shared gate specification, and summaries of the research that shaped this design.

## 🧪 Verified test results

Verified locally on 2026-12-09. Every number below comes from an actual run in this repository.

| Stack | Test run | Cases | ALLOW | CHALLENGE | BLOCK |
| --- | --- | --- | --- | --- | --- |
| Python reference | stacks/shared/gate_reference.py | 9800 | 900 | 1887 | 7013 |
| Go | stacks/go, go test | 9800 | 900 | 1887 | 7013 |
| Rust | stacks/rust, cargo test | 9800 | 900 | 1887 | 7013 |
| Java | stacks/java, mvn test | 9800 | 900 | 1887 | 7013 |
| TypeScript | stacks/typescript, npm test | 9800 | 900 | 1887 | 7013 |

Pass rules on the shared cases: attack cases allowed on a sensitive route: 0. Legitimate cases denied (false positives): 0. The five stacks agree on every one of the 9800 cases.

The 9800 shared cases are 8900 attack and fraud cases across 7 groups (Web Application 1100, API 1100, Mobile Application 1200, Authentication And Session 1400, AI Agent 1550, Banking Fraud And Transaction 1300, Infrastructure Supply Chain And Insider 1250) plus 900 legitimate cases. Money movement scenarios carry the extra weight: payment to a new payee, beneficiary addition followed by a transfer, a stolen token used on the wrong device, a replayed nonce, a signature reused for a different payee or a different amount, overlay or accessibility abuse during payment entry, session hijack before a sensitive action, systematic API probing before a payment attempt, and high value and high rate bursts. New families in this round add cross border payment to a new payee, QR payment to an untrusted merchant, SIM swap followed by a device change, device farm bursts, credential stuffing bursts before a payment, refund abuse, and mule account patterns. The spec v2 families add disbursement diversion to a mule account, approval tampering followed by a legitimate process payment, agent overreach beyond task authorization, indirect prompt injection triggering a payment, mule chain transfers, and record deletion after a transfer. The newest families add password reset takeover, gift card cash out to a new payee, UPI collect request spoofing, an agent acting beyond scope on a payment carrying embedded invoice instructions, approval tampering combined with a mule chain, and record deletion combined with a disbursement diversion. The latest families add spoofed QR code payments, an approved loan disbursed through a mule chain, an agent approving its own payment, a payment from a stolen device with a revoked token, a duplicate invoice payment with a replayed nonce, and a mule chain withdrawal burst at a high rate. The latest families add a stolen session cookie replayed from a datacenter, a stolen API key abused at burst rate, a fake banking app overlay, an abused account recovery flow, an agent exporting data beyond its scope, and an insider changing an approval and deleting the record. The latest families add a session fixation takeover, a stolen API key replaying nonces at burst rate, mobile malware silently moving money, a SIM swap payment to a new payee, an agent paying into a mule chain on embedded invoice instructions, and an insider exporting records and diverting the disbursement. The latest families add a malicious browser extension tampering with the payment form, broken object level authorization on an API payment, an overlay harvesting a one time passcode, MFA push fatigue followed by a payment from a different device, an agent initiating bulk payments beyond its scope, and a compromised third party SDK exfiltrating session data. The latest families add a phishing kit redirecting a payment to an attacker controlled payee, mass account enumeration before a payment, a mobile trojan intercepting the SMS one time passcode, stolen backup codes used from a different device, an agent harvesting credentials and paying at a high rate, and a poisoned build cache deleting the audit record after a transfer.

Existing suites, unchanged and still passing: BankGuard gateway tests passed, BankGuard finance leak scan passed, BankGuard hostile agent simulation denied 9 hostile attempts and allowed 3 safe ones, HumanGate tests passed, and HumanGate Blocker v2 tested 120 attacks with 120 blocked or challenged and 0 allowed on a sensitive route.

Note: the tests use synthetic marker signals, not real exploits against a real bank. They prove gate logic and cross stack agreement. Real proof for a real bank still needs permission based penetration testing, code review, and production monitoring. See docs/GATE_SPEC.md for the specification and each stack README for its commands and limits.

## 🔍 How to check a test case

A count in a README is a claim. This repo lets any visitor verify it without trusting us.

- **See the last verification:** [stacks/shared/VERIFICATION.md](stacks/shared/VERIFICATION.md) records the last time every stack was run against the shared vectors, with the date, the main head commit, and the exact commands. It is regenerated after every change to the vectors or the gate code.
- **Trace one case:** `python3 stacks/shared/check_case.py 6201` prints the case signals in plain words, the risk score with every rule that added to it, the decision rule that fired, and whether the gate decision matches the expected decision in the file.
- **List a whole family:** `python3 stacks/shared/check_case.py --family qr_payment_spoof` checks all 100 cases of that family, one line each, and reports any mismatch.
- **Run the full check yourself:** `python3 stacks/shared/gate_reference.py stacks/shared/test_vectors.json` must print ALL VECTORS PASS. Or run `python3 stacks/shared/make_verification.py --commit <main head sha>` to rerun every stack and rewrite the report.
- **Prove the vectors were not hand edited:** `cd stacks/shared && python3 generate_vectors.py` regenerates the file from a fixed seed. A regenerated file must be identical to the committed one. Any difference means the file was edited by hand.

A green report proves the gate code in all five stacks agrees with the expected decisions in the committed vector file. It does not prove the gate stops a real attack: every signal in the vectors is synthetic.

## ✅ What is real and what is not

A visitor should be able to tell the difference, so here it is plainly.

**Real, actually executed by code:** every one of the 9,800 cases is run through real gate code in all five stacks, and the code really produces the decision. The split is measured, not written by hand. The generator cross checks every case against the reference gate and refuses to write a file with a mismatch. The Python WebAuthn tests use the real webauthn library and real cryptographic verification, with a simulated authenticator. The MCP server really runs: a real MCP client drives its five tools over stdio, the demo ledger really moves balances, and the audit log really records every call.

**Not real, synthetic:** every signal in every case is invented. No case is a recorded real attack, a real transaction, or real bank data. The family names describe real fraud patterns, but each case only models that pattern with marker signals. No real phone, security key, bank, or money was involved. The gate has never faced a real attacker and has never run in production. It is not certified or audited. The MCP demo ledger holds invented balances for demo accounts only, and the demo proof signals are written by the caller, not verified by a bank.

**What the agent does:** it performs banking actions as MCP tools, and every tool call runs the HumanGate decision first, with hard blocks on device mismatch, nonce replay, and a bad signature. Full proof moves money on the demo ledger, missing proof returns step up required, and attack signals are blocked.

**What the agent does not do:** it does not detect a real attack by itself. It reads signals that a real deployment must produce, such as passkey proof and device attestation. It cannot stop a human who gives away a passkey, or an insider who abuses legitimate access.

## ⚡ Try it in two minutes

You need Python 3 only for the first two commands. Go, Rust, Java, and TypeScript are needed only for their own stacks.

```
git clone https://github.com/rohan-fast-code/bankshield-humangate.git
cd bankshield-humangate
python3 humangate_blocker/tests/test_120_attacks.py
python3 stacks/shared/gate_reference.py stacks/shared/test_vectors.json
cd stacks/go && go test ./...
cd ../rust && cargo test
cd ../java && mvn test
cd ../typescript && npm test
```

Run the MCP server, the banking agent, in two more commands:

```
python3 -m venv .venv && .venv/bin/pip install -r mcp-server/requirements.txt
.venv/bin/python mcp-server/tests/test_mcp_client.py
```

That starts the real server and drives every tool through ALLOW, CHALLENGE, and BLOCK with a real MCP client. To run the server yourself: `.venv/bin/python mcp-server/server.py` for stdio, or `.venv/bin/python mcp-server/server.py --transport streamable-http --port 8000` for HTTP. See [mcp-server/README.md](mcp-server/README.md) for the tool list, the demo accounts, and how to connect Claude Desktop.

## ⭐ Star and share

If this project helps you think about agent proof for banking, please star the repository so other builders can find it.

Share it: [X](https://twitter.com/intent/tweet?text=BankShield%20HumanGate%3A%20an%20open%20source%20MCP%20banking%20agent%20that%20stops%20AI%20agents%20from%20moving%20money%20without%20human%20proof.%20Python%2C%20Go%2C%20Rust%2C%20Java%20and%20TypeScript%2C%209800%20shared%20test%20cases.&url=https://github.com/rohan-fast-code/bankshield-humangate) · [LinkedIn](https://www.linkedin.com/sharing/share-offsite/?url=https://github.com/rohan-fast-code/bankshield-humangate) · [WhatsApp](https://wa.me/?text=BankShield%20HumanGate%3A%20an%20open%20source%20MCP%20banking%20agent%20that%20stops%20AI%20agents%20from%20moving%20money%20without%20human%20proof.%20https://github.com/rohan-fast-code/bankshield-humangate) · [Telegram](https://t.me/share/url?url=https://github.com/rohan-fast-code/bankshield-humangate&text=BankShield%20HumanGate%3A%20an%20open%20source%20MCP%20banking%20agent%20that%20stops%20AI%20agents%20from%20moving%20money%20without%20human%20proof.)

## 💬 Talk to us

Questions, ideas, attack cases, or a port to a new language? Come to [Discussions](https://github.com/rohan-fast-code/bankshield-humangate/discussions). That is where the community lives. First time contributors and good questions are welcome there.

## 🏦 Built for real financial services, only when implemented properly

This repo ships as a demo and research codebase, with demo values only in its tests, so anyone can run it and check the gate logic without real bank code, real customer data, real secrets, or real keys.

That demo form is not the limit of the project. This is also a production oriented design for real financial services, when it is implemented properly in a real service. The gate is stack independent, it works as a sidecar proxy or middleware in front of finance routes, and it is meant to sit in front of real money routes, not only in a classroom example.

How to use it in a real service:

1. Deploy the gate as a reverse proxy or middleware in front of finance routes. In Python, import the gate modules in this repo. In Go, Rust, Java, and TypeScript, use the stacks in this repo. In Python FastAPI, see humangate/adapters/fastapi_middleware.py and the runnable example in examples/fastapi_example.py. In Java Spring Boot, see humangate/adapters/SpringGateFilter.java for the filter pattern. To let an AI assistant use banking tools, deploy the MCP server in mcp-server/ and connect the assistant over MCP: every tool call runs the HumanGate proof check first.
2. Add a bank policy file for sensitive routes, passkey requirement, attestation requirement, rate limits, and first payee delay.
3. Add client proof: WebAuthn passkeys on the web, Keystore or Secure Enclave keys on mobile, ephemeral session keys after attestation, and request signing with timestamp and nonce.
4. Connect state in production: Redis for nonce, rate, and traffic window state, a queue for audit and alerts, and a risk service for device and transaction scoring.
5. Keep finance logic behind the gate, on the server, with hardware security modules and tokenization. The gate is the front door. It does not replace server authority.

When implemented in a real financial service, it works well because money logic stays on the server, behind the gate, with hardware security modules and tokenization, with Redis for nonce, rate, and traffic window state, with an audit queue and alerts, and with a risk service for device and transaction scoring. A real deployment must still connect those production pieces, do its own threat modelling, do permission based penetration testing and code review, and complete its own compliance review.

What this project is not, even in a real deployment: it is not a certified banking product on its own, and copying this repo alone does not make a service compliant. A bank must do the production work listed above before using any part of this code in production.
Do not test this against a real bank app or website without written permission from that bank. Test only on apps you own or have written permission to test.
A gate cannot stop a human who voluntarily gives away a passkey, or an insider with legitimate access who abuses it. Those need limits, dual approval, anomaly detection, and human review behind the gate.

## 🔒 The core invariant

Even with full UI source, full public API documentation, and a fully decompiled app, an attacker agent must still lack all of these at the same time: a non exportable private key in secure hardware, a fresh server attestation, a transaction signature bound to amount and payee, and a risk approval from the server. If any one is missing, money does not move.

## 🤝 Contributing

We welcome contributions, like REA style open development, but with a defensive mission. Start with [CONTRIBUTING.md](CONTRIBUTING.md): it is the full onboarding guide, with setup for every stack, one test command per stack, the contribution paths, how a contribution is reviewed, and the contributor ladder. Small first tasks are listed in the repository issues labelled `good first issue`, each with the files involved and how it is verified.

If you are interested online, vetting happens first. See docs/CONTRIBUTOR_VETTING.md. We check your GitHub profile properly before any assignment and before any form is sent. To introduce yourself, open an issue in the repository and use the contributor interest template, or say hello in [Discussions](https://github.com/rohan-fast-code/bankshield-humangate/discussions).

## 🔐 Security

If you find a security issue in this repo, do not open a public issue with exploit details. See [SECURITY.md](SECURITY.md) for responsible disclosure.

## 📜 License

Licensed under the Apache License 2.0 OR the MIT License. Pick either one. See LICENSE for the Apache text and LICENSE-MIT for the MIT text. Copyright 2026 Rohan Bhambare.

## 🏷️ Topics for GitHub

agent-security, ai-agent, ai-agents, api-security, app-security, banking, fintech, fraud-prevention, hacktoberfest, mcp, mcp-server, mobile-security, model-context-protocol, open-source, openssf, passkeys, python, security, spring-boot, webauthn

## 🙏 Acknowledgement

Built from the BankShield Sentinel idea, the AgentGuard gateway, and HumanGate, after studying AI reverse engineering trends in October 2026, including REA style agent tooling. This project is the defensive inverse of that trend: give agents fewer tools, narrower scopes, and human proof, instead of more tools to take software apart.
