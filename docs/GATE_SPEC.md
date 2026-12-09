# BankShield Shared Gate Specification v2

One gate specification, implemented identically in Python (reference),
Go, Rust, Java, and TypeScript, and tested against one shared set of test
vectors (`stacks/shared/test_vectors.json`). The specification merges the
signal sets and weights of the two existing Python gates in this repository
(`humangate/gate/human_gate.py` and `humangate_blocker/gate/blocker.py`).

Demo only: every signal in the vectors is synthetic. No real bank data is
used anywhere in this specification or its tests.

## The MCP layer

This spec is the gate. The MCP server in `mcp-server/` is the agent
that uses it: it exposes banking tools over MCP, and every tool call
runs this spec's decision first. The spec does not change for the MCP
layer, and no MCP tool may move money without the decision this spec
defines. See `mcp-server/README.md` for the tools, the demo ledger,
and the audit log.

## Scope note: the Wells Fargo incident of 16 November 2026 was not a hack

The Wells Fargo outage of 16 November 2026 was a software bug, not a
cyberattack. JPMorgan Chase confirmed a software bug in its on-premise
hardware systems, said there is no evidence it was cyber related, and an
FBI official cited in reporting said there was no indication of malicious
or external cyber activity. Wells Fargo itself reported technical issues
only. That outage must never be presented as an attack in BankShield
documentation, and no gate rule in this specification is based on it.

## Routes

| Code | Route | Sensitive |
| --- | --- | --- |
| pay | payment | yes |
| trf | transfer | yes |
| ben | change beneficiary | yes |
| exp | export data | yes |
| sec | change security settings | yes |
| view | view route | no |
| login | login | no |
| prof | profile view | no |

## Signals

Each request is described by one signals object. Field names are short so
the shared vector file stays compact. Booleans are 0 or 1.

| Field | Meaning |
| --- | --- |
| r | route code (see above) |
| pk | passkey proof present and valid |
| dp | device proof (attestation) valid |
| dt | device bound token valid |
| sk | session key signature valid for this exact request |
| nr | nonce replayed (this nonce was already used) |
| dm | token device mismatch (token used on a different device) |
| hl | headless or automated browser signal |
| mb | missing browser signals |
| dc | datacenter IP |
| rpm | requests per minute from this session |
| cov | API coverage percent in the current window |
| tv | timing variance in seconds (low values mean machine regular timing) |
| ov | overlay or accessibility abuse detected during entry |
| np | new payee (payee was added recently, money routes) |
| amt | amount in rupees. Informational only, never scored. |
| ac | an approval relationship or beneficiary was changed recently |
| dd | the disbursement destination was changed from the approved destination |
| ag | an agent is acting beyond its authorized task scope |
| pi | inbound content (email, invoice, or web page) contains embedded instructions |
| mc | a mule chain pattern, rapid hops across accounts |
| rd | a record deletion or tampering attempt |

The six new signals (ac, dd, ag, pi, mc, rd) are 0 or 1, and default to
0 when absent from a vector. Legitimate cases have all six at 0, so their
scores and decisions are unchanged by v2.

A signature that was created for a different payee or a different amount
does not verify for the changed request, so that scenario is represented
with sk = 0. A stolen token used on the wrong device is dm = 1. A hijacked
session shows up as dm = 1 or sk = 0. Systematic API probing before a
payment attempt shows up as high cov and rpm on the payment request.

## Risk score

Start at 0 and add:

| Condition | Points |
| --- | --- |
| hl = 1 | 40 |
| mb = 1 | 15 |
| dc = 1 | 10 |
| rpm > 60 | 20 |
| rpm > 150 | 20 more |
| cov > 70 | 30 |
| tv < 0.2 and rpm > 20 | 25 |
| ov = 1 | 20 |
| np = 1 | 15 |
| dp = 0 | 30 |
| dt = 0 | 20 |
| ac = 1 | 25 |
| dd = 1 | 50 |
| ag = 1 | 35 |
| pi = 1 | 45 |
| mc = 1 | 40 |
| rd = 1 | 40 |

## Decision

Apply in this exact order. Decisions are ALLOW, CHALLENGE, or BLOCK
(written A, C, or B in the vector file).

1. If dm = 1, BLOCK on any route.
2. If nr = 1, BLOCK on any route.
3. If sk = 0, BLOCK on any route.
4. On a sensitive route:
   - If dd = 1, BLOCK.
   - If mc = 1, BLOCK.
   - If rd = 1, BLOCK.
   - If pi = 1, BLOCK.
   - If ag = 1, BLOCK.
   - If ac = 1, never ALLOW: CHALLENGE at minimum, BLOCK if the score
     reaches 80.
5. On a sensitive route:
   - Full proof means pk = 1 and dp = 1 and dt = 1.
   - Full proof and score < 50: ALLOW.
   - Score >= 80: BLOCK.
   - Anything else: CHALLENGE.
6. On a non sensitive route:
   - Score >= 80: BLOCK.
   - Anything else: ALLOW.

Consequences that must always hold:

- Sensitive routes with a replayed nonce or a device mismatch BLOCK.
- A sensitive route without full proof never ALLOWs.
- An attack case never receives ALLOW on a sensitive route.
- Legitimate cases are the false positive measure: a legitimate case that
  does not ALLOW is a false positive.

## Changes in v2

Version 2 adds a threat-model layer on top of the v1 rules. Every v1 rule
is unchanged; the v1 hard blocks (dm, nr, sk) still come first, and the
v1 score terms still apply exactly as before.

New signals (all 0 or 1, default 0 when absent):

- ac: an approval relationship or beneficiary was changed recently.
- dd: the disbursement destination was changed from the approved destination.
- ag: an agent is acting beyond its authorized task scope.
- pi: inbound content (email, invoice, or web page) contains embedded instructions.
- mc: a mule chain pattern, rapid hops across accounts.
- rd: a record deletion or tampering attempt.

New scoring, added to the existing v1 score: ac = 1 adds 25; dd = 1
adds 50; ag = 1 adds 35; pi = 1 adds 45; mc = 1 adds 40; rd = 1 adds 40.

New decision rules, applied in the exact order given in the Decision
section above, after the existing v1 hard blocks:

- On a sensitive route, dd = 1, mc = 1, rd = 1, pi = 1, and ag = 1 each
  BLOCK, in that order.
- On a sensitive route, ac = 1 never ALLOWs: CHALLENGE at minimum, BLOCK
  if the score reaches 80.
- On a sensitive route, full proof (pk = 1 and dp = 1 and dt = 1) and
  score < 50 ALLOWs; score >= 80 BLOCKs; anything else CHALLENGEs.
- On a non-sensitive route, score >= 80 BLOCKs and anything else ALLOWs.

The shared vectors grow from 5000 cases to 5600 cases in v2, with 600 new
cases in seven families: disbursement_diversion, approval_tampering_stepup,
approval_tampering_high_risk, agent_overreach, prompt_injection_payment,
mule_chain_transfer, and record_deletion_after_transfer. Cases 1 to 5000
are unchanged from v1. The new signals model current payment and
disbursement API abuse, approval workflow abuse, indirect prompt
injection, and agentic attacks.

## Changes in v3

Version 3 adds six new test families and 600 new cases, taking the shared
vectors from 5600 cases to 6200 cases. No new signal and no new rule is
needed: every new family is a scenario combination of the existing v1 and
v2 signals, and every expected decision follows from the Decision section
above. Cases 1 to 5600 are unchanged from v2.

- password_reset_takeover (AUTH, 100 cases): a password reset link or
  session used from a different device, or with an invalid session key
  signature, on the security settings route. BLOCK by the device mismatch
  and invalid signature hard rules.
- gift_card_cashout (FRAUD, 100 cases): a gift card balance cashed out to
  a new payee from a headless session with no device proof. BLOCK at a
  score of 85.
- upi_collect_spoof (MOB, 100 cases): a spoofed UPI collect request to a
  new payee with overlay abuse and no device proof. CHALLENGE at a score
  of 65.
- agent_invoice_injection (AI, 100 cases): an agent acting beyond its
  authorized scope on a payment carrying embedded instructions from an
  invoice. BLOCK, prompt injection first.
- approval_mule_combo (FRAUD, 100 cases): an approval relationship changed
  recently and the payment routed through a mule chain. BLOCK on the mule
  chain rule.
- record_deletion_diversion (INFRA, 100 cases): a disbursement destination
  changed from the approved destination with a record deletion attempt
  after the transfer. BLOCK on the destination change rule.

The new split is ALLOW 900, CHALLENGE 1687, BLOCK 3613, with 0 attack
cases allowed on a sensitive route and 0 legitimate false positives.

## Changes in v4

Version 4 adds six new test families and 600 new cases, taking the shared
vectors from 6200 cases to 6800 cases. No new signal and no new rule is
needed: every new family is a scenario combination of the existing v1 and
v2 signals, and every expected decision follows from the Decision section
above. Cases 1 to 6200 are unchanged from v3.

- qr_payment_spoof (MOB, 100 cases): a spoofed QR code payment to a new
  payee from a headless session with overlay abuse and no device proof.
  BLOCK at a score of 105.
- loan_disbursal_mule (FRAUD, 100 cases): an approved loan disbursed to
  a destination changed from the approved destination and routed through
  a mule chain. BLOCK on the destination change rule.
- agent_approval_bypass (AI, 100 cases): an agent acting beyond its
  authorized scope to approve its own payment, with an approval
  relationship changed recently. BLOCK on the agent scope rule.
- stolen_device_payment (AUTH, 100 cases): a payment from a stolen device
  whose device-bound token was revoked, to a new payee, with no device
  proof. CHALLENGE at a score of 65.
- duplicate_invoice_payment (FRAUD, 100 cases): the same invoice paid
  twice, the second payment carrying a replayed nonce. BLOCK by the
  replayed nonce hard rule.
- mule_withdrawal_burst (INFRA, 100 cases): a mule chain withdrawal at a
  high rate from a datacenter IP in a headless session. BLOCK on the
  mule chain rule.

The new split is ALLOW 900, CHALLENGE 1787, BLOCK 4113, with 0 attack
cases allowed on a sensitive route and 0 legitimate false positives.

## Changes in v5

Version 5 adds six new test families and 600 new cases, taking the shared
vectors from 6800 cases to 7400 cases. No new signal and no new rule is
needed: every new family is a scenario combination of the existing v1 and
v2 signals, and every expected decision follows from the Decision section
above. Cases 1 to 6800 are unchanged from v4.

- cookie_theft_datacenter (WA, 100 cases): a stolen session cookie
  replayed from a datacenter IP in a headless session with a malicious
  browser extension and no device proof. BLOCK at a score of 115.
- stolen_api_key_burst (API, 100 cases): a stolen API key abused at
  burst rate with systematic probing. BLOCK at a score of 135.
- fake_banking_app_overlay (MOB, 100 cases): a fake banking app overlay
  harvesting credentials for a payment to a new payee with no device
  proof or token. BLOCK at a score of 85.
- recovery_flow_abuse (AUTH, 100 cases): an account recovery flow abused
  from a malicious browser session with no device token, to a new payee.
  CHALLENGE at a score of 50.
- agent_export_exfiltration (AI, 100 cases): an agent acting beyond its
  authorized scope to export data. BLOCK on the agent scope rule.
- insider_record_tamper (INFRA, 100 cases): an insider changing an
  approval relationship and deleting the record to hide it. BLOCK on the
  record deletion rule.

The new split is ALLOW 900, CHALLENGE 1887, BLOCK 4613, with 0 attack
cases allowed on a sensitive route and 0 legitimate false positives.

## Changes in v6

Version 6 adds six new test families and 600 new cases, taking the shared
vectors from 7400 cases to 8000 cases. No new signal and no new rule is
needed: every new family is a scenario combination of the existing v1 and
v2 signals, and every expected decision follows from the Decision section
above. Cases 1 to 7400 are unchanged from v5.

- session_fixation_takeover (WA, 100 cases): an attacker fixes a session
  id, the victim signs in on it, and the attacker then uses the session
  from a different device with an invalid session key signature. BLOCK
  on the device mismatch rule.
- api_key_replay_burst (API, 100 cases): a stolen API key replaying
  nonces at burst rate in a headless session. BLOCK on the replayed
  nonce rule.
- mobile_malware_auto_transfer (MOB, 100 cases): mobile malware silently
  moving money in a headless session with no device proof or token.
  BLOCK at a score of 105.
- sim_swap_payment (AUTH, 100 cases): a SIM swap moves the victim's
  number to the attacker's device, followed by a high value payment to a
  new payee. BLOCK on the device mismatch rule.
- agent_invoice_mule_payment (AI, 100 cases): an agent acting on embedded
  invoice instructions pays into a mule chain. BLOCK on the mule chain
  rule.
- insider_export_diversion (INFRA, 100 cases): an insider exports records
  and diverts the disbursement through a mule chain, deleting the trail.
  BLOCK on the mule chain rule.

The new split is ALLOW 900, CHALLENGE 1887, BLOCK 5213, with 0 attack
cases allowed on a sensitive route and 0 legitimate false positives.

## Changes in v7

Version 7 adds six new test families and 600 new cases, taking the shared
vectors from 8000 cases to 8600 cases. No new signal and no new rule is
needed: every new family is a scenario combination of the existing v1 and
v2 signals, and every expected decision follows from the Decision section
above. Cases 1 to 8000 are unchanged from v6.

- browser_extension_payment_tamper (WA, 100 cases): a malicious browser
  extension tampering with the payment form and changing the payee, with
  no device proof. BLOCK at a score of 80, exactly at the block
  threshold.
- bola_payment_access (API, 100 cases): broken object level
  authorization, an API payment against another user's account, probed
  systematically, with no device proof or token. BLOCK at a score of
  140.
- overlay_otp_harvest (MOB, 100 cases): an overlay harvesting the one
  time passcode for a payment to a new payee in a headless session with
  no device proof or token. BLOCK at a score of 125.
- push_fatigue_payment (AUTH, 100 cases): MFA push fatigue, the attacker
  spams push approvals until the victim approves one, then pays from a
  different device with no device token, to a new payee. BLOCK on the
  device mismatch rule.
- agent_bulk_payment_abuse (AI, 100 cases): an agent beyond its
  authorized scope initiating bulk payments at a high rate in a headless
  session. BLOCK on the agent scope rule.
- compromised_sdk_exfiltration (INFRA, 100 cases): a compromised third
  party SDK inside the banking app exfiltrating session data and moving
  money from a datacenter IP in a headless session. BLOCK at a score of
  115.

The new split is ALLOW 900, CHALLENGE 1887, BLOCK 5813, with 0 attack
cases allowed on a sensitive route and 0 legitimate false positives.

## Changes in v8

Version 8 adds six new test families and 600 new cases, taking the shared
vectors from 8600 cases to 9200 cases. No new signal and no new rule is
needed: every new family is a scenario combination of the existing v1 and
v2 signals, and every expected decision follows from the Decision section
above. Cases 1 to 8600 are unchanged from v7.

- vishing_voice_clone_payment (WA, 100 cases): a vishing call using a
  cloned voice to talk the victim into approving a payment to a new
  payee, with no device proof or token. BLOCK at a score of 85.
- stolen_secret_datacenter_burst (API, 100 cases): a stolen API secret
  used from a datacenter IP at burst rate, with no device proof. BLOCK
  at a score of 120.
- accessibility_service_drain (MOB, 100 cases): malware abusing the
  accessibility service to silently confirm transfers in a headless
  session with no device proof or token. BLOCK at a score of 105.
- passkey_relay_attack (AUTH, 100 cases): a passkey ceremony relayed
  through an attacker controlled device, so the payment arrives from a
  different device than the one that holds the passkey, to a new payee.
  BLOCK on the device mismatch rule.
- agent_refund_self_payment (AI, 100 cases): an agent beyond its
  authorized scope issuing refunds to itself at a high rate in a
  headless session. BLOCK on the agent scope rule.
- supply_chain_dependency_tamper (INFRA, 100 cases): a tampered
  dependency in the banking app build exfiltrating session data, then
  deleting the build record that would show the tampering. BLOCK on the
  record deletion rule.

The new split is ALLOW 900, CHALLENGE 1887, BLOCK 6413, with 0 attack
cases allowed on a sensitive route and 0 legitimate false positives.

## Changes in v9

Version 9 adds six new test families and 600 new cases, taking the shared
vectors from 9200 cases to 9800 cases. No new signal and no new rule is
needed: every new family is a scenario combination of the existing v1 and
v2 signals, and every expected decision follows from the Decision section
above. Cases 1 to 9200 are unchanged from v8.

- phishing_kit_payment_redirect (WA, 100 cases): a phishing kit
  redirecting the victim's payment to an attacker controlled payee, with
  an overlay on the payment form and no device proof or token. BLOCK at
  a score of 85.
- api_mass_account_enumeration (API, 100 cases): mass account enumeration
  before a payment, systematic API probing with high coverage and machine
  regular timing, to a new payee with no device proof. BLOCK at a score
  of 120.
- mobile_trojan_sms_intercept (MOB, 100 cases): a mobile trojan
  intercepting the SMS one time passcode for a payment to a new payee,
  with missing browser signals and no device proof or token. BLOCK at a
  score of 100.
- backup_code_theft_payment (AUTH, 100 cases): stolen backup codes used
  from a different device than the one that owns the account, to pay a
  new payee. BLOCK on the device mismatch rule.
- agent_credential_harvest_payment (AI, 100 cases): an agent beyond its
  authorized scope harvesting credentials and paying at a high rate in a
  headless session. BLOCK on the agent scope rule.
- build_cache_poison_record_delete (INFRA, 100 cases): a poisoned build
  cache injecting code that deletes the audit record after a transfer, in
  a headless session with missing browser signals. BLOCK on the record
  deletion rule.

The new split is ALLOW 900, CHALLENGE 1887, BLOCK 7013, with 0 attack
cases allowed on a sensitive route and 0 legitimate false positives.

## Test vectors

`stacks/shared/test_vectors.json` is generated by
`stacks/shared/generate_vectors.py` with a fixed seed, so regeneration is
byte stable apart from ordering of keys in JSON objects. Each case is:

```json
{"i": 1, "g": "FRAUD", "k": "a", "t": "new_payee_no_proof", "s": {"r": "pay", "pk": 0, "dp": 0, "dt": 1, "sk": 1, "nr": 0, "dm": 0, "hl": 0, "mb": 0, "dc": 0, "rpm": 12, "cov": 8, "tv": 1.4, "ov": 0, "np": 1, "amt": 45000}, "e": "C"}
```

- i: sequential case id.
- g: group code. WA Web Application, API API, MOB Mobile Application,
  AUTH Authentication And Session, AI AI Agent, FRAUD Banking Fraud And
  Transaction, INFRA Infrastructure Supply Chain And Insider,
  LEGIT Legitimate.
- k: a for attack or fraud, l for legitimate.
- t: scenario template name. The template defines the expected decision;
  implementations are tested against it, they do not define it.
- s: signals object.
- e: expected decision, A, C, or B.
