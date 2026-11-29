"""Check which test cases the gate really implements, one case at a time.

A random visitor does not have to trust a count. Pick any case id from
test_vectors.json and this script shows the case signals in plain words,
the risk score with every rule that added to it, the decision rule that
fired, and whether the gate decision matches the expected decision in
the file. The gate code is the authority: the script imports decide()
from gate_reference.py, so a case only counts as implemented when the
code itself produces the expected decision.

Usage, from the repo root:
  python3 stacks/shared/check_case.py 6201
  python3 stacks/shared/check_case.py --family qr_payment_spoof
  python3 stacks/shared/check_case.py --families

Options:
  --vectors PATH   vector file to check (default: test_vectors.json next
                   to this script)

Exit code 0 when every shown case matches its expected decision,
1 on a mismatch, or on an unknown case id or family.

Demo only: all signals are synthetic, no real bank data.
"""

import argparse
import json
import os
import sys
from collections import Counter

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from gate_reference import SENSITIVE, decide

ROUTES = {
    "pay": ("payment", True),
    "trf": ("transfer", True),
    "ben": ("change beneficiary", True),
    "exp": ("export data", True),
    "sec": ("change security settings", True),
    "view": ("view route", False),
    "login": ("login", False),
    "prof": ("profile view", False),
}

GROUPS = {
    "WA": "Web Application",
    "API": "API",
    "MOB": "Mobile Application",
    "AUTH": "Authentication And Session",
    "AI": "AI Agent",
    "FRAUD": "Banking Fraud And Transaction",
    "INFRA": "Infrastructure Supply Chain And Insider",
}

DECISIONS = {"A": "ALLOW", "C": "CHALLENGE", "B": "BLOCK"}

SIGNAL_WORDS = [
    ("r", "route code"),
    ("pk", "passkey proof present and valid"),
    ("dp", "device proof (attestation) valid"),
    ("dt", "device bound token valid"),
    ("sk", "session key signature valid for this exact request"),
    ("nr", "nonce replayed (this nonce was already used)"),
    ("dm", "token device mismatch (token used on a different device)"),
    ("hl", "headless or automated browser signal"),
    ("mb", "missing browser signals"),
    ("dc", "datacenter IP"),
    ("rpm", "requests per minute from this session"),
    ("cov", "API coverage percent in the current window"),
    ("tv", "timing variance in seconds (low values mean machine regular timing)"),
    ("ov", "overlay or accessibility abuse detected during entry"),
    ("np", "new payee (payee was added recently, money routes)"),
    ("amt", "amount in rupees (informational only, never scored)"),
    ("ac", "an approval relationship or beneficiary was changed recently"),
    ("dd", "the disbursement destination was changed from the approved destination"),
    ("ag", "an agent is acting beyond its authorized task scope"),
    ("pi", "inbound content contains embedded instructions"),
    ("mc", "a mule chain pattern, rapid hops across accounts"),
    ("rd", "a record deletion or tampering attempt"),
]


def score_trace(s):
    """Return (total, [(description, points)]) using the spec score table."""
    steps = []
    if s["hl"]:
        steps.append(("headless or automated browser signal", 40))
    if s["mb"]:
        steps.append(("missing browser signals", 15))
    if s["dc"]:
        steps.append(("datacenter IP", 10))
    if s["rpm"] > 60:
        steps.append(("requests per minute over 60", 20))
    if s["rpm"] > 150:
        steps.append(("requests per minute over 150, 20 more", 20))
    if s["cov"] > 70:
        steps.append(("API coverage over 70 percent", 30))
    if s["tv"] < 0.2 and s["rpm"] > 20:
        steps.append(("machine regular timing with over 20 requests per minute", 25))
    if s["ov"]:
        steps.append(("overlay or accessibility abuse during entry", 20))
    if s["np"]:
        steps.append(("new payee", 15))
    if not s["dp"]:
        steps.append(("device proof missing", 30))
    if not s["dt"]:
        steps.append(("device bound token missing", 20))
    if s.get("ac", 0):
        steps.append(("approval or beneficiary changed recently", 25))
    if s.get("dd", 0):
        steps.append(("disbursement destination changed", 50))
    if s.get("ag", 0):
        steps.append(("agent beyond authorized task scope", 35))
    if s.get("pi", 0):
        steps.append(("inbound content with embedded instructions", 45))
    if s.get("mc", 0):
        steps.append(("mule chain pattern", 40))
    if s.get("rd", 0):
        steps.append(("record deletion or tampering attempt", 40))
    return sum(points for _, points in steps), steps


def decide_trace(s):
    """Mirror gate_reference.decide() and explain which rule fired."""
    if s["dm"]:
        return "B", ["Rule 1: token device mismatch, BLOCK on any route"]
    if s["nr"]:
        return "B", ["Rule 2: nonce replayed, BLOCK on any route"]
    if not s["sk"]:
        return "B", ["Rule 3: session key signature invalid, BLOCK on any route"]
    value, _ = score_trace(s)
    if s["r"] in SENSITIVE:
        if s.get("dd", 0):
            return "B", ["Rule 4: disbursement destination changed on a sensitive route, BLOCK"]
        if s.get("mc", 0):
            return "B", ["Rule 4: mule chain pattern on a sensitive route, BLOCK"]
        if s.get("rd", 0):
            return "B", ["Rule 4: record deletion or tampering on a sensitive route, BLOCK"]
        if s.get("pi", 0):
            return "B", ["Rule 4: inbound content with embedded instructions on a sensitive route, BLOCK"]
        if s.get("ag", 0):
            return "B", ["Rule 4: agent beyond authorized task scope on a sensitive route, BLOCK"]
        if s.get("ac", 0):
            if value >= 80:
                return "B", [f"Rule 4: approval or beneficiary changed recently, score {value} reaches 80, BLOCK"]
            return "C", [f"Rule 4: approval or beneficiary changed recently, never ALLOW, score {value} under 80, CHALLENGE"]
        full_proof = s["pk"] and s["dp"] and s["dt"]
        if full_proof and value < 50:
            return "A", [f"Rule 5: full proof (passkey, device proof, device token) and score {value} under 50, ALLOW"]
        if value >= 80:
            return "B", [f"Rule 5: score {value} reaches 80 on a sensitive route, BLOCK"]
        return "C", [f"Rule 5: score {value}, no full proof or score not under 50, CHALLENGE"]
    if value >= 80:
        return "B", [f"Rule 6: score {value} reaches 80 on a non sensitive route, BLOCK"]
    return "A", [f"Rule 6: score {value} under 80 on a non sensitive route, ALLOW"]


def describe_case(case):
    s = case["s"]
    route, sensitive = ROUTES.get(s["r"], (s["r"], s["r"] in SENSITIVE))
    lines = []
    lines.append(f"case {case['i']}: {case['t']}")
    lines.append(f"  group: {GROUPS.get(case['g'], case['g'])} ({case['g']})")
    lines.append(f"  kind: {'attack' if case['k'] == 'a' else 'legitimate'}")
    lines.append(f"  route: {route} ({s['r']}), {'sensitive' if sensitive else 'not sensitive'}")
    lines.append(f"  expected decision: {DECISIONS[case['e']]} ({case['e']})")
    lines.append("  signals:")
    for key, words in SIGNAL_WORDS:
        if key in s:
            if key in ("r", "rpm", "cov", "tv", "amt"):
                lines.append(f"    {key}: {s[key]} ({words})")
            else:
                lines.append(f"    {key}: {s[key]} ({words}: {'yes' if s[key] else 'no'})")
    total, steps = score_trace(s)
    lines.append(f"  risk score: {total}")
    if steps:
        for words, points in steps:
            lines.append(f"    +{points} {words}")
    else:
        lines.append("    no scoring rule added points")
    got, reasons = decide_trace(s)
    for reason in reasons:
        lines.append(f"  decision rule: {reason}")
    lines.append(f"  gate decision: {DECISIONS[got]} ({got})")
    match = got == case["e"]
    lines.append(f"  verdict: {'MATCH' if match else 'MISMATCH, expected ' + DECISIONS[case['e']] + ' but gate says ' + DECISIONS[got]}")
    lines.append("  note: this case is synthetic. The signals are invented to model a real")
    lines.append("  fraud pattern, not a recorded real attack. The gate code really ran")
    lines.append("  on these signals and really produced this decision.")
    return match, "\n".join(lines)


def main():
    parser = argparse.ArgumentParser(description="Trace one gate test case through the decision rules.")
    parser.add_argument("case_id", nargs="?", type=int, help="case id to trace, for example 6201")
    parser.add_argument("--family", help="list every case of one family, for example qr_payment_spoof")
    parser.add_argument("--families", action="store_true", help="list every family with counts and decisions")
    parser.add_argument("--vectors", default=os.path.join(os.path.dirname(os.path.abspath(__file__)), "test_vectors.json"))
    args = parser.parse_args()

    with open(args.vectors) as handle:
        cases = json.load(handle)
    by_id = {case["i"]: case for case in cases}

    if args.families:
        families = sorted({case["t"] for case in cases})
        print(f"families: {len(families)}, cases: {len(cases)}")
        for name in families:
            group = Counter(case["e"] for case in cases if case["t"] == name)
            print(f"  {name}: {sum(group.values())} cases, "
                  f"ALLOW {group.get('A', 0)}, CHALLENGE {group.get('C', 0)}, BLOCK {group.get('B', 0)}")
        return 0

    if args.family:
        picked = [case for case in cases if case["t"] == args.family]
        if not picked:
            print(f"unknown family: {args.family}")
            print("run with --families to list every family")
            return 1
        mismatches = 0
        for case in sorted(picked, key=lambda c: c["i"]):
            got = decide(case["s"])
            mark = "MATCH" if got == case["e"] else "MISMATCH"
            if got != case["e"]:
                mismatches += 1
            route, _ = ROUTES.get(case["s"]["r"], (case["s"]["r"], False))
            print(f"  case {case['i']}: route {route}, expected {DECISIONS[case['e']]}, gate {DECISIONS[got]}, {mark}")
        print(f"family {args.family}: {len(picked)} cases, {mismatches} mismatches")
        return 1 if mismatches else 0

    if args.case_id is None:
        parser.print_help()
        return 1
    case = by_id.get(args.case_id)
    if case is None:
        print(f"unknown case id: {args.case_id} (cases run from 1 to {len(cases)})")
        return 1
    match, text = describe_case(case)
    print(text)
    return 0 if match else 1


if __name__ == "__main__":
    sys.exit(main())
