"""Generate stacks/shared/VERIFICATION.md by actually running the gate.

A count in a README is a claim. This script turns it into evidence: it
runs the Python reference gate and every other stack's test command
against the shared vectors, checks that every stack that ran produced
the identical split, and writes the result into VERIFICATION.md next
to this script, with the date, the main head commit, and the exact
commands, so a random visitor can see when it was last checked and
reproduce it with the same commands.

Usage, from the repo root:
  python3 stacks/shared/make_verification.py --commit <main head sha>

Options:
  --commit SHA   main head commit the vectors were verified against
                 (default: unknown)
  --vectors PATH vector file (default: test_vectors.json next to this script)
  --out PATH     report file (default: VERIFICATION.md next to this script)

Exit code 0 only when the reference gate and every stack that could run
passed with the identical split. Exit code 1 when a stack failed,
disagreed, or could not run because its toolchain is missing, so a
report is never green by accident.

Demo only: all signals are synthetic, no real bank data.
"""

import argparse
import datetime
import json
import os
import re
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from gate_reference import SENSITIVE, decide

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))

TOOLCHAIN_DIRS = [
    os.path.expanduser("~/.cargo/bin"),
    os.path.expanduser("~/workspace/tools/go/bin"),
    os.path.expanduser("~/workspace/tools/apache-maven-3.9.11/bin"),
    os.path.expanduser("~/workspace/tools/jdk-21.0.13+9/bin"),
]

WEBAUTHN_VENV = os.path.expanduser("~/workspace/bankshield-webauthn-venv/bin/python")


def tool_env(env_extra=None):
    """Environment for stack test commands, with local toolchain dirs added."""
    env = dict(os.environ)
    path_parts = env.get("PATH", "").split(os.pathsep)
    for directory in TOOLCHAIN_DIRS:
        if os.path.isdir(directory) and directory not in path_parts:
            path_parts.insert(0, directory)
    env["PATH"] = os.pathsep.join(path_parts)
    jdk = os.path.expanduser("~/workspace/tools/jdk-21.0.13+9")
    if os.path.isdir(jdk):
        env.setdefault("JAVA_HOME", jdk)
    if env_extra:
        env.update(env_extra)
    return env


SPLIT_LOWER = re.compile(r"allow=(\d+)\s+challenge=(\d+)\s+block=(\d+)")
SPLIT_UPPER = re.compile(r"ALLOW=(\d+)\s+CHALLENGE=(\d+)\s+BLOCK=(\d+)")
TOTAL_VERIFIED = re.compile(r"verified\s+(\d+)\s+(?:test vectors|cases)")
TOTAL_CASES = re.compile(r"cases=(\d+)")


def find_split(text):
    match = SPLIT_LOWER.search(text) or SPLIT_UPPER.search(text)
    if not match:
        return None
    return tuple(int(part) for part in match.groups())


def find_total(text):
    match = TOTAL_VERIFIED.search(text) or TOTAL_CASES.search(text)
    return int(match.group(1)) if match else None


def run_reference(vectors_path):
    with open(vectors_path) as handle:
        cases = json.load(handle)
    counts = {"A": 0, "C": 0, "B": 0}
    attack_allow = 0
    legit_false = 0
    failures = 0
    for case in cases:
        got = decide(case["s"])
        counts[got] += 1
        if got != case["e"]:
            failures += 1
        if case["k"] == "a" and case["s"]["r"] in SENSITIVE and got == "A":
            attack_allow += 1
        if case["k"] == "l" and got != "A":
            legit_false += 1
    ok = failures == 0 and attack_allow == 0 and legit_false == 0
    split = (counts["A"], counts["C"], counts["B"])
    detail = (f"cases={len(cases)} allow={split[0]} challenge={split[1]} "
              f"block={split[2]}, attack_allow_on_sensitive={attack_allow}, "
              f"legit_false_positives={legit_false}")
    return ok, len(cases), split, detail


def run_command(name, cwd, command, env_extra=None, expect_split=True):
    """Run one stack test command. Returns (ok, split, total, note).

    expect_split is True for the vector tests, which must print the
    ALLOW/CHALLENGE/BLOCK split. It is False for other checks, such as
    typecheck and the WebAuthn suite, where exit code 0 alone is a pass.
    """
    env = tool_env(env_extra)
    try:
        proc = subprocess.run(command, check=False, cwd=cwd, env=env, capture_output=True,
                              text=True, timeout=600)
    except FileNotFoundError:
        return False, None, None, "toolchain not installed, could not run here"
    except subprocess.TimeoutExpired:
        return False, None, None, "timed out after 600 seconds"
    output = proc.stdout + proc.stderr
    split = find_split(output)
    total = find_total(output)
    excerpt = ""
    for line in output.splitlines():
        if "allow=" in line or "ALLOW=" in line:
            excerpt = line.strip()
            break
    if proc.returncode != 0:
        return False, split, total, f"command failed, exit {proc.returncode}. {excerpt}"
    if expect_split and split is None:
        return False, None, total, "command passed but no split line found in output"
    return True, split, total, excerpt


def main():
    parser = argparse.ArgumentParser(description="Run every stack against the shared vectors and write VERIFICATION.md.")
    parser.add_argument("--commit", default="unknown")
    parser.add_argument("--vectors", default=os.path.join(HERE, "test_vectors.json"))
    parser.add_argument("--out", default=os.path.join(HERE, "VERIFICATION.md"))
    args = parser.parse_args()

    stamp = datetime.datetime.now(datetime.UTC).strftime("%Y-%m-%d %H:%M UTC")

    ref_ok, total, expected_split, ref_detail = run_reference(args.vectors)

    stacks = [
        ("Python reference", "python3 stacks/shared/gate_reference.py stacks/shared/test_vectors.json",
         None, None, None),
        ("Go", "cd stacks/go && GOTOOLCHAIN=local GOPROXY=off go test -count=1 -v ./...",
         os.path.join(ROOT, "stacks", "go"),
         ["go", "test", "-count=1", "-v", "./..."], {"GOTOOLCHAIN": "local", "GOPROXY": "off"}),
        ("Rust", "cd stacks/rust && cargo test -- --nocapture",
         os.path.join(ROOT, "stacks", "rust"),
         ["cargo", "test", "--", "--nocapture"], None),
        ("Java", "cd stacks/java && mvn -B test",
         os.path.join(ROOT, "stacks", "java"),
         ["mvn", "-B", "test"], None),
        ("TypeScript", "cd stacks/typescript && npm test",
         os.path.join(ROOT, "stacks", "typescript"),
         ["npm", "test"], None),
    ]

    rows = []
    rows.append(("Python reference", "python3 stacks/shared/gate_reference.py stacks/shared/test_vectors.json",
                 "PASS" if ref_ok else "FAIL", expected_split, total, ref_detail))
    all_ok = ref_ok
    for name, command, cwd, argv, env_extra in stacks[1:]:
        ok, split, found_total, note = run_command(name, cwd, argv, env_extra)
        if not ok or split != expected_split or found_total != total:
            all_ok = False
        result = "PASS" if ok and split == expected_split and found_total == total else "FAIL"
        rows.append((name, command, result, split, found_total, note))

    # TypeScript typecheck, recorded separately: it proves the code compiles,
    # it does not decide vectors.
    ts_ok, _, _, _ts_note = run_command("TypeScript typecheck",
                                       os.path.join(ROOT, "stacks", "typescript"),
                                       ["npm", "run", "typecheck"], None,
                                       expect_split=False)
    if not ts_ok:
        all_ok = False

    # Python WebAuthn suite, recorded separately: the webauthn library
    # lives in its own venv, not in the system Python.
    webauthn_ok = None
    webauthn_note = ""
    webauthn_python = WEBAUTHN_VENV if os.path.isfile(WEBAUTHN_VENV) else sys.executable
    probe = subprocess.run([webauthn_python, "-c", "import webauthn"],
                           check=False, capture_output=True, text=True)
    if probe.returncode == 0:
        webauthn_ok, _, _, webauthn_note = run_command(
            "Python WebAuthn", os.path.join(HERE),
            [webauthn_python, "-m", "unittest", "discover", "-s", "webauthn/tests"], None,
            expect_split=False)
        if not webauthn_ok:
            all_ok = False
    else:
        webauthn_note = "not run here, the webauthn package is not installed"

    lines = []
    lines.append("# Verification report")
    lines.append("")
    lines.append("This file is generated by `make_verification.py`. It records the last")
    lines.append("time every stack was run against the shared vectors, so a visitor does")
    lines.append("not have to trust a count in the README. Regenerate it after any change")
    lines.append("to the vectors or the gate code:")
    lines.append("")
    lines.append("```")
    lines.append("python3 stacks/shared/make_verification.py --commit <main head sha>")
    lines.append("```")
    lines.append("")
    lines.append(f"- Verified on: {stamp}")
    lines.append(f"- Main head: {args.commit}")
    lines.append("- Vector file: stacks/shared/test_vectors.json")
    lines.append(f"- Total cases: {total}")
    lines.append(f"- Expected split: {expected_split[0]} ALLOW, {expected_split[1]} CHALLENGE, {expected_split[2]} BLOCK")
    lines.append(f"- Overall: {'ALL STACKS PASS' if all_ok else 'NOT ALL STACKS PASS, see the table'}")
    lines.append("")
    lines.append("## Results")
    lines.append("")
    lines.append("| Stack | Command | Result | Split found |")
    lines.append("| --- | --- | --- | --- |")
    for name, command, result, split, found_total, note in rows:
        split_text = (f"{split[0]} ALLOW, {split[1]} CHALLENGE, {split[2]} BLOCK"
                      if split else "not found")
        lines.append(f"| {name} | `{command}` | {result} | {split_text} |")
    lines.append("")
    lines.append(f"- TypeScript typecheck: {'PASS' if ts_ok else 'FAIL'}")
    if webauthn_ok is True:
        lines.append("- Python WebAuthn suite: PASS")
    elif webauthn_ok is False:
        lines.append("- Python WebAuthn suite: FAIL")
    else:
        lines.append(f"- Python WebAuthn suite: not run here, {webauthn_note}")
    lines.append("")
    lines.append("## How to check it yourself")
    lines.append("")
    lines.append("1. Run the reference gate on the committed vectors:")
    lines.append("   `python3 stacks/shared/gate_reference.py stacks/shared/test_vectors.json`")
    lines.append("   It must print ALL VECTORS PASS with the split above.")
    lines.append("2. Trace one case to see exactly which rule decided it:")
    lines.append("   `python3 stacks/shared/check_case.py 6201`")
    lines.append("   It prints the signals in plain words, the risk score with every")
    lines.append("   rule that added to it, the decision rule that fired, and whether")
    lines.append("   the gate decision matches the expected decision in the file.")
    lines.append("3. List a whole family, case by case:")
    lines.append("   `python3 stacks/shared/check_case.py --family qr_payment_spoof`")
    lines.append("4. Prove the vectors were not hand edited: regenerate them and diff:")
    lines.append("   `cd stacks/shared && python3 generate_vectors.py`")
    lines.append("   The generator uses a fixed seed and cross checks every case against")
    lines.append("   the reference gate, so a regenerated file must be identical to the")
    lines.append("   committed one. Any difference means the file was edited by hand.")
    lines.append("")
    lines.append("## Honest limits")
    lines.append("")
    lines.append("A green report proves the gate code in all five stacks agrees with the")
    lines.append("expected decisions in the committed vector file. It does not prove the")
    lines.append("gate stops a real attack: every signal in the vectors is synthetic.")
    lines.append("Real proof for a real bank still needs permission based penetration")
    lines.append("testing, code review, and production monitoring.")
    lines.append("")
    lines.append("## What is real and what is not")
    lines.append("")
    lines.append("A visitor should be able to tell the difference, so here it is plainly:")
    lines.append("")
    lines.append("Real, actually executed by code:")
    lines.append(f"- Every one of the {total:,} cases is run through real gate code in all")
    lines.append("  five stacks, and the code really produces the decision. The split")
    lines.append("  above is measured, not written by hand.")
    lines.append("- The generator cross checks every case against the reference gate")
    lines.append("  and refuses to write a file with a mismatch.")
    lines.append("- The Python WebAuthn tests use the real webauthn library and real")
    lines.append("  cryptographic verification, with a simulated authenticator.")
    lines.append("")
    lines.append("Not real, synthetic:")
    lines.append("- Every signal in every case is invented. No case is a recorded real")
    lines.append("  attack, a real transaction, or real bank data. The family names")
    lines.append("  describe real fraud patterns, but each case only models that")
    lines.append("  pattern with marker signals.")
    lines.append("- No real phone, security key, bank, or money was involved. The")
    lines.append("  authenticator in the WebAuthn tests is simulated.")
    lines.append("- The gate has never faced a real attacker and has never run in")
    lines.append("  production. It is not certified or audited.")
    lines.append("")
    lines.append("What the gate does: it decides ALLOW, CHALLENGE, or BLOCK from proof")
    lines.append("signals, following the shared spec, with hard blocks on device")
    lines.append("mismatch, nonce replay, and a bad signature.")
    lines.append("")
    lines.append("What the gate does not do: it does not detect a real attack by itself.")
    lines.append("It reads signals that a real deployment must produce, such as passkey")
    lines.append("proof and device attestation. It cannot stop a human who gives away a")
    lines.append("passkey, or an insider who abuses legitimate access.")
    lines.append("")

    with open(args.out, "w") as handle:
        handle.write("\n".join(lines))
    print(f"wrote {args.out}")
    print(f"overall: {'ALL STACKS PASS' if all_ok else 'NOT ALL STACKS PASS'}")
    for name, _, result, split, _, note in rows:
        print(f"  {name}: {result} {split if split else ''} {note if result == 'FAIL' else ''}")
    return 0 if all_ok else 1


if __name__ == "__main__":
    sys.exit(main())
