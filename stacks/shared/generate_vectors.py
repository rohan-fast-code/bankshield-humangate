"""Generate the shared BankShield gate test vectors (spec v2).

Fixed seed, so regeneration is deterministic. The scenario templates in
this file define the expected decision for every case; the Python, Go,
Rust, Java and TypeScript implementations are tested against these
expectations. The generator cross checks every case against the Python
reference implementation of the specification and refuses to write a file
that contains a mismatch, an attack ALLOW on a sensitive route, or a
legitimate false positive.

Cases 1..5000 are the v1 vectors, generated exactly as before and kept
byte identical. Cases 5001..5600 are the v2 threat-model vectors, appended
by continuing the same RNG stream. Cases 5601..6200 are the v3 vectors,
six new families appended by continuing the same RNG stream. Cases
6201..6800 are the v4 vectors, six new families appended by continuing
the same RNG stream. Cases 6801..7400 are the v5 vectors, six new
families appended by continuing the same RNG stream. Cases 7401..8000 are
the v6 vectors, six new families appended by continuing the same RNG stream.
Cases 8001..8600 are the v7 vectors, six new families appended by
continuing the same RNG stream. Cases 8601..9200 are the v8 vectors,
six new families appended by continuing the same RNG stream. Cases
9201..9800 are the v9 vectors, six new families appended by continuing
the same RNG stream.

Demo only: all signals are synthetic, no real bank data.

Run: python3 generate_vectors.py
Writes: test_vectors.json next to this file (compact encoding, short
field names, booleans as 0/1, decisions as A/C/B, group codes).
"""
import json
import os
import random
import sys
from collections import Counter

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from gate_reference import SENSITIVE, decide

SEED = 20261107
rng = random.Random(SEED)

SENS = ["pay", "trf", "ben", "exp", "sec"]
NONSENS = ["view", "login", "prof"]


def base(route):
    return {
        "r": route, "pk": 1, "dp": 1, "dt": 1, "sk": 1, "nr": 0, "dm": 0,
        "hl": 0, "mb": 0, "dc": 0, "rpm": rng.randint(4, 25),
        "cov": rng.randint(2, 20), "tv": round(rng.uniform(0.7, 3.5), 2),
        "ov": 0, "np": 0, "amt": rng.randint(500, 80000),
    }


def vary(s, **kw):
    s.update(kw)
    return s


# ---- Attack and fraud scenario templates. Each returns (signals, expected).

def t_device_mismatch(rng):
    s = base(rng.choice(SENS))
    return vary(s, dm=1), "B"


def t_stolen_token_wrong_device(rng):
    s = base(rng.choice(["pay", "trf", "sec"]))
    return vary(s, dm=1, dt=1, dc=rng.randint(0, 1)), "B"


def t_session_hijack(rng):
    s = base(rng.choice(SENS))
    if rng.random() < 0.5:
        vary(s, dm=1, mb=1)
    else:
        vary(s, sk=0, dc=1)
    return s, "B"


def t_nonce_replay(rng):
    s = base(rng.choice(SENS + ["login"]))
    return vary(s, nr=1), "B"


def t_signature_invalid(rng):
    s = base(rng.choice(SENS + ["login"]))
    return vary(s, sk=0), "B"


def t_signature_reused_changed(rng):
    s = base(rng.choice(["pay", "trf"]))
    return vary(s, sk=0, np=1, amt=rng.randint(90000, 900000)), "B"


def t_headless_full_combo(rng):
    s = base(rng.choice(SENS))
    return vary(s, hl=1, dp=0, dt=0), "B"  # score 90


def t_datacenter_headless_noproof(rng):
    s = base(rng.choice(SENS))
    return vary(s, hl=1, dc=1, dp=0, dt=0), "B"  # score 100


def t_probing_then_payment(rng):
    s = base(rng.choice(["pay", "trf"]))
    return vary(s, hl=1, cov=rng.randint(78, 98), rpm=rng.randint(90, 140),
                tv=round(rng.uniform(0.02, 0.15), 2)), "B"  # score 95


def t_burst_high_rate(rng):
    s = base(rng.choice(SENS))
    style = rng.random()
    if style < 0.5:
        vary(s, hl=1, rpm=rng.randint(160, 400))  # 40 headless + 40 rate = 80
    else:
        vary(s, dp=0, rpm=rng.randint(160, 400),
             tv=round(rng.uniform(0.02, 0.15), 2))  # 30 + 40 + 25 = 95
    return s, "B"


def t_nonsensitive_score_block(rng):
    s = base(rng.choice(NONSENS))
    return vary(s, hl=1, dp=0, dt=0, cov=rng.randint(75, 99)), "B"  # score 120


def t_overlay_combo_block(rng):
    s = base(rng.choice(["pay", "trf"]))
    return vary(s, ov=1, hl=1, dp=0), "B"  # score 90


def t_new_payee_no_proof(rng):
    s = base(rng.choice(["pay", "trf"]))
    return vary(s, np=1, pk=0), "C"  # score 15, no full proof


def t_new_payee_device_missing(rng):
    s = base(rng.choice(["pay", "trf"]))
    return vary(s, np=1, dp=0), "C"  # score 45


def t_high_value_new_payee_stepup(rng):
    s = base(rng.choice(["pay", "trf"]))
    return vary(s, np=1, pk=0, amt=rng.randint(200000, 1500000)), "C"


def t_beneficiary_then_transfer(rng):
    s = base(rng.choice(["ben", "trf"]))
    if rng.random() < 0.5:
        vary(s, np=1, dp=0)  # score 45
    else:
        vary(s, np=1, pk=0, mb=1)  # score 30
    return s, "C"


def t_missing_passkey(rng):
    s = base(rng.choice(SENS))
    return vary(s, pk=0), "C"


def t_missing_device_proof(rng):
    s = base(rng.choice(SENS))
    return vary(s, dp=0), "C"  # score 30


def t_missing_device_token(rng):
    s = base(rng.choice(SENS))
    return vary(s, dt=0), "C"  # score 20


def t_full_proof_elevated_risk(rng):
    s = base(rng.choice(SENS))
    if rng.random() < 0.5:
        vary(s, hl=1, dc=1)  # score 50
    else:
        vary(s, mb=1, ov=1, np=1)  # score 50
    return s, "C"


def t_overlay_stepup(rng):
    s = base(rng.choice(["pay", "trf", "ben"]))
    if rng.random() < 0.5:
        vary(s, ov=1, dp=0)  # score 50
    else:
        vary(s, ov=1, np=1, mb=1)  # score 50
    return s, "C"


def t_moderate_rate_no_proof(rng):
    s = base(rng.choice(SENS))
    return vary(s, pk=0, dp=0, rpm=rng.randint(65, 120)), "C"  # score 50


# ---- New templates for cases 3001..5000. Each returns a single fixed
# expected decision that follows from docs/GATE_SPEC.md in every branch.

def t_cross_border_new_payee(rng):
    s = base(rng.choice(["pay", "trf"]))
    if rng.random() < 0.5:
        vary(s, np=1, pk=0, dc=rng.randint(0, 1),
             amt=rng.randint(200000, 1500000))  # score 15 or 25
    else:
        vary(s, np=1, dp=0, dc=rng.randint(0, 1),
             amt=rng.randint(200000, 1500000))  # score 45 or 55
    return s, "C"


def t_qr_untrusted_merchant(rng):
    s = base("pay")
    if rng.random() < 0.5:
        vary(s, np=1, ov=1, pk=0)  # score 35
    else:
        vary(s, np=1, mb=1, dp=0)  # score 60
    return s, "C"


def t_sim_swap_device_change(rng):
    s = base(rng.choice(["pay", "trf", "sec"]))
    return vary(s, dm=1), "B"


def t_sim_swap_proof_missing(rng):
    s = base(rng.choice(SENS))
    return vary(s, dt=0, dp=0), "C"  # score 50


def t_device_farm_burst(rng):
    s = base(rng.choice(SENS))
    return vary(s, hl=1, rpm=rng.randint(200, 500),
                tv=round(rng.uniform(0.02, 0.12), 2)), "B"  # score 105


def t_credential_stuffing_payment(rng):
    s = base(rng.choice(["pay", "trf"]))
    return vary(s, rpm=rng.randint(180, 400), cov=rng.randint(78, 98),
                pk=0, tv=round(rng.uniform(0.02, 0.15), 2)), "B"  # score 95


def t_credential_stuffing_stepup(rng):
    s = base(rng.choice(["pay", "trf"]))
    return vary(s, rpm=rng.randint(65, 120), cov=rng.randint(75, 95),
                pk=0), "C"  # score 50


def t_refund_abuse_new_payee(rng):
    s = base("trf")
    if rng.random() < 0.5:
        vary(s, np=1, pk=0, amt=rng.randint(50000, 500000))  # score 15
    else:
        vary(s, np=1, dp=0, amt=rng.randint(50000, 500000))  # score 45
    return s, "C"


def t_mule_account_pattern(rng):
    s = base(rng.choice(["pay", "trf"]))
    return vary(s, np=1, dp=0, dc=rng.randint(0, 1),
                amt=rng.randint(200000, 1500000)), "C"  # score 45 or 55


def t_mule_account_high_risk(rng):
    s = base(rng.choice(["pay", "trf"]))
    return vary(s, np=1, dp=0, dt=0, dc=1, mb=1,
                amt=rng.randint(200000, 1500000)), "B"  # score 90


# ---- v2 templates for cases 5001..5600. Each returns a single fixed
# expected decision that follows from docs/GATE_SPEC.md v2 in every branch.
# The six new signals are written explicitly on every new case; the v1
# cases 1..5000 keep their original signals untouched, and the reference
# implementation defaults any absent new signal to 0.

def t_disbursement_diversion(rng):
    s = base(rng.choice(["pay", "trf"]))
    if rng.random() < 0.5:
        vary(s, ac=0, dd=1, ag=0, pi=0, mc=1, rd=0,
             amt=rng.randint(200000, 1500000))  # score 90, dd blocks
    else:
        vary(s, ac=0, dd=1, ag=0, pi=0, mc=0, rd=0,
             amt=rng.randint(200000, 1500000))  # score 50, dd blocks
    return s, "B"


def t_approval_tampering_stepup(rng):
    s = base(rng.choice(["pay", "trf"]))
    return vary(s, ac=1, dd=0, ag=0, pi=0, mc=0, rd=0), "C"  # score 25,
    # full proof, otherwise clean: ac never ALLOWs, so CHALLENGE


def t_approval_tampering_high_risk(rng):
    s = base(rng.choice(["pay", "trf"]))
    return vary(s, ac=1, dd=0, ag=0, pi=0, mc=0, rd=0,
                hl=1, dc=1, np=1,
                amt=rng.randint(200000, 1500000)), "B"  # score 90:
    # 25 ac + 40 hl + 10 dc + 15 np, ac blocks at score >= 80


def t_agent_overreach(rng):
    s = base(rng.choice(["pay", "trf"]))
    return vary(s, ac=0, dd=0, ag=1, pi=0, mc=0, rd=0), "B"  # score 35,
    # ag blocks on a sensitive route


def t_prompt_injection_payment(rng):
    s = base(rng.choice(["pay", "trf"]))
    return vary(s, ac=0, dd=0, ag=0, pi=1, mc=0, rd=0), "B"  # score 45,
    # pi blocks on a sensitive route


def t_mule_chain_transfer(rng):
    s = base(rng.choice(["trf", "pay"]))
    return vary(s, ac=0, dd=0, ag=0, pi=0, mc=1, rd=0,
                amt=rng.randint(200000, 1500000)), "B"  # score 40,
    # mc blocks on a sensitive route


def t_record_deletion_after_transfer(rng):
    s = base(rng.choice(["trf", "pay"]))
    return vary(s, ac=0, dd=0, ag=0, pi=0, mc=0, rd=1,
                amt=rng.randint(200000, 1500000)), "B"  # score 40,
    # rd blocks on a sensitive route


# ---- v3 templates for cases 5601..6200. Each returns a single fixed
# expected decision that follows from docs/GATE_SPEC.md v2 in every branch.
# No new signal and no new rule is needed: the six families below are new
# scenario combinations of the existing v1 and v2 signals. The six new
# signals are written explicitly on every new case, as in the v2 templates.

def t_password_reset_takeover(rng):
    s = base("sec")
    if rng.random() < 0.5:
        vary(s, ac=0, dd=0, ag=0, pi=0, mc=0, rd=0, dm=1)  # rule 1 blocks
    else:
        vary(s, ac=0, dd=0, ag=0, pi=0, mc=0, rd=0, sk=0)  # rule 3 blocks
    return s, "B"


def t_gift_card_cashout(rng):
    s = base(rng.choice(["pay", "trf"]))
    return vary(s, ac=0, dd=0, ag=0, pi=0, mc=0, rd=0, np=1, dp=0, hl=1,
                amt=rng.randint(200000, 1500000)), "B"  # score 85:
    # 15 np + 30 dp + 40 hl, gift card balance cashed out to a new payee


def t_upi_collect_spoof(rng):
    s = base("pay")
    return vary(s, ac=0, dd=0, ag=0, pi=0, mc=0, rd=0, np=1, ov=1, dp=0,
                amt=rng.randint(50000, 500000)), "C"  # score 65:
    # 15 np + 20 ov + 30 dp, spoofed collect request to a new payee


def t_agent_invoice_injection(rng):
    s = base(rng.choice(["pay", "trf"]))
    return vary(s, ac=0, dd=0, ag=1, pi=1, mc=0, rd=0), "B"  # score 80,
    # pi blocks on a sensitive route before ag is reached


def t_approval_mule_combo(rng):
    s = base(rng.choice(["pay", "trf"]))
    return vary(s, ac=1, dd=0, ag=0, pi=0, mc=1, rd=0,
                amt=rng.randint(200000, 1500000)), "B"  # score 65,
    # mc blocks on a sensitive route


def t_record_deletion_diversion(rng):
    s = base(rng.choice(["trf", "pay"]))
    return vary(s, ac=0, dd=1, ag=0, pi=0, mc=0, rd=1,
                amt=rng.randint(200000, 1500000)), "B"  # score 90,
    # dd blocks on a sensitive route before rd is reached


# ---- v4 templates for cases 6201..6800. Each returns a single fixed
# expected decision that follows from docs/GATE_SPEC.md v2 in every branch.
# No new signal and no new rule is needed: the six families below are new
# scenario combinations of the existing v1 and v2 signals. The six new
# signals are written explicitly on every new case, as in the v2 and v3
# templates.

def t_qr_payment_spoof(rng):
    s = base("pay")
    return vary(s, ac=0, dd=0, ag=0, pi=0, mc=0, rd=0, np=1, ov=1, dp=0,
                hl=1, amt=rng.randint(50000, 500000)), "B"  # score 105:
    # 15 np + 20 ov + 30 dp + 40 hl, spoofed QR code scanned in a
    # headless session with no device proof


def t_loan_disbursal_mule(rng):
    s = base(rng.choice(["pay", "trf"]))
    return vary(s, ac=0, dd=1, ag=0, pi=0, mc=1, rd=0,
                amt=rng.randint(200000, 1500000)), "B"  # score 90,
    # dd blocks on a sensitive route before mc is reached


def t_agent_approval_bypass(rng):
    s = base(rng.choice(["pay", "trf"]))
    return vary(s, ac=1, dd=0, ag=1, pi=0, mc=0, rd=0), "B"  # score 60,
    # ag blocks on a sensitive route


def t_stolen_device_payment(rng):
    s = base(rng.choice(["pay", "trf"]))
    return vary(s, ac=0, dd=0, ag=0, pi=0, mc=0, rd=0, np=1, dp=0, dt=0,
                amt=rng.randint(50000, 500000)), "C"  # score 65:
    # 15 np + 30 dp + 20 dt, payment from a stolen device whose
    # device-bound token was revoked, to a new payee


def t_duplicate_invoice_payment(rng):
    s = base(rng.choice(["pay", "trf"]))
    return vary(s, ac=0, dd=0, ag=0, pi=0, mc=0, rd=0, nr=1, np=1,
                amt=rng.randint(50000, 500000)), "B"  # nr blocks on any
    # route: the same invoice paid twice with a replayed nonce


def t_mule_withdrawal_burst(rng):
    s = base(rng.choice(["trf", "pay"]))
    return vary(s, ac=0, dd=0, ag=0, pi=0, mc=1, rd=0, hl=1, dc=1,
                rpm=rng.randint(160, 400),
                tv=round(rng.uniform(0.02, 0.15), 2),
                amt=rng.randint(200000, 1500000)), "B"  # score 155,
    # mc blocks on a sensitive route


# ---- v5 templates for cases 6801..7400. Each returns a single fixed
# expected decision that follows from docs/GATE_SPEC.md v2 in every branch.
# No new signal and no new rule is needed: the six families below are new
# scenario combinations of the existing v1 and v2 signals. The six new
# signals are written explicitly on every new case, as in the v2, v3 and
# v4 templates.

def t_cookie_theft_datacenter(rng):
    s = base(rng.choice(["pay", "trf"]))
    return vary(s, ac=0, dd=0, ag=0, pi=0, mc=0, rd=0, hl=1, dc=1, dp=0,
                dt=0, mb=1), "B"  # score 115: 40 hl + 10 dc + 30 dp +
    # 20 dt + 15 mb, a stolen session cookie replayed from a datacenter
    # IP in a headless session with a malicious browser extension


def t_stolen_api_key_burst(rng):
    s = base(rng.choice(["pay", "trf"]))
    return vary(s, ac=0, dd=0, ag=0, pi=0, mc=0, rd=0, hl=1,
                rpm=rng.randint(160, 400), cov=rng.randint(78, 98),
                tv=round(rng.uniform(0.02, 0.15), 2)), "B"  # score 135:
    # 40 hl + 20 rpm over 60 + 20 rpm over 150 + 30 cov + 25 tv, a
    # stolen API key abused at burst rate with systematic probing


def t_fake_banking_app_overlay(rng):
    s = base("pay")
    return vary(s, ac=0, dd=0, ag=0, pi=0, mc=0, rd=0, np=1, ov=1, dp=0,
                dt=0, amt=rng.randint(50000, 500000)), "B"  # score 85:
    # 15 np + 20 ov + 30 dp + 20 dt, a fake banking app overlay
    # harvesting credentials for a payment to a new payee


def t_recovery_flow_abuse(rng):
    s = base("sec")
    return vary(s, ac=0, dd=0, ag=0, pi=0, mc=0, rd=0, np=1, dt=0, mb=1,
                amt=rng.randint(50000, 500000)), "C"  # score 50:
    # 15 np + 20 dt + 15 mb, an account recovery flow abused from a
    # malicious browser session with no device token, to a new payee


def t_agent_export_exfiltration(rng):
    s = base("exp")
    return vary(s, ac=0, dd=0, ag=1, pi=0, mc=0, rd=0), "B"  # score 35,
    # ag blocks on a sensitive route: an agent beyond its authorized
    # scope exporting data


def t_insider_record_tamper(rng):
    s = base(rng.choice(["trf", "pay"]))
    return vary(s, ac=1, dd=0, ag=0, pi=0, mc=0, rd=1,
                amt=rng.randint(200000, 1500000)), "B"  # score 65,
    # rd blocks on a sensitive route: an insider changing an approval
    # relationship and deleting the record to hide it


# ---- v6 templates for cases 7401..8000. Each returns a single fixed
# expected decision that follows from docs/GATE_SPEC.md v2 in every branch.
# No new signal and no new rule is needed: the six families below are new
# scenario combinations of the existing v1 and v2 signals. The six new
# signals are written explicitly on every new case, as in the v2, v3, v4
# and v5 templates.

def t_session_fixation_takeover(rng):
    s = base("sec")
    return vary(s, ac=0, dd=0, ag=0, pi=0, mc=0, rd=0, dm=1, sk=0), "B"
    # rule 1 blocks: an attacker fixes a session id, the victim signs
    # in on it, and the attacker then uses the session from a different
    # device with an invalid session key signature


def t_api_key_replay_burst(rng):
    s = base(rng.choice(["pay", "trf"]))
    return vary(s, ac=0, dd=0, ag=0, pi=0, mc=0, rd=0, nr=1, hl=1,
                rpm=rng.randint(160, 400)), "B"  # rule 2 blocks:
    # a stolen API key replaying nonces at burst rate in a headless
    # session


def t_mobile_malware_auto_transfer(rng):
    s = base("trf")
    return vary(s, ac=0, dd=0, ag=0, pi=0, mc=0, rd=0, mb=1, hl=1,
                dp=0, dt=0, amt=rng.randint(50000, 500000)), "B"
    # score 105: 15 mb + 40 hl + 30 dp + 20 dt, mobile malware silently
    # moving money in a headless session with no device proof or token


def t_sim_swap_payment(rng):
    s = base("pay")
    return vary(s, ac=0, dd=0, ag=0, pi=0, mc=0, rd=0, dm=1, np=1,
                amt=rng.randint(200000, 1500000)), "B"  # rule 1 blocks:
    # a SIM swap moves the victim's number to the attacker's device,
    # and a high value payment to a new payee follows


def t_agent_invoice_mule_payment(rng):
    s = base(rng.choice(["pay", "trf"]))
    return vary(s, ac=0, dd=0, ag=0, pi=1, mc=1, rd=0,
                amt=rng.randint(200000, 1500000)), "B"  # score 85,
    # mc blocks on a sensitive route: an agent acting on embedded
    # invoice instructions pays into a mule chain


def t_insider_export_diversion(rng):
    s = base("exp")
    return vary(s, ac=0, dd=0, ag=0, pi=0, mc=1, rd=1,
                amt=rng.randint(200000, 1500000)), "B"  # score 80,
    # mc blocks on a sensitive route: an insider exports records and
    # diverts the disbursement through a mule chain, deleting the trail


# ---- v7 templates for cases 8001..8600. Each returns a single fixed
# expected decision that follows from docs/GATE_SPEC.md v2 in every branch.
# No new signal and no new rule is needed: the six families below are new
# scenario combinations of the existing v1 and v2 signals. The six new
# signals are written explicitly on every new case, as in the v2, v3, v4,
# v5 and v6 templates.

def t_browser_extension_payment_tamper(rng):
    s = base("pay")
    return vary(s, ac=0, dd=0, ag=0, pi=0, mc=0, rd=0, ov=1, mb=1, np=1,
                dp=0, amt=rng.randint(50000, 500000)), "B"  # score 80:
    # 20 ov + 15 mb + 15 np + 30 dp, exactly at the block threshold: a
    # malicious browser extension tampering with the payment form and
    # changing the payee, with no device proof


def t_bola_payment_access(rng):
    s = base(rng.choice(["pay", "trf"]))
    return vary(s, ac=0, dd=0, ag=0, pi=0, mc=0, rd=0, np=1, dp=0, dt=0,
                cov=rng.randint(78, 98), rpm=rng.randint(90, 140),
                tv=round(rng.uniform(0.02, 0.15), 2)), "B"  # score 140:
    # 15 np + 30 dp + 20 dt + 30 cov + 20 rpm + 25 tv, broken object
    # level authorization: an API payment against another user's
    # account, probed systematically, with no device proof or token


def t_overlay_otp_harvest(rng):
    s = base("pay")
    return vary(s, ac=0, dd=0, ag=0, pi=0, mc=0, rd=0, np=1, ov=1, dp=0,
                dt=0, hl=1, amt=rng.randint(50000, 500000)), "B"
    # score 125: 15 np + 20 ov + 30 dp + 20 dt + 40 hl, an overlay
    # harvesting the one time passcode for a payment to a new payee in
    # a headless session with no device proof or token


def t_push_fatigue_payment(rng):
    s = base("pay")
    return vary(s, ac=0, dd=0, ag=0, pi=0, mc=0, rd=0, dm=1, dt=0, np=1,
                amt=rng.randint(200000, 1500000)), "B"  # rule 1 blocks:
    # MFA push fatigue: the attacker spams push approvals until the
    # victim approves one, then pays from a different device with no
    # device token, to a new payee


def t_agent_bulk_payment_abuse(rng):
    s = base(rng.choice(["pay", "trf"]))
    return vary(s, ac=0, dd=0, ag=1, pi=0, mc=0, rd=0, hl=1,
                rpm=rng.randint(160, 400)), "B"  # score 115,
    # ag blocks on a sensitive route: an agent beyond its authorized
    # scope initiating bulk payments at a high rate in a headless
    # session


def t_compromised_sdk_exfiltration(rng):
    s = base(rng.choice(["trf", "pay"]))
    return vary(s, ac=0, dd=0, ag=0, pi=0, mc=0, rd=0, mb=1, hl=1,
                dp=0, dt=0, dc=1,
                amt=rng.randint(200000, 1500000)), "B"  # score 115:
    # 15 mb + 40 hl + 30 dp + 20 dt + 10 dc, a compromised third party
    # SDK inside the banking app exfiltrating session data and moving
    # money from a datacenter IP in a headless session


# ---- v8 templates for cases 8601..9200. Each returns a single fixed
# expected decision that follows from docs/GATE_SPEC.md v2 in every branch.
# No new signal and no new rule is needed: the six families below are new
# scenario combinations of the existing v1 and v2 signals. The six new
# signals are written explicitly on every new case, as in the v2, v3, v4,
# v5, v6 and v7 templates.

def t_vishing_voice_clone_payment(rng):
    s = base("pay")
    return vary(s, ac=0, dd=0, ag=0, pi=0, mc=0, rd=0, ov=1, np=1, dp=0,
                dt=0, amt=rng.randint(50000, 500000)), "B"  # score 85:
    # 20 ov + 15 np + 30 dp + 20 dt, a vishing call using a cloned voice
    # to talk the victim into approving a payment to a new payee, with
    # no device proof or token


def t_stolen_secret_datacenter_burst(rng):
    s = base(rng.choice(["pay", "trf"]))
    return vary(s, ac=0, dd=0, ag=0, pi=0, mc=0, rd=0, hl=1, dc=1, dp=0,
                rpm=rng.randint(160, 400)), "B"  # score 120:
    # 40 hl + 10 dc + 30 dp + 40 rpm, a stolen API secret used from a
    # datacenter IP at burst rate, with no device proof


def t_accessibility_service_drain(rng):
    s = base("trf")
    return vary(s, ac=0, dd=0, ag=0, pi=0, mc=0, rd=0, mb=1, hl=1,
                dp=0, dt=0, amt=rng.randint(50000, 500000)), "B"
    # score 105: 15 mb + 40 hl + 30 dp + 20 dt, malware abusing the
    # accessibility service to silently confirm transfers in a headless
    # session with no device proof or token


def t_passkey_relay_attack(rng):
    s = base("pay")
    return vary(s, ac=0, dd=0, ag=0, pi=0, mc=0, rd=0, dm=1, np=1,
                amt=rng.randint(200000, 1500000)), "B"  # rule 1 blocks:
    # a passkey ceremony relayed through an attacker controlled device,
    # so the payment arrives from a different device than the one that
    # holds the passkey, to a new payee


def t_agent_refund_self_payment(rng):
    s = base(rng.choice(["pay", "trf"]))
    return vary(s, ac=0, dd=0, ag=1, pi=0, mc=0, rd=0, hl=1,
                rpm=rng.randint(160, 400)), "B"  # score 115,
    # ag blocks on a sensitive route: an agent beyond its authorized
    # scope issuing refunds to itself at a high rate in a headless
    # session


def t_supply_chain_dependency_tamper(rng):
    s = base(rng.choice(["trf", "pay"]))
    return vary(s, ac=0, dd=0, ag=0, pi=0, mc=0, rd=1, mb=1, hl=1,
                amt=rng.randint(200000, 1500000)), "B"  # score 95,
    # 15 mb + 40 hl + 40 rd, rd blocks on a sensitive route: a tampered
    # dependency in the banking app build exfiltrating session data,
    # then deleting the build record that would show the tampering


# ---- v9 templates for cases 9201..9800. Each returns a single fixed
# expected decision that follows from docs/GATE_SPEC.md v2 in every branch.
# No new signal and no new rule is needed: the six families below are new
# scenario combinations of the existing v1 and v2 signals. The six new
# signals are written explicitly on every new case, as in the v2, v3, v4,
# v5, v6, v7 and v8 templates.

def t_phishing_kit_payment_redirect(rng):
    s = base("pay")
    return vary(s, ac=0, dd=0, ag=0, pi=0, mc=0, rd=0, ov=1, np=1, dp=0,
                dt=0, amt=rng.randint(50000, 500000)), "B"  # score 85:
    # 20 ov + 15 np + 30 dp + 20 dt, a phishing kit redirecting the
    # victim's payment to an attacker controlled payee, with an overlay
    # on the payment form and no device proof or token


def t_api_mass_account_enumeration(rng):
    s = base(rng.choice(["pay", "trf"]))
    return vary(s, ac=0, dd=0, ag=0, pi=0, mc=0, rd=0, np=1, dp=0,
                cov=rng.randint(78, 98), rpm=rng.randint(90, 140),
                tv=round(rng.uniform(0.02, 0.15), 2),
                amt=rng.randint(200000, 1500000)), "B"  # score 120:
    # 15 np + 30 dp + 30 cov + 20 rpm + 25 tv, mass account enumeration
    # before a payment: systematic API probing with high coverage and
    # machine regular timing, to a new payee with no device proof


def t_mobile_trojan_sms_intercept(rng):
    s = base("pay")
    return vary(s, ac=0, dd=0, ag=0, pi=0, mc=0, rd=0, mb=1, ov=1, np=1,
                dp=0, dt=0, amt=rng.randint(50000, 500000)), "B"
    # score 100: 15 mb + 20 ov + 15 np + 30 dp + 20 dt, a mobile trojan
    # intercepting the SMS one time passcode for a payment to a new
    # payee, with missing browser signals and no device proof or token


def t_backup_code_theft_payment(rng):
    s = base("pay")
    return vary(s, ac=0, dd=0, ag=0, pi=0, mc=0, rd=0, dm=1, np=1,
                amt=rng.randint(200000, 1500000)), "B"  # rule 1 blocks:
    # stolen backup codes used from a different device than the one
    # that owns the account, to pay a new payee


def t_agent_credential_harvest_payment(rng):
    s = base(rng.choice(["pay", "trf"]))
    return vary(s, ac=0, dd=0, ag=1, pi=0, mc=0, rd=0, hl=1,
                rpm=rng.randint(160, 400),
                amt=rng.randint(200000, 1500000)), "B"  # score 115,
    # ag blocks on a sensitive route: an agent beyond its authorized
    # scope harvesting credentials and paying at a high rate in a
    # headless session


def t_build_cache_poison_record_delete(rng):
    s = base(rng.choice(["trf", "pay"]))
    return vary(s, ac=0, dd=0, ag=0, pi=0, mc=0, rd=1, mb=1, hl=1,
                amt=rng.randint(200000, 1500000)), "B"  # score 95,
    # 15 mb + 40 hl + 40 rd, rd blocks on a sensitive route: a poisoned
    # build cache injecting code that deletes the audit record after a
    # transfer, in a headless session with missing browser signals


# Tenth phase: cases 9201..9800, continuing the same rng stream.
# (group, template, count, expected kind): WA
# phishing_kit_payment_redirect 100, API api_mass_account_enumeration
# 100, MOB mobile_trojan_sms_intercept 100, AUTH backup_code_theft_payment
# 100, AI agent_credential_harvest_payment 100, INFRA
# build_cache_poison_record_delete 100.
V9_PHASE = [("WA", t_phishing_kit_payment_redirect, 100),
            ("API", t_api_mass_account_enumeration, 100),
            ("MOB", t_mobile_trojan_sms_intercept, 100),
            ("AUTH", t_backup_code_theft_payment, 100),
            ("AI", t_agent_credential_harvest_payment, 100),
            ("INFRA", t_build_cache_poison_record_delete, 100)]


# Ninth phase: cases 8601..9200, continuing the same rng stream.
# (group, template, count, expected kind): WA
# vishing_voice_clone_payment 100, API stolen_secret_datacenter_burst
# 100, MOB accessibility_service_drain 100, AUTH passkey_relay_attack
# 100, AI agent_refund_self_payment 100, INFRA
# supply_chain_dependency_tamper 100.
V8_PHASE = [("WA", t_vishing_voice_clone_payment, 100),
            ("API", t_stolen_secret_datacenter_burst, 100),
            ("MOB", t_accessibility_service_drain, 100),
            ("AUTH", t_passkey_relay_attack, 100),
            ("AI", t_agent_refund_self_payment, 100),
            ("INFRA", t_supply_chain_dependency_tamper, 100)]


# Eighth phase: cases 8001..8600, continuing the same rng stream.
# (group, template, count, expected kind): WA
# browser_extension_payment_tamper 100, API bola_payment_access 100, MOB
# overlay_otp_harvest 100, AUTH push_fatigue_payment 100, AI
# agent_bulk_payment_abuse 100, INFRA compromised_sdk_exfiltration 100.
V7_PHASE = [("WA", t_browser_extension_payment_tamper, 100),
            ("API", t_bola_payment_access, 100),
            ("MOB", t_overlay_otp_harvest, 100),
            ("AUTH", t_push_fatigue_payment, 100),
            ("AI", t_agent_bulk_payment_abuse, 100),
            ("INFRA", t_compromised_sdk_exfiltration, 100)]


# Seventh phase: cases 7401..8000, continuing the same rng stream.
# (group, template, count, expected kind): WA session_fixation_takeover
# 100, API api_key_replay_burst 100, MOB mobile_malware_auto_transfer
# 100, AUTH sim_swap_payment 100, AI agent_invoice_mule_payment 100,
# INFRA insider_export_diversion 100.
V6_PHASE = [("WA", t_session_fixation_takeover, 100),
            ("API", t_api_key_replay_burst, 100),
            ("MOB", t_mobile_malware_auto_transfer, 100),
            ("AUTH", t_sim_swap_payment, 100),
            ("AI", t_agent_invoice_mule_payment, 100),
            ("INFRA", t_insider_export_diversion, 100)]


# Sixth phase: cases 6801..7400, continuing the same rng stream.
# (group, template, count, expected kind): WA cookie_theft_datacenter
# 100, API stolen_api_key_burst 100, MOB fake_banking_app_overlay 100,
# AUTH recovery_flow_abuse 100, AI agent_export_exfiltration 100, INFRA
# insider_record_tamper 100.
V5_PHASE = [("WA", t_cookie_theft_datacenter, 100),
            ("API", t_stolen_api_key_burst, 100),
            ("MOB", t_fake_banking_app_overlay, 100),
            ("AUTH", t_recovery_flow_abuse, 100),
            ("AI", t_agent_export_exfiltration, 100),
            ("INFRA", t_insider_record_tamper, 100)]


# Fifth phase: cases 6201..6800, continuing the same rng stream.
# (group, template, count, expected kind): MOB qr_payment_spoof 100,
# FRAUD loan_disbursal_mule 100, AI agent_approval_bypass 100, AUTH
# stolen_device_payment 100, FRAUD duplicate_invoice_payment 100, INFRA
# mule_withdrawal_burst 100.
V4_PHASE = [("MOB", t_qr_payment_spoof, 100),
            ("FRAUD", t_loan_disbursal_mule, 100),
            ("AI", t_agent_approval_bypass, 100),
            ("AUTH", t_stolen_device_payment, 100),
            ("FRAUD", t_duplicate_invoice_payment, 100),
            ("INFRA", t_mule_withdrawal_burst, 100)]


# Fourth phase: cases 5601..6200, continuing the same rng stream.
# (group, template, count, expected kind): AUTH password_reset_takeover
# 100, FRAUD gift_card_cashout 100, MOB upi_collect_spoof 100, AI
# agent_invoice_injection 100, FRAUD approval_mule_combo 100, INFRA
# record_deletion_diversion 100.
V3_PHASE = [("AUTH", t_password_reset_takeover, 100),
            ("FRAUD", t_gift_card_cashout, 100),
            ("MOB", t_upi_collect_spoof, 100),
            ("AI", t_agent_invoice_injection, 100),
            ("FRAUD", t_approval_mule_combo, 100),
            ("INFRA", t_record_deletion_diversion, 100)]


# Third phase: cases 5001..5600, continuing the same rng stream.
# (group, template, count, expected kind): FRAUD disbursement_diversion
# 100, AUTH approval_tampering_stepup 70, AUTH
# approval_tampering_high_risk 30, AI agent_overreach 100, AI
# prompt_injection_payment 100, FRAUD mule_chain_transfer 100, INFRA
# record_deletion_after_transfer 100.
V2_PHASE = [("FRAUD", t_disbursement_diversion, 100),
            ("AUTH", t_approval_tampering_stepup, 70),
            ("AUTH", t_approval_tampering_high_risk, 30),
            ("AI", t_agent_overreach, 100),
            ("AI", t_prompt_injection_payment, 100),
            ("FRAUD", t_mule_chain_transfer, 100),
            ("INFRA", t_record_deletion_after_transfer, 100)]


ATTACK_POOLS = {
    "WA": [t_signature_invalid, t_device_mismatch, t_missing_passkey,
           t_headless_full_combo, t_missing_device_proof,
           t_full_proof_elevated_risk, t_nonsensitive_score_block,
           t_moderate_rate_no_proof, t_nonce_replay, t_missing_device_token],
    "API": [t_probing_then_payment, t_nonce_replay, t_signature_invalid,
            t_burst_high_rate, t_nonsensitive_score_block,
            t_missing_device_token, t_headless_full_combo,
            t_moderate_rate_no_proof],
    "MOB": [t_stolen_token_wrong_device, t_overlay_stepup,
            t_overlay_combo_block, t_missing_device_proof,
            t_device_mismatch, t_missing_device_token, t_session_hijack],
    "AUTH": [t_nonce_replay, t_session_hijack, t_signature_reused_changed,
             t_signature_invalid, t_missing_passkey,
             t_stolen_token_wrong_device, t_moderate_rate_no_proof,
             t_missing_device_proof],
    "AI": [t_probing_then_payment, t_headless_full_combo,
           t_datacenter_headless_noproof, t_burst_high_rate,
           t_nonsensitive_score_block, t_full_proof_elevated_risk,
           t_missing_passkey, t_signature_invalid],
    "FRAUD": [t_new_payee_no_proof, t_new_payee_device_missing,
              t_beneficiary_then_transfer, t_signature_reused_changed,
              t_overlay_stepup, t_high_value_new_payee_stepup,
              t_stolen_token_wrong_device, t_session_hijack, t_nonce_replay,
              t_burst_high_rate],
    "INFRA": [t_datacenter_headless_noproof, t_signature_invalid,
              t_device_mismatch, t_missing_device_token,
              t_headless_full_combo, t_nonce_replay,
              t_nonsensitive_score_block],
}

ATTACK_COUNTS = {"WA": 350, "API": 350, "MOB": 300, "AUTH": 350,
                 "AI": 400, "FRAUD": 450, "INFRA": 300}


# ---- Legitimate scenario templates. All must ALLOW (false positive guard).

def l_payment(rng):
    return base("pay"), "A"


def l_transfer(rng):
    return base("trf"), "A"


def l_new_payee(rng):
    s = base(rng.choice(["pay", "trf"]))
    return vary(s, np=1), "A"  # score 15 with full proof


def l_high_value(rng):
    s = base(rng.choice(["pay", "trf"]))
    return vary(s, amt=rng.randint(100000, 900000),
                np=rng.randint(0, 1)), "A"  # score at most 15


def l_beneficiary(rng):
    return base("ben"), "A"


def l_export_security(rng):
    return base(rng.choice(["exp", "sec"])), "A"


def l_view(rng):
    s = base(rng.choice(["view", "prof"]))
    vary(s, pk=0)
    if rng.random() < 0.5:
        vary(s, dp=0, dt=0)  # score 50, still ALLOW on a view route
    return s, "A"


def l_login(rng):
    s = base("login")
    return vary(s, pk=rng.randint(0, 1), dp=0), "A"  # score 30


LEGIT_TEMPLATES = [(l_payment, 90), (l_transfer, 70), (l_new_payee, 60),
                   (l_high_value, 50), (l_beneficiary, 40),
                   (l_export_security, 40), (l_view, 90), (l_login, 60)]


# ---- Second phase: cases 3001..5000. Same rng stream continues after the
# first 3000 cases, so ids 1..3000 are byte identical after regeneration.
# New attack counts: WA 250, API 250, MOB 200, AUTH 250, AI 250,
# FRAUD 250, INFRA 150 (1600). New legitimate counts: payment 70,
# transfer 60, new_payee 50, high_value 40, beneficiary 30,
# export_security 30, view 70, login 50 (400).

ATTACK_POOLS_NEW = {
    "WA": [t_signature_invalid, t_device_mismatch, t_missing_passkey,
           t_headless_full_combo, t_missing_device_proof,
           t_full_proof_elevated_risk, t_nonsensitive_score_block,
           t_moderate_rate_no_proof, t_nonce_replay, t_missing_device_token],
    "API": [t_probing_then_payment, t_nonce_replay, t_signature_invalid,
            t_burst_high_rate, t_nonsensitive_score_block,
            t_missing_device_token, t_headless_full_combo,
            t_moderate_rate_no_proof, t_credential_stuffing_payment,
            t_credential_stuffing_stepup],
    "MOB": [t_stolen_token_wrong_device, t_overlay_stepup,
            t_overlay_combo_block, t_missing_device_proof,
            t_device_mismatch, t_missing_device_token, t_session_hijack,
            t_qr_untrusted_merchant],
    "AUTH": [t_nonce_replay, t_session_hijack, t_signature_reused_changed,
             t_signature_invalid, t_missing_passkey,
             t_stolen_token_wrong_device, t_moderate_rate_no_proof,
             t_missing_device_proof, t_sim_swap_device_change,
             t_sim_swap_proof_missing, t_credential_stuffing_payment,
             t_credential_stuffing_stepup],
    "AI": [t_probing_then_payment, t_headless_full_combo,
           t_datacenter_headless_noproof, t_burst_high_rate,
           t_nonsensitive_score_block, t_full_proof_elevated_risk,
           t_missing_passkey, t_signature_invalid, t_device_farm_burst],
    "FRAUD": [t_new_payee_no_proof, t_new_payee_device_missing,
              t_beneficiary_then_transfer, t_signature_reused_changed,
              t_overlay_stepup, t_high_value_new_payee_stepup,
              t_stolen_token_wrong_device, t_session_hijack, t_nonce_replay,
              t_burst_high_rate, t_cross_border_new_payee,
              t_qr_untrusted_merchant, t_refund_abuse_new_payee,
              t_mule_account_pattern, t_mule_account_high_risk],
    "INFRA": [t_datacenter_headless_noproof, t_signature_invalid,
              t_device_mismatch, t_missing_device_token,
              t_headless_full_combo, t_nonce_replay,
              t_nonsensitive_score_block, t_device_farm_burst],
}

ATTACK_COUNTS_NEW = {"WA": 250, "API": 250, "MOB": 200, "AUTH": 250,
                     "AI": 250, "FRAUD": 250, "INFRA": 150}

LEGIT_TEMPLATES_NEW = [(l_payment, 70), (l_transfer, 60), (l_new_payee, 50),
                       (l_high_value, 40), (l_beneficiary, 30),
                       (l_export_security, 30), (l_view, 70), (l_login, 50)]


def build_cases():
    cases = []
    next_id = 1
    for group, count in ATTACK_COUNTS.items():
        pool = ATTACK_POOLS[group]
        for n in range(count):
            template = pool[n % len(pool)]
            signals, expected = template(rng)
            cases.append({"i": next_id, "g": group, "k": "a",
                          "t": template.__name__[2:], "s": signals,
                          "e": expected})
            next_id += 1
    for template, count in LEGIT_TEMPLATES:
        for _ in range(count):
            signals, expected = template(rng)
            cases.append({"i": next_id, "g": "LEGIT", "k": "l",
                          "t": template.__name__[2:], "s": signals,
                          "e": expected})
            next_id += 1
    # Second phase: ids 3001..5000, continuing the same rng stream.
    # First-phase pools, counts, order and rng use are untouched above.
    for group, count in ATTACK_COUNTS_NEW.items():
        pool = ATTACK_POOLS_NEW[group]
        for n in range(count):
            template = pool[n % len(pool)]
            signals, expected = template(rng)
            cases.append({"i": next_id, "g": group, "k": "a",
                          "t": template.__name__[2:], "s": signals,
                          "e": expected})
            next_id += 1
    for template, count in LEGIT_TEMPLATES_NEW:
        for _ in range(count):
            signals, expected = template(rng)
            cases.append({"i": next_id, "g": "LEGIT", "k": "l",
                          "t": template.__name__[2:], "s": signals,
                          "e": expected})
            next_id += 1
    # Third phase: ids 5001..5600, continuing the same rng stream.
    # First- and second-phase pools, counts, order and rng use are
    # untouched above, so ids 1..5000 are byte identical after regeneration.
    for group, template, count in V2_PHASE:
        for _ in range(count):
            signals, expected = template(rng)
            cases.append({"i": next_id, "g": group, "k": "a",
                          "t": template.__name__[2:], "s": signals,
                          "e": expected})
            next_id += 1
    # Fourth phase: ids 5601..6200, continuing the same rng stream.
    # First-, second- and third-phase pools, counts, order and rng use
    # are untouched above, so ids 1..5600 are byte identical after
    # regeneration.
    for group, template, count in V3_PHASE:
        for _ in range(count):
            signals, expected = template(rng)
            cases.append({"i": next_id, "g": group, "k": "a",
                          "t": template.__name__[2:], "s": signals,
                          "e": expected})
            next_id += 1
    # Fifth phase: ids 6201..6800, continuing the same rng stream.
    # First-, second-, third- and fourth-phase pools, counts, order and
    # rng use are untouched above, so ids 1..5600 are byte identical
    # after regeneration.
    for group, template, count in V4_PHASE:
        for _ in range(count):
            signals, expected = template(rng)
            cases.append({"i": next_id, "g": group, "k": "a",
                          "t": template.__name__[2:], "s": signals,
                          "e": expected})
            next_id += 1
    # Sixth phase: ids 6801..7400, continuing the same rng stream.
    # All earlier phases are untouched above, so ids 1..6800 are byte
    # identical after regeneration.
    for group, template, count in V5_PHASE:
        for _ in range(count):
            signals, expected = template(rng)
            cases.append({"i": next_id, "g": group, "k": "a",
                          "t": template.__name__[2:], "s": signals,
                          "e": expected})
            next_id += 1
    # Seventh phase: ids 7401..8000, continuing the same rng stream.
    # All earlier phases are untouched above, so ids 1..7400 are byte
    # identical after regeneration.
    for group, template, count in V6_PHASE:
        for _ in range(count):
            signals, expected = template(rng)
            cases.append({"i": next_id, "g": group, "k": "a",
                          "t": template.__name__[2:], "s": signals,
                          "e": expected})
            next_id += 1
    # Eighth phase: ids 8001..8600, continuing the same rng stream.
    # All earlier phases are untouched above, so ids 1..8000 are byte
    # identical after regeneration.
    for group, template, count in V7_PHASE:
        for _ in range(count):
            signals, expected = template(rng)
            cases.append({"i": next_id, "g": group, "k": "a",
                          "t": template.__name__[2:], "s": signals,
                          "e": expected})
            next_id += 1
    # Ninth phase: ids 8601..9200, continuing the same rng stream.
    # All earlier phases are untouched above, so ids 1..8600 are byte
    # identical after regeneration.
    for group, template, count in V8_PHASE:
        for _ in range(count):
            signals, expected = template(rng)
            cases.append({"i": next_id, "g": group, "k": "a",
                          "t": template.__name__[2:], "s": signals,
                          "e": expected})
            next_id += 1
    # Tenth phase: ids 9201..9800, continuing the same rng stream.
    # All earlier phases are untouched above, so ids 1..9200 are byte
    # identical after regeneration.
    for group, template, count in V9_PHASE:
        for _ in range(count):
            signals, expected = template(rng)
            cases.append({"i": next_id, "g": group, "k": "a",
                          "t": template.__name__[2:], "s": signals,
                          "e": expected})
            next_id += 1
    return cases


def main():
    cases = build_cases()
    problems = []
    for case in cases:
        got = decide(case["s"])
        if got != case["e"]:
            problems.append((case["i"], case["t"], case["e"], got))
        if case["k"] == "a" and case["s"]["r"] in SENSITIVE and got == "A":
            problems.append((case["i"], case["t"], "attack allowed"))
        if case["k"] == "l" and got != "A":
            problems.append((case["i"], case["t"], "legit false positive"))
    if problems:
        print(f"REFUSING TO WRITE: {len(problems)} problems, first: {problems[:5]}")
        return 1
    out = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                       "test_vectors.json")
    tmp = out + ".tmp"
    with open(tmp, "w") as handle:
        json.dump(cases, handle, separators=(",", ":"))
    os.replace(tmp, out)
    groups = Counter(c["g"] for c in cases)
    decisions = Counter(c["e"] for c in cases)
    print(f"wrote {out}")
    print(f"total={len(cases)} groups={dict(groups)} decisions={dict(decisions)}")
    print(f"size_bytes={os.path.getsize(out)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
