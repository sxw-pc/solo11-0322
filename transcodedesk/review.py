"""Apply independent loss budgets and require replayable reverse evidence for high risks.

Independent re-measurement: a high-risk case may cite a recorder's admitted
completion.  The effective boundary is the real observation persisted in the
recorder's own custody ledger and admitted by the desk (evidence.remeasure_admit),
never the delivered file or its registration timestamps by themselves.  A
completion that reaches the desk after the duty officer closed the round is
still admissible when the capture was truly persisted; a case whose recorder
only prepared the result stays held.  Each verdict keeps the request and seal
so the exact observation can be replayed; a later revocation only holds
future cases.
"""
from fractions import Fraction
import json

from .codec import make, profile_for
from .evidence import DESK_TABLES, binding, create_tables
from .model import canonical, check, choice, digest, fields, integer, row, text
from .wire import EPOCH_LIMIT, RISK, external_loss, rational


def policy(db, data):
    fields(data, ("policy", "actor", "reviewer", "pressure_max_pa", "time_max_us", "enum_max", "direction", "roundtrip"),
           ("profile",))
    policy, actor, reviewer = (text(data[key], key) for key in ("policy", "actor", "reviewer"))
    check(actor != reviewer, "independent_reviewer_required")
    pressure = rational(data["pressure_max_pa"], "pressure_max_pa")
    check(pressure >= 0, "invalid_pressure_budget")
    time = integer(data["time_max_us"], "time_max_us", 0, EPOCH_LIMIT)
    enum = integer(data["enum_max"], "enum_max", 0, 99)
    direction = choice(data["direction"], "direction", ("any", "no_under", "no_over"))
    roundtrip = choice(data["roundtrip"], "roundtrip", ("native", "witness_allowed"))
    profile = text(data["profile"], "profile") if "profile" in data else None
    added = db.execute("INSERT OR IGNORE INTO policies VALUES(?,?,?,?,?,?,?,?,?)",
                       (policy, actor, reviewer, str(pressure), time, enum, direction, roundtrip, profile))
    check(added.rowcount == 1, "review_policy_exists")
    return {"decision": "review_policy_installed", "policy": policy}


def filing(db, data, field):
    fields(data, ("case", "policy", "actor", field), ("risk", "observations") if field == "report" else ())
    case, policy, actor = (text(data[key], key) for key in ("case", "policy", "actor"))
    agreement = row(db, "SELECT * FROM policies WHERE id=?", (policy,), "unknown_policy")
    check(agreement["owner"] == actor, "filing_authority_required")
    return case, agreement


def stage(db, case, policy, transcode, external, risk, losses):
    inserted = db.execute("INSERT OR IGNORE INTO review_cases VALUES(?,?,?,?,?,'pending')",
                          (case, policy["id"], transcode, external, risk))
    check(inserted.rowcount == 1, "review_case_exists")
    db.executemany("INSERT INTO assessment_axes VALUES(?,?,?,?,?)", ((case, axis, fact["signed_error"], fact["magnitude"], fact["unit"])
                   for axis, fact in losses.items()))
    return {"decision": "review_opened", "case": case, "risk": risk}


def file(db, data):
    case, policy = filing(db, data, "transcode")
    job = text(data["transcode"], "transcode")
    transcode = row(db, "SELECT * FROM transcodes WHERE id=?", (job,), "unknown_transcode")
    check(policy["profile"] in (None, transcode["profile"]), "review_profile_mismatch")
    losses = {r["axis"]: dict(r) for r in db.execute("SELECT * FROM loss_axes WHERE transcode=?", (job,))}
    return stage(db, case, policy, job, None, transcode["risk"], losses)


def external(db, data):
    case, policy = filing(db, data, "report")
    report = text(data["report"], "report")
    check("observations" in data and "risk" in data, "incomplete_external_report")
    risk = choice(data["risk"], "risk", RISK)
    check(policy["profile"] is None, "external_profile_unverified")
    return stage(db, case, policy, None, report, risk, external_loss(data["observations"]))


def breaches(policy, losses):
    limits = {"pressure": Fraction(policy["pressure_max"]), "time": policy["time_max"], "enum": policy["enum_max"]}
    exceeded = [axis for axis, limit in limits.items() if Fraction(losses[axis]["magnitude"]) > limit]
    signed = Fraction(losses["pressure"]["signed_error"])
    if ((signed < 0 and policy["direction"] == "no_under") or (signed > 0 and policy["direction"] == "no_over")):
        exceeded.append("pressure_direction")
    return exceeded


def high_risk(db, case, policy, witness, remeasurement):
    if case["transcode"] is None:
        return "review_rejected", {"reason": "external_roundtrip_unavailable"}, None
    job = row(db, "SELECT * FROM transcodes WHERE id=?", (case["transcode"],))
    if job["native_exact"]:
        reverse = json.loads(job["native_reverse"])
        profile = profile_for(db, job["profile"])
        encoded, _, _ = make(db, profile, reverse)
        check(digest(reverse) == job["original_hash"] and digest(encoded) == job["encoded_hash"], "native_roundtrip_inconsistent")
        return "review_accepted", {"mode": "native_roundtrip", "encoded": encoded, "reconstructed_hash": digest(reverse)}, None
    if policy["roundtrip"] == "native":
        return "review_rejected", {"reason": "native_roundtrip_required"}, None
    if witness is not None:
        profile = profile_for(db, job["profile"])
        pair, reason = binding(db, witness, job, policy["reviewer"], policy["owner"], profile["owner"])
        if pair is None:
            return "review_held", {"reason": reason}, None
        original, expected, seal = pair
        encoded, _, measured = make(db, profile, original)
        recorded = {r["axis"]: {name: r[name] for name in ("signed_error", "magnitude", "unit")}
                    for r in db.execute("SELECT * FROM assessment_axes WHERE review_case=?", (case["id"],))}
        check(encoded == expected and measured == recorded, "witness_roundtrip_inconsistent")
        return "review_accepted", {"mode": "witness_roundtrip", "encoded": encoded,
                                    "reconstructed_hash": digest(original), "seal": seal}, (witness,seal)
    if remeasurement is not None:
        return remeasure_roundtrip(db, case, job, policy, remeasurement)
    return "review_held", {"reason": "witness_required"}, None


def remeasure_roundtrip(db, case, job, policy, request):
    create_tables(db, DESK_TABLES)
    admission = db.execute("SELECT * FROM remeasure_admissions WHERE request=?", (request,)).fetchone()
    if admission is None:
        noticed = db.execute("SELECT 1 FROM remeasure_notices WHERE request=?", (request,)).fetchone()
        return "review_held", {"reason": "remeasurement_pending" if noticed else "remeasurement_unknown"}, None
    if db.execute("SELECT 1 FROM remeasure_revocations WHERE request=?", (request,)).fetchone() is not None:
        return "review_held", {"reason": "remeasurement_revoked"}, None
    profile = profile_for(db, job["profile"])
    if admission["instrument"] in (policy["owner"], policy["reviewer"], profile["owner"]):
        return "review_held", {"reason": "remeasurement_authority_missing"}, None
    if admission["subject"] != job["id"] or admission["profile"] != job["profile"]:
        return "review_held", {"reason": "remeasurement_binding_mismatch"}, None
    original, received = json.loads(admission["original"]), json.loads(admission["encoded"])
    encoded, _, measured = make(db, profile, original)
    recorded = {r["axis"]: {name: r[name] for name in ("signed_error", "magnitude", "unit")}
                for r in db.execute("SELECT * FROM assessment_axes WHERE review_case=?", (case["id"],))}
    check(digest(original) == job["original_hash"] and digest(received) == job["encoded_hash"]
          and encoded == received and measured == recorded, "remeasurement_roundtrip_inconsistent")
    return "review_accepted", {"mode": "remeasurement_roundtrip", "encoded": encoded,
                               "reconstructed_hash": digest(original), "seal": admission["seal"],
                               "request": request, "instrument": admission["instrument"]}, (None, admission["seal"])


def decide(db, data):
    fields(data, ("case", "actor"), ("witness", "remeasurement"))
    name, actor = (text(data[key], key) for key in ("case", "actor"))
    witness = text(data["witness"], "witness") if "witness" in data else None
    remeasurement = text(data["remeasurement"], "remeasurement") if "remeasurement" in data else None
    case = row(db, "SELECT * FROM review_cases WHERE id=?", (name,), "unknown_review_case")
    policy = row(db, "SELECT * FROM policies WHERE id=?", (case["policy"],))
    check(policy["reviewer"] == actor, "review_authority_required")
    check(case["phase"] in ("pending", "held"), "review_already_final", phase=case["phase"])
    losses = {r["axis"]: r for r in db.execute("SELECT * FROM assessment_axes WHERE review_case=?", (name,))}
    exceeded = breaches(policy, losses)
    proof = None
    if exceeded:
        verdict, detail = "review_rejected", {"reason": "loss_budget_exceeded", "exceeded": exceeded}
    elif case["risk"] == "high":
        verdict, detail, proof = high_risk(db, case, policy, witness, remeasurement)
    else:
        verdict, detail = "review_accepted", {"mode": "bounded_loss"}
    number = db.execute("SELECT COUNT(*)+1 FROM verdicts WHERE review_case=?", (name,)).fetchone()[0]
    used_witness, seal = proof if proof else (None, None)
    db.execute("INSERT INTO verdicts VALUES(?,?,?,?,?,?,?)", (name, number, verdict, actor, used_witness, seal, canonical(detail)))
    db.execute("UPDATE review_cases SET phase=? WHERE id=?", (verdict.removeprefix("review_"), name))
    return {"decision": verdict, "case": name, "assessment": number, **detail}
