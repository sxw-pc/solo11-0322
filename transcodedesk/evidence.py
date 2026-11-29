"""Store independently held witnesses and enforce release and revocation authority.

Independent re-measurement path: a second recorder keeps its own custody
ledger in its own SQLite database and may only hand the desk sealed local
files.  ``remeasure_accept/capture/close/complete/revoke`` run on the
recorder's ledger; ``remeasure_notice/admit/revocation`` run on the
production desk and re-read that custody ledger read-only.  An admission is
therefore always backed by a persisted real capture, never by a prepared
document alone, and a confirmed case can name the exact observation it is
replayed from.  Only monotonic custody facts (a capture exists, a revocation
was recorded) are consulted, so journaled desk decisions replay identically.
"""
from contextlib import closing
import json
import sqlite3

from .model import Refusal, canonical, check, digest, fields, row, text
from .store import connect
from .wire import wire


def vault(db, data):
    fields(data, ("vault", "actor"))
    vault_id, actor = (text(data[key], key) for key in ("vault", "actor"))
    inserted = db.execute("INSERT OR IGNORE INTO vaults VALUES(?,?)", (vault_id, actor))
    check(inserted.rowcount == 1, "vault_exists")
    return {"decision": "vault_registered", "vault": vault_id}


def seal_for(witness, vault, subject, profile, original, encoded):
    return digest([witness, vault, subject, profile, original, encoded])


def capture(db, data):
    fields(data, ("vault", "witness", "actor", "subject", "profile", "original", "encoded"))
    vault_id, witness, actor, subject, profile = (
        text(data[key], key) for key in ("vault", "witness", "actor", "subject", "profile")
    )
    steward = row(db, "SELECT steward FROM vaults WHERE id=?", (vault_id,), "unknown_vault")["steward"]
    check(actor == steward, "custody_authority_required")
    original, encoded = wire(data["original"]), wire(data["encoded"])
    seal = seal_for(witness, vault_id, subject, profile, original, encoded)
    added = db.execute("INSERT OR IGNORE INTO witnesses VALUES(?,?,?,?,?,?,?,NULL)",
                       (witness, vault_id, subject, profile, canonical(original), canonical(encoded), seal))
    check(added.rowcount == 1, "witness_exists")
    return {"decision": "witness_captured", "witness": witness, "seal": seal}


def managed(db, data, additional):
    fields(data, ("witness", "actor", *additional))
    witness_id, actor = (text(data[key], key) for key in ("witness", "actor"))
    witness = row(db, "SELECT w.*, v.steward FROM witnesses w JOIN vaults v ON w.vault=v.id WHERE w.id=?",
                  (witness_id,), "unknown_witness")
    check(witness["steward"] == actor, "custody_authority_required")
    check(witness["revoked_reason"] is None, "witness_already_revoked")
    return witness


def grant(db, data):
    witness = managed(db, data, ("recipient",))
    recipient = text(data["recipient"], "recipient")
    check(recipient != witness["steward"], "independent_recipient_required")
    inserted = db.execute("INSERT OR IGNORE INTO witness_grants VALUES(?,?)", (witness["id"], recipient))
    check(inserted.rowcount == 1, "witness_grant_exists")
    return {"decision": "witness_access_granted", "witness": witness["id"], "recipient": recipient}


def revoke(db, data):
    witness = managed(db, data, ("reason",))
    reason = text(data["reason"], "reason")
    db.execute("UPDATE witnesses SET revoked_reason=? WHERE id=?", (reason, witness["id"]))
    return {"decision": "witness_revoked", "witness": witness["id"], "reason": reason}


def binding(db, witness_id, transcode, reviewer, owner, codec_owner):
    witness = db.execute("""SELECT w.*,v.steward, g.recipient FROM witnesses w JOIN vaults v ON v.id=w.vault
        LEFT JOIN witness_grants g ON g.witness=w.id AND g.recipient=? WHERE w.id=?""", (reviewer,witness_id)).fetchone()
    if witness is None:
        return None, "unknown_witness"
    if witness["revoked_reason"] is not None:
        return None, "revoked_witness"
    if witness["recipient"] is None or witness["steward"] in (owner, reviewer, codec_owner):
        return None, "witness_authority_missing"
    if witness["subject"] != transcode["id"] or witness["profile"] != transcode["profile"]:
        return None, "witness_binding_mismatch"
    original, encoded = json.loads(witness["source"]), json.loads(witness["encoded"])
    if (digest(original) != transcode["original_hash"] or digest(encoded) != transcode["encoded_hash"]
            or witness["seal"] != seal_for(witness_id, witness["vault"], witness["subject"], witness["profile"], original, encoded)):
        return None, "witness_binding_mismatch"
    return (original, encoded, witness["seal"]), None


# --- Independent re-measurement: the recorder's own custody ledger ---------
#
# The recorder (复测仪) persists each real observation in its own SQLite
# database before any completion is reported.  That persisted capture, not
# the delivered file or any registration timestamp, is the physical evidence
# a confirmed case can be replayed from.  Closing a round is an
# administrative marker on the custody side: under the chosen independent
# completion boundary it never blocks a later admission that is backed by a
# truly persisted capture, and it never helps a merely prepared draft.

CUSTODY_TABLES = (
    """CREATE TABLE IF NOT EXISTS remeasure_requests(
        request TEXT PRIMARY KEY, instrument TEXT NOT NULL,
        subject TEXT NOT NULL, profile TEXT NOT NULL,
        captured INTEGER NOT NULL CHECK(captured IN (0,1)), closed_by TEXT)""",
    """CREATE TABLE IF NOT EXISTS remeasure_captures(
        request TEXT PRIMARY KEY REFERENCES remeasure_requests(request),
        original TEXT NOT NULL, encoded TEXT NOT NULL, seal TEXT NOT NULL, revoked_reason TEXT)""",
)

# --- Production desk side: registrations backed by the custody ledger ------

DESK_TABLES = (
    """CREATE TABLE IF NOT EXISTS remeasure_notices(
        request TEXT PRIMARY KEY, instrument TEXT NOT NULL,
        subject TEXT NOT NULL, profile TEXT NOT NULL)""",
    """CREATE TABLE IF NOT EXISTS remeasure_admissions(
        request TEXT PRIMARY KEY, instrument TEXT NOT NULL,
        subject TEXT NOT NULL, profile TEXT NOT NULL,
        original TEXT NOT NULL, encoded TEXT NOT NULL, seal TEXT NOT NULL)""",
    """CREATE TABLE IF NOT EXISTS remeasure_revocations(
        request TEXT PRIMARY KEY, reason TEXT NOT NULL)""",
)


def create_tables(db, statements):
    for statement in statements:
        db.execute(statement)


def remeasure_seal(request, instrument, subject, profile, original, encoded):
    return digest(["remeasurement", request, instrument, subject, profile, original, encoded])


def remeasure_accept(db, data):
    fields(data, ("request", "instrument", "subject", "profile"))
    create_tables(db, CUSTODY_TABLES)
    request, instrument, subject, profile = (
        text(data[key], key) for key in ("request", "instrument", "subject", "profile"))
    added = db.execute("INSERT OR IGNORE INTO remeasure_requests VALUES(?,?,?,?,0,NULL)",
                       (request, instrument, subject, profile))
    check(added.rowcount == 1, "remeasurement_exists")
    notice = {"request": request, "instrument": instrument, "subject": subject, "profile": profile}
    return {"decision": "remeasurement_accepted", "request": request, "notice": notice}


def remeasure_capture(db, data):
    fields(data, ("request", "actor", "original", "encoded"))
    create_tables(db, CUSTODY_TABLES)
    request, actor = (text(data[key], key) for key in ("request", "actor"))
    accepted = row(db, "SELECT * FROM remeasure_requests WHERE request=?", (request,), "unknown_remeasurement")
    check(actor == accepted["instrument"], "remeasurement_authority_required")
    original, encoded = wire(data["original"]), wire(data["encoded"])
    seal = remeasure_seal(request, accepted["instrument"], accepted["subject"], accepted["profile"], original, encoded)
    added = db.execute("INSERT OR IGNORE INTO remeasure_captures VALUES(?,?,?,?,NULL)",
                       (request, canonical(original), canonical(encoded), seal))
    check(added.rowcount == 1, "remeasurement_capture_exists")
    db.execute("UPDATE remeasure_requests SET captured=1 WHERE request=?", (request,))
    return {"decision": "remeasurement_captured", "request": request, "seal": seal}


def remeasure_close(db, data):
    fields(data, ("request", "actor"))
    create_tables(db, CUSTODY_TABLES)
    request, actor = (text(data[key], key) for key in ("request", "actor"))
    accepted = row(db, "SELECT * FROM remeasure_requests WHERE request=?", (request,), "unknown_remeasurement")
    check(actor != accepted["instrument"], "remeasurement_closer_independent")
    check(accepted["closed_by"] is None, "remeasurement_closed")
    db.execute("UPDATE remeasure_requests SET closed_by=? WHERE request=?", (actor, request))
    return {"decision": "remeasurement_closed", "request": request, "captured": bool(accepted["captured"])}


def remeasure_complete(db, data):
    fields(data, ("request", "actor"))
    create_tables(db, CUSTODY_TABLES)
    request, actor = (text(data[key], key) for key in ("request", "actor"))
    accepted = row(db, "SELECT * FROM remeasure_requests WHERE request=?", (request,), "unknown_remeasurement")
    check(actor == accepted["instrument"], "remeasurement_authority_required")
    capture = row(db, "SELECT * FROM remeasure_captures WHERE request=?", (request,), "remeasurement_not_captured")
    check(capture["revoked_reason"] is None, "remeasurement_revoked")
    delivery = {"request": request, "instrument": accepted["instrument"], "subject": accepted["subject"],
                "profile": accepted["profile"], "original": json.loads(capture["original"]),
                "encoded": json.loads(capture["encoded"]), "seal": capture["seal"]}
    return {"decision": "remeasurement_completed", "request": request,
            "closed": accepted["closed_by"] is not None, "delivery": delivery}


def remeasure_revoke(db, data):
    fields(data, ("request", "actor", "reason"))
    create_tables(db, CUSTODY_TABLES)
    request, actor, reason = (text(data[key], key) for key in ("request", "actor", "reason"))
    accepted = row(db, "SELECT * FROM remeasure_requests WHERE request=?", (request,), "unknown_remeasurement")
    check(actor == accepted["instrument"], "remeasurement_authority_required")
    capture = row(db, "SELECT * FROM remeasure_captures WHERE request=?", (request,), "remeasurement_not_captured")
    check(capture["revoked_reason"] is None, "remeasurement_already_revoked")
    db.execute("UPDATE remeasure_captures SET revoked_reason=? WHERE request=?", (reason, request))
    revocation = {"request": request, "reason": reason, "seal": capture["seal"]}
    return {"decision": "remeasurement_revoked", "request": request, "reason": reason, "revocation": revocation}


def remeasure_status(db, request):
    """Read back one request from a custody ledger: current state or revoked history."""
    accepted = row(db, "SELECT * FROM remeasure_requests WHERE request=?", (request,), "unknown_remeasurement")
    capture = db.execute("SELECT * FROM remeasure_captures WHERE request=?", (request,)).fetchone()
    status = {"request": request, "instrument": accepted["instrument"], "subject": accepted["subject"],
              "profile": accepted["profile"], "captured": bool(accepted["captured"]),
              "closed_by": accepted["closed_by"], "revoked_reason": None}
    if capture is not None:
        status.update(original=json.loads(capture["original"]), encoded=json.loads(capture["encoded"]),
                      seal=capture["seal"], revoked_reason=capture["revoked_reason"])
    return status


def custody_row(path, sql, args, missing):
    try:
        with closing(connect(path, read_only=True)) as custody:
            found = custody.execute(sql, args).fetchone()
    except (OSError, sqlite3.Error) as error:
        raise Refusal("custody_unavailable", custody=path) from error
    check(found is not None, missing)
    return found


def remeasure_notice(db, data):
    fields(data, ("notice", "custody"))
    create_tables(db, DESK_TABLES)
    custody = text(data["custody"], "custody", 200)
    notice = data["notice"]
    fields(notice, ("request", "instrument", "subject", "profile"))
    request, instrument, subject, profile = (
        text(notice[key], key) for key in ("request", "instrument", "subject", "profile"))
    accepted = custody_row(custody, "SELECT instrument,subject,profile FROM remeasure_requests WHERE request=?",
                           (request,), "custody_request_missing")
    check([instrument, subject, profile] == [accepted["instrument"], accepted["subject"], accepted["profile"]],
          "custody_notice_mismatch")
    added = db.execute("INSERT OR IGNORE INTO remeasure_notices VALUES(?,?,?,?)",
                       (request, instrument, subject, profile))
    check(added.rowcount == 1, "remeasurement_notice_exists")
    return {"decision": "remeasurement_notice_registered", "request": request}


def remeasure_admit(db, data):
    fields(data, ("delivery", "custody"))
    create_tables(db, DESK_TABLES)
    custody = text(data["custody"], "custody", 200)
    delivery = data["delivery"]
    fields(delivery, ("request", "instrument", "subject", "profile", "original", "encoded", "seal"))
    request, instrument, subject, profile, seal = (
        text(delivery[key], key) for key in ("request", "instrument", "subject", "profile", "seal"))
    original, encoded = wire(delivery["original"]), wire(delivery["encoded"])
    check(seal == remeasure_seal(request, instrument, subject, profile, original, encoded),
          "remeasurement_seal_mismatch")
    check(db.execute("SELECT 1 FROM remeasure_notices WHERE request=?", (request,)).fetchone() is not None,
          "remeasurement_notice_missing")
    persisted = custody_row(custody, """SELECT c.original,c.encoded,c.seal,r.instrument,r.subject,r.profile
        FROM remeasure_captures c JOIN remeasure_requests r ON r.request=c.request WHERE c.request=?""",
        (request,), "custody_capture_missing")
    check([canonical(original), canonical(encoded), seal, instrument, subject, profile]
          == [persisted["original"], persisted["encoded"], persisted["seal"],
              persisted["instrument"], persisted["subject"], persisted["profile"]],
          "custody_capture_mismatch")
    added = db.execute("INSERT OR IGNORE INTO remeasure_admissions VALUES(?,?,?,?,?,?,?)",
                       (request, instrument, subject, profile, canonical(original), canonical(encoded), seal))
    check(added.rowcount == 1, "remeasurement_admission_exists")
    return {"decision": "remeasurement_admitted", "request": request, "seal": seal}


def remeasure_revocation(db, data):
    fields(data, ("revocation", "custody"))
    create_tables(db, DESK_TABLES)
    custody = text(data["custody"], "custody", 200)
    revocation = data["revocation"]
    fields(revocation, ("request", "reason", "seal"))
    request, reason, seal = (text(revocation[key], key) for key in ("request", "reason", "seal"))
    persisted = custody_row(custody, "SELECT seal, revoked_reason FROM remeasure_captures WHERE request=?",
                            (request,), "custody_capture_missing")
    check(persisted["revoked_reason"] == reason and persisted["seal"] == seal, "custody_revocation_missing")
    added = db.execute("INSERT OR IGNORE INTO remeasure_revocations VALUES(?,?)", (request, reason))
    check(added.rowcount == 1, "remeasurement_revocation_exists")
    return {"decision": "remeasurement_revocation_registered", "request": request}
