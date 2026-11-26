"""Store independently held witnesses and enforce release and revocation authority."""
import json

from .model import canonical, check, digest, fields, row, text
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
