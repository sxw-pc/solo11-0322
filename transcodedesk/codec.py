"""Install frozen conversion profiles and measure actual losses per dimension."""
import hashlib
import json
import os
from pathlib import Path
import re

from .model import canonical, check, choice, digest, fields, integer, items, row, text
from .wire import EPOCH_LIMIT, PRESSURE, RISK, TICKS, WIRE_LIMIT, loss_records, reverse, transform, wire


def profile_for(db, profile):
    return row(db, "SELECT * FROM profiles WHERE id=?", (profile,), "unknown_profile")


def install(db, data):
    fields(data, ("profile", "actor", "source_unit", "target_unit", "source_epoch_us", "target_epoch_us",
                  "source_tick", "target_tick", "rounding", "target_min", "target_max", "enums"))
    profile, actor = (text(data[key], key) for key in ("profile", "actor"))
    source, target = (choice(data[key], key, PRESSURE) for key in ("source_unit", "target_unit"))
    source_epoch, target_epoch = (integer(data[key], key, -EPOCH_LIMIT, EPOCH_LIMIT)
                                  for key in ("source_epoch_us", "target_epoch_us"))
    source_tick, target_tick = (TICKS[choice(data[key], key, TICKS)] for key in ("source_tick", "target_tick"))
    rounding = choice(data["rounding"], "rounding", ("floor", "ceil", "nearest_even"))
    lower = integer(data["target_min"], "target_min", -WIRE_LIMIT, WIRE_LIMIT)
    upper = integer(data["target_max"], "target_max", lower, WIRE_LIMIT)
    mappings = enum_mappings(data["enums"])
    inserted = db.execute("INSERT OR IGNORE INTO profiles VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                          (profile, actor, source, target, source_epoch, target_epoch, source_tick,
                           target_tick, rounding, lower, upper))
    check(inserted.rowcount == 1, "profile_exists")
    db.executemany("INSERT INTO enum_codes VALUES(?,?,?,?)", ((profile, *mapping) for mapping in mappings))
    ensure_deployment(db)
    document = table_document(db, profile, 1)
    db.execute("INSERT INTO codec_active VALUES(?,?,1)", (profile, 1))
    db.execute("INSERT INTO codec_activations VALUES(?,?,NULL,NULL,NULL,?)", (profile, 1, digest(document)))
    write_active_file(db, profile, document)
    return {"decision": "profile_installed", "profile": profile, "enum_sources": len(mappings)}


def enum_mappings(raw):
    mappings = []
    for item in items(raw, "enums"):
        fields(item, ("source", "target", "representative"))
        check(type(item["representative"]) is bool, "invalid_representative")
        mappings.append((text(item["source"], "source", 40), text(item["target"], "target", 40), item["representative"]))
    check(mappings, "empty_enum_mapping")
    check(len({entry[0] for entry in mappings}) == len(mappings), "duplicate_source_enum")
    for target in sorted({entry[1] for entry in mappings}):
        reps = sum(rep for _, bucket, rep in mappings if bucket == target)
        check(reps == 1, "enum_reverse_ambiguous", target=target, representatives=reps)
    return mappings


def make(db, profile, packet):
    target = row(db, "SELECT target FROM enum_codes WHERE profile=? AND source=?",
                 (profile["id"], packet["state"]), "unknown_source_enum")["target"]
    group = db.execute("SELECT source,representative FROM enum_codes WHERE profile=? AND target=? ORDER BY source",
                       (profile["id"], target)).fetchall()
    representative = next(mapping["source"] for mapping in group if mapping["representative"])
    encoded, pressure, time = transform(profile, packet, target)
    native = reverse(profile, encoded, representative)
    return encoded, native, loss_records(pressure, time, len(group) - 1)


def encode(db, data):
    fields(data, ("id", "profile", "actor", "payload", "risk"))
    job, profile_id, actor = (text(data[key], key) for key in ("id", "profile", "actor"))
    profile = profile_for(db, profile_id)
    check(profile["owner"] == actor, "codec_authority_required")
    packet = wire(data["payload"])
    risk = choice(data["risk"], "risk", RISK)
    encoded, native, losses = make(db, profile, packet)
    exact = native == packet and losses["enum"]["magnitude"] == "0"
    inserted = db.execute("INSERT OR IGNORE INTO transcodes VALUES(?,?,?,?,?,?,?,?)",
                          (job, profile_id, digest(packet), canonical(encoded), digest(encoded),
                           None if native is None else canonical(native), exact, risk))
    check(inserted.rowcount == 1, "transcode_exists")
    db.executemany("INSERT INTO loss_axes VALUES(?,?,?,?,?)", ((job, axis, data["signed_error"], data["magnitude"], data["unit"])
                   for axis, data in losses.items()))
    return {"decision": "encoded_native_exact" if exact else "encoded_with_loss", "id": job, "encoded": encoded,
            "native_reverse": native, "losses": losses}


# Incremental deployment: staged deltas, one authorized activation per maintenance
# contract, and a physical active-table object the binding can be checked against.

DEPLOYMENT_STATEMENTS = (
    """CREATE TABLE IF NOT EXISTS codec_active (
        profile TEXT PRIMARY KEY,
        version INTEGER NOT NULL CHECK(version>=1),
        receipted INTEGER NOT NULL CHECK(receipted IN (0,1)))""",
    """CREATE TABLE IF NOT EXISTS codec_updates (
        profile TEXT NOT NULL,
        update_id TEXT NOT NULL,
        actor TEXT NOT NULL,
        base_version INTEGER NOT NULL,
        changes TEXT NOT NULL,
        phase TEXT NOT NULL CHECK(phase IN ('staged','receipted')),
        PRIMARY KEY(profile,update_id))""",
    """CREATE TABLE IF NOT EXISTS codec_activations (
        profile TEXT NOT NULL,
        version INTEGER NOT NULL,
        update_id TEXT,
        request TEXT,
        contract TEXT,
        table_digest TEXT NOT NULL,
        PRIMARY KEY(profile,version))""",
    """CREATE UNIQUE INDEX IF NOT EXISTS one_activation_per_update
        ON codec_activations(profile,update_id) WHERE update_id IS NOT NULL""",
    """CREATE UNIQUE INDEX IF NOT EXISTS one_activation_per_request
        ON codec_activations(request) WHERE request IS NOT NULL""",
    """CREATE UNIQUE INDEX IF NOT EXISTS one_activation_per_contract
        ON codec_activations(contract) WHERE contract IS NOT NULL""",
)


def ensure_deployment(db):
    for statement in DEPLOYMENT_STATEMENTS:
        db.execute(statement)


def table_document(db, profile, version):
    rows = db.execute("SELECT source,target,representative FROM enum_codes WHERE profile=? ORDER BY source",
                      (profile,)).fetchall()
    return {"profile": profile, "version": version,
            "enums": [[entry["source"], entry["target"], entry["representative"]] for entry in rows]}


def table_digest(db, profile, version):
    return digest(table_document(db, profile, version))


def active_path(db, profile):
    database = db.execute("PRAGMA database_list").fetchone()[2]
    if not database:
        return None
    safe = profile if re.fullmatch(r"[A-Za-z0-9._-]+", profile) else digest(profile)
    return Path(database).resolve().parent / f"codec-active-{safe}.json"


def write_active_file(db, profile, document):
    path = active_path(db, profile)
    if path is None:
        return
    temporary = path.with_name(path.name + ".tmp")
    temporary.write_text(canonical(document), encoding="utf-8")
    os.replace(temporary, path)


def physical_digest(db, profile):
    path = active_path(db, profile)
    if path is None:
        return None
    try:
        return hashlib.sha256(path.read_bytes()).hexdigest()
    except OSError:
        return "missing"


def delta_mappings(raw):
    changes = []
    for item in items(raw, "changes"):
        fields(item, ("source", "target", "representative"))
        check(type(item["representative"]) is bool, "invalid_representative")
        changes.append({"source": text(item["source"], "source", 40),
                        "target": text(item["target"], "target", 40),
                        "representative": item["representative"]})
    check(changes, "empty_enum_mapping")
    check(len({change["source"] for change in changes}) == len(changes), "duplicate_source_enum")
    return changes


def current_mappings(db, profile):
    return {entry["source"]: (entry["target"], entry["representative"])
            for entry in db.execute("SELECT source,target,representative FROM enum_codes WHERE profile=?",
                                    (profile,))}


def check_delta(current, changes):
    targets = {target for target, _ in current.values()}
    merged = dict(current)
    for change in changes:
        source = change["source"]
        check(source in current, "unknown_source_enum", source=source)
        check(change["target"] in targets, "unknown_target_enum", target=change["target"])
        check(current[source] != (change["target"], change["representative"]), "update_noop", source=source)
        merged[source] = (change["target"], change["representative"])
    for target in {target for target, _ in merged.values()}:
        representatives = sum(rep for bucket, rep in merged.values() if bucket == target)
        check(representatives == 1, "enum_reverse_ambiguous", target=target, representatives=representatives)
    return merged


def update(db, data):
    fields(data, ("profile", "actor", "update", "base", "changes"))
    profile_id, actor, update_id = (text(data[key], key) for key in ("profile", "actor", "update"))
    base = integer(data["base"], "base", 1, WIRE_LIMIT)
    profile = profile_for(db, profile_id)
    check(profile["owner"] == actor, "codec_authority_required")
    ensure_deployment(db)
    changes = delta_mappings(data["changes"])
    inserted = db.execute("INSERT OR IGNORE INTO codec_updates VALUES(?,?,?,?,?,'staged')",
                          (profile_id, update_id, actor, base, canonical(changes)))
    check(inserted.rowcount == 1, "update_exists")
    active = row(db, "SELECT * FROM codec_active WHERE profile=?", (profile_id,), "unknown_profile")
    check(base == active["version"], "update_base_mismatch", base=base, active=active["version"])
    check_delta(current_mappings(db, profile_id), changes)
    return {"decision": "update_staged", "profile": profile_id, "update": update_id,
            "base": base, "changes": len(changes)}


def activate(db, data):
    fields(data, ("profile", "actor", "update", "request"))
    profile_id, actor, update_id, request = (text(data[key], key) for key in ("profile", "actor", "update", "request"))
    profile = profile_for(db, profile_id)
    check(profile["owner"] == actor, "codec_authority_required")
    ensure_deployment(db)
    staged = db.execute("SELECT * FROM codec_updates WHERE profile=? AND update_id=?",
                        (profile_id, update_id)).fetchone()
    check(staged is not None, "unknown_update")
    case = db.execute("SELECT * FROM review_cases WHERE id=?", (request,)).fetchone()
    check(case is not None, "unknown_review_case")
    check(case["source_report"] == update_id, "request_binding_mismatch")
    check(case["phase"] == "accepted", "request_not_approved", phase=case["phase"])
    contract = case["policy"]
    check(db.execute("SELECT 1 FROM codec_activations WHERE contract=?", (contract,)).fetchone() is None,
          "activation_quota_consumed", contract=contract)
    check(db.execute("SELECT 1 FROM codec_activations WHERE profile=? AND update_id=?",
                     (profile_id, update_id)).fetchone() is None, "update_already_active")
    check(staged["phase"] == "staged", "update_not_staged", phase=staged["phase"])
    active = row(db, "SELECT * FROM codec_active WHERE profile=?", (profile_id,), "unknown_profile")
    check(staged["base_version"] == active["version"], "update_base_mismatch",
          base=staged["base_version"], active=active["version"])
    changes = json.loads(staged["changes"])
    check_delta(current_mappings(db, profile_id), changes)
    version = active["version"] + 1
    db.execute("DELETE FROM enum_codes WHERE profile=? AND source IN (%s)" % ",".join("?" * len(changes)),
               (profile_id, *[change["source"] for change in changes]))
    db.executemany("INSERT INTO enum_codes VALUES(?,?,?,?)",
                   ((profile_id, change["source"], change["target"], change["representative"]) for change in changes))
    document = table_document(db, profile_id, version)
    seal = digest(document)
    db.execute("INSERT INTO codec_activations VALUES(?,?,?,?,?,?)",
               (profile_id, version, update_id, request, contract, seal))
    db.execute("UPDATE codec_active SET version=?, receipted=0 WHERE profile=?", (version, profile_id))
    write_active_file(db, profile_id, document)
    return {"decision": "update_activated", "profile": profile_id, "update": update_id, "version": version,
            "table_digest": seal, "request": request, "contract": contract}
