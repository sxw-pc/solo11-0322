"""Install frozen conversion profiles and measure actual losses per dimension."""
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
