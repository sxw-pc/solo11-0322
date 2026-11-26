"""Transactional application and independent replay of all original input."""
from contextlib import closing, contextmanager
import json
from pathlib import Path
import sqlite3

from .model import Refusal, canonical, check, digest

SCHEMA = Path(__file__).with_name("schema.sql")
ORIGIN = "0" * 64
SEAL_SQL = "SELECT position, head FROM audit_seal WHERE singleton=1"


def connect(path, read_only=False):
    if read_only:
        path = Path(path).resolve().as_uri() + "?mode=ro"
    db = sqlite3.connect(path, uri=read_only, isolation_level=None)
    db.row_factory = sqlite3.Row
    db.execute("PRAGMA foreign_keys=ON")
    return db


def initialize(db):
    version = db.execute("PRAGMA user_version").fetchone()[0]
    if version == 0:
        schema = SCHEMA.read_text(encoding="utf-8")
        db.executescript(f"BEGIN IMMEDIATE;\n{schema}\nPRAGMA user_version=1;\nCOMMIT;")
    elif version != 1:
        raise ValueError(f"unexpected database format {version}")


@contextmanager
def transaction(db, mode=""):
    db.execute(f"BEGIN {mode}")
    try:
        yield
        db.commit()
    except BaseException:
        db.rollback()
        raise


def apply(db, operations, name, data):
    db.execute("SAVEPOINT business")
    try:
        check(isinstance(name, str) and name in operations, "unknown_operation")
        result = operations[name](db, data)
    except Refusal as refusal:
        db.execute("ROLLBACK TO business")
        result = refusal.record
    db.execute("RELEASE business")
    return result


def record(db, operations, name, data):
    with transaction(db, "IMMEDIATE"):
        position, head = db.execute(SEAL_SQL).fetchone()
        position += 1
        result = apply(db, operations, name, data)
        entry = [position, head, name, data, result]
        new_head = digest(entry)
        db.execute("INSERT INTO command_journal VALUES(?,?,?,?,?,?)",
                   (position, head, name, canonical(data), canonical(result), new_head))
        db.execute("UPDATE audit_seal SET position=?, head=?", (position, new_head))
        return result


def schema_tables(db):
    return {r[0] for r in db.execute("SELECT name FROM sqlite_schema WHERE type='table'")
            if not r[0].startswith("sqlite_") and r[0] not in ("command_journal", "audit_seal")}


def snapshot(db):
    tables = {}
    for table in sorted(schema_tables(db)):
        quoted = '"' + table.replace('"', '""') + '"'
        rows = [dict(row) for row in db.execute(f"SELECT * FROM {quoted}")]
        tables[table] = sorted(rows, key=canonical)
    return tables


def compare_states(original, rebuilt):
    differences = []
    for table in sorted(original.keys() | rebuilt.keys()):
        actual, expected = original.get(table), rebuilt.get(table)
        if actual != expected:
            differences.append({"kind": "business_state", "table": table,
                                "actual_rows": None if actual is None else len(actual),
                                "expected_rows": None if expected is None else len(expected)})
    return differences


def replay_inputs(original, rebuilt, operations):
    differences = []
    head, count = ORIGIN, 0
    for position, previous, name, raw, saved, hashed in original.execute(
        "SELECT * FROM command_journal ORDER BY position"
    ):
        count += 1
        try:
            data, outcome = json.loads(raw), json.loads(saved)
            calculated = digest([position, previous, name, data, outcome])
        except (TypeError, ValueError, UnicodeError):
            differences.append({"kind": "invalid_record", "position": position})
            continue
        if (previous != head or hashed != calculated or position != count
                or raw != canonical(data) or saved != canonical(outcome)):
            differences.append({"kind": "command_integrity", "position": position})
        head = hashed
        try:
            decided = apply(rebuilt, operations, name, data)
        except Exception as error:  # Corrupted raw input can violate internal invariants.
            differences.append({"kind": "rebuild_error", "position": position,
                                "error": type(error).__name__})
            if rebuilt.in_transaction:
                rebuilt.rollback()
            continue
        if canonical(decided) != canonical(outcome):
            differences.append({"kind": "decision", "position": position,
                                "actual": outcome, "rebuilt": decided})
    seal = original.execute(SEAL_SQL).fetchone()
    if seal is None or tuple(seal) != (count, head):
        differences.append({"kind": "journal_seal"})
    return count, differences


def audit(path, operations):
    try:
        with closing(connect(path, read_only=True)) as original, closing(connect(":memory:")) as rebuilt:
            initialize(rebuilt)
            with transaction(original):
                count, differences = replay_inputs(original, rebuilt, operations)
                persisted = snapshot(original)
                differences.extend(compare_states(persisted, snapshot(rebuilt)))
            return {"verified": not differences, "commands": count,
                    "business_rows": {table: len(rows) for table, rows in persisted.items()},
                    "differences": differences}
    except (sqlite3.Error, TypeError, ValueError, UnicodeError) as error:
        return {"verified": False, "differences": [{"kind": "database", "detail": str(error)}]}
