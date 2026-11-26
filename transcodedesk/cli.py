"""Run business commands, fixtures, or independent verification from a shell."""
import argparse
from contextlib import closing
import json
from pathlib import Path
import sqlite3

from .app import SUBSYSTEMS
from .store import audit, connect, initialize, record, snapshot, transaction

OPERATIONS = {f"{group}.{verb}": action for group, verbs in SUBSYSTEMS.items()
              for verb, action in verbs.items()}
FIXTURES = Path(__file__).with_name("fixtures")


def load_json(source):
    def unique(pairs):
        data = {}
        for key, value in pairs:
            if key in data:
                raise ValueError(f"duplicate JSON member {key!r}")
            data[key] = value
        return data

    def constant(value):
        raise ValueError(f"invalid JSON constant {value}")

    return json.loads(source, object_pairs_hook=unique, parse_constant=constant)


def fixture(path):
    commands = []
    with path.open(encoding="utf-8-sig") as source:
        for line_number, line in enumerate(source, 1):
            if not line.strip():
                continue
            try:
                event = load_json(line)
                if (not isinstance(event, dict) or set(event) != {"operation", "data"}
                        or not isinstance(event["operation"], str)
                        or event["operation"] not in OPERATIONS or not isinstance(event["data"], dict)):
                    raise ValueError("expected a known operation and data object")
                commands.append(event)
            except ValueError as error:
                raise ValueError(f"{path.name}:{line_number}: {error}") from error
    if not commands:
        raise ValueError("fixture is empty")
    return commands


def parser(prog):
    cli = argparse.ArgumentParser(prog=prog, description=__doc__)
    cli.add_argument("--db", required=True, type=Path, help="local SQLite database")
    commands = cli.add_subparsers(dest="command", required=True)
    commands.add_parser("audit", help="rebuild and compare without editing the database")
    commands.add_parser("show", help="list materialized business tables")
    demo = commands.add_parser("demo", help="run a bundled fixture on an empty command journal")
    demo.add_argument("--fixture", default="demo", choices=sorted(p.stem for p in FIXTURES.glob("*.jsonl")))
    run = commands.add_parser("run", help="apply original JSONL commands in order")
    run.add_argument("file", type=Path)
    for name, operations in SUBSYSTEMS.items():
        group = commands.add_parser(name, help=f"{name} operations")
        verbs = group.add_subparsers(dest="verb", required=True)
        for verb in operations:
            action = verbs.add_parser(verb)
            action.add_argument("data", help="JSON object, or @path to a UTF-8 JSON file")
    return cli


def main(prog):
    options = parser(prog).parse_args()
    try:
        if options.command == "audit":
            result = audit(options.db, OPERATIONS)
        elif options.command == "show":
            with closing(connect(options.db, read_only=True)) as db, transaction(db):
                result = snapshot(db)
        else:
            result = write(options)
    except (OSError, sqlite3.Error, UnicodeError, ValueError, RecursionError) as error:
        print(json.dumps({"ok": False, "error": str(error)}, ensure_ascii=True))
        return 2
    print(json.dumps(result, ensure_ascii=True, sort_keys=True))
    return 0 if result.get("verified", True) else 1


def write(options):
    demo = options.command == "demo"
    if demo or options.command == "run":
        commands = fixture(FIXTURES / f"{options.fixture}.jsonl" if demo else options.file)
    else:
        text = options.data
        if text.startswith("@"):
            text = Path(text[1:]).read_text(encoding="utf-8-sig")
        data = load_json(text)
    with closing(connect(options.db)) as db:
        initialize(db)
        if not (demo or options.command == "run"):
            return record(db, OPERATIONS, f"{options.command}.{options.verb}", data)
        if demo and db.execute("SELECT position FROM audit_seal").fetchone()[0]:
            raise ValueError("demo requires an empty command journal")
        outcomes = [{"operation": command["operation"],
                     "outcome": record(db, OPERATIONS, command["operation"], command["data"])}
                    for command in commands]
        return {"outcomes": outcomes, "business_rows": {key: len(value) for key, value in snapshot(db).items()}}
