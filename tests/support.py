from contextlib import closing
from pathlib import Path
import tempfile
import unittest

from transcodedesk.cli import FIXTURES, OPERATIONS, fixture
from transcodedesk.store import audit, connect, initialize, record, snapshot


class DeskCase(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory(dir=Path(__file__).resolve().parents[1])
        self.addCleanup(scratch.cleanup)
        self.path = Path(scratch.name) / "desk.sqlite"
        self.reopen()
        self.addCleanup(lambda: self.db.close())

    def reopen(self):
        if hasattr(self, "db"):
            self.db.close()
        self.db = connect(self.path)
        self.db.execute('PRAGMA journal_mode=MEMORY')
        self.db.execute('PRAGMA synchronous=OFF')
        initialize(self.db)

    def send(self, operation, expected, **data):
        result = record(self.db, OPERATIONS, operation, data)
        self.assertEqual(result["decision"], expected, result)
        return result

    def load(self, name, start=0, end=None):
        return [record(self.db, OPERATIONS, event["operation"], event["data"])
                for event in fixture(FIXTURES / f"{name}.jsonl")[start:end]]

    def state(self, table):
        return snapshot(self.db)[table]

    def verify(self):
        result = audit(self.path, OPERATIONS)
        self.assertTrue(result["verified"], result)
        return result

    def corrupt(self, sql, parameters=()):
        with closing(connect(self.path)) as connection:
            connection.execute("PRAGMA foreign_keys=OFF")
            connection.execute(sql, parameters)
        result = audit(self.path, OPERATIONS)
        self.assertFalse(result["verified"], result)
        return result["differences"]
