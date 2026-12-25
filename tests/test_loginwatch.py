"""Tests use temporary databases only."""
from contextlib import closing
from datetime import datetime, timedelta, timezone
from pathlib import Path
import sqlite3
import tempfile
import unittest
from unittest.mock import patch
import app
from collector import poll
from core import ingest, parse, setup


def xml(i, seconds, event=4625, user="test", source="192.0.2.1", kind="3"):
    stamp = (datetime(2026, 1, 1, tzinfo=timezone.utc) + timedelta(seconds=seconds)).isoformat()
    return f"""<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
    <System><EventID>{event}</EventID><EventRecordID>{i}</EventRecordID>
    <Computer>LAB</Computer><TimeCreated SystemTime="{stamp}"/></System><EventData>
    <Data Name="TargetUserName">{user}</Data><Data Name="IpAddress">{source}</Data>
    <Data Name="LogonType">{kind}</Data></EventData></Event>"""


class MockWindows:
    EvtRenderEventXml = 1

    def __init__(self, rows):
        self.rows = rows

    def query(self, expr, reverse=False):
        if reverse:
            return self.rows[-1:]
        self.expression = expr
        return list(self.rows)

    @staticmethod
    def EvtNext(handle, n):
        batch = handle[:n]
        del handle[:n]
        return batch

    @staticmethod
    def EvtRender(item, flag):
        return item


class Detection(unittest.TestCase):
    def setUp(self):
        self.db = sqlite3.connect(":memory:")
        self.db.row_factory = sqlite3.Row
        self.addCleanup(self.db.close)
        setup(self.db)

    def add(self, *args, **kwargs):
        return ingest(self.db, parse(xml(*args, **kwargs)))

    def priorities(self):
        return [row[0] for row in self.db.execute("SELECT severity FROM alerts ORDER BY id")]

    def failures(self):
        for i in range(3):
            self.add(i+1, i*10)

    def test_boundary(self):
        self.failures()
        self.add(4, 300, 4624)
        self.assertEqual(self.priorities(), ["Medium", "High"])

    def test_expired(self):
        self.failures()
        self.add(4, 301, 4624)
        self.assertEqual(self.priorities(), ["Medium"])

    def test_other_groups(self):
        self.add(1, 1)
        self.add(2, 2)
        self.add(3, 3, source="192.0.2.2")
        self.add(4, 4, kind="7")
        self.add(5, 5, user="other")
        self.assertEqual(self.priorities(), [])

    def test_missing(self):
        for n in range(4):
            self.add(n, n, user="-")
        self.assertEqual(self.priorities(), [])
        self.assertEqual(self.db.execute("SELECT count(*) FROM events").fetchone()[0], 4)

    def test_reset(self):
        self.failures()
        self.add(4, 33, 4624)
        self.add(5, 34, 4624)
        self.assertEqual(self.priorities(), ["Medium", "High"])

    def test_duplicate(self):
        self.failures()
        self.assertFalse(self.add(3, 20))
        self.assertEqual(self.priorities(), ["Medium"])

    def test_four_failures(self):
        self.failures()
        self.add(4, 35)
        self.add(5, 45, 4624)
        self.assertEqual(self.priorities(), ["Medium", "High"])
        self.assertEqual(self.db.execute("SELECT evidence FROM alerts WHERE severity='High'").fetchone()[0], "2, 3, 4, 5")

    def test_multi_batch_and_resume(self):
        fake = MockWindows([xml(n, n) for n in range(1, 131)])
        with patch("collector.query", fake.query):
            self.assertEqual(poll(self.db, fake), 130)
            self.assertIn("timediff", fake.expression)
            self.assertEqual(poll(self.db, fake), 0)
            fake.rows = [xml(131, 131, 4624)]
            self.assertEqual(poll(self.db, fake), 1)
            self.assertIn("EventRecordID > 130", fake.expression)
            self.assertEqual(self.priorities(), ["Medium", "High"])

    def test_report_and_dashboard(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "test.db"
            with closing(sqlite3.connect(path)) as db:
                db.row_factory = sqlite3.Row
                setup(db)
                for n in range(3):
                    ingest(db, parse(xml(n, n, user="=private")))
                db.commit()
            with patch.object(app, "DATABASE", path):
                app.export()
                self.assertIn("'=private", (path.parent / "alerts.csv").read_text(encoding="utf-8-sig"))
            with patch.dict(app.app.config, DB=path, TESTING=True), patch("app.utc_now", return_value=1767225620):
                client = app.app.test_client()
                self.assertEqual(client.get("/").status_code, 403)
                base = "http://127.0.0.1:5050"
                response = client.get("/", base_url=base)
                self.assertIn(b"Repeated failures", response.data)
                self.assertIn(b"4625", response.data)
                self.assertEqual(client.get("/?show=bad", base_url=base).status_code, 400)
                self.assertIn(b"No matching records", client.get("/?show=4624", base_url=base).data)

    def test_invalid_event(self):
        with self.assertRaises(ValueError):
            self.add(1, 10, 4798)

    def test_empty_dashboard(self):
        with tempfile.TemporaryDirectory() as td:
            with patch.dict(app.app.config, DB=Path(td)/"empty.db", TESTING=True):
                client = app.app.test_client()
                response = client.get("/", base_url="http://127.0.0.1:5050")
                self.assertIn(b"Waiting for collector", response.data)
                self.assertIn(b"No matching alerts", response.data)
