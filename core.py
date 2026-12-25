"""Shared storage, XML normalization and local detection rules."""
from contextlib import closing, contextmanager
from datetime import datetime, timezone
from pathlib import Path
import os
import sqlite3
import xml.etree.ElementTree as ET

FOLDER = Path(os.environ.get("LOCALAPPDATA", Path.home())) / "LoginWatch"
DATABASE = FOLDER / "events.sqlite3"
WINDOW = 300
LIMIT = 3


def parse(xml):
    root = ET.fromstring(xml)
    system = root.find("{*}System")
    fields = {d.get("Name"): d.text or "-" for d in root.findall("./{*}EventData/{*}Data")}
    eid = int(system.findtext("{*}EventID"))
    rid = int(system.findtext("{*}EventRecordID"))
    stamp = system.find("{*}TimeCreated").get("SystemTime")
    instant = datetime.fromisoformat(stamp)
    if instant.tzinfo is None:
        raise ValueError("Expected timezone in SystemTime")
    name = fields.get("TargetUserName", "-").strip() or "-"
    domain = fields.get("TargetDomainName", "-").strip() or "-"
    account = name if name == "-" or domain == "-" else domain + "\\" + name
    ip = fields.get("IpAddress", "-").strip() or "-"
    return dict(rid=rid, stamp=stamp, ts=instant.timestamp(), eid=eid,
                host=system.findtext("{*}Computer") or "-", account=account,
                source=ip, kind=fields.get("LogonType", "-"),
                reason=fields.get("SubStatus", "-") if eid == 4625 else "-")


@contextmanager
def connect(path=DATABASE):
    path.parent.mkdir(parents=True, exist_ok=True)
    with closing(sqlite3.connect(path, timeout=10)) as db:
        db.row_factory = sqlite3.Row
        with db:
            yield db


def setup(db):
    db.executescript("""
    CREATE TABLE IF NOT EXISTS events(
      id INTEGER PRIMARY KEY, rid INTEGER, stamp TEXT, ts REAL, eid INTEGER,
      host TEXT, account TEXT, source TEXT, kind TEXT, reason TEXT,
      UNIQUE(host,rid,stamp));
    CREATE INDEX IF NOT EXISTS timeline ON events(ts);
    CREATE INDEX IF NOT EXISTS by_group ON events(
      account COLLATE NOCASE,source,host,kind,ts);
    CREATE TABLE IF NOT EXISTS alerts(
      id INTEGER PRIMARY KEY, event INTEGER UNIQUE, severity TEXT,
      rule TEXT, evidence TEXT, span REAL);
    CREATE TABLE IF NOT EXISTS state(
      id INTEGER PRIMARY KEY CHECK(id=1), cursor INTEGER, beat REAL);
    INSERT OR IGNORE INTO state VALUES(1,0,0);
    """)


def ingest(db, e):
    """Call in ascending Security record order inside a transaction."""
    if e["eid"] not in (4624, 4625):
        raise ValueError("Unsupported event ID")
    cur = db.execute("""INSERT INTO events
        (rid,stamp,ts,eid,host,account,source,kind,reason)
        VALUES (:rid,:stamp,:ts,:eid,:host,:account,:source,:kind,:reason)
        ON CONFLICT(host,rid,stamp) DO NOTHING""", e)
    if not cur.rowcount:
        return False
    current = cur.lastrowid
    # Keep incomplete records for review, never join anonymous identities.
    if any(e[k] in ("", "-") for k in ("account", "source", "host", "kind")):
        return True
    previous = db.execute("""SELECT rid,ts,eid FROM events
        WHERE account=:account COLLATE NOCASE AND source=:source
        AND host=:host AND kind=:kind AND ts BETWEEN :start AND :ts
        AND id<:current ORDER BY id DESC""",
        dict(e, start=e["ts"] - WINDOW, current=current))
    failures = []
    for row in previous:
        if row["eid"] == 4624:
            break
        failures.append(row)
        if len(failures) == LIMIT:
            break
    if e["eid"] == 4624 and len(failures) == LIMIT:
        severity, rule = "High", "Success after repeated failures"
    elif e["eid"] == 4625 and len(failures) == LIMIT - 1:
        severity, rule = "Medium", "Repeated failures"
    else:
        return True
    ids = [str(row["rid"]) for row in reversed(failures)] + [str(e["rid"])]
    db.execute("INSERT INTO alerts(event,severity,rule,evidence,span) VALUES(?,?,?,?,?)",
               (current, severity, rule, ", ".join(ids), e["ts"] - failures[-1]["ts"]))
    return True


def utc_now():
    return datetime.now(timezone.utc).timestamp()
