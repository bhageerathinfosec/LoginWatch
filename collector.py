"""Local Windows Security reader. No audit policy changes."""
import time
import sys
from core import connect, setup, ingest, parse, utc_now

BATCH = 64


def query(expression, reverse=False):
    import win32evtlog as win
    direction = win.EvtQueryReverseDirection if reverse else win.EvtQueryForwardDirection
    return win.EvtQuery("Security", win.EvtQueryChannelPath | direction, expression)


def poll(db, win):
    latest = win.EvtNext(query("*", True), 1)
    if not latest:
        return 0
    newest = parse(win.EvtRender(latest[0], win.EvtRenderEventXml))["rid"]
    cursor = db.execute("SELECT cursor FROM state").fetchone()[0]
    if cursor > newest:
        print("Security log sequence reset. Reading retained matches again.")
        cursor = 0
    count = 0
    if cursor < newest:
        # First start: backfill the last 24 hours. Later starts resume by record ID.
        clause = "TimeCreated[timediff(@SystemTime) <= 86400000]" if not cursor else f"EventRecordID > {cursor}"
        expression = f"*[System[(EventID=4624 or EventID=4625) and {clause} and EventRecordID <= {newest}]]"
        handle = query(expression)
        while True:
            batch = win.EvtNext(handle, BATCH)
            if not batch:
                break
            with db:
                for item in batch:
                    row = parse(win.EvtRender(item, win.EvtRenderEventXml))
                    count += int(ingest(db, row))
                db.execute("UPDATE state SET cursor=?,beat=?", (row["rid"], utc_now()))
    with db:
        db.execute("UPDATE state SET cursor=?,beat=?", (newest, utc_now()))
    return count


def main():
    import win32evtlog as win
    import pywintypes
    try:
        with connect() as db:
            setup(db)
            print("Reading local Security log. Stop with Ctrl+C.")
            while True:
                count = poll(db, win)
                if count or "--once" in sys.argv:
                    print(f"Saved {count} new records.", flush=True)
                if "--once" in sys.argv:
                    break
                time.sleep(3)
    except pywintypes.error as err:
        if err.winerror == 5:
            sys.exit("Security log access denied. Run the collector only in an authorized administrator terminal.")
        raise
    except KeyboardInterrupt:
        print("Collector stopped.")


if __name__ == "__main__":
    main()
