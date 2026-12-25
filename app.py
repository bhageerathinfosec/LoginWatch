"""Read-only local dashboard and CSV export."""
import csv
from datetime import datetime, timezone
from flask import Flask, render_template, request, abort
from core import DATABASE, connect, setup, utc_now, WINDOW, LIMIT

app = Flask(__name__)
app.config["DB"] = DATABASE
ALERTS = """SELECT stamp,severity,rule,account,source,kind,host,evidence,span
            FROM alerts a JOIN events e ON e.id=a.event"""


@app.before_request
def local_only():
    if request.host.split(":")[0] != "127.0.0.1" or request.remote_addr != "127.0.0.1":
        abort(403)


@app.after_request
def protect(response):
    response.headers["Cache-Control"] = "no-store"
    response.headers["Content-Security-Policy"] = "default-src 'self'; frame-ancestors 'none'; base-uri 'none'"
    response.headers["X-Content-Type-Options"] = "nosniff"
    return response


@app.get("/")
def home():
    now = utc_now()
    start = now - 86400
    mode = request.args.get("show", "all")
    if mode not in ("all", "4624", "4625"):
        abort(400)
    with connect(app.config["DB"]) as db:
        setup(db)
        beat = db.execute("SELECT beat FROM state").fetchone()[0]
        counts = dict(db.execute("SELECT eid,count(*) FROM events WHERE ts>=? GROUP BY eid", (start,)))
        alerts = db.execute(ALERTS + " WHERE ts>=? ORDER BY e.id DESC LIMIT 30", (start,)).fetchall()
        total = db.execute("SELECT count(*) FROM alerts a JOIN events e ON a.event=e.id WHERE ts>=?", (start,)).fetchone()[0]
        events = db.execute("""SELECT * FROM events WHERE ts>=? AND (?='all' OR eid=?)
                             ORDER BY id DESC LIMIT 50""", (start, mode, mode)).fetchall()
        hours = [int(now // 3600) - n for n in range(23, -1, -1)]
        bins = dict(db.execute("""SELECT CAST(ts/3600 AS INTEGER),count(*) FROM events
                               WHERE eid=4625 AND ts>=? GROUP BY 1""", (hours[0]*3600,)))
    series = [(datetime.fromtimestamp(h*3600, timezone.utc).strftime("%H"), bins.get(h, 0)) for h in hours]
    status = "Waiting for collector" if not beat else ("Receiving" if 0 <= now-beat < 15 else "Paused")
    return render_template("index.html", events=events, alerts=alerts, counts=counts, total=total,
                           series=series, peak=max(bins.values(), default=1), status=status, mode=mode,
                           limit=LIMIT, seconds=WINDOW, updated=datetime.now(timezone.utc).strftime("%H:%M:%S"))


def safe_cell(value):
    text = str(value)
    return "'" + text if text.lstrip().startswith(("=", "+", "-", "@")) else text


def export():
    path = DATABASE.parent / "alerts.csv"
    with connect(DATABASE) as db:
        setup(db)
        rows = db.execute(ALERTS + " ORDER BY e.id DESC")
        with path.open("w", newline="", encoding="utf-8-sig") as file:
            writer = csv.writer(file)
            writer.writerow([col[0] for col in rows.description])
            for row in rows:
                writer.writerow(map(safe_cell, row))
    print("Private report written to", path)


if __name__ == "__main__":
    import sys
    if "--export" in sys.argv:
        export()
    else:
        app.run(host="127.0.0.1", port=5050, debug=False, use_reloader=False)

