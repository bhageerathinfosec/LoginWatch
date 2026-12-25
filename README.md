# LoginWatch

**A single-host Windows logon monitor for SOC investigation.** The collector reads the local Security channel using the Windows Event Log API. SQLite preserves events and detection evidence. A loopback Flask dashboard shows authentication trends, filters and review priorities.

[Setup in Hinglish](START-HERE.md) · [Rule walkthrough and validation](docs/Validation.md)

## Run on Windows 11

Use Python 3.13 x64. Extract locally, review the code and run Setup.cmd as a normal user. This creates a dedicated virtual environment and runs the test suite.

1. Run Collector.cmd with permission to read the local Security channel. Use elevation only for the collector if necessary.
2. Run Dashboard.cmd normally under the same Windows account. Visit http://127.0.0.1:5050 and keep both terminals open.
3. Run Export.cmd to write the complete alert history to a private CSV. Ctrl+C stops either process.

No cloud credentials, external database or separate web assets are required. The monitor does not make account changes or modify audit policy.

## How it works

| Component | Responsibility |
| --- | --- |
| collector.py | Read 4624 and 4625 records in ascending order. Poll every 3 seconds after each pass. Fetch in batches of 64. |
| core.py | Parse named XML fields, deduplicate events, evaluate rolling windows and persist findings. |
| app.py | Serve the read-only local dashboard and provide an offline CSV export command. |
| templates and static | Render 24-hour totals, UTC hourly failure chart, 30 latest alerts and 50 latest filtered records. |
| tests | Exercise parsing, recovery, grouping, timing, reporting and web routes without reading personal logs. |

On first use the collector loads up to 24 hours of retained matching events. Later runs resume after a transactionally stored record ID. A detected record-number rollback triggers another 24-hour read. The database uses a unique host, record ID and timestamp tuple. The new project uses separate storage and does not import older training databases.

## Alert rules

Group by target account including domain where present, source address, host and logon type. Exclude incomplete group fields from detection while retaining their events for manual review.

| Severity | Trigger | Evidence |
| --- | --- | --- |
| Medium | The third failure inside a rolling 300-second window since the last matching success | Three failure record IDs |
| High | A success with at least three matching failures in the preceding 300 seconds | Most recent three failure IDs and the success ID |

The 300-second boundary is inclusive. Each success ends its group sequence. Both alerts can appear for one incident. Severity is a review priority. Verify account activity before drawing conclusions.

## Privacy and limits

- Private SQLite history and alerts.csv live under %LOCALAPPDATA%/LoginWatch. The application does not encrypt the database or expire records. Follow local retention rules and monitor disk use. Keep raw files and identifying screenshots out of Git.
- Local single-user lab only. Local processes or other users on the same host may access the unauthenticated loopback page. Do not expose Flask to a LAN or the internet.
- One collector per host. Audit settings, log rollover, cleared logs, time changes and out-of-order records can affect coverage. A cleared log whose record numbers have already passed the checkpoint may leave a gap.
- Missing user or address fields, changed logon types, distributed attempts and inconsistent domain labels can prevent correlation. Service events count toward successful logons.
- Events appear in record order. Dashboard totals cover a rolling day. The chart includes the current partial UTC hour and the preceding 23 hourly buckets.

## Tests and export

~~~powershell
.\.venv\Scripts\python.exe -m unittest discover -s tests -v
.\.venv\Scripts\python.exe app.py --export
~~~

The included Windows GitHub Actions workflow runs the isolated tests on pushes and pull requests. The tests do not establish permission to read a live Security channel.

## References

[Windows 4624](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4624) · [Windows 4625](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4625) · [Windows event queries](https://learn.microsoft.com/en-us/windows/win32/wes/consuming-events)
## Dashboard Preview

![LoginWatch Security Dashboard](docs/dashboard.png)

### Live Monitoring Results

| Metric | Observed Value |
|--------|---------------|
| Successful Logons | 253 |
| Failed Logons | 1 |
| Security Alerts | 0 |
| Monitoring Period | 24 Hours |
| Dashboard Refresh | 10 Seconds |

*Results captured during local Windows 11 testing.*