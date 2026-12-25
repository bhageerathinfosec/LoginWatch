# Analyst validation and case notes

## Safe validation

1. Run the unit tests. They use fabricated XML in disposable storage and do not change Windows accounts or audit settings.
2. Start the collector and the dashboard. Confirm that the status becomes Receiving. Compare a recent record ID with Event Viewer > Windows Logs > Security > Details > XML View.
3. Record a baseline. Lock and unlock your own workstation normally. Look for a new successful logon if auditing produces one. Several service events can also appear.
4. Stop the collector, then restart it. Compare record IDs to ensure past events are not counted twice. The database persists between restarts.
5. Filter to failures and inspect the timestamp, logon type and substatus. Export alerts privately. Empty reports are expected until a rule matches.

## Explain the detector

Three failures at 09:00:00, 09:00:25 and 09:00:50 UTC for one complete group produce a Medium alert. A matching success at 09:01:10 produces High. The elapsed time is 70 seconds. Moving success to 09:05:01 excludes the first failure, leaving only Medium. A different account, host, source or logon type has independent history.

The program does not assume an unknown account on a local interactive failure is the same person as a later workstation unlock.

## Investigation template

Keep completed cases outside the repository.

- Case ID and analyst
- Source host and time range in UTC
- Event record IDs and grouped fields
- Observed facts and business impact
- Benign explanation and suspicious explanation
- Missing context and follow-up owner
- Escalation decision, justification and handover

Confirm identity and source ownership through approved channels. Review subsequent access and the reason for failure. Follow local procedures for escalation or containment.
