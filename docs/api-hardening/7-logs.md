# 7. Logs: retention, privacy and protection

The server logs the user, the device, the IP address, the User-Agent and the result of each
check (file 2.6). In many countries these are personal data. The logs must also be safe:
an attacker who reads them gets data, and an attacker who changes them hides an attack.

## 7.1 Write a log inventory

For each kind of log, write down:

- what it records, and the purpose of each field;
- where it is stored, and where copies and backups go;
- who can read it;
- how long it is kept.

The server writes logs only to the places in the inventory.

## 7.2 Keep only what you need

- Log a field only when it has a written purpose (security, operations, law).
- When the purpose does not need the identity of the person, mask the value or replace it
  (for example with a hash of the user id).
- For location, log the result of the server check (inside the area, the distance) and not the
  raw position, when the raw position is not needed.
- **Never in a log:** passwords, access tokens, refresh tokens, keys, database connection
  strings, payment card data, health data and government identifiers.
- To follow one session, log a hash of the session id, not the value.

## 7.3 Retention

- Each kind of log has a written retention period.
- At the end of the period, delete the log, its copies and its backups.
- Do not delete a log before the end of its period.
- An investigation or a legal order stops the deletion of the affected records. This is a
  **hold** (file 5.5). Write down who can start and end a hold.

## 7.4 Protection

- Few named people can read the logs. Review the list regularly (file 5.6).
- Each read of the logs is itself recorded.
- Send the logs to a separate system. An attacker on the API server must not be able to change them.
- Store them so that nobody can change or delete a record, or so that each change is detected.
- Encode the data that goes into a log line. Then a caller cannot insert false log lines
  (for example with line breaks).
- Use UTC, or a time with its time zone offset, for all log times.
- Raise an alert when logging stops.

## 7.5 Logs on the phone

- The release app writes no personal data and no tokens to the system log or to its own log files.
- Debug and verbose logging are off in release builds.
- The same rule applies to crash reports and analytics reports: no token and no password in a report.

## 7.6 Law

Privacy law is different in each country. This guide gives no legal advice.
Ask a legal adviser which rules apply to your logs, and write the result into the log inventory.

Many privacy laws have these two principles. The EU regulation GDPR names them "data
minimisation" and "storage limitation":

- collect only the data that the purpose needs;
- keep data that identifies a person no longer than the purpose needs.
