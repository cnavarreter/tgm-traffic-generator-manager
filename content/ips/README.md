# IPS signature test list

`signatures.csv` has one row per test case. Each case is a **benign,
signature-matching** HTTP request: it matches a well-known FortiGate IPS
signature but performs no real exploit, so it is safe to run repeatedly in a
lab. The payload is sent toward the **IPS target URL** set in Settings; the
target's own response does not matter — only that the request traverses a
FortiGate policy that has an IPS profile applied.

| Column | Meaning |
|---|---|
| group | Attack family shown and selected in Run tests (e.g. SQL Injection, XSS) |
| name | Short name of the specific case |
| location | Where the payload rides: `query`, `path`, or `header` |
| payload | For `query`: a query string (`id=1' OR '1'='1`). For `path`: a path beginning with `/`. For `header`: a full `Name: value` header |

Verdict per case:

- **blocked**: the connection was reset or dropped (the FortiGate IPS caught it) —
  the outcome you want for a signature that is enabled.
- **allowed**: the target answered normally — the IPS did not act on this request.
- **error**: the request failed for network reasons (DNS, no connection).

## Requirements

- An **IPS profile** applied to the policy the test traffic traverses.
- **SSL deep inspection** on that policy. The IPS target is HTTPS, and most of
  these signatures match the decrypted request body/headers; with certificate
  inspection only, the FortiGate sees just the SNI and will not trip them.

The payloads are inert against the target host (a SQL-injection string sent to a
host with no database does nothing). This is standard IPS validation, not real
attack traffic. The FortiGate IPS log is the final word on which signature fired.
