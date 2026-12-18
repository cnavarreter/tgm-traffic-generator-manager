# Application control test list

`apps.csv` has one row per request. Rows with the same `app` form one application
and are requested in file order.

| Column | Meaning |
|---|---|
| app | Application name shown in results |
| category | Label only (FortiGuard application category, e.g. Social.Media) |
| url | Request URL |
| headers | Optional extra request headers, separated by ` \| `, e.g. `accept: application/dns-json` |

Verdict per application:

- **blocked**: a request was reset, timed out, or returned a FortiGate replacement page. The remaining requests of that application are skipped.
- **allowed**: the application's servers answered (any HTTP status counts as an answer).
- **error**: every request failed for network reasons (DNS, no connection).

FortiGate identifies the application from its own signatures (SNI/certificate
with certificate inspection, full content with deep inspection). The generator
only reports what it saw; the FortiGate application control log is the final word.

The URLs are public pages of each service. They have not been checked from the
lab yet; any HTTP answer (including redirects and 403/404) counts as "allowed".
