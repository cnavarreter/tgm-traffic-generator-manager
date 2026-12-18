# Running tests and reading results

## Run tests page

1. **Tests**: tick Web filtering, Antivirus, Application control, IPS, or any combination. Each shows a one-line summary of what it will do (e.g. *Quick · FortiGuard test pages · all 6 groups*). Click **Customize** under a test only if you want to change it.
2. **Generators**: tick where the traffic should come from (only *ready* generators). The **Source IPs** column counts each generator's data IP plus its extra source IPs.
   - **Sources and volume → Customize** (optional):
     - *Rotate through all source IPs* (default): each request comes from the next address. Same number of requests, more clients in the logs.
     - *Every source IP makes every request*: requests × number of source IPs.
     - *Data IP only*: ignore the extra addresses.
     - **Repeat** (1–100): run the selected lists this many times.
     - **Parallel requests** (1–20): requests in flight at once per generator.
3. **Start**.

A result cell shows e.g. *blocked ×11* when the same URL was requested several times; hover it to see from how many source IPs. The CSV has a `src_ip` column.

All ticked tests go into one run. Each generator runs them one after another (web filtering, then antivirus, then application control). The run page has one section per test, with its own totals, filters and table; **Download CSV** has every request with its test type.

## Web filtering (M3)

**Customize** options: URL sources, Quick/Full and category groups.

| Choice | Meaning |
|---|---|
| FortiGuard test pages | `https://wfurltest.fortiguard.com/wftest/<id>.html`, one per FortiGuard category. Safe: harmless pages that FortiGuard rates as that category. |
| Common websites | Real sites per category. Adult / Mature Content, Potentially Liable and Security Risk use test pages only. |
| Quick / Full | One URL per category and source, or every URL in the list. |

Each generator requests the URLs one after another (delay set on **Test content**) through its FortiGate and reports each one:

| Verdict | How it is detected |
|---|---|
| **blocked** | The page contains a *block page text* line (FortiGate replacement message), or the connection was reset after the request (typical for HTTPS without deep inspection). The category printed on the block page is shown in the details. |
| **warning** | The page contains a *warning page text* line. |
| **allowed** | Any other answer. For a FortiGuard test page that is not the test page itself (captive portal, redirect), the details say so. |
| **error** | DNS failure, timeout or no connection: a network problem, not a filter decision. |

**Results** lists every run. A run page updates live: totals (click one to show only those rows), per-generator counts with a link to the live log, and a URL × generator table (hover a cell for details). **Download CSV** exports every request.

### Tips
- **The FortiGuard test pages need SSL deep inspection.** `wfurltest.fortiguard.com` answers only HTTPS (plain HTTP is refused since December 2026). Every test page shares that one hostname, so with certificate inspection the FortiGate rates them all as one category and the per-category results are meaningless. Use a firewall policy with deep inspection for the data subnet. The generators do not need the FortiGate CA certificate: the runner ignores certificate errors.
- If your FortiOS uses customized replacement messages, add a distinctive line from them under **Test content → Block page detection**.
- A generator that is not reachable over SSH shows a message on the run page; Check and Deploy it again from **Generators**.

## Antivirus (M4)

**Customize** options: HTTP and/or HTTPS, and file formats.

Each generator downloads the EICAR test file (a harmless string every antivirus engine detects) from the sources on **Test content**: plain file, `.txt`, ZIP and ZIP-inside-ZIP, over HTTP and HTTPS.

| Verdict | How it is detected |
|---|---|
| **blocked** | The page contains an *antivirus block page* line (FortiGate replacement message; the virus name is shown in the details), or the download was cut off. |
| **not detected** | The file arrived intact (the EICAR string was found, also inside ZIP archives). |
| **error** | DNS failure, timeout, no connection, or the source site did not return the file (e.g. HTTP 404). |

### Tips
- **HTTPS** downloads can only be scanned with **deep inspection**. With certificate inspection they show *not detected*; that is expected, not a FortiGate fault.
- Double ZIP needs the antivirus profile to scan nested archives; *not detected* there while the single ZIP is blocked points at archive settings.
- The generator only keeps the download in a temporary file while checking it, then deletes it.

## Application control (M5)

**Customize** options: which applications.

Each application is a few real requests to its own servers (e.g. YouTube: home page, `generate_204`, a thumbnail on `i.ytimg.com`), made in order. The default list has 17 applications: YouTube, Facebook, Instagram, TikTok, X, LinkedIn, Netflix, Spotify, WhatsApp Web, Telegram Web, Dropbox, Google Drive, OneDrive, Microsoft Teams, Zoom, ChatGPT and DNS over HTTPS.

| Verdict | How it is detected |
|---|---|
| **allowed** | The application's servers answered (any HTTP status). Details list how many requests were answered. |
| **blocked** | A request was reset, timed out, or got the *application control block page*. Details say which request; the rest are skipped. |
| **error** | Every request failed for network reasons (DNS failure, no connection). |

### Tips
- FortiGate identifies applications from its own signatures. With certificate inspection it uses the server name, which is enough for most of these applications; deep inspection sees more. The FortiGate **application control log** is the final answer, so check it alongside the portal.
- A *timed out* block usually means the FortiGate drops instead of resetting. An application showing as blocked that you did not block may also be a network problem; the live log shows each request.
- Edit the list under **Test content → Application control list**: one row per request, rows with the same name form one application, optional headers like `accept: application/dns-json`.

## IPS (M7)

**Customize** options: which attack families.

Each test case is a **benign, signature-matching** HTTP request — it matches a well-known FortiGate IPS signature but performs no real exploit, so it is safe to run repeatedly. The default list covers SQL Injection, Path Traversal, XSS, Shellshock, Log4Shell, Command Injection, File Inclusion and Scanner Recon. The payload rides in the query string, the URL path, or a request header (e.g. a Shellshock `User-Agent`).

All cases are sent to the **IPS target URL** (Settings → Test content). The target's own response does not matter — only that the request traverses a FortiGate policy with an IPS profile. The response is ignored unless it matches the *IPS block page* text.

| Verdict | How it is detected |
|---|---|
| **blocked** | The connection was reset or dropped (timed out), or returned the *IPS block page*. This is the outcome you want for an enabled signature. |
| **allowed** | The target answered normally — the IPS did not act on this request. |
| **error** | The request failed for network reasons (DNS failure, no connection). |

### Tips
- **SSL deep inspection is required.** The target is HTTPS and most signatures match the decrypted request; with certificate inspection only, the FortiGate sees just the SNI and will not trip them.
- The payloads are inert against the target host — this is standard IPS validation, not real attack traffic. The FortiGate **IPS log** is the final word on which signature fired.
- Set the target under **Test content → IPS target URL**; pick a reachable host whose path your IPS-enabled policy covers. Edit the cases under **Test content → IPS signature tests**: columns `group,name,location,payload`, where `location` is `query`, `path` or `header`.

## Test profiles

A profile saves a Run tests setup (ticked tests, Customize choices, sources and volume; not the generators).

- **Load**: pick it in the **Profile** list at the top of Run tests. Every field is filled in; change anything, then Start.
- **Save**: fill in **Save as profile → Name** at the bottom and click **Save profile**. An existing name is overwritten.
- **Delete**: load it, then **Delete profile** (not possible while a schedule uses it).
- Profiles that had *everything* ticked (all groups, formats or applications) keep covering items you add to the test content later.

Built-in profiles:

| Profile | Contents |
|---|---|
| Quick | One URL per category, plain and ZIP EICAR files over HTTP, the first 5 applications |
| Full | Every URL (test pages and common sites), every EICAR file, every application |
| Background | 10 random picks from each list per run, for schedules |

**Random pick** (Sources and volume → Customize) takes N random items from each selected list every run, so repeated runs do not send the same URLs. 0 = everything selected.

## Schedules

**Schedules** runs a profile again and again.

1. **Name**, **Test profile**, **Run every** (5 minutes to 7 days). Runs start on the interval: every 15 minutes means :00, :15, :30 and :45.
2. **Only between** (optional): e.g. 08:00 and 18:00. 22:00 and 06:00 runs overnight.
3. **Generators**: *All ready generators* (includes ones added later) or a list.
4. **Active**: untick to save it paused.

On the list: **Run now**, **Pause / Resume**, **Edit**, **Delete** (past results are kept). A schedule skips its turn while its previous run is still going, and skips generators that are not ready. The reason shows under *Last run*. Scheduled runs appear on Results with the schedule's name in front of the title; *By* shows `schedule: <name>`.

## Limits and data (Settings)

- **Requests per minute per generator** (default 600, 0 = no limit): a cap on top of the pause between requests, so parallel requests and schedules cannot flood a FortiGate or a public test site. Requires generators at version 0.8.0 or later.
- **Keep results and job logs** (default 90 days): older runs, results and job logs are deleted every hour and when you save this setting.

## Results history

- **Dashboard → Test results over time**: verdict counts per hour (last 24 hours) or per day (7 or 30 days), filterable by test and FortiGate. One row per verdict, each with its own scale; hover a bar for its count, or open **Table**.
- **Results** filters: test, FortiGate, generator and dates. **Download CSV** exports the matching results from all runs.
