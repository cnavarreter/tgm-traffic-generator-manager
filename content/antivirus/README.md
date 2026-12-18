# Antivirus test files

`files.csv` lists public downloads of the EICAR anti-malware test file, a harmless
68-byte string every antivirus engine detects (https://www.eicar.org).

| Column | Meaning |
|---|---|
| name | Label shown in results |
| format | `com` plain file, `txt` text file, `zip` ZIP, `zip2` ZIP inside a ZIP |
| url | Download URL |

The generator downloads each file through its FortiGate and reports:

- **blocked**: FortiGate replacement page instead of the file, or the download was cut off.
- **not detected**: the file arrived intact (EICAR found, also inside ZIPs).
- **error**: DNS, timeout, or the source site did not return the file.

HTTPS downloads can only be scanned with **deep inspection**; with certificate
inspection they show *not detected*. The HTTP rows test the AV profile without
that dependency.

Checked 2026-12-14: the four secure.eicar.org files over HTTPS, `eicar.com` over
plain HTTP, the wicar.org HTTP file and the ikarussecurity.com ZIP all returned
the real file. The other HTTP rows on secure.eicar.org were not checked yet.
