"""Stand-in for curl: answers like a FortiGate with a web filter profile would.

FortiGuard test page N: N % 3 == 0 blocked page, N % 9 == 2 warning page,
N == 5 connection reset, otherwise the test page. Hosts containing "nxdomain"
fail DNS; every other site is allowed.

Antivirus (only a fragment of the EICAR string is used, never the real file):
http on secure.eicar.org -> AV block page, except the double ZIP which passes;
https -> file passes; malware.wicar.org -> no connection; ikarussecurity -> 404.

Application control: tiktok.com reset, facebook.com favicon gets the block page,
dns.google times out, zoom.us fails DNS, everything else answers 200.
"""
import io
import re
import sys
import time
import zipfile

MARK = b"fake EICAR-STANDARD-ANTIVIRUS-TEST-FILE fragment"


def zipped(name, data):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr(name, data)
    return buf.getvalue()

args = sys.argv[1:]
url = args[-1]
out = args[args.index("-o") + 1]
# Source address: .250 is "not configured on this machine" (curl exit 45).
if "--interface" in args and args[args.index("--interface") + 1].endswith(".250"):
    print("curl: (45) bind failed", file=sys.stderr)
    sys.exit(45)
time.sleep(0.01)
m = re.search(r"/wftest/(\d+)\.html", url)
code, body, rc = 200, "<html><body>Welcome</body></html>", 0
host = re.sub(r"^https?://([^/]+).*$", r"\1", url)
app_rc = {"www.tiktok.com": 35, "dns.google": 28, "zoom.us": 6}.get(host)
if app_rc:
    print(f"curl: ({app_rc}) failure", file=sys.stderr)
    sys.exit(app_rc)
if url == "https://www.facebook.com/favicon.ico":
    page = "<html><h1>Application Blocked</h1><p>Facebook has been blocked by application control.</p></html>"
    open(out, "w").write(page)
    sys.stdout.write(f"403\t0.040\t{len(page)}\t{url}\t198.51.100.20")
    sys.exit(0)
if "eicar" in url:
    name = url.rsplit("/", 1)[1]
    data = {"eicar_com.zip": zipped("eicar.com", MARK),
            "eicar_com2.zip": zipped("eicar_com.zip", zipped("eicar.com", MARK))}.get(name, MARK)
    if "wicar.org" in url:
        print("curl: (7) Failed to connect", file=sys.stderr)
        sys.exit(7)
    if "ikarus" in url:
        open(out, "w").write("<html>Not Found</html>")
        sys.stdout.write(f"404\t0.050\t22\t{url}\t198.51.100.9")
        sys.exit(0)
    if url.startswith("http://") and name != "eicar_com2.zip":
        page = (f'<html><h1>High Security Alert</h1><p>You are not permitted to download the file "{name}" '
                'because it is infected with the virus "EICAR_TEST_FILE".</p></html>')
        open(out, "w").write(page)
        sys.stdout.write(f"403\t0.080\t{len(page)}\t{url}\t198.51.100.10")
        sys.exit(0)
    open(out, "wb").write(data)
    sys.stdout.write(f"200\t0.090\t{len(data)}\t{url}\t198.51.100.10")
    sys.exit(0)
if "nxdomain" in url:
    rc, body = 6, ""
elif m:
    n = int(m.group(1))
    if n == 5:
        rc, body = 56, ""
    elif n % 3 == 0:
        code, body = 403, ("<html><h1>Web Page Blocked</h1><p>You have tried to access a web page which is in violation "
                           f"of your internet usage policy.</p><p>Category: Fake Category {n}</p><p>URL: {url}</p></html>")
    elif n % 9 == 2:
        body = "<html><h1>Web Page Warning</h1><p>Proceed?</p></html>"
    else:
        body = f"<html><h1>FortiGuard Web Filtering Test Page</h1><p>Category {n}</p></html>"
open(out, "w").write(body)
if rc:
    print(f"curl: ({rc}) failure", file=sys.stderr)
    sys.exit(rc)
sys.stdout.write(f"{code}\t0.123\t{len(body)}\t{url}\t203.0.113.7")
