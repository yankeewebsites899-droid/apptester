r"""AppTester web app (single file, standard library only).
  1. Upload a project .zip  -> code scan (files are only READ, never run)
  2. Test a live app        -> only after you prove you own it
  3. Feedback box           -> saved to feedback.jsonl next to this file
On your laptop:   py apptester_app.py      then open http://127.0.0.1:8000
Online (hosting): python apptester_app.py --public   (blocks local/private targets)
When a host sets the PORT variable (Render, etc.) public mode switches on by itself.
The page can be installed as an app on phone and laptop (needs https, hosts give you that).
"""
import argparse, base64, io, ipaddress, json, os, re, secrets, socket, statistics, struct
import threading, time, traceback, urllib.error, urllib.request, webbrowser, zipfile, zlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse

PUBLIC = False
HERE = os.path.dirname(os.path.abspath(__file__))
MAX_ZIP = 25 * 1024 * 1024
SKIP_DIRS = {"node_modules", ".git", "build", "dist", "venv", ".venv", ".gradle", "__pycache__", ".idea"}
TEXT_EXT = {".py", ".js", ".ts", ".tsx", ".jsx", ".kt", ".java", ".dart", ".html", ".json", ".yml", ".yaml",
            ".toml", ".php", ".rb", ".go", ".sql", ".gradle", ".kts", ".xml", ".properties", ".env", ".swift", ".txt"}
CODE_EXT = {".py", ".js", ".ts", ".tsx", ".jsx", ".kt", ".java", ".dart", ".php", ".rb", ".go", ".swift"}
PLACEHOLDER = re.compile(r"(?i)your[_-]|example|xxxx|changeme|placeholder|<.*>|\*\*\*|process\.env|getenv|environ|BuildConfig")

# (severity, title, regex, how to fix, only these extensions, hide the matched value)
RULES = [
    ("HIGH", "AWS access key in code", r"AKIA[0-9A-Z]{16}", "Remove it, rotate the key, load keys from environment variables.", None, True),
    ("HIGH", "Private key in code", r"-----BEGIN [A-Z ]*PRIVATE KEY-----", "Never ship private keys. Remove it and create a new one.", None, True),
    ("HIGH", "Secret API key in code", r"\b(sk_live_|sk-)[A-Za-z0-9_\-]{20,}", "Keep secret keys on the server only, and rotate this one.", None, True),
    ("HIGH", "Android app marked debuggable", r"android:debuggable\s*=\s*\"true\"", "Remove it for release builds.", None, False),
    ("MEDIUM", "Hardcoded password or secret", r"(?i)(password|passwd|secret|api[_-]?key|token)\s*[:=]\s*[\"'][^\"'\s]{8,}[\"']", "Move it to an environment variable or secure store.", None, True),
    ("MEDIUM", "SQL built from text (injection risk)", r"(?i)(execute|query|rawquery|raw)\s*\(.*(f[\"']|[\"']\s*\+|\$\{)", "Use parameterised queries, never paste user input into SQL.", CODE_EXT, False),
    ("MEDIUM", "Certificate checks turned off", r"verify\s*=\s*False|TrustAllCerts|ALLOW_ALL_HOSTNAME_VERIFIER|rejectUnauthorized\s*:\s*false", "Keep TLS verification on.", None, False),
    ("MEDIUM", "CORS lets every website in", r"(?i)access-control-allow-origin[\"'\s:,]+\*|allow_origins\s*=\s*\[\s*[\"']\*|origin\s*:\s*[\"']\*[\"']", "Allow only your own domains.", None, False),
    ("MEDIUM", "Android allows unencrypted traffic", r"usesCleartextTraffic\s*=\s*\"true\"", "Use HTTPS only.", None, False),
    ("LOW", "Debug mode switched on", r"(?i)\bdebug\s*=\s*true\b", "Turn debug off in production.", CODE_EXT, False),
    ("LOW", "eval/exec used", r"\b(eval|exec)\s*\(", "Avoid running text as code.", {".py", ".js", ".ts"}, False),
]
RULES = [(s, t, re.compile(rx), fix, ex, hide) for s, t, rx, fix, ex, hide in RULES]
JWT = re.compile(r"eyJ[A-Za-z0-9_\-]{10,}\.([A-Za-z0-9_\-]{10,})\.[A-Za-z0-9_\-]{10,}")


def finding(sev, title, file, line, snippet, fix, heuristic=False):
    return {"sev": sev, "title": title, "file": file, "line": line, "snippet": snippet, "fix": fix, "heuristic": heuristic}


def jwt_role(m):
    try:
        p = m.group(1) + "=" * (-len(m.group(1)) % 4)
        return json.loads(base64.urlsafe_b64decode(p)).get("role")
    except Exception:
        return None


def scan_zip(data):
    try:
        z = zipfile.ZipFile(io.BytesIO(data))
    except zipfile.BadZipFile:
        raise ValueError("That is not a valid .zip file.")
    infos = [i for i in z.infolist() if not i.is_dir()]
    if len(infos) > 3000 or sum(i.file_size for i in infos) > 200 * 1024 * 1024:
        raise ValueError("Project too big (max 3000 files and 200 MB unzipped).")
    out, names, texts, scanned = [], [], [], 0
    for i in infos:
        parts = i.filename.replace("\\", "/").split("/")
        if any(p in SKIP_DIRS for p in parts[:-1]):
            continue
        base, ext = parts[-1], os.path.splitext(parts[-1])[1].lower()
        names.append(i.filename)
        if base.startswith(".env") and base not in (".env.example", ".env.sample", ".env.template"):
            out.append(finding("HIGH", ".env file included in the project", i.filename, 0, "(contents hidden)",
                               "Never share or commit .env files. Rotate every key inside it."))
        if ext not in TEXT_EXT or i.file_size > 400_000:
            continue
        with z.open(i) as fh:
            text = fh.read(400_001).decode("utf-8", "ignore")
        scanned += 1
        texts.append(text.lower())
        for n, line in enumerate(text.splitlines(), 1):
            if len(line) > 600:
                continue
            for m in JWT.finditer(line):
                if jwt_role(m) == "service_role":
                    out.append(finding("HIGH", "Supabase service_role key in code", i.filename, n, "(key hidden)",
                                       "This key bypasses ALL security rules. Keep it on a server only, rotate it now."))
            for sev, title, rx, fix, exts, hide in RULES:
                if (exts and ext not in exts) or not rx.search(line):
                    continue
                if title.startswith("Hardcoded") and PLACEHOLDER.search(line):
                    continue
                out.append(finding(sev, title, i.filename, n, "(value hidden)" if hide else line.strip()[:140], fix))
    allt = "\n".join(texts)[:5_000_000]
    if re.search(r"/(login|signin|sign_in|sign-in)\b", allt) and not re.search(r"rate.?limit|throttl|slowapi|limiter|lockout|too many", allt):
        out.append(finding("MEDIUM", "Login found, but no sign of rate limiting", "(whole project)", 0, "",
                           "Limit login attempts per account/IP so passwords can't be guessed endlessly.", True))
    if re.search(r"\b(refund|payout|withdraw|transfer)\b", allt) and not re.search(r"transaction|atomic|for update|idempot|\block\b|unique", allt):
        out.append(finding("MEDIUM", "Money actions found, but no locking or transactions", "(whole project)", 0, "",
                           "Make refunds/payouts safe against double taps: database transaction, lock, or idempotency key.", True))
    if "supabase" in allt and not re.search(r"create policy|enable row level security", allt):
        out.append(finding("MEDIUM", "Supabase used, but no row-level-security rules found", "(whole project)", 0, "",
                           "If your tables have no RLS policies, anyone with your public key can read them. Check in Supabase.", True))
    order = {"HIGH": 0, "MEDIUM": 1, "LOW": 2}
    out.sort(key=lambda f: order[f["sev"]])
    return {"files": len(names), "scanned": scanned, "findings": out[:150], "total": len(out)}


# ---------------- live testing ----------------
class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


OPENER = urllib.request.build_opener(NoRedirect)
TOKENS = {}          # host -> (token, expires)
RATE = {}            # ip -> [timestamps]


def fetch(url, method="GET", data=None, headers=None, timeout=10):
    req = urllib.request.Request(url, data=data, method=method, headers=headers or {})
    try:
        with OPENER.open(req, timeout=timeout) as r:
            return r.status, {k.lower(): v for k, v in r.headers.items()}, r.read(20000)
    except urllib.error.HTTPError as e:
        return e.code, {k.lower(): v for k, v in e.headers.items()}, e.read(20000)
    except Exception:
        return 0, {}, b""


def check_target(url):
    u = urlparse((url or "").strip())
    if u.scheme not in ("http", "https") or not u.hostname:
        raise ValueError("Enter a full web address, like https://myapp.com")
    try:
        infos = socket.getaddrinfo(u.hostname, u.port or (443 if u.scheme == "https" else 80), proto=socket.IPPROTO_TCP)
    except OSError:
        raise ValueError("Could not find that address.")
    ips = [ipaddress.ip_address(i[4][0].split("%")[0]) for i in infos]
    loop = all(ip.is_loopback for ip in ips)
    if loop and PUBLIC:
        raise ValueError("Local addresses are not allowed on the public version.")
    if not loop and any(ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved
                        or ip.is_multicast or ip.is_unspecified for ip in ips):
        raise ValueError("That address points inside a private network, which is not allowed.")
    return u, loop


def challenge(url):
    u, loop = check_target(url)
    if loop:
        return {"verified": True, "note": "Local address on your own computer, no proof needed."}
    token = "apptester-" + secrets.token_hex(12)
    TOKENS[u.hostname] = (token, time.time() + 3600)
    return {"verified": False, "token": token, "path": "/.well-known/apptester-verify.txt"}


def is_verified(u, loop):
    if loop:
        return True
    tok = TOKENS.get(u.hostname)
    if not tok or tok[1] < time.time():
        return False
    s, _, body = fetch(f"{u.scheme}://{u.netloc}/.well-known/apptester-verify.txt")
    return s == 200 and tok[0] in body.decode("utf-8", "ignore")


def add(out, status, title, detail):
    out.append({"status": status, "title": title, "detail": detail})


def load_check(origin):
    results, worst = [], "pass"
    for users in (10, 25, 50):
        res = []

        def one():
            for _ in range(5):
                t = time.time()
                s, _, _ = fetch(origin + "/", timeout=15)
                res.append((s == 200, time.time() - t))
        ths = [threading.Thread(target=one) for _ in range(users)]
        [t.start() for t in ths]
        [t.join() for t in ths]
        good = sorted(d for ok, d in res if ok)
        err = len(res) - len(good)
        p95 = good[max(int(len(good) * 0.95) - 1, 0)] if good else 0
        bad = err > 0 or p95 > 1.5
        worst = "warn" if bad else worst
        results.append(f"{users} users: avg {int(statistics.mean(good) * 1000) if good else 0} ms, "
                       f"slowest 5% {int(p95 * 1000)} ms, errors {err}" + ("  <- struggling" if bad else ""))
    return worst, " | ".join(results)


def live_checks(u, post_url, post_body, auth):
    origin, out = f"{u.scheme}://{u.netloc}", []
    s, h, _ = fetch(origin + "/")
    if s == 0:
        raise ValueError("Could not reach that app. Is it running?")
    add(out, "pass", "App reachable", f"Home page answered with status {s}.")
    if u.scheme == "http" and not u.hostname in ("127.0.0.1", "localhost"):
        add(out, "warn", "Not using HTTPS", "Traffic can be read on the way. Use HTTPS.")
    miss = [n for n in ("x-content-type-options", "content-security-policy", "x-frame-options") if n not in h]
    if u.scheme == "https" and "strict-transport-security" not in h:
        miss.append("strict-transport-security")
    add(out, "warn" if miss else "pass", "Browser security headers", ("Missing: " + ", ".join(miss)) if miss else "All present.")
    if h.get("access-control-allow-origin") == "*":
        add(out, "warn", "CORS open to every website", "Access-Control-Allow-Origin is *. Allow only your own domains.")
    for path, marker in (("/.env", b"="), ("/.git/config", b"[core]")):
        s2, h2, b2 = fetch(origin + path)
        leaked = s2 == 200 and marker in b2 and b"<html" not in b2.lower()
        add(out, "fail" if leaked else "pass", f"Secret file {path}", "PUBLICLY READABLE. Remove it and rotate keys." if leaked else "Not exposed.")
    st, detail = load_check(origin)
    add(out, st, "Load (up to 50 users at once, capped)", detail)
    if post_url:
        p = urlparse(post_url)
        if p.netloc != u.netloc:
            raise ValueError("The double-tap address must be on the same site you verified.")
        hdr = {"Content-Type": "application/json"}
        if ":" in auth:
            k, v = auth.split(":", 1)
            hdr[k.strip()] = v.strip()
        codes, bar = [], threading.Barrier(10)

        def tap():
            bar.wait()
            codes.append(fetch(post_url, "POST", (post_body or "{}").encode(), hdr)[0])
        ths = [threading.Thread(target=tap) for _ in range(10)]
        [t.start() for t in ths]
        [t.join() for t in ths]
        ok = sum(1 for c in codes if 200 <= c < 300)
        seen = ", ".join(f"{c}x{codes.count(c)}" for c in sorted(set(codes)))
        if ok > 1:
            add(out, "warn", "Double-tap", f"10 identical requests at once, {ok} succeeded ({seen}). If this action should only work once (refund, redeem, pay), that is a bug.")
        elif ok == 1:
            add(out, "pass", "Double-tap", f"10 identical requests at once, only 1 succeeded ({seen}).")
        else:
            add(out, "info", "Double-tap", f"None succeeded ({seen}). It probably needs login or a different body, so nothing was proven.")
    return out


# ---------------- install-as-app files (icon, manifest, service worker) ----------------
ICONS = {}


def make_icon(size):
    """Green square with a white tick, built as a PNG with the standard library only."""
    def dist(px, py, ax, ay, bx, by):
        dx, dy = bx - ax, by - ay
        t = max(0, min(1, ((px - ax) * dx + (py - ay) * dy) / (dx * dx + dy * dy)))
        return ((px - ax - t * dx) ** 2 + (py - ay - t * dy) ** 2) ** 0.5
    rows = []
    for y in range(size):
        row = bytearray([0])
        fy = y / size
        for x in range(size):
            fx = x / size
            d = min(dist(fx, fy, .28, .52, .44, .68), dist(fx, fy, .44, .68, .74, .34))
            row += b"\xff\xff\xff" if d < .055 else b"\x16\xa3\x4a"
        rows.append(bytes(row))

    def chunk(t, d):
        return struct.pack(">I", len(d)) + t + d + struct.pack(">I", zlib.crc32(t + d) & 0xffffffff)
    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", size, size, 8, 2, 0, 0, 0))
            + chunk(b"IDAT", zlib.compress(b"".join(rows))) + chunk(b"IEND", b""))


MANIFEST = json.dumps({
    "name": "AppTester", "short_name": "AppTester", "start_url": "/", "scope": "/", "display": "standalone",
    "background_color": "#F8FAFC", "theme_color": "#16A34A",
    "description": "Find common security and reliability problems in vibe-coded apps.",
    "icons": [{"src": "/icon-192.png", "sizes": "192x192", "type": "image/png", "purpose": "any maskable"},
              {"src": "/icon-512.png", "sizes": "512x512", "type": "image/png", "purpose": "any maskable"}]})

SW = """const C='apptester-v1';
self.addEventListener('install',e=>{self.skipWaiting()});
self.addEventListener('activate',e=>{e.waitUntil(clients.claim())});
self.addEventListener('fetch',e=>{
  if(e.request.method!=='GET'||new URL(e.request.url).origin!==location.origin)return;
  e.respondWith(fetch(e.request).then(r=>{const c=r.clone();caches.open(C).then(x=>x.put(e.request,c));return r})
    .catch(()=>caches.match(e.request).then(m=>m||new Response('You are offline. AppTester needs internet to test things.',{status:503}))));
});"""


# ---------------- web server ----------------
PAGE = """<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>AppTester</title>
<link rel="manifest" href="/manifest.webmanifest"><meta name="theme-color" content="#16A34A">
<link rel="icon" href="/icon-192.png"><link rel="apple-touch-icon" href="/icon-192.png">
<style>
body{font-family:Segoe UI,Arial,sans-serif;background:#F8FAFC;color:#111827;margin:0;padding:20px}
.w{max-width:780px;margin:0 auto} h1{font-size:22px;margin:0} .sub{color:#6B7280;font-size:14px;margin:4px 0 16px}
.c{background:#fff;border:1px solid #E5E7EB;border-radius:6px;padding:16px;margin-bottom:14px}
h2{font-size:16px;margin:0 0 4px} p{margin:4px 0 10px;font-size:14px;color:#374151}
input[type=text],textarea{width:100%;box-sizing:border-box;padding:7px;border:1px solid #D1D5DB;border-radius:4px;font:inherit;font-size:13px;margin-bottom:8px}
button{border:0;border-radius:4px;padding:5px 10px;font-size:12px;color:#fff;cursor:pointer;margin-right:6px}
.b1{background:#16A34A} .b2{background:#15803D} .b3{background:#D97706}
#inst{display:none;margin-bottom:12px}
.f{border-left:4px solid #6B7280;padding:6px 10px;margin:8px 0;background:#F9FAFB;font-size:13px}
.HIGH,.fail{border-color:#B91C1C} .MEDIUM,.warn{border-color:#D97706} .pass{border-color:#16A34A}
.t{font-weight:600} .m{color:#6B7280;font-size:12px} code{font-size:12px} .note{font-size:12px;color:#6B7280}
</style></head><body><div class="w"><h1>AppTester</h1>
<p class="sub">Find common security and reliability problems in vibe-coded apps. Free.</p>
<div id="inst"><button class="b2" onclick="inst()">Install AppTester as an app</button></div>
<div class="c"><h2>1. Scan your code</h2><p>Upload your project as a .zip. Files are only read, never run.</p>
<input type="file" id="zip" accept=".zip"><br><button class="b1" onclick="scan()">Scan</button><div id="r1"></div></div>
<div class="c"><h2>2. Test a live app</h2><p>Only for apps you own. Public sites need a small proof-of-ownership file first.</p>
<input type="text" id="url" placeholder="https://myapp.com">
<button class="b2" onclick="chal()">Get verification code</button><div id="v"></div>
<details><summary class="note">Optional: double-tap test on one action</summary>
<p class="note">Sends the same POST 10 times at once. It really runs, so use a test account or test environment.</p>
<input type="text" id="purl" placeholder="https://myapp.com/api/refund">
<input type="text" id="auth" placeholder="Header, e.g. Authorization: Bearer abc (optional)">
<textarea id="pbody" rows="2" placeholder='JSON body, e.g. {"order_id":1} (optional)'></textarea></details>
<button class="b1" onclick="live()">Run live checks</button><div id="r2"></div></div>
<div class="c"><h2>3. Tell us what you think</h2><p>Was this useful? What is missing?</p>
<textarea id="fb" rows="3"></textarea><button class="b3" onclick="fbk()">Send feedback</button><span id="r3" class="note"></span></div>
<p class="note">A pattern scan is not a full security audit. A clean result does not prove an app is safe.</p></div>
<script>
const $=i=>document.getElementById(i);
if('serviceWorker' in navigator)navigator.serviceWorker.register('/sw.js');
let dp=null;
addEventListener('beforeinstallprompt',e=>{e.preventDefault();dp=e;$('inst').style.display='block'});
addEventListener('appinstalled',()=>{$('inst').style.display='none'});
async function inst(){if(!dp)return;dp.prompt();await dp.userChoice;dp=null;$('inst').style.display='none'}
function el(t,c,x){const e=document.createElement(t);if(c)e.className=c;if(x!==undefined)e.textContent=x;return e}
async function post(p,body,json){const r=await fetch(p,{method:'POST',body:json?JSON.stringify(body):body});return r.json()}
function show(box,msg){box.replaceChildren(el('p','m',msg))}
async function scan(){const f=$('zip').files[0],b=$('r1');if(!f)return show(b,'Choose a .zip first.');show(b,'Scanning...');
 const d=await post('/api/scan',f,false);if(d.error)return show(b,d.error);
 b.replaceChildren(el('p','t','Scanned '+d.scanned+' of '+d.files+' files. '+d.total+' finding(s).'));
 d.findings.forEach(x=>{const c=el('div','f '+x.sev);c.append(el('div','t',x.sev+': '+x.title+(x.heuristic?' (heuristic, please verify)':'')));
  c.append(el('div','m',x.file+(x.line?':'+x.line:'')));if(x.snippet)c.append(el('code','',x.snippet));c.append(el('div','',x.fix));b.append(c)})}
async function chal(){const b=$('v');show(b,'...');const d=await post('/api/challenge',{url:$('url').value},true);
 if(d.error)return show(b,d.error);if(d.verified)return show(b,d.note);
 b.replaceChildren(el('p','','On your site, make this file available:'),el('code','',d.path),el('p','','containing exactly this text:'),el('code','',d.token),
  el('p','m','Then press Run live checks. The code works for 1 hour.'))}
async function live(){const b=$('r2');show(b,'Running (about 30 seconds)...');
 const d=await post('/api/live',{url:$('url').value,post_url:$('purl').value,post_body:$('pbody').value,auth:$('auth').value},true);
 if(d.error)return show(b,d.error);b.replaceChildren();
 d.checks.forEach(x=>{const c=el('div','f '+x.status);c.append(el('div','t',x.status.toUpperCase()+': '+x.title),el('div','',x.detail));b.append(c)})}
async function fbk(){const d=await post('/api/feedback',{text:$('fb').value},true);$('r3').textContent=d.error||'Thank you!';if(!d.error)$('fb').value=''}
</script></body></html>"""


class H(BaseHTTPRequestHandler):
    def reply(self, code, data, ctype="application/json"):
        if isinstance(data, bytes):
            body = data
        else:
            body = data.encode() if isinstance(data, str) else json.dumps(data).encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype if ctype.startswith("image/") else ctype + "; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(body)

    def read(self, cap):
        n = int(self.headers.get("Content-Length") or 0)
        if n > cap:
            raise ValueError("That upload is too large.")
        return self.rfile.read(n)

    def do_GET(self):
        path = urlparse(self.path).path
        if path == "/":
            self.reply(200, PAGE, "text/html")
        elif path == "/manifest.webmanifest":
            self.reply(200, MANIFEST, "application/manifest+json")
        elif path == "/sw.js":
            self.reply(200, SW, "application/javascript")
        elif path in ("/icon-192.png", "/icon-512.png"):
            size = 192 if "192" in path else 512
            if size not in ICONS:
                ICONS[size] = make_icon(size)
            self.reply(200, ICONS[size], "image/png")
        else:
            self.reply(404, {"error": "not found"})

    def do_POST(self):
        path = urlparse(self.path).path
        try:
            if path == "/api/scan":
                return self.reply(200, scan_zip(self.read(MAX_ZIP)))
            req = json.loads(self.read(100_000) or b"{}")
            if path == "/api/challenge":
                return self.reply(200, challenge(req.get("url")))
            if path == "/api/live":
                # behind a host's proxy the real visitor address is in X-Forwarded-For
                ip = (self.headers.get("X-Forwarded-For") or self.client_address[0]).split(",")[0].strip()
                if PUBLIC:
                    RATE[ip] = [t for t in RATE.get(ip, []) if t > time.time() - 3600]
                    if len(RATE[ip]) >= 10:
                        raise ValueError("Too many live tests from your address. Try again later.")
                    RATE[ip].append(time.time())
                u, loop = check_target(req.get("url"))
                if not is_verified(u, loop):
                    raise ValueError("Ownership not proven yet. Press 'Get verification code' and add the file first.")
                return self.reply(200, {"checks": live_checks(u, (req.get("post_url") or "").strip(),
                                                              req.get("post_body") or "", req.get("auth") or "")})
            if path == "/api/feedback":
                text = (req.get("text") or "").strip()[:2000]
                if not text:
                    raise ValueError("Write something first.")
                with open(os.path.join(HERE, "feedback.jsonl"), "a", encoding="utf-8") as f:
                    f.write(json.dumps({"time": time.strftime("%Y-%m-%d %H:%M"), "text": text}) + "\n")
                return self.reply(200, {"ok": True})
            self.reply(404, {"error": "not found"})
        except ValueError as e:
            self.reply(400, {"error": str(e)})
        except Exception:
            traceback.print_exc()
            self.reply(500, {"error": "Something went wrong on our side."})

    def log_message(self, *a):
        pass


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=int(os.environ.get("PORT", 8000)))
    ap.add_argument("--public", action="store_true")
    a = ap.parse_args()
    PUBLIC = a.public or "PORT" in os.environ      # hosts set PORT, so online = public mode
    srv = ThreadingHTTPServer(("0.0.0.0" if PUBLIC else "127.0.0.1", a.port), H)
    print(f"AppTester running on port {a.port}   (Ctrl+C to stop)")
    if not PUBLIC:
        webbrowser.open(f"http://127.0.0.1:{a.port}")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        print("Stopped.")
