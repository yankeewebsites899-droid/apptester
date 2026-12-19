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
    """Black square with a green tick, built as a PNG with the standard library only."""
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
            row += b"\x22\xc5\x5e" if d < .055 else b"\x00\x00\x00"
        rows.append(bytes(row))

    def chunk(t, d):
        return struct.pack(">I", len(d)) + t + d + struct.pack(">I", zlib.crc32(t + d) & 0xffffffff)
    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", size, size, 8, 2, 0, 0, 0))
            + chunk(b"IDAT", zlib.compress(b"".join(rows))) + chunk(b"IEND", b""))


MANIFEST = json.dumps({
    "name": "AppTester", "short_name": "AppTester", "start_url": "/", "scope": "/", "display": "standalone",
    "background_color": "#000000", "theme_color": "#000000",
    "description": "Find common security and reliability problems in vibe-coded apps.",
    "icons": [{"src": "/icon-192.png", "sizes": "192x192", "type": "image/png", "purpose": "any maskable"},
              {"src": "/icon-512.png", "sizes": "512x512", "type": "image/png", "purpose": "any maskable"}]})

SW = """const C='apptester-v2';
self.addEventListener('install',e=>{self.skipWaiting()});
self.addEventListener('activate',e=>{e.waitUntil(clients.claim())});
self.addEventListener('fetch',e=>{
  if(e.request.method!=='GET'||new URL(e.request.url).origin!==location.origin)return;
  e.respondWith(fetch(e.request).then(r=>{const c=r.clone();caches.open(C).then(x=>x.put(e.request,c));return r})
    .catch(()=>caches.match(e.request).then(m=>m||new Response('You are offline. AppTester needs internet to test things.',{status:503}))));
});"""


# ---------------- web server ----------------
PAGE = """<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">
<title>AppTester</title>
<link rel="manifest" href="/manifest.webmanifest"><meta name="theme-color" content="#000000">
<link rel="icon" href="/icon-192.png"><link rel="apple-touch-icon" href="/icon-192.png">
<style>
:root{--bg:#050505;--card:#0d110e;--line:#1d2a21;--tx:#f4f4f4;--mut:#8b968e;--g:#22c55e;--g2:#15803d}
*{box-sizing:border-box}
html{scroll-behavior:smooth}
body{font-family:"Segoe UI",system-ui,Arial,sans-serif;background:var(--bg);color:var(--tx);margin:0;padding:0 18px 30px;-webkit-font-smoothing:antialiased}
.w{max-width:780px;margin:0 auto}
.hero{position:relative;height:270px;margin:0 -18px 8px;overflow:hidden;border-bottom:1px solid var(--line)}
#cv{position:absolute;inset:0;width:100%;height:100%;display:block}
.ht{position:absolute;left:18px;bottom:18px;right:18px;max-width:780px;margin:0 auto}
@media(min-width:800px){.ht{left:calc(50% - 390px)}}
.tag{display:inline-flex;align-items:center;gap:7px;font-size:11px;letter-spacing:.14em;text-transform:uppercase;color:var(--g);margin-bottom:6px}
.dot{width:7px;height:7px;background:var(--g);border-radius:50%;animation:pl 1.8s ease-in-out infinite}
@keyframes pl{0%{box-shadow:0 0 0 0 rgba(34,197,94,.7)}70%{box-shadow:0 0 0 8px rgba(34,197,94,0)}100%{box-shadow:0 0 0 0 rgba(34,197,94,0)}}
h1{font-size:34px;margin:0;letter-spacing:-.02em;font-weight:700}
.sub{color:var(--mut);font-size:14px;margin:4px 0 0;max-width:420px}
.c{--rx:0deg;--ry:0deg;--ty:0px;background:var(--card);border:1px solid var(--line);border-radius:6px;padding:16px;margin:14px 0;
 transform:perspective(900px) rotateX(var(--rx)) rotateY(var(--ry)) translateY(var(--ty));
 transition:transform .3s cubic-bezier(.2,.7,.2,1),opacity .7s ease,border-color .3s,box-shadow .3s}
.c:hover{border-color:#2c4a35;box-shadow:0 10px 30px -12px rgba(34,197,94,.25)}
.rv{opacity:0;--ty:22px}.rv.in{opacity:1;--ty:0px}
h2{font-size:16px;margin:0 0 4px;display:flex;align-items:center;gap:8px}
h2 b{display:inline-grid;place-items:center;width:20px;height:20px;border-radius:4px;background:var(--g);color:#031008;font-size:12px}
p{margin:4px 0 10px;font-size:14px;color:#b9c2bc}
input[type=text],textarea{width:100%;padding:8px;background:#080b09;color:var(--tx);border:1px solid var(--line);border-radius:4px;font:inherit;font-size:13px;margin-bottom:8px;outline:0;transition:border-color .25s,box-shadow .25s}
input[type=text]:focus,textarea:focus{border-color:var(--g);box-shadow:0 0 0 3px rgba(34,197,94,.15)}
input[type=file]{font-size:13px;color:var(--mut);margin-bottom:8px;max-width:100%}
input[type=file]::file-selector-button{background:#161d18;color:var(--tx);border:1px solid var(--line);border-radius:4px;padding:5px 10px;margin-right:10px;cursor:pointer;font-size:12px}
button{border:0;border-radius:4px;padding:5px 10px;font-size:12px;font-weight:600;cursor:pointer;margin-right:6px;transition:transform .15s,box-shadow .25s,filter .2s}
button:hover{transform:translateY(-1px);filter:brightness(1.1)}
button:active{transform:scale(.96)}
.b1{background:var(--g);color:#031008}.b1:hover{box-shadow:0 6px 18px -6px rgba(34,197,94,.7)}
.b2{background:var(--g2);color:#fff}
.b3{background:#fff;color:#000}
#inst{display:none;margin:10px 0 0}
summary{cursor:pointer}
.bar{height:2px;background:var(--line);border-radius:2px;overflow:hidden;margin:8px 0}
.bar i{display:block;height:100%;width:40%;background:var(--g);animation:ld 1.1s ease-in-out infinite}
@keyframes ld{0%{transform:translateX(-100%)}100%{transform:translateX(260%)}}
.f{border-left:3px solid #555;padding:7px 10px;margin:8px 0;background:#0a0e0b;font-size:13px;border-radius:0 4px 4px 0;animation:up .45s cubic-bezier(.2,.7,.2,1) both;animation-delay:calc(var(--i,0)*55ms)}
@keyframes up{from{opacity:0;transform:translateY(10px)}to{opacity:1;transform:none}}
.HIGH,.fail{border-color:#ef4444}.MEDIUM,.warn{border-color:#f59e0b}.pass{border-color:var(--g)}.info{border-color:#6b7280}
.t{font-weight:600}.m{color:var(--mut);font-size:12px}code{font-size:12px;color:var(--g);word-break:break-all}.note{font-size:12px;color:var(--mut)}
@media(prefers-reduced-motion:reduce){*{animation:none!important;transition:none!important}.rv{opacity:1;--ty:0px}}
</style></head><body><div class="w">
<div class="hero"><canvas id="cv"></canvas><div class="ht">
<div class="tag"><span class="dot"></span>Free &middot; No sign-up</div>
<h1>AppTester</h1><p class="sub">Find common security and reliability problems in vibe-coded apps.</p>
<div id="inst"><button class="b2" onclick="inst()">Install as an app</button></div></div></div>
<div class="c rv"><h2><b>1</b>Scan your code</h2><p>Upload your project as a .zip. Files are only read, never run.</p>
<input type="file" id="zip" accept=".zip"><br><button class="b1" onclick="scan()">Scan</button><div id="r1"></div></div>
<div class="c rv"><h2><b>2</b>Test a live app</h2><p>Only for apps you own. Public sites need a small proof-of-ownership file first.</p>
<input type="text" id="url" placeholder="https://myapp.com">
<button class="b2" onclick="chal()">Get verification code</button><div id="v"></div>
<details><summary class="note">Optional: double-tap test on one action</summary>
<p class="note">Sends the same POST 10 times at once. It really runs, so use a test account or test environment.</p>
<input type="text" id="purl" placeholder="https://myapp.com/api/refund">
<input type="text" id="auth" placeholder="Header, e.g. Authorization: Bearer abc (optional)">
<textarea id="pbody" rows="2" placeholder='JSON body, e.g. {"order_id":1} (optional)'></textarea></details>
<button class="b1" onclick="live()">Run live checks</button><div id="r2"></div></div>
<div class="c rv"><h2><b>3</b>Tell us what you think</h2><p>Was this useful? What is missing?</p>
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
function show(box,msg,load){box.replaceChildren(el('p','m',msg));if(load){const b=el('div','bar');b.append(el('i'));box.append(b)}}
function item(cls,i){const c=el('div','f '+cls);c.style.setProperty('--i',Math.min(i,14));return c}
let busy=0,want=0;
async function scan(){const f=$('zip').files[0],b=$('r1');if(!f)return show(b,'Choose a .zip first.');show(b,'Scanning...',1);want=1;
 try{const d=await post('/api/scan',f,false);if(d.error)return show(b,d.error);
 b.replaceChildren(el('p','t','Scanned '+d.scanned+' of '+d.files+' files. '+d.total+' finding(s).'));
 d.findings.forEach((x,i)=>{const c=item(x.sev,i);c.append(el('div','t',x.sev+': '+x.title+(x.heuristic?' (heuristic, please verify)':'')));
  c.append(el('div','m',x.file+(x.line?':'+x.line:'')));if(x.snippet)c.append(el('code','',x.snippet));c.append(el('div','',x.fix));b.append(c)})
 }catch(e){show(b,'Could not reach the server. Try again.')}finally{want=0}}
async function chal(){const b=$('v');show(b,'...');try{const d=await post('/api/challenge',{url:$('url').value},true);
 if(d.error)return show(b,d.error);if(d.verified)return show(b,d.note);
 b.replaceChildren(el('p','','On your site, make this file available:'),el('code','',d.path),el('p','','containing exactly this text:'),el('code','',d.token),
  el('p','m','Then press Run live checks. The code works for 1 hour.'))}catch(e){show(b,'Could not reach the server.')}}
async function live(){const b=$('r2');show(b,'Running (about 30 seconds)...',1);want=1;
 try{const d=await post('/api/live',{url:$('url').value,post_url:$('purl').value,post_body:$('pbody').value,auth:$('auth').value},true);
 if(d.error)return show(b,d.error);b.replaceChildren();
 d.checks.forEach((x,i)=>{const c=item(x.status,i);c.append(el('div','t',x.status.toUpperCase()+': '+x.title),el('div','',x.detail));b.append(c)})
 }catch(e){show(b,'Could not reach the server. Try again.')}finally{want=0}}
async function fbk(){try{const d=await post('/api/feedback',{text:$('fb').value},true);$('r3').textContent=d.error||'Thank you!';if(!d.error)$('fb').value=''}catch(e){$('r3').textContent='Could not send.'}}

/* scroll reveal + 3D card tilt (mouse only, so phones stay smooth) */
const io=new IntersectionObserver(es=>es.forEach(e=>{if(e.isIntersecting){e.target.classList.add('in');io.unobserve(e.target)}}),{threshold:.08});
document.querySelectorAll('.rv').forEach((c,i)=>{c.style.transitionDelay=(i*90)+'ms';io.observe(c);
 setTimeout(()=>{c.style.transitionDelay='0ms'},1500+i*90);
 c.addEventListener('pointermove',e=>{if(e.pointerType!=='mouse')return;const r=c.getBoundingClientRect();
  c.style.setProperty('--ry',(((e.clientX-r.left)/r.width-.5)*5).toFixed(2)+'deg');c.style.setProperty('--rx',((.5-(e.clientY-r.top)/r.height)*4).toFixed(2)+'deg')});
 c.addEventListener('pointerleave',()=>{c.style.setProperty('--rx','0deg');c.style.setProperty('--ry','0deg')})});

/* live 3D hero: rotating wireframe, reacts to pointer, speeds up while testing */
(function(){
const cv=$('cv'),cx=cv.getContext('2d'),still=matchMedia('(prefers-reduced-motion:reduce)').matches;
let W,H,D;function size(){D=Math.min(devicePixelRatio||1,2);const r=cv.getBoundingClientRect();W=r.width;H=r.height;cv.width=W*D;cv.height=H*D;cx.setTransform(D,0,0,D,0,0)}
size();
const t=(1+Math.sqrt(5))/2,nrm=v=>{const l=Math.hypot(v[0],v[1],v[2]);return v.map(c=>c/l)};
const V=[[-1,t,0],[1,t,0],[-1,-t,0],[1,-t,0],[0,-1,t],[0,1,t],[0,-1,-t],[0,1,-t],[t,0,-1],[t,0,1],[-t,0,-1],[-t,0,1]].map(nrm);
const E=[];for(let i=0;i<12;i++)for(let j=i+1;j<12;j++){const d=Math.hypot(V[i][0]-V[j][0],V[i][1]-V[j][1],V[i][2]-V[j][2]);if(Math.abs(d-1.0515)<.02)E.push([i,j])}
const O=[[1,0,0],[-1,0,0],[0,1,0],[0,-1,0],[0,0,1],[0,0,-1]],OE=[];
for(let i=0;i<6;i++)for(let j=i+1;j<6;j++)if(i>>1!==j>>1)OE.push([i,j]);
const P=Array.from({length:46},()=>[Math.random()*2-1,Math.random()*2-1,Math.random()*2-1]);
let ax=.5,ay=0,mx=0,my=0,tx=0,ty=0,sp=.004,T=0,run=true;
addEventListener('pointermove',e=>{tx=(e.clientX/innerWidth-.5)*2;ty=(e.clientY/innerHeight-.5)*2},{passive:true});
function rot(v,a,b){let[x,y,z]=v,c=Math.cos(a),s=Math.sin(a);[x,z]=[x*c+z*s,-x*s+z*c];c=Math.cos(b);s=Math.sin(b);[y,z]=[y*c-z*s,y*s+z*c];return[x,y,z]}
function frame(){
 T+=.016;busy+=(want-busy)*.06;mx+=(tx-mx)*.05;my+=(ty-my)*.05;
 if(!still)ay+=sp+busy*.03;
 const wide=W>560,ox=wide?W*.74:W*.5,oy=wide?H*.5:H*.36,R=Math.min(H*(wide?.34:.27),130),f=3.4,sweep=Math.sin(T*(1.1+busy*2.5));
 cx.clearRect(0,0,W,H);
 const prj=(v,s)=>{const[x,y,z]=rot(rot(v,ay+mx*.6,ax+my*.35),0,0);const k=f/(f+z*s);return{x:ox+x*s*R*k,y:oy+y*s*R*k,z,k,y0:y}};
 P.forEach(p=>{p[1]-=.0008+busy*.004;if(p[1]<-1)p[1]=1;const q=prj(p,1.7);cx.fillStyle='rgba(34,197,94,'+(.12+.25*(q.z+1)/2)+')';cx.fillRect(q.x,q.y,1.6*q.k,1.6*q.k)});
 const draw=(vs,es,s,col,w)=>{const q=vs.map(v=>prj(v,s));
  es.forEach(([i,j])=>{const a=q[i],b=q[j],al=.22+.55*((a.z+b.z)/2+1)/2;cx.strokeStyle='rgba('+col+','+al+')';cx.lineWidth=w;cx.beginPath();cx.moveTo(a.x,a.y);cx.lineTo(b.x,b.y);cx.stroke()});
  q.forEach(a=>{const hit=Math.abs(a.y0-sweep)<.22,r=(hit?4.2:2.4)*a.k;
   if(hit){cx.fillStyle='rgba(34,197,94,.18)';cx.beginPath();cx.arc(a.x,a.y,r*3,0,7);cx.fill()}
   cx.fillStyle=hit?'#22c55e':'rgba(244,244,244,'+(.45+.4*(a.z+1)/2)+')';cx.beginPath();cx.arc(a.x,a.y,r,0,7);cx.fill()})};
 draw(V,E,1,'34,197,94',1.1);
 draw(O,OE,.45,'244,244,244',.8);
 requestAnimationFrame(loop)}
function loop(){if(run&&!still)frame()}
if(still){frame()}else{requestAnimationFrame(loop)}
document.addEventListener('visibilitychange',()=>{run=!document.hidden;if(run&&!still)requestAnimationFrame(loop)});
addEventListener('resize',()=>{size();if(still)frame()});
})();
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
