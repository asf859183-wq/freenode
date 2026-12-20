#!/usr/bin/env python3
"""FreeNode backend: SQLite database + JSON API + static file server. No third-party packages."""
import hashlib, hmac, json, mimetypes, os, re, secrets, sqlite3, sys, time, threading
import provisioner as P
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler
from http.cookies import SimpleCookie
from urllib.parse import urlparse

ROOT = os.path.dirname(os.path.abspath(__file__))
PUBLIC = os.path.join(ROOT, "public")
DB_PATH = os.environ.get("FREENODE_DB", os.path.join(ROOT, "freenode.db"))
PORT = int(os.environ.get("PORT", "8000"))
HOST = os.environ.get("HOST", "127.0.0.1")
SECURE_COOKIE = os.environ.get("SECURE_COOKIE", "0") == "1"
SESSION_TTL = 60 * 60 * 24 * 14
EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")

SCHEMA = """
CREATE TABLE IF NOT EXISTS users(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  email TEXT NOT NULL UNIQUE,
  pw_hash TEXT NOT NULL,
  is_admin INTEGER NOT NULL DEFAULT 0,
  created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS sessions(
  token TEXT PRIMARY KEY,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  expires_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS machines(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT NOT NULL,
  region TEXT NOT NULL DEFAULT '',
  ip TEXT NOT NULL,
  ssh_user TEXT NOT NULL DEFAULT 'root',
  ssh_password TEXT NOT NULL,
  owner_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
  claimed_at INTEGER,
  created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_machines_owner ON machines(owner_id);
CREATE TABLE IF NOT EXISTS settings(key TEXT PRIMARY KEY, value TEXT NOT NULL);
"""

def db():
    c = sqlite3.connect(DB_PATH, timeout=10, isolation_level=None)
    c.row_factory = sqlite3.Row
    c.execute("PRAGMA foreign_keys=ON")
    c.execute("PRAGMA journal_mode=WAL")
    return c

MIGRATIONS = {"kind": "TEXT NOT NULL DEFAULT 'manual'", "vm_name": "TEXT", "vm_ip": "TEXT",
              "ssh_port": "INTEGER NOT NULL DEFAULT 22", "status": "TEXT NOT NULL DEFAULT 'ready'", "error": "TEXT NOT NULL DEFAULT ''"}

def init_db():
    c = db(); c.executescript(SCHEMA)
    have = {r["name"] for r in c.execute("PRAGMA table_info(machines)")}
    for col, ddl in MIGRATIONS.items():
        if col not in have: c.execute(f"ALTER TABLE machines ADD COLUMN {col} {ddl}")
    c.execute("INSERT OR IGNORE INTO settings(key,value) VALUES('vps_limit','1')")
    c.execute("INSERT OR IGNORE INTO settings(key,value) VALUES('auto_provision','0')")
    c.execute("UPDATE machines SET status='error', error='Interrupted by a server restart.' WHERE status='provisioning'")
    P.restore_vms([(r[0], r[1]) for r in c.execute("SELECT vm_name, ssh_port FROM machines WHERE kind='kvm' AND status='ready'")])
    P.restore_forwards([(r[0], r[1]) for r in c.execute("SELECT ssh_port, vm_ip FROM machines WHERE kind='kvm' AND status='ready' AND vm_ip IS NOT NULL")])
    c.close()

def hash_pw(pw):
    salt = secrets.token_bytes(16)
    h = hashlib.scrypt(pw.encode(), salt=salt, n=2**14, r=8, p=1, dklen=32)
    return f"scrypt${salt.hex()}${h.hex()}"

def check_pw(pw, stored):
    try:
        _, salt, h = stored.split("$")
        calc = hashlib.scrypt(pw.encode(), salt=bytes.fromhex(salt), n=2**14, r=8, p=1, dklen=32)
        return hmac.compare_digest(calc.hex(), h)
    except Exception:
        return False

class ApiError(Exception):
    def __init__(self, status, msg): self.status, self.msg = status, msg

_attempts, _alock = {}, threading.Lock()
def throttle(key, limit=8, window=300):
    now = time.time()
    with _alock:
        arr = [t for t in _attempts.get(key, []) if now - t < window]
        if len(arr) >= limit:
            _attempts[key] = arr; raise ApiError(429, "Too many attempts. Try again in a few minutes.")
        arr.append(now); _attempts[key] = arr

def get_limit(c): return int(c.execute("SELECT value FROM settings WHERE key='vps_limit'").fetchone()[0])
def admin_exists(c): return c.execute("SELECT 1 FROM users WHERE is_admin=1").fetchone() is not None
def get_setting(c, k): return c.execute("SELECT value FROM settings WHERE key=?", (k,)).fetchone()[0]
def machine_dto(r, secret=False):
    d = {"id": r["id"], "name": r["name"], "region": r["region"], "ip": r["ip"], "port": r["ssh_port"], "user": r["ssh_user"],
         "claimed": r["owner_id"] is not None, "claimedAt": r["claimed_at"], "kind": r["kind"],
         "status": r["status"], "error": r["error"]}
    if secret and r["status"] == "ready": d["password"] = r["ssh_password"]
    return d

def provision_job(row_id, name, password, port):
    c = db()
    try:
        info = P.create_vm(name, password, port)
        c.execute("UPDATE machines SET status='ready', ip=?, ssh_port=?, vm_ip=?, error='' WHERE id=?",
                  (info["ip"], info["port"], info["vm_ip"], row_id))
    except Exception as e:
        print("PROVISION FAILED", name, repr(e), file=sys.stderr)
        c.execute("UPDATE machines SET status='error', error=? WHERE id=?", (str(e)[:300], row_id))
    finally: c.close()

def new_vm_row(c, owner_id, region=""):
    """Inserts a 'provisioning' KVM machine row and starts the background job. Caller holds the write lock or is in autocommit."""
    name = "fn-" + secrets.token_hex(4)
    pw = secrets.token_urlsafe(24).replace("-", "").replace("_", "")[:20]
    now = int(time.time())
    used = {r[0] for r in c.execute("SELECT ssh_port FROM machines WHERE kind='kvm'")}
    port = P.pick_port(used) if P.nat_mode() else 22
    rid = c.execute("""INSERT INTO machines(name,region,ip,ssh_user,ssh_password,owner_id,claimed_at,created_at,kind,vm_name,status,ssh_port)
                       VALUES(?,?,?,?,?,?,?,?, 'kvm', ?, 'provisioning', ?)""",
                    (name, region, "pending", "root", pw, owner_id, now if owner_id else None, now, name, port)).lastrowid
    return rid, name, pw, port

def start_job(rid, name, pw, port):
    threading.Thread(target=provision_job, args=(rid, name, pw, port), daemon=True).start()

def kvm_count(c): return c.execute("SELECT COUNT(*) FROM machines WHERE kind='kvm'").fetchone()[0]

def destroy_row(c, r):
    if r["kind"] == "kvm":
        P.destroy_vm(r["vm_name"], r["ssh_port"], r["vm_ip"])
    c.execute("DELETE FROM machines WHERE id=?", (r["id"],))

class Handler(BaseHTTPRequestHandler):
    server_version = "FreeNode"
    def log_message(self, *a): pass

    def send_json(self, status, data, cookies=None):
        body = json.dumps(data).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        for ck in cookies or []: self.send_header("Set-Cookie", ck)
        self.end_headers(); self.wfile.write(body)

    def body(self):
        n = int(self.headers.get("Content-Length") or 0)
        if n > 1_000_000: raise ApiError(413, "Request too large.")
        if n == 0: return {}
        if "application/json" not in (self.headers.get("Content-Type") or ""):
            raise ApiError(415, "Expected JSON.")
        try: return json.loads(self.rfile.read(n))
        except Exception: raise ApiError(400, "Invalid JSON.")

    def session_user(self, c):
        raw = self.headers.get("Cookie")
        if not raw: return None
        ck = SimpleCookie(raw)
        if "fn_session" not in ck: return None
        row = c.execute("SELECT u.* FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.token=? AND s.expires_at>?",
                        (ck["fn_session"].value, int(time.time()))).fetchone()
        return row

    def cookie(self, token, max_age):
        s = f"fn_session={token}; Path=/; HttpOnly; SameSite=Lax; Max-Age={max_age}"
        return s + ("; Secure" if SECURE_COOKIE else "")

    def new_session(self, c, uid):
        t = secrets.token_urlsafe(32)
        c.execute("INSERT INTO sessions(token,user_id,expires_at) VALUES(?,?,?)", (t, uid, int(time.time()) + SESSION_TTL))
        return self.cookie(t, SESSION_TTL)

    def do_GET(self): self.route("GET")
    def do_POST(self): self.route("POST")
    def do_PUT(self): self.route("PUT")
    def do_DELETE(self): self.route("DELETE")

    def route(self, method):
        path = urlparse(self.path).path
        if path.startswith("/api/"):
            c = db()
            try: self.api(method, path, c)
            except ApiError as e: self.send_json(e.status, {"error": e.msg})
            except Exception as e:
                print("ERROR", repr(e), file=sys.stderr); self.send_json(500, {"error": "Server error."})
            finally: c.close()
        elif method == "GET": self.static(path)
        else: self.send_json(405, {"error": "Method not allowed."})

    def static(self, path):
        if path == "/": path = "/index.html"
        full = os.path.normpath(os.path.join(PUBLIC, path.lstrip("/")))
        if not full.startswith(PUBLIC + os.sep) or not os.path.isfile(full):
            self.send_response(404); self.end_headers(); self.wfile.write(b"Not found"); return
        data = open(full, "rb").read()
        self.send_response(200)
        self.send_header("Content-Type", mimetypes.guess_type(full)[0] or "application/octet-stream")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers(); self.wfile.write(data)

    def require_user(self, c):
        u = self.session_user(c)
        if not u: raise ApiError(401, "Please sign in.")
        return u

    def require_admin(self, c):
        u = self.require_user(c)
        if not u["is_admin"]: raise ApiError(403, "Administrators only.")
        return u

    def api(self, method, path, c):
        ip = self.client_address[0]

        if path == "/api/me" and method == "GET":
            u = self.session_user(c)
            avail = c.execute("SELECT COUNT(*) FROM machines WHERE owner_id IS NULL AND status='ready'").fetchone()[0]
            auto = get_setting(c, "auto_provision") == "1" and P.host_ready() and kvm_count(c) < P.cfg.max_vms
            return self.send_json(200, {"user": {"email": u["email"], "isAdmin": bool(u["is_admin"])} if u else None,
                "limit": get_limit(c), "available": avail, "autoProvision": auto, "needsSetup": not admin_exists(c)})

        if path == "/api/signup" and method == "POST":
            throttle("signup:" + ip, 10)
            d = self.body(); email = str(d.get("email", "")).strip().lower(); pw = str(d.get("password", ""))
            if not EMAIL_RE.match(email) or len(email) > 254: raise ApiError(400, "Enter a valid email address.")
            if len(pw) < 8: raise ApiError(400, "Password must be at least 8 characters.")
            try:
                cur = c.execute("INSERT INTO users(email,pw_hash,created_at) VALUES(?,?,?)", (email, hash_pw(pw), int(time.time())))
            except sqlite3.IntegrityError: raise ApiError(409, "An account with this email already exists.")
            return self.send_json(200, {"ok": True}, [self.new_session(c, cur.lastrowid)])

        if path == "/api/login" and method == "POST":
            throttle("login:" + ip, 10)
            d = self.body(); email = str(d.get("email", "")).strip().lower()
            u = c.execute("SELECT * FROM users WHERE email=?", (email,)).fetchone()
            if not u or not check_pw(str(d.get("password", "")), u["pw_hash"]): raise ApiError(401, "Incorrect email or password.")
            return self.send_json(200, {"ok": True}, [self.new_session(c, u["id"])])

        if path == "/api/logout" and method == "POST":
            raw = self.headers.get("Cookie")
            if raw:
                ck = SimpleCookie(raw)
                if "fn_session" in ck: c.execute("DELETE FROM sessions WHERE token=?", (ck["fn_session"].value,))
            return self.send_json(200, {"ok": True}, [self.cookie("", 0)])

        if path == "/api/setup" and method == "POST":
            throttle("setup:" + ip, 10)
            d = self.body(); email = str(d.get("email", "")).strip().lower(); pw = str(d.get("password", ""))
            limit = int(d.get("limit") or 1)
            if not EMAIL_RE.match(email): raise ApiError(400, "Enter a valid email address.")
            if len(pw) < 8: raise ApiError(400, "Password must be at least 8 characters.")
            if limit < 1 or limit > 100: raise ApiError(400, "Limit must be between 1 and 100.")
            c.execute("BEGIN IMMEDIATE")
            try:
                if admin_exists(c): raise ApiError(403, "Setup is already complete.")
                u = c.execute("SELECT id FROM users WHERE email=?", (email,)).fetchone()
                if u:
                    c.execute("UPDATE users SET is_admin=1, pw_hash=? WHERE id=?", (hash_pw(pw), u["id"])); uid = u["id"]
                else:
                    uid = c.execute("INSERT INTO users(email,pw_hash,is_admin,created_at) VALUES(?,?,1,?)",
                                    (email, hash_pw(pw), int(time.time()))).lastrowid
                c.execute("UPDATE settings SET value=? WHERE key='vps_limit'", (str(limit),))
                cookie = self.new_session(c, uid); c.execute("COMMIT")
            except Exception:
                c.execute("ROLLBACK"); raise
            return self.send_json(200, {"ok": True}, [cookie])

        if path == "/api/machines/mine" and method == "GET":
            u = self.require_user(c)
            rows = c.execute("SELECT * FROM machines WHERE owner_id=? ORDER BY claimed_at DESC", (u["id"],)).fetchall()
            return self.send_json(200, {"machines": [machine_dto(r, True) for r in rows]})

        if path == "/api/claim" and method == "POST":
            u = self.require_user(c)
            c.execute("BEGIN IMMEDIATE")
            try:
                have = c.execute("SELECT COUNT(*) FROM machines WHERE owner_id=?", (u["id"],)).fetchone()[0]
                lim = get_limit(c)
                if have >= lim: raise ApiError(403, f"Limit reached: {lim} server{'s' if lim > 1 else ''} per account.")
                m = c.execute("SELECT * FROM machines WHERE owner_id IS NULL AND status='ready' ORDER BY id LIMIT 1").fetchone()
                job = None
                if m:
                    c.execute("UPDATE machines SET owner_id=?, claimed_at=? WHERE id=?", (u["id"], int(time.time()), m["id"]))
                    mid = m["id"]
                elif get_setting(c, "auto_provision") == "1" and P.host_ready():
                    if kvm_count(c) >= P.cfg.max_vms: raise ApiError(409, "The host is at capacity right now. Check back soon.")
                    mid, name, pw, port = new_vm_row(c, u["id"]); job = (mid, name, pw, port)
                else:
                    raise ApiError(409, "No machines available right now. Check back soon.")
                m = c.execute("SELECT * FROM machines WHERE id=?", (mid,)).fetchone(); c.execute("COMMIT")
            except Exception:
                c.execute("ROLLBACK"); raise
            if job: start_job(*job)
            return self.send_json(200, {"machine": machine_dto(m, True)})

        mm = re.fullmatch(r"/api/machines/(\d+)", path)
        if mm and method == "DELETE":
            u = self.require_user(c)
            r = c.execute("SELECT * FROM machines WHERE id=? AND owner_id=?", (int(mm.group(1)), u["id"])).fetchone()
            if not r: raise ApiError(404, "Machine not found.")
            if r["kind"] != "kvm": raise ApiError(403, "Only servers created by FreeNode can be destroyed here.")
            if r["status"] == "provisioning": raise ApiError(409, "Still provisioning. Try again in a moment.")
            destroy_row(c, r); return self.send_json(200, {"ok": True})

        if path.startswith("/api/admin/"):
            self.require_admin(c)
            if path == "/api/admin/overview" and method == "GET":
                rows = c.execute("""SELECT m.*, u.email AS owner_email FROM machines m LEFT JOIN users u ON u.id=m.owner_id ORDER BY m.id DESC""").fetchall()
                ms = [dict(machine_dto(r), owner=r["owner_email"]) for r in rows]
                users = c.execute("SELECT COUNT(*) FROM users").fetchone()[0]
                return self.send_json(200, {"machines": ms, "users": users, "limit": get_limit(c),
                    "autoProvision": get_setting(c, "auto_provision") == "1", "maxVms": P.cfg.max_vms, "kvmCount": kvm_count(c)})
            if path == "/api/admin/host" and method == "GET":
                return self.send_json(200, {"checks": P.host_check(), "network": P.cfg.network, "ready": P.host_ready()})
            if path == "/api/admin/provision" and method == "POST":
                d = self.body(); n = int(d.get("count") or 1); region = str(d.get("region", "")).strip()[:80]
                if n < 1 or n > 5: raise ApiError(400, "Provision between 1 and 5 machines at a time.")
                if not P.host_ready(): raise ApiError(409, "Host is not ready for KVM provisioning. See the host checks.")
                c.execute("BEGIN IMMEDIATE")
                try:
                    if kvm_count(c) + n > P.cfg.max_vms: raise ApiError(409, f"Capacity limit: at most {P.cfg.max_vms} FreeNode VMs on this host.")
                    jobs = [new_vm_row(c, None, region) for _ in range(n)]; c.execute("COMMIT")
                except Exception:
                    c.execute("ROLLBACK"); raise
                for j in jobs: start_job(*j)
                return self.send_json(200, {"started": n})
            if path == "/api/admin/machines" and method == "POST":
                d = self.body(); items = d.get("machines") if isinstance(d.get("machines"), list) else [d]
                if len(items) > 500: raise ApiError(400, "Too many machines at once (max 500).")
                n = 0; now = int(time.time())
                c.execute("BEGIN")
                try:
                    for it in items:
                        name = str(it.get("name", "")).strip()[:80]; ipv = str(it.get("ip", "")).strip()[:100]
                        pw = str(it.get("password", "")); usr = (str(it.get("user", "")).strip() or "root")[:60]
                        if not name or not ipv or not pw:
                            if len(items) == 1: raise ApiError(400, "Name, IP and password are required.")
                            continue
                        c.execute("INSERT INTO machines(name,region,ip,ssh_user,ssh_password,created_at) VALUES(?,?,?,?,?,?)",
                                  (name, str(it.get("region", "")).strip()[:80], ipv, usr, pw[:200], now)); n += 1
                    c.execute("COMMIT")
                except Exception:
                    c.execute("ROLLBACK"); raise
                return self.send_json(200, {"added": n})
            m = re.fullmatch(r"/api/admin/machines/(\d+)(/release)?", path)
            if m:
                mid = int(m.group(1))
                r = c.execute("SELECT * FROM machines WHERE id=?", (mid,)).fetchone()
                if not r: raise ApiError(404, "Machine not found.")
                if m.group(2) and method == "POST":
                    if r["kind"] == "kvm": destroy_row(c, r)   # wipe: never hand a used VM to someone else
                    else: c.execute("UPDATE machines SET owner_id=NULL, claimed_at=NULL WHERE id=?", (mid,))
                    return self.send_json(200, {"ok": True})
                if not m.group(2) and method == "DELETE":
                    if r["status"] == "provisioning": raise ApiError(409, "Still provisioning.")
                    destroy_row(c, r); return self.send_json(200, {"ok": True})
            if path == "/api/admin/settings" and method == "PUT":
                d = self.body(); lim = int(d.get("limit") or 0)
                if lim < 1 or lim > 100: raise ApiError(400, "Limit must be between 1 and 100.")
                c.execute("UPDATE settings SET value=? WHERE key='vps_limit'", (str(lim),))
                c.execute("UPDATE settings SET value=? WHERE key='auto_provision'", ("1" if d.get("autoProvision") else "0",))
                return self.send_json(200, {"ok": True})
        raise ApiError(404, "Not found.")

if __name__ == "__main__":
    init_db()
    print(f"FreeNode running on http://{HOST}:{PORT}  (db: {DB_PATH})")
    ThreadingHTTPServer((HOST, PORT), Handler).serve_forever()
