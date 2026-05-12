from flask import Flask, request, jsonify, send_file
import sqlite3, hashlib, secrets, string, jwt, time
from datetime import datetime, timedelta
from functools import wraps

app = Flask(__name__)
SECRET_KEY = "غيرهذاالنصلنصعشوائيطويل123"
rate_store = {}

def get_db():
    conn = sqlite3.connect("licenses.db")
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    db = get_db()
    db.execute("""CREATE TABLE IF NOT EXISTS admins (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT UNIQUE NOT NULL,
        password_hash TEXT NOT NULL,
        security_question TEXT NOT NULL,
        security_answer_hash TEXT NOT NULL
    )""")
    db.execute("""CREATE TABLE IF NOT EXISTS licenses (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        code TEXT UNIQUE NOT NULL,
        duration_type TEXT NOT NULL,
        expires_at TEXT NOT NULL,
        is_active INTEGER DEFAULT 1,
        created_by TEXT NOT NULL,
        created_at TEXT DEFAULT (datetime('now')),
        device_id TEXT
    )""")
    db.commit()
    db.close()

init_db()

def hash_pw(pw):
    return hashlib.sha256(pw.encode()).hexdigest()

def gen_code():
    c = string.ascii_uppercase + string.digits
    return '-'.join([''.join(secrets.choice(c) for _ in range(5)) for _ in range(4)])

def make_token(user):
    payload = {"sub": user, "exp": datetime.utcnow() + timedelta(hours=8)}
    return jwt.encode(payload, SECRET_KEY, algorithm="HS256")

def check_token(token):
    try:
        return jwt.decode(token, SECRET_KEY, algorithms=["HS256"])["sub"]
    except:
        return None

def rate_limit(ip, mx=10, win=60):
    now = time.time()
    calls = [t for t in rate_store.get(ip, []) if now - t < win]
    if len(calls) >= mx:
        return False
    rate_store[ip] = calls + [now]
    return True

@app.after_request
def add_cors(response):
    response.headers["Access-Control-Allow-Origin"] = "*"
    response.headers["Access-Control-Allow-Headers"] = "Content-Type"
    response.headers["Access-Control-Allow-Methods"] = "GET,POST,OPTIONS"
    return response

@app.route("/admin/register", methods=["POST","OPTIONS"])
def register():
    if request.method == "OPTIONS":
        return jsonify({}), 200
    d = request.json
    username = d.get("username","").strip()
    password = d.get("password","")
    confirm = d.get("confirm_password","")
    question = d.get("security_question","").strip()
    answer = d.get("security_answer","").strip()
    if len(username) < 6:
        return jsonify({"detail": "Username must be at least 6 characters"}), 400
    if len(password) < 6:
        return jsonify({"detail": "Password must be at least 6 characters"}), 400
    if password != confirm:
        return jsonify({"detail": "Passwords do not match"}), 400
    if not question:
        return jsonify({"detail": "Security question required"}), 400
    db = get_db()
    try:
        db.execute("INSERT INTO admins (username,password_hash,security_question,security_answer_hash) VALUES (?,?,?,?)",
            (username, hash_pw(password), question, hash_pw(answer.lower())))
        db.commit()
    except sqlite3.IntegrityError:
        return jsonify({"detail": "Username already taken"}), 400
    finally:
        db.close()
    return jsonify({"message": "Account created"})

@app.route("/admin/login", methods=["POST","OPTIONS"])
def login():
    if request.method == "OPTIONS":
        return jsonify({}), 200
    if not rate_limit(request.remote_addr):
        return jsonify({"detail": "Too many requests"}), 429
    d = request.json
    db = get_db()
    row = db.execute("SELECT * FROM admins WHERE username=?", (d.get("username",""),)).fetchone()
    db.close()
    if not row or row["password_hash"] != hash_pw(d.get("password","")):
        return jsonify({"detail": "Invalid credentials"}), 401
    return jsonify({"token": make_token(d["username"]), "username": d["username"]})

@app.route("/admin/create-license", methods=["POST","OPTIONS"])
def create_license():
    if request.method == "OPTIONS":
        return jsonify({}), 200
    d = request.json
    user = check_token(d.get("token",""))
    if not user:
        return jsonify({"detail": "Invalid token"}), 401
    duration = d.get("duration","")
    count = int(d.get("count", 1))
    if duration not in ("day","week","month"):
        return jsonify({"detail": "Invalid duration"}), 400
    if not 1 <= count <= 100:
        return jsonify({"detail": "Count must be 1-100"}), 400
    dur = {"day": timedelta(days=1), "week": timedelta(weeks=1), "month": timedelta(days=30)}
    exp = datetime.utcnow() + dur[duration]
    db = get_db()
    codes = []
    for _ in range(count):
        code = gen_code()
        db.execute("INSERT INTO licenses (code,duration_type,expires_at,created_by) VALUES (?,?,?,?)",
            (code, duration, exp.isoformat(), user))
        codes.append(code)
    db.commit()
    db.close()
    return jsonify({"codes": codes, "expires_at": exp.isoformat()})

@app.route("/admin/list-licenses", methods=["POST","OPTIONS"])
def list_licenses():
    if request.method == "OPTIONS":
        return jsonify({}), 200
    d = request.json
    if not check_token(d.get("token","")):
        return jsonify({"detail": "Invalid token"}), 401
    db = get_db()
    rows = db.execute("SELECT * FROM licenses ORDER BY created_at DESC LIMIT 200").fetchall()
    db.close()
    return jsonify({"licenses": [dict(r) for r in rows]})

@app.route("/admin/delete-license", methods=["POST","OPTIONS"])
def delete_license():
    if request.method == "OPTIONS":
        return jsonify({}), 200
    d = request.json
    if not check_token(d.get("token","")):
        return jsonify({"detail": "Invalid token"}), 401
    db = get_db()
    db.execute("DELETE FROM licenses WHERE code=?", (d.get("code"),))
    db.commit()
    db.close()
    return jsonify({"message": "Deleted"})

@app.route("/verify", methods=["POST","OPTIONS"])
def verify():
    if request.method == "OPTIONS":
        return jsonify({}), 200
    if not rate_limit(request.remote_addr, 30, 60):
        return jsonify({"valid": False, "reason": "Too many requests"}), 429
    d = request.json
    code = d.get("code","").upper().strip()
    device_id = d.get("device_id","")
    db = get_db()
    row = db.execute("SELECT * FROM licenses WHERE code=?", (code,)).fetchone()
    if not row:
        db.close()
        return jsonify({"valid": False, "reason": "Invalid code"})
    if not row["is_active"]:
        db.close()
        return jsonify({"valid": False, "reason": "Code deactivated"})
    if datetime.fromisoformat(row["expires_at"]) < datetime.utcnow():
        db.execute("UPDATE licenses SET is_active=0 WHERE code=?", (code,))
        db.commit()
        db.close()
        return jsonify({"valid": False, "reason": "Code expired"})
    if not row["device_id"] and device_id:
        db.execute("UPDATE licenses SET device_id=? WHERE code=?", (device_id, code))
        db.commit()
    elif row["device_id"] and device_id and row["device_id"] != device_id:
        db.close()
        return jsonify({"valid": False, "reason": "Code used on another device"})
    db.close()
    return jsonify({"valid": True, "expires_at": row["expires_at"], "duration_type": row["duration_type"]})

@app.route("/")
def dashboard():
    return send_file("dashboard.html")

if __name__ == "__main__":
    import os
port = int(os.environ.get("PORT", 8000))
app.run(host="0.0.0.0", port=port, debug=False)
