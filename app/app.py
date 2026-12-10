"""TaskFlow - Incident Tracker.

A small web app where engineers log IT incidents, set a severity (P1-P4),
assign them, and move them from Open -> In Progress -> Resolved.
The app is the workload for the DevOps pipeline (CI/CD, Docker, monitoring).
"""
import os
import sqlite3
import time
from datetime import datetime
from functools import wraps

from flask import Flask, Response, jsonify, request, session
from werkzeug.security import check_password_hash, generate_password_hash

# ---------- Settings ----------
DB = os.environ.get("DB_PATH", "data/app.db")
os.makedirs(os.path.dirname(DB) or ".", exist_ok=True)

app = Flask(__name__, static_folder="static", static_url_path="")
app.secret_key = os.environ.get("SECRET_KEY", "change-me")

SEVERITIES = ("P1", "P2", "P3", "P4")          # P1 = most urgent
STATUSES = ("open", "in_progress", "resolved")

SCHEMA = """
CREATE TABLE IF NOT EXISTS users(
    id INTEGER PRIMARY KEY,
    username TEXT UNIQUE,
    password_hash TEXT,
    role TEXT);
CREATE TABLE IF NOT EXISTS incidents(
    id INTEGER PRIMARY KEY,
    title TEXT,
    description TEXT,
    service TEXT,
    severity TEXT,
    status TEXT DEFAULT 'open',
    assignee TEXT,
    reported_by TEXT,
    created_at TEXT,
    resolved_at TEXT);
"""


# ---------- Database helpers ----------
def q(sql, args=(), commit=False):
    """Run one SQL query. Returns rows, or the new row id when commit=True."""
    con = sqlite3.connect(DB)
    con.row_factory = sqlite3.Row
    cur = con.execute(sql, args)
    rows = [dict(r) for r in cur.fetchall()]
    new_id = cur.lastrowid
    if commit:
        con.commit()
    con.close()
    return new_id if commit else rows


def init_db():
    """Create tables and a demo admin account (admin / admin123)."""
    con = sqlite3.connect(DB)
    con.executescript(SCHEMA)
    con.commit()
    con.close()
    if not q("SELECT 1 FROM users"):
        q("INSERT INTO users(username, password_hash, role) VALUES(?,?,?)",
          ("admin", generate_password_hash("admin123"), "admin"), commit=True)


def now():
    return datetime.now().isoformat(timespec="seconds")


# ---------- Login check ----------
def login_required(admin=False):
    """Decorator: blocks the request unless the user is logged in (and admin if needed)."""
    def deco(f):
        @wraps(f)
        def wrapper(*args, **kwargs):
            if "user" not in session:
                return jsonify(error="login required"), 401
            if admin and session.get("role") != "admin":
                return jsonify(error="admin only"), 403
            return f(*args, **kwargs)
        return wrapper
    return deco


# ---------- Metrics for Prometheus ----------
START_TIME = time.time()
REQUEST_COUNT = {}


@app.after_request
def count_request(resp):
    key = (request.method, request.path)
    REQUEST_COUNT[key] = REQUEST_COUNT.get(key, 0) + 1
    return resp


@app.get("/metrics")
def metrics():
    lines = [
        "# HELP taskflow_up Whether the app process is running",
        "# TYPE taskflow_up gauge",
        "taskflow_up 1",
        "# HELP taskflow_uptime_seconds Seconds since the app started",
        "# TYPE taskflow_uptime_seconds gauge",
        f"taskflow_uptime_seconds {time.time() - START_TIME:.2f}",
        "# HELP taskflow_http_requests_total HTTP requests by method and path",
        "# TYPE taskflow_http_requests_total counter",
    ]
    for (method, path), count in REQUEST_COUNT.items():
        lines.append(f'taskflow_http_requests_total{{method="{method}",path="{path}"}} {count}')

    lines += ["# HELP taskflow_incidents_total Incidents by status",
              "# TYPE taskflow_incidents_total gauge"]
    counts = {r["status"]: r["c"] for r in q("SELECT status, COUNT(*) c FROM incidents GROUP BY status")}
    for s in STATUSES:
        lines.append(f'taskflow_incidents_total{{status="{s}"}} {counts.get(s, 0)}')

    lines += ["# HELP taskflow_open_incidents Open incidents by severity",
              "# TYPE taskflow_open_incidents gauge"]
    sev = {r["severity"]: r["c"] for r in q(
        "SELECT severity, COUNT(*) c FROM incidents WHERE status!='resolved' GROUP BY severity")}
    for s in SEVERITIES:
        lines.append(f'taskflow_open_incidents{{severity="{s}"}} {sev.get(s, 0)}')

    return Response("\n".join(lines) + "\n", mimetype="text/plain; version=0.0.4")


@app.get("/healthz")
def healthz():
    """Used by Docker, Kubernetes and the deploy step to check the app is alive."""
    return jsonify(status="ok"), 200


@app.route("/")
def home():
    return app.send_static_file("index.html")


# ---------- Accounts ----------
@app.post("/api/register")
def register():
    d = request.get_json(silent=True) or {}
    username = (d.get("username") or "").strip()
    password = d.get("password") or ""
    if not username or not password:
        return jsonify(error="username and password required"), 400
    if q("SELECT 1 FROM users WHERE username=?", (username,)):
        return jsonify(error="username already taken"), 409
    q("INSERT INTO users(username, password_hash, role) VALUES(?,?,?)",
      (username, generate_password_hash(password), "engineer"), commit=True)
    return jsonify(ok=True), 201


@app.post("/api/login")
def login():
    d = request.get_json(silent=True) or {}
    u = q("SELECT * FROM users WHERE username=?", (d.get("username"),))
    if u and check_password_hash(u[0]["password_hash"], d.get("password") or ""):
        session["user"], session["role"] = u[0]["username"], u[0]["role"]
        return jsonify(user=u[0]["username"], role=u[0]["role"])
    return jsonify(error="invalid credentials"), 401


@app.post("/api/logout")
def logout():
    session.clear()
    return jsonify(ok=True)


@app.get("/api/me")
@login_required()
def me():
    return jsonify(user=session["user"], role=session["role"])


@app.get("/api/users")
@login_required(admin=True)
def users():
    return jsonify(q("SELECT id, username, role FROM users ORDER BY id"))


# ---------- Incidents ----------
@app.get("/api/incidents")
@login_required()
def list_incidents():
    """List incidents. Optional filters: ?status=open&severity=P1"""
    sql, args = "SELECT * FROM incidents WHERE 1=1", []
    if request.args.get("status") in STATUSES:
        sql += " AND status=?"
        args.append(request.args["status"])
    if request.args.get("severity") in SEVERITIES:
        sql += " AND severity=?"
        args.append(request.args["severity"])
    sql += " ORDER BY CASE status WHEN 'resolved' THEN 1 ELSE 0 END, severity, id DESC"
    return jsonify(q(sql, args))


@app.post("/api/incidents")
@login_required()
def create_incident():
    d = request.get_json(silent=True) or {}
    if not (d.get("title") or "").strip():
        return jsonify(error="title required"), 400
    severity = d.get("severity", "P3")
    if severity not in SEVERITIES:
        return jsonify(error="severity must be P1, P2, P3 or P4"), 400
    new_id = q("""INSERT INTO incidents
                  (title, description, service, severity, status, assignee, reported_by, created_at)
                  VALUES(?,?,?,?,?,?,?,?)""",
               (d["title"].strip(), d.get("description", ""), d.get("service", ""),
                severity, "open", d.get("assignee", ""), session["user"], now()), commit=True)
    return jsonify(id=new_id), 201


@app.get("/api/incidents/<int:i>")
@login_required()
def get_incident(i):
    rows = q("SELECT * FROM incidents WHERE id=?", (i,))
    if not rows:
        return jsonify(error="not found"), 404
    return jsonify(rows[0])


@app.put("/api/incidents/<int:i>")
@login_required()
def update_incident(i):
    if not q("SELECT 1 FROM incidents WHERE id=?", (i,)):
        return jsonify(error="not found"), 404
    d = request.get_json(silent=True) or {}
    fields = {k: d[k] for k in ("title", "description", "service", "severity", "status", "assignee") if k in d}
    if not fields:
        return jsonify(error="nothing to update"), 400
    if "severity" in fields and fields["severity"] not in SEVERITIES:
        return jsonify(error="severity must be P1, P2, P3 or P4"), 400
    if "status" in fields:
        if fields["status"] not in STATUSES:
            return jsonify(error="status must be open, in_progress or resolved"), 400
        # Record when the incident was resolved; clear it if re-opened.
        fields["resolved_at"] = now() if fields["status"] == "resolved" else None
    set_sql = ", ".join(f"{k}=?" for k in fields)
    q(f"UPDATE incidents SET {set_sql} WHERE id=?", (*fields.values(), i), commit=True)
    return jsonify(ok=True)


@app.delete("/api/incidents/<int:i>")
@login_required(admin=True)
def delete_incident(i):
    """Only admins can delete incidents (keeps an audit trail for engineers)."""
    if not q("SELECT 1 FROM incidents WHERE id=?", (i,)):
        return jsonify(error="not found"), 404
    q("DELETE FROM incidents WHERE id=?", (i,), commit=True)
    return jsonify(ok=True)


# ---------- Dashboard ----------
@app.get("/api/stats")
@login_required()
def stats():
    total = q("SELECT COUNT(*) c FROM incidents")[0]["c"]
    by_status = {r["status"]: r["c"] for r in q("SELECT status, COUNT(*) c FROM incidents GROUP BY status")}
    open_p1 = q("SELECT COUNT(*) c FROM incidents WHERE severity='P1' AND status!='resolved'")[0]["c"]
    return jsonify(total=total,
                   open=by_status.get("open", 0),
                   in_progress=by_status.get("in_progress", 0),
                   resolved=by_status.get("resolved", 0),
                   open_p1=open_p1)


init_db()

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000)
