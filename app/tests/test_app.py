"""Automated tests for TaskFlow - Incident Tracker.

Run from the app folder with:  pytest -q
Each test uses Flask's built-in test client, so no server needs to be running.
"""
import os
import sys
import tempfile

# Use a fresh temporary database so tests never touch the real data/app.db
os.environ["DB_PATH"] = os.path.join(tempfile.mkdtemp(), "test.db")
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import app as taskflow  # noqa: E402


def login(username="admin", password="admin123"):
    """Return a test client that is logged in."""
    c = taskflow.app.test_client()
    c.post("/api/login", json={"username": username, "password": password})
    return c


def new_engineer(username):
    """Register a new engineer account and return a logged-in client."""
    c = taskflow.app.test_client()
    c.post("/api/register", json={"username": username, "password": "pw12345"})
    c.post("/api/login", json={"username": username, "password": "pw12345"})
    return c


# ---------- Health and monitoring ----------
def test_health_check_returns_ok():
    r = taskflow.app.test_client().get("/healthz")
    assert r.status_code == 200 and r.json["status"] == "ok"


def test_metrics_endpoint_has_app_metrics():
    body = taskflow.app.test_client().get("/metrics").get_data(as_text=True)
    assert "taskflow_up 1" in body
    assert "taskflow_open_incidents" in body


# ---------- Login and accounts ----------
def test_login_rejects_wrong_password():
    r = taskflow.app.test_client().post("/api/login", json={"username": "admin", "password": "wrong"})
    assert r.status_code == 401


def test_admin_can_log_in():
    r = taskflow.app.test_client().post("/api/login", json={"username": "admin", "password": "admin123"})
    assert r.status_code == 200 and r.json["role"] == "admin"


def test_new_user_is_engineer():
    c = taskflow.app.test_client()
    assert c.post("/api/register", json={"username": "alice", "password": "pw12345"}).status_code == 201
    r = c.post("/api/login", json={"username": "alice", "password": "pw12345"})
    assert r.status_code == 200 and r.json["role"] == "engineer"


def test_duplicate_username_rejected():
    c = taskflow.app.test_client()
    c.post("/api/register", json={"username": "bob", "password": "pw12345"})
    r = c.post("/api/register", json={"username": "bob", "password": "pw12345"})
    assert r.status_code == 409


def test_not_logged_in_is_blocked():
    assert taskflow.app.test_client().get("/api/incidents").status_code == 401


# ---------- Incidents ----------
def test_create_incident_updates_stats():
    c = login()
    before = c.get("/api/stats").json
    r = c.post("/api/incidents", json={"title": "Database server down", "severity": "P1", "service": "database"})
    assert r.status_code == 201
    after = c.get("/api/stats").json
    assert after["total"] == before["total"] + 1
    assert after["open_p1"] == before["open_p1"] + 1


def test_invalid_severity_rejected():
    r = login().post("/api/incidents", json={"title": "Bad", "severity": "P9"})
    assert r.status_code == 400


def test_resolve_records_time_and_reopen_clears_it():
    c = login()
    i = c.post("/api/incidents", json={"title": "Disk full", "severity": "P2"}).json["id"]
    c.put(f"/api/incidents/{i}", json={"status": "resolved"})
    assert c.get(f"/api/incidents/{i}").json["resolved_at"]
    c.put(f"/api/incidents/{i}", json={"status": "open"})
    assert c.get(f"/api/incidents/{i}").json["resolved_at"] is None


# ---------- Roles ----------
def test_engineer_cannot_delete_incident():
    i = login().post("/api/incidents", json={"title": "Backup failed", "severity": "P3"}).json["id"]
    r = new_engineer("carol").delete(f"/api/incidents/{i}")
    assert r.status_code == 403


def test_engineer_cannot_list_users():
    assert new_engineer("dave").get("/api/users").status_code == 403
