#!/usr/bin/env python3
"""CityCare Hospital Management System - backend.

Uses only the Python standard library: http.server + sqlite3.
Run:  python server.py   then open  http://localhost:8000
"""
import hashlib
import hmac
import json
import os
import re
import secrets
import sqlite3
import time
from http import cookies
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse

BASE = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(BASE, "hospital.db")
HOST = os.environ.get("HOST", "127.0.0.1")   # localhost only by default
PORT = int(os.environ.get("PORT", "8000"))
SESSIONS = {}      # token -> username (kept in memory)
FAILS = {}         # ip -> (count, first_time) for login rate limit

# resource name -> table, list query, fields (json key, column, kind)
RES = {
    "patients": {
        "table": "patients",
        "list": "SELECT id, name, age, cond FROM patients ORDER BY id",
        "fields": [("name", "name", "text"), ("age", "age", "age"), ("cond", "cond", "text")],
    },
    "doctors": {
        "table": "doctors",
        "list": "SELECT id, name, spec FROM doctors ORDER BY id",
        "fields": [("name", "name", "text"), ("spec", "spec", "text")],
    },
    "appointments": {
        "table": "appointments",
        "list": (
            "SELECT a.id, a.patient_id AS patientId, a.doctor_id AS doctorId, "
            "a.appt_date AS date, a.appt_time AS time, "
            "p.name AS patientName, d.name AS doctorName "
            "FROM appointments a JOIN patients p ON p.id = a.patient_id "
            "JOIN doctors d ON d.id = a.doctor_id ORDER BY a.appt_date, a.appt_time"
        ),
        "fields": [("patientId", "patient_id", "id"), ("doctorId", "doctor_id", "id"),
                   ("date", "appt_date", "date"), ("time", "appt_time", "time")],
    },
}


def db():
    con = sqlite3.connect(DB_PATH)
    con.row_factory = sqlite3.Row
    con.execute("PRAGMA foreign_keys = ON")
    return con


def hash_password(password, salt=None):
    salt = salt or os.urandom(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 200_000)
    return salt.hex() + ":" + digest.hex()


def check_password(password, stored):
    salt_hex, digest_hex = stored.split(":")
    again = hash_password(password, bytes.fromhex(salt_hex)).split(":")[1]
    return hmac.compare_digest(again, digest_hex)


def init_db():
    con = db()
    con.executescript("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY, username TEXT UNIQUE NOT NULL, password TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS patients (
            id INTEGER PRIMARY KEY, name TEXT NOT NULL, age INTEGER NOT NULL, cond TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS doctors (
            id INTEGER PRIMARY KEY, name TEXT NOT NULL, spec TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS appointments (
            id INTEGER PRIMARY KEY,
            patient_id INTEGER NOT NULL REFERENCES patients(id) ON DELETE CASCADE,
            doctor_id INTEGER NOT NULL REFERENCES doctors(id) ON DELETE CASCADE,
            appt_date TEXT NOT NULL, appt_time TEXT NOT NULL);
    """)
    if con.execute("SELECT COUNT(*) FROM users").fetchone()[0] == 0:
        pw = os.environ.get("ADMIN_PASSWORD", "admin123")
        con.execute("INSERT INTO users (username, password) VALUES (?, ?)", ("admin", hash_password(pw)))
        con.executemany("INSERT INTO patients (name, age, cond) VALUES (?,?,?)",
                        [("Aziza Karimova", 34, "Migraine"), ("Bobur Rahimov", 52, "High blood pressure")])
        con.executemany("INSERT INTO doctors (name, spec) VALUES (?,?)",
                        [("Dr. Nodira Saidova", "Neurology"), ("Dr. Jasur Aliyev", "Cardiology")])
        con.execute("INSERT INTO appointments (patient_id, doctor_id, appt_date, appt_time) VALUES (1, 1, date('now'), '10:00')")
        con.commit()
        print("First run: created user 'admin' (password from ADMIN_PASSWORD or default 'admin123').")
    con.close()


class Handler(BaseHTTPRequestHandler):
    server_version = "CityCare/1.0"

    # ---------- helpers ----------
    def send_json(self, status, payload, extra_headers=None):
        body = json.dumps(payload).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        for k, v in (extra_headers or []):
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def read_json(self):
        try:
            length = int(self.headers.get("Content-Length") or 0)
            if length > 100_000:
                return None
            return json.loads(self.rfile.read(length) or b"{}")
        except (ValueError, json.JSONDecodeError):
            return None

    def current_user(self):
        raw = self.headers.get("Cookie")
        if not raw:
            return None
        jar = cookies.SimpleCookie()
        try:
            jar.load(raw)
        except cookies.CookieError:
            return None
        morsel = jar.get("session")
        return SESSIONS.get(morsel.value) if morsel else None

    def serve_index(self):
        with open(os.path.join(BASE, "index.html"), "rb") as f:
            body = f.read()
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(body)

    def validate(self, res):
        body = self.read_json()
        if not isinstance(body, dict):
            self.send_json(400, {"error": "Invalid JSON"})
            return None
        values = []
        for key, _col, kind in res["fields"]:
            v = body.get(key)
            if kind == "text":
                ok = isinstance(v, str) and 1 <= len(v.strip()) <= 100
                v = v.strip() if ok else v
            elif kind == "age":
                ok = isinstance(v, int) and not isinstance(v, bool) and 0 <= v <= 120
            elif kind == "id":
                ok = isinstance(v, int) and not isinstance(v, bool)
            elif kind == "date":
                ok = isinstance(v, str) and re.fullmatch(r"\d{4}-\d{2}-\d{2}", v) is not None
            else:  # time
                ok = isinstance(v, str) and re.fullmatch(r"\d{2}:\d{2}", v) is not None
            if not ok:
                self.send_json(400, {"error": "Invalid value for '%s'" % key})
                return None
            values.append(v)
        return values

    # ---------- routing ----------
    def dispatch(self, method):
        path = urlparse(self.path).path
        if not path.startswith("/api/"):
            if method == "GET" and path in ("/", "/index.html"):
                return self.serve_index()
            return self.send_json(404, {"error": "Not found"})
        parts = [p for p in path.split("/") if p][1:]

        if parts == ["login"] and method == "POST":
            return self.login()
        if parts == ["logout"] and method == "POST":
            return self.logout()
        user = self.current_user()
        if not user:
            return self.send_json(401, {"error": "Please sign in"})
        if parts == ["me"] and method == "GET":
            return self.send_json(200, {"user": user})
        if parts and parts[0] in RES and len(parts) <= 2:
            rid = None
            if len(parts) == 2:
                if not parts[1].isdigit():
                    return self.send_json(400, {"error": "Invalid id"})
                rid = int(parts[1])
            return self.crud(method, RES[parts[0]], rid)
        return self.send_json(404, {"error": "Not found"})

    def login(self):
        ip = self.client_address[0]
        count, first = FAILS.get(ip, (0, time.time()))
        if time.time() - first > 60:
            count, first = 0, time.time()
        if count >= 5:
            return self.send_json(429, {"error": "Too many attempts. Wait a minute."})
        body = self.read_json()
        if not isinstance(body, dict) or not isinstance(body.get("username"), str) or not isinstance(body.get("password"), str):
            return self.send_json(400, {"error": "Username and password required"})
        con = db()
        row = con.execute("SELECT password FROM users WHERE username = ?", (body["username"],)).fetchone()
        con.close()
        if not row or not check_password(body["password"], row["password"]):
            FAILS[ip] = (count + 1, first)
            return self.send_json(401, {"error": "Wrong username or password"})
        FAILS.pop(ip, None)
        token = secrets.token_urlsafe(32)
        SESSIONS[token] = body["username"]
        cookie = "session=%s; HttpOnly; SameSite=Strict; Path=/" % token
        return self.send_json(200, {"user": body["username"]}, [("Set-Cookie", cookie)])

    def logout(self):
        raw = self.headers.get("Cookie") or ""
        jar = cookies.SimpleCookie()
        try:
            jar.load(raw)
        except cookies.CookieError:
            pass
        if jar.get("session"):
            SESSIONS.pop(jar["session"].value, None)
        cookie = "session=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0"
        return self.send_json(200, {"ok": True}, [("Set-Cookie", cookie)])

    def crud(self, method, res, rid):
        con = db()
        try:
            if method == "GET" and rid is None:
                return self.send_json(200, [dict(r) for r in con.execute(res["list"]).fetchall()])
            if method == "POST" and rid is None:
                vals = self.validate(res)
                if vals is None:
                    return
                cols = ", ".join(f[1] for f in res["fields"])
                marks = ", ".join("?" for _ in res["fields"])
                cur = con.execute("INSERT INTO %s (%s) VALUES (%s)" % (res["table"], cols, marks), vals)
                con.commit()
                return self.send_json(201, {"id": cur.lastrowid})
            if method == "PUT" and rid is not None:
                vals = self.validate(res)
                if vals is None:
                    return
                sets = ", ".join("%s = ?" % f[1] for f in res["fields"])
                cur = con.execute("UPDATE %s SET %s WHERE id = ?" % (res["table"], sets), vals + [rid])
                con.commit()
                if cur.rowcount == 0:
                    return self.send_json(404, {"error": "Record not found"})
                return self.send_json(200, {"ok": True})
            if method == "DELETE" and rid is not None:
                cur = con.execute("DELETE FROM %s WHERE id = ?" % res["table"], (rid,))
                con.commit()
                if cur.rowcount == 0:
                    return self.send_json(404, {"error": "Record not found"})
                return self.send_json(200, {"ok": True})
            return self.send_json(405, {"error": "Method not allowed"})
        except sqlite3.IntegrityError:
            return self.send_json(400, {"error": "Invalid patient or doctor"})
        finally:
            con.close()

    def do_GET(self): self.dispatch("GET")
    def do_POST(self): self.dispatch("POST")
    def do_PUT(self): self.dispatch("PUT")
    def do_DELETE(self): self.dispatch("DELETE")


if __name__ == "__main__":
    init_db()
    print("CityCare running at http://localhost:%d  (Ctrl+C to stop)" % PORT)
    ThreadingHTTPServer((HOST, PORT), Handler).serve_forever()
