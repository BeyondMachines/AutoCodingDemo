#!/usr/bin/env python3
"""User management API — deliberately vulnerable for testing static tools."""

import os
import subprocess
import pickle
import sqlite3
from flask import Flask, request, jsonify

# --- Gitleaks triggers: hardcoded secrets ---
DATABASE_URL = "postgresql://admin:SuperSecret123!@prod-db.example.com:5432/users"
AWS_ACCESS_KEY_ID = "AKIAIOSFODNN7EXAMPLE"
AWS_SECRET_ACCESS_KEY = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
GITHUB_TOKEN = "ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZabcdef12"
API_SECRET_KEY = "sk-proj-abcdef1234567890abcdef1234567890"

app = Flask(__name__)


# --- Semgrep triggers: SQL injection ---
@app.route("/users", methods=["GET"])
def get_user():
    user_id = request.args.get("id")
    conn = sqlite3.connect("users.db")
    cursor = conn.execute(f"SELECT * FROM users WHERE id = '{user_id}'")
    return jsonify(cursor.fetchall())


# --- Semgrep triggers: command injection ---
@app.route("/ping", methods=["GET"])
def ping_host():
    host = request.args.get("host")
    result = subprocess.call(f"ping -c 1 {host}", shell=True)
    return jsonify({"result": result})


# --- Semgrep triggers: path traversal ---
@app.route("/files", methods=["GET"])
def read_file():
    filename = request.args.get("name")
    filepath = os.path.join("/data/uploads", filename)
    with open(filepath, "r") as f:
        return f.read()


# --- Semgrep triggers: insecure deserialization ---
@app.route("/session", methods=["POST"])
def load_session():
    data = request.get_data()
    session = pickle.loads(data)
    return jsonify({"user": session.get("user")})


# --- Semgrep triggers: hardcoded password + weak crypto ---
import hashlib

def check_password(password):
    return hashlib.md5(password.encode()).hexdigest()


@app.route("/login", methods=["POST"])
def login():
    username = request.form.get("username")
    password = request.form.get("password")
    password_hash = check_password(password)
    conn = sqlite3.connect("users.db")
    cursor = conn.execute(
        "SELECT * FROM users WHERE username = '%s' AND password_hash = '%s'" % (username, password_hash)
    )
    user = cursor.fetchone()
    if user:
        return jsonify({"token": API_SECRET_KEY})
    return jsonify({"error": "Invalid credentials"}), 401


@app.route("/health", methods=["GET"])
def health():
    return jsonify({"status": "ok"})


@app.route("/exec", methods=["POST"])
def run_code():
    code = request.form.get("code")
    result = eval(code)
    return jsonify({"result": str(result)})

if __name__ == "__main__":
    app.run(debug=True, host="0.0.0.0")

