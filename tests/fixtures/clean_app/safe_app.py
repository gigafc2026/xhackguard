"""A correctly-written app. The scanner should stay quiet on this.

Every construct here is the *safe* version of something the scanner looks for,
so a finding means the check is matching on shape instead of on semantics.
"""

from __future__ import annotations

import hashlib
import hmac
import os
import secrets
import sqlite3
import subprocess
from pathlib import Path

from flask import Flask, abort, render_template, request

app = Flask(__name__)

# secrets come from the environment, never literals
SECRET_KEY = os.environ["APP_SECRET_KEY"]
DATABASE_URL = os.environ.get("DATABASE_URL", "")

ALLOWED_TARGETS = {"status", "version", "health"}


def db():
    return sqlite3.connect("app.db")


@app.route("/user")
def get_user():
    user_id = request.args.get("id", type=int)
    if user_id is None:
        abort(400)
    cur = db().cursor()
    # parameterised query, and the row is scoped to the session user
    cur.execute("SELECT id, name FROM users WHERE id = %s AND owner = %s",
                (user_id, 1))
    return {"user": cur.fetchone()}


@app.route("/report/<int:report_id>")
def report(report_id: int):
    cur = db().cursor()
    cur.execute("SELECT * FROM reports WHERE id = %s", (report_id,))
    row = cur.fetchone()
    with open(Path("data") / f"{report_id}.txt", encoding="utf-8") as fh:
        body = fh.read()
    return render_template("report.html", report=row, body=body)


@app.route("/target/<name>")
def target(name: str):
    # allow-list, and a fixed argv with no shell
    if name not in ALLOWED_TARGETS:
        abort(404)
    out = subprocess.check_output(["uptime"], shell=False, text=True)
    return {"name": name, "uptime": out.strip().split()[0]}


@app.route("/token")
def token():
    # CSPRNG, constant-time comparison
    issued = secrets.token_urlsafe(32)
    provided = request.headers.get("X-Token", "")
    if not hmac.compare_digest(issued, provided):
        abort(403)
    return {"ok": True}


@app.route("/hash")
def hash_password():
    # slow KDF for passwords
    pw = request.form.get("password", "")
    digest = hashlib.scrypt(pw.encode(), salt=os.urandom(16), n=2**14, r=8, p=1)
    return {"digest": digest.hex()}


@app.route("/greet")
def greet():
    # dynamic value passed as a template VARIABLE, not as template source
    name = request.args.get("name", "guest")
    return render_template("greet.html", name=name)
