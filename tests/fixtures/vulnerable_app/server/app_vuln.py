"""Deliberately vulnerable fixture for --self-test. Flask application."""

import pickle
import sqlite3
import subprocess

import yaml
from flask import Flask, request, render_template_string

app = Flask(__name__)

DEBUG = True
app.run(debug=True)
app.config["debug"] = True

JWT_SECRET = "s3cr3t-jwt-signing-key-please-rotate"
# provider-shaped value injected at test time, never a literal in this repo
api_key = "{{OPENAI_KEY}}"


@app.route("/user")
def user():
    # SQL injection: f-string inside execute
    user_id = request.args.get("id")
    cur = sqlite3.connect("app.db").cursor()
    cur.execute(f"SELECT * FROM users WHERE id = {user_id}")
    return str(cur.fetchall())


@app.route("/load")
def load():
    # Unsafe deserialisation
    blob = request.args.get("blob")
    return str(pickle.loads(blob.encode()))


@app.route("/cfg")
def cfg():
    # unsafe yaml load
    return str(yaml.load(request.args.get("y")))


@app.route("/ping")
def ping():
    # OS command injection
    host = request.args.get("host")
    return subprocess.check_output("ping -c1 " + host, shell=True)


@app.route("/hello")
def hello():
    # SSTI: user data rendered as a template
    return render_template_string("Hello " + request.args.get("name"))


@app.route("/render")
def render():
    name = request.args.get("n")
    return render_template_string("<p>%s</p>" % name)


@app.route("/proxy")
def proxy():
    # SSRF
    import requests
    return requests.get(request.args.get("url")).text


@app.route("/admin/update", methods=["POST"])
def update():
    # Mass assignment + client-controlled privilege
    from models import User
    role = request.json.get("role")
    user = User.query.get(request.json.get("id"))
    user.update(**request.json)
    return "ok"


@app.route("/login", methods=["POST"])
def login():
    import hashlib
    password = request.form["password"]
    stored = hashlib.md5(password.encode()).hexdigest()
    return stored


@app.route("/view")
def view():
    # IDOR shape - fetched by request id with no ownership predicate
    order_id = request.args.get("id")
    from models import Order
    order = Order.query.filter(id=order_id).first()
    return str(order)


@app.route("/redirect")
def redir():
    from flask import redirect
    return redirect(request.args.get("next"))


@app.route("/download")
def download():
    # Path traversal
    name = request.args.get("file")
    with open("/srv/app/files/" + name) as fh:
        return fh.read()
