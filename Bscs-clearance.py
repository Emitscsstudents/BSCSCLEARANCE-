"""BSCS Clearance - web version (Flask).

Run:  pip install flask
      python app.py
Then open http://127.0.0.1:5000

Set the ADMIN_PASSWORD environment variable to enable deleting students
and viewing their uploads (or edit the line below on your server).
"""
import os
import secrets
import sqlite3
import time

from flask import (Flask, abort, flash, g, redirect, render_template_string,
                   request, send_from_directory, session, url_for)
from werkzeug.security import check_password_hash, generate_password_hash

BASE = os.path.dirname(os.path.abspath(__file__))
DATA = os.path.join(BASE, "data")
UPLOADS = os.path.join(DATA, "uploads")   # private: never served directly
DB = os.path.join(DATA, "clearance.db")
os.makedirs(UPLOADS, exist_ok=True)

ADMIN_PASSWORD = os.environ.get("ADMIN_PASSWORD", "")
YEARS = ("1st Year", "2nd Year", "3rd Year", "4th Year")
SECTIONS = ("", "A", "B")
MIN_PASSWORD = 8
REQUIREMENTS = (("student_copy", "Student copy"),
                ("admission_card", "Admission card"),
                ("fees", "Other fees"))


def secret_key():
    path = os.path.join(DATA, "secret.key")
    if not os.path.exists(path):
        with open(path, "w") as f:
            f.write(secrets.token_hex(32))
    with open(path) as f:
        return f.read().strip()


app = Flask(__name__)
app.secret_key = secret_key()
app.config.update(MAX_CONTENT_LENGTH=8 * 1024 * 1024,
                  SESSION_COOKIE_SAMESITE="Lax",
                  SESSION_COOKIE_HTTPONLY=True)


def db():
    if "db" not in g:
        g.db = sqlite3.connect(DB)
        g.db.row_factory = sqlite3.Row
    return g.db


@app.teardown_appcontext
def close_db(_exc):
    if "db" in g:
        g.db.close()


with sqlite3.connect(DB) as con:
    con.execute("""CREATE TABLE IF NOT EXISTS students (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        name TEXT UNIQUE NOT NULL, year TEXT NOT NULL, section TEXT NOT NULL,
        password TEXT NOT NULL,
        student_copy TEXT NOT NULL DEFAULT '',
        admission_card TEXT NOT NULL DEFAULT '',
        fees TEXT NOT NULL DEFAULT '')""")


def get_student(sid):
    row = db().execute("SELECT * FROM students WHERE id=?", (sid,)).fetchone()
    if row is None:
        abort(404)
    return row


def can_open(sid):
    return session.get("student") == sid or session.get("admin")


def csrf_token():
    if "csrf" not in session:
        session["csrf"] = secrets.token_hex(16)
    return session["csrf"]


@app.before_request
def check_csrf():
    if request.method == "POST":
        sent = request.form.get("csrf", "")
        if not sent or not secrets.compare_digest(sent, session.get("csrf", "")):
            abort(400)


PAGE = """<!doctype html><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>BSCS Clearance</title>
<style>
body{font-family:system-ui,sans-serif;color:#1a2b33;max-width:460px;margin:auto;padding:16px}
h1{color:#008ca6;text-align:center}
input,select,button,.btn{box-sizing:border-box;width:100%;padding:12px;margin:5px 0;
 font-size:16px;border:0;border-radius:6px;background:#e6f7fc}
button,.btn{display:block;background:#00bcd4;color:#fff;text-align:center;
 text-decoration:none;cursor:pointer}
table{width:100%;border-collapse:collapse}
td{padding:8px 4px;border-bottom:1px solid #00bcd4}
.group{background:#ccf2fa;font-weight:bold}
.ok{color:#1a993f}.no{color:#cc3333}
.msg{background:#fff3cd;padding:10px;border-radius:6px}
img{max-width:100%;max-height:240px}
a{color:#008ca6}
</style>
{% for m in get_flashed_messages() %}<p class="msg">{{ m }}</p>{% endfor %}
"""


def page(body, **ctx):
    return render_template_string(PAGE + body, csrf=csrf_token(),
                                  reqs=REQUIREMENTS, **ctx)


@app.route("/")
def home():
    return page("""<h1>CLEARANCE</h1>
<a class="btn" href="{{ url_for('login') }}">Student</a>
<a class="btn" href="{{ url_for('view') }}">View</a>
<p style="text-align:center"><a href="{{ url_for('admin') }}">Admin</a></p>""")


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        name = " ".join(request.form.get("name", "").split()).upper()
        password = request.form.get("password", "")
        year = request.form.get("year", "")
        section = request.form.get("section", "")
        row = db().execute("SELECT * FROM students WHERE name=?", (name,)).fetchone()
        sid = None
        if not name or not password:
            flash("Please enter your name and password.")
        elif row:
            if check_password_hash(row["password"], password):
                sid = row["id"]
            else:
                time.sleep(1)   # slows down password guessing
                flash("That password does not match this name.")
        elif year not in YEARS or section not in SECTIONS:
            flash("First time? Please choose your year level.")
        elif len(password) < MIN_PASSWORD:
            flash(f"Use at least {MIN_PASSWORD} characters for your password.")
        else:
            try:
                cur = db().execute(
                    "INSERT INTO students (name,year,section,password) VALUES (?,?,?,?)",
                    (name, year, section, generate_password_hash(password)))
                db().commit()
                sid = cur.lastrowid
                flash("Registered. Upload your requirements below.")
            except sqlite3.IntegrityError:
                flash("That name was just registered. Try logging in.")
        if sid:
            session.clear()
            session["student"] = sid
            return redirect(url_for("student", sid=sid))
    return page("""<h1>Log In</h1>
<form method="post">
<input type="hidden" name="csrf" value="{{ csrf }}">
<input name="name" placeholder="Full name" maxlength="80" required>
<input name="password" type="password" placeholder="Password" required>
<select name="year"><option value="">Year level (first time only)</option>
{% for y in years %}<option>{{ y }}</option>{% endfor %}</select>
<select name="section"><option value="">No section</option>
<option value="A">Section A</option><option value="B">Section B</option></select>
<button>Log In</button></form>
<a href="{{ url_for('home') }}">Back</a>""", years=YEARS)


@app.route("/view")
def view():
    q = request.args.get("q", "").strip().upper()
    rows = db().execute("SELECT * FROM students ORDER BY name").fetchall()
    groups = []
    for year in YEARS:
        for section in SECTIONS:
            members = [r for r in rows if r["year"] == year
                       and r["section"] == section and q in r["name"]]
            if members:
                groups.append((year + (f" ({section})" if section else ""), members))
    return page("""<h1>BSCS CLEARANCE</h1>
<form><input name="q" value="{{ q }}" placeholder="Search student name">
<button>Search</button></form>
<table>{% for title, members in groups %}
<tr class="group"><td colspan="2">{{ title }}</td></tr>
{% for r in members %}<tr>
<td>{{ loop.index }}. <a href="{{ url_for('student', sid=r.id) }}">{{ r.name }}</a></td>
<td class="{{ 'ok' if r.student_copy else 'no' }}">
{{ 'Enrolled' if r.student_copy else 'Not Enrolled' }}</td></tr>
{% endfor %}{% else %}<tr><td>No student found.</td></tr>{% endfor %}</table>
<a class="btn" href="{{ url_for('home') }}">Back</a>""", q=q, groups=groups)


@app.route("/student/<int:sid>")
def student(sid):
    return page("""<h1>{{ s.name }}</h1>
<table><tr><td>Year level</td><td>{{ s.year }}</td></tr>
{% if s.section %}<tr><td>Section</td><td>{{ s.section }}</td></tr>{% endif %}
<tr><td>Status</td><td class="{{ 'ok' if s.student_copy else 'no' }}">
{{ 'Enrolled' if s.student_copy else 'Not Enrolled' }}</td></tr></table>
<h3>Requirements</h3>
{% for key, label in reqs %}
<p>{{ label }}: <b class="{{ 'ok' if s[key] else 'no' }}">
{{ 'Submitted' if s[key] else 'Missing' }}</b></p>
{% if allowed and s[key] %}<img src="{{ url_for('picture', sid=s.id, key=key) }}" alt="{{ label }}">{% endif %}
{% if owner %}<form method="post" enctype="multipart/form-data"
 action="{{ url_for('upload', sid=s.id, key=key) }}">
<input type="hidden" name="csrf" value="{{ csrf }}">
<input type="file" name="photo" accept="image/jpeg,image/png" required>
<button>{{ 'Change picture' if s[key] else 'Upload' }}</button></form>{% endif %}
{% endfor %}
{% if session.admin %}<form method="post" action="{{ url_for('delete', sid=s.id) }}"
 onsubmit="return confirm('Delete this student and their pictures?')">
<input type="hidden" name="csrf" value="{{ csrf }}">
<button style="background:#c33">Delete student</button></form>{% endif %}
{% if not allowed %}<p>Only this student can see or change the pictures.
<a href="{{ url_for('login') }}">Log in</a></p>{% endif %}
<a class="btn" href="{{ url_for('view') }}">Back</a>
{% if allowed %}<form method="post" action="{{ url_for('logout') }}">
<input type="hidden" name="csrf" value="{{ csrf }}"><button>Log out</button></form>{% endif %}""",
                s=get_student(sid), allowed=can_open(sid),
                owner=session.get("student") == sid)


def remove_file(name):
    if name:
        try:
            os.remove(os.path.join(UPLOADS, name))
        except OSError:
            pass


@app.route("/upload/<int:sid>/<key>", methods=["POST"])
def upload(sid, key):
    if session.get("student") != sid or key not in dict(REQUIREMENTS):
        abort(403)
    old = get_student(sid)[key]
    photo = request.files.get("photo")
    head = photo.stream.read(8) if photo else b""
    if head.startswith(b"\xff\xd8\xff"):
        ext = ".jpg"
    elif head == b"\x89PNG\r\n\x1a\n":
        ext = ".png"
    else:
        flash("Please choose a JPG or PNG picture.")
        return redirect(url_for("student", sid=sid))
    photo.stream.seek(0)
    name = secrets.token_hex(16) + ext
    photo.save(os.path.join(UPLOADS, name))
    # key is safe here: it was checked against REQUIREMENTS above
    db().execute(f"UPDATE students SET {key}=? WHERE id=?", (name, sid))
    db().commit()
    remove_file(old)
    flash("Picture uploaded.")
    return redirect(url_for("student", sid=sid))


@app.route("/picture/<int:sid>/<key>")
def picture(sid, key):
    if not can_open(sid) or key not in dict(REQUIREMENTS):
        abort(403)
    name = get_student(sid)[key]
    if not name:
        abort(404)
    return send_from_directory(UPLOADS, name)


@app.route("/delete/<int:sid>", methods=["POST"])
def delete(sid):
    if not session.get("admin"):
        abort(403)
    row = get_student(sid)
    db().execute("DELETE FROM students WHERE id=?", (sid,))
    db().commit()
    for key, _label in REQUIREMENTS:
        remove_file(row[key])
    flash("Student deleted.")
    return redirect(url_for("view"))


@app.route("/admin", methods=["GET", "POST"])
def admin():
    if request.method == "POST":
        sent = request.form.get("password", "")
        if ADMIN_PASSWORD and secrets.compare_digest(sent.encode(), ADMIN_PASSWORD.encode()):
            session.clear()
            session["admin"] = True
            return redirect(url_for("view"))
        time.sleep(1)
        flash("Wrong password, or no admin password has been set.")
    return page("""<h1>Admin</h1><form method="post">
<input type="hidden" name="csrf" value="{{ csrf }}">
<input name="password" type="password" placeholder="Admin password" required>
<button>Log In</button></form><a href="{{ url_for('home') }}">Back</a>""")


@app.route("/logout", methods=["POST"])
def logout():
    session.clear()
    return redirect(url_for("home"))


if __name__ == "__main__":
    app.run()
