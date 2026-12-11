"""NCBI Student Council Election: Flask + SQLite voting system."""
import csv, io, os, re, secrets, sqlite3, tempfile, time
from functools import wraps
from flask import (Flask, render_template, request, redirect, url_for,
                   session, flash, g, abort, Response)
from werkzeug.security import generate_password_hash, check_password_hash

BASE = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.environ.get("VOTING_DB", os.path.join(BASE, "voting.db"))
KEY_PATH = os.path.join(BASE, "secret.key")

app = Flask(__name__)
if not os.path.exists(KEY_PATH):                       # random secret key, made once
    with open(KEY_PATH, "w") as f:
        f.write(secrets.token_hex(32))
app.secret_key = open(KEY_PATH).read()
app.config.update(SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE="Lax")
app.config["MAX_CONTENT_LENGTH"] = 1_000_000          # uploads (class list CSV) up to 1 MB
app.config["SEND_FILE_MAX_AGE_DEFAULT"] = 86400     # browser keeps CSS and images for 1 day (faster pages)

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
  student_id TEXT PRIMARY KEY, name TEXT NOT NULL,
  password_hash TEXT, reg_code TEXT, is_admin INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS positions (
  id INTEGER PRIMARY KEY, name TEXT NOT NULL,
  max_picks INTEGER NOT NULL DEFAULT 1);   -- how many candidates a voter must pick (and winners)
CREATE TABLE IF NOT EXISTS candidates (
  id INTEGER PRIMARY KEY, name TEXT NOT NULL, platform TEXT NOT NULL DEFAULT '',
  team TEXT NOT NULL DEFAULT '', position_id INTEGER NOT NULL REFERENCES positions(id));
CREATE TABLE IF NOT EXISTS votes (          -- no student id here, so ballots stay secret
  id INTEGER PRIMARY KEY, position_id INTEGER NOT NULL,
  candidate_id INTEGER NOT NULL REFERENCES candidates(id));
CREATE TABLE IF NOT EXISTS voted (student_id TEXT PRIMARY KEY);  -- who voted (not for whom)
CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS audit (id INTEGER PRIMARY KEY, ts TEXT NOT NULL DEFAULT (datetime('now','localtime')),
  actor TEXT, action TEXT NOT NULL);                   -- admin activity log
CREATE INDEX IF NOT EXISTS idx_cand_pos ON candidates(position_id);   -- faster lookups
CREATE INDEX IF NOT EXISTS idx_votes_cand ON votes(candidate_id);
"""

def init_db():
    """Create tables. On first run also add sample data and an admin account."""
    con = sqlite3.connect(DB_PATH)
    con.executescript(SCHEMA)
    if "team" not in [r[1] for r in con.execute("PRAGMA table_info(candidates)")]:
        con.execute("ALTER TABLE candidates ADD COLUMN team TEXT NOT NULL DEFAULT ''")
    if "max_picks" not in [r[1] for r in con.execute("PRAGMA table_info(positions)")]:   # upgrade an older database
        con.execute("ALTER TABLE positions ADD COLUMN max_picks INTEGER NOT NULL DEFAULT 1")
    if not con.execute("SELECT 1 FROM users WHERE is_admin=1").fetchone():
        pw = secrets.token_urlsafe(9)
        con.execute("INSERT INTO users VALUES ('admin','Election admin',?,NULL,1)",
                    (generate_password_hash(pw),))
        con.executemany("INSERT INTO positions(name,max_picks) VALUES (?,?)",
                        [("President", 1), ("Vice president", 1), ("Representative", 2)])
        con.executemany("INSERT INTO candidates(name,platform,position_id) VALUES (?,?,?)", [
            ("Candidate A", "Cleaner campus and more student events", 1),
            ("Candidate B", "Better Wi-Fi and a student help desk", 1),
            ("Candidate C", "Sports and arts programs for all", 1),
            ("Candidate D", "Faster feedback to the administration", 2),
            ("Candidate E", "Scholarship and job info for students", 2),
            ("Candidate F", "Student welfare and events", 3),
            ("Candidate G", "Better facilities", 3),
            ("Candidate H", "Sports and clubs support", 3)])
        con.executemany("INSERT INTO settings VALUES (?,?)",
                        [("is_open", "1"), ("closes_at", "Set the closing date in the admin page")])
        print("\n=== FIRST RUN ===\nAdmin login -> ID: admin  Password:", pw)
        for i in (1, 2, 3):
            code = secrets.token_hex(3)
            con.execute("INSERT INTO users VALUES (?,?,NULL,?,0)",
                        (f"2026-000{i}", f"Sample Student {i}", code))
            print(f"Sample student 2026-000{i}  registration code: {code}")
        print("(Delete voting.db to start over.)\n")
    con.commit(); con.close()

def db():
    if "db" not in g:
        g.db = sqlite3.connect(DB_PATH)
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA foreign_keys = ON")
    return g.db

@app.teardown_appcontext
def close_db(_):
    d = g.pop("db", None)
    if d: d.close()

# ---------- helpers ----------
def setting(key):
    if "settings" not in g:                                 # one query per page, then reused
        g.settings = {r["key"]: r["value"] for r in db().execute("SELECT key, value FROM settings")}
    return g.settings.get(key, "")

def current_user():
    if "user" not in g:                                     # look up once per request
        sid = session.get("sid")
        g.user = db().execute("SELECT * FROM users WHERE student_id=?", (sid,)).fetchone() if sid else None
    return g.user

def login_required(admin=False):
    def deco(f):
        @wraps(f)
        def wrapper(*a, **k):
            u = current_user()
            if not u: return redirect(url_for("login"))
            if admin and not u["is_admin"]: abort(403)
            return f(*a, **k)
        return wrapper
    return deco

def ballot_data():
    if "ballot" not in g:                                   # 2 queries in total (was 1 per position)
        cands = db().execute("SELECT * FROM candidates ORDER BY id").fetchall()
        g.ballot = []
        for p in db().execute("SELECT * FROM positions ORDER BY id").fetchall():
            c = [x for x in cands if x["position_id"] == p["id"]]
            g.ballot.append({"id": p["id"], "name": p["name"], "max_picks": p["max_picks"],
                             "need": min(p["max_picks"], len(c)),   # picks the voter must make
                             "candidates": c})
    return g.ballot

def turnout():
    r = db().execute("""SELECT (SELECT COUNT(*) FROM voted),
        (SELECT COUNT(*) FROM users WHERE is_admin=0 AND password_hash IS NOT NULL),
        (SELECT COUNT(*) FROM users WHERE is_admin=0)""").fetchone()
    return {"voted": r[0], "registered": r[1], "roster": r[2]}

def votes_exist():
    return db().execute("SELECT 1 FROM votes LIMIT 1").fetchone() is not None

def voter_check():
    """Return a redirect if this user can't vote right now, else None."""
    u = current_user()
    if u["is_admin"]:
        flash("Admin accounts can't vote.", "error"); return redirect(url_for("admin"))
    if db().execute("SELECT 1 FROM voted WHERE student_id=?", (u["student_id"],)).fetchone():
        return redirect(url_for("success"))
    if setting("is_open") != "1":
        flash("Voting is closed.", "error"); return redirect(url_for("results"))

ID_RE = re.compile(r"^[A-Za-z0-9-]{3,20}$")
FAILS = {}        # failed logins: (student id, ip) -> list of times

# ---------- security: CSRF token on every POST ----------
@app.before_request
def csrf_protect():
    if request.method == "POST":
        sent, real = request.form.get("csrf", ""), session.get("csrf", "")
        if not real or not secrets.compare_digest(sent.encode(), real.encode()):
            abort(400)

@app.context_processor
def inject():
    if "csrf" not in session: session["csrf"] = secrets.token_hex(16)
    return {"csrf": session["csrf"], "user": current_user(),
            "election": {"open": setting("is_open") == "1", "closes_at": setting("closes_at")}}

@app.context_processor
def static_helper():
    """s('style.css') gives a /static link that changes when the file changes, so edits still show."""
    def s(name):
        v = int(os.path.getmtime(os.path.join(app.static_folder, name)))
        return url_for("static", filename=name, v=v)
    return {"s": s}

@app.after_request
def safe_headers(r):
    r.headers.setdefault("X-Content-Type-Options", "nosniff")
    r.headers.setdefault("X-Frame-Options", "DENY")
    r.headers.setdefault("Referrer-Policy", "same-origin")
    if request.endpoint != "static":                        # don't keep ballots/admin pages in the browser cache
        r.headers["Cache-Control"] = "no-store"
    return r

# ---------- public pages ----------
@app.get("/")
def home():
    return render_template("home.html", people=db().execute("SELECT * FROM candidates ORDER BY id LIMIT 3").fetchall())

@app.get("/candidates")
def candidates():
    return render_template("candidates.html", positions=ballot_data())

@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        sid, code = request.form.get("student_id", "").strip(), request.form.get("code", "").strip()
        pw, pw2 = request.form.get("password", ""), request.form.get("confirm", "")
        row = db().execute("SELECT * FROM users WHERE student_id=? AND is_admin=0", (sid,)).fetchone()
        if len(pw) < 8: flash("Password must be at least 8 characters.", "error")
        elif pw != pw2: flash("Passwords don't match.", "error")
        elif not (row and row["password_hash"] is None and row["reg_code"]
                  and secrets.compare_digest(code.encode(), row["reg_code"].encode())):
            flash("Student ID or registration code is wrong, or already used.", "error")
        else:
            db().execute("UPDATE users SET password_hash=?, reg_code=NULL WHERE student_id=?",
                         (generate_password_hash(pw), sid))
            db().commit()
            flash("Registered. You can log in now.")
            return redirect(url_for("login"))
    return render_template("register.html")

@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        sid, pw = request.form.get("student_id", "").strip(), request.form.get("password", "")
        key, now = (sid.lower(), request.remote_addr), time.time()
        FAILS[key] = [t for t in FAILS.get(key, []) if now - t < 300]
        if len(FAILS[key]) >= 5:                            # slows down password guessing
            flash("Too many wrong tries. Please wait 5 minutes and try again.", "error")
            return render_template("login.html")
        row = db().execute("SELECT * FROM users WHERE student_id=?", (sid,)).fetchone()
        if row and row["password_hash"] and check_password_hash(row["password_hash"], pw):
            FAILS.pop(key, None)
            session.clear(); session["sid"] = sid          # new session on login
            if row["is_admin"]:
                g.user = row; log("Admin logged in")
            return redirect(url_for("admin" if row["is_admin"] else "ballot"))
        FAILS[key].append(now)
        flash("Wrong student ID or password.", "error")
    return render_template("login.html")

@app.post("/logout")
def logout():
    session.clear()
    return redirect(url_for("home"))

# ---------- voting ----------
@app.get("/ballot")
@login_required()
def ballot():
    r = voter_check()
    if r: return r
    chosen = {k: (v if isinstance(v, list) else [v]) for k, v in session.get("choices", {}).items()}
    return render_template("ballot.html", positions=ballot_data(), chosen=chosen)

@app.post("/review")
@login_required()
def review():
    r = voter_check()
    if r: return r
    choices, picked = {}, []
    for p in ballot_data():
        if p["need"] == 0: continue                          # no candidates in this position yet
        valid = {str(c["id"]): c["name"] for c in p["candidates"]}
        chosen = list(dict.fromkeys(request.form.getlist(f"pos{p['id']}")))   # drop duplicates
        if len(chosen) != p["need"] or any(x not in valid for x in chosen):
            flash(f"{p['name']}: choose exactly {p['need']}.", "error")
            return redirect(url_for("ballot"))
        choices[str(p["id"])] = [int(x) for x in chosen]
        picked.append((p["name"], ", ".join(valid[x] for x in chosen)))
    session["choices"] = choices
    return render_template("review.html", picked=picked)

@app.post("/submit")
@login_required()
def submit():
    r = voter_check()
    if r: return r
    choices = session.get("choices")
    if not choices: return redirect(url_for("ballot"))
    con = db()
    try:                                                    # all-or-nothing
        con.execute("INSERT INTO voted VALUES (?)", (current_user()["student_id"],))
        for pid, cids in choices.items():
            for cid in (cids if isinstance(cids, list) else [cids]):
                con.execute("INSERT INTO votes(position_id,candidate_id) VALUES (?,?)", (int(pid), cid))
        con.commit()
    except sqlite3.IntegrityError:
        con.rollback(); flash("You've already voted.", "error")
    session.pop("choices", None)
    return redirect(url_for("success"))

@app.get("/success")
@login_required()
def success():
    return render_template("success.html")

def log(action):
    u = current_user()
    db().execute("INSERT INTO audit(actor,action) VALUES (?,?)", (u["student_id"] if u else "-", action[:200]))
    db().commit()

def csv_response(rows, filename):
    buf = io.StringIO(); w = csv.writer(buf)
    for r in rows:      # a leading = + - @ can run as a formula in Excel, so neutralise it
        w.writerow([("'" + c) if isinstance(c, str) and c and c[0] in "=+-@" else c for c in r])
    return Response(buf.getvalue(), mimetype="text/csv",
                    headers={"Content-Disposition": f"attachment; filename={filename}"})

def results_data(t):
    by_pos = {}
    for r in db().execute("""SELECT c.id, c.name, c.team, c.position_id, COUNT(v.id) AS n FROM candidates c
            LEFT JOIN votes v ON v.candidate_id=c.id GROUP BY c.id ORDER BY n DESC, c.id"""):   # one query
        by_pos.setdefault(r["position_id"], []).append(r)
    data = []
    for p in ballot_data():
        rows, seats = by_pos.get(p["id"], []), p["need"]
        cutoff = rows[seats - 1]["n"] if seats else 0              # votes of the last winning seat
        above = [r["id"] for r in rows if r["n"] > cutoff]
        at = [r["id"] for r in rows if r["n"] == cutoff and cutoff > 0]
        tie = len(above) + len(at) > seats                         # tie for the last seat(s)
        out = []
        for r in rows:
            status = "winner" if r["id"] in above or (r["id"] in at and not tie) else ("tie" if r["id"] in at else "")
            out.append((r["name"], r["n"], round(100 * r["n"] / t["voted"]) if t["voted"] else 0, status, r["team"]))
        data.append({"name": p["name"], "seats": seats, "tie": tie, "rows": out})
    return data

def team_totals(data):
    tot = {}
    for p in data:
        for name, n, pct, status, team in p["rows"]:
            if team:
                x = tot.setdefault(team, {"name": team, "votes": 0, "seats": 0})
                x["votes"] += n; x["seats"] += status == "winner"
    return sorted(tot.values(), key=lambda x: (-x["seats"], -x["votes"]))

@app.get("/results")
def results():
    u = current_user()
    show = setting("is_open") != "1" or bool(u and u["is_admin"])
    t = turnout()
    data = results_data(t) if show else []
    return render_template("results.html", show=show, data=data, teams=team_totals(data), t=t)

# ---------- admin ----------
@app.get("/admin")
@login_required(admin=True)
def admin():
    t = turnout(); data = results_data(t)
    return render_template("admin.html", t=t, data=data, teams=team_totals(data),
        pct=round(100 * t["voted"] / t["registered"]) if t["registered"] else 0,
        n_positions=len(ballot_data()), n_candidates=sum(len(p["candidates"]) for p in ballot_data()),
        log_rows=db().execute("SELECT ts, actor, action FROM audit ORDER BY id DESC LIMIT 8").fetchall())

@app.get("/admin/ballot")
@login_required(admin=True)
def admin_ballot():
    return render_template("admin_ballot.html", positions=ballot_data(), locked=votes_exist())

ROSTER_SQL = """SELECT u.student_id, u.name, u.password_hash IS NOT NULL AS registered, u.reg_code,
    (v.student_id IS NOT NULL) AS voted FROM users u LEFT JOIN voted v ON v.student_id=u.student_id
    WHERE u.is_admin=0 ORDER BY u.student_id"""

@app.get("/admin/students")
@login_required(admin=True)
def admin_students():
    return render_template("admin_students.html", roster=db().execute(ROSTER_SQL).fetchall(), t=turnout())

@app.post("/admin/election")
@login_required(admin=True)
def election_settings():
    act = request.form.get("action")
    text = request.form.get("closes_at", "").strip()[:80]
    if text: db().execute("INSERT OR REPLACE INTO settings VALUES ('closes_at',?)", (text,))
    if act in ("open", "close"):
        db().execute("INSERT OR REPLACE INTO settings VALUES ('is_open',?)", ("1" if act == "open" else "0",))
    db().commit(); log({"open": "Voting opened", "close": "Voting closed"}.get(act, "Closing text saved"))
    flash("Election settings saved.")
    return redirect(url_for("admin"))

# --- positions ---
def position_form():
    name = request.form.get("name", "").strip()
    try: picks = int(request.form.get("max_picks", ""))
    except ValueError: picks = 0
    if not (1 <= len(name) <= 60) or not (1 <= picks <= 20):
        flash("Position name is required (up to 60 characters) and picks must be 1 to 20.", "error")
        return None
    return name, picks

def positions_locked():
    if votes_exist():
        flash("Voting has started, so positions and candidates can't be changed.", "error")
        return True

@app.post("/admin/position/add")
@login_required(admin=True)
def add_position():
    f = position_form()
    if f and not positions_locked():
        db().execute("INSERT INTO positions(name,max_picks) VALUES (?,?)", f); db().commit()
        log(f"Added position {f[0]}"); flash("Position added.")
    return redirect(url_for("admin_ballot"))

@app.post("/admin/position/<int:pid>/update")
@login_required(admin=True)
def update_position(pid):
    f = position_form()
    if f and not positions_locked():
        db().execute("UPDATE positions SET name=?, max_picks=? WHERE id=?", (*f, pid)); db().commit()
        log(f"Saved position {f[0]}"); flash("Position saved.")
    return redirect(url_for("admin_ballot"))

@app.post("/admin/position/<int:pid>/delete")
@login_required(admin=True)
def delete_position(pid):
    if positions_locked(): pass
    elif db().execute("SELECT 1 FROM candidates WHERE position_id=?", (pid,)).fetchone():
        flash("Delete this position's candidates first.", "error")
    else:
        db().execute("DELETE FROM positions WHERE id=?", (pid,)); db().commit()
        log(f"Deleted position #{pid}"); flash("Position deleted.")
    return redirect(url_for("admin_ballot"))

# --- candidates ---
def candidate_form():
    name, team, platform = (request.form.get(k, "").strip() for k in ("name", "team", "platform"))
    if not (1 <= len(name) <= 60) or len(team) > 30 or len(platform) > 200:
        flash("Name is required (up to 60 characters). Team up to 30, platform up to 200.", "error")
        return None
    return name, team, platform

@app.post("/admin/candidate/add")
@login_required(admin=True)
def add_candidate():
    f = candidate_form()
    pos = db().execute("SELECT 1 FROM positions WHERE id=?", (request.form.get("position_id", ""),)).fetchone()
    if f and not pos: flash("Pick a position.", "error")
    elif f and not positions_locked():
        db().execute("INSERT INTO candidates(name,team,platform,position_id) VALUES (?,?,?,?)",
                     (*f, request.form["position_id"])); db().commit()
        log(f"Added candidate {f[0]}"); flash("Candidate added.")
    return redirect(url_for("admin_ballot"))

@app.post("/admin/candidate/<int:cid>/update")
@login_required(admin=True)
def update_candidate(cid):
    f = candidate_form()
    if f and not positions_locked():
        db().execute("UPDATE candidates SET name=?, team=?, platform=? WHERE id=?", (*f, cid)); db().commit()
        log(f"Saved candidate {f[0]}"); flash("Candidate saved.")
    return redirect(url_for("admin_ballot"))

@app.post("/admin/candidate/<int:cid>/delete")
@login_required(admin=True)
def delete_candidate(cid):
    if db().execute("SELECT 1 FROM votes WHERE candidate_id=?", (cid,)).fetchone():
        flash("This candidate already has votes and can't be deleted.", "error")
    else:
        db().execute("DELETE FROM candidates WHERE id=?", (cid,)); db().commit()
        log(f"Deleted candidate #{cid}"); flash("Candidate deleted.")
    return redirect(url_for("admin_ballot"))

# --- students ---
def new_student(sid, name):
    code = secrets.token_hex(3)
    db().execute("INSERT INTO users VALUES (?,?,NULL,?,0)", (sid, name, code))
    return code

@app.post("/admin/student/add")
@login_required(admin=True)
def add_student():
    sid, name = request.form.get("student_id", "").strip(), request.form.get("name", "").strip()
    if not ID_RE.match(sid) or not (1 <= len(name) <= 60):
        flash("Student ID: 3-20 letters, numbers or dashes. Name is required.", "error")
    elif db().execute("SELECT 1 FROM users WHERE student_id=?", (sid,)).fetchone():
        flash("That student ID is already on the roster.", "error")
    else:
        code = new_student(sid, name); db().commit(); log(f"Added student {sid}")
        flash(f"Added {name}. Give them this registration code: {code}")
    return redirect(url_for("admin_students"))

@app.post("/admin/students/import")
@login_required(admin=True)
def import_students():
    f = request.files.get("file")
    if not f or not f.filename.lower().endswith(".csv"):
        flash("Choose a .csv file (columns: student_id, name).", "error")
        return redirect(url_for("admin_students"))
    try: text = f.read().decode("utf-8-sig")
    except UnicodeDecodeError:
        flash("The file must be UTF-8 text (save it as CSV UTF-8).", "error")
        return redirect(url_for("admin_students"))
    added = skipped = bad = 0
    for i, row in enumerate(csv.reader(io.StringIO(text))):
        if i >= 2000: break
        if i == 0 and row and row[0].strip().lower() in ("student_id", "id", "student id"): continue
        sid, name = (row[0].strip(), row[1].strip()) if len(row) >= 2 else ("", "")
        if not ID_RE.match(sid) or not (1 <= len(name) <= 60): bad += 1
        elif db().execute("SELECT 1 FROM users WHERE student_id=?", (sid,)).fetchone(): skipped += 1
        else: new_student(sid, name); added += 1
    db().commit(); log(f"Imported class list: {added} added")
    flash(f"Imported {added} students. Skipped {skipped} already listed and {bad} invalid rows.")
    return redirect(url_for("admin_students"))

@app.post("/admin/student/<sid>/reset")
@login_required(admin=True)
def reset_student(sid):
    if not db().execute("SELECT 1 FROM users WHERE student_id=? AND is_admin=0", (sid,)).fetchone():
        flash("Student not found.", "error")
    else:
        code = secrets.token_hex(3)
        db().execute("UPDATE users SET password_hash=NULL, reg_code=? WHERE student_id=?", (code, sid)); db().commit()
        log(f"Reset account {sid}")
        flash(f"New registration code for {sid}: {code} (they register again with a new password).")
    return redirect(url_for("admin_students"))

@app.post("/admin/student/<sid>/delete")
@login_required(admin=True)
def delete_student(sid):
    if db().execute("SELECT 1 FROM voted WHERE student_id=?", (sid,)).fetchone():
        flash("This student has already voted and can't be removed.", "error")
    else:
        db().execute("DELETE FROM users WHERE student_id=? AND is_admin=0", (sid,)); db().commit()
        log(f"Removed student {sid}"); flash("Student removed.")
    return redirect(url_for("admin_students"))

# --- exports and backup ---
@app.get("/admin/results.csv")
@login_required(admin=True)
def export_results():
    rows = [("position", "candidate", "team", "votes", "percent_of_voters", "status")]
    for p in results_data(turnout()):
        rows += [(p["name"], name, team, n, pct, status) for name, n, pct, status, team in p["rows"]]
    log("Exported results CSV")
    return csv_response(rows, "results.csv")

@app.get("/admin/roster.csv")
@login_required(admin=True)
def export_roster():
    rows = [("student_id", "name", "status", "registration_code")]
    for r in db().execute(ROSTER_SQL):
        rows.append((r["student_id"], r["name"], "voted" if r["voted"] else "registered" if r["registered"] else "not registered",
                     "" if r["registered"] else r["reg_code"]))
    log("Exported roster CSV")
    return csv_response(rows, "roster.csv")

@app.get("/admin/backup")
@login_required(admin=True)
def backup():
    tmp = tempfile.NamedTemporaryFile(suffix=".db", delete=False); tmp.close()
    dst = sqlite3.connect(tmp.name); db().backup(dst); dst.close()     # safe copy of the live database
    data = open(tmp.name, "rb").read(); os.remove(tmp.name)
    log("Downloaded database backup")
    return Response(data, mimetype="application/octet-stream",
                    headers={"Content-Disposition": "attachment; filename=voting-backup.db"})

init_db()
if __name__ == "__main__":
    app.run(debug=False)
