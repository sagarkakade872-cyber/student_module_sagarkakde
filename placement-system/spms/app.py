import os, re, io, csv, json, base64, sqlite3, secrets, smtplib, datetime as dt
from email.message import EmailMessage
from flask import Flask, request, session, jsonify, g, send_file, Response
from werkzeug.security import generate_password_hash as hashpw, check_password_hash

DB = os.path.join(os.environ.get("DATA_DIR", "."), "spms.db")
app = Flask(__name__)
app.config.update(SECRET_KEY=os.environ.get("SECRET_KEY") or secrets.token_hex(32), MAX_CONTENT_LENGTH=4*1024*1024,
    SESSION_COOKIE_SAMESITE="Lax", SESSION_COOKIE_SECURE=os.environ.get("COOKIE_SECURE") == "1")

SCHEMA = """
CREATE TABLE IF NOT EXISTS admins(admin_id INTEGER PRIMARY KEY,name,email UNIQUE,password_hash);
CREATE TABLE IF NOT EXISTS companies(company_id INTEGER PRIMARY KEY,name,location,domain,contact,hr_email UNIQUE,password_hash);
CREATE TABLE IF NOT EXISTS students(student_id INTEGER PRIMARY KEY,name,email UNIQUE,phone,password_hash,dob,address,
 qualification,percentage REAL,skills,resume_url,resume_file BLOB,photo,links,status,placement_status DEFAULT 'Not placed');
CREATE TABLE IF NOT EXISTS jobs(job_id INTEGER PRIMARY KEY,company_id REFERENCES companies,position,package,location,
 min_percentage REAL,qualifications,skills,published INTEGER);
CREATE TABLE IF NOT EXISTS applications(application_id INTEGER PRIMARY KEY,student_id REFERENCES students,job_id REFERENCES jobs,
 status,applied_at,UNIQUE(student_id,job_id));
CREATE TABLE IF NOT EXISTS interviews(interview_id INTEGER PRIMARY KEY,application_id REFERENCES applications,date_time,location,round,result,notes);
CREATE TABLE IF NOT EXISTS history(id INTEGER PRIMARY KEY,student_id,application_id,old,new,reason,actor,at);
CREATE TABLE IF NOT EXISTS notifications(id INTEGER PRIMARY KEY,student_id,message,at);
"""
# application state machine
FLOW = {"Applied": ["HR Contact", "Rejected"], "HR Contact": ["Interview Scheduled"],
        "Interview Scheduled": ["Selected", "Rejected", "Next Round"], "Next Round": ["Selected", "Rejected"]}

class Bad(Exception):
    def __init__(s, msg, code=400, errors=None): s.msg, s.code, s.errors = msg, code, errors or {}
@app.errorhandler(Bad)
def bad(e): return jsonify(error=e.msg, errors=e.errors), e.code

def connect():
    c = sqlite3.connect(DB); c.row_factory = sqlite3.Row; return c
def db():
    if "db" not in g: g.db = connect()
    return g.db
@app.teardown_appcontext
def close(_):
    if "db" in g: g.db.close()
def q(sql, *a): return [dict(r) for r in db().execute(sql, a)]
def one(sql, *a):
    r = q(sql, *a)
    if not r: raise Bad("Record not found", 404)
    return r[0]
def run(sql, *a): return db().execute(sql, a).lastrowid
def now(): return dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")
def body():
    d = request.get_json(silent=True); return d if isinstance(d, dict) else {}

def email_hook(to, message):
    """Email trigger hook. Sends only when SMTP_HOST is set."""
    host = os.environ.get("SMTP_HOST")
    if not host: return app.logger.info("Email hook: %s: %s", to, message)
    try:
        m = EmailMessage(); m["To"], m["From"], m["Subject"] = to, os.environ.get("SMTP_FROM", "noreply@example.com"), "Placement update"; m.set_content(message)
        with smtplib.SMTP(host, int(os.environ.get("SMTP_PORT", 587)), timeout=10) as s:
            s.starttls()
            if os.environ.get("SMTP_USER"): s.login(os.environ["SMTP_USER"], os.environ.get("SMTP_PASSWORD", ""))
            s.send_message(m)
    except Exception: app.logger.exception("Email failed")

def log(sid, old, new, reason="", aid=None, note=True):
    run("INSERT INTO history(student_id,application_id,old,new,reason,actor,at) VALUES(?,?,?,?,?,?,?)", sid, aid, old, new, reason, session.get("role", "student"), now())
    if note:
        msg = f"{'Application' if aid else 'Profile'} status: {new}. {reason}"
        run("INSERT INTO notifications(student_id,message,at) VALUES(?,?,?)", sid, msg, now())
        g.setdefault("mail", []).append((one("SELECT email FROM students WHERE student_id=?", sid)["email"], msg))
def commit():
    db().commit()
    for m in g.pop("mail", []): email_hook(*m)
    return jsonify(ok=True)

def need(*roles):
    if session.get("role") not in roles: raise Bad("Please log in with the right account", 401)
    return session["uid"]

@app.before_request
def csrf():
    if request.method == "POST" and request.headers.get("X-App") != "spms": raise Bad("Request blocked", 403)

def words(s): return [w.strip().lower() for w in (s or "").split(",") if w.strip()]
def reasons(s, j):
    r = []
    if s["percentage"] < j["min_percentage"]: r.append(f"Needs {j['min_percentage']:g}% (yours: {s['percentage']:g}%)")
    allowed = words(j["qualifications"])
    if allowed and s["qualification"].lower() not in allowed: r.append("Qualification must be " + j["qualifications"])
    miss = [w for w in words(j["skills"]) if w not in words(s["skills"])]
    if miss: r.append("Missing skills: " + ", ".join(miss))
    return r

def profile(d):
    f = {k: str(d.get(k, "")).strip()[:500] for k in ("name","phone","dob","address","qualification","percentage","skills","resume_url","links")}
    e = {k: "Required" for k in ("name","phone","dob","address","qualification","percentage","skills") if not f[k]}
    if f["phone"] and not re.fullmatch(r"\+?\d{10,15}", f["phone"]): e["phone"] = "Use 10 to 15 digits"
    try:
        f["percentage"] = float(f["percentage"])
        if not 0 <= f["percentage"] <= 100: raise ValueError
    except ValueError: e["percentage"] = "Enter 0 to 100"
    for k in ("resume_url", "links"):
        if any(not u.startswith(("http://", "https://")) for u in f[k].split()): e[k] = "Links must start with http:// or https://"
    photo = str(d.get("photo", ""))
    if photo and (len(photo) > 400000 or not re.fullmatch(r"data:image/(png|jpeg);base64,[A-Za-z0-9+/=]+", photo)): e["photo"] = "PNG or JPG under 250 KB"
    pdf = None
    if d.get("resume_data"):
        try: pdf = base64.b64decode(str(d["resume_data"]).split(",", 1)[1])
        except Exception: pdf = b""
        if not pdf.startswith(b"%PDF-") or len(pdf) > 2*1024*1024: e["resume_data"] = "PDF up to 2 MB"
    return f, e, photo, pdf

def save_extras(sid, photo, pdf):
    if photo: run("UPDATE students SET photo=? WHERE student_id=?", photo, sid)
    if pdf: run("UPDATE students SET resume_file=?, resume_url=? WHERE student_id=?", pdf, f"/api/resume/{sid}", sid)

@app.get("/")
def home(): return app.send_static_file("index.html")

@app.post("/api/register")
def register():
    d = body(); f, e, photo, pdf = profile(d)
    email, pw = str(d.get("email", "")).strip().lower(), str(d.get("password", ""))
    if not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email): e["email"] = "Enter a valid email"
    if len(pw) < 8: e["password"] = "At least 8 characters"
    if not f["resume_url"] and not pdf: e.setdefault("resume_url", "Add a resume link or upload a PDF")
    if q("SELECT 1 FROM students WHERE email=?", email): e["email"] = "Already registered"
    if e: raise Bad("Fix the highlighted fields", errors=e)
    cols = list(f) + ["email", "password_hash", "status"]
    sid = run(f"INSERT INTO students({','.join(cols)}) VALUES({','.join('?'*len(cols))})", *f.values(), email, hashpw(pw), "Pending Approval")
    save_extras(sid, photo, pdf)
    log(sid, None, "Registered", note=False); log(sid, "Registered", "Pending Approval")
    return commit()

@app.post("/api/login")
def login():
    d = body(); role, email, pw = d.get("role"), str(d.get("email", "")).strip().lower(), str(d.get("password", ""))
    t = {"student": ("students","student_id","email"), "admin": ("admins","admin_id","email"), "company": ("companies","company_id","hr_email")}.get(role)
    r = t and q(f"SELECT * FROM {t[0]} WHERE {t[2]}=?", email)
    if not r or not check_password_hash(r[0]["password_hash"], pw): raise Bad("Wrong email, password or role", 401)
    session.clear(); session.update(role=role, uid=r[0][t[1]])
    return jsonify(ok=True)

@app.post("/api/logout")
def logout(): session.clear(); return jsonify(ok=True)

APPS = """SELECT a.*,s.name student,s.email,s.qualification,s.percentage,s.skills,s.resume_url,c.name company,j.position,c.company_id
 FROM applications a JOIN students s USING(student_id) JOIN jobs j USING(job_id) JOIN companies c USING(company_id)"""
JOBS = "SELECT j.*,c.name company FROM jobs j JOIN companies c USING(company_id)"
STUDENT = "student_id,name,email,phone,dob,address,qualification,percentage,skills,resume_url,links,status,placement_status"

@app.get("/api/data")
def data():
    uid, role = need("student", "admin", "company"), session["role"]
    out = {"role": role, "flow": FLOW}
    if role == "student":
        me = one(f"SELECT {STUDENT},photo FROM students WHERE student_id=?", uid)
        jobs = q(JOBS + " WHERE published=1")
        for j in jobs: j["reasons"] = reasons(me, j)
        out.update(me=me, jobs=jobs, applications=q(APPS + " WHERE a.student_id=?", uid),
            history=q("SELECT * FROM history WHERE student_id=? ORDER BY id", uid),
            interviews=q("SELECT i.* FROM interviews i JOIN applications a USING(application_id) WHERE a.student_id=?", uid),
            notifications=q("SELECT message,at FROM notifications WHERE student_id=? ORDER BY id DESC LIMIT 30", uid))
        return jsonify(out)
    mine, a = (" WHERE c.company_id=?", (uid,)) if role == "company" else ("", ())
    out.update(jobs=q(JOBS + mine, *a), applications=q(APPS + mine + " ORDER BY a.application_id DESC", *a),
        interviews=q("SELECT i.*,s.name student,c.name company FROM interviews i JOIN applications a USING(application_id) JOIN students s USING(student_id) JOIN jobs j USING(job_id) JOIN companies c USING(company_id)" + mine, *a))
    if role == "admin":
        students = q(f"SELECT {STUDENT} FROM students ORDER BY status='Pending Approval' DESC,student_id DESC")
        for j in out["jobs"]: j["eligible"] = [s["student_id"] for s in students if s["status"] == "Active" and s["placement_status"] != "Placed" and not reasons(s, j)]
        n = lambda sql: db().execute(sql).fetchone()[0]
        out.update(students=students, companies=q("SELECT company_id,name,location,domain,contact,hr_email FROM companies"),
            history=q("SELECT h.*,s.name student FROM history h JOIN students s USING(student_id) ORDER BY h.id DESC LIMIT 1000"),
            kpis={"Total Students": n("SELECT COUNT(*) FROM students"), "Companies": n("SELECT COUNT(*) FROM companies"),
                  "Open Jobs": n("SELECT COUNT(*) FROM jobs WHERE published=1"),
                  "In Process": n("SELECT COUNT(DISTINCT student_id) FROM applications WHERE status NOT IN ('Selected','Rejected')"),
                  "Placed Students": n("SELECT COUNT(*) FROM students WHERE placement_status='Placed'")})
    return jsonify(out)

@app.post("/api/student/<action>")
def student_action(action):
    sid = need("student"); s = one(f"SELECT {STUDENT} FROM students WHERE student_id=?", sid); d = body()
    if action == "profile":
        f, e, photo, pdf = profile(d)
        if e: raise Bad("Fix the highlighted fields", errors=e)
        if not f["resume_url"]: f["resume_url"] = s["resume_url"]
        run(f"UPDATE students SET {','.join(k+'=?' for k in f)} WHERE student_id=?", *f.values(), sid)
        save_extras(sid, photo, pdf)
        if s["status"] == "Registered":
            run("UPDATE students SET status='Pending Approval' WHERE student_id=?", sid); log(sid, "Registered", "Pending Approval")
    elif action == "optout":
        if s["status"] != "Active" or q("SELECT 1 FROM applications WHERE student_id=?", sid): raise Bad("You can opt out only while Active with no applications")
        run("UPDATE students SET status='Opted Out' WHERE student_id=?", sid); log(sid, "Active", "Opted Out")
    elif action == "apply":
        j = one(JOBS + " WHERE job_id=? AND published=1", d.get("job_id"))
        if s["status"] != "Active" or s["placement_status"] == "Placed": raise Bad("Only active, unplaced students can apply")
        if reasons(s, j): raise Bad("Not eligible: " + "; ".join(reasons(s, j)))
        try: aid = run("INSERT INTO applications(student_id,job_id,status,applied_at) VALUES(?,?,'Applied',?)", sid, j["job_id"], now())
        except sqlite3.IntegrityError: raise Bad("You already applied for this job", 409)
        log(sid, "Active", "Applied", aid=aid)
    else: raise Bad("Unknown action", 404)
    return commit()

@app.post("/api/review/<int:sid>")
def review(sid):
    need("admin"); d = body(); s = one("SELECT status FROM students WHERE student_id=?", sid)
    new = {"approve": "Active", "correct": "Registered"}.get(d.get("action"))
    reason = str(d.get("reason", "")).strip()[:500]
    if s["status"] != "Pending Approval" or not new: raise Bad("Student is not pending approval")
    if new == "Registered" and not reason: raise Bad("Give the correction needed")
    run("UPDATE students SET status=? WHERE student_id=?", new, sid); log(sid, s["status"], new, reason)
    return commit()

def owned(aid):
    uid = need("admin", "company"); a = one(APPS + " WHERE a.application_id=?", aid)
    if session["role"] == "company" and a["company_id"] != uid: raise Bad("Not your applicant", 403)
    return a

@app.post("/api/status/<int:aid>")
def status(aid):
    a = owned(aid); d = body(); new, reason = d.get("status"), str(d.get("reason", "")).strip()[:500]
    if new not in FLOW.get(a["status"], []) or new == "Interview Scheduled": raise Bad(f"Cannot move from {a['status']} to {new}")
    if new == "Rejected" and not reason: raise Bad("A rejection reason is required")
    if new == "Selected" and q("SELECT 1 FROM students WHERE student_id=? AND placement_status='Placed'", a["student_id"]): raise Bad("Student is already placed")
    run("UPDATE applications SET status=? WHERE application_id=?", new, aid)
    run("UPDATE interviews SET result=?,notes=COALESCE(notes,'')||' '||? WHERE application_id=? AND result='Pending'", new, reason, aid)
    if new == "Selected": run("UPDATE students SET placement_status='Placed' WHERE student_id=?", a["student_id"])
    log(a["student_id"], a["status"], new, reason, aid)
    return commit()

@app.post("/api/interview/<int:aid>")
def interview(aid):
    a = owned(aid); d = body()
    f = [str(d.get(k, "")).strip()[:500] for k in ("date_time", "location", "round", "notes")]
    if a["status"] not in ("HR Contact", "Next Round") or not all(f[:3]): raise Bad("Needs HR Contact or Next Round, plus date, location and round")
    if q("SELECT 1 FROM interviews WHERE application_id=? AND result='Pending'", aid): raise Bad("An interview is already pending")
    run("INSERT INTO interviews(application_id,date_time,location,round,result,notes) VALUES(?,?,?,?,'Pending',?)", aid, *f[:3], f[3])
    new = "Interview Scheduled" if a["status"] == "HR Contact" else a["status"]
    run("UPDATE applications SET status=? WHERE application_id=?", new, aid)
    log(a["student_id"], a["status"], new, f"{f[2]} on {f[0]} at {f[1]}", aid)
    return commit()

@app.post("/api/company")
def company():
    need("admin"); d = body(); keys = ("name","location","domain","contact","hr_email")
    f = [str(d.get(k, "")).strip()[:200] for k in keys]
    if not all(f): raise Bad("All company fields are required")
    f[4] = f[4].lower(); pw = str(d.get("password", "")); cid = d.get("company_id")
    if (not cid or pw) and len(pw) < 8: raise Bad("HR password needs 8 or more characters")
    try:
        if cid: run("UPDATE companies SET name=?,location=?,domain=?,contact=?,hr_email=? WHERE company_id=?", *f, cid)
        else: cid = run("INSERT INTO companies(name,location,domain,contact,hr_email) VALUES(?,?,?,?,?)", *f)
    except sqlite3.IntegrityError: raise Bad("HR email already used", 409)
    if pw: run("UPDATE companies SET password_hash=? WHERE company_id=?", hashpw(pw), cid)
    return commit()

@app.post("/api/job")
def job():
    uid = need("admin", "company"); d = body(); admin = session["role"] == "admin"
    if "publish" in d:
        need("admin"); run("UPDATE jobs SET published=? WHERE job_id=?", int(bool(d["publish"])), d.get("job_id")); return commit()
    cid = d.get("company_id") if admin else uid; one("SELECT 1 FROM companies WHERE company_id=?", cid)
    f = [str(d.get(k, "")).strip()[:200] for k in ("position","package","location","min_percentage","qualifications","skills")]
    try: f[3] = float(f[3])
    except ValueError: raise Bad("Minimum percentage must be a number")
    if not all(f[:3]) or not 0 <= f[3] <= 100: raise Bad("Position, package, location and a 0 to 100 minimum are required")
    run("INSERT INTO jobs(company_id,position,package,location,min_percentage,qualifications,skills,published) VALUES(?,?,?,?,?,?,?,?)", cid, *f, int(admin))
    return commit()

@app.get("/api/resume/<int:sid>")
def resume(sid):
    uid = need("student", "admin", "company"); role = session["role"]
    if (role == "student" and uid != sid) or (role == "company" and not q(APPS + " WHERE a.student_id=? AND c.company_id=?", sid, uid)): raise Bad("Not allowed", 403)
    s = one("SELECT resume_file FROM students WHERE student_id=?", sid)
    if not s["resume_file"]: raise Bad("No uploaded resume", 404)
    return send_file(io.BytesIO(s["resume_file"]), mimetype="application/pdf", as_attachment=True, download_name=f"resume-{sid}.pdf")

@app.get("/api/report/<name>")
def report(name):
    need("admin")
    sql = {"students": f"SELECT {STUDENT} FROM students", "applications": APPS,
           "placed": APPS + " WHERE a.status='Selected'", "history": "SELECT * FROM history"}.get(name)
    if not sql: raise Bad("Unknown report", 404)
    term = request.args.get("q", "").lower()
    rows = [r for r in q(sql) if term in " ".join(map(str, r.values())).lower()]
    out = io.StringIO(); w = csv.writer(out)
    if rows: w.writerow(rows[0].keys())
    for r in rows: w.writerow(["'" + v if isinstance(v, str) and v.startswith(("=","+","-","@")) else v for v in r.values()])
    return Response(out.getvalue(), mimetype="text/csv", headers={"Content-Disposition": f"attachment; filename={name}.csv"})

def seed():
    """SAMPLE / PLACEHOLDER data only."""
    c = connect(); c.executescript(SCHEMA)
    if not c.execute("SELECT 1 FROM admins").fetchone():
        h = hashpw(os.environ.get("ADMIN_PASSWORD") or "demo12345")
        c.execute("INSERT INTO admins(name,email,password_hash) VALUES('Sample Admin','admin@sample.test',?)", (h,))
        if os.environ.get("SEED_DEMO", "1") == "1":
            demo = hashpw(os.environ.get("DEMO_PASSWORD") or "demo12345")
            for i in range(1, 33):
                c.execute("INSERT INTO companies VALUES(?,?,?,?,?,?,?)", (i, f"Sample Company {i}", ["Pune","Bengaluru","Hyderabad"][i%3], "IT", "Sample contact", f"hr{i}@sample.test", demo))
            for i in range(1, 19):
                c.execute("INSERT INTO jobs VALUES(?,?,?,?,?,?,?,?,1)", (i, i, ["Python Developer","Data Analyst","QA Engineer"][i%3], "5 LPA", "Pune", 60, "", "Python" if i%3 else "Python, SQL"))
            stamp = now()
            for i in range(1, 241):
                status = "Pending Approval" if i > 230 else "Active"
                c.execute("""INSERT INTO students(student_id,name,email,phone,password_hash,dob,address,qualification,percentage,skills,resume_url,links,status,placement_status)
                  VALUES(?,?,?,'9000000000',?,'2004-01-01','Sample address','B.Tech',?,'Python, SQL','https://example.com/resume.pdf','',?,?)""",
                  (i, f"Sample Student {i}", f"student{i}@sample.test", demo, 60 + i % 35, status, "Placed" if i <= 72 else "Not placed"))
                if i <= 118:
                    st = "Selected" if i <= 72 else ["Applied","HR Contact"][i%2]
                    c.execute("INSERT INTO applications VALUES(?,?,?,?,?)", (i, i, i % 18 + 1, st, stamp))
                    c.execute("INSERT INTO history(student_id,application_id,old,new,reason,actor,at) VALUES(?,?,'Sample',?,'Sample data','seed',?)", (i, i, st, stamp))
    c.commit(); c.close()

seed()
if __name__ == "__main__": app.run(port=int(os.environ.get("PORT", 5000)))
