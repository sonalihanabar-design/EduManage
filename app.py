import os
import re
import secrets
import sqlite3
from functools import wraps
from math import ceil

from flask import (Flask, abort, flash, g, redirect, render_template,
                   request, session, url_for)
from werkzeug.security import check_password_hash, generate_password_hash

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DATABASE = os.path.join(BASE_DIR, "db.sqlite")

DEPARTMENTS = ["CSE", "ISE", "ECE", "EEE", "MECH", "CIVIL", "AIML"]
SEMESTERS = list(range(1, 9))
PER_PAGE = 8
FIELDS = ("usn", "name", "department", "semester", "email", "phone")

app = Flask(__name__)
app.config.update(
    SECRET_KEY=os.environ.get("SECRET_KEY") or secrets.token_hex(32),
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
)


# ---------- Database ----------
def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(DATABASE)
        g.db.row_factory = sqlite3.Row
    return g.db


@app.teardown_appcontext
def close_db(_error):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def init_db():
    db = sqlite3.connect(DATABASE)
    db.executescript("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password TEXT NOT NULL,
            role TEXT NOT NULL CHECK (role IN ('admin', 'student'))
        );
        CREATE TABLE IF NOT EXISTS students (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            usn TEXT UNIQUE NOT NULL COLLATE NOCASE,
            name TEXT NOT NULL,
            department TEXT NOT NULL,
            semester INTEGER NOT NULL CHECK (semester BETWEEN 1 AND 8),
            email TEXT NOT NULL,
            phone TEXT NOT NULL
        );
    """)

    for username, password, role in (("admin", "admin123", "admin"),
                                     ("student", "student123", "student")):
        db.execute(
            "INSERT OR IGNORE INTO users (username, password, role) VALUES (?, ?, ?)",
            (username, generate_password_hash(password), role),
        )

    if db.execute("SELECT COUNT(*) FROM students").fetchone()[0] == 0:
        names = ["Aarav Patil", "Diya Kulkarni", "Rohan Desai", "Sneha Joshi",
                 "Karthik Rao", "Ananya Hegde", "Vikram Shetty", "Priya Naik",
                 "Rahul Gowda", "Meghana Bhat", "Aditya Kamat", "Pooja Angadi"]
        surnames = ["", " K", " M"]
        rows = []
        for i in range(36):
            name = names[i % 12] + surnames[i // 12]
            dept = DEPARTMENTS[(i * 3) % len(DEPARTMENTS)]
            rows.append((f"1XX23CS{i + 1:03d}", name, dept, (i * 5) % 8 + 1,
                         f"student{i + 1}@college.example", f"90000{i + 1:05d}"))
        db.executemany(
            "INSERT INTO students (usn, name, department, semester, email, phone) "
            "VALUES (?, ?, ?, ?, ?, ?)", rows)

    db.commit()
    db.close()


# ---------- Security ----------
def csrf_token():
    if "csrf" not in session:
        session["csrf"] = secrets.token_hex(16)
    return session["csrf"]


app.jinja_env.globals["csrf_token"] = csrf_token


@app.before_request
def check_csrf():
    if request.method == "POST":
        sent = request.form.get("csrf", "")
        if not secrets.compare_digest(sent.encode(), session.get("csrf", "").encode()):
            abort(400, "Invalid or expired form. Reload the page and try again.")


def login_required(view_func):
    @wraps(view_func)
    def wrapper(*args, **kwargs):
        if "user" not in session:
            flash("Please log in to continue.", "warning")
            return redirect(url_for("login"))
        return view_func(*args, **kwargs)
    return wrapper


def admin_required(view_func):
    @wraps(view_func)
    @login_required
    def wrapper(*args, **kwargs):
        if session.get("role") != "admin":
            flash("Only administrators can perform that action.", "danger")
            return redirect(url_for("view"))
        return view_func(*args, **kwargs)
    return wrapper


# ---------- Helpers ----------
def read_form():
    data = {f: request.form.get(f, "").strip() for f in FIELDS}
    data["usn"] = data["usn"].upper()
    return data


def validate(d):
    errors = []
    if not re.fullmatch(r"[A-Z0-9]{5,15}", d["usn"]):
        errors.append("USN must be 5 to 15 letters or digits.")
    if not re.fullmatch(r"[A-Za-z .'-]{2,60}", d["name"]):
        errors.append("Enter a valid name (2 to 60 characters).")
    if d["department"] not in DEPARTMENTS:
        errors.append("Select a valid department.")
    if d["semester"] not in [str(s) for s in SEMESTERS]:
        errors.append("Select a semester from 1 to 8.")
    if not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", d["email"]):
        errors.append("Enter a valid email address.")
    if not re.fullmatch(r"[0-9]{10}", d["phone"]):
        errors.append("Phone number must be exactly 10 digits.")
    return errors


def get_student(student_id):
    return get_db().execute(
        "SELECT * FROM students WHERE id = ?", (student_id,)).fetchone()


def missing_student():
    flash("Student record not found.", "warning")
    return redirect(url_for("view"))


# ---------- Routes ----------
@app.route("/")
def index():
    if "user" in session:
        return redirect(url_for("home"))
    return render_template("index.html")


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        user = get_db().execute(
            "SELECT * FROM users WHERE username = ?", (username,)).fetchone()
        if user and check_password_hash(user["password"], password):
            session.clear()
            session["user"] = user["username"]
            session["role"] = user["role"]
            flash(f"Welcome, {user['username']}!", "success")
            return redirect(url_for("home"))
        flash("Invalid username or password.", "danger")
    return render_template("login.html")


@app.route("/logout", methods=["POST"])
def logout():
    session.clear()
    flash("You have been logged out.", "info")
    return redirect(url_for("login"))


@app.route("/home")
@login_required
def home():
    total = get_db().execute("SELECT COUNT(*) FROM students").fetchone()[0]
    return render_template("home.html", total=total,
                           departments=len(DEPARTMENTS))


@app.route("/dashboard")
@login_required
def dashboard():
    db = get_db()
    dept = dict(db.execute(
        "SELECT department, COUNT(*) FROM students GROUP BY department").fetchall())
    sem = dict(db.execute(
        "SELECT semester, COUNT(*) FROM students GROUP BY semester").fetchall())
    dept_counts = [dept.get(d, 0) for d in DEPARTMENTS]
    sem_counts = [sem.get(s, 0) for s in SEMESTERS]
    total = sum(sem_counts)
    return render_template(
        "dashboard.html", total=total,
        departments=DEPARTMENTS, dept_counts=dept_counts,
        semesters=SEMESTERS, sem_counts=sem_counts,
        active_depts=sum(1 for c in dept_counts if c),
        top_dept=DEPARTMENTS[dept_counts.index(max(dept_counts))] if total else "-",
    )


@app.route("/students")
@login_required
def view():
    q = request.args.get("q", "").strip()
    department = request.args.get("department", "")
    semester = request.args.get("semester", type=int)
    page = request.args.get("page", 1, type=int)

    where, params = [], []
    if q:
        safe = q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
        where.append("(name LIKE ? ESCAPE '\\' OR usn LIKE ? ESCAPE '\\')")
        params += [f"%{safe}%", f"%{safe}%"]
    if department in DEPARTMENTS:
        where.append("department = ?")
        params.append(department)
    if semester in SEMESTERS:
        where.append("semester = ?")
        params.append(semester)
    clause = f" WHERE {' AND '.join(where)}" if where else ""

    db = get_db()
    total = db.execute(f"SELECT COUNT(*) FROM students{clause}", params).fetchone()[0]
    pages = max(1, ceil(total / PER_PAGE))
    page = min(max(page, 1), pages)
    students = db.execute(
        f"SELECT * FROM students{clause} ORDER BY usn LIMIT ? OFFSET ?",
        params + [PER_PAGE, (page - 1) * PER_PAGE]).fetchall()

    return render_template(
        "view.html", students=students, total=total, page=page, pages=pages,
        q=q, department=department, semester=semester,
        departments=DEPARTMENTS, semesters=SEMESTERS)


@app.route("/students/add", methods=["GET", "POST"])
@admin_required
def add():
    student = {}
    if request.method == "POST":
        student = read_form()
        errors = validate(student)
        if not errors:
            try:
                with get_db() as db:
                    db.execute(
                        "INSERT INTO students (usn, name, department, semester, email, phone) "
                        "VALUES (?, ?, ?, ?, ?, ?)", [student[f] for f in FIELDS])
                flash("Student added successfully.", "success")
                return redirect(url_for("view"))
            except sqlite3.IntegrityError:
                errors = ["A student with this USN already exists."]
        for error in errors:
            flash(error, "danger")
    return render_template("add.html", s=student,
                           departments=DEPARTMENTS, semesters=SEMESTERS)


@app.route("/students/<int:student_id>/update", methods=["GET", "POST"])
@admin_required
def update(student_id):
    row = get_student(student_id)
    if row is None:
        return missing_student()
    student = dict(row)
    if request.method == "POST":
        student = read_form()
        errors = validate(student)
        if not errors:
            try:
                with get_db() as db:
                    db.execute(
                        "UPDATE students SET usn=?, name=?, department=?, semester=?, "
                        "email=?, phone=? WHERE id=?",
                        [student[f] for f in FIELDS] + [student_id])
                flash("Student updated successfully.", "success")
                return redirect(url_for("view"))
            except sqlite3.IntegrityError:
                errors = ["A student with this USN already exists."]
        for error in errors:
            flash(error, "danger")
    return render_template("update.html", s=student,
                           departments=DEPARTMENTS, semesters=SEMESTERS)


@app.route("/students/<int:student_id>/delete", methods=["GET", "POST"])
@admin_required
def delete(student_id):
    student = get_student(student_id)
    if student is None:
        return missing_student()
    if request.method == "POST":
        with get_db() as db:
            db.execute("DELETE FROM students WHERE id = ?", (student_id,))
        flash(f"{student['name']} was deleted.", "success")
        return redirect(url_for("view"))
    return render_template("delete.html", s=student)


init_db()

if __name__ == "__main__":
    app.run(debug=os.environ.get("FLASK_DEBUG") == "1")