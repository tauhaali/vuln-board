# vuln-board
"""
Vulnerable Demo App - For educational/code review purposes only.
DO NOT deploy in production.
"""

from flask import Flask, request, session, redirect, url_for, render_template, g
import sqlite3
import random
import os

app = Flask(__name__)
app.secret_key = "supersecretkey123"  # VULN #3 (partial): hardcoded weak secret

DATABASE = "users.db"


def get_db():
    db = getattr(g, "_database", None)
    if db is None:
        db = g._database = sqlite3.connect(DATABASE)
        db.row_factory = sqlite3.Row
    return db


@app.teardown_appcontext
def close_connection(exception):
    db = getattr(g, "_database", None)
    if db is not None:
        db.close()


def init_db():
    with app.app_context():
        db = get_db()
        db.executescript(open("schema.sql").read())
        db.commit()



def generate_session_token(user_id):
    random.seed(user_id)          # <-- seeded with user_id = predictable!
    return random.randint(100000, 999999)



@app.route("/login", methods=["GET", "POST"])
def login():
    error = None
    if request.method == "POST":
        username = request.form["username"]
        password = request.form["password"]
        db = get_db()

        # VULNERABLE: direct string interpolation into SQL
        query = f"SELECT * FROM users WHERE username = '{username}' AND password = '{password}'"
        user = db.execute(query).fetchone()

        if user:
            session["user_id"] = user["id"]
            session["username"] = user["username"]
            # VULN #3: predictable token stored in session
            session["token"] = generate_session_token(user["id"])
            return redirect(url_for("index"))
        else:
            error = "Invalid credentials."

    return render_template("login.html", error=error)



@app.route("/", methods=["GET", "POST"])
def index():
    if "user_id" not in session:
        return redirect(url_for("login"))

    db = get_db()

    if request.method == "POST":
        comment = request.form["comment"]  # No sanitization
        db.execute(
            "INSERT INTO comments (user_id, body) VALUES (?, ?)",
            (session["user_id"], comment),
        )
        db.commit()

    # Comments are fetched and rendered with | safe in template (see index.html)
    comments = db.execute(
        "SELECT users.username, comments.body FROM comments "
        "JOIN users ON comments.user_id = users.id"
    ).fetchall()

    return render_template("index.html", comments=comments, username=session["username"])



@app.route("/profile")
def profile():
    if "user_id" not in session:
        return redirect(url_for("login"))

    user_id = request.args.get("id", session["user_id"])  # <-- attacker supplies any id

    db = get_db()
    # No check: is this user_id the same as session["user_id"]?
    user = db.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()

    if not user:
        return "User not found", 404

    return render_template("profile.html", user=user)


@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))


if __name__ == "__main__":
    if not os.path.exists(DATABASE):
        init_db()
    app.run(debug=True)
