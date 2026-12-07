import json
import os
import random
import smtplib
import sqlite3
from datetime import datetime, timedelta
from email.mime.text import MIMEText

from flask import Flask, jsonify, request, g
from flask_cors import CORS
from werkzeug.security import check_password_hash, generate_password_hash

app = Flask(__name__)
CORS(app)

BASE = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(BASE, "stylehub.db")

EMAIL_USER = os.environ.get("EMAIL_USER")
EMAIL_PASS = os.environ.get("EMAIL_PASS")


# ---------------- DATABASE ----------------
def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(DB_PATH)
        g.db.row_factory = sqlite3.Row
    return g.db


@app.teardown_appcontext
def close_db(_):
    db = g.pop("db", None)
    if db:
        db.close()


def init_db():
    db = sqlite3.connect(DB_PATH)
    db.execute(
        """CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            email TEXT UNIQUE NOT NULL,
            password TEXT NOT NULL,
            otp TEXT,
            otp_expiry TEXT,
            otp_verified INTEGER DEFAULT 0
        )"""
    )
    db.commit()
    db.close()


def load_products():
    with open(os.path.join(BASE, "products.json"), encoding="utf-8") as f:
        return json.load(f)


def user_json(row):
    return {"id": row["id"], "name": row["name"], "email": row["email"]}


def find_user(email):
    return get_db().execute(
        "SELECT * FROM users WHERE email = ?", (email.strip().lower(),)
    ).fetchone()


# ---------------- ROUTES ----------------
@app.get("/")
def home():
    return jsonify(message="StyleHub Python backend is running!")


@app.get("/api/products")
def products():
    return jsonify(load_products())


@app.get("/api/products/<int:pid>")
def product(pid):
    for p in load_products():
        if p["id"] == pid:
            return jsonify(p)
    return jsonify(message="Product not found"), 404


@app.post("/api/auth/register")
def register():
    d = request.get_json() or {}
    name, email, pw = d.get("name"), d.get("email"), d.get("password")
    if not name or not email or not pw:
        return jsonify(message="All fields are required."), 400
    if find_user(email):
        return jsonify(message="Email already registered."), 400
    db = get_db()
    db.execute(
        "INSERT INTO users (name, email, password) VALUES (?, ?, ?)",
        (name.strip(), email.strip().lower(), generate_password_hash(pw)),
    )
    db.commit()
    user = find_user(email)
    return jsonify(message="Registration successful.", user=user_json(user)), 201


@app.post("/api/auth/login")
def login():
    d = request.get_json() or {}
    email, pw = d.get("email"), d.get("password")
    if not email or not pw:
        return jsonify(message="Email and password are required."), 400
    user = find_user(email)
    if not user or not check_password_hash(user["password"], pw):
        return jsonify(message="Invalid email or password."), 401
    return jsonify(message="Login successful.", user=user_json(user))


def send_otp_email(to, otp):
    # If email isn't configured, print OTP in the terminal (handy for demo)
    if not EMAIL_USER or not EMAIL_PASS:
        print(f"[DEMO] OTP for {to}: {otp}")
        return
    msg = MIMEText(f"Your STYLEHUB password reset OTP is {otp}. It expires in 10 minutes.")
    msg["Subject"] = "Your STYLEHUB Password Reset OTP"
    msg["From"] = EMAIL_USER
    msg["To"] = to
    with smtplib.SMTP_SSL("smtp.gmail.com", 465) as s:
        s.login(EMAIL_USER, EMAIL_PASS)
        s.send_message(msg)


@app.post("/api/auth/send-otp")
def send_otp():
    email = (request.get_json() or {}).get("email")
    if not email:
        return jsonify(message="Email is required."), 400
    user = find_user(email)
    if not user:
        return jsonify(message="No account found with this email."), 404
    otp = str(random.randint(100000, 999999))
    expiry = (datetime.utcnow() + timedelta(minutes=10)).isoformat()
    db = get_db()
    db.execute(
        "UPDATE users SET otp=?, otp_expiry=?, otp_verified=0 WHERE id=?",
        (otp, expiry, user["id"]),
    )
    db.commit()
    try:
        send_otp_email(user["email"], otp)
    except Exception as e:
        return jsonify(message="Unable to send OTP. Please try again.", error=str(e)), 500
    return jsonify(message="OTP sent to your email.")


@app.post("/api/auth/verify-otp")
def verify_otp():
    d = request.get_json() or {}
    email, otp = d.get("email"), d.get("otp")
    if not email or not otp:
        return jsonify(message="Email and OTP are required."), 400
    user = find_user(email)
    if not user or not user["otp"]:
        return jsonify(message="No OTP request found. Please request a new OTP."), 400
    if datetime.utcnow() > datetime.fromisoformat(user["otp_expiry"]):
        return jsonify(message="OTP has expired. Please request a new one."), 400
    if user["otp"] != otp:
        return jsonify(message="Invalid OTP. Please try again."), 400
    db = get_db()
    db.execute("UPDATE users SET otp_verified=1 WHERE id=?", (user["id"],))
    db.commit()
    return jsonify(message="OTP verified successfully.")


@app.post("/api/auth/reset-password")
def reset_password():
    d = request.get_json() or {}
    email, new_pw = d.get("email"), d.get("newPassword")
    if not email or not new_pw:
        return jsonify(message="Email and new password are required."), 400
    if len(new_pw) < 6:
        return jsonify(message="Password must be at least 6 characters."), 400
    user = find_user(email)
    if not user:
        return jsonify(message="No account found with this email."), 404
    if not user["otp_verified"]:
        return jsonify(message="OTP not verified. Please verify OTP before resetting password."), 403
    db = get_db()
    db.execute(
        "UPDATE users SET password=?, otp=NULL, otp_expiry=NULL, otp_verified=0 WHERE id=?",
        (generate_password_hash(new_pw), user["id"]),
    )
    db.commit()
    return jsonify(message="Password reset successfully.")


if __name__ == "__main__":
    init_db()
    app.run(port=5000, debug=True)