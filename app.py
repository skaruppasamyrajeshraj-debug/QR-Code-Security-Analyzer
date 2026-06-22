"""
app.py - QRShield AI Flask web application with Login / Register.
"""

import os
import json
import pickle
import datetime
import hashlib
import secrets
from pathlib import Path
from functools import wraps

from flask import (Flask, render_template, request, jsonify,
                   redirect, url_for, session, flash)
from werkzeug.utils import secure_filename

from qr_scanner import decode_qr
from model import extract_features, train_and_save

# ---------------------------------------------------------------------------
# App configuration
# ---------------------------------------------------------------------------

BASE_DIR     = Path(__file__).parent
UPLOAD_FOLDER = BASE_DIR / "uploads"
MODEL_PATH   = BASE_DIR / "model.pkl"
HISTORY_PATH = BASE_DIR / "scan_history.json"
USERS_PATH   = BASE_DIR / "users.json"
ALLOWED_EXTENSIONS = {"png", "jpg", "jpeg", "gif", "bmp", "webp"}

UPLOAD_FOLDER.mkdir(exist_ok=True)

app = Flask(__name__)
app.secret_key = secrets.token_hex(32)          # session signing key
app.config["UPLOAD_FOLDER"]       = str(UPLOAD_FOLDER)
app.config["MAX_CONTENT_LENGTH"]  = 10 * 1024 * 1024   # 10 MB


# ---------------------------------------------------------------------------
# Model loader
# ---------------------------------------------------------------------------

def load_model():
    if not MODEL_PATH.exists():
        print("[app.py] model.pkl not found — training now...")
        train_and_save(str(MODEL_PATH))
    with open(MODEL_PATH, "rb") as f:
        return pickle.load(f)

clf = load_model()


# ---------------------------------------------------------------------------
# User store helpers  (simple JSON flat-file)
# ---------------------------------------------------------------------------

def load_users() -> dict:
    if USERS_PATH.exists():
        with open(USERS_PATH) as f:
            return json.load(f)
    return {}


def save_users(users: dict):
    with open(USERS_PATH, "w") as f:
        json.dump(users, f, indent=2)


def hash_password(password: str) -> str:
    """SHA-256 hash with a static salt prefix (good enough for a demo project)."""
    salted = "qrshield_salt_" + password
    return hashlib.sha256(salted.encode()).hexdigest()


def verify_password(password: str, hashed: str) -> bool:
    return hash_password(password) == hashed


# ---------------------------------------------------------------------------
# Auth decorator
# ---------------------------------------------------------------------------

def login_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if "username" not in session:
            flash("Please log in to access that page.", "warning")
            return redirect(url_for("login"))
        return f(*args, **kwargs)
    return decorated


# ---------------------------------------------------------------------------
# Scan history helpers
# ---------------------------------------------------------------------------

def load_history() -> list:
    if HISTORY_PATH.exists():
        with open(HISTORY_PATH) as f:
            return json.load(f)
    return []


def save_history(history: list):
    with open(HISTORY_PATH, "w") as f:
        json.dump(history, f, indent=2)


def append_scan(url: str, prediction: str, confidence: float,
                threat_level: str, username: str = ""):
    history = load_history()
    history.insert(0, {
        "url":        url,
        "prediction": prediction,
        "confidence": round(confidence * 100, 1),
        "threat_level": threat_level,
        "scanned_by": username,
        "timestamp":  datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
    })
    save_history(history[:200])


# ---------------------------------------------------------------------------
# Prediction helper
# ---------------------------------------------------------------------------

THREAT_CATEGORIES = ["Phishing", "Malware", "Spam", "Suspicious"]


def predict_url(url: str) -> dict:
    features  = [extract_features(url)]
    proba     = clf.predict_proba(features)[0]
    label     = clf.predict(features)[0]
    confidence = float(proba[label])
    is_malicious = int(label) == 1

    if not is_malicious:
        threat_level = "LOW"
        prediction   = "SAFE WEBSITE"
        category     = None
    else:
        threat_level = "HIGH" if confidence >= 0.85 else ("MEDIUM" if confidence >= 0.65 else "LOW")
        prediction   = "MALICIOUS WEBSITE"
        url_lower    = url.lower()
        if any(k in url_lower for k in ["login","signin","account","verify","confirm"]):
            category = "Phishing"
        elif any(k in url_lower for k in ["download","exe","malware","virus"]):
            category = "Malware"
        elif any(k in url_lower for k in ["free","prize","winner","lucky","cheap"]):
            category = "Spam"
        else:
            category = "Suspicious"

    return {
        "prediction":   prediction,
        "is_malicious": is_malicious,
        "confidence":   confidence,
        "threat_level": threat_level,
        "category":     category,
    }


# ---------------------------------------------------------------------------
# Stats helper
# ---------------------------------------------------------------------------

def compute_stats(history: list) -> dict:
    total     = len(history)
    malicious = sum(1 for h in history if h["prediction"] == "MALICIOUS WEBSITE")
    safe      = total - malicious
    high_risk = sum(1 for h in history if h["threat_level"] == "HIGH")

    cats = {c: 0 for c in THREAT_CATEGORIES}
    for h in history:
        cat = h.get("category")
        if cat and cat in cats:
            cats[cat] += 1

    daily: dict = {}
    for h in history:
        day = h["timestamp"][:10]
        if day not in daily:
            daily[day] = {"safe": 0, "malicious": 0}
        if h["prediction"] == "MALICIOUS WEBSITE":
            daily[day]["malicious"] += 1
        else:
            daily[day]["safe"] += 1

    sorted_days    = sorted(daily.keys())[-7:]
    daily_safe     = [daily[d]["safe"]      for d in sorted_days]
    daily_malicious= [daily[d]["malicious"] for d in sorted_days]

    return {
        "total": total, "safe": safe, "malicious": malicious,
        "high_risk": high_risk, "categories": cats,
        "daily_labels": sorted_days,
        "daily_safe": daily_safe, "daily_malicious": daily_malicious,
    }


# ---------------------------------------------------------------------------
# Auth routes
# ---------------------------------------------------------------------------

@app.route("/login", methods=["GET", "POST"])
def login():
    if "username" in session:
        return redirect(url_for("index"))

    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        if not username or not password:
            flash("Please fill in all fields.", "error")
            return render_template("login.html")

        users = load_users()
        user  = users.get(username)

        if not user or not verify_password(password, user["password"]):
            flash("Invalid username or password.", "error")
            return render_template("login.html")

        session["username"] = username
        session["full_name"] = user.get("full_name", username)
        flash(f"Welcome back, {user.get('full_name', username)}!", "success")
        return redirect(url_for("index"))

    return render_template("login.html")


@app.route("/register", methods=["GET", "POST"])
def register():
    if "username" in session:
        return redirect(url_for("index"))

    if request.method == "POST":
        full_name = request.form.get("full_name", "").strip()
        username  = request.form.get("username", "").strip()
        password  = request.form.get("password", "")
        confirm   = request.form.get("confirm_password", "")

        # Validation
        if not all([full_name, username, password, confirm]):
            flash("Please fill in all fields.", "error")
            return render_template("register.html")

        if len(username) < 3:
            flash("Username must be at least 3 characters.", "error")
            return render_template("register.html")

        if len(password) < 6:
            flash("Password must be at least 6 characters.", "error")
            return render_template("register.html")

        if password != confirm:
            flash("Passwords do not match.", "error")
            return render_template("register.html")

        users = load_users()
        if username in users:
            flash("Username already taken. Please choose another.", "error")
            return render_template("register.html")

        users[username] = {
            "full_name": full_name,
            "password":  hash_password(password),
            "created_at": datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        }
        save_users(users)

        flash("Account created! You can now log in.", "success")
        return redirect(url_for("login"))

    return render_template("register.html")


@app.route("/logout")
def logout():
    name = session.get("full_name", "")
    session.clear()
    flash(f"Goodbye, {name}! You have been logged out.", "info")
    return redirect(url_for("login"))


# ---------------------------------------------------------------------------
# Protected routes
# ---------------------------------------------------------------------------

def allowed_file(filename: str) -> bool:
    return "." in filename and filename.rsplit(".", 1)[1].lower() in ALLOWED_EXTENSIONS


@app.route("/")
@login_required
def index():
    return render_template("index.html")


@app.route("/scan", methods=["POST"])
@login_required
def scan():
    if "qr_image" not in request.files:
        return jsonify({"error": "No file uploaded."}), 400

    file = request.files["qr_image"]
    if file.filename == "" or not allowed_file(file.filename):
        return jsonify({"error": "Invalid file. Please upload a PNG/JPG/GIF image."}), 400

    filename  = secure_filename(file.filename)
    save_path = os.path.join(app.config["UPLOAD_FOLDER"], filename)
    file.save(save_path)

    scan_result = decode_qr(save_path)
    if not scan_result["success"]:
        return jsonify({"error": scan_result["error"]}), 422

    url    = scan_result["url"]
    result = predict_url(url)
    result["url"] = url

    append_scan(url, result["prediction"], result["confidence"],
                result["threat_level"], session.get("username", ""))

    try:
        os.remove(save_path)
    except OSError:
        pass

    return jsonify(result)


@app.route("/scan_url", methods=["POST"])
@login_required
def scan_url():
    data = request.get_json(silent=True) or {}
    url  = (data.get("url") or "").strip()
    if not url:
        return jsonify({"error": "No URL provided."}), 400

    result = predict_url(url)
    result["url"] = url
    append_scan(url, result["prediction"], result["confidence"],
                result["threat_level"], session.get("username", ""))
    return jsonify(result)


@app.route("/dashboard")
@login_required
def dashboard():
    history = load_history()
    stats   = compute_stats(history)
    return render_template("dashboard.html", stats=stats, history=history[:20])


@app.route("/api/stats")
@login_required
def api_stats():
    history = load_history()
    return jsonify(compute_stats(history))


@app.route("/api/history")
@login_required
def api_history():
    return jsonify(load_history()[:50])


@app.route("/clear_history", methods=["POST"])
@login_required
def clear_history():
    save_history([])
    return redirect(url_for("dashboard"))


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    app.run(debug=True, port=5000)
