import logging
import os
import secrets
from datetime import datetime, timezone
from io import BytesIO
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.dates as mdates
import matplotlib.pyplot as plt

from flask import Flask, abort, flash, jsonify, redirect, render_template, request, session, url_for, send_file
from monitoring.database import add_measurement, get_agent_measurements, get_chart_measurements, get_db, init_db
from monitoring.security import admin_required, authenticate_user, create_user, login_required, verify_agent_request

BASE_DIR = Path(__file__).resolve().parent
app = Flask(__name__)
app.secret_key = os.environ.get("FLASK_SECRET_KEY", "") or secrets.token_hex(32)
app.config.update(SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SECURE=True, SESSION_COOKIE_SAMESITE="Strict", MAX_CONTENT_LENGTH=65536)

@app.before_request
def protect_forms():
    if request.method == "POST" and request.endpoint != "receive_measurement":
        supplied = request.form.get("csrf_token", "")
        expected = session.get("csrf_token", "")
        import hmac
        if not expected or not hmac.compare_digest(supplied, expected):
            abort(400)
    if "csrf_token" not in session:
        session["csrf_token"] = secrets.token_urlsafe(32)

@app.context_processor
def inject_csrf_token():
    return {"csrf_token": session.get("csrf_token", "")}
logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
logger = logging.getLogger("automation-monitoring")


def bootstrap_admin():
    """Maakt de eerste beheerder aan wanneer de database nog geen accounts bevat."""
    username = os.environ.get("ADMIN_USERNAME", "admin")
    password = os.environ.get("ADMIN_PASSWORD", "")
    with get_db() as db:
        count = db.execute("SELECT COUNT(*) FROM users").fetchone()[0]
    if count == 0:
        if len(password) < 12:
            raise RuntimeError("Stel ADMIN_PASSWORD in .env in op minimaal 12 tekens voordat je start")
        create_user(username, password, "admin")


@app.get("/login")
def login():
    return render_template("login.html")


@app.post("/login")
def login_post():
    user = authenticate_user(request.form.get("username", ""), request.form.get("password", ""))
    if not user:
        flash("Ongeldige gebruikersnaam of wachtwoord")
        return redirect(url_for("login"))
    session.clear()
    session["csrf_token"] = secrets.token_urlsafe(32)
    session["user_id"] = user["id"]
    session["username"] = user["username"]
    session["role"] = user["role"]
    return redirect(url_for("dashboard"))


@app.post("/logout")
@login_required
def logout():
    session.clear()
    return redirect(url_for("login"))


@app.get("/")
@login_required
def dashboard():
    agents, total = get_agent_measurements()
    return render_template("index.html", agents=agents, total=total)


@app.get("/users")
@admin_required
def users():
    with get_db() as db:
        accounts = db.execute("SELECT id,username,role,created_at FROM users ORDER BY username").fetchall()
    return render_template("users.html", users=accounts)


@app.post("/users/create")
@admin_required
def users_create():
    try:
        create_user(request.form.get("username", ""), request.form.get("password", ""), request.form.get("role", "viewer"))
        flash("Gebruiker aangemaakt")
    except Exception as exc:
        flash(str(exc))
    return redirect(url_for("users"))


@app.post("/users/delete/<int:user_id>")
@admin_required
def users_delete(user_id):
    if user_id == session.get("user_id"):
        flash("Je kunt je eigen account niet verwijderen")
    else:
        with get_db() as db:
            db.execute("DELETE FROM users WHERE id=?", (user_id,))
        flash("Gebruiker verwijderd")
    return redirect(url_for("users"))


@app.get("/api/measurements")
@login_required
def api_measurements():
    agents, _ = get_agent_measurements()
    return jsonify(agents)


@app.get("/charts/<path:hostname>/<metric>.png")
@login_required
def chart(hostname, metric):
    if metric not in ("usage", "disk"):
        abort(404)
    rows = get_chart_measurements(hostname)
    figure, axis = plt.subplots(figsize=(9, 3.2), dpi=110)
    figure.patch.set_facecolor("white")
    axis.set_facecolor("#fbfcfe")
    if rows:
        parsed = []
        for row in rows:
            try:
                parsed.append(datetime.fromisoformat(row["timestamp"].replace("Z", "+00:00")))
            except (TypeError, ValueError):
                parsed.append(None)
        valid = [(dt, row) for dt, row in zip(parsed, rows) if dt is not None]
        if valid:
            times = [item[0] for item in valid]
            if metric == "usage":
                axis.plot(times, [item[1]["cpu_percent"] for item in valid], label="CPU (%)", marker="o", linewidth=2)
                axis.plot(times, [item[1]["memory_percent"] for item in valid], label="Geheugen (%)", marker="o", linewidth=2)
                axis.set_title("CPU- en geheugengebruik")
            else:
                axis.plot(times, [item[1]["disk_percent"] for item in valid], label="Schijfgebruik (%)", marker="o", linewidth=2)
                axis.set_title("Schijfgebruik")
            axis.set_ylim(0, 100)
            axis.set_ylabel("Gebruik (%)")
            axis.legend(loc="upper left")
            axis.xaxis.set_major_formatter(mdates.DateFormatter("%H:%M:%S"))
            figure.autofmt_xdate()
        else:
            axis.text(0.5, 0.5, "Geen geldige meettijdstippen", ha="center", va="center", transform=axis.transAxes)
    else:
        axis.text(0.5, 0.5, "Nog geen meetgegevens beschikbaar", ha="center", va="center", transform=axis.transAxes)
    axis.grid(True, alpha=0.25)
    figure.tight_layout()
    output = BytesIO()
    figure.savefig(output, format="png", bbox_inches="tight")
    plt.close(figure)
    output.seek(0)
    response = send_file(output, mimetype="image/png", max_age=0)
    response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, max-age=0"
    return response


@app.post("/api/monitor")
def receive_measurement():
    if not verify_agent_request():
        logger.warning("Agentrequest geweigerd vanaf %s", request.remote_addr)
        return jsonify({"error": "Unauthorized"}), 401
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify({"error": "Verwacht een JSON-object"}), 400
    required = ("hostname", "os", "cpu_percent", "memory_percent")
    missing = [field for field in required if field not in data]
    if missing:
        return jsonify({"error": "Ontbrekende velden", "fields": missing}), 400
    numeric = ("cpu_percent", "cpu_count", "memory_percent", "memory_total_mb", "memory_used_mb", "disk_percent", "disk_total_gb", "disk_used_gb", "disk_free_gb", "network_sent_mb", "network_received_mb", "process_count")
    try:
        for field in numeric:
            if data.get(field) is not None:
                data[field] = float(data[field])
        for field in ("cpu_percent", "memory_percent", "disk_percent"):
            if data.get(field) is not None and not 0 <= data[field] <= 100:
                raise ValueError(field + " moet tussen 0 en 100 liggen")
        data["hostname"] = str(data["hostname"])[:255]
        data["os"] = str(data["os"])[:255]
        data["uptime"] = str(data.get("uptime", ""))[:100]
    except (TypeError, ValueError) as exc:
        return jsonify({"error": str(exc)}), 400
    timestamp = str(data.get("timestamp") or datetime.now(timezone.utc).isoformat())[:64]
    data["timestamp"] = timestamp
    add_measurement(data, datetime.now(timezone.utc).isoformat())
    return jsonify({"status": "ok"}), 201


with app.app_context():
    init_db()
    bootstrap_admin()

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, ssl_context=("/certs/server.crt", "/certs/server.key"))
