import logging
import os
from flask import Flask, request, jsonify

app = Flask(__name__)

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(message)s",
)
logger = logging.getLogger(__name__)

VALID_CREDENTIALS = {
    "admin": "password123",
    "user1": "securepass",
}


def get_client_ip():
    if request.headers.get("X-Forwarded-For"):
        return request.headers["X-Forwarded-For"].split(",")[0].strip()
    return request.remote_addr


@app.route("/")
def index():
    return jsonify({"status": "ok", "message": "CST8919 Lab 2 - Threat Detection Demo"})


@app.route("/login", methods=["POST"])
def login():
    data = request.get_json(silent=True) or {}
    username = data.get("username", "")
    password = data.get("password", "")
    ip = get_client_ip()

    if not username or not password:
        logger.warning("LOGIN_FAILED - username: %s ip: %s reason: missing_credentials", username, ip)
        return jsonify({"error": "Username and password are required"}), 400

    if VALID_CREDENTIALS.get(username) == password:
        logger.info("LOGIN_SUCCESS - username: %s ip: %s", username, ip)
        return jsonify({"message": "Login successful", "username": username}), 200
    else:
        logger.warning("LOGIN_FAILED - username: %s ip: %s reason: invalid_credentials", username, ip)
        return jsonify({"error": "Invalid username or password"}), 401


if __name__ == "__main__":
    port = int(os.environ.get("PORT", 8000))
    app.run(host="0.0.0.0", port=port)
