import os
import re
import secrets
import sqlite3
import logging
from datetime import datetime, timedelta
from flask import Blueprint, request, jsonify
from werkzeug.security import generate_password_hash

# Configuration and Environment Setup
DATABASE_URL = os.getenv("DATABASE_URL", "app.db")
TOKEN_EXPIRY_HOURS = int(os.getenv("TOKEN_EXPIRY_HOURS", "1"))
MIN_PASSWORD_LENGTH = 12

# Initialize Blueprint
reset_bp = Blueprint('password_reset', __name__)

# Configure Logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

def get_db_connection():
    """Establish a connection to the database."""
    conn = sqlite3.connect(DATABASE_URL)
    conn.row_factory = sqlite3.Row
    return conn

def is_valid_email(email):
    """Basic email validation regex."""
    if not email:
        return False
    return bool(re.match(r"^[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+$", email))

@reset_bp.route('/password-reset/request', methods=['POST'])
def request_reset():
    """
    Generates a unique token for password reset and saves it via raw SQL.
    Prevents account enumeration by returning a generic message.
    """
    data = request.get_json() or {}
    email = data.get('email', '').strip().lower()

    # Always return 200 OK to prevent account enumeration
    success_msg = {"message": "If an account matches that email, a reset link has been sent."}

    if not is_valid_email(email):
        return jsonify(success_msg), 200

    token = secrets.token_urlsafe(64)
    expiry = datetime.utcnow() + timedelta(hours=TOKEN_EXPIRY_HOURS)

    try:
        conn = get_db_connection()
        cursor = conn.cursor()
        
        # Raw SQL UPDATE to set the reset token and expiry
        # We assume the table 'users' has columns 'reset_token' and 'reset_expiry'
        cursor.execute(
            "UPDATE users SET reset_token = ?, reset_expiry = ? WHERE email = ?",
            (token, expiry.isoformat(), email)
        )
        
        if cursor.rowcount > 0:
            conn.commit()
            # Production Note: Logic to send an actual email with the token would go here.
            logger.info(f"Password reset token generated for user email hash: {hash(email)}")
        
        return jsonify(success_msg), 200

    except sqlite3.Error as e:
        logger.error(f"Database error during reset request: {e}")
        return jsonify({"error": "An internal error occurred"}), 500
    finally:
        if 'conn' in locals():
            conn.close()

@reset_bp.route('/password-reset/confirm', methods=['POST'])
def confirm_reset():
    """
    Verifies the token and updates the password using strong hashing.
    """
    data = request.get_json() or {}
    token = data.get('token')
    new_password = data.get('password')

    if not token:
        return jsonify({"error": "Token is required"}), 400
    
    if not new_password or len(new_password) < MIN_PASSWORD_LENGTH:
        return jsonify({"error": f"Password must be at least {MIN_PASSWORD_LENGTH} characters long"}), 400

    try:
        conn = get_db_connection()
        cursor = conn.cursor()
        now = datetime.utcnow().isoformat()

        # Verify token exists and is not expired
        cursor.execute(
            "SELECT id FROM users WHERE reset_token = ? AND reset_expiry > ?",
            (token, now)
        )
        user = cursor.fetchone()

        if not user:
            return jsonify({"error": "Invalid or expired reset token"}), 400

        # Secure password hashing (Werkzeug uses scrypt or pbkdf2:sha256 by default)
        hashed_password = generate_password_hash(new_password)

        # Update password and invalidate the used token
        cursor.execute(
            "UPDATE users SET password_hash = ?, reset_token = NULL, reset_expiry = NULL WHERE id = ?",
            (hashed_password, user['id'])
        )
        conn.commit()

        return jsonify({"message": "Password has been successfully updated"}), 200

    except sqlite3.Error as e:
        logger.error(f"Database error during reset confirmation: {e}")
        return jsonify({"error": "An internal error occurred"}), 500
    finally:
        if 'conn' in locals():
            conn.close()