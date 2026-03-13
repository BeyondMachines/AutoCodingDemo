import os
import re
import secrets
import logging
from datetime import datetime, timedelta
from flask import Blueprint, request, jsonify
from werkzeug.security import generate_password_hash
from src.database import db
from src.models import User
from src.extensions import limiter

# Configuration and Environment Setup
TOKEN_EXPIRY_HOURS = int(os.environ.get("TOKEN_EXPIRY_HOURS", "1"))
MIN_PASSWORD_LENGTH = 12

# Initialize Blueprint
reset_bp = Blueprint('password_reset', __name__)

# Configure Logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

def is_valid_email(email):
    """
    Standard email validation regex.
    """
    if not email:
        return False
    email_regex = r"^[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+$"
    return bool(re.match(email_regex, email))

def validate_password_complexity(password):
    """
    Enforces password complexity requirements:
    - Minimum length of 12 characters
    - At least one uppercase letter
    - At least one lowercase letter
    - At least one digit
    - At least one special character
    """
    if len(password) < MIN_PASSWORD_LENGTH:
        return False
    if not any(c.isupper() for c in password):
        return False
    if not any(c.islower() for c in password):
        return False
    if not any(c.isdigit() for c in password):
        return False
    if not any(c in "!@#$%^&*()-_=+[]{}|;:,.<>?/" for c in password):
        return False
    return True

@reset_bp.route('/password-reset/request', methods=['POST'])
@limiter.limit("5 per hour")
def request_reset():
    """
    Generates a unique token for password reset and saves it via SQLAlchemy ORM.
    Prevents account enumeration by returning a generic message regardless of email existence.
    """
    data = request.get_json() or {}
    email = data.get('email', '').strip().lower()

    # Always return 200 OK to prevent account enumeration
    success_msg = {"message": "If an account matches that email, a reset link has been sent."}

    if not is_valid_email(email):
        return jsonify(success_msg), 200

    try:
        # Integrated with SQLAlchemy ORM instead of raw sqlite3
        user = User.query.filter_by(email=email).first()
        
        if user:
            token = secrets.token_urlsafe(64)
            expiry = datetime.utcnow() + timedelta(hours=TOKEN_EXPIRY_HOURS)
            
            user.reset_token = token
            user.reset_expiry = expiry
            db.session.commit()
            
            # Logic to send an email with the token would go here in production
            logger.info(f"Password reset initiated for user ID: {user.id}")
        
        return jsonify(success_msg), 200

    except Exception as e:
        db.session.rollback()
        logger.error(f"Error during reset request: {str(e)}")
        return jsonify({"error": "An internal error occurred"}), 500

@reset_bp.route('/password-reset/confirm', methods=['POST'])
@limiter.limit("10 per hour")
def confirm_reset():
    """
    Verifies the token and updates the password using complexity validation and strong hashing.
    """
    data = request.get_json() or {}
    token = data.get('token')
    new_password = data.get('password')

    if not token:
        return jsonify({"error": "Token is required"}), 400
    
    # Enforce centralized complexity requirements
    if not new_password or not validate_password_complexity(new_password):
        return jsonify({
            "error": f"Password must be at least {MIN_PASSWORD_LENGTH} characters and include "
                     "uppercase, lowercase, digits, and special characters."
        }), 400

    try:
        now = datetime.utcnow()
        # Verify token existence and expiry using SQLAlchemy
        user = User.query.filter(
            User.reset_token == token,
            User.reset_expiry > now
        ).first()

        if not user:
            return jsonify({"error": "Invalid or expired reset token"}), 400

        # Secure password hashing (Werkzeug default)
        user.password_hash = generate_password_hash(new_password)
        
        # Invalidate the used token
        user.reset_token = None
        user.reset_expiry = None
        
        db.session.commit()
        logger.info(f"Password successfully reset for user ID: {user.id}")

        return jsonify({"message": "Password has been successfully updated"}), 200

    except Exception as e:
        db.session.rollback()
        logger.error(f"Error during reset confirmation: {str(e)}")
        return jsonify({"error": "An internal error occurred"}), 500