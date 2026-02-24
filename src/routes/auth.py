import os
from flask import Blueprint, request, jsonify
from werkzeug.security import generate_password_hash
from email_validator import validate_email, EmailNotValidError
from src.models import db, User

auth_bp = Blueprint('auth', __name__)

@auth_bp.route('/register', methods=['POST'])
def register():
    """
    Registers a new user.
    Expects JSON: {"email": "user@example.com", "password": "securepassword"}
    """
    if not request.is_json:
        return jsonify({"error": "Content-Type must be application/json"}), 415

    data = request.get_json()
    email = data.get('email', '').strip() if data.get('email') else None
    password = data.get('password', '')

    # 1. Input Validation
    if not email or not password:
        return jsonify({"error": "Email and password are required"}), 400

    try:
        # Validates syntax and delivers normalization
        valid = validate_email(email, check_deliverability=False)
        email = valid.normalized
    except EmailNotValidError:
        return jsonify({"error": "Invalid email format"}), 400

    # 2. Password Strength Validation
    # Enforce a minimum length for security (NIST guidelines)
    if len(password) < 12:
        return jsonify({"error": "Password must be at least 12 characters long"}), 400
    
    # Prevent ReDoS or buffer issues with extremely long inputs
    if len(password) > 128:
        return jsonify({"error": "Password exceeds maximum allowed length"}), 400

    # 3. Check for existing user
    try:
        existing_user = User.query.filter_by(email=email).first()
        if existing_user:
            # Generic message to prevent user enumeration is optional depending on UX policy,
            # but for registration, "already exists" is standard.
            return jsonify({"error": "A user with this email already exists"}), 409

        # 4. Hash password and save
        # werkzeug.security uses scrypt by default in modern versions, which is memory-hard and secure
        hashed_pw = generate_password_hash(password)
        
        new_user = User(
            email=email,
            password=hashed_pw
        )

        db.session.add(new_user)
        db.session.commit()

        return jsonify({"message": "User registered successfully"}), 201

    except Exception:
        db.session.rollback()
        # In production, log the actual exception to a secure logging service
        return jsonify({"error": "An internal server error occurred"}), 500

# Ensure debug mode configuration is handled in the app factory, 
# typically via os.getenv('FLASK_DEBUG', 'False').lower() == 'true'