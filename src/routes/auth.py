import os
from flask import Blueprint, request, jsonify
from werkzeug.security import generate_password_hash
from marshmallow import Schema, fields, validate, ValidationError
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from src.models import db, User

auth_bp = Blueprint('auth', __name__)

# Initialize Limiter. In a production environment, storage_uri should 
# point to a persistent store like Redis via environment variables.
limiter = Limiter(
    key_func=get_remote_address,
    storage_uri=os.environ.get("RATELIMIT_STORAGE_URI", "memory://")
)

class RegistrationSchema(Schema):
    """
    Schema for user registration validation.
    Adopts the project's established validation pattern using Marshmallow.
    """
    email = fields.Email(required=True)
    password = fields.Str(
        required=True,
        validate=validate.Length(min=12, max=128)
    )

registration_schema = RegistrationSchema()

@auth_bp.route('/register', methods=['POST'])
@limiter.limit("5 per minute")  # Prevents automated account creation attacks
def register():
    """
    Registers a new user.
    Implements mitigations for account enumeration and DoS.
    """
    if not request.is_json:
        return jsonify({"error": "Content-Type must be application/json"}), 415

    # Low: Ensure the request body is not null
    data = request.get_json()
    if data is None:
        return jsonify({"error": "Invalid or empty JSON payload"}), 400

    # Medium: Use Marshmallow for input validation
    try:
        validated_data = registration_schema.load(data)
    except ValidationError as err:
        return jsonify({"errors": err.messages}), 400

    email = validated_data['email'].lower().strip()
    password = validated_data['password']

    try:
        # Critical: Check for existing user but mitigate User Enumeration
        # We return a generic 201 response regardless of whether the user exists.
        existing_user = User.query.filter_by(email=email).first()
        
        if not existing_user:
            # Werkzeug uses scrypt by default (secure, memory-hard)
            hashed_pw = generate_password_hash(password)
            
            new_user = User(
                email=email,
                password=hashed_pw
            )

            db.session.add(new_user)
            db.session.commit()

        # Always return success to prevent verification of account existence
        return jsonify({"message": "User registered successfully"}), 201

    except Exception:
        db.session.rollback()
        # In production, ensure error details are logged to a secure sink, not the response
        return jsonify({"error": "An internal server error occurred"}), 500

# Configuration for the application environment
# Ensure FLASK_DEBUG is set to False in production via environment variables
DEBUG_MODE = os.environ.get('FLASK_DEBUG', 'False').lower() == 'true'