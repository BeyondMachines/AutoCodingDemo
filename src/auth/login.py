import os
import re
import jwt
import datetime
import psycopg2
from flask import Blueprint, request, jsonify
from werkzeug.security import check_password_hash

# Initialize Blueprint for authentication
auth_bp = Blueprint('auth', __name__)

# Configuration loaded from environment variables
JWT_SECRET_KEY = os.environ.get("JWT_SECRET_KEY")
DATABASE_URL = os.environ.get("DATABASE_URL")
JWT_ALGORITHM = os.environ.get("JWT_ALGORITHM", "HS256")
TOKEN_EXPIRATION_HOURS = int(os.environ.get("TOKEN_EXPIRATION_HOURS", 1))

# RFC 5322 compliant email regex
EMAIL_REGEX = r"^[a-zA-Z0-9!#$%&'*+/=?^_`{|}~-]+(?:\.[a-zA-Z0-9!#$%&'*+/=?^_`{|}~-]+)*@(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]*[a-zA-Z0-9])?\.)+[a-zA-Z0-9](?:[a-zA-Z0-9-]*[a-zA-Z0-9])?$"

def get_db_connection():
    """Establishes a connection to the database."""
    if not DATABASE_URL:
        raise ValueError("DATABASE_URL environment variable is not set")
    return psycopg2.connect(DATABASE_URL)

@auth_bp.route('/login', methods=['POST'])
def login():
    """
    Handles user authentication via email and password.
    Returns a JWT if credentials are valid.
    """
    if not JWT_SECRET_KEY:
        return jsonify({"error": "Internal server configuration error"}), 500

    # Ensure request body is JSON
    data = request.get_json()
    if not data:
        return jsonify({"error": "Missing request body"}), 400

    email = data.get('email')
    password = data.get('password')

    # Basic input validation
    if not email or not password:
        return jsonify({"error": "Email and password are required"}), 400

    if not isinstance(email, str) or not isinstance(password, str):
        return jsonify({"error": "Invalid input format"}), 400

    if not re.match(EMAIL_REGEX, email):
        return jsonify({"error": "Invalid email format"}), 400

    conn = None
    try:
        conn = get_db_connection()
        with conn.cursor() as cur:
            # Raw SQL SELECT with parameterization to prevent SQL injection
            query = "SELECT id, password_hash, is_admin FROM users WHERE email = %s"
            cur.execute(query, (email,))
            user = cur.fetchone()

        if user:
            user_id, password_hash, is_admin = user
            
            # Verify the provided password against the stored hash
            # check_password_hash supports bcrypt and scrypt automatically
            if check_password_hash(password_hash, password):
                # Prepare JWT payload
                now = datetime.datetime.utcnow()
                payload = {
                    "user_id": user_id,
                    "is_admin": bool(is_admin),
                    "iat": now,
                    "exp": now + datetime.timedelta(hours=TOKEN_EXPIRATION_HOURS)
                }
                
                # Generate the JWT token
                token = jwt.encode(payload, JWT_SECRET_KEY, algorithm=JWT_ALGORITHM)
                
                return jsonify({
                    "access_token": token,
                    "token_type": "bearer"
                }), 200

        # Generic error message to prevent account enumeration
        return jsonify({"error": "Invalid email or password"}), 401

    except psycopg2.Error:
        # In a production environment, log the specific database error for internal tracking
        return jsonify({"error": "Service unavailable"}), 503
    except Exception:
        # Catch-all for unexpected errors
        return jsonify({"error": "An internal error occurred"}), 500
    finally:
        if conn:
            conn.close()

# Ensure the application does not run in debug mode by default if this file is executed
if __name__ == "__main__":
    from flask import Flask
    app = Flask(__name__)
    app.register_blueprint(auth_bp)
    # Debug mode is explicitly disabled
    app.run(debug=False)